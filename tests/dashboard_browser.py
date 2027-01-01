"""uv run --with playwright cargo test -p freshcrab-ui --test webui dashboard_browser -- --ignored"""

import json
import os
import shutil
import sys
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from playwright.sync_api import expect, sync_playwright


def load(page, html, query, payload):
    api = "http://fixture/api/queue" + query
    requests, errors = [], []
    page.on("pageerror", errors.append)

    def serve(route):
        request = route.request
        if request.resource_type == "document":
            route.fulfill(path=html)
        elif request.resource_type == "fetch":
            requests.append((request.method, request.url))
            if request.url != api:
                route.abort()
                return
            data = payload()
            if data == "fail":
                route.fulfill(status=503)
            else:
                route.fulfill(json=data)
        else:
            route.fulfill(status=204)

    page.route("**/*", serve)
    page.goto("http://fixture/" + query)

    def tick(live=True):
        count = len(requests)
        if live:
            # A response can arrive before JSON parsing and the DOM update.
            page.evaluate("""() => {
                window.rendered = false;
                const observer = new MutationObserver(() => {
                    observer.disconnect();
                    window.rendered = true;
                });
                for (const el of document.querySelectorAll('#queue-count,#cycle-state,#refresh-status'))
                    observer.observe(el, {childList: true, subtree: true, characterData: true});
            }""")
            with page.expect_response(api, timeout=5000):
                page.clock.fast_forward(5000)
            page.wait_for_function("window.rendered", timeout=5000)
        else:
            page.clock.fast_forward(5000)
        assert requests[count:] == ([("GET", api)] if live else []), requests
        assert not errors, errors

    return tick, requests


def check_update_form(browser, fixtures, width):
    page = browser.new_page(viewport={"width": width, "height": 720})
    load(page, fixtures / "index.html", "?q=pkg&page=1", lambda: "fail")
    calls = []
    responses = [(202, "queued"), (200, "already pending"), (429, "retry later")]

    def respond(route):
        request = route.request
        code, message = responses[len(calls)]
        calls.append(
            (request.method, request.headers["content-type"], request.post_data_json)
        )
        route.fulfill(status=code, json={"id": 42, "status": message})

    page.route("http://fixture/api/update-check", respond)
    form = page.locator("#update-check")
    package = form.locator("[name=package]")
    package.fill("curl")
    button = form.locator("button")
    bounds = button.bounding_box()
    assert bounds["height"] >= 44 and bounds["x"] + bounds["width"] <= width
    for code, message in responses:
        form.evaluate("f => { f.requestSubmit(); f.requestSubmit() }")
        suffix = ". Refresh for results." if code < 400 else ""
        expect(page.locator("#check-status")).to_have_text(f"#42 · {message}{suffix}")
        expect(button).to_be_enabled()
        assert button.get_attribute("aria-busy") is None
    expect(package).to_be_focused()
    body = {
        "package": "curl",
        "instance": "obs/https/api.opensuse.org",
        "target": "factory",
    }
    assert calls == [("POST", "application/json", body)] * 3
    page.close()


def check(browser, fixtures):
    page = browser.new_page(viewport={"width": 720, "height": 320})
    page.clock.install(time="2026-12-16T12:00:00Z")
    page.clock.pause_at("2026-12-16T12:00:10Z")
    query = "?q=pkg&page=1"
    api = "http://fixture/api/queue" + query
    response = None
    advance, requests = load(page, fixtures / "index.html", query, lambda: response)
    page.evaluate("""() => {
        window.initialDocument = document;
        const q = document.querySelector('[name=q]');
        q.value = 'draft'; q.focus(); q.setSelectionRange(1,3);
        window.scrollTo(0, 170);
        window.wasY = scrollY;
    }""")

    def tick(payload):
        nonlocal response
        response = payload
        advance()
        assert page.evaluate("document === window.initialDocument")

    def fixture(name):
        data = json.loads((fixtures / f"{name}.json").read_text())
        data["snapshot_at"] = 123  # Different publications in the same second.
        return data

    def row(handle):
        return page.locator("#queue tbody tr").filter(has_text=handle)

    status = page.locator("#refresh-status")
    static = page.locator("main > p").all_text_contents()
    assert not page.locator("#cycle-state, #budget, #escalated, #in-progress").count()
    start = fixture("start")
    tick(start)
    assert "in_progress" in row("grad-pkg").inner_text()
    assert "worker" in row("grad-pkg").text_content()
    assert "Updated" in status.inner_text()
    assert status.get_attribute("aria-live") == "polite"
    status.evaluate("""el => {
        window.announcements = 0;
        new MutationObserver(() => window.announcements++).observe(el, {
            childList: true, characterData: true, subtree: true
        });
    }""")
    start["snapshot_at"] = 124
    tick(start)
    assert not page.locator("#queue-time").count()
    assert "00:02:03" not in status.inner_text()
    assert page.evaluate("window.announcements") == 0
    tick(fixture("done"))
    assert "done" in row("grad-pkg").inner_text()
    missing = fixture("start")
    del missing["rows"][0]["instance"]
    wrong_type = fixture("start")
    wrong_type["rows"][0]["lock_holder"] = 42
    nested = fixture("start")
    nested["poll"]["last_success"]["items"] = -1
    unknown_outcome = fixture("start")
    unknown_outcome["poll"]["latest"]["outcome"] = "bogus"
    for bad in [
        "fail",
        {"rows": []},
        missing,
        wrong_type,
        dict(start, total=-1),
        dict(start, page=0),
        dict(start, snapshot_at=-1),
        dict(start, cycle=dict(start["cycle"], started_at="bad")),
        nested,
        unknown_outcome,
    ]:
        tick(bad)
        assert "Retrying" in status.inner_text()
        assert "done" in row("grad-pkg").inner_text()
        tick(fixture("done"))
        assert "Retrying" not in status.inner_text()
    decision = fixture("decision")
    tick(decision)
    assert "pending" in row("esc-pkg").inner_text()
    assert "Retrying" not in status.inner_text()
    assert page.evaluate("""document.activeElement.value === 'draft' &&
        document.activeElement.selectionStart === 1 && document.activeElement.selectionEnd === 3 &&
        scrollY === window.wasY""")
    assert page.locator("main > p").all_text_contents() == static
    assert "page-load snapshot" not in page.locator("body").inner_text()

    # Unchanged payloads still age. Countdown-only updates require no page read.
    first = decision["rows"][0]
    first.update(
        updated_at=str(page.evaluate("Math.floor(Date.now()/1000)")),
        cooldown_remaining_secs=55,
        grace_remaining_secs=38,
        kind="<b>literal</b>",
    )
    tick(decision)
    item = row(first["handle"])
    item.locator("summary").click()
    assert (
        "<b>literal</b>" in item.inner_text() and not item.locator("details b").count()
    )
    assert "5s ago" in item.inner_text()
    assert page.locator("#queue thead th").count() == item.locator("td").count() == 5
    item.locator("a").focus()
    status.evaluate("""el => {
        window.announcements = 0;
        new MutationObserver(() => window.announcements++)
            .observe(el, {childList: true, subtree: true, characterData: true});
    }""")
    decision["snapshot_at"] += 1
    tick(decision)
    assert "10s ago" in item.inner_text()
    assert page.evaluate("window.announcements") == 0
    first.update(cooldown_remaining_secs=45, grace_remaining_secs=28)
    tick(decision)
    assert "45s" in item.inner_text() and "28s" in item.inner_text()
    assert page.evaluate("window.announcements") == 0
    assert page.evaluate("document.activeElement.textContent") == first["handle"]
    decision["rows"].pop(0)
    decision.update(shown=len(decision["rows"]), total=102)
    tick(decision)
    assert (
        page.evaluate("document.activeElement.textContent")
        == decision["rows"][0]["handle"]
    )
    assert (
        page.locator("#queue-pages a").get_attribute("href").endswith("?q=pkg&page=2")
    )
    page.locator("#queue-pages a").focus()
    page.evaluate("""() => {
        window.pager = document.activeElement;
        window.blurCount = 0;
        pager.addEventListener('blur', () => blurCount++);
    }""")
    tick(decision)
    assert page.evaluate("pager === document.activeElement && blurCount === 0")
    # Two incoming findings on one SR keep distinct rows
    # across refreshes: both keep the server-rendered
    # incoming item link, with and without a forge URL;
    # neither becomes the forge or an updater link.
    incoming = dict(decision)
    base = dict(first, handle="obs:123", queue="incoming", is_record=False,
                kind="comment", title="first finding")
    linked = dict(base, row_id="incoming:key-a",
                  external_url="https://build.opensuse.org/request/show/123")
    plain = dict(base, row_id="incoming:key-b", external_url=None,
                 kind="notification", title="second finding")
    incoming.update(rows=[linked, plain], shown=2, total=2)
    for _ in range(2):
        tick(incoming)
        rows = page.locator("#queue tbody tr")
        assert rows.count() == 2
        assert rows.nth(0).locator("a").get_attribute("href") == (
            "/item?kind=incoming&key=key-a&instance=" + first["instance"])
        assert rows.nth(1).locator("a").get_attribute("href") == (
            "/item?kind=incoming&key=key-b&instance=" + first["instance"])
        assert "obs:123" in rows.nth(1).inner_text()
        assert "second finding" in rows.nth(1).inner_text()
    # No dedupe key (missing, empty or bare-prefix row_id):
    # the forge page is the row link, and without one the
    # row links nowhere -- never an item link with an empty
    # key. The Rust row_href twin pins the same shapes.
    forge = "https://build.opensuse.org/request/show/"
    keyless = []
    for index, row_id in enumerate([None, "", "incoming:"]):
        linked_row = dict(base, handle=f"obs:{201 + index}",
                          external_url=forge + str(201 + index),
                          title=f"keyless linked {index}")
        plain_row = dict(base, handle=f"obs:{204 + index}",
                         external_url=None,
                         title=f"keyless plain {index}")
        for keyless_row in (linked_row, plain_row):
            if row_id is None:
                keyless_row.pop("row_id", None)
            else:
                keyless_row["row_id"] = row_id
        keyless += [linked_row, plain_row]
    # A missing external_url key reads like None.
    del keyless[1]["external_url"]
    incoming.update(rows=keyless, shown=len(keyless), total=len(keyless))
    tick(incoming)
    rows = page.locator("#queue tbody tr")
    assert rows.count() == len(keyless)
    for index in range(3):
        assert rows.nth(2 * index).locator("a").get_attribute("href") == (
            forge + str(201 + index))
        assert rows.nth(2 * index + 1).locator("a").get_attribute("href") is None
    incoming.update(rows=[linked, plain], shown=2, total=2)
    decision.update(rows=[], shown=0, total=0)
    tick(decision)
    assert page.evaluate("document.activeElement.id") == "queue-count"
    assert "drain warning" in page.locator("#queue-empty").inner_text()
    tick(incoming)
    assert page.locator("#queue-empty").inner_text() == ""
    tick(decision)

    # Leave only the dashboard's abort signal in control of the stalled fetch.
    page.evaluate("""() => {
        const fetch = window.fetch;
        window.fetch = (url, {signal}) => {
            window.fetch = fetch;
            window.stalled = signal;
            return new Promise((_, reject) => signal.addEventListener('abort', () => reject(signal.reason)));
        };
    }""")
    page.clock.fast_forward(5000)
    assert page.evaluate("!stalled.aborted")
    count = len(requests)
    page.clock.fast_forward(15000)
    expect(status).to_contain_text("Retrying")
    assert page.evaluate("stalled.aborted")
    assert len(requests) == count
    page.evaluate("""() => {
        Object.defineProperty(document, 'hidden', {value: true, configurable: true});
        document.dispatchEvent(new Event('visibilitychange'));
    }""")
    page.clock.fast_forward(20000)
    assert len(requests) == count
    response = start
    page.evaluate("""() => {
        delete document.hidden; document.dispatchEvent(new Event('visibilitychange'));
    }""")
    row("grad-pkg").wait_for(timeout=3000)
    assert requests[count:] == [("GET", api)]
    page.close()


def check_pager(browser, fixtures, case, label):
    page = browser.new_page()
    page.clock.install(time="2026-12-16T12:00:00Z")
    page.clock.pause_at("2026-12-16T12:00:10Z")
    query = (fixtures / f"{case}.query").read_text()
    data = json.loads((fixtures / f"{case}.json").read_text())
    advance, requests = load(page, fixtures / f"{case}.html", "?" + query, lambda: data)
    assert data["page"] == 2 and data["total"] == 240
    page.locator("#queue tbody summary").last.focus()
    page.keyboard.press("Tab")
    if label == "Next":
        page.keyboard.press("Tab")
    assert not requests
    assert (
        page.evaluate("""() => {
        window.links = Array.from(document.querySelectorAll('#queue-pages a'));
        window.originalHrefs = links.map(a => a.getAttribute('href'));
        window.pager = document.activeElement;
        window.blurCount = 0;
        pager.addEventListener('blur', () => blurCount++);
        return pager.textContent;
    }""")
        == label
    )
    advance()
    assert page.evaluate("""pager === document.activeElement && blurCount === 0 &&
        links.every((link, i) => link === document.querySelectorAll('#queue-pages a')[i])"""), (
        case
    )
    expected = parse_qs(query, keep_blank_values=True)
    if case == "duplicate":
        params = parse_qs(
            urlsplit(page.evaluate("pager.href")).query,
            keep_blank_values=True,
        )
        assert params["q"] == ["zzz", "pkg"]
        assert params["tab"] == ["queue", "cycle"]
        data.update(page=3, total=440)
        advance()
        assert page.evaluate("pager === document.activeElement && blurCount === 0")
    else:
        expected.pop("tab", None)
        assert page.evaluate(
            "links.every((a, i) => a.getAttribute('href') === originalHrefs[i])"
        )
    expected["page"] = [str(data["page"] + (1 if label == "Next" else -1))]
    with page.expect_navigation(timeout=5000):
        page.keyboard.press("Enter")
    actual = parse_qs(
        urlsplit(page.url).query, keep_blank_values=True
    )
    assert actual == expected
    page.close()


def check_reorder(browser, fixtures, width, zoom, control):
    page = browser.new_page(viewport={"width": width, "height": 600})
    page.clock.install(time="2026-12-16T12:00:00Z")
    page.clock.pause_at("2026-12-16T12:00:10Z")
    data = json.loads((fixtures / "start.json").read_text())
    worker = next(row for row in data["rows"] if row["handle"] == "grad-pkg")
    rows = [dict(worker, handle=f"pkg-{i:02}", row_id=f"updater:test:pkg-{i:02}") for i in range(60)]
    data.update(rows=rows, shown=len(rows), total=len(rows))
    tick, _ = load(page, fixtures / "queue.html", "", lambda: data)
    # Exercise horizontal scrolling with a table wider than the viewport.
    page.add_style_tag(
        content="#queue .overflow-auto { overflow: auto; } #queue table { min-width: 48rem; }"
    )
    page.evaluate("zoom => document.body.style.zoom = zoom", zoom)

    def offsets():
        return page.evaluate("""() => {
            const box = document.querySelector('#queue .overflow-auto');
            return [scrollX, scrollY, box.scrollLeft, box.scrollTop];
        }""")

    tick()
    item = page.locator("#queue tbody tr").filter(has_text="pkg-48")
    focused = item.locator(control)

    def assert_visible():
        bounds = focused.evaluate("""el => {
            const r = el.getBoundingClientRect();
            const box = el.closest('.overflow-auto').getBoundingClientRect();
            return [r.left - Math.max(box.left, 0), r.top - Math.max(box.top, 0),
                    Math.min(box.right, innerWidth) - r.right,
                    Math.min(box.bottom, innerHeight) - r.bottom];
        }""")
        assert focused.evaluate("el => el === document.activeElement")
        assert min(bounds) >= -1, (width, zoom, control, bounds)

    focused.evaluate("""el => {
        el.focus();
        el.scrollIntoView({block: 'center', inline: 'nearest', behavior: 'instant'});
    }""")
    assert_visible()
    before = offsets()
    rows[-1]["state"] = "done"
    tick()
    assert offsets() == before
    moving = rows.pop(48)
    moving["updated_at"] = str(page.evaluate("Math.floor(Date.now()/1000)"))
    rows.insert(0, moving)
    tick()
    assert item.evaluate("tr => tr.sectionRowIndex") == 0
    assert_visible()
    if control == "summary":
        assert offsets()[2] > 0
        focused.evaluate("el => el.closest('.overflow-auto').scrollLeft = 0")
        assert focused.evaluate("""el => el.getBoundingClientRect().left >=
            el.closest('.overflow-auto').getBoundingClientRect().right""")
        away = offsets()
        rows.insert(30, rows.pop(0))
        tick()
        assert item.evaluate("tr => tr.sectionRowIndex") == 30
        assert offsets() == away
        rows.insert(0, rows.pop(30))
        tick()
        focused.evaluate("""el => el.scrollIntoView({
            block: 'center', inline: 'nearest', behavior: 'instant'
        })""")
        assert_visible()
    page.evaluate("window.scrollTo({top: 0, behavior: 'instant'})")
    away = offsets()
    rows.append(rows.pop(0))
    tick()
    assert item.evaluate("tr => tr.sectionRowIndex") == 59
    assert focused.evaluate("el => el === document.activeElement")
    assert offsets() == away
    page.close()


def check_tabs(browser, fixtures):
    for tab in (
        "needs-you",
        "needs-you-warning",
        "queue",
        "filtered",
        "cycle",
        "budget",
        "held",
        "escalated",
        "in-progress",
        "parked",
        "orphaned",
    ):
        query = (
            "tab=queue&progress=1"
            if tab == "filtered"
            else "tab=needs-you"
            if tab == "needs-you-warning"
            else f"tab={tab}"
        )
        page = browser.new_page()
        page.clock.install(time="2026-12-16T12:00:00Z")
        page.clock.pause_at("2026-12-16T12:00:10Z")
        data = json.loads((fixtures / "start.json").read_text())
        now = page.evaluate("Math.floor(Date.now()/1000)")
        for row in data["rows"]:
            row["updated_at"] = (
                str(now + 10 - 30 * 86400) if row["handle"] == "grad-pkg" else "badTZ"
            )

        advance, _ = load(
            page, fixtures / f"{tab}.html", "?" + query, lambda data=data: data
        )
        selected = {
            "filtered": "queue",
            "held": "queue",
            "escalated": "queue",
            "in-progress": "queue",
            "parked": "queue",
            "orphaned": "queue",
            "budget": "activity",
            "cycle": "system",
            "needs-you-warning": "needs-you",
        }.get(tab, tab)
        # The operator-warnings banner is its own section
        # without an id; scope to tab sections so its
        # presence cannot trip strict-mode locators.
        if tab == "needs-you-warning":
            assert page.locator(
                'main > section[aria-label="Operator warnings"]'
            ).count() == 1
        assert page.locator(f"main > section#{selected}").count() == 1
        assert page.locator("main > section[id]").get_attribute("id") == selected
        before = page.locator("main > p").all_text_contents()
        assert before
        body_text = page.locator("body").inner_text()
        assert "page-load snapshot" not in body_text, tab
        assert "store-read" not in body_text, tab
        if tab in ("queue", "cycle"):
            assert (
                page.locator("#refresh-status").get_attribute("aria-live") == "polite"
            )
        else:
            assert not page.locator("#refresh-status").count()
        if tab == "cycle":
            for hook in ("cycle-state", "poll-state"):
                assert page.locator(f'[id="{hook}"]').count() == 1
            poll = page.locator("#system #poll-state > p")
            assert poll.count() == 1
            assert "Last poll: 17 items from 1 forge" in poll.inner_text()
            dispatch = page.locator("#system #poll-state ~ *")
            original = dispatch.all_text_contents()
            assert len(original) >= 2 and "Last cycle dispatch" in original[0]
            page.evaluate("""window.cycleNodes = Array.from(
                document.querySelectorAll('#system #poll-state, #poll-state ~ *'))""")
        if query == "tab=queue":
            item = page.locator("tbody tr").filter(has_text="grad-pkg")
            version = item.locator("code").inner_text()
            item.locator("summary").press("Enter")
        for tick in range(2):
            advance(live=tab in ("queue", "cycle"))
            assert page.locator("main > p").all_text_contents() == before
            if tab not in ("queue", "cycle"):
                continue
            if query == "tab=cycle":
                expected = (
                    "Cycle in progress" if tick == 0 else "No cycle completed yet"
                )
                assert expected in page.locator("#cycle-state").inner_text()
                assert poll.count() == 1
                assert "Last poll: 17 items from 1 forge" in poll.inner_text()
                assert page.evaluate("cycleNodes.every(node => node.isConnected)")
                assert dispatch.all_text_contents() == original
                assert "Retrying" not in page.locator("#refresh-status").inner_text()
                data.update(json.loads((fixtures / "decision.json").read_text()))
                continue
            item = page.locator("tbody tr").filter(has_text="grad-pkg")
            assert item.locator("td").count() == 5
            assert item.locator("[data-disclosure=queue-details]").count() == 1
            assert item.locator("code").inner_text() == version
            assert item.locator("details").evaluate("el => el.open")
            assert item.locator("summary").evaluate(
                "el => el === document.activeElement"
            )
            assert "grad-pkg" in item.locator("summary").get_attribute("aria-label")
            age = "29d ago" if tick == 0 else "2026-11-16"
            assert item.locator("summary").inner_text() == age
            assert item.locator("summary").get_attribute("aria-label").startswith(age)
            unknown = page.locator("tbody tr").filter(has_text="esc-pkg")
            assert unknown.locator("summary").inner_text() == "Unknown"
            assert unknown.locator("time").get_attribute("datetime") is None
            assert unknown.locator("time").text_content() == "badTZ"
            assert item.locator("time").get_attribute("datetime").endswith("Z")
            data["rows"].reverse()
        if tab == "cycle":
            # A successful refresh, then failed and skipped polls:
            # the retained counters stay, labelled with the
            # success's own time. Absent last_success renders the
            # outcome alone, and a later success restores counters.
            retained = json.loads(json.dumps(data["poll"]))
            assert retained["latest"]["outcome"] == "succeeded"
            assert "Last poll: 17 items from 1 forge" in poll.inner_text()
            for outcome, reason in (
                ("failed", "forge poll failed"),
                ("skipped", "kill switch on"),
                # No reason: the client fallback matches the
                # server-rendered line.
                ("failed", None),
                ("skipped", None),
            ):
                data["poll"] = {
                    "latest": {
                        "outcome": outcome,
                        "at": retained["last_success"]["at"] + 900,
                        "reason": reason,
                    },
                    "last_success": retained["last_success"],
                }
                advance()
                text = poll.inner_text()
                assert f"Latest poll {outcome}" in text, text
                fallback = "forge poll failed" if outcome == "failed" else "skipped"
                assert (reason or fallback) in text, text
                assert "Last successful poll at" in text, text
                assert "17 items from 1 forge" in text, text
                assert "Retrying" not in page.locator("#refresh-status").inner_text()
            data["poll"] = {
                "latest": {
                    "outcome": "failed",
                    "at": retained["last_success"]["at"] + 1800,
                    "reason": "forge poll failed",
                },
                "last_success": None,
            }
            advance()
            text = poll.inner_text()
            assert "Latest poll failed" in text, text
            assert "No successful poll recorded yet." in text, text
            assert "17 items" not in text, text
            data["poll"] = retained
            advance()
            assert "Last poll: 17 items from 1 forge" in poll.inner_text()
        page.close()


def check_prepared_form(browser, fixtures):
    # Approval body round-trip: untouched omits the preview
    # (original posts), cleared sends "" for validation to
    # reject, edited sends the edit.
    page = browser.new_page(viewport={"width": 1280, "height": 720})
    payloads = []

    def respond(route):
        request = route.request
        if request.resource_type == "document":
            route.fulfill(path=fixtures / "prepared.html")
        elif request.url.endswith("/api/prepared-action"):
            payloads.append(request.post_data_json)
            route.fulfill(status=400, json={"error": "prepared body must not be empty"})
        else:
            route.fulfill(status=204)

    page.route("**/*", respond)
    for body, expected in [
        ("", ""),
        (None, None),
        ("edited body", "edited body"),
    ]:
        page.goto("http://fixture/item?kind=review&ref=obs:1")
        form = page.locator("form[data-prepared]").first
        textarea = form.locator("textarea[name=body]")
        # The e shortcut focuses the prepared-body editor.
        page.keyboard.press("e")
        expect(textarea).to_be_focused()
        if body is not None:
            textarea.fill(body)
        # Wait for the prepared-action POST itself: the UI
        # sets "Recording..." before fetch, so result text
        # alone can appear before the route handler records
        # the payload.
        with page.expect_response(
            lambda response: response.url.endswith("/api/prepared-action")
        ):
            form.locator("button[type=submit]").click()
        page.wait_for_function(
            "() => document.querySelector('form[data-prepared] [data-result]')"
            ".textContent.length > 0"
        )
        payload = payloads[-1]
        assert payload["action"] == "approve", payload
        if expected is None:
            assert "body" not in payload, payload
        else:
            assert payload.get("body") == expected, payload
    page.close()


if __name__ == "__main__":
    if not __debug__:
        sys.exit("Dashboard checks require Python assertions; disable optimization")
    if len(sys.argv) != 2 or not (fixtures := Path(sys.argv[1])).is_dir():
        sys.exit("Usage: dashboard_browser.py FIXTURE_DIRECTORY")
    if preview := os.getenv("FC_PREVIEW"):
        for fixture in fixtures.iterdir():
            if fixture.suffix in (".html", ".json", ".query"):
                shutil.copyfile(fixture, Path(preview) / fixture.name)

    with sync_playwright() as playwright:
        chromium = playwright.chromium.launch()
        for case in ("encoded", "reordered", "explicit", "duplicate"):
            for label in ("Previous", "Next"):
                check_pager(chromium, fixtures, case, label)
        check(chromium, fixtures)
        for width in (375, 1280):
            check_update_form(chromium, fixtures, width)
        check_tabs(chromium, fixtures)
        check_prepared_form(chromium, fixtures)
        check_reorder(chromium, fixtures, 1280, 1, "a")
        check_reorder(chromium, fixtures, 360, 1, "summary")
        check_reorder(chromium, fixtures, 720, 2, "summary")
        chromium.close()
