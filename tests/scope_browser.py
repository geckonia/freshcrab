"""Run via uv run --with playwright cargo test --lib scope_browser -- --ignored."""

import re
import socket
import subprocess
import sys
from contextlib import ExitStack, contextmanager
from http.client import HTTPConnection
from urllib.parse import urlsplit

from playwright.sync_api import expect, sync_playwright


@contextmanager
def standalone_ui(daemon, check_audit):
    command = [
        "cargo",
        "run",
        "--quiet",
        "--locked",
        "-p",
        "freshcrab-ui",
        "--",
        "--bind",
        "127.0.0.1",
        "--port",
        "0",
        "--daemon-url",
        daemon,
    ]
    with subprocess.Popen(command, stderr=subprocess.PIPE, text=True) as ui:
        try:
            for line in ui.stderr:
                if line.startswith("freshcrab-ui: listening on "):
                    address = line.split()[3].rstrip(",")
                    yield f"http://{address}/scope"
                    break
                print(line, file=sys.stderr, end="")
            else:
                raise RuntimeError("freshcrab-ui exited before listening")
        finally:
            ui.terminate()
        if check_audit:
            audit = ui.stderr.read()
            assert "secret" not in audit
            assert re.findall(
                r"^freshcrab-ui: /api/scope/(\w+) from 127\.0\.0\.1:\d+: (400|413)$",
                audit,
                re.MULTILINE,
            ) == [
                (action, status)
                for action in ("preview", "apply")
                for status in ("400", "413", "400", "400", "400", "413", "400")
            ], audit


def check(browser, daemon, url, overrides_url, repository_url):
    desktop = browser.new_page(viewport={"width": 1280, "height": 900})
    mobile = browser.new_page(viewport={"width": 375, "height": 812})
    assert desktop.request.get(f"{daemon}/scope").status == 404
    headers = desktop.request.get(url).headers
    assert headers["x-frame-options"] == "DENY"
    csp = headers["content-security-policy"]
    assert "frame-ancestors 'none'" in csp, csp
    assert "default-src 'none'" in csp, csp
    assert "unsafe-inline" not in csp and "unsafe-eval" not in csp, csp
    api = url.removesuffix("/scope") + "/api/scope"
    revision = desktop.request.get(api).json()["revision"]
    for action in ["preview", "apply"]:
        rejected = desktop.request.post(
            f"{api}/{action}?opaque=secret",
            headers={"Origin": "http://secret.invalid"},
            data={"revision": revision, "edit": {"remove_package": "foo"}},
        )
        assert rejected.status == 400
        client = HTTPConnection(urlsplit(url).netloc, timeout=5)
        client.request(
            "POST",
            f"/api/scope/{action}?opaque=secret",
            headers={
                "Content-Length": "65537",
                "Content-Type": "application/json",
            },
        )
        assert client.getresponse().status == 413
        client.close()
        client = HTTPConnection(urlsplit(url).netloc, timeout=5)
        client.request(
            "POST",
            f"/api/scope/{action}?opaque=secret",
            body=b"secret",
            headers={"Content-Length": "7", "Content-Type": "application/json"},
        )
        client.sock.shutdown(socket.SHUT_WR)
        assert client.getresponse().status == 400
        client.close()
        line = f"POST /api/scope/{action}?opaque=secret HTTP/1.1\r\n".encode()
        for headers, status in [
            (b"X-Partial: secret", 400),
            (b"X-Bad: secret\xff\r\n\r\n", 400),
            (b"X-Pad: secret" + b"a" * 65536 + b"\r\n\r\n", 413),
            (
                b"Sec-Fetch-Site: same-origin\r\nsec-fetch-site: same-origin\r\n\r\n",
                400,
            ),
        ]:
            with socket.create_connection(
                (urlsplit(url).hostname, urlsplit(url).port), timeout=5
            ) as conn:
                conn.sendall(line + headers)
                conn.shutdown(socket.SHUT_WR)
                with conn.makefile("rb") as response:
                    assert response.readline().startswith(
                        f"HTTP/1.1 {status} ".encode()
                    )
    assert desktop.request.get(api).json()["revision"] == revision
    errors = []
    for page in (desktop, mobile):
        page.on("pageerror", errors.append)
        page.on("dialog", lambda dialog: dialog.accept())
        for alias, label in [
            ("alias-b", "Testing destination: alias-a"),
            ("alias-a", "Testing destination affected: alias-a"),
            ("bar", "Testing destination affected: alias-a"),
        ]:
            page.goto(repository_url)
            expect(page.locator("#mode")).to_have_text("Explicit list")
            page.get_by_label("Action").select_option("add_exclusion")
            page.get_by_label("Package Name").fill(alias)
            page.get_by_label("Package Name").press("Enter")
            expect(page.locator("#impact")).to_contain_text(label)
            page.locator("#sharedTitle").focus()
            page.keyboard.press("Enter")
            expect(page.locator("#sharedNames")).to_contain_text("shared-other")
            expect(page.locator("#impact")).to_contain_text("shared list")
            expect(page.locator("#impact")).to_contain_text(
                "Verdict destination affected: old-alias"
                if alias == "bar"
                else "Verdict destination: old-alias"
            )
            expect(page.locator("#impact")).to_contain_text(alias)
        with page.expect_response("**/api/scope") as response:
            page.goto(overrides_url)
        assert "secret" not in response.value.text()
        reasons = page.get_by_role(
            "region", name="Package override reasons (read-only)"
        )
        expect(reasons).to_contain_text('Skipped: Wait for <em>QA</em> & "release"')
        expect(reasons).to_contain_text("Maximum version: 2.0")
        expect(reasons).to_contain_text("Updates only with baz")
        expect(
            reasons.locator("em, input, button, select, textarea, [contenteditable]")
        ).to_have_count(0)
        # Unequal reason counts (foo: one, bar: three) must not
        # shift columns: every term starts in the term column
        # and every description in the description column.
        boxes = page.evaluate(
            """[...document.querySelectorAll('#reasons dt, #reasons dd')]
               .map(el => [el.tagName, el.textContent,
                           el.getBoundingClientRect().x])"""
        )
        assert [tag for tag, _, _ in boxes] == [
            "DT", "DD", "DT", "DD", "DD", "DD",
        ], boxes
        term_x = boxes[0][2]
        description_x = boxes[1][2]
        assert description_x > term_x, boxes
        for tag, _, x in boxes:
            assert abs(x - (term_x if tag == "DT" else description_x)) < 1, boxes
        assert "secret" not in page.content()
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
        # An unbroken package name wraps inside a bounded
        # term column instead of pushing the description
        # out of the viewport, and the generic input
        # padding does not shrink the 20px checkbox.
        geometry = page.evaluate(
            """() => {
              const dl = document.createElement("dl");
              dl.innerHTML =
                "<dt>" + "x".repeat(80) + "</dt>" +
                "<dd>" + "y".repeat(80) + "</dd>";
              document.querySelector("#overrides").append(dl);
              const term = dl.querySelector("dt").getBoundingClientRect();
              const desc = dl.querySelector("dd").getBoundingClientRect();
              const result = {
                termRight: term.right,
                descLeft: desc.left,
                descRight: desc.right,
                innerWidth,
                scrollWidth: document.documentElement.scrollWidth,
                padding: getComputedStyle(
                  document.querySelector("#expand")
                ).padding,
              };
              dl.remove();
              return result;
            }"""
        )
        assert geometry["descLeft"] >= geometry["termRight"] - 1, geometry
        assert geometry["descRight"] <= geometry["innerWidth"] + 1, geometry
        assert geometry["scrollWidth"] <= geometry["innerWidth"], geometry
        assert geometry["padding"] == "0px", geometry
        page.goto(url.removesuffix("scope"))
        page.get_by_role("link", name="Updater Scope").click()
        expect(page.locator("#mode")).to_have_text("Explicit list")
        expect(page.locator("#apply")).to_be_hidden()
        # Loaded means not busy, and the theme-color metas
        # agree with the sheet's --bg tokens.
        assert page.locator("#controls").get_attribute("aria-busy") is None
        assert page.locator("#apply").get_attribute("aria-busy") is None
        colours = page.evaluate(
            """[...document.querySelectorAll('meta[name=theme-color]')]
               .map(meta => [meta.media, meta.content])"""
        )
        assert colours == [
            ["(prefers-color-scheme: light)", "#f7f8f7"],
            ["(prefers-color-scheme: dark)", "#141816"],
        ], colours
        assert (
            page.evaluate(
                "getComputedStyle(document.documentElement)"
                ".getPropertyValue('--bg').trim()"
            )
            == "#f7f8f7"
        )
        expect(reasons).to_contain_text("No package overrides.")
        assert "secret" not in page.content()
        page.get_by_label("Action").select_option("remove_package")
        page.get_by_label("Package Name").fill("foo")
        page.get_by_role("button", name="Preview Change").click()
        expect(page.locator("#transition")).to_have_text("Explicit list → All Factory")
        expect(page.locator("#impact")).to_contain_text("bar · pending")
        expect(page.locator("#impact")).to_contain_text("bar · Factory forward")
        expect(page.locator("#impact")).to_contain_text(
            "Destination scope: Explicit list → All Factory"
        )
        expect(page.locator("#impact")).to_contain_text(
            "Possible Factory destinations: foo → cached"
        )
        expect(page.locator("#impact")).to_contain_text(
            "Other non-excluded destinations may qualify."
        )
        assert "secret" not in page.content()
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
        page.get_by_role("button", name="Apply Change").click()
        expect(page.get_by_role("checkbox")).to_be_focused()
        expect(page.locator("#mode")).to_have_text("Explicit list")
        page.get_by_role("checkbox").check()

    desktop.locator("#apply").click()
    expect(desktop.locator("#mode")).to_have_text("All Factory")
    with mobile.expect_response("**/api/scope/apply") as conflict:
        mobile.locator("#apply").click()
    assert conflict.value.status == 409
    expect(mobile.locator("#preview")).to_be_hidden()
    expect(mobile.locator("#apply")).to_be_hidden()
    assert mobile.evaluate("confirmation === null")
    mobile.reload()
    expect(mobile.locator("#mode")).to_have_text("All Factory")
    mobile.get_by_label("Action").select_option("add_exclusion")
    mobile.get_by_label("Package Name").fill("foo")
    mobile.get_by_label("Package Name").press("Enter")
    expect(mobile.locator("#impact")).to_contain_text(
        "Possible Factory destinations: cached, foo → cached"
    )
    mobile.get_by_label("Package Name").fill("cached")
    expect(mobile.locator("#apply")).to_be_hidden()
    expect(mobile.get_by_role("button", name="Apply Change")).to_have_count(0)
    assert mobile.evaluate("confirmation === null")
    mobile.keyboard.press("Tab")
    expect(mobile.locator("#apply")).not_to_be_focused()
    mobile.get_by_label("Package Name").press("Enter")
    expect(mobile.locator("#impact")).to_contain_text("cached → unresolved")
    expect(mobile.locator("#impact")).not_to_contain_text("out of scope")
    mobile.reload()
    expect(mobile.locator("#mode")).to_have_text("All Factory")
    mobile.get_by_label("Action").select_option("add_exclusion")
    mobile.get_by_label("Package Name").fill("bar")
    mobile.get_by_label("Package Name").press("Enter")
    forward = mobile.locator("#impact p").filter(has_text="Factory forward")
    expect(forward).to_contain_text("out of scope")
    expect(mobile.locator("#warning")).to_be_hidden()
    mobile.locator("#apply").click()
    expect(mobile.locator("#exclusions")).to_have_text("bar")
    desktop.reload()
    expect(desktop.locator("#exclusions")).to_have_text("bar")
    mobile.get_by_label("Action").select_option("disable")
    expect(mobile.locator("#package")).to_be_hidden()
    expect(mobile.locator("#package")).to_be_disabled()
    mobile.get_by_role("button", name="Preview Change").click()
    expect(mobile.locator("#transition")).to_have_text("All Factory → Maintained only")
    mobile.locator("#apply").click()
    expect(mobile.locator("#mode")).to_have_text("Maintained only")
    mobile.get_by_label("Action").select_option("enable")
    mobile.get_by_role("button", name="Preview Change").click()
    expect(mobile.locator("#transition")).to_have_text("Maintained only → All Factory")
    mobile.get_by_role("checkbox").check()
    mobile.locator("#apply").click()
    expect(mobile.locator("#mode")).to_have_text("All Factory")
    expect(mobile.locator("#package")).to_be_enabled()
    expect(mobile.locator("#package")).to_be_visible()
    assert not errors, errors


if __name__ == "__main__":
    with ExitStack() as stack:
        urls = [
            stack.enter_context(standalone_ui(api, i == 0))
            for i, api in enumerate(sys.argv[1:])
        ]
        with sync_playwright() as playwright, playwright.chromium.launch() as chromium:
            check(chromium, sys.argv[1], *urls)
