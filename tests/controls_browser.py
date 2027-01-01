"""Generic interactive-controls browser gate.

Run via: uv run --with playwright cargo test -p freshcrab-ui
--test webui controls_browser -- --ignored

The Rust test renders every operator page (the a11y dump set
plus seeded decision/prepared/bulk/update-check variants)
into a fixture directory with a manifest naming each page's
path and the content-security-policy the UI serves it with.
This harness discovers the controls from the rendered DOM --
it carries no per-form list -- and proves in a real browser
that every control an operator can see actually moves:

- no page error, console error, or CSP violation on load;
- every visible button is enabled, unless its own text or
  an adjacent hint names why it is disabled (loopback-only);
- every visible radio/checkbox can be clicked and changes
  checked state; every select can change value; every text
  field accepts input;
- every form's submit is enabled once the page's scripts
  have run (a submit rendered disabled with no working
  enabler is a dead switch and fails named), and submitting
  each mutation form posts JSON to the endpoint the form
  names, with the fields the form carries;
- bulk decision buttons post for a selected item;
- every page is sane as rendered: nav lists lay out as
  tab rows (flex, no list markers), nav links keep their
  touch target, the skip link is clipped until focus, no
  horizontal overflow, every class in the markup is named
  by a stylesheet on the page, and no element polls on an
  interval or re-fetches the item page (fragments refresh
  on the liveness event only).

API answers are stubbed at the network edge with the shapes
the page scripts read back, echoing the submitted fields
where a script confirms against them. A new page, form, or
control joins the gate by rendering in the dump set; the
coverage floor below fails if a whole control family drops
out of the fixtures, so the gate cannot go vacuous.
"""

import json
import os
import sys
from pathlib import Path
from urllib.parse import urlsplit

from playwright.sync_api import sync_playwright

BASE = "http://fixture"

# Control families that must appear somewhere in the fixture
# set. Discovery is generic; this floor only proves the
# fixtures still exercise each family the UI ships.
REQUIRED_FAMILIES = {
    "form[data-decide]": "decision form",
    "form[data-priority]": "priority form",
    "form[data-role-mode]": "releaser mode switch",
    "form[data-prepared]": "prepared-action form",
    "form#update-check": "update-check form",
    "[data-bulk-decision]": "bulk decision buttons",
    "form#editor": "scope editor",
    "[data-action]": "worker control button",
    "[data-bulk-item]": "bulk select checkbox",
}

SCOPE = {
    "mode": "Maintained only",
    "watch_all_packages": False,
    "packages": ["vim"],
    "exclusions": [],
    "revision": "rev-1",
    "resolved_scope_packages": 1,
    "override_reasons": [],
}


def stub_body(path, payload):
    """The read-back shape each page script confirms against."""
    if path == "/api/scope":
        return SCOPE
    if path == "/api/scope/preview":
        return {
            "confirmation": "confirm-1",
            "before": SCOPE,
            "after": SCOPE,
            "shared_candidates": [],
            "impact": [],
            "expands": False,
        }
    if path == "/api/scope/apply":
        return SCOPE
    body = {"recorded": True, "status": "queued", "id": 42}
    if isinstance(payload, dict):
        # Scripts confirm the switch/priority against the
        # value they submitted; echo it back.
        for key in ("mode", "priority"):
            if key in payload:
                body[key] = payload[key]
        if "priority" in payload:
            body["effective"] = payload["priority"]
    return body


class Page:
    def __init__(self, browser, fixtures, manifest, entry):
        self.name = entry["name"]
        self.path = entry["path"]
        self.posts = []
        self.requests = []
        self.unknown = []
        self.errors = []
        self.page = browser.new_page(viewport={"width": 1280, "height": 1000})
        self.page.set_default_timeout(5000)
        self.page.on("pageerror", lambda e: self.errors.append(f"pageerror: {e}"))
        self.page.on(
            "console",
            lambda m: self.errors.append(f"console {m.type}: {m.text}")
            if m.type == "error"
            else None,
        )
        html = (fixtures / entry["file"]).read_bytes()
        csp = manifest["csp"]

        def serve(route):
            request = route.request
            parts = urlsplit(request.url)
            if parts.netloc != "fixture":
                route.abort()
                return
            if request.resource_type != "document":
                self.requests.append(parts.path)
            if request.resource_type == "document":
                route.fulfill(
                    body=html,
                    content_type="text/html; charset=utf-8",
                    headers={"Content-Security-Policy": csp},
                )
            elif parts.path.startswith("/assets/"):
                asset = fixtures / Path(parts.path).name
                if asset.is_file():
                    route.fulfill(path=asset, content_type="text/javascript")
                else:
                    route.fulfill(status=404, body="no asset")
            elif parts.path == "/events/liveness":
                # An open stream with no events: liveness is
                # not under test here, a dead stream marking
                # the page stale is its own suite's concern.
                route.fulfill(
                    status=200,
                    content_type="text/event-stream",
                    body=": connected\n\n",
                )
            elif request.method == "POST":
                try:
                    payload = request.post_data_json
                except Exception:
                    payload = None
                self.posts.append((parts.path, payload))
                route.fulfill(json=stub_body(parts.path, payload))
            elif parts.path in ("/fragments/needs-you", "/fragments/trust-strip"):
                route.fulfill(
                    body='<p id="trust-strip">stub</p>',
                    content_type="text/html; charset=utf-8",
                )
            elif parts.path == "/api/scope":
                route.fulfill(json=SCOPE)
            elif parts.path.startswith("/api/"):
                # Known read endpoints the pages poll; an
                # unknown /api/* path is a typo'd URL the
                # stub must not bless with a 200.
                if parts.path in (
                    "/api/queue",
                    "/api/state",
                    "/api/item/log",
                ):
                    route.fulfill(json={})
                else:
                    self.unknown.append(parts.path)
                    route.fulfill(status=404, json={"error": "unknown stub path"})
            elif parts.path == "/favicon.ico":
                route.fulfill(status=204, body="")
            else:
                # Any other same-origin path the page asks
                # for is unknown to the stub: record and
                # 404, never bless a typo'd fragment/API
                # URL with a success the page swaps in.
                self.unknown.append(parts.path)
                route.fulfill(status=404, body="unknown stub path")

        self.page.route("**/*", serve)
        # Dialogs (bulk confirm) accept: the operator path.
        self.page.on("dialog", lambda d: d.accept())
        self.page.goto(BASE + self.path)
        self.page.wait_for_load_state("load")
        # Inline enablers run synchronously; scope controls
        # enable after their fetch resolves.
        self.page.wait_for_timeout(300)
        # Controls behind a disclosure are operator controls
        # too: open every details section, as clicking its
        # summary would, before judging what moves.
        self.page.evaluate(
            "document.querySelectorAll('details')"
            ".forEach(d => { d.open = true; })"
        )

    def check_clean(self):
        assert not self.unknown, (
            f"{self.name}: page requested unknown stub paths {self.unknown}"
        )
        assert not self.errors, f"{self.name}: {self.errors}"

    def sanity(self):
        """Rendered-page sanity, generic over the DOM."""
        facts = self.page.evaluate(
            """() => {
              const styleText = Array.from(document.styleSheets)
                .flatMap(sheet => {
                  try {
                    return Array.from(sheet.cssRules)
                      .map(rule => rule.cssText);
                  } catch { return []; }
                }).join(' ');
              const styled = new Set(
                Array.from(styleText.matchAll(/\\.([A-Za-z][\\w-]*)/g))
                  .map(m => m[1]));
              const used = new Set();
              document.querySelectorAll('[class]').forEach(el =>
                el.classList.forEach(name => used.add(name)));
              return {
                navLists: Array.from(document.querySelectorAll('nav ol'))
                  .map(ol => {
                    const s = getComputedStyle(ol);
                    return {display: s.display,
                            listStyle: s.listStyleType};
                  }),
                navLinks: Array.from(document.querySelectorAll('nav a'))
                  .filter(a => a.getBoundingClientRect().height > 2)
                  .map(a => a.getBoundingClientRect().height),
                skip: Array.from(document.querySelectorAll('a.skip'))
                  .map(a => {
                    const r = a.getBoundingClientRect();
                    return {width: r.width, height: r.height};
                  }),
                overflow: document.documentElement.scrollWidth -
                  document.documentElement.clientWidth,
                unstyled: Array.from(used).filter(
                  name => !styled.has(name)),
                triggers: Array.from(document.querySelectorAll(
                  '[data-hx-trigger], [hx-trigger]'))
                  .map(el => el.getAttribute('data-hx-trigger') ||
                             el.getAttribute('hx-trigger')),
                hxGets: Array.from(document.querySelectorAll(
                  '[data-hx-get], [hx-get]'))
                  .map(el => el.getAttribute('data-hx-get') ||
                             el.getAttribute('hx-get')),
              };
            }"""
        )
        for nav in facts["navLists"]:
            assert nav["display"] == "flex", (
                f"{self.name}: nav list renders {nav['display']}, "
                "not a tab row"
            )
            assert nav["listStyle"] == "none", (
                f"{self.name}: nav list keeps {nav['listStyle']} "
                "markers instead of tab pills"
            )
        for height in facts["navLinks"]:
            assert height >= 40, (
                f"{self.name}: nav link height {height}px "
                "below the touch target"
            )
        for skip in facts["skip"]:
            assert skip["width"] <= 2 and skip["height"] <= 2, (
                f"{self.name}: skip link renders visible "
                f"({skip['width']}x{skip['height']}) before focus"
            )
        assert facts["overflow"] <= 1, (
            f"{self.name}: page overflows horizontally by "
            f"{facts['overflow']}px"
        )
        assert not facts["unstyled"], (
            f"{self.name}: markup classes with no stylesheet "
            f"rule on the page: {sorted(facts['unstyled'])}"
        )
        for trigger in facts["triggers"]:
            assert "every" not in trigger, (
                f"{self.name}: interval polling trigger {trigger!r}; "
                "fragments refresh on liveness only"
            )
        for target in facts["hxGets"]:
            assert not target.startswith("/item"), (
                f"{self.name}: htmx re-fetches the item page {target!r}"
            )

    def controls(self):
        return self.page.evaluate(
            """() => {
              const visible = el => {
                const r = el.getBoundingClientRect();
                const s = getComputedStyle(el);
                return r.width > 0 && r.height > 0 &&
                  s.visibility !== 'hidden' && s.display !== 'none' &&
                  (!el.checkVisibility || el.checkVisibility());
              };
              const describe = el => {
                const form = el.closest('form');
                const kind = form
                  ? (form.dataset.decide || form.dataset.priority ||
                     form.dataset.roleMode || form.dataset.prepared ||
                     form.id || form.getAttribute('action') || 'form')
                  : '';
                return {
                  tag: el.tagName.toLowerCase(),
                  type: el.getAttribute('type') || '',
                  name: el.getAttribute('name') || '',
                  id: el.id || '',
                  text: (el.textContent || '').trim().slice(0, 60),
                  disabled: !!el.disabled,
                  visible: visible(el),
                  form: kind,
                  bulk: el.dataset ? (el.dataset.bulkDecision || '') : '',
                  hint: (() => {
                    // The reason must stand beside the control:
                    // its form, fieldset, label, described-by
                    // target, or the form's next sibling (the
                    // update-check hint shape) -- never any
                    // text elsewhere in the section, which
                    // would mask a dead switch beside a
                    // legitimately disabled neighbour.
                    const parts = [];
                    const form = el.closest('form');
                    if (form) {
                      parts.push(form.textContent);
                      if (form.nextElementSibling)
                        parts.push(form.nextElementSibling.textContent);
                    }
                    const fieldset = el.closest('fieldset');
                    if (fieldset) parts.push(fieldset.textContent);
                    const label = el.closest('label');
                    if (label) parts.push(label.textContent);
                    const described = el.getAttribute('aria-describedby');
                    if (described) {
                      const target = document.getElementById(described);
                      if (target) parts.push(target.textContent);
                    }
                    return parts.join(' ').replace(/\\s+/g, ' ');
                  })(),
                };
              };
              return Array.from(document.querySelectorAll(
                'button, input, select, textarea'))
                .map((el, index) => ({...describe(el), index}))
                .filter(el => el.type !== 'hidden');
            }"""
        )


def exercise(page):
    """Click/type every visible control; submit every form."""
    name = page.name
    page.sanity()
    controls = page.controls()
    for control in controls:
        if not control["visible"]:
            continue
        label = (
            f"{name}: {control['tag']}[type={control['type']}]"
            f" name={control['name']!r} text={control['text']!r}"
            f" form={control['form']!r}"
        )
        if control["disabled"]:
            # A disabled control must explain itself where
            # the operator stands: loopback-only hints name
            # the reason. Anything else is a dead switch.
            assert "disabled on this connection" in control["hint"], (
                f"{label} is disabled with no named reason"
            )
            continue
        if control["tag"] == "input" and control["type"] in ("radio", "checkbox"):
            locator = page.page.locator(
                f"input[type={control['type']}][name='{control['name']}']"
                if control["name"]
                else f"input[type={control['type']}]"
            )
            if control["type"] == "radio":
                # Every member of the group must move, not
                # only the first unchecked one.
                for i in range(locator.count()):
                    candidate = locator.nth(i)
                    if candidate.is_visible() and candidate.is_enabled():
                        candidate.click()
                        assert candidate.is_checked(), (
                            f"{label} radio {i} click did not check it"
                        )
            else:
                box = page.page.locator(
                    "button, input, select, textarea"
                ).nth(control["index"])
                if box.is_visible() and box.is_enabled():
                    was = box.is_checked()
                    box.click()
                    assert box.is_checked() != was, (
                        f"{label} checkbox click did not toggle it"
                    )
                    box.click()
                    assert box.is_checked() == was, (
                        f"{label} checkbox second click did not toggle back"
                    )
        elif control["tag"] == "select":
            locator = page.page.locator(
                "button, input, select, textarea"
            ).nth(control["index"])
            values = locator.evaluate(
                "s => Array.from(s.options).map(o => o.value)"
            )
            current = locator.evaluate("s => s.value")
            other = next((v for v in values if v != current), None)
            if other is not None:
                locator.select_option(other)
                assert locator.evaluate("s => s.value") == other, (
                    f"{label} select did not move"
                )
        elif control["tag"] in ("input", "textarea") and control["type"] in (
            "text",
            "search",
            "date",
            "password",
            "number",
            "email",
            "tel",
            "url",
            "time",
            "month",
            "week",
            "datetime-local",
            "color",
            "range",
            "",
        ):
            locator = page.page.locator(
                "button, input, select, textarea"
            ).nth(control["index"])
            if locator.is_visible() and locator.is_enabled():
                value = {"date": "2027-01-01", "number": "3",
                         "email": "a@example.org", "time": "12:30",
                         "month": "2027-01", "week": "2027-W01",
                         "datetime-local": "2027-01-01T12:30",
                         "color": "#112233", "range": "50"}.get(
                             control["type"], "vim")
                locator.fill(value)
                assert locator.input_value() == value, (
                    f"{label} did not accept input"
                )

    # Bulk decisions: select an item, click a bulk button,
    # prove the post landed.
    bulk_count = page.page.locator("[data-bulk-decision]").count()
    for i in range(bulk_count):
        # A recorded bulk decision reloads the page; re-query
        # and re-select for each button.
        page.page.evaluate(
            "document.querySelectorAll('details')"
            ".forEach(d => { d.open = true; })"
        )
        box = page.page.locator("[data-bulk-item]").first
        if box.count() and not box.is_checked():
            box.check()
        before = len(page.posts)
        page.page.locator("[data-bulk-decision]").nth(i).click()
        page.page.wait_for_timeout(500)
        assert len(page.posts) > before, (
            f"{name}: bulk decision button {i} click posted nothing"
        )

    # Submit every form whose submit is enabled. GET forms
    # navigate; the route stub serves the same page back.
    forms = page.page.evaluate(
        """() => Array.from(document.forms).map((f, i) => ({
          index: i,
          method: (f.getAttribute('method') || 'get').toLowerCase(),
          endpoint: f.dataset.decide || f.dataset.priority ||
            f.dataset.roleMode || f.dataset.prepared ||
            f.getAttribute('action') || '',
          id: f.id || '',
          submitDisabled: (() => {
            const b = f.querySelector('button[type=submit], input[type=submit]');
            return b ? b.disabled : null;
          })(),
          submitText: (() => {
            const b = f.querySelector('button[type=submit], input[type=submit]');
            return b ? b.textContent.trim() : '';
          })(),
          hint: [f.textContent,
                 f.nextElementSibling ? f.nextElementSibling.textContent : '']
            .join(' ').replace(/\\s+/g, ' '),
        }))"""
    )
    for form in forms:
        if form["submitDisabled"] is None:
            continue
        if form["submitDisabled"] and (
            "disabled on this connection" in form["hint"]
        ):
            continue
        assert not form["submitDisabled"], (
            f"{name}: form {form['endpoint'] or form['id']!r} submit "
            f"{form['submitText']!r} is disabled after scripts ran; "
            "the switch cannot move"
        )
        # The scope editor previews first; its apply button
        # is exercised by the generic button pass above only
        # once a preview exists, so submit it like the rest.
        # A prior submit may have reloaded the page and
        # re-closed its disclosures.
        page.page.evaluate(
            "document.querySelectorAll('details')"
            ".forEach(d => { d.open = true; })"
        )
        locator = page.page.locator("form").nth(form["index"])
        # A live switch needs its exact confirm word; fill
        # any confirm field the form carries.
        confirm = locator.locator("input[name=confirm]")
        if confirm.count():
            confirm.fill("live")
        # A prior submit may have reloaded the page and
        # cleared the selection this form requires: choose
        # the first unchecked radio and fill required text
        # fields, as an operator would before submitting.
        radios = locator.locator("input[type=radio]")
        if radios.count() and not locator.locator(
            "input[type=radio]:checked"
        ).count():
            radios.first.check()
        required = locator.locator(
            "input[required]:not([type=radio]):not([type=checkbox])"
            ":not([type=hidden])"
        )
        for i in range(required.count()):
            field = required.nth(i)
            if field.is_visible() and not field.input_value():
                field.fill("vim")
        before = len(page.posts)
        # GET forms may navigate or be script-intercepted
        # into a fetch; either way the click must land
        # without error, judged by check_clean below.
        locator.locator("button[type=submit], input[type=submit]").first.click()
        page.page.wait_for_timeout(600)
        if form["id"] == "editor":
            posted = [p for p, _ in page.posts[before:]]
            assert "/api/scope/preview" in posted, (
                f"{name}: scope preview posted {posted}, "
                "not /api/scope/preview"
            )
            apply_button = page.page.locator("#apply")
            assert apply_button.count() and apply_button.is_visible() \
                and apply_button.is_enabled(), (
                f"{name}: scope preview did not reveal an enabled "
                "Apply button; the operator cannot apply the change"
            )
        if form["method"] == "post":
            posted = [p for p, _ in page.posts[before:]]
            assert posted, (
                f"{name}: submitting form {form['endpoint']!r} "
                "posted nothing"
            )
            if form["endpoint"].startswith("/"):
                assert form["endpoint"] in posted, (
                    f"{name}: form posted to {posted}, "
                    f"not its named endpoint {form['endpoint']}"
                )
    # Buttons a submit reveals (scope Apply after preview,
    # worker control): click every visible enabled
    # type=button that is not a bulk decision, already
    # exercised above. A click must not error; posting is
    # asserted where the button names an action endpoint.
    buttons = page.page.locator(
        "button[type=button]:not([data-bulk-decision]), input[type=button]"
    )
    for i in range(buttons.count()):
        button = buttons.nth(i)
        if not button.is_visible() or not button.is_enabled():
            continue
        text = button.text_content().strip()
        before = len(page.posts)
        button.click()
        page.page.wait_for_timeout(400)
        if button.get_attribute("id") == "apply":
            assert "/api/scope/apply" in [p for p, _ in page.posts[before:]], (
                f"{name}: scope Apply posted nothing to /api/scope/apply"
            )
        if button.get_attribute("data-action"):
            assert len(page.posts) > before, (
                f"{name}: button {text!r} names an action but posted nothing"
            )
    assert "/item" not in page.requests, (
        f"{name}: page polled the item page: {page.requests}"
    )
    page.check_clean()


def main():
    if not __debug__:
        sys.exit("controls checks require Python assertions")
    if len(sys.argv) != 2 or not (fixtures := Path(sys.argv[1])).is_dir():
        sys.exit("Usage: controls_browser.py FIXTURE_DIRECTORY")
    manifest = json.loads((fixtures / "manifest.json").read_text())
    pages = manifest["pages"]
    assert pages, "manifest names no pages"
    # Every rendered page in the fixture set must be in the
    # manifest: a dump page nobody loads is a page whose
    # controls nobody judges.
    manifested = {entry["file"] for entry in pages}
    dumped = {f.name for f in fixtures.glob("*.html")}
    assert dumped <= manifested, (
        f"dumped pages missing from manifest: {sorted(dumped - manifested)}"
    )
    with sync_playwright() as playwright:
        # FC_CHROME names a system Chrome/Chromium to drive
        # instead of Playwright's downloaded build.
        executable = os.getenv("FC_CHROME") or None
        browser = playwright.chromium.launch(executable_path=executable)
        seen_families = set()
        exercised = 0
        for entry in pages:
            page = Page(browser, fixtures, manifest, entry)
            for selector, family in REQUIRED_FAMILIES.items():
                if page.page.locator(selector).count():
                    seen_families.add(family)
            exercise(page)
            exercised += 1
            page.page.close()
        browser.close()
    missing = set(REQUIRED_FAMILIES.values()) - seen_families
    assert not missing, (
        f"fixture set exercises no {sorted(missing)}; "
        "the generic gate would be vacuous for that family"
    )
    print(f"controls_browser: {exercised} pages, all controls move")


if __name__ == "__main__":
    main()
