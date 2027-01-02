"""Generic interactive-controls browser gate.

Run via: uv run --with playwright cargo test -p freshcrab-ui
--test webui controls_browser -- --ignored

The Rust test renders every operator page (the a11y dump set
plus seeded decision/prepared/bulk/update-check, worker-log,
sign-in, sign-in-basic and session-logout variants)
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
  each mutation form posts to the endpoint the form
  names, with the fields the form carries (JSON for the
  script-intercepted forms, urlencoded for the native
  sign-in and logout posts);
- bulk decision buttons post for a selected item;
- every page is sane as rendered: exactly one data-URI
  favicon link (so no page 404s /favicon.ico), exactly one
  skip link carrying the class the sheet clips until focus
  and pointing at the page's main landmark, nav lists lay
  out as tab rows (flex, no list markers), nav links keep
  their touch target, no horizontal overflow, every class
  in the markup is named by a stylesheet on the page, and
  no element polls on an interval or re-fetches the item
  page (fragments refresh on the liveness event only);
- the worker-log Pause Updates button, revealed by its
  inline script, stops the /api/item/log polling and
  Resume restarts it;
- controls a submit reveals (the scope expansion
  confirmation) are exercised too, not only the controls
  visible on load.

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
from urllib.parse import parse_qs, urlsplit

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
    "#worker-log button": "worker-log pause button",
    "form[action='/login']": "sign-in form",
    "form[action='/login/basic']": "sign-in-basic form",
    "form[action='/logout']": "session logout form",
}

# The confirmation the scope-preview stub answers with;
# the Apply payload must carry exactly this value back.
SCOPE_CONFIRMATION = "confirm-1"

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
            "confirmation": SCOPE_CONFIRMATION,
            "before": SCOPE,
            "after": SCOPE,
            "shared_candidates": [],
            "impact": [],
            # Expanding, so the preview reveals the expansion
            # confirmation checkbox the operator must toggle
            # before Apply can post.
            "expands": True,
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


def expected_submission(snapshot):
    """The request body a form must post, from its DOM state.

    The mutation-form script serializes FormData as JSON,
    dropping empty fields except `instance` (an empty
    instance is a binding, not an omission) and dropping
    an unchanged prepared body (approval then posts the
    original exactly; an edited body, cleared included,
    is sent). The update-check script posts every field.
    A native form posts every field urlencoded, repeated
    names arriving as a list. The scope editor posts a
    revision-bound proposal instead of its raw fields.
    Revision and mode bindings are ordinary fields here:
    a form that posts to the right endpoint without its
    `decision_revision` or `expected_mode` fails named.
    """
    if snapshot["editor"] is not None:
        editor = snapshot["editor"]
        edit = (
            {"watch_all_packages": editor["operation"] == "enable"}
            if editor["packageDisabled"]
            else {editor["operation"]: editor["package"]}
        )
        return {"revision": editor["revision"], "edit": edit}
    entries = [tuple(entry) for entry in snapshot["entries"]]
    if snapshot["mutation"]:
        expected = {}
        for key, value in entries:
            if snapshot["prepared"] and key == "body":
                default = (snapshot["bodyDefault"] or "").replace(
                    "\r\n", "\n"
                )
                if value.replace("\r\n", "\n") != default:
                    expected[key] = value
            elif value or key == "instance":
                expected[key] = value
        return expected
    if snapshot["native"]:
        # The named submitter joins a native submission;
        # the script-intercepted forms serialize FormData
        # without it, so it is only expected here.
        if snapshot["submitter"] is not None:
            entries.append(tuple(snapshot["submitter"]))
        expected = {}
        for key, value in entries:
            if key in expected:
                prior = expected[key]
                expected[key] = (
                    prior + [value] if isinstance(prior, list)
                    else [prior, value]
                )
            else:
                expected[key] = value
        return expected
    return dict(entries)


def form_snapshot(locator):
    """DOM state the expected submission is judged from,
    read after the operator fills, before the click."""
    return locator.evaluate(
        """f => {
          const submit = f.querySelector(
            'button[type=submit], input[type=submit]');
          const body = f.querySelector('textarea[name=body]');
          return {
            entries: Array.from(new FormData(f).entries())
              .map(([key, value]) => [key, String(value)]),
            mutation: !!(f.dataset.decide || f.dataset.priority ||
                         f.dataset.roleMode || f.dataset.prepared),
            prepared: !!f.dataset.prepared,
            native: f.id !== 'editor' && f.id !== 'update-check' &&
                    !(f.dataset.decide || f.dataset.priority ||
                      f.dataset.roleMode || f.dataset.prepared),
            bodyDefault: body ? body.defaultValue : null,
            submitter: submit && submit.name
              ? [submit.name, submit.value || ''] : null,
            editor: f.id === 'editor' ? {
              operation: f.querySelector('#operation').value,
              package: f.querySelector('#package').value.trim(),
              packageDisabled: f.querySelector('#package').disabled,
              revision: document.getElementById('revision')
                .textContent,
            } : null,
          };
        }"""
    )


def decode_urlencoded(data):
    """Urlencoded fields as posted, blank values included.

    `expected_submission` retains every native entry, so
    the decoder must too: without `keep_blank_values`,
    `key=a&key=` decodes as `{"key": "a"}`, rejecting a
    correct submission and hiding an unexpected blank
    field. Repeated names arrive as a list, in order.
    """
    return {
        key: values[0] if len(values) == 1 else values
        for key, values in parse_qs(
            data, keep_blank_values=True
        ).items()
    }


def check_submission_decoding():
    """Pin the native decoder against the expected side.

    A repeated name with a blank second value must decode
    to both values, exactly as `expected_submission`
    retains both entries; a lone blank field is present
    with an empty value, never dropped.
    """
    snapshot = {
        "editor": None,
        "entries": [["key", "a"], ["key", ""]],
        "mutation": False,
        "prepared": False,
        "native": True,
        "bodyDefault": None,
        "submitter": None,
    }
    assert decode_urlencoded("key=a&key=") == {"key": ["a", ""]}
    assert decode_urlencoded("key=a&key=") == expected_submission(
        snapshot
    )
    assert decode_urlencoded("key=") == {"key": ""}


def request_payload(request):
    """Decode a posted body by its content type.

    JSON for the script-intercepted forms, urlencoded for
    the native sign-in and logout posts; an empty native
    body (sign-in-basic carries no fields) is {}, never
    a payload the comparison could mistake for missing.
    """
    data = request.post_data or ""
    content_type = request.headers.get("content-type", "")
    if "application/json" in content_type:
        return json.loads(data) if data else None
    return decode_urlencoded(data)


def assert_posted(page, before, endpoint, expected, label,
                  content_type="application/json"):
    """The matching request body equals the expected fields.

    Endpoint alone proves nothing about the bindings the
    form carries; every post to the endpoint in the window
    must carry exactly the expected submitted fields, in
    the encoding its submission path promises.
    """
    posted = page.posts[before:]
    matches = [
        (payload, posted_type)
        for path, payload, posted_type in posted
        if path == endpoint
    ]
    assert matches, (
        f"{label}: posted {posted}, not its named endpoint {endpoint}"
    )
    for payload, posted_type in matches:
        assert posted_type.startswith(content_type), (
            f"{label}: {endpoint} posted as {posted_type!r}, "
            f"not {content_type}"
        )
        assert payload == expected, (
            f"{label}: {endpoint} payload {payload!r} != expected "
            f"submitted fields {expected!r}"
        )


class Page:
    def __init__(self, browser, fixtures, manifest, entry):
        self.name = entry["name"]
        self.path = entry["path"]
        self.posts = []
        self.scope_proposal = None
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
                if request.method == "POST":
                    # A native form post (sign-in, sign-in-basic,
                    # logout) navigates instead of fetching:
                    # record it with its urlencoded fields, or
                    # the form pass could never prove it posted
                    # to the endpoint it names.
                    self.posts.append((
                        parts.path,
                        request_payload(request),
                        request.headers.get("content-type", ""),
                    ))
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
                payload = request_payload(request)
                self.posts.append((
                    parts.path,
                    payload,
                    request.headers.get("content-type", ""),
                ))
                route.fulfill(json=stub_body(parts.path, payload))
            elif parts.path in ("/fragments/needs-you", "/fragments/trust-strip"):
                route.fulfill(
                    body='<p id="trust-strip">stub</p>',
                    content_type="text/html; charset=utf-8",
                )
            elif parts.path == "/api/scope":
                route.fulfill(json=SCOPE)
            elif parts.path == "/api/item/log":
                query = parse_qs(
                    parts.query, keep_blank_values=True
                )
                route.fulfill(json={
                    "run_id": query.get("run_id", [""])[0],
                    "source": "OpenCode",
                    "events": [],
                    "next": int(
                        query.get("after", ["0"])[0] or "0"
                    ) + 1,
                    "gap": False,
                    "terminal": False,
                    "more": True,
                    "heartbeat": None,
                })
            elif parts.path.startswith("/api/"):
                # Known read endpoints the pages poll; an
                # unknown /api/* path is a typo'd URL the
                # stub must not bless with a 200.
                if parts.path in (
                    "/api/queue",
                    "/api/state",
                ):
                    route.fulfill(json={})
                else:
                    self.unknown.append(parts.path)
                    route.fulfill(status=404, json={"error": "unknown stub path"})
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
                  .filter(a => !a.classList.contains('skip'))
                  .map(a => a.getBoundingClientRect().height),
                favicons: Array.from(document.querySelectorAll(
                  'link[rel="icon"]'))
                  .map(link => link.getAttribute('href')),
                skip: Array.from(document.querySelectorAll(
                  'a[href="#main"]'))
                  .map(a => {
                    const r = a.getBoundingClientRect();
                    return {classes: a.className,
                            width: r.width, height: r.height};
                  }),
                mainTarget: !!document.getElementById('main'),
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
        assert facts["favicons"] == ["data:,"], (
            f"{self.name}: favicon links {facts['favicons']}, "
            "not exactly one data-URI link; the browser "
            "would 404 /favicon.ico"
        )
        assert len(facts["skip"]) == 1, (
            f"{self.name}: {len(facts['skip'])} links to #main, "
            "not exactly one skip link"
        )
        skip = facts["skip"][0]
        assert "skip" in skip["classes"].split(), (
            f"{self.name}: skip link classes {skip['classes']!r} "
            "lack the skip class the sheet clips until focus"
        )
        assert skip["width"] <= 2 and skip["height"] <= 2, (
            f"{self.name}: skip link renders visible "
            f"({skip['width']}x{skip['height']}) before focus"
        )
        assert facts["mainTarget"], (
            f"{self.name}: skip link points at #main but no "
            "element carries that id"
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


def exercise_worker_log(page):
    """Pause stops worker-log polling; Resume restarts it."""
    button = page.page.locator("#worker-log button")
    if not button.count():
        return
    name = page.name
    assert button.is_visible(), (
        f"{name}: worker-log pause button never revealed "
        "by its script"
    )
    assert button.text_content().strip() == "Pause Updates", (
        f"{name}: worker-log button reads "
        f"{button.text_content().strip()!r}, not Pause Updates"
    )
    polls = lambda: page.requests.count("/api/item/log")
    for _ in range(50):
        if polls():
            break
        page.page.wait_for_timeout(100)
    assert polls(), f"{name}: worker log never polled /api/item/log"
    button.click()
    assert button.text_content().strip() == "Resume Updates", (
        f"{name}: pause click did not flip the button to "
        "Resume Updates"
    )
    status = page.page.locator("#worker-log [role=status]")
    assert status.text_content().strip() == "Updates paused", (
        f"{name}: pause click left status "
        f"{status.text_content().strip()!r}, not Updates paused"
    )
    paused_at = polls()
    # The stub page says more=true, so an unpaused script
    # polls every 200ms: 700ms is several missed polls.
    page.page.wait_for_timeout(700)
    assert polls() == paused_at, (
        f"{name}: worker log kept polling while paused "
        f"({paused_at} -> {polls()} requests)"
    )
    button.click()
    assert button.text_content().strip() == "Pause Updates", (
        f"{name}: resume click did not flip the button back "
        "to Pause Updates"
    )
    for _ in range(50):
        if polls() > paused_at:
            break
        page.page.wait_for_timeout(100)
    assert polls() > paused_at, (
        f"{name}: worker log did not poll again after Resume"
    )
    # Leave it paused: the generic button pass resumes it,
    # and polling must not race the form pass meanwhile.
    button.click()
    assert button.text_content().strip() == "Resume Updates", (
        f"{name}: second pause click did not flip the button"
    )


def exercise(page):
    """Click/type every visible control; submit every form."""
    name = page.name
    page.sanity()
    exercise_worker_log(page)
    controls = page.controls()
    initially_visible = {
        control["index"] for control in controls if control["visible"]
    }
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
            assert (
                "disabled on this connection" in control["hint"]
                or "disabled until at least one item is selected"
                in control["hint"]
            ), f"{label} is disabled with no named reason"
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
        expected = page.page.evaluate(
            """i => {
              const box = document.querySelector(
                '[data-bulk-item]:checked');
              const button = document.querySelectorAll(
                '[data-bulk-decision]')[i];
              return {
                instance: box.dataset.instance,
                reference: box.dataset.reference,
                decision_revision: box.dataset.decisionRevision,
                decision: button.dataset.bulkDecision,
              };
            }""",
            i,
        )
        before = len(page.posts)
        page.page.locator("[data-bulk-decision]").nth(i).click()
        page.page.wait_for_timeout(500)
        assert_posted(
            page, before, "/api/review-decide", expected,
            f"{name}: bulk decision button {i}",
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
        # Judge the payload, not only the endpoint: the
        # expected fields come from the form as filled,
        # bindings included, with the serializer's
        # intentional omissions applied.
        snapshot = form_snapshot(locator)
        expected = expected_submission(snapshot)
        before = len(page.posts)
        # GET forms may navigate or be script-intercepted
        # into a fetch; either way the click must land
        # without error, judged by check_clean below.
        locator.locator("button[type=submit], input[type=submit]").first.click()
        page.page.wait_for_timeout(600)
        if form["id"] == "editor":
            assert_posted(
                page, before, "/api/scope/preview", expected,
                f"{name}: scope preview",
            )
            page.scope_proposal = expected
            apply_button = page.page.locator("#apply")
            assert apply_button.count() and apply_button.is_visible() \
                and apply_button.is_enabled(), (
                f"{name}: scope preview did not reveal an enabled "
                "Apply button; the operator cannot apply the change"
            )
        elif form["method"] == "post":
            assert form["endpoint"].startswith("/"), (
                f"{name}: post form names no endpoint "
                f"({form['endpoint']!r}); its payload cannot be judged"
            )
            assert_posted(
                page, before, form["endpoint"], expected,
                f"{name}: form {form['endpoint']!r}",
                content_type=(
                    "application/x-www-form-urlencoded"
                    if snapshot["native"]
                    else "application/json"
                ),
            )
    # Controls a submit reveals (the scope expansion
    # confirmation checkbox after preview): toggle/check/
    # change each one that was not visible on load, leaving
    # it in its moved state as the operator would -- the
    # scope Apply below then proves the confirmed state
    # posts. Buttons a submit reveals are clicked next.
    for control in page.controls():
        if not control["visible"] or \
                control["index"] in initially_visible:
            continue
        label = (
            f"{name}: revealed {control['tag']}"
            f"[type={control['type']}] name={control['name']!r} "
            f"text={control['text']!r} form={control['form']!r}"
        )
        if control["disabled"]:
            assert (
                "disabled on this connection" in control["hint"]
                or "disabled until at least one item is selected"
                in control["hint"]
            ), f"{label} is disabled with no named reason"
            continue
        locator = page.page.locator(
            "button, input, select, textarea"
        ).nth(control["index"])
        if control["tag"] == "input" and control["type"] == "checkbox":
            was = locator.is_checked()
            locator.click()
            assert locator.is_checked() != was, (
                f"{label} checkbox click did not toggle it"
            )
        elif control["tag"] == "input" and control["type"] == "radio":
            locator.click()
            assert locator.is_checked(), (
                f"{label} radio click did not check it"
            )
        elif control["tag"] == "select":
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
        elif control["tag"] in ("input", "textarea") and \
                control["type"] not in ("submit", "button", "hidden"):
            locator.fill("vim")
            assert locator.input_value() == "vim", (
                f"{label} did not accept input"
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
        button_id = button.get_attribute("id")
        action = button.get_attribute("data-action")
        expected = None
        endpoint = None
        if button_id == "apply":
            expand = page.page.locator("#expand")
            expected = {
                "proposal": page.scope_proposal,
                "confirmation": SCOPE_CONFIRMATION,
                "confirm_expansion": bool(
                    expand.count() and expand.is_checked()
                ),
            }
            endpoint = "/api/scope/apply"
        elif action:
            # The button carries its exact request body;
            # posting anything else to the action endpoint
            # is a broken binding, not a moved control.
            expected = json.loads(button.get_attribute("data-request"))
            endpoint = f"/api/item/{action}"
        before = len(page.posts)
        button.click()
        page.page.wait_for_timeout(400)
        if endpoint is not None:
            assert_posted(
                page, before, endpoint, expected,
                f"{name}: button {text!r}",
            )
    assert "/item" not in page.requests, (
        f"{name}: page polled the item page: {page.requests}"
    )
    page.check_clean()


def main():
    if not __debug__:
        sys.exit("controls checks require Python assertions")
    check_submission_decoding()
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
