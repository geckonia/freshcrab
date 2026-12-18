"""uv run --with playwright cargo test --lib worker_log_browser -- --ignored"""

import json
import sys
from pathlib import Path

from playwright.sync_api import expect, sync_playwright


def check(browser, fixtures, width):
    page = browser.new_page(viewport={"width": width, "height": 720})
    page.clock.install()
    errors = []
    requests = []
    stalled = []
    page.on("pageerror", errors.append)
    endpoint = "http://fixture/api/item/log?kind=updater&package=alpha&instance=&run_id=browser-run&after="
    terminal = json.loads((fixtures / "log.json").read_text())
    assert terminal["terminal"] and terminal["gap"]

    def serve(route):
        if route.request.resource_type == "stylesheet":
            route.fulfill(status=204)
            return
        if route.request.url.startswith("http://fixture/item?"):
            route.fulfill(path=fixtures / "item.html")
            return
        requests.append(route.request.url)
        if len(requests) == 1:
            stalled.append(route)
            return
        if len(requests) == 2:
            route.fulfill(
                json=dict(
                    terminal,
                    events=terminal["events"][:1],
                    next=1,
                    terminal=False,
                    gap=False,
                )
            )
        else:
            route.fulfill(json=dict(terminal, events=terminal["events"][1:]))

    page.route("**/*", serve)
    with page.expect_request(endpoint + "0"):
        page.goto("http://fixture/item?kind=updater&package=alpha")
    panel = page.locator("#worker-log")
    button = panel.get_by_role("button")
    button.evaluate("b => { b.click(); b.click(); }")
    expect(panel.locator("li strong")).to_have_text(["branch"], timeout=3000)
    stalled.pop().abort()
    gap = panel.locator(".gap[aria-live=polite]")
    expect(gap).to_be_empty()
    button.click()
    page.clock.fast_forward(30000)
    assert requests == [endpoint + "0"] * 2, requests
    button.click()
    expect(panel.locator("li strong")).to_have_text(["branch", "build"])
    expect(gap).to_contain_text("Some reports are unavailable")
    expect(panel.get_by_role("status")).to_have_text("Run ended")
    expect(panel.locator("button")).to_be_hidden()
    page.clock.fast_forward(30000)
    assert requests == [endpoint + "0"] * 2 + [endpoint + "1"], requests
    assert panel.evaluate("el => el.scrollWidth <= el.clientWidth")
    assert not errors, errors
    page.close()


with sync_playwright() as playwright:
    chromium = playwright.chromium.launch()
    for width in (375, 1280):
        check(chromium, Path(sys.argv[1]), width)
    chromium.close()
