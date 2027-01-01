"""Run from the repository root:

uv run --with playwright playwright install chromium
uv run --with playwright cargo test --locked --lib activity_browser -- --ignored
"""

import subprocess
import sys
import threading
from urllib.parse import parse_qs, urlparse

from playwright.sync_api import sync_playwright


def check(browser, base, day, width):
    page = browser.new_page(viewport={"width": width, "height": 850})
    page.goto(f"{base}/activity?range=7")
    panel = page.locator('section[aria-labelledby="outcomes"]')
    first_json = page.get_by_role("link", name="JSON", exact=True).get_attribute("href")
    assert parse_qs(
        urlparse(first_json).query, keep_blank_values=True
    )["sample"] == ["50-3"]
    assert panel.locator("strong").all_text_contents() == ["50.0%", "50.0%"]
    assert panel.locator(".history-row").count() == 50
    assert (
        "Unlabeled instance / <foo> / run-0"
        in panel.locator(".history-row").first.inner_text()
    )
    assert (
        "default / <foo> / run-0" in panel.locator(".history-row").nth(1).inner_text()
    )
    assert not panel.locator("foo").count()
    stats = page.request.get(base + first_json).json()
    state = page.request.get(base + "/api/state").json()
    assert "activity" not in state and "outcomes" not in state["snapshot"]
    projected = page.request.get(base + "/api/state?include=activity&range=7").json()
    assert projected["activity"] == stats
    rows = stats["cohort_rows"]
    for index in (2, 3, 4, 5):
        run_id = rows[index]["id"]
        if index < 4:
            assert run_id == "x" * 299 + str(index)
        else:
            assert run_id.startswith('🦀<&"') and len(run_id) <= 128
        row = panel.locator(".history-row").nth(index)
        assert row.text_content().endswith(run_id)
        assert row.evaluate("el => el.scrollWidth <= el.clientWidth")
        assert row.evaluate("el => el.getBoundingClientRect().right") <= width
    assert rows[4]["id"] != rows[5]["id"]
    charts = panel.get_by_role("img")
    assert charts.count() == 2
    for chart in charts.all():
        assert chart.locator("circle").count() == 1
        box = chart.bounding_box()
        assert box["x"] >= 0 and box["x"] + box["width"] <= width
    panel.get_by_text("Daily Counts (UTC)").press("Enter")
    assert "Partial coverage" in panel.locator("details").inner_text()
    panel.get_by_role("link", name=day).click()
    assert parse_qs(
        urlparse(page.url).query, keep_blank_values=True
    ) == {
        "from": [day],
        "to": [day],
        "sample": ["50-3"],
    }
    panel.get_by_role("link", name="Next").click()
    assert panel.locator(".history-row").count() == 3
    assert "OBS SR · Accepted" in panel.inner_text()
    assert "sample=50-3" in page.url
    url = page.get_by_role("link", name="JSON", exact=True).get_attribute("href")
    data = page.request.get(base + url).json()
    assert data["cohort_total"] == 53 and data["cohort_page"] == 2
    assert data["outgoing_devel"]["open"] == 1
    rows = data["cohort_rows"]
    assert [row["id"] for row in rows] == ["1", "1", "3"]
    assert rows[0]["server_id"] != rows[1]["server_id"]
    for index, row in enumerate(rows):
        detail = panel.locator(".history-row").nth(index).text_content()
        assert f"Server {row['server_id']}" in detail
        assert "second.example.org" not in detail
    panel.get_by_role("link", name="Previous").click()
    assert panel.locator(".history-row").count() == 50
    page.close()


with subprocess.Popen(
    [
        "cargo",
        "run",
        "--locked",
        "--quiet",
        "-p",
        "freshcrab-ui",
        "--",
        "--daemon-url",
        sys.argv[1],
        "--bind",
        "127.0.0.1",
        "--port",
        "0",
    ],
    stderr=subprocess.PIPE,
    text=True,
) as ui:
    drain = threading.Thread(target=sys.stderr.writelines, args=(ui.stderr,))
    try:
        for line in ui.stderr:
            if line.startswith("freshcrab-ui: listening on "):
                base = "http://" + line.split()[3].rstrip(",")
                break
            print(line, file=sys.stderr, end="")
        else:
            raise RuntimeError("freshcrab-ui failed to start")
        drain.start()
        with sync_playwright() as playwright:
            chromium = playwright.chromium.launch()
            for viewport in (390, 1280):
                check(chromium, base, sys.argv[2], viewport)
            chromium.close()
    finally:
        ui.terminate()
        if drain.is_alive():
            drain.join()
