"""Chromium checks for the loopback worker-controls fixture."""

import os
import re
import subprocess
import sys
from pathlib import Path
from queue import Queue
from threading import Thread

from playwright.sync_api import expect, sync_playwright


def main(port: int, daemon: str) -> None:
    ui = f"http://127.0.0.1:{port}"
    base = f"{ui}/item?kind=updater&package="
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        page = browser.new_page()
        page.route("https://cdn.jsdelivr.net/**", lambda route: route.abort())
        page.goto(ui + "/")
        href = "/item?kind=updater&package=running&instance="
        link = page.locator(f'tr a[href="{href}"]')
        link.press("Enter")
        expect(page).to_have_url(base + "running&instance=")
        cancel = page.get_by_role("button", name="Cancel Worker")
        expect(cancel).to_be_visible()
        payload = cancel.get_attribute("data-request")
        for server in (ui, daemon):
            rejected = page.request.post(
                server + "/api/item/cancel",
                headers={
                    "Origin": "https://other.example",
                    "Content-Type": "application/json",
                },
                data=payload,
            )
            assert rejected.status == 400
            item = page.request.get(server + "/api" + href).json()["item"]
            assert not item.get("cancellation")
            assert not item["spawn_record"].get("container_id")
            assert not item["spawn_record"].get("workdir")
        page.once("dialog", lambda dialog: dialog.dismiss())
        cancel.click()
        expect(cancel).to_be_enabled()
        page.once("dialog", lambda dialog: dialog.accept())
        cancel.press("Enter")
        status = page.locator("#worker-control").get_by_role("status")
        expect(status).to_contain_text("Cancellation requested")
        page.reload()
        expect(cancel).to_have_count(0)
        expect(page.get_by_text("Cancellation requested", exact=True)).to_be_visible()

        page.set_viewport_size({"width": 375, "height": 812})
        page.goto(base + "unconfirmed")
        expect(page.get_by_text("Exit unconfirmed.", exact=False)).to_be_visible()
        expect(page.locator("button[data-request]")).to_have_count(0)
        page.goto(base + "unresolved")
        expect(page.get_by_text("Cancelled", exact=False).first).to_be_visible()
        expect(page.get_by_role("button", name="Retry Update")).to_have_count(0)
        refused = page.request.post(
            ui + "/api/item/retry",
            data={
                "package": "unresolved",
                "instance": "",
                "expected_run_id": "unresolved",
                "expected_generation": 1,
            },
        )
        assert refused.status == 409
        page.goto(base + "stopped")
        stale = browser.new_page()
        stale.route("https://cdn.jsdelivr.net/**", lambda route: route.abort())
        stale.goto(page.url)
        page.get_by_role("button", name="Retry Update").click()
        expect(status).to_contain_text("Update queued")
        stale.get_by_role("button", name="Retry Update").click()
        expect(stale.locator("#worker-control").get_by_role("status")).to_contain_text(
            "Run changed"
        )
        page.reload()
        expect(page.get_by_role("button", name="Retry Update")).to_have_count(0)
        expect(page.get_by_text("pending", exact=True)).to_be_visible()
        browser.close()


def run(api_port: int) -> None:
    target = Path(os.environ.get("CARGO_TARGET_DIR", "target"))
    binary = target / "debug" / "freshcrab-ui"
    daemon = f"http://127.0.0.1:{api_port}"
    with subprocess.Popen(
        [binary, "--daemon-url", daemon, "--port", "0"],
        stderr=subprocess.PIPE,
        bufsize=0,
    ) as ui:
        ready = Queue()

        def drain():
            ready.put(ui.stderr.readline(4096))
            while ui.stderr.read(65536):
                pass

        reader = Thread(target=drain, daemon=True)
        try:
            reader.start()
            line = ready.get(timeout=10)
            match = re.search(rb"listening on 127\.0\.0\.1:(\d+)", line)
            assert match, line
            main(int(match[1]), daemon)
        finally:
            ui.terminate()
            try:
                ui.wait(timeout=2)
            except subprocess.TimeoutExpired:
                ui.kill()
                ui.wait(timeout=2)
            reader.join(timeout=2)


if __name__ == "__main__":
    run(int(sys.argv[1]))
