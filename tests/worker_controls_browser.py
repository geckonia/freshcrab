"""Chromium checks for the loopback worker-controls fixture."""

import json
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
        payload = json.loads(cancel.get_attribute("data-request") or "null")
        running = page.request.get(ui + "/api" + href).json()["item"]
        if payload != {
            "package": "running",
            "instance": "",
            "expected_run_id": running["spawn_record"]["run_id"],
            "expected_generation": running["run_generation"],
        }:
            raise AssertionError("Cancel payload does not identify the active run")
        for server in (ui, daemon):
            headers = {
                "Origin": "https://other.example",
                "Content-Type": "application/json",
            }
            if server == daemon:
                headers["Freshcrab-Worker-Control"] = "1"
            rejected = page.request.post(
                server + "/api/item/cancel",
                headers=headers,
                data=payload,
            )
            if rejected.status != 400:
                raise AssertionError(
                    f"foreign origin: {server} returned {rejected.status}"
                )
            item = page.request.get(server + "/api" + href).json()["item"]
            spawn = item["spawn_record"]
            if item.get("cancellation") or spawn != running["spawn_record"]:
                raise AssertionError("refused cancellation changed the active run")
            if spawn.get("container_id") or spawn.get("workdir"):
                raise AssertionError("private spawn fields were exposed")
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
        unresolved = ui + "/api/item?kind=updater&package=unresolved&instance="
        before = page.request.get(unresolved).json()["item"]
        cancelled = before["cancellation"]
        if (
            before["status"] != "cancelled"
            or cancelled["generation"] != before["run_generation"]
        ):
            raise AssertionError("stale unresolved fixture")
        refused = page.request.post(
            ui + "/api/item/retry",
            data={
                "package": before["package"],
                "instance": before["instance"],
                "expected_run_id": cancelled["run_id"],
                "expected_generation": cancelled["generation"],
            },
        )
        if (
            refused.status != 409
            or page.request.get(unresolved).json()["item"] != before
        ):
            raise AssertionError(
                "unresolved retry must leave the cancelled entry intact"
            )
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


def run(api_port: int, binary: Path) -> None:
    if not binary.is_file():
        raise FileNotFoundError(
            f"Build freshcrab-ui in the test profile first: {binary}"
        )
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
            if not match:
                raise AssertionError(line)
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
    run(int(sys.argv[1]), Path(sys.argv[2]))
