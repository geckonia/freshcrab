#!/usr/bin/env python3
"""Tests for check-pico-version.py. Local files only; no network."""

import base64
import hashlib
import os
import subprocess
import sys
import tempfile

SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                      "check-pico-version.py")
CSS = b"/* pico fixture */\n"
INTEGRITY = "sha384-" + base64.b64encode(
    hashlib.sha384(CSS).digest()).decode()


def markup(version="2.1.1", integrity=INTEGRITY, prefix=""):
    return (
        f"{prefix}<link rel=\"stylesheet\" "
        f"href=\"https://cdn.jsdelivr.net/npm/@picocss/pico@{version}"
        f"/css/pico.jade.min.css\" integrity=\"{integrity}\" "
        f"crossorigin=\"anonymous\">\n"
    )


def run(tmp, webui, registry, cdn_name="pico.css"):
    env = dict(os.environ)
    env["PICO_WEBUI_RS"] = os.path.join(tmp, "webui.rs")
    env["PICO_REGISTRY_URL"] = "file://" + os.path.join(tmp, "latest.json")
    env["PICO_CDN_URL"] = "file://" + os.path.join(tmp, cdn_name)
    with open(env["PICO_WEBUI_RS"], "w", encoding="utf-8") as handle:
        handle.write(webui)
    with open(os.path.join(tmp, "latest.json"), "w", encoding="utf-8") as handle:
        handle.write(registry)
    with open(os.path.join(tmp, "pico.css"), "wb") as handle:
        handle.write(CSS)
    return subprocess.run(
        [sys.executable, SCRIPT], env=env,
        capture_output=True, text=True, check=False,
    )


def expect(name, result, code):
    if result.returncode != code:
        print(f"{name}: expected exit {code}, got {result.returncode}\n"
              f"stdout: {result.stdout}\nstderr: {result.stderr}",
              file=sys.stderr)
        sys.exit(1)


def main():
    with tempfile.TemporaryDirectory() as tmp:
        # Matching pin and hash passes.
        expect("matching", run(tmp, markup(), "{\"version\":\"2.1.1\"}"), 0)
        # A comment mentioning another version before the link is
        # not the pin.
        expect("comment", run(
            tmp, markup(prefix="// was @picocss/pico@2.0.0\n"),
            "{\"version\":\"2.1.1\"}"), 0)
        # Stale pin fails.
        expect("stale", run(tmp, markup(), "{\"version\":\"2.2.0\"}"), 1)
        # A nested version field must not mask a stale top-level one.
        expect("nested", run(
            tmp, markup(),
            "{\"version\":\"2.2.0\",\"dist\":{\"version\":\"2.1.1\"}}"), 1)
        # Missing pin fails with a message.
        result = run(tmp, "no stylesheet here\n", "{\"version\":\"2.1.1\"}")
        expect("missing pin", result, 1)
        assert "exactly one" in result.stderr, result.stderr
        # Dropping rel or crossorigin fails: both silently
        # un-style the dashboard in a browser.
        expect("no rel", run(
            tmp, markup().replace("rel=\"stylesheet\" ", ""),
            "{\"version\":\"2.1.1\"}"), 1)
        expect("no crossorigin", run(
            tmp, markup().replace(" crossorigin=\"anonymous\"", ""),
            "{\"version\":\"2.1.1\"}"), 1)
        # Bogus integrity hash fails.
        expect("bogus sri", run(
            tmp, markup(integrity="sha384-AAAA"),
            "{\"version\":\"2.1.1\"}"), 1)
        # Unreadable registry fails with a message.
        result = run(tmp, markup(), "not json")
        expect("bad registry", result, 1)
        assert "could not read" in result.stderr, result.stderr
    print("check-pico-version tests passed")


if __name__ == "__main__":
    main()
