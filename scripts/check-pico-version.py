#!/usr/bin/env python3
"""Fail when the Pico CSS pin in the dashboard markup is stale or wrong.

The stylesheet is loaded from the jsDelivr CDN at an exact npm
version with an SRI integrity hash (see
crates/freshcrab-ui/src/webui.rs); nothing is vendored. This check
keeps the pin from going stale unnoticed: the weekly freshness
workflow runs it and stays red until the version and integrity
hash are bumped together. It also verifies the integrity hash
against the actual CDN file, so a mistyped hash on a manual bump
fails here instead of silently un-styling the dashboard.

Overrides for tests: PICO_WEBUI_RS (file to read the pin from),
PICO_REGISTRY_URL (npm registry document for the latest release),
PICO_CDN_URL (stylesheet URL; default derives from the pin).
"""

import base64
import hashlib
import json
import os
import re
import sys
import urllib.request

# The full link shape is anchored, rel and crossorigin included:
# dropping crossorigin makes browsers refuse an SRI stylesheet, and
# dropping rel makes it not a stylesheet at all — both would
# silently un-style the dashboard with every check green.
PIN_RE = re.compile(
    r"<link rel=\"stylesheet\" "
    r"href=\"https://cdn\.jsdelivr\.net/npm/@picocss/pico@"
    r"(?P<version>[0-9]+\.[0-9]+\.[0-9]+)/css/pico\.jade\.min\.css\""
    r" integrity=\"(?P<integrity>sha384-[A-Za-z0-9+/=]+)\""
    r" crossorigin=\"anonymous\">"
)


def fail(message):
    print(message, file=sys.stderr)
    return 1


def main():
    webui_rs = os.environ.get(
        "PICO_WEBUI_RS", "crates/freshcrab-ui/src/webui.rs"
    )
    registry_url = os.environ.get(
        "PICO_REGISTRY_URL", "https://registry.npmjs.org/@picocss/pico/latest"
    )

    try:
        with open(webui_rs, encoding="utf-8") as handle:
            markup = handle.read()
    except OSError as error:
        return fail(f"could not read {webui_rs}: {error}")

    pins = PIN_RE.findall(markup)
    if len(pins) != 1:
        return fail(
            f"expected exactly one pinned Pico CDN stylesheet link in "
            f"{webui_rs}, found {len(pins)}"
        )
    pinned, integrity = pins[0]

    try:
        with urllib.request.urlopen(registry_url) as response:
            registry = json.load(response)
    except (OSError, ValueError) as error:
        return fail(
            f"could not read the latest @picocss/pico version from "
            f"{registry_url}: {error}"
        )
    latest = registry.get("version") if isinstance(registry, dict) else None
    if not isinstance(latest, str) or not latest:
        return fail(f"no top-level version in the registry document at {registry_url}")

    if pinned != latest:
        return fail(
            f"Pico CSS is pinned at {pinned} but npm latest is {latest}.\n"
            f"Bump the version and SRI integrity hash in {webui_rs} together."
        )

    cdn_url = os.environ.get(
        "PICO_CDN_URL",
        f"https://cdn.jsdelivr.net/npm/@picocss/pico@{pinned}"
        "/css/pico.jade.min.css",
    )
    try:
        with urllib.request.urlopen(cdn_url) as response:
            stylesheet = response.read()
    except OSError as error:
        return fail(f"could not fetch the pinned stylesheet from {cdn_url}: {error}")

    digest = base64.b64encode(hashlib.sha384(stylesheet).digest()).decode()
    if integrity != f"sha384-{digest}":
        return fail(
            f"SRI integrity hash in {webui_rs} does not match the "
            f"stylesheet at {cdn_url}: pinned {integrity}, "
            f"actual sha384-{digest}"
        )

    print(f"Pico CSS pin {pinned} is the npm latest and its SRI hash matches.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
