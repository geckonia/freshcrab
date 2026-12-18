#!/usr/bin/env python3
"""Fail when a Dockerfile worker-tool pin is behind its registry.

The Dockerfile pins geectl, rpmcrab and bugwarden (crates.io),
spec-cleaner (PyPI) and open-code-review (npm) by exact
version ARG. Fixed-release base images (the quadlet Containerfile
bookworm bases) are pinned by digest in every FROM line; the
Tumbleweed base in the Dockerfile floats on `latest` because
Tumbleweed is a rolling distro, and this check fails if a digest
ever reappears on it.
Dependabot cannot see the ARGs, so this check is the freshness
signal for them: it compares each pin with the registry's latest
release and each fixed base digest with the upstream digest, and
exits non-zero naming every stale pin. A pin ahead of its registry
(a declared version not yet published) also fails: that state is
red on purpose until publication lands, and it must stay visible.

Run from the repository root: python3 scripts/check-tool-pins.py
"""

import json
import re
import sys
import urllib.request
from pathlib import Path

DOCKERFILE = Path(__file__).resolve().parent.parent / "Dockerfile"
USER_AGENT = "freshcrab-tool-pin-check"


def fetch_json(url):
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=30) as response:
        return json.load(response)


def crates_latest(crate):
    data = fetch_json(f"https://crates.io/api/v1/crates/{crate}")
    return data["crate"]["max_stable_version"]


def pypi_latest(package):
    data = fetch_json(f"https://pypi.org/pypi/{package}/json")
    return data["info"]["version"]


def npm_latest(package):
    encoded = package.replace("/", "%2f")
    data = fetch_json(f"https://registry.npmjs.org/{encoded}")
    return data["dist-tags"]["latest"]


def base_digest_latest(image, tag):
    # image is a registry host plus repository, e.g.
    # registry.opensuse.org/opensuse/tumbleweed or
    # docker.io/library/debian. Docker Hub needs a pull token.
    host, _, repo = image.partition("/")
    headers = {
        "User-Agent": USER_AGENT,
        "Accept": "application/vnd.docker.distribution.manifest.list.v2+json,"
        " application/vnd.oci.image.index.v1+json",
    }
    registry = host
    if host == "docker.io":
        registry = "registry-1.docker.io"
        token = fetch_json(
            "https://auth.docker.io/token?service=registry.docker.io"
            f"&scope=repository:{repo}:pull"
        )["token"]
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(
        f"https://{registry}/v2/{repo}/manifests/{tag}",
        method="HEAD",
        headers=headers,
    )
    with urllib.request.urlopen(request, timeout=30) as response:
        return response.headers["Docker-Content-Digest"]


def main():
    text = DOCKERFILE.read_text()
    arg_re = r"(?im)^\s*ARG\s+([A-Za-z0-9_]+_VERSION)\s*=\s*(\S+)\s*$"
    pins = dict(re.findall(arg_re, text))
    quadlet = DOCKERFILE.parent / "contrib/quadlet/Containerfile"
    quadlet_pins = dict(re.findall(arg_re, quadlet.read_text()))
    checks = [
        ("GEECTL_VERSION", "geectl (crates.io)", lambda: crates_latest("geectl")),
        ("RPMCRAB_VERSION", "rpmcrab (crates.io)", lambda: crates_latest("rpmcrab")),
        ("BUGWARDEN_VERSION", "bugwarden (crates.io)", lambda: crates_latest("bugwarden")),
        ("SPEC_CLEANER_VERSION", "spec-cleaner (PyPI)", lambda: pypi_latest("spec-cleaner")),
        (
            "OPEN_CODE_REVIEW_VERSION",
            "open-code-review (npm @alibaba-group/open-code-review)",
            lambda: npm_latest("@alibaba-group/open-code-review"),
        ),
    ]
    failures = []
    for path, text_ in ((DOCKERFILE, text), (quadlet, quadlet.read_text())):
        for line in text_.splitlines():
            if re.match(r"(?i)\s*ARG\s+[A-Za-z0-9_]+_VERSION\b", line) and not re.fullmatch(
                r"(?i)\s*ARG\s+[A-Za-z0-9_]+_VERSION(\s*=\s*\S+)?\s*", line
            ):
                failures.append(
                    f"{path.name}: unparseable *_VERSION ARG (pin unchecked): {line.strip()}"
                )
    checked = {arg for arg, _, _ in checks}
    for arg in sorted(set(pins) - checked):
        failures.append(f"ARG {arg} has no registry check in this script; add one")
    for arg, value in sorted(quadlet_pins.items()):
        if arg not in checked:
            failures.append(
                f"quadlet ARG {arg} has no registry check in this script; add one"
            )
        elif pins.get(arg) != value:
            failures.append(
                f"quadlet ARG {arg}={value} diverges from Dockerfile pin"
                f" {pins.get(arg)}"
            )
    for arg, label, latest in checks:
        pinned = pins.get(arg)
        if pinned is None:
            failures.append(f"{label}: ARG {arg} missing from Dockerfile")
            continue
        try:
            current = latest()
        except Exception as error:  # network/registry failure: report, keep checking
            failures.append(f"{label}: registry lookup failed: {error}")
            continue
        status = "ok" if pinned == current else "STALE"
        print(f"{status}: {label} pinned {pinned}, registry latest {current}")
        if pinned != current:
            failures.append(
                f"{label}: pinned {pinned} != registry latest {current};"
                " bump the pin in a PR or publish the declared version"
            )

    # Rolling bases float on their tag: digest-pinning a rolling
    # distro freezes it. Every other base is a fixed release and
    # must carry a digest pin.
    def is_rolling(image):
        return image.lower().endswith("opensuse/tumbleweed")
    containerfiles = [DOCKERFILE, DOCKERFILE.parent / "contrib/quadlet/Containerfile"]
    digests = set()
    for path in containerfiles:
        for line in path.read_text().splitlines():
            if not re.match(r"(?i)\s*FROM\s", line):
                continue
            match = re.fullmatch(
                r"(?i)FROM\s+(\S+?):([A-Za-z0-9_.-]+)(?:@(sha256:[0-9a-f]{64}))?"
                r"(?:\s+AS\s+[A-Za-z0-9_.-]+)?",
                line.strip(),
            )
            if not match:
                failures.append(f"{path.name}: unparseable FROM line: {line.strip()}")
                continue
            image, tag, digest = match.group(1), match.group(2), match.group(3)
            if is_rolling(image):
                if digest or tag != "latest":
                    failures.append(
                        f"{path.name}: rolling base {image}:{tag} must float"
                        f" on latest, not pinned: {line.strip()}"
                    )
                continue
            if not digest:
                failures.append(f"{path.name}: base image not digest-pinned: {line.strip()}")
                continue
            digests.add((image, tag, digest))
    for image, tag, digest in sorted(digests):
        try:
            current = base_digest_latest(image, tag)
        except Exception as error:
            failures.append(f"base image {image}:{tag}: registry lookup failed: {error}")
            continue
        status = "ok" if digest == current else "STALE"
        print(f"{status}: base {image}:{tag} pinned {digest}, upstream {current}")
        if digest != current:
            failures.append(
                f"base image {image}:{tag}: pinned {digest} != upstream {current};"
                " bump the digest in every FROM line naming it"
            )

    if failures:
        print("\ntool pins need attention:", file=sys.stderr)
        for failure in failures:
            print(f"  - {failure}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
