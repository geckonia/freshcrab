#!/usr/bin/env python3
"""Tests for scripts/check-tool-pins.py --fix.

Registry lookups are stubbed; the Dockerfile/quadlet fixtures are
written to a temp tree and the module's DOCKERFILE path pointed at
them, so no network and no repo files are touched.

Run: python3 scripts/check-tool-pins-test.py
"""

import importlib.util
import sys
import tempfile
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent / "check-tool-pins.py"
spec = importlib.util.spec_from_file_location("check_tool_pins", SCRIPT)
pins = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pins)

FAILURES = []


def check(name, condition, detail=""):
    if condition:
        print(f"ok: {name}")
    else:
        FAILURES.append(name)
        print(f"FAIL: {name} {detail}")


# Version ordering: behind bumps, ahead skips, equal ok, and any
# shape that is not dotted-numeric fails closed as unknown.
check("behind", pins.pin_action("0.4.1", "0.4.2") == "bump")
check("ahead", pins.pin_action("0.4.7", "0.1.0") == "ahead")
check("equal", pins.pin_action("1.3.3", "1.3.3") == "ok")
check("width", pins.pin_action("1.3", "1.3.1") == "bump")
check("width-equal", pins.pin_action("1.3.0", "1.3") == "ok")
check("prerelease unknown", pins.pin_action("1.0rc1", "1.0") == "unknown")
check("epoch unknown", pins.pin_action("1:1.0", "2.0") == "unknown")

DOCKERFILE = """\
ARG GEECTL_VERSION=0.4.1
ARG RPMCRAB_VERSION=0.4.7
ARG SPEC_CLEANER_VERSION=1.3.3
ARG BUGWARDEN_VERSION=0.8.1
ARG OPEN_CODE_REVIEW_VERSION=1.14.15
FROM registry.opensuse.org/opensuse/tumbleweed:latest AS builder
ARG GEECTL_VERSION
"""

QUADLET = """\
FROM docker.io/library/debian:bookworm-slim@sha256:{old} AS runtime
""".format(old="a" * 64)


def run_fix(latest, dockerfile=DOCKERFILE, quadlet=QUADLET):
    """Run main(['--fix']) against fixtures; return (rc, docker, quad)."""
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "contrib/quadlet").mkdir(parents=True)
        docker_path = root / "Dockerfile"
        quadlet_path = root / "contrib/quadlet/Containerfile"
        docker_path.write_text(dockerfile)
        quadlet_path.write_text(quadlet)
        saved = (
            pins.DOCKERFILE,
            pins.crates_latest,
            pins.pypi_latest,
            pins.npm_latest,
            pins.base_digest_latest,
        )
        pins.DOCKERFILE = docker_path
        pins.crates_latest = lambda crate: latest[crate]
        pins.pypi_latest = lambda package: latest[package]
        pins.npm_latest = lambda package: latest[package]
        pins.base_digest_latest = lambda image, tag: latest["digest"]
        try:
            rc = pins.main(["--fix"])
        finally:
            (
                pins.DOCKERFILE,
                pins.crates_latest,
                pins.pypi_latest,
                pins.npm_latest,
                pins.base_digest_latest,
            ) = saved
        return rc, docker_path.read_text(), quadlet_path.read_text()


LATEST = {
    "geectl": "0.4.2",  # behind: bumps
    "rpmcrab": "0.1.0",  # ahead declared: skipped untouched
    "bugwarden": "0.8.0",  # ahead declared: skipped untouched
    "spec-cleaner": "1.3.3",  # equal
    "@alibaba-group/open-code-review": "1.15.0",  # behind: bumps
    "digest": "sha256:" + "b" * 64,  # moved: bumps
}

rc, docker, quad = run_fix(LATEST)
check("fix rc", rc == 0, f"rc={rc}")
check("geectl bumped", "ARG GEECTL_VERSION=0.4.2" in docker)
check("rpmcrab ahead untouched", "ARG RPMCRAB_VERSION=0.4.7" in docker)
check("bugwarden ahead untouched", "ARG BUGWARDEN_VERSION=0.8.1" in docker)
check("ocr bumped", "ARG OPEN_CODE_REVIEW_VERSION=1.15.0" in docker)
check("bare ARG untouched", "\nARG GEECTL_VERSION\n" in docker)
check("digest bumped", "sha256:" + "b" * 64 in quad)
check("rolling base untouched", "opensuse/tumbleweed:latest" in docker)

# Nothing behind: no rewrite, rc 0.
current = dict(LATEST, geectl="0.4.1", digest="sha256:" + "a" * 64)
current["@alibaba-group/open-code-review"] = "1.14.15"
rc, docker, quad = run_fix(current)
check("no-op rc", rc == 0 and docker == DOCKERFILE and quad == QUADLET)

# A hard failure (unorderable version) writes nothing at all, even
# though another pin was bumpable: no partial bump reaches a PR.
bad = dict(LATEST, **{"spec-cleaner": "1.4rc1"})
rc, docker, quad = run_fix(bad)
check("unknown fails closed", rc == 1, f"rc={rc}")
check("no partial write", docker == DOCKERFILE and quad == QUADLET)

# A registry lookup failure is likewise hard and write-free.
def boom(crate):
    raise OSError("registry down")


with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    (root / "contrib/quadlet").mkdir(parents=True)
    (root / "Dockerfile").write_text(DOCKERFILE)
    (root / "contrib/quadlet/Containerfile").write_text(QUADLET)
    saved = (
        pins.DOCKERFILE,
        pins.crates_latest,
        pins.pypi_latest,
        pins.npm_latest,
        pins.base_digest_latest,
    )
    pins.DOCKERFILE = root / "Dockerfile"
    pins.crates_latest = boom
    pins.pypi_latest = lambda package: LATEST[package]
    pins.npm_latest = lambda package: LATEST[package]
    pins.base_digest_latest = lambda image, tag: LATEST["digest"]
    try:
        rc = pins.main(["--fix"])
    finally:
        (
            pins.DOCKERFILE,
            pins.crates_latest,
            pins.pypi_latest,
            pins.npm_latest,
            pins.base_digest_latest,
        ) = saved
    check("lookup failure rc", rc == 1, f"rc={rc}")
    check(
        "lookup failure write-free",
        (root / "Dockerfile").read_text() == DOCKERFILE,
    )

# Check mode still fails on ahead declared pins (red stays visible).
with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    (root / "contrib/quadlet").mkdir(parents=True)
    (root / "Dockerfile").write_text(DOCKERFILE)
    (root / "contrib/quadlet/Containerfile").write_text(QUADLET)
    saved = (
        pins.DOCKERFILE,
        pins.crates_latest,
        pins.pypi_latest,
        pins.npm_latest,
        pins.base_digest_latest,
    )
    pins.DOCKERFILE = root / "Dockerfile"
    pins.crates_latest = lambda crate: LATEST[crate]
    pins.pypi_latest = lambda package: LATEST[package]
    pins.npm_latest = lambda package: LATEST[package]
    pins.base_digest_latest = lambda image, tag: LATEST["digest"]
    try:
        rc = pins.main([])
    finally:
        (
            pins.DOCKERFILE,
            pins.crates_latest,
            pins.pypi_latest,
            pins.npm_latest,
            pins.base_digest_latest,
        ) = saved
    check("check mode ahead fails", rc == 1, f"rc={rc}")

# A malformed registry digest is a hard failure, never pinned
# verbatim into a FROM line, and writes nothing.
for malformed in ("garbage", "", "sha256:" + "b" * 64 + " AS evil", None):
    bad_digest = dict(LATEST, digest=malformed)
    rc, docker, quad = run_fix(bad_digest)
    check(f"malformed digest {malformed!r} fails", rc == 1, f"rc={rc}")
    check(
        f"malformed digest {malformed!r} write-free",
        docker == DOCKERFILE and quad == QUADLET,
    )

# A registry returning no latest version (null) is a named hard
# failure, not a crash, and writes nothing.
null_latest = dict(LATEST, geectl=None)
rc, docker, quad = run_fix(null_latest)
check("null latest fails", rc == 1, f"rc={rc}")
check("null latest write-free", docker == DOCKERFILE and quad == QUADLET)

# An absurd digit count from a registry is an unorderable version,
# not a crash.
huge = dict(LATEST, geectl="9" * 5000 + ".0")
rc, docker, quad = run_fix(huge)
check("huge-digit latest fails", rc == 1, f"rc={rc}")
check("huge-digit write-free", docker == DOCKERFILE and quad == QUADLET)

check("bad argv", pins.main(["--bogus"]) == 2)

if FAILURES:
    print(f"\n{len(FAILURES)} failure(s): {', '.join(FAILURES)}", file=sys.stderr)
    sys.exit(1)
print("\nall check-tool-pins tests passed")
