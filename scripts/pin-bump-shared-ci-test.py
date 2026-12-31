#!/usr/bin/env python3
"""Tests for the shared-ci pin-bump parser.

The shared-ci entry's two commands share one parser,
scripts/pin-bump-shared-ci.py; it is run against fixture
workflow trees in a temp dir, so the exact code the weekly
bump runs is what is tested. No network and no repo files
are touched.

Run: python3 scripts/pin-bump-shared-ci-test.py
"""

import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PIN_BUMP = ROOT / ".github" / "workflows" / "maintenance.yml"
OLD_SHA = "a" * 40
NEW_SHA = "b" * 40
FAILURES = []


def check(name, condition, detail=""):
    if condition:
        print(f"ok: {name}")
    else:
        FAILURES.append(name)
        print(f"FAIL: {name} {detail}")


SCRIPT = ROOT / "scripts" / "pin-bump-shared-ci.py"

# The workflow's two commands are this script's two modes,
# so detection and rewriting share the one parser.
PIN_BUMP_TEXT = PIN_BUMP.read_text(encoding="utf-8")
check(
    "workflow commands share the parser script",
    '"current-command": "python3 scripts/pin-bump-shared-ci.py current"'
    in PIN_BUMP_TEXT
    and '"update-command": "python3 scripts/pin-bump-shared-ci.py update"'
    in PIN_BUMP_TEXT,
)


def run(mode, files, env=None):
    with tempfile.TemporaryDirectory() as tmp:
        workflows = Path(tmp) / ".github" / "workflows"
        for name, content in files.items():
            path = workflows / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.open("w", encoding="utf-8", newline="").write(content)
        result = subprocess.run(
            [sys.executable, str(SCRIPT), mode],
            cwd=tmp,
            env={**os.environ, **(env or {})},
            capture_output=True,
            text=True,
        )
        after = {
            name: (workflows / name).open(encoding="utf-8", newline="").read()
            for name in files
        }
        return result, after


def uses(sha=OLD_SHA, version="v3.5.0"):
    return f"      - uses: geckonia/shared-ci-actions/lint@{sha} # {version}\n"


def checkout(ref_line, before=(), after=()):
    lines = ["      - uses: actions/checkout@" + "c" * 40 + " # v7.0.1\n"]
    lines.append("        with:\n")
    for key in before:
        lines.append(f"          {key}\n")
    lines.append("          repository: geckonia/shared-ci-actions\n")
    for key in after:
        lines.append(f"          {key}\n")
    lines.append(ref_line)
    return "".join(lines)


ENV = {"LATEST": "v3.7.0", "SHA": NEW_SHA}

# Only the checkout ref is behind, with path between repository
# and ref: current must report the checkout's version, and the
# update must rewrite it.
files = {
    "a.yml": uses(NEW_SHA, "v3.7.0")
    + checkout(
        f"          ref: {OLD_SHA} # v3.5.0\n", after=["path: .shared-ci-actions"]
    )
}
result, _ = run("current", files)
check(
    "current sees stale checkout ref",
    result.returncode == 0 and result.stdout.strip() == "v3.5.0",
    result.stdout + result.stderr,
)
result, after = run("update", files, ENV)
check(
    "update rewrites checkout ref behind path",
    result.returncode == 0
    and f"ref: {NEW_SHA} # v3.7.0" in after["a.yml"]
    and OLD_SHA not in after["a.yml"],
    result.stdout + result.stderr,
)

# Ref before repository, path between them.
files = {
    "a.yml": "      - uses: actions/checkout@" + "c" * 40 + " # v7.0.1\n"
    "        with:\n"
    f"          ref: {OLD_SHA} # v3.5.0\n"
    "          path: .shared-ci-actions\n"
    "          repository: geckonia/shared-ci-actions\n"
}
result, _ = run("current", files)
check(
    "current sees ref before repository",
    result.returncode == 0 and result.stdout.strip() == "v3.5.0",
    result.stdout + result.stderr,
)
result, after = run("update", files, ENV)
check(
    "update rewrites ref before repository",
    result.returncode == 0 and f"ref: {NEW_SHA} # v3.7.0" in after["a.yml"],
    result.stdout + result.stderr,
)

# Tag-form uses pin beside a SHA pin: rewritten to the target,
# not left behind.
files = {
    "a.yml": uses()
    + "      - uses: geckonia/shared-ci-actions/gate@v3.6.0\n"
    + "      - uses: geckonia/shared-ci-actions@v3.4.0\n"
}
result, _ = run("current", files)
check(
    "current sees tag-form pins",
    result.returncode == 0 and result.stdout.strip() == "v3.4.0",
    result.stdout + result.stderr,
)
result, after = run("update", files, ENV)
check(
    "update rewrites tag-form pins",
    result.returncode == 0
    and "@v3" not in after["a.yml"]
    and after["a.yml"].count(f"@{NEW_SHA} # v3.7.0") == 3,
    result.stdout + result.stderr,
)

# Flow-style checkout mapping.
files = {
    "a.yml": uses(NEW_SHA, "v3.7.0")
    + "      - uses: actions/checkout@" + "c" * 40 + " # v7.0.1\n"
    + "        with: {repository: geckonia/shared-ci-actions, "
    + f"path: .shared-ci-actions, ref: {OLD_SHA}}} # v3.5.0\n"
}
result, _ = run("current", files)
check(
    "current sees flow-style checkout",
    result.returncode == 0 and result.stdout.strip() == "v3.5.0",
    result.stdout + result.stderr,
)
result, after = run("update", files, ENV)
check(
    "update rewrites flow-style checkout",
    result.returncode == 0 and f"ref: {NEW_SHA}}}" in after["a.yml"],
    result.stdout + result.stderr,
)

# A pin the rewrite must not touch (prose comment) fails the
# update and leaves every file unchanged.
files = {
    "a.yml": uses()
    + f"      - uses: geckonia/shared-ci-actions/gate@{OLD_SHA} # pinned for reasons\n"
}
result, after = run("update", files, ENV)
check(
    "update rejects unrewritable pin untouched",
    result.returncode != 0 and after == files,
    result.stdout + result.stderr,
)

# Checkout without a ref is an unpinned checkout: both fail.
files = {"a.yml": checkout("", after=["path: .shared-ci-actions"])}
result, _ = run("current", files)
check("current rejects checkout without ref", result.returncode != 0)
result, after = run("update", files, ENV)
check(
    "update rejects checkout without ref",
    result.returncode != 0 and after == files,
    result.stdout + result.stderr,
)

# SHA pin without a version comment: current fails closed
# instead of reporting a newer pin as the oldest.
files = {
    "a.yml": uses(NEW_SHA, "v3.7.0")
    + f"      - uses: geckonia/shared-ci-actions/gate@{OLD_SHA}\n"
}
result, _ = run("current", files)
check("current rejects unversioned pin", result.returncode != 0)
result, after = run("update", files, ENV)
check(
    "update versions an uncommented pin",
    result.returncode == 0
    and f"gate@{NEW_SHA} # v3.7.0" in after["a.yml"],
    result.stdout + result.stderr,
)

# Only top-level workflow files are scanned, matching the
# updater: a nested stale pin is invisible to both.
files = {
    "a.yml": uses(NEW_SHA, "v3.7.0"),
    "sub/b.yml": uses(),
}
result, _ = run("current", files)
check(
    "current scans top-level only",
    result.returncode == 0 and result.stdout.strip() == "v3.7.0",
    result.stdout + result.stderr,
)


# Quoted uses pins keep their closing quote.
files = {
    "a.yml": f'      - uses: "geckonia/shared-ci-actions/lint@{OLD_SHA}" # v3.5.0\n'
    + f"      - uses: 'geckonia/shared-ci-actions/gate@{OLD_SHA}' # v3.5.0\n"
}
result, after = run("update", files, ENV)
check(
    "update rewrites quoted uses pins closed",
    result.returncode == 0
    and f'"geckonia/shared-ci-actions/lint@{NEW_SHA}" # v3.7.0' in after["a.yml"]
    and f"'geckonia/shared-ci-actions/gate@{NEW_SHA}' # v3.7.0" in after["a.yml"],
    result.stdout + result.stderr,
)

# Version comment disagreeing with a tag-form value fails closed.
files = {"a.yml": "      - uses: geckonia/shared-ci-actions/lint@v3.5.0 # v3.7.0\n"}
result, _ = run("current", files)
check("current rejects tag/comment mismatch", result.returncode != 0)

# Multi-line flow checkout is refused, not invisible.
files = {
    "a.yml": uses(NEW_SHA, "v3.7.0")
    + "      - uses: actions/checkout@" + "c" * 40 + " # v7.0.1\n"
    + "        with: {\n"
    + "          repository: geckonia/shared-ci-actions,\n"
    + f"          ref: {OLD_SHA}}}\n"
}
result, _ = run("current", files)
check("current rejects multi-line flow checkout", result.returncode != 0)
result, after = run("update", files, ENV)
check(
    "update rejects multi-line flow checkout untouched",
    result.returncode != 0 and after == files,
    result.stdout + result.stderr,
)

# Quoted checkout keys are enumerated and rewritten.
files = {
    "a.yml": "      - uses: actions/checkout@" + "c" * 40 + " # v7.0.1\n"
    + "        with:\n"
    + '          "repository": geckonia/shared-ci-actions\n'
    + f'          "ref": {OLD_SHA} # v3.5.0\n'
}
result, _ = run("current", files)
check(
    "current sees quoted checkout keys",
    result.returncode == 0 and result.stdout.strip() == "v3.5.0",
    result.stdout + result.stderr,
)
result, after = run("update", files, ENV)
check(
    "update rewrites quoted checkout keys",
    result.returncode == 0 and f"ref: {NEW_SHA} # v3.7.0" in after["a.yml"],
    result.stdout + result.stderr,
)

# Flow checkout with a prose comment is rejected untouched,
# not given a second comment.
files = {
    "a.yml": uses()
    + "      - uses: actions/checkout@" + "c" * 40 + " # v7.0.1\n"
    + "        with: {repository: geckonia/shared-ci-actions, "
    + f"ref: {OLD_SHA}}} # pinned for reasons\n"
}
result, after = run("update", files, ENV)
check(
    "update rejects flow prose comment untouched",
    result.returncode != 0 and after == files,
    result.stdout + result.stderr,
)

# A branch-name pin is not silently converted to a release pin.
files = {"a.yml": "      - uses: geckonia/shared-ci-actions/lint@main\n"}
result, after = run("update", files, ENV)
check(
    "update rejects branch pin untouched",
    result.returncode != 0 and after == files,
    result.stdout + result.stderr,
)

# A branch pin carrying a valid version comment must not let
# current report that version and exit as up to date: both
# forms fail closed before the comment is trusted.
files = {
    "a.yml": uses(NEW_SHA, "v3.7.0")
    + checkout("          ref: main # v3.7.0\n")
}
result, _ = run("current", files)
check("current rejects branch checkout ref with version comment", result.returncode != 0)
files = {
    "a.yml": uses(NEW_SHA, "v3.7.0")
    + "      - uses: geckonia/shared-ci-actions/lint@main # v3.7.0\n"
}
result, _ = run("current", files)
check("current rejects branch uses pin with version comment", result.returncode != 0)

# CRLF line endings survive a rewrite.
files = {"a.yml": uses().replace("\n", "\r\n")}
result, after = run("update", files, ENV)
check(
    "update preserves CRLF",
    result.returncode == 0 and after["a.yml"].count("\r\n") == 1 and "\n" not in after["a.yml"].replace("\r\n", ""),
    result.stdout + result.stderr,
)


# Mentions that are not checkout pins do not fail the check,
# and a similarly named fork repository is not our pin.
files = {
    "a.yml": uses(NEW_SHA, "v3.7.0")
    + "      # repository: geckonia/shared-ci-actions\n"
    + "      - run: echo repository: geckonia/shared-ci-actions\n"
    + "      - uses: actions/checkout@" + "c" * 40 + " # v7.0.1\n"
    + "        with:\n"
    + "          repository: geckonia/shared-ci-actions-fork\n"
    + f"          ref: {OLD_SHA} # v3.5.0\n"
}
result, _ = run("current", files)
check(
    "current ignores mentions and fork checkout",
    result.returncode == 0 and result.stdout.strip() == "v3.7.0",
    result.stdout + result.stderr,
)
result, after = run("update", files, ENV)
check(
    "update leaves fork checkout alone",
    result.returncode == 0 and f"ref: {OLD_SHA} # v3.5.0" in after["a.yml"],
    result.stdout + result.stderr,
)

# Quoted uses pin without a comment rewrites like unquoted.
files = {"a.yml": f'      - uses: "geckonia/shared-ci-actions/lint@{OLD_SHA}"\n'}
result, after = run("update", files, ENV)
check(
    "update rewrites quoted uncommented uses",
    result.returncode == 0
    and f'"geckonia/shared-ci-actions/lint@{NEW_SHA}" # v3.7.0' in after["a.yml"],
    result.stdout + result.stderr,
)

# A *-ref key before ref in flow mapping is not the ref pin.
files = {
    "a.yml": uses(NEW_SHA, "v3.7.0")
    + "      - uses: actions/checkout@" + "c" * 40 + " # v7.0.1\n"
    + "        with: {repository: geckonia/shared-ci-actions, "
    + f"my-ref: {NEW_SHA}, ref: {OLD_SHA}}} # v3.5.0\n"
}
result, after = run("update", files, ENV)
check(
    "update rewrites real flow ref after *-ref key",
    result.returncode == 0 and f"ref: {NEW_SHA}}}" in after["a.yml"],
    result.stdout + result.stderr,
)

# Mixed line endings are preserved per line.
files = {"a.yml": uses() + uses().replace("\n", "\r\n")}
result, after = run("update", files, ENV)
check(
    "update preserves mixed line endings",
    result.returncode == 0
    and after["a.yml"].count("\r\n") == 1
    and after["a.yml"].count("\n") == 2,
    result.stdout + result.stderr,
)

# Whole flow-step checkout: only this checkout is behind, in
# tag form and in SHA-plus-comment form. Current must report
# its version and the update must rewrite it, not leave the
# stale checkout invisible beside current uses pins.
for ref, suffix in ((f"ref: v3.5.0", "tag"), (f"ref: {OLD_SHA}", "sha")):
    comment = " # v3.5.0" if suffix == "sha" else ""
    files = {
        "a.yml": uses(NEW_SHA, "v3.7.0")
        + "      - { uses: actions/checkout@v7, with: { repository: "
        + f"geckonia/shared-ci-actions, {ref} }} }}{comment}\n"
    }
    result, _ = run("current", files)
    check(
        f"current sees flow-step checkout ({suffix})",
        result.returncode == 0 and result.stdout.strip() == "v3.5.0",
        result.stdout + result.stderr,
    )
    result, after = run("update", files, ENV)
    check(
        f"update rewrites flow-step checkout ({suffix})",
        result.returncode == 0
        and f"ref: {NEW_SHA} }} }} # v3.7.0" in after["a.yml"]
        and "v3.5.0" not in after["a.yml"],
        result.stdout + result.stderr,
    )


# Whole flow-step uses pin: only this pin is behind. Current
# must report its version and the update must rewrite it.
files = {
    "a.yml": uses(NEW_SHA, "v3.7.0")
    + "      - { uses: geckonia/shared-ci-actions/lint@v3.5.0 }\n"
}
result, _ = run("current", files)
check(
    "current sees flow-step uses pin",
    result.returncode == 0 and result.stdout.strip() == "v3.5.0",
    result.stdout + result.stderr,
)
result, after = run("update", files, ENV)
check(
    "update rewrites flow-step uses pin",
    result.returncode == 0
    and f"uses: geckonia/shared-ci-actions/lint@{NEW_SHA} }} # v3.7.0" in after["a.yml"]
    and "v3.5.0" not in after["a.yml"],
    result.stdout + result.stderr,
)


# A quoted # in a flow-step name is not a comment: the pin
# after it is still seen and rewritten.
files = {
    "a.yml": uses(NEW_SHA, "v3.7.0")
    + '      - { name: "build #42", uses: geckonia/shared-ci-actions/gate@v3.5.0 }\n'
}
result, _ = run("current", files)
check(
    "current sees flow pin after quoted hash",
    result.returncode == 0 and result.stdout.strip() == "v3.5.0",
    result.stdout + result.stderr,
)
result, after = run("update", files, ENV)
check(
    "update rewrites flow pin after quoted hash",
    result.returncode == 0 and "v3.5.0" not in after["a.yml"],
    result.stdout + result.stderr,
)


if FAILURES:
    raise SystemExit(f"{len(FAILURES)} failures: {FAILURES}")
print("all shared-ci pin-bump tests passed")
