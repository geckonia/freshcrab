#!/usr/bin/env python3
"""Fail when the dependency-review licence allowlist drifts from deny.toml.

.github/workflows/lint.yml states that its
`dependency-review-allow-licenses` list mirrors the `[licenses]
allow` list in deny.toml: deny.toml is the compile-time floor
(cargo-deny in the test and freshness jobs), the lint workflow
guards the PR-time dependency graph. Two hand-maintained copies
of one policy drift silently, so this check compares them as
sets and fails on any difference in either direction. It runs in
the lint workflow itself and in test.yml (which also covers
pushes to main).

Parsing is fail-closed: anything this script cannot read exactly
as the one expected shape -- a missing or duplicated
`dependency-review-allow-licenses` line, a quoted or
block-scalar value, duplicate or empty entries, a missing `[licenses] allow` list, or per-crate
`[[licenses.exceptions]]` in deny.toml (a licence allowed there
for one crate must not silently become a global workflow allow)
-- fails the check instead of being approximated.

Overrides for tests: LICENSE_DENY_TOML, LICENSE_WORKFLOW_YML.
"""

import os
import re
import sys
import tomllib

# Anchored so `dependency-review-allow-dependencies-licenses:`
# (the per-package exception input) never matches: that list is
# PURLs, not licences.
ALLOW_LINE_RE = re.compile(
    r"^\s*dependency-review-allow-licenses: +(?P<value>\S.*?)\s*$"
)


def fail(message):
    print(message, file=sys.stderr)
    return 1


def deny_licenses(path):
    """Return (set of allowed licences, error message or None)."""
    try:
        with open(path, "rb") as handle:
            policy = tomllib.load(handle)
    except (OSError, tomllib.TOMLDecodeError) as error:
        return None, f"could not parse {path}: {error}"
    licenses = policy.get("licenses")
    if not isinstance(licenses, dict):
        return None, f"{path} has no [licenses] table"
    if licenses.get("exceptions"):
        return None, (
            f"{path} has [[licenses.exceptions]]; reconcile the "
            "per-crate exception with the dependency-review "
            "allowlist deliberately instead of mirroring it blindly"
        )
    allow = licenses.get("allow")
    if not isinstance(allow, list) or not allow:
        return None, f"{path} [licenses] allow is missing or empty"
    if not all(isinstance(item, str) and item.strip() for item in allow):
        return None, f"{path} [licenses] allow has a non-string or empty entry"
    if len(set(allow)) != len(allow):
        return None, f"{path} [licenses] allow has duplicate entries"
    return set(allow), None


def workflow_licenses(path):
    """Return (set of allowed licences, error message or None)."""
    try:
        with open(path, encoding="utf-8") as handle:
            lines = handle.read().splitlines()
    except (OSError, UnicodeDecodeError) as error:
        return None, f"could not read {path}: {error}"
    values = [
        match.group("value")
        for line in lines
        if (match := ALLOW_LINE_RE.match(line))
    ]
    if len(values) != 1:
        return None, (
            f"expected exactly one dependency-review-allow-licenses "
            f"line in {path}, found {len(values)}"
        )
    value = values[0]
    # Only the plain comma-separated scalar is the mirrored shape;
    # quotes, flow collections, block scalars and trailing comments
    # would need real YAML semantics, so refuse them outright.
    if any(char in value for char in "\"'[]{}|>#" ):
        return None, (
            f"dependency-review-allow-licenses in {path} is not a plain "
            f"comma-separated list: {value!r}"
        )
    entries = [entry.strip() for entry in value.split(",")]
    if not all(entries):
        return None, (
            f"dependency-review-allow-licenses in {path} has an empty entry"
        )
    if len(set(entries)) != len(entries):
        return None, (
            f"dependency-review-allow-licenses in {path} has duplicate entries"
        )
    return set(entries), None


def main():
    deny_path = os.environ.get("LICENSE_DENY_TOML", "deny.toml")
    workflow_path = os.environ.get(
        "LICENSE_WORKFLOW_YML", ".github/workflows/lint.yml"
    )
    deny, error = deny_licenses(deny_path)
    if error:
        return fail(error)
    workflow, error = workflow_licenses(workflow_path)
    if error:
        return fail(error)
    if deny == workflow:
        print(
            f"licence allowlists agree ({len(deny)} licences): "
            f"{deny_path} == {workflow_path}"
        )
        return 0
    lines = [
        "licence allowlist drift: the "
        "dependency-review-allow-licenses list does not mirror deny.toml "
        "[licenses] allow."
    ]
    if missing := sorted(deny - workflow):
        lines.append(
            f"  in {deny_path} but not in {workflow_path}: "
            + ", ".join(missing)
        )
    if extra := sorted(workflow - deny):
        lines.append(
            f"  in {workflow_path} but not in {deny_path}: "
            + ", ".join(extra)
        )
    lines.append(
        "Update both lists together; deny.toml is the floor and "
        "the workflow must not be weaker or stronger than it."
    )
    return fail("\n".join(lines))


if __name__ == "__main__":
    sys.exit(main())
