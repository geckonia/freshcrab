#!/usr/bin/env python3
"""Tests for check-license-allowlist.py. Local files only; no network."""

import os
import subprocess
import sys
import tempfile

SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                      "check-license-allowlist.py")

DENY = """\
[licenses]
allow = [
    "Apache-2.0",
    "Apache-2.0 WITH LLVM-exception",
    "BSD-2-Clause",
    "MIT",
]
"""

WORKFLOW = """\
jobs:
  lint:
    steps:
      - uses: example/lint@v1
        with:
          dependency-review-allow-licenses: MIT, Apache-2.0, BSD-2-Clause, Apache-2.0 WITH LLVM-exception
          dependency-review-allow-dependencies-licenses: 'pkg:cargo/r-efi'
"""


def run(tmp, deny=DENY, workflow=WORKFLOW):
    env = dict(os.environ)
    env["LICENSE_DENY_TOML"] = os.path.join(tmp, "deny.toml")
    env["LICENSE_WORKFLOW_YML"] = os.path.join(tmp, "lint.yml")
    with open(env["LICENSE_DENY_TOML"], "w", encoding="utf-8") as handle:
        handle.write(deny)
    with open(env["LICENSE_WORKFLOW_YML"], "w", encoding="utf-8") as handle:
        handle.write(workflow)
    return subprocess.run(
        [sys.executable, SCRIPT], env=env,
        capture_output=True, text=True, check=False,
    )


def expect(name, result, code, needle=None):
    if result.returncode != code:
        print(f"{name}: expected exit {code}, got {result.returncode}\n"
              f"stdout: {result.stdout}\nstderr: {result.stderr}",
              file=sys.stderr)
        sys.exit(1)
    if needle and needle not in result.stderr:
        print(f"{name}: stderr lacks {needle!r}:\n{result.stderr}",
              file=sys.stderr)
        sys.exit(1)


def main():
    with tempfile.TemporaryDirectory() as tmp:
        # Same set in a different order passes; the per-package
        # The dependency-review-allow-dependencies-licenses line
        # is not the allowlist.
        expect("matching", run(tmp), 0)
        # A licence allowed in deny.toml but missing from the
        # workflow (the BSD-2-Clause drift) fails, naming it.
        expect("missing from workflow", run(
            tmp, workflow=WORKFLOW.replace("BSD-2-Clause, ", "")),
            1, "BSD-2-Clause")
        # A licence allowed only in the workflow fails too: the
        # PR-time guard must not diverge from the floor either.
        expect("extra in workflow", run(
            tmp, workflow=WORKFLOW.replace(
                "dependency-review-allow-licenses: MIT,",
                "dependency-review-allow-licenses: ISC, MIT,")),
            1, "ISC")
        # Duplicates on either side fail instead of being deduped.
        expect("duplicate in workflow", run(
            tmp, workflow=WORKFLOW.replace(
                "dependency-review-allow-licenses: MIT,",
                "dependency-review-allow-licenses: MIT, MIT,")),
            1, "duplicate")
        expect("duplicate in deny", run(
            tmp, deny=DENY.replace('"MIT",', '"MIT",\n    "MIT",')),
            1, "duplicate")
        # A trailing comma is an empty entry, not a licence.
        expect("empty entry", run(
            tmp, workflow=WORKFLOW.replace(
                "LLVM-exception\n", "LLVM-exception,\n")),
            1, "empty entry")
        # Missing or duplicated dependency-review-allow-licenses
        # lines fail closed.
        expect("missing line", run(
            tmp, workflow="jobs: {}\n"), 1, "exactly one")
        expect("two lines", run(
            tmp, workflow=WORKFLOW
                + "          dependency-review-allow-licenses: MIT\n"),
            1, "exactly one")
        # A quoted value is not the plain mirrored shape.
        expect("quoted value", run(
            tmp, workflow=WORKFLOW.replace(
                "dependency-review-allow-licenses: MIT,",
                "dependency-review-allow-licenses: 'MIT,")),
            1, "plain")
        # No space after the colon is not a YAML mapping entry.
        expect("no colon space", run(
            tmp, workflow=WORKFLOW.replace(
                "dependency-review-allow-licenses: MIT,",
                "dependency-review-allow-licenses:MIT")),
            1, "exactly one")
        # Unparsable deny.toml and a missing allow list fail.
        expect("bad toml", run(tmp, deny="[licenses\n"), 1, "could not parse")
        expect("no allow", run(tmp, deny="[licenses]\n"), 1, "missing or empty")
        # Per-crate exceptions must be reconciled deliberately.
        expect("exceptions", run(
            tmp, deny=DENY + '\n[[licenses.exceptions]]\n'
            'allow = ["LGPL-2.1-only"]\nname = "example"\n'),
            1, "exceptions")
    print("check-license-allowlist tests passed")


if __name__ == "__main__":
    main()
