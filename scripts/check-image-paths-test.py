#!/usr/bin/env python3
"""Tests for check-image-paths.py. Local files only; no network."""

import os
import subprocess
import sys
import tempfile

SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                      "check-image-paths.py")

WORKFLOW = """\
on:
  pull_request:
    paths:
      - Dockerfile
      - .dockerignore
      - Dockerfile.dockerignore
      - Cargo.toml
      - 'crates/**'
      - 'worker/brief.md'
      - '.github/workflows/docker-image.yml'
jobs:
  validate:
    steps:
      - uses: dorny/paths-filter@example
        with:
          filters: |
            image:
              - 'Dockerfile'
              - '.dockerignore'
              - 'Dockerfile.dockerignore'
              - 'Cargo.toml'
              - 'crates/**'
              - 'worker/brief.md'
              - '.github/workflows/docker-image.yml'
"""

DOCKERFILE = """\
COPY Cargo.toml ./
COPY crates ./crates
COPY worker/brief.md ./worker/brief.md
COPY --from=builder /src/target/release/freshcrab /usr/local/bin/freshcrab
"""


QUADLET_WORKFLOW = """\
on:
  pull_request:
    paths:
      - contrib/quadlet/**
      - .dockerignore
      - .containerignore
      - contrib/quadlet/Containerfile.dockerignore
      - Cargo.toml
      - Cargo.lock
      - crates/**
      - src/**
      - worker/**
      - .github/workflows/quadlet-image.yml
  push:
    branches:
      - main
    paths:
      - contrib/quadlet/**
      - .dockerignore
      - .containerignore
      - contrib/quadlet/Containerfile.dockerignore
      - Cargo.toml
      - Cargo.lock
      - crates/**
      - src/**
      - worker/**
      - .github/workflows/quadlet-image.yml
"""


def run(tmp, workflow=WORKFLOW, dockerfile=DOCKERFILE,
        quadlet=QUADLET_WORKFLOW):
    env = dict(os.environ)
    env["IMAGE_WORKFLOW_YML"] = os.path.join(tmp, "docker-image.yml")
    env["IMAGE_DOCKERFILE"] = os.path.join(tmp, "Dockerfile")
    env["QUADLET_WORKFLOW_YML"] = os.path.join(tmp, "quadlet-image.yml")
    with open(env["QUADLET_WORKFLOW_YML"], "w",
              encoding="utf-8") as handle:
        handle.write(quadlet)
    with open(env["IMAGE_WORKFLOW_YML"], "w", encoding="utf-8") as handle:
        handle.write(workflow)
    with open(env["IMAGE_DOCKERFILE"], "w", encoding="utf-8") as handle:
        handle.write(dockerfile)
    # The COPY sources exist in the context: Cargo.toml and
    # worker/brief.md as files, crates as a directory.
    os.makedirs(os.path.join(tmp, "worker"), exist_ok=True)
    os.makedirs(os.path.join(tmp, "crates"), exist_ok=True)
    for name in ("Cargo.toml", os.path.join("worker", "brief.md")):
        with open(os.path.join(tmp, name), "w", encoding="utf-8"):
            pass
    return subprocess.run(
        [sys.executable, SCRIPT], env=env,
        capture_output=True, text=True, check=False,
    )


def expect(name, result, code, needle=None):
    # A negative fixture asserts its diagnostic, not a bare path
    # substring: a required path (Dockerfile) or the workflow
    # filename also occurs in other failures' messages (and in
    # the error path itself), so neither proves this failure.
    # needle may be a tuple; every part must appear.
    if result.returncode != code:
        print(f"{name}: expected exit {code}, got {result.returncode}\n"
              f"stdout: {result.stdout}\nstderr: {result.stderr}",
              file=sys.stderr)
        sys.exit(1)
    needles = (needle,) if isinstance(needle, str) else needle or ()
    for part in needles:
        if part not in result.stderr:
            print(f"{name}: stderr lacks {part!r}:\n{result.stderr}",
                  file=sys.stderr)
            sys.exit(1)


def main():
    with tempfile.TemporaryDirectory() as tmp:
        # Aligned lists covering every COPY source pass; the
        # --from copy is not a build-context input.
        expect("aligned", run(tmp), 0)
        # Quadlet: worker/** in only one list, or in neither,
        # skips the image check for a worker-only change that
        # alters the embedded brief/templates.
        expect("quadlet worker push-only", run(
            tmp, quadlet=QUADLET_WORKFLOW.replace(
                "      - worker/**\n"
                "      - .github/workflows/quadlet-image.yml\n",
                "      - .github/workflows/quadlet-image.yml\n", 1)),
            1, "only in push: ['worker/**']")
        expect("quadlet worker missing", run(
            tmp, quadlet=QUADLET_WORKFLOW.replace(
                "      - worker/**\n", "")),
            1, "worker/** missing from the quadlet path lists")
        # An input in only one list is the drift this check exists
        # for: the other event would skip the image build. The
        # drifted path is not independently required, so only the
        # parity diagnostic can fail these fixtures.
        expect("pull_request-only entry", run(
            tmp, workflow=WORKFLOW.replace(
                "              - 'worker/brief.md'\n", "")),
            1, "only in pull_request: ['worker/brief.md']")
        expect("image-filter-only entry", run(
            tmp, workflow=WORKFLOW.replace(
                "      - 'worker/brief.md'\n", "", 1)),
            1, "only in image filter: ['worker/brief.md']")
        # A Dockerfile COPY source outside both lists (the
        # muse-ocr template omission) fails even when the two
        # lists agree with each other.
        expect("uncovered copy source", run(
            tmp, dockerfile=DOCKERFILE +
            "COPY worker/other.md ./worker/other.md\n"),
            1, ("COPY/ADD sources not covered by the image path "
                "lists", "['worker/other.md']"))
        # Dropping the workflow itself from both lists fails: a
        # build-job change must retrigger the build.
        expect("workflow not listed", run(
            tmp, workflow=WORKFLOW.replace(
                "      - 'worker/brief.md'\n"
                "      - '.github/workflows/docker-image.yml'\n",
                "      - 'worker/brief.md'\n", 1).replace(
                "              - 'worker/brief.md'\n"
                "              - '.github/workflows/docker-image.yml'\n",
                "              - 'worker/brief.md'\n", 1)),
            1, ": .github/workflows/docker-image.yml missing from "
               "the image path lists")
        # ADD is a build-context input like COPY.
        expect("uncovered add source", run(
            tmp, dockerfile=DOCKERFILE + "ADD worker/other.tar /opt/\n"),
            1, ("COPY/ADD sources not covered by the image path "
                "lists", "['worker/other.tar']"))
        # Negation and single-star patterns match differently in
        # the trigger and the filter; they fail closed.
        expect("negation pattern", run(
            tmp, workflow=WORKFLOW.replace(
                "'crates/**'", "'!crates/**'")),
            1, ("image path patterns this check cannot evaluate",
                "['!crates/**']"))
        expect("single-star pattern", run(
            tmp, workflow=WORKFLOW.replace(
                "'crates/**'", "'crates/*'")),
            1, ("image path patterns this check cannot evaluate",
                "['crates/*']"))
        # A blank line inside a list must not hide the entries
        # after it: the tail entry still counts for parity.
        expect("blank line tail drift", run(
            tmp, workflow=WORKFLOW.replace(
                "      - 'worker/brief.md'\n",
                "\n      - 'worker/brief.md'\n", 1).replace(
                "              - 'worker/brief.md'\n", "", 1)),
            1, "only in pull_request: ['worker/brief.md']")
        # Missing, duplicate and empty headers are distinct
        # failures with distinct diagnostics, for both lists.
        expect("missing paths header", run(
            tmp, workflow=WORKFLOW.replace("    paths:\n", "", 1)),
            1, "no pull_request paths list found")
        expect("duplicate paths header", run(
            tmp, workflow="    paths:\n      - README.md\n" + WORKFLOW),
            1, "duplicate pull_request paths list header")
        expect("empty paths list", run(
            tmp, workflow="on:\n  pull_request:\n    paths:\n"
            "jobs:\n" + WORKFLOW.split("jobs:\n", 1)[1]),
            1, "pull_request paths list is empty")
        expect("duplicate image header", run(
            tmp, workflow=WORKFLOW +
            "            image:\n              - 'README.md'\n"),
            1, "duplicate paths-filter image list header")
        expect("empty image list", run(
            tmp, workflow=WORKFLOW.split("            image:\n")[0] +
            "            image:\n"),
            1, "paths-filter image list is empty")
        # A duplicated entry inside one list is its own failure,
        # reported before parity compares the lists.
        expect("duplicate trigger entry", run(
            tmp, workflow=WORKFLOW.replace(
                "      - Cargo.toml\n",
                "      - Cargo.toml\n      - Cargo.toml\n", 1)),
            1, "duplicate entries in an image path list")
        # Parity compares sets, so a duplicated gate entry is
        # invisible to it; the duplicate check must catch it too.
        expect("duplicate gate entry", run(
            tmp, workflow=WORKFLOW.replace(
                "              - 'Cargo.toml'\n",
                "              - 'Cargo.toml'\n"
                "              - 'Cargo.toml'\n", 1)),
            1, "duplicate entries in an image path list")
        # Trailing comments are YAML-valid and pass.
        expect("trailing comments", run(
            tmp, workflow=WORKFLOW.replace(
                "    paths:\n", "    paths: # image inputs\n", 1
            ).replace("- Dockerfile\n", "- Dockerfile # the build\n", 1)),
            0)
        # Dropping .dockerignore from both lists fails: creating
        # one later would change the context without a rebuild.
        expect("dockerignore not listed", run(
            tmp, workflow=WORKFLOW.replace(
                "      - .dockerignore\n", "", 1).replace(
                "              - '.dockerignore'\n", "", 1)),
            1, ": .dockerignore missing from the image path lists")
        # The other required entries fail the same isolated way
        # when dropped from both lists.
        expect("dockerfile not listed", run(
            tmp, workflow=WORKFLOW.replace(
                "      - Dockerfile\n", "", 1).replace(
                "              - 'Dockerfile'\n", "", 1)),
            1, ": Dockerfile missing from the image path lists")
        expect("dockerfile dockerignore not listed", run(
            tmp, workflow=WORKFLOW.replace(
                "      - Dockerfile.dockerignore\n", "", 1).replace(
                "              - 'Dockerfile.dockerignore'\n", "", 1)),
            1, ": Dockerfile.dockerignore missing from the image "
               "path lists")
        # An exact directory pattern matches no file under it in
        # either list, so it does not cover a directory COPY.
        expect("exact directory pattern", run(
            tmp, workflow=WORKFLOW.replace("'crates/**'", "crates")),
            1, ("COPY/ADD sources not covered by the image path "
                "lists", "['crates']"))
        # Glob shapes the trigger and the filter read differently
        # fail closed.
        for name, pattern in [("question glob", "worker/brief.m?"),
                              ("brace glob", "worker/{brief,other}.md")]:
            expect(name, run(
                tmp, workflow=WORKFLOW.replace(
                    "'worker/brief.md'", f"'{pattern}'")),
                1, ("image path patterns this check cannot "
                    "evaluate", f"['{pattern}']"))
        # A trailing comment after a quoted item is YAML-valid.
        expect("quoted trailing comment", run(
            tmp, workflow=WORKFLOW.replace(
                "- 'crates/**'\n", "- 'crates/**' # code\n", 1)),
            0)
        # A remote ADD source and a ./ COPY source are not drift.
        expect("remote add and dot-slash copy", run(
            tmp, dockerfile=DOCKERFILE.replace(
                "COPY Cargo.toml ./", "COPY ./Cargo.toml ./") +
            "ADD https://example.com/tool.tar.gz /opt/\n"),
            0)
        # Unnormalized segments match literally in the trigger
        # and the filter, so they fail closed on both sides.
        expect("dot-dot copy source", run(
            tmp, dockerfile=DOCKERFILE +
            "COPY crates/../worker/other.md ./other.md\n"),
            1, ("COPY/ADD sources this check cannot evaluate",
                "['crates/../worker/other.md']"))
        expect("dot-dot pattern", run(
            tmp, workflow=WORKFLOW.replace(
                "'crates/**'", "'crates/../worker/**'")),
            1, ("image path patterns this check cannot evaluate",
                "['crates/../worker/**']"))
        expect("variable copy source", run(
            tmp, dockerfile=DOCKERFILE +
            "COPY crates/${SUB}/other.md ./other.md\n"),
            1, ("COPY/ADD sources this check cannot evaluate",
                "['crates/${SUB}/other.md']"))
        # A missing gate list is drift, not an empty list.
        expect("no gate list", run(
            tmp, workflow=WORKFLOW.split("jobs:")[0]),
            1, "no paths-filter image list found")
    print("check-image-paths tests passed")


if __name__ == "__main__":
    main()
