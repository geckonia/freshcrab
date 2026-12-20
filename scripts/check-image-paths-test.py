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


def run(tmp, workflow=WORKFLOW, dockerfile=DOCKERFILE):
    env = dict(os.environ)
    env["IMAGE_WORKFLOW_YML"] = os.path.join(tmp, "docker-image.yml")
    env["IMAGE_DOCKERFILE"] = os.path.join(tmp, "Dockerfile")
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
        # Aligned lists covering every COPY source pass; the
        # --from copy is not a build-context input.
        expect("aligned", run(tmp), 0)
        # An input in only one list is the drift this check exists
        # for: the other event would skip the image build.
        expect("gate-only entry", run(
            tmp, workflow=WORKFLOW.replace(
                "              - 'worker/brief.md'\n", "")),
            1, "worker/brief.md")
        expect("trigger-only entry", run(
            tmp, workflow=WORKFLOW.replace(
                "    paths:\n      - Dockerfile\n",
                "    paths:\n", 1)),
            1, "Dockerfile")
        # A Dockerfile COPY source outside both lists (the
        # muse-ocr template omission) fails even when the two
        # lists agree with each other.
        expect("uncovered copy source", run(
            tmp, dockerfile=DOCKERFILE +
            "COPY worker/other.md ./worker/other.md\n"),
            1, "worker/other.md")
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
            1, "docker-image.yml")
        # ADD is a build-context input like COPY.
        expect("uncovered add source", run(
            tmp, dockerfile=DOCKERFILE + "ADD worker/other.tar /opt/\n"),
            1, "worker/other.tar")
        # Negation and single-star patterns match differently in
        # the trigger and the filter; they fail closed.
        expect("negation pattern", run(
            tmp, workflow=WORKFLOW.replace(
                "'crates/**'", "'!crates/**'")),
            1, "cannot evaluate")
        expect("single-star pattern", run(
            tmp, workflow=WORKFLOW.replace(
                "'crates/**'", "'crates/*'")),
            1, "cannot evaluate")
        # A blank line inside both lists must not hide tail drift.
        expect("blank line tail drift", run(
            tmp, workflow=WORKFLOW.replace(
                "      - 'worker/brief.md'\n",
                "      - 'worker/brief.md'\n\n", 1).replace(
                "              - '.github/workflows/docker-image.yml'\n",
                "", 1)),
            1, "docker-image.yml")
        # A second paths header shadows the trigger list.
        expect("duplicate paths header", run(
            tmp, workflow="    paths:\n      - README.md\n" + WORKFLOW),
            1, "paths list")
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
            1, ".dockerignore")
        # An exact directory pattern matches no file under it in
        # either list, so it does not cover a directory COPY.
        expect("exact directory pattern", run(
            tmp, workflow=WORKFLOW.replace("'crates/**'", "crates")),
            1, "crates")
        # Glob shapes the trigger and the filter read differently
        # fail closed.
        for name, pattern in [("question glob", "worker/brief.m?"),
                              ("brace glob", "worker/{brief,other}.md")]:
            expect(name, run(
                tmp, workflow=WORKFLOW.replace(
                    "'worker/brief.md'", f"'{pattern}'")),
                1, "cannot evaluate")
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
            1, "cannot evaluate")
        expect("dot-dot pattern", run(
            tmp, workflow=WORKFLOW.replace(
                "'crates/**'", "'crates/../worker/**'")),
            1, "cannot evaluate")
        expect("variable copy source", run(
            tmp, dockerfile=DOCKERFILE +
            "COPY crates/${SUB}/other.md ./other.md\n"),
            1, "cannot evaluate")
        # A missing gate list is drift, not an empty list.
        expect("no gate list", run(
            tmp, workflow=WORKFLOW.split("jobs:")[0]),
            1, "image list")
    print("check-image-paths tests passed")


if __name__ == "__main__":
    main()
