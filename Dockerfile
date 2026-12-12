# Dockerfile for freshcrab.
#
# Three stages:
#   1. builder: build the static Rust binary (cargo build --release).
#   2. skill: fetch the opensuse-packaging-skill docs from the default branch.
#   3. runtime: a minimal openSUSE image with the binary plus the distro
#      worker tools (rpmcrab, spec-cleaner, osc, bugwarden, opencode,
#      open-code-review) installed with zypper from the openSUSE repos.
#      Nothing is built from source in the runtime stage.
#
#      The runtime stage ships no sandbox tooling on purpose: no
#      `bubblewrap`, no `rpm-build`. A container refuses the mounts a
#      bwrap sandbox needs (`/proc` and `/dev/pts`), so a bwrap binary
#      could not start here; the daemon never executes package code
#      locally in any case, and `rpmspec` and `%prep` are proven by the
#      OBS build. Adding the packages would ship dead tooling.
#
# The opensuse-packaging-skill docs come from outside the distro packages
# and outside this repo; they are fetched at build time from the default
# branch of openSUSE/openSUSE-packaging-skill (see the skill stage) and
# copied into the image at /usr/share/doc/freshcrab/opensuse-packaging-skill/
# (see docs/runbook.md). Nothing about the skill fetch is pinned: no tag,
# no commit SHA - the build takes whatever the default branch carries.
# The weekly skill-tag-bump workflow (.github/workflows/skill-tag-bump.yml)
# used to bump the tag the image consumed; it has nothing to bump now and
# is left in place for a follow-up to delete or disable.
#
# Secrets stay outside the image. OBS credentials (oscrc) and the
# GitHub token are injected at run time via environment variables or a
# mounted file.

# --- Stage 1: build the static binary -------------------------------------
FROM registry.opensuse.org/opensuse/tumbleweed:latest AS builder

RUN zypper --non-interactive refresh && \
    zypper --non-interactive install --no-recommends cargo cmake rust \
    && zypper clean --all

WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
# The brief and the Muse spawn template are baked into the binary by include_str! in
# src/handover.rs, so the builder stage needs the files too.
COPY worker/brief.md ./worker/brief.md
COPY worker/muse-spawn-template.md ./worker/muse-spawn-template.md
RUN cargo build --release --locked

# --- Stage 2: fetch the packaging skill ------------------------------------
# Shallow-clone the default branch, unpinned - no tag, no commit SHA;
# the build takes whatever the branch carries. Only the nested skill dir
# (skills/opensuse-packaging/ inside the collection repo) is kept. The
# clone and its .git are discarded in this stage, so the runtime image
# carries just the skill docs.
FROM registry.opensuse.org/opensuse/tumbleweed:latest AS skill

RUN zypper --non-interactive refresh && \
    zypper --non-interactive install --no-recommends git \
    && zypper clean --all && \
    git clone --depth 1 \
        https://github.com/openSUSE/openSUSE-packaging-skill /tmp/packaging-skill && \
    cp -r /tmp/packaging-skill/skills/opensuse-packaging /skill && \
    rm -rf /tmp/packaging-skill

# --- Stage 3: runtime ------------------------------------------------------
# This stage is the worker image for the live executor: the runtime
# image plus the agent runtime and review grader below.
FROM registry.opensuse.org/opensuse/tumbleweed:latest

LABEL org.opencontainers.image.title="freshcrab"
LABEL org.opencontainers.image.description="Automatic updater and validator for openSUSE Tumbleweed/Factory"

# Worker tooling (live executor): the agent runtime and the review
# grader are distro packages, installed unpinned — the image takes
# whatever version Tumbleweed currently carries, because a pinned
# version that leaves Tumbleweed fails the build (2.4.4 did exactly
# that; open-code-review 1.14.9 was the same failure waiting to
# happen). Nothing is pinned (see docs/runbook.md).

# Worker tooling: the distro versions, from the openSUSE repos.
RUN zypper --non-interactive refresh && \
    zypper --non-interactive install --no-recommends \
        rpmcrab spec-cleaner osc bugwarden opencode open-code-review \
    && zypper clean --all

# The binary.
COPY --from=builder /src/target/release/freshcrab /usr/local/bin/freshcrab

# Tool inventory (live executor): every tool the agent brief names
# must be present in the worker image with a working --version
# (smoke tests only — no tool is pinned to a version). Otherwise
# the build fails.
RUN set -euo pipefail; \
    for tool in rpmcrab spec-cleaner osc bugwarden ocr opencode freshcrab; do \
        command -v "${tool}" >/dev/null || { echo "worker image: ${tool} missing" >&2; exit 1; }; \
    done; \
    opencode --version || { echo "worker image: opencode --version failed" >&2; exit 1; }; \
    ocr --version || { echo "worker image: ocr --version failed" >&2; exit 1; }; \
    freshcrab --version || { echo "worker image: freshcrab --version failed" >&2; exit 1; }; \
    rpmcrab --version || { echo "worker image: rpmcrab --version failed" >&2; exit 1; }; \
    spec-cleaner --version || { echo "worker image: spec-cleaner --version failed" >&2; exit 1; }

# The opensuse-packaging-skill docs (fetched at build time, see the skill stage).
COPY --from=skill /skill /usr/share/doc/freshcrab/opensuse-packaging-skill

# Verify the skill docs landed: a COPY from an empty stage dir would
# otherwise pass silently, leaving the agent with no skill to read.
RUN test -s /usr/share/doc/freshcrab/opensuse-packaging-skill/SKILL.md || { echo "worker image: packaging-skill docs missing SKILL.md" >&2; exit 1; }; \
    test -d /usr/share/doc/freshcrab/opensuse-packaging-skill/references || { echo "worker image: packaging-skill docs missing references/" >&2; exit 1; }

WORKDIR /app
COPY config.yaml /app/config.yaml

ENTRYPOINT ["freshcrab"]
CMD ["--config", "/app/config.yaml"]
