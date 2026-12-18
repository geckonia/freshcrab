# Dockerfile for freshcrab.
#
# Four stages:
#   1. builder: build the static Rust binaries (cargo build --release):
#      freshcrab (daemon + CLI) and freshcrab-ui (dashboard).
#   2. tools: build/install the pinned validator tools (see the pins
#      below) from crates.io, PyPI, and — interim for rpmcrab — its
#      pinned release commit.
#   3. skill: fetch the opensuse-packaging-skill docs at a tagged release.
#   4. runtime: a minimal openSUSE image with the binary, the pinned
#      tools, and the remaining distro worker tools (bugwarden,
#      opencode, open-code-review) installed with zypper.
#      Nothing is built from source in the runtime stage.
#
#      The runtime stage ships no sandbox tooling on purpose: no
#      `bubblewrap`. A container refuses the mounts a bwrap sandbox
#      needs (`/proc` and `/dev/pts`), so a bwrap binary could not
#      start here; the daemon never executes package code locally in
#      any case, and `%prep` is proven by the OBS build. (`rpm-build`
#      IS present: rpmcrab links librpmbuild and its SpecCheck needs
#      it — the distro rpmcrab package pulled it in transitively, and
#      the pinned build keeps the same runtime set explicitly.)
#
# The opensuse-packaging-skill docs come from outside the distro packages
# and outside this repo; they are fetched at build time from the tagged
# release of openSUSE/openSUSE-packaging-skill (see the skill stage) and
# copied into the image at /usr/share/doc/freshcrab/opensuse-packaging-skill/
# (see docs/runbook.md). The tag is bumped by the weekly skill-tag-bump
# workflow: Dependabot's docker ecosystem tracks FROM image tags only.
# The commit SHA is pinned alongside the tag and the build verifies the
# clone matches it, so a mutable tag that moves fails the build.
#
# Secrets stay outside the image. OBS credentials and the
# GitHub token are injected at run time via environment variables.

# --- Pinned validator tooling ----------------------------------------------
# geectl, rpmcrab and spec-cleaner are pinned to defined versions, NOT
# taken from the distro, so a Tumbleweed rebuild cannot silently change
# the validator tool versions. This pins the tools, not the whole
# image: the Tumbleweed base and distro runtime libraries still float.
# Registry pins are used only where version independence is real;
# packages that must match a distro library stay distro-sourced (see
# spec-cleaner's rpm-matching dependencies below). Upgrading a tool
# is a deliberate pin bump in a PR (rpmcrab version + SHA until it is
# on crates.io), gated by CI and
# the exact-version smoke test in the runtime stage. Sources are the
# releases we shipped and tested: geectl from crates.io, spec-cleaner
# from PyPI. rpmcrab is NOT yet pinned from crates.io: crates.io still carries only 0.1.0
# (2026-09-28, owner plusky), while the current release line is 0.4.x.
# Until the crate owner publishes a current version (trusted-publishing
# workflow: geckonia/rpmcrab release.yml), rpmcrab is built --locked
# from the pinned geckonia/rpmcrab release commit as an explicit
# interim mechanism — not a crates.io pin. The commit SHA is pinned
# alongside the version (the tag is unsigned and mutable), so a moved
# tag cannot change the tool under the same version number. Replace
# the git source with `cargo install rpmcrab --version ... --locked`
# in the same change that first pins a crates.io-published version.
# spec-cleaner itself is the PyPI pin. Its rpm-matching dependencies
# are deliberately NOT pinned from PyPI: python-rpm-spec and the rpm
# Python bindings come from the distro, so they match the image's
# distro rpm. The spec-cleaner venv therefore uses
# --system-site-packages, and both the tools and runtime stages
# install the distro `python3dist(python-rpm-spec)` and
# `python3dist(rpm)` capabilities; pip sees the distro
# python-rpm-spec already satisfied and does not fetch it from PyPI.
# The same rule covers rpmcrab: its code is pinned, but it is built
# against the distro rpm-devel headers and runs against the distro
# librpm/librpmbuild from the same Tumbleweed base.
ARG GEECTL_VERSION=0.4.1
ARG RPMCRAB_VERSION=0.4.6
ARG RPMCRAB_SHA=7e4f30eababb2a127aa6937fb4e221fdef44003c
ARG SPEC_CLEANER_VERSION=1.3.3

# --- Stage 1: build the static binary -------------------------------------
FROM registry.opensuse.org/opensuse/tumbleweed:latest AS builder

RUN zypper --non-interactive refresh && \
    zypper --non-interactive install --no-recommends cargo cmake rust \
    && zypper clean --all

WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY src ./src
# The brief and the spawn/delegate templates are baked into the binary by include_str! in
# src/handover.rs, so the builder stage needs the files too.
COPY worker/brief.md ./worker/brief.md
COPY worker/muse-spawn-template.md ./worker/muse-spawn-template.md
COPY worker/muse-ocr-delegate-template.md ./worker/muse-ocr-delegate-template.md
COPY worker/external-spawn-template.md ./worker/external-spawn-template.md
COPY worker/external-delegate-template.md ./worker/external-delegate-template.md
RUN cargo build --release --locked -p freshcrab -p freshcrab-ui

# --- Stage 2: pinned validator tools ---------------------------------------
# Built/installed here so the runtime stage stays free of compilers.
# rpmcrab needs rpm-devel + clang (bindgen over the librpm headers) at
# build time and librpm at runtime (the runtime stage installs `rpm`).
FROM registry.opensuse.org/opensuse/tumbleweed:latest AS tools

ARG GEECTL_VERSION
ARG RPMCRAB_SHA
ARG SPEC_CLEANER_VERSION

RUN zypper --non-interactive refresh && \
    zypper --non-interactive install --no-recommends \
        cargo cmake rust git clang rpm-devel rpm-build \
        python3 python3-pip \
        "python3dist(python-rpm-spec)" "python3dist(rpm)" \
    && zypper clean --all

RUN cargo install geectl --version "${GEECTL_VERSION}" --locked \
        --root /opt/tools
RUN cargo install --git https://github.com/geckonia/rpmcrab \
        --rev "${RPMCRAB_SHA}" --locked --root /opt/tools rpmcrab
RUN python3 -m venv --system-site-packages /opt/spec-cleaner && \
    /opt/spec-cleaner/bin/pip install --no-cache-dir \
        "spec-cleaner==${SPEC_CLEANER_VERSION}"

# --- Stage 3: fetch the packaging skill ------------------------------------
# Shallow-clone the tagged release; only the nested skill dir
# (skills/opensuse-packaging/ inside the collection repo) is kept. The
# clone and its .git are discarded in this stage, so the runtime image
# carries just the skill docs.
FROM registry.opensuse.org/opensuse/tumbleweed:latest AS skill

ARG PACKAGING_SKILL_TAG=v4.7.1
# The commit the tag points to, pinned alongside it and verified below.
ARG PACKAGING_SKILL_SHA=4f06b530651d0059a26a8b742a7e542c25f84977

RUN zypper --non-interactive refresh && \
    zypper --non-interactive install --no-recommends git \
    && zypper clean --all && \
    git clone --depth 1 --branch "${PACKAGING_SKILL_TAG}" \
        https://github.com/openSUSE/openSUSE-packaging-skill /tmp/packaging-skill && \
    actual_sha=$(git -C /tmp/packaging-skill rev-parse HEAD); \
    if [ "${actual_sha}" != "${PACKAGING_SKILL_SHA}" ]; then \
        echo "skill tag ${PACKAGING_SKILL_TAG} resolved to ${actual_sha}, expected ${PACKAGING_SKILL_SHA} (tag moved? bump it via the skill-tag-bump workflow)" >&2; \
        exit 1; \
    fi; \
    cp -r /tmp/packaging-skill/skills/opensuse-packaging /skill && \
    rm -rf /tmp/packaging-skill

# --- Stage 4: runtime ------------------------------------------------------
# This stage is the worker image for the live executor: the runtime
# image plus the pinned validator tools and distro agent runtime below.
FROM registry.opensuse.org/opensuse/tumbleweed:latest

LABEL org.opencontainers.image.title="freshcrab"
LABEL org.opencontainers.image.description="Automatic updater and validator for openSUSE Tumbleweed/Factory"

# Worker tooling (live executor): geectl, rpmcrab and spec-cleaner are
# the pinned builds from the tools stage (see the pins at the top).
# The agent runtime, the review grader and bugwarden remain distro
# packages, installed unpinned — the image takes whatever version
# Tumbleweed currently carries, because a pinned distro version that
# leaves Tumbleweed fails the build (2.4.4 did exactly that;
# open-code-review 1.14.9 was the same failure waiting to happen).
# `python3` runs the pinned spec-cleaner venv; the distro
# python-rpm-spec and rpm Python bindings are installed alongside it
# (via their python3dist capabilities, so they track the distro
# python and rpm) because they must match the image's rpm, not a
# PyPI pin. The rest is rpmcrab's
# runtime set, explicit now that no distro rpmcrab package pulls it
# in: `rpm`/`rpm-build` provide librpm/librpmbuild (linked, and
# SpecCheck), and appstream-glib, bash, binutils, bzip2,
# checkbashisms, dash, desktop-file-utils, file, gzip, tar, xz and
# zstd are the external tools its checks shell out to — without them those checks silently
# degrade. `git-core` is explicit because geectl and the worker brief
# invoke git; it previously arrived only transitively.

ARG GEECTL_VERSION
ARG RPMCRAB_VERSION
ARG SPEC_CLEANER_VERSION

RUN zypper --non-interactive refresh && \
    zypper --non-interactive install --no-recommends \
        bugwarden opencode open-code-review python3 git-core \
        "python3dist(python-rpm-spec)" "python3dist(rpm)" \
        rpm rpm-build appstream-glib bash binutils bzip2 \
        checkbashisms dash desktop-file-utils file gzip tar xz zstd \
    && zypper clean --all

COPY --from=tools /opt/tools/bin/geectl /usr/local/bin/geectl
COPY --from=tools /opt/tools/bin/rpmcrab /usr/local/bin/rpmcrab
COPY --from=tools /opt/spec-cleaner /opt/spec-cleaner
RUN ln -s /opt/spec-cleaner/bin/spec-cleaner /usr/local/bin/spec-cleaner

# The binaries: daemon + CLI, and the standalone dashboard.
COPY --from=builder /src/target/release/freshcrab /usr/local/bin/freshcrab
COPY --from=builder /src/target/release/freshcrab-ui /usr/local/bin/freshcrab-ui

# Tool inventory (live executor): every tool the agent brief names
# must be present in the worker image, six of them must answer
# --version (opencode, ocr, freshcrab, rpmcrab, spec-cleaner,
# geectl), and the three pinned tools must answer with EXACTLY the
# pinned version — any drift fails the build. Spec-cleaner's
# rpm-matching dependencies must resolve from the distro system
# site-packages (never the venv/PyPI), and the rpm bindings version
# must equal the distro rpm package version. The resolved versions
# are also written to
# /usr/share/doc/freshcrab/worker-tool-versions.txt in the image —
# a later regression is traceable without rebuilding to inspect.
RUN set -euo pipefail; \
    for tool in rpmcrab spec-cleaner geectl bugwarden ocr opencode freshcrab freshcrab-ui git; do \
        command -v "${tool}" >/dev/null || { echo "worker image: ${tool} missing" >&2; exit 1; }; \
    done; \
    OPENCODE_VERSION="$(opencode --version)" || { echo "worker image: opencode --version failed" >&2; exit 1; }; \
    OPENCODE_VERSION="${OPENCODE_VERSION%%$'\n'*}"; \
    OCR_VERSION="$(ocr --version)" || { echo "worker image: ocr --version failed" >&2; exit 1; }; \
    OCR_VERSION="${OCR_VERSION%%$'\n'*}"; \
    FRESHCRAB_VERSION="$(freshcrab --version)" || { echo "worker image: freshcrab --version failed" >&2; exit 1; }; \
    FRESHCRAB_VERSION="${FRESHCRAB_VERSION%%$'\n'*}"; \
    FRESHCRAB_UI_VERSION="$(freshcrab-ui --version)" || { echo "worker image: freshcrab-ui --version failed" >&2; exit 1; }; \
    FRESHCRAB_UI_VERSION="${FRESHCRAB_UI_VERSION%%$'\n'*}"; \
    RPMCRAB_ACTUAL="$(rpmcrab --version)" || { echo "worker image: rpmcrab --version failed" >&2; exit 1; }; \
    RPMCRAB_ACTUAL="${RPMCRAB_ACTUAL%%$'\n'*}"; \
    [ "${RPMCRAB_ACTUAL}" = "rpmcrab ${RPMCRAB_VERSION}" ] || { echo "worker image: rpmcrab version '${RPMCRAB_ACTUAL}' != pinned ${RPMCRAB_VERSION}" >&2; exit 1; }; \
    SPEC_CLEANER_ACTUAL="$(spec-cleaner --version)" || { echo "worker image: spec-cleaner --version failed" >&2; exit 1; }; \
    SPEC_CLEANER_ACTUAL="${SPEC_CLEANER_ACTUAL%%$'\n'*}"; \
    [ "${SPEC_CLEANER_ACTUAL}" = "${SPEC_CLEANER_VERSION}" ] || { echo "worker image: spec-cleaner version '${SPEC_CLEANER_ACTUAL}' != pinned ${SPEC_CLEANER_VERSION}" >&2; exit 1; }; \
    GEECTL_ACTUAL="$(geectl --version)" || { echo "worker image: geectl --version failed" >&2; exit 1; }; \
    GEECTL_ACTUAL="${GEECTL_ACTUAL%%$'\n'*}"; \
    [ "${GEECTL_ACTUAL}" = "geectl ${GEECTL_VERSION}" ] || { echo "worker image: geectl version '${GEECTL_ACTUAL}' != pinned ${GEECTL_VERSION}" >&2; exit 1; }; \
    geectl --help >/dev/null || { echo "worker image: geectl --help failed" >&2; exit 1; }; \
    rpmcrab --help >/dev/null || { echo "worker image: rpmcrab --help failed" >&2; exit 1; }; \
    printf '%s\n' 'Name:           smoke' 'Version:        1.0' 'Release:        0' 'Summary:        Smoke package' 'License:        MIT' 'BuildArch:      noarch' '' '%description' 'Smoke.' '' '%prep' '' '%build' '' '%install' '' '%files' '' '%changelog' > /tmp/spec-cleaner-smoke.spec; \
    spec-cleaner -i --remove-groups --suse-copyright /tmp/spec-cleaner-smoke.spec >/dev/null || { echo "worker image: spec-cleaner full mode failed on a real spec" >&2; exit 1; }; \
    SPEC_CLEANER_DEPS="$(/opt/spec-cleaner/bin/python -c 'import importlib.metadata as m, pyrpm, rpm; assert not pyrpm.__file__.startswith("/opt/spec-cleaner/"), pyrpm.__file__; assert not rpm.__file__.startswith("/opt/spec-cleaner/"), rpm.__file__; print(m.version("python-rpm-spec"), rpm.__version__)')" || { echo "worker image: spec-cleaner distro dependencies failed to import from system site-packages" >&2; exit 1; }; \
    PYTHON_RPM_SPEC_VERSION="${SPEC_CLEANER_DEPS%% *}"; \
    RPM_BINDINGS_VERSION="${SPEC_CLEANER_DEPS##* }"; \
    DISTRO_RPM_VERSION="$(rpm -q --qf '%{VERSION}' rpm)" || { echo "worker image: distro rpm version lookup failed" >&2; exit 1; }; \
    [ "${RPM_BINDINGS_VERSION}" = "${DISTRO_RPM_VERSION}" ] || { echo "worker image: rpm Python bindings ${RPM_BINDINGS_VERSION} != distro rpm ${DISTRO_RPM_VERSION}" >&2; exit 1; }; \
    [ -n "${PYTHON_RPM_SPEC_VERSION}" ] || { echo "worker image: python-rpm-spec version empty" >&2; exit 1; }; \
    mkdir -p /usr/share/doc/freshcrab && \
    [ -n "${OPENCODE_VERSION}" ] || { echo "worker image: opencode --version empty" >&2; exit 1; }; \
    [ -n "${OCR_VERSION}" ] || { echo "worker image: ocr --version empty" >&2; exit 1; }; \
    { printf '%s\n' "${FRESHCRAB_VERSION}" "${FRESHCRAB_UI_VERSION}" "${GEECTL_ACTUAL}" \
        "${RPMCRAB_ACTUAL}" "spec-cleaner ${SPEC_CLEANER_ACTUAL}" \
        "python-rpm-spec ${PYTHON_RPM_SPEC_VERSION} (distro, matches rpm ${DISTRO_RPM_VERSION})" \
        "rpm Python bindings ${RPM_BINDINGS_VERSION} (distro)" \
        "${OPENCODE_VERSION}" "${OCR_VERSION}"; } \
        | tee /usr/share/doc/freshcrab/worker-tool-versions.txt

# The opensuse-packaging-skill docs (fetched at build time, see the skill stage).
COPY --from=skill /skill /usr/share/doc/freshcrab/opensuse-packaging-skill

# Verify the skill docs landed: a COPY from an empty stage dir would
# otherwise pass silently, leaving the agent with no skill to read.
RUN test -s /usr/share/doc/freshcrab/opensuse-packaging-skill/SKILL.md || { echo "worker image: packaging-skill docs missing SKILL.md" >&2; exit 1; }; \
    test -d /usr/share/doc/freshcrab/opensuse-packaging-skill/references || { echo "worker image: packaging-skill docs missing references/" >&2; exit 1; }; \
    [ -n "$(ls -A /usr/share/doc/freshcrab/opensuse-packaging-skill/references)" ] || { echo "worker image: packaging-skill docs references/ is empty" >&2; exit 1; }

WORKDIR /app
COPY config.yaml /app/config.yaml

ENTRYPOINT ["freshcrab"]
CMD ["--config", "/app/config.yaml"]
