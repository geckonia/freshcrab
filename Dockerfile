# Dockerfile for freshcrab.
#
# Four stages:
#   1. builder: build the static Rust binaries (cargo build --release):
#      freshcrab (daemon + CLI) and freshcrab-ui (dashboard).
#   2. tools: build/install the pinned worker tools (see the pins
#      below) from crates.io, PyPI and npm.
#   3. skill: fetch the opensuse-packaging-skill docs at a tagged release.
#   4. runtime: a minimal openSUSE image with the binary and the
#      pinned tools. Distro packages provide runtime libraries and
#      the external tools rpmcrab shells out to.
#      Nothing is built from source in the runtime stage.
#
#      The runtime stage ships no sandbox tooling on purpose: no
#      `bubblewrap`. A container refuses the mounts a bwrap sandbox
#      needs (`/proc` and `/dev/pts`), so a bwrap binary could not
#      start here; the daemon never executes package code locally in
#      any case, and `%prep` is proven by the OBS build. (`rpm-build`
#      IS present: rpmcrab links librpmbuild and its SpecCheck needs
#      it; the runtime stage keeps that runtime set explicit.)
#
# The opensuse-packaging-skill docs come from outside the distro packages
# and outside this repo; they are fetched at build time from the tagged
# release of openSUSE/openSUSE-packaging-skill (see the skill stage) and
# copied into the image at /usr/share/doc/freshcrab/opensuse-packaging-skill/
# (see docs/runbook.md). The tag is bumped by the weekly skill-tag-bump
# workflow: Dependabot cannot track a git tag fetched in a build stage.
# The commit SHA is pinned alongside the tag and the build verifies the
# clone matches it, so a mutable tag that moves fails the build.
#
# Secrets stay outside the image. Credentials (OBS, Gitea, the
# GitHub/GitLab tokens, the Bugzilla/Redmine/Jira source keys,
# the webhook URLs, the provider key) are injected at run time
# via environment variables: the daemon holds the forge tokens
# and source keys, and the worker container receives only the
# model provider key plus a per-run broker token — OBS
# operations go through the daemon broker, so no OBS
# credential enters the worker.

# --- Pinned worker tooling -------------------------------------------------
# Exact pins from crates.io/PyPI/npm, not distro packages: a
# Tumbleweed rebuild must not change tool versions. The Tumbleweed
# base floats on latest (rolling distro); fixed bases stay
# digest-pinned. Dependabot cannot see the version ARGs:
# tool-pin-bump bumps pins behind their registry, freshness fails
# on a pin differing from registry latest. Registry pins only
# where version independence is real; rpm-matching dependencies
# stay distro-sourced. The agent runtime is not shipped here.
# spec-cleaner venv uses --system-site-packages so pip uses the
# distro python-rpm-spec/rpm bindings matching the image rpm.
# rpmcrab builds against distro rpm-devel, runs on distro librpm.
ARG GEECTL_VERSION=0.4.8
ARG RPMCRAB_VERSION=0.4.8
ARG SPEC_CLEANER_VERSION=1.3.3
ARG OPEN_CODE_REVIEW_VERSION=1.15.1

# --- Stage 1: build the static binary -------------------------------------
FROM registry.opensuse.org/opensuse/tumbleweed:latest AS builder

RUN zypper --non-interactive refresh && \
    zypper --non-interactive install --allow-downgrade --no-recommends cargo cmake rust \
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

# --- Stage 2: pinned worker tools ------------------------------------------
# Built/installed here so the runtime stage stays free of compilers.
# rpmcrab needs rpm-devel + clang (bindgen over the librpm headers) at
# build time and librpm at runtime (the runtime stage installs `rpm`).
FROM registry.opensuse.org/opensuse/tumbleweed:latest AS tools

ARG GEECTL_VERSION
ARG RPMCRAB_VERSION
ARG SPEC_CLEANER_VERSION
ARG OPEN_CODE_REVIEW_VERSION

RUN zypper --non-interactive refresh && \
    zypper --non-interactive install --allow-downgrade --no-recommends \
        cargo cmake rust clang rpm-devel rpm-build \
        python3 python3-pip nodejs npm \
        "python3dist(python-rpm-spec)" "python3dist(rpm)" \
    && zypper clean --all

RUN cargo install geectl --version "${GEECTL_VERSION}" --locked \
        --root /opt/tools
RUN cargo install rpmcrab --version "${RPMCRAB_VERSION}" --locked \
        --root /opt/tools
# open-code-review is a Node launcher, so the runtime stage
# installs nodejs (not npm) and sets OCR_NO_UPDATE=1: the tool
# otherwise self-updates past its pin.
RUN npm install -g --prefix /opt/npm-tools \
        "@alibaba-group/open-code-review@${OPEN_CODE_REVIEW_VERSION}" \
    && npm cache clean --force
RUN python3 -m venv --system-site-packages /opt/spec-cleaner && \
    /opt/spec-cleaner/bin/pip install --no-cache-dir \
        "spec-cleaner==${SPEC_CLEANER_VERSION}"

# --- Stage 3: fetch the packaging skill ------------------------------------
# Shallow-clone the tagged release; only the nested skill dir
# (skills/opensuse-packaging/ inside the collection repo) is kept. The
# clone and its .git are discarded in this stage, so the runtime image
# carries just the skill docs.
FROM registry.opensuse.org/opensuse/tumbleweed:latest AS skill

ARG PACKAGING_SKILL_TAG=v4.10.2
# The commit the tag points to, pinned alongside it and verified below.
ARG PACKAGING_SKILL_SHA=97f1a30ffec38a55118a64c2214872fda282916c

RUN zypper --non-interactive refresh && \
    zypper --non-interactive install --allow-downgrade --no-recommends git \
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
# image plus the pinned worker tools below.
FROM registry.opensuse.org/opensuse/tumbleweed:latest

LABEL org.opencontainers.image.title="freshcrab"
LABEL org.opencontainers.image.description="Automatic updater and validator for openSUSE Tumbleweed/Factory"

# Worker tooling (live executor): geectl, rpmcrab, spec-cleaner
# and open-code-review are the pinned builds
# from the tools stage (see the pins at the top). `nodejs` runs the
# open-code-review launcher. `python3` runs the pinned spec-cleaner
# venv; the distro
# python-rpm-spec and rpm Python bindings are installed alongside it
# (via their python3dist capabilities, so they track the distro
# python and rpm) because they must match the image's rpm, not a
# PyPI pin. The rest is rpmcrab's
# runtime set, explicit now that no distro rpmcrab package pulls it
# in: `openssh-clients` provides `ssh`, `ssh-keygen` and
# `ssh-add`: geectl's Signature auth shells out to ssh-keygen
# for signing and ssh-add for listing agent keys (`ssh-add
# -L`) when the key is selected by fingerprint, and git's ssh
# transport shells out to ssh (with its security-key and
# PKCS#11 helpers) for working-copy clone/fetch/push —
# without them a Signature-only deployment cannot
# authenticate and an ssh-transport write cannot run, from
# the daemon or the worker. `rpm`/`rpm-build` provide
# librpm/librpmbuild (linked, and SpecCheck), and
# appstream-glib, bash, binutils, bzip2,
# checkbashisms, dash, desktop-file-utils, file, gzip, tar, xz and
# zstd are the external tools its checks shell out to — without them those checks silently
# degrade. `git-core` is explicit because geectl and the worker brief
# invoke git; it previously arrived only transitively.

ARG GEECTL_VERSION
ARG RPMCRAB_VERSION
ARG SPEC_CLEANER_VERSION
ARG OPEN_CODE_REVIEW_VERSION

ENV OCR_NO_UPDATE=1

RUN zypper --non-interactive refresh && \
    zypper --non-interactive install --allow-downgrade --no-recommends \
        python3 nodejs git-core openssh-clients \
        "python3dist(python-rpm-spec)" "python3dist(rpm)" \
        rpm rpm-build appstream-glib bash binutils bzip2 \
        checkbashisms dash desktop-file-utils file gzip tar xz zstd \
    && zypper clean --all

COPY --from=tools /opt/tools/bin/geectl /usr/local/bin/geectl
COPY --from=tools /opt/tools/bin/rpmcrab /usr/local/bin/rpmcrab
COPY --from=tools /opt/spec-cleaner /opt/spec-cleaner
COPY --from=tools /opt/npm-tools /opt/npm-tools
RUN ln -s /opt/spec-cleaner/bin/spec-cleaner /usr/local/bin/spec-cleaner && \
    ln -s /opt/npm-tools/bin/ocr /usr/local/bin/ocr

# The binaries: daemon + CLI, and the standalone dashboard.
COPY --from=builder /src/target/release/freshcrab /usr/local/bin/freshcrab
COPY --from=builder /src/target/release/freshcrab-ui /usr/local/bin/freshcrab-ui

# Tool inventory (live executor): every tool the agent brief names
# must be present in the worker image; bugwarden and opencode
# must be absent (independent container / deployment runtime).
# Five of the present tools must answer
# --version (ocr, freshcrab, rpmcrab, spec-cleaner,
# geectl), and every pinned tool must answer with
# EXACTLY the pinned version — any drift fails the build.
# Spec-cleaner's
# rpm-matching dependencies must resolve from the distro system
# site-packages (never the venv/PyPI), and the rpm bindings version
# must equal the distro rpm package version. The resolved versions
# are also written to
# /usr/share/doc/freshcrab/worker-tool-versions.txt in the image —
# a later regression is traceable without rebuilding to inspect.
RUN set -euo pipefail; \
    for tool in rpmcrab spec-cleaner geectl ocr freshcrab freshcrab-ui git ssh ssh-keygen ssh-add; do \
        command -v "${tool}" >/dev/null || { echo "worker image: ${tool} missing" >&2; exit 1; }; \
    done; \
    for tool in bugwarden opencode; do \
        if command -v "${tool}" >/dev/null; then echo "worker image: ${tool} must not be installed" >&2; exit 1; fi; \
    done; \
    OCR_ACTUAL="$(ocr --version)" || { echo "worker image: ocr --version failed" >&2; exit 1; }; \
    OCR_ACTUAL="${OCR_ACTUAL%%$'\n'*}"; \
    case "${OCR_ACTUAL}" in "open-code-review v${OPEN_CODE_REVIEW_VERSION} "*) ;; *) echo "worker image: ocr version '${OCR_ACTUAL}' != pinned ${OPEN_CODE_REVIEW_VERSION}" >&2; exit 1;; esac; \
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
    { set -eu; rm -rf /tmp/ssh-smoke; mkdir /tmp/ssh-smoke; ssh-keygen -q -t ed25519 -N '' -f /tmp/ssh-smoke/key; printf freshcrab-smoke >/tmp/ssh-smoke/msg; ssh-keygen -q -Y sign -f /tmp/ssh-smoke/key -n freshcrab-smoke /tmp/ssh-smoke/msg; test -s /tmp/ssh-smoke/msg.sig; { env -u SSH_AUTH_SOCK ssh-add -L 2>&1 || true; } | grep -q 'Could not open a connection to your authentication agent'; ssh -V >/tmp/ssh-smoke/ssh-version 2>&1; test -s /tmp/ssh-smoke/ssh-version; ssh -G smoke.invalid >/tmp/ssh-smoke/ssh-config; test -s /tmp/ssh-smoke/ssh-config; { /usr/libexec/ssh/ssh-sk-helper -x </dev/null 2>&1 || true; } | grep -qFx 'usage: ssh-sk-helper [-v]'; { /usr/libexec/ssh/ssh-pkcs11-helper -x </dev/null 2>&1 || true; } | grep -qFx 'usage: ssh-pkcs11-helper [-v]'; rm -rf /tmp/ssh-smoke; } || { echo "worker image: ssh offline smoke failed" >&2; exit 1; }; \
    rpmcrab --help >/dev/null || { echo "worker image: rpmcrab --help failed" >&2; exit 1; }; \
    printf '%s\n' 'Name:           smoke' 'Version:        1.0' 'Release:        0' 'Summary:        Smoke package' 'License:        MIT' 'BuildArch:      noarch' '' '%description' 'Smoke.' '' '%prep' '' '%build' '' '%install' '' '%files' '' '%changelog' > /tmp/spec-cleaner-smoke.spec; \
    spec-cleaner -i --remove-groups --suse-copyright /tmp/spec-cleaner-smoke.spec >/dev/null || { echo "worker image: spec-cleaner full mode failed on a real spec" >&2; exit 1; }; \
    rm -f /tmp/spec-cleaner-smoke.spec; \
    SPEC_CLEANER_DEPS="$(/opt/spec-cleaner/bin/python -c 'import importlib.metadata as m, pyrpm, rpm; assert not pyrpm.__file__.startswith("/opt/spec-cleaner/"), pyrpm.__file__; assert not rpm.__file__.startswith("/opt/spec-cleaner/"), rpm.__file__; print(m.version("python-rpm-spec"), rpm.__version__)')" || { echo "worker image: spec-cleaner distro dependencies failed to import from system site-packages" >&2; exit 1; }; \
    PYTHON_RPM_SPEC_VERSION="${SPEC_CLEANER_DEPS%% *}"; \
    RPM_BINDINGS_VERSION="${SPEC_CLEANER_DEPS##* }"; \
    DISTRO_RPM_VERSION="$(rpm -q --qf '%{VERSION}' rpm)" || { echo "worker image: distro rpm version lookup failed" >&2; exit 1; }; \
    [ "${RPM_BINDINGS_VERSION}" = "${DISTRO_RPM_VERSION}" ] || { echo "worker image: rpm Python bindings ${RPM_BINDINGS_VERSION} != distro rpm ${DISTRO_RPM_VERSION}" >&2; exit 1; }; \
    [ -n "${PYTHON_RPM_SPEC_VERSION}" ] || { echo "worker image: python-rpm-spec version empty" >&2; exit 1; }; \
    mkdir -p /usr/share/doc/freshcrab && \
    [ -n "${OCR_ACTUAL}" ] || { echo "worker image: ocr --version empty" >&2; exit 1; }; \
    { printf '%s\n' "${FRESHCRAB_VERSION}" "${FRESHCRAB_UI_VERSION}" "${GEECTL_ACTUAL}" \
        "${RPMCRAB_ACTUAL}" "spec-cleaner ${SPEC_CLEANER_ACTUAL}" \
        "python-rpm-spec ${PYTHON_RPM_SPEC_VERSION} (distro, matches rpm ${DISTRO_RPM_VERSION})" \
        "rpm Python bindings ${RPM_BINDINGS_VERSION} (distro)" \
        "${OCR_ACTUAL}"; } \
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
