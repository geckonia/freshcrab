#!/usr/bin/env bash
# Static accessibility and HTML standards gate for the
# operator UI: render the operator pages and sections
# from the canned test fixtures, then validate the
# rendered HTML with html-validate (tools/ui-a11y,
# presets recommended + document + a11y). The dump tests
# seed and assert every section they cover, and this
# script asserts the exact dump file set, so a page or
# section cannot drop out of the gate silently.
# Server-rendered pages make the static check
# deterministic in structure: no browser. Colour
# contrast is pinned separately by the theme tests; this
# gate judges markup structure, document requirements
# and the WCAG rules html-validate can decide
# statically. It does not judge rendered layout, focus
# order in a live browser, or screen-reader behaviour.
#
# The validator installs once per lockfile: when the
# installed version matches the exact pin and the
# lockfile stamp matches, no install runs and the gate
# works offline. The podman fallback validates with no
# network and read-only mounts; its first use may pull
# the pinned node image and run the install.
#
# Run from anywhere; exits nonzero on any violation.
# Needs cargo plus node/npm, or podman for the pinned
# node image fallback.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"

# The dump lives under the repo root, not TMPDIR: the
# podman fallback mounts it into the node container, and
# the podman machine shares the home tree, not /tmp.
dump="$(mktemp -d "$root/.ui-a11y-dump.XXXXXX")"
trap 'rm -rf "$dump"' EXIT

FRESHCRAB_A11Y_DUMP_DIR="$dump" cargo test --locked -q \
    -p freshcrab-ui --test webui --test auth a11y_dump -- --ignored

# The exact pages the gate judges: the webui suite dumps
# the dashboard, item, activity, spend, scope and 404
# pages; the auth suite dumps the sign-in and
# daemon-unreachable pages. A missing or extra file
# fails here, before the validator runs.
expected="activity-tab.html
activity.html
budget.html
cycle.html
daemon-unreachable.html
escalated.html
held.html
hygiene.html
in-progress.html
item-incoming.html
item-review.html
item-updater.html
needs-you.html
not-found.html
orphaned.html
parked.html
queue.html
releaser.html
scope.html
sign-in-basic.html
sign-in.html
system.html"
actual="$(
    for file in "$dump"/*.html; do
        [ -e "$file" ] || continue
        basename "$file"
    done | LC_ALL=C sort
)"
if [ "$actual" != "$expected" ]; then
    echo "ui-a11y: dump file set differs from the expected pages" >&2
    echo "--- expected ---" >&2
    printf '%s\n' "$expected" >&2
    echo "--- actual ---" >&2
    printf '%s\n' "$actual" >&2
    exit 1
fi

tools="$root/tools/ui-a11y"
want="$(sed -n 's/.*"html-validate": "\([^"]*\)".*/\1/p' "$tools/package.json")"
case "$want" in
    [0-9]*.[0-9]*.[0-9]*) ;;
    *)
        echo "ui-a11y: cannot parse the html-validate pin from tools/ui-a11y/package.json" >&2
        exit 1
        ;;
esac
# The stamp records which lockfile the installed tree
# came from, so a lockfile change reinstalls even when
# the validator version itself did not move.
stamp="$tools/node_modules/.freshcrab-ui-a11y-lock.sha256"
lock_sha="$(
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$tools/package-lock.json"
    else
        shasum -a 256 "$tools/package-lock.json"
    fi | cut -d' ' -f1
)"
stamp_ok() {
    [ -f "$stamp" ] && [ "$(cat "$stamp")" = "$lock_sha" ]
}

# The validator's engines field requires node
# ^22.22.0 or >=24.8.0; an older node falls
# through to the podman image instead of failing inside
# the validator.
# Probe the installed validator: a failed --version
# names the validator path and the expected version
# instead of exiting silently under set -e, and a
# version mismatch names both versions. The first
# argument is the path the diagnostic names; the rest
# is the command that runs the validator.
check_validator_version() {
    label="$1"
    shift
    if ! have="$("$@" --version)"; then
        echo "ui-a11y: $label --version failed, want html-validate $want" >&2
        exit 1
    fi
    have="${have#html-validate-}"
    if [ "$have" != "$want" ]; then
        echo "ui-a11y: installed html-validate $have at $label, want $want" >&2
        exit 1
    fi
}

node_usable() {
    command -v node >/dev/null 2>&1 || return 1
    command -v npm >/dev/null 2>&1 || return 1
    version="$(node --version)"
    version="${version#v}"
    major="${version%%.*}"
    rest="${version#*.}"
    minor="${rest%%.*}"
    case "$major.$minor" in
        *[!0-9.]* | .* | *.) return 1 ;;
    esac
    if [ "$major" -eq 22 ]; then
        [ "$minor" -ge 22 ]
    elif [ "$major" -gt 24 ]; then
        return 0
    elif [ "$major" -eq 24 ]; then
        [ "$minor" -ge 8 ]
    else
        return 1
    fi
}

if node_usable; then
    # --version prints name-version
    # (html-validate-<version>); compare the version part.
    have=""
    if [ -x "$tools/node_modules/.bin/html-validate" ]; then
        have="$("$tools/node_modules/.bin/html-validate" --version 2>/dev/null || true)"
        have="${have#html-validate-}"
    fi
    if [ "$have" != "$want" ] || ! stamp_ok; then
        (cd "$tools" && npm ci --ignore-scripts --no-audit --no-fund)
        printf '%s' "$lock_sha" >"$stamp"
        check_validator_version \
            "$tools/node_modules/.bin/html-validate" \
            "$tools/node_modules/.bin/html-validate"
    fi
    "$tools/node_modules/.bin/html-validate" \
        --config "$tools/.htmlvalidate.json" "$dump"/*.html
elif command -v podman >/dev/null 2>&1; then
    # Pinned by digest. The tools tree mounts read-only;
    # only the installed node_modules tree is writable,
    # and only during the install. Validation runs with
    # no network and every mount read-only.
    image="docker.io/library/node:22-bookworm-slim@sha256:c88745c2d38bc82ba20d2bdfdb18423b1d2b8968dbcfc6dbae140044ed14b31e"
    mkdir -p "$tools/node_modules"
    have="$(
        podman run --rm --network=none \
            -v "$tools:/work:ro" \
            -v "$tools/node_modules:/work/node_modules:ro" \
            -w /work "$image" \
            sh -c 'test -x ./node_modules/.bin/html-validate &&
                ./node_modules/.bin/html-validate --version' \
            2>/dev/null || true
    )"
    have="${have#html-validate-}"
    if [ "$have" != "$want" ] || ! stamp_ok; then
        podman run --rm \
            -e "LOCK_SHA=$lock_sha" \
            -v "$tools:/work:ro" \
            -v "$tools/node_modules:/work/node_modules" \
            -w /work "$image" \
            sh -c 'npm ci --ignore-scripts --no-audit --no-fund &&
                printf %s "$LOCK_SHA" >node_modules/.freshcrab-ui-a11y-lock.sha256'
        check_validator_version \
            "./node_modules/.bin/html-validate" \
            podman run --rm --network=none \
            -v "$tools:/work:ro" \
            -v "$tools/node_modules:/work/node_modules:ro" \
            -w /work "$image" \
            ./node_modules/.bin/html-validate
    fi
    podman run --rm --network=none \
        -v "$tools:/work:ro" \
        -v "$tools/node_modules:/work/node_modules:ro" \
        -v "$dump:/dump:ro" -w /work "$image" \
        sh -c 'exec ./node_modules/.bin/html-validate \
            --config .htmlvalidate.json /dump/*.html'
else
    echo "ui-a11y: need node ^22.22.0 or >=24.8.0 with npm, or podman" >&2
    exit 1
fi
