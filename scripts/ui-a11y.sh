#!/usr/bin/env bash
# Static accessibility and HTML standards gate for the
# operator UI: render every page from the canned test
# fixtures, then validate the rendered HTML with
# html-validate (tools/ui-a11y, presets recommended +
# document + a11y). Server-rendered pages make the static
# check deterministic: no browser, no network beyond the
# one-time npm install. Colour contrast is pinned
# separately by the theme tests; this gate judges markup
# structure, document requirements and the WCAG rules
# html-validate can decide statically. It does not judge
# rendered layout, focus order in a live browser, or
# screen-reader behaviour.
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

FRESHCRAB_A11Y_DUMP_DIR="$dump" cargo test -q -p freshcrab-ui \
    --test webui --test auth a11y_dump -- --ignored

tools="$root/tools/ui-a11y"
if command -v node >/dev/null 2>&1 && command -v npm >/dev/null 2>&1; then
    # Reinstall when the installed validator is absent or
    # its version differs from the exact pin, so a
    # Dependabot bump never validates with the old binary.
    want="$(sed -n 's/.*"html-validate": "\([^"]*\)".*/\1/p' "$tools/package.json")"
    have=""
    if [ -x "$tools/node_modules/.bin/html-validate" ]; then
        have="$("$tools/node_modules/.bin/html-validate" --version 2>/dev/null || true)"
    fi
    if [ "$have" != "$want" ]; then
        (cd "$tools" && npm ci --ignore-scripts --no-audit --no-fund)
    fi
    "$tools/node_modules/.bin/html-validate" \
        --config "$tools/.htmlvalidate.json" "$dump"/*.html
elif command -v podman >/dev/null 2>&1; then
    # Pinned by digest: the same node the lockfile was
    # generated with. npm ci runs in the container against
    # the mounted tools tree; the dump mounts read-only.
    image="docker.io/library/node:22-bookworm-slim@sha256:7711aab0bb9feb387d3485569ee37afd3be7f3570d4d861566dded8a5a75b574"
    podman run --rm \
        -v "$tools:/work" -v "$dump:/dump:ro" -w /work "$image" \
        sh -c 'npm ci --ignore-scripts --no-audit --no-fund >/dev/null &&
            ./node_modules/.bin/html-validate --config .htmlvalidate.json /dump/*.html'
else
    echo "ui-a11y: need node/npm or podman to run html-validate" >&2
    exit 1
fi
