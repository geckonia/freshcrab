#!/usr/bin/env bash
# Print the workspace version, refusing a lockstep divergence.
#
# The root package, crates/freshcrab-api and crates/freshcrab-ui
# carry one lockstep
# version (scripts/bump-version.sh moves all three). Release and image
# validation compare a tag against this script's output, so a member
# left behind by integration order fails there instead of shipping
# beside a root it does not match.
#
# Run from the repo root; prints exactly the version on stdout.
#
# With `--released X.Y.Z` (the post-release bump's current-version
# step) it prints `bump` when the root still carries the released
# version — the bump script synchronizes a lagging member from
# there — and `nothing` when both surfaces already moved past it.
# A divergence the bump cannot reach (root past the release, member
# elsewhere) still fails closed.
set -euo pipefail

# Tolerant [package] version read: spaces around `=` and a trailing
# comment are allowed. A workspace-inherited version
# (`version.workspace = true`) yields nothing and fails closed below.
manifest_version() {
  sed -n '/^\[package\]/,/^\[/s/^[[:space:]]*version[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' "$1" | head -1
}

root_version=$(manifest_version Cargo.toml)
api_version=$(manifest_version crates/freshcrab-api/Cargo.toml)
ui_version=$(manifest_version crates/freshcrab-ui/Cargo.toml)
test -n "$root_version" || { echo "no [package] version found in Cargo.toml" >&2; exit 1; }
test -n "$api_version" || { echo "no [package] version found in crates/freshcrab-api/Cargo.toml" >&2; exit 1; }
test -n "$ui_version" || { echo "no [package] version found in crates/freshcrab-ui/Cargo.toml" >&2; exit 1; }
if [ "${1:-}" = "--released" ]; then
  released="${2:-}"
  test -n "$released" || { echo "usage: $0 --released X.Y.Z" >&2; exit 2; }
  if [ "$root_version" = "$released" ]; then
    printf 'bump\n'
    exit 0
  fi
  if [ "$root_version" != "$api_version" ] || [ "$root_version" != "$ui_version" ]; then
    echo "workspace versions diverge: Cargo.toml=$root_version crates/freshcrab-api/Cargo.toml=$api_version crates/freshcrab-ui/Cargo.toml=$ui_version" >&2
    exit 1
  fi
  printf 'nothing\n'
  exit 0
fi
test $# -eq 0 || { echo "usage: $0 [--released X.Y.Z]" >&2; exit 2; }
if [ "$root_version" != "$api_version" ] || [ "$root_version" != "$ui_version" ]; then
  echo "workspace versions diverge: Cargo.toml=$root_version crates/freshcrab-api/Cargo.toml=$api_version crates/freshcrab-ui/Cargo.toml=$ui_version" >&2
  exit 1
fi
printf '%s\n' "$root_version"
