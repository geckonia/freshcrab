#!/usr/bin/env bash
# Print the workspace version, refusing any second copy of it.
#
# [workspace.package] in the root Cargo.toml is the single source of
# the release version; the root package, crates/freshcrab-api and
# crates/freshcrab-ui each inherit it with `version.workspace = true`
# (scripts/bump-version.sh moves the one workspace line). Release and
# image validation compare a tag against this script's output, so a
# manifest that stops inheriting — a literal version reintroduced
# beside the workspace one — fails here instead of shipping a member
# whose version can diverge from the root.
#
# Run from the repo root; prints exactly the version on stdout.
#
# With `--released X.Y.Z` (the post-release bump's current-version
# step) it prints `bump` when the workspace still carries the
# released version and `nothing` when it already moved past it. A
# manifest that does not inherit still fails closed either way: the
# bump cannot synchronize a literal it does not own.
set -euo pipefail

# No leading zeros: the same X.Y.Z shape scripts/bump-version.sh
# moves, so a version the bump would refuse cannot print here either.
semver='^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$'

# Tolerant [workspace.package] version read: spaces around the table
# name, the dotted key and `=`, either quote style for the key and
# the value, and a trailing comment are allowed — every form TOML
# itself accepts. Anything else (no workspace table, a version only
# in [package]) yields nothing and fails closed below. Every match
# is printed, not just the first: a duplicated version line is a
# second copy, and the caller refuses anything but exactly one.
workspace_version() {
  sed -n \
    -e '/^[[:space:]]*\[[[:space:]]*workspace[[:space:]]*\.[[:space:]]*package[[:space:]]*\]/,/^[[:space:]]*\[/s/^[[:space:]]*["'\'']\{0,1\}version["'\'']\{0,1\}[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' \
    -e "/^[[:space:]]*\[[[:space:]]*workspace[[:space:]]*\.[[:space:]]*package[[:space:]]*\]/,/^[[:space:]]*\[/s/^[[:space:]]*[\"']\{0,1\}version[\"']\{0,1\}[[:space:]]*=[[:space:]]*'\([^']*\)'.*/\1/p" \
    Cargo.toml
}

# A manifest inherits exactly when its [package] table carries one
# inheritance line — dotted (`version.workspace = true`, spaces
# around the dot allowed) or inline-table
# (`version = { workspace = true }`) — and no other `version` key
# beside it in any form TOML accepts (quoted key, single-quoted
# literal, `version.workspace = false`).
inherits_workspace_version() {
  local file="$1" inherit versionish
  inherit=$(sed -n \
    -e '/^[[:space:]]*\[[[:space:]]*package[[:space:]]*\]/,/^[[:space:]]*\[/s/^[[:space:]]*version[[:space:]]*\.[[:space:]]*workspace[[:space:]]*=[[:space:]]*true[[:space:]]*\(#.*\)\{0,1\}$/yes/p' \
    -e '/^[[:space:]]*\[[[:space:]]*package[[:space:]]*\]/,/^[[:space:]]*\[/s/^[[:space:]]*version[[:space:]]*=[[:space:]]*{[[:space:]]*workspace[[:space:]]*=[[:space:]]*true[[:space:]]*}[[:space:]]*\(#.*\)\{0,1\}$/yes/p' \
    "$file" | grep -c . || true)
  versionish=$(sed -n \
    -e '/^[[:space:]]*\[[[:space:]]*package[[:space:]]*\]/,/^[[:space:]]*\[/s/^[[:space:]]*["'\'']\{0,1\}version["'\'']\{0,1\}[[:space:]]*\./yes/p' \
    -e '/^[[:space:]]*\[[[:space:]]*package[[:space:]]*\]/,/^[[:space:]]*\[/s/^[[:space:]]*["'\'']\{0,1\}version["'\'']\{0,1\}[[:space:]]*=/yes/p' \
    "$file" | grep -c . || true)
  [ "$inherit" -eq 1 ] && [ "$versionish" -eq 1 ]
}

version=$(workspace_version)
# Count lines, empty ones included: a duplicated empty version
# line beside the real one is still a second copy.
if [ "$(printf '%s\n' "$version" | grep -c '' || true)" -ne 1 ] || ! [[ "$version" =~ $semver ]]; then
  echo "no single X.Y.Z [workspace.package] version found in Cargo.toml (got '$version')" >&2
  exit 1
fi
for manifest in Cargo.toml crates/freshcrab-api/Cargo.toml crates/freshcrab-ui/Cargo.toml; do
  if ! inherits_workspace_version "$manifest"; then
    echo "$manifest does not inherit the workspace version (expected version.workspace = true in [package], no literal version)" >&2
    exit 1
  fi
done
if [ "${1:-}" = "--released" ]; then
  released="${2:-}"
  if [ $# -ne 2 ] || ! [[ "$released" =~ $semver ]]; then
    echo "usage: $0 --released X.Y.Z" >&2
    exit 2
  fi
  if [ "$version" = "$released" ]; then
    printf 'bump\n'
    exit 0
  fi
  printf 'nothing\n'
  exit 0
fi
test $# -eq 0 || { echo "usage: $0 [--released X.Y.Z]" >&2; exit 2; }
printf '%s\n' "$version"
