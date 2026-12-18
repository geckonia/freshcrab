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

# Tolerant [workspace.package] version read: spaces around `=` and a
# trailing comment are allowed. Anything else (no workspace table, a
# version only in [package]) yields nothing and fails closed below.
# Every match is printed, not just the first: a duplicated version
# line is a second copy, and the caller refuses anything but exactly
# one.
workspace_version() {
  sed -n '/^\[workspace\.package\]/,/^\[/s/^[[:space:]]*version[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' Cargo.toml
}

# A manifest inherits exactly when its [package] table carries one
# `version.workspace = true` and no literal `version = "..."` beside
# it. Both halves are checked: the literal alone would diverge, and
# the inheritance line beside a literal is a manifest cargo itself
# rejects, which must not read as inherited here.
inherits_workspace_version() {
  local file="$1" inherit literal
  inherit=$(sed -n '/^\[package\]/,/^\[/s/^[[:space:]]*version\.workspace[[:space:]]*=[[:space:]]*true[[:space:]]*\(#.*\)\{0,1\}$/yes/p' "$file" | grep -c . || true)
  literal=$(sed -n '/^\[package\]/,/^\[/s/^[[:space:]]*version[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' "$file" | grep -c . || true)
  [ "$inherit" -eq 1 ] && [ "$literal" -eq 0 ]
}

version=$(workspace_version)
if [ "$(printf '%s' "$version" | grep -c . || true)" -ne 1 ] || [ -z "$version" ]; then
  echo "no single [workspace.package] version found in Cargo.toml (got '$version')" >&2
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
  test -n "$released" || { echo "usage: $0 --released X.Y.Z" >&2; exit 2; }
  if [ "$version" = "$released" ]; then
    printf 'bump\n'
    exit 0
  fi
  printf 'nothing\n'
  exit 0
fi
test $# -eq 0 || { echo "usage: $0 [--released X.Y.Z]" >&2; exit 2; }
printf '%s\n' "$version"
