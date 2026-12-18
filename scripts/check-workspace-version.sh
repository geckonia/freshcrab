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

# Manifests are parsed with tomllib (python3.11+), not pattern-matched:
# every form TOML accepts — quoted keys and table headers, either
# quote style, dotted keys, inline tables, a literal hidden behind a
# multiline string — reads the same way cargo reads it, and a
# duplicated key is a parse error. A parse failure, a missing table
# or a non-string version yields nothing and fails closed below
# (same rule as scripts/bump-version.sh). The decoded version
# is validated with a fullmatch before it is printed: the caller
# reads it through shell command substitution, which strips
# trailing newlines, so a version carrying one would otherwise
# read as a clean X.Y.Z.
workspace_version() {
  python3 - <<'PYEOF'
import re
import tomllib

try:
    with open("Cargo.toml", "rb") as fh:
        version = tomllib.load(fh)["workspace"]["package"]["version"]
except Exception:
    raise SystemExit(0)
if isinstance(version, str) and re.fullmatch(
    r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)", version
):
    print(version)
PYEOF
}

# A manifest inherits exactly when its package version is the
# inheritance table and nothing else: `version.workspace = true` in
# any TOML spelling parses to that table, a literal version parses
# to a string, and a literal beside the inheritance line does not
# parse at all. The bool check is exact: `version.workspace = 1`
# parses to an int, which cargo rejects and Python would equate
# with True.
inherits_workspace_version() {
  python3 - "$1" <<'PYEOF'
import sys
import tomllib

try:
    with open(sys.argv[1], "rb") as fh:
        version = tomllib.load(fh)["package"]["version"]
except Exception:
    raise SystemExit(1)
ok = (
    isinstance(version, dict)
    and len(version) == 1
    and version.get("workspace") is True
)
raise SystemExit(0 if ok else 1)
PYEOF
}

version=$(workspace_version)
# Count lines, empty ones included: an empty version, or one
# carrying a newline, is not a single X.Y.Z version.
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
