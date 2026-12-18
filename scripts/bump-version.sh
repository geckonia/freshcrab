#!/usr/bin/env bash
# Move every release-version surface to a new version in one step.
#
# Usage: scripts/bump-version.sh X.Y.Z
#
# [workspace.package] in Cargo.toml is the single source of the
# release version; the root package, freshcrab-api and freshcrab-ui
# inherit it with `version.workspace = true`, so the version surfaces
# are exactly three: that one workspace line, the freshcrab,
# freshcrab-api and freshcrab-ui entries in Cargo.lock, and the man
# pages under man/, which stamp the version in their `.TH` header.
# README.md and docs/ carry no version copy: the published image is
# named with the placeholder tag `ghcr.io/geckonia/freshcrab:vX.Y.Z`
# and the reader substitutes the latest release, so there is no doc
# sentence to rewrite and no doc tag that can lag a release. The
# stale check below is scoped to the release surfaces — the places
# this repo publishes its own version (markdown anywhere, docs/,
# contrib/, completions/, man/ and scripts/) — and confirms no old
# version copy survives there; code, tests and CI configuration carry
# unrelated versions that can equal this repo's by coincidence, so
# they are not grepped for the old version. A second check refuses
# any concrete freshcrab image tag or digest pin anywhere outside
# source and test trees, at any age and precision: the placeholder
# is the only version form the docs may carry, so a concrete tag
# or digest is a pinned copy whether it lags the old version,
# equals it, or runs ahead.
# The script rewrites the workspace line
# and regenerates the pages, then verifies the result, so a
# half-applied bump fails here rather than riding along in a
# version-bump PR. A manifest that stops inheriting the workspace
# version fails closed before anything is edited: a literal version
# beside the workspace one is a second copy this script does not own.
set -euo pipefail

# No leading zeros: Cargo rejects them, and only after the tree is edited.
semver='^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$'

new="${1:-}"
if [ $# -ne 1 ] || ! [[ "$new" =~ $semver ]]; then
  echo "usage: $0 X.Y.Z" >&2
  exit 2
fi

cd "$(git rev-parse --show-toplevel)"

# Standalone robustness: the tree must be clean before the bump.
# (In the release workflow the checkout is fresh, so the precondition
# is a no-op there; it protects a developer running the script by hand.)
if [ -n "$(git status --porcelain)" ]; then
  echo "refusing to bump: the tree has uncommitted changes" >&2
  exit 1
fi

# One EXIT cleanup for the whole script: it removes every tempfile
# the script creates and, on any nonzero exit, restores the four
# version surfaces. EXIT (not ERR) is what makes explicit `exit 1`
# validation failures restore too — ERR never fires for an explicit
# exit, so a post-edit drift/mismatch/stale failure would leave a
# dirty tree behind. Installed after the clean-tree precondition: a
# failure before this point has edited nothing, so there is nothing
# to restore.
subst_tmp=""
stale_tmp=""
tag_tmp=""
gen_tmp=""
cleanup() {
  local rc=$?
  if [ -n "$subst_tmp" ]; then rm -f "$subst_tmp"; fi
  if [ -n "$stale_tmp" ]; then rm -f "$stale_tmp"; fi
  if [ -n "$tag_tmp" ]; then rm -f "$tag_tmp"; fi
  if [ -n "$gen_tmp" ]; then rm -rf "$gen_tmp"; fi
  if [ "$rc" -ne 0 ]; then
    # One file at a time: a single checkout naming a surface that is
    # not in the index (no Cargo.lock yet, say) restores neither.
    git checkout -- Cargo.toml 2>/dev/null || true
    git checkout -- crates/freshcrab-api/Cargo.toml 2>/dev/null || true
    git checkout -- crates/freshcrab-ui/Cargo.toml 2>/dev/null || true
    git checkout -- Cargo.lock 2>/dev/null || true
    # The regenerated pages are restored the same way. The tree was
    # clean at entry (see the precondition above), so any untracked
    # file under man/ was created by this run and is removed with it.
    git checkout -- man/ 2>/dev/null || true
    git clean -f man/ 2>/dev/null || true
  fi
}
trap cleanup EXIT

# Manifests are parsed with tomllib (python3.11+), not pattern-matched:
# every form TOML accepts — quoted keys and table headers, either
# quote style, dotted keys, inline tables, a literal hidden behind a
# multiline string — reads the same way cargo reads it, and a
# duplicated key is a parse error. A parse failure, a missing table
# or a non-string version yields nothing and fails closed below
# (same rule as scripts/check-workspace-version.sh). The decoded version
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

old=$(workspace_version)
# Count lines, empty ones included: an empty version, or one
# carrying a newline, is not a single X.Y.Z version.
if [ "$(printf '%s\n' "$old" | grep -c '' || true)" -ne 1 ] || ! [[ "$old" =~ $semver ]]; then
  echo "no single X.Y.Z [workspace.package] version found in Cargo.toml (got '$old')" >&2
  exit 1
fi
for manifest in Cargo.toml crates/freshcrab-api/Cargo.toml crates/freshcrab-ui/Cargo.toml; do
  if ! inherits_workspace_version "$manifest"; then
    echo "$manifest does not inherit the workspace version (expected version.workspace = true in [package], no literal version)" >&2
    exit 1
  fi
done

# Lock entries are parsed with tomllib like the manifests, scoped
# to the exact package name so the freshcrab entry can never satisfy
# the freshcrab-api read or the reverse. A second lock entry under a
# workspace crate's name (a registry dependency that happens to
# share it) would make the read ambiguous: which entry cargo moves
# is then not the one verified. Refuse anything but exactly one
# entry per crate, in any TOML spelling of the name line. Each
# decoded version is validated with a fullmatch before it is
# printed, for the same command-substitution reason as the
# workspace version above; an invalid version prints empty, so
# the entry still counts here and fails the X.Y.Z check below
# instead of vanishing from the count.
read_lock_entries() {
  python3 - <<'PYEOF'
import re
import tomllib

try:
    with open("Cargo.lock", "rb") as fh:
        packages = tomllib.load(fh)["package"]
except Exception:
    raise SystemExit(0)
for package in packages:
    if isinstance(package, dict) and package.get("name") in (
        "freshcrab",
        "freshcrab-api",
        "freshcrab-ui",
    ):
        version = package.get("version", "")
        if not isinstance(version, str) or not re.fullmatch(
            r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)", version
        ):
            version = ""
        print(package["name"], version)
PYEOF
}
lock_entries=$(read_lock_entries)
lock_version() {
  printf '%s\n' "$lock_entries" | sed -n "s/^$1 //p"
}
for crate in freshcrab freshcrab-api freshcrab-ui; do
  entries=$(printf '%s\n' "$lock_entries" | grep -c "^$crate " || true)
  if [ "$entries" -ne 1 ]; then
    echo "expected exactly one Cargo.lock entry for $crate (got $entries)" >&2
    exit 1
  fi
done
locked_old=$(lock_version freshcrab)
api_locked_old=$(lock_version freshcrab-api)
ui_locked_old=$(lock_version freshcrab-ui)
if ! [[ "$locked_old" =~ $semver ]] || ! [[ "$api_locked_old" =~ $semver ]] || ! [[ "$ui_locked_old" =~ $semver ]]; then
  echo "no X.Y.Z lock entries found in Cargo.lock (got freshcrab=$locked_old freshcrab-api=$api_locked_old freshcrab-ui=$ui_locked_old)" >&2
  exit 1
fi

# Numeric X.Y.Z comparison, portable unlike sort -V. Components
# compare by length, then lexically: both sides passed the semver
# check above (no leading zeros), so that is numeric order at any
# magnitude, where bash arithmetic would overflow and wrap a huge
# component negative. version_gt A B succeeds exactly when A > B.
component_gt() {
  if [ "${#1}" -ne "${#2}" ]; then
    [ "${#1}" -gt "${#2}" ]
  else
    [[ "$1" > "$2" ]]
  fi
}
version_gt() {
  local a1 a2 a3 b1 b2 b3
  IFS=. read -r a1 a2 a3 <<<"$1"
  IFS=. read -r b1 b2 b3 <<<"$2"
  if [ "$a1" != "$b1" ]; then
    component_gt "$a1" "$b1"
  elif [ "$a2" != "$b2" ]; then
    component_gt "$a2" "$b2"
  else
    component_gt "$a3" "$b3"
  fi
}
if ! version_gt "$new" "$old"; then
  echo "refusing to move $old to $new: the version only moves forward" >&2
  exit 1
fi
# The lock entries move with the workspace version, but they can lag
# it when a workspace bump lands beside a lockfile that has not moved
# yet. Synchronize each lock entry from its own current version; an
# entry already past the target would be a downgrade, so refuse
# before editing anything.
for surface in "Cargo.lock freshcrab:$locked_old" "Cargo.lock freshcrab-api:$api_locked_old" "Cargo.lock freshcrab-ui:$ui_locked_old"; do
  if version_gt "${surface##*:}" "$new"; then
    echo "refusing to downgrade ${surface%:*} from ${surface##*:} to $new" >&2
    exit 1
  fi
done

# In-place edit without GNU sed -i; `cat >` keeps the file's mode.
subst() { # sed-script file
  local tmp
  tmp=$(mktemp)
  # Registered with the script-wide EXIT cleanup, not a trap of its
  # own (which would replace it): a failure mid-call still removes
  # the tempfile, and so does any later failure.
  subst_tmp="$tmp"
  sed "$1" "$2" >"$tmp"
  cat "$tmp" >"$2"
  rm -f "$tmp"
  subst_tmp=""
}

old_re=${old//./\\.}

# Rewrite the one workspace line in whichever quote style it
# carries; the key's own quoting rides in the captured prefix. A
# workspace version written as a dotted or inline-table key parses
# above but matches no line here, so the diff guard below refuses
# the bump and restores the tree rather than guessing at the edit.
ws_range='/^[[:space:]]*\[[[:space:]]*["'\'']\{0,1\}workspace["'\'']\{0,1\}[[:space:]]*\.[[:space:]]*["'\'']\{0,1\}package["'\'']\{0,1\}[[:space:]]*\]/,/^[[:space:]]*\[/'
subst "${ws_range}s/^\([[:space:]]*[\"']\{0,1\}version[\"']\{0,1\}[[:space:]]*=[[:space:]]*\)\"$old_re\"\(.*\)/\1\"$new\"\2/; ${ws_range}s/^\([[:space:]]*[\"']\{0,1\}version[\"']\{0,1\}[[:space:]]*=[[:space:]]*\)'$old_re'\(.*\)/\1'$new'\2/" Cargo.toml

# -p freshcrab -p freshcrab-api -p freshcrab-ui updates only the
# workspace crates'
# lock entries; dependencies stay put. Anything more (a newer cargo
# rewriting the lock format, say) is out of scope for a version bump.
cargo update -p freshcrab -p freshcrab-api -p freshcrab-ui --quiet
# Compare against HEAD, not the worktree: a staged pre-existing edit
# would otherwise evade the check. Each surface must move exactly its
# version line when it was not already at the target, and not at all
# when it was; anything more is out of scope for a bump.
diff_lines() {
  local lines
  lines=$(git diff HEAD --numstat -- "$1" | cut -f1-2)
  printf '%s' "${lines:-$(printf '0\t0')}"
}
expected_lock=0
[ "$locked_old" != "$new" ] && expected_lock=$((expected_lock + 1))
[ "$api_locked_old" != "$new" ] && expected_lock=$((expected_lock + 1))
[ "$ui_locked_old" != "$new" ] && expected_lock=$((expected_lock + 1))
toml_diff=$(diff_lines Cargo.toml)
api_toml_diff=$(diff_lines crates/freshcrab-api/Cargo.toml)
ui_toml_diff=$(diff_lines crates/freshcrab-ui/Cargo.toml)
lock_diff=$(diff_lines Cargo.lock)
# The member manifests carry no version copy, so they must not move
# at all; anything more is out of scope for a bump.
if [ "$toml_diff" != "$(printf '1\t1')" ] || [ "$api_toml_diff" != "$(printf '0\t0')" ] || [ "$ui_toml_diff" != "$(printf '0\t0')" ] || [ "$lock_diff" != "$(printf '%s\t%s' "$expected_lock" "$expected_lock")" ]; then
  echo "version surfaces changed beyond the version lines (Cargo.toml=$toml_diff crates/freshcrab-api/Cargo.toml=$api_toml_diff crates/freshcrab-ui/Cargo.toml=$ui_toml_diff Cargo.lock=$lock_diff):" >&2
  git diff HEAD -- Cargo.toml crates/freshcrab-api/Cargo.toml crates/freshcrab-ui/Cargo.toml Cargo.lock >&2
  exit 1
fi

# The man pages stamp the version in their `.TH` header, so they are
# a version surface too — regenerated, never edited: the generator is
# the single source of truth for their content (the assets-drift job
# fails if the committed pages differ from a fresh generation).
# Generate into a temp dir and copy only the pages over; the
# completions carry no version string and stay untouched. This runs
# after the manifest edits, so the generator builds against the new
# version.
gen_tmp=$(mktemp -d)
cargo run --locked --quiet --features gen --bin freshcrab-gen -- "$gen_tmp"
cp "$gen_tmp"/man/*.1 man/
# Prune pages the generator no longer produces, mirroring the
# generator pruning of stale pages: a removed command leaves no orphan
# page behind.
for page in man/*.1; do
  [ -f "$gen_tmp/man/$(basename "$page")" ] || rm -f "$page"
done

# Verify the workspace line carries the new version, every manifest
# still inherits it, and the lock entries moved with it. The man
# pages are covered by the stale-version grep below, not by this
# check.
manifest=$(workspace_version)
# Cargo rewrote the lock above; re-read its entries before verifying.
lock_entries=$(read_lock_entries)
locked=$(lock_version freshcrab)
api_locked=$(lock_version freshcrab-api)
ui_locked=$(lock_version freshcrab-ui)
if [ "$manifest" != "$new" ] || [ "$locked" != "$new" ] || [ "$api_locked" != "$new" ] || [ "$ui_locked" != "$new" ]; then
  echo "version mismatch after bump: Cargo.toml=$manifest Cargo.lock=$locked/$api_locked/$ui_locked (expected $new)" >&2
  exit 1
fi
for manifest_file in Cargo.toml crates/freshcrab-api/Cargo.toml crates/freshcrab-ui/Cargo.toml; do
  if ! inherits_workspace_version "$manifest_file"; then
    echo "$manifest_file does not inherit the workspace version after the bump" >&2
    exit 1
  fi
done
# Lock entries can start diverged from the workspace version, so
# there is no single old version: run the stale check for each
# distinct surface old, skipping a surface already at the target
# (its version is the new one, which the surfaces legitimately
# carry after the bump).
#
# The grep is scoped to the release surfaces (markdown anywhere in
# the tree, worker/ templates included, plus docs/, contrib/,
# completions/, man/, scripts/): the places this repo publishes
# its own version. It is deliberately not repo-wide.
# Source, tests and .github/ carry unrelated version strings — a
# dependency pin, a fixture, an action version — that can equal
# this repo's version by coincidence, and grepping them would fail
# a bump on a string that is not a copy of this version at all.
# Cargo.toml and Cargo.lock are verified directly above, and their
# other version strings are dependency versions, so they are not
# grepped either. The man pages are in scope: regenerated above,
# they must not retain the old stamp.
#
# Markdown anywhere means every markdown extension in any case
# spelling, plus the extensionless changelog-style files (and
# their plain-text or markup-suffixed forms) that carry release
# notes without an extension to match on. The set is enumerated
# here in full: a spelling left out of the list is a surface the
# check does not grep.
stale_surfaces=(docs contrib completions man scripts)
for stale_ext in md markdown mdx mdown mdwn mkd mkdn mkdown mdtxt mdtext mdc livemd ronn scd qmd rmd workbook; do
  stale_surfaces+=(":(glob,icase)**/*.$stale_ext")
done
for stale_doc in CHANGELOG CHANGES HISTORY NEWS README CONTRIBUTING INSTALL; do
  stale_surfaces+=(
    ":(glob,icase)**/$stale_doc"
    ":(glob,icase)**/$stale_doc.txt"
    ":(glob,icase)**/$stale_doc.rst"
    ":(glob,icase)**/$stale_doc.adoc"
  )
done
check_stale_version() {
  local check_old="$1"
  local check_old_re=${check_old//./\\.}
  # git grep exits 1 on no match (clean) and 0 on a match (stale), but
  # 2-plus on a real error (bad pathspec, corrupt index): only exit 1
  # is tolerated, anything else fails loudly.
  stale_tmp=$(mktemp)
  stale_rc=0
  # The old version must match as a whole token, not a substring: a
  # plain -F search also matches longer versions that merely contain
  # it (a 10.x release contains the 0.x string). The ERE requires a
  # non-digit, non-dot (or a line edge) on both sides, so a v-prefixed
  # or quoted occurrence still matches while the longer one does not.
  # There is no image-tag exception: the docs carry the placeholder
  # tag, so an exact `freshcrab:v<old>` reference on a release
  # surface is a stale copy like any other. That exception is what
  # let the docs pin lag two releases unnoticed.
  git grep -E -n "(^|[^0-9.])$check_old_re([^0-9.]|$)" -- "${stale_surfaces[@]}" >"$stale_tmp" || stale_rc=$?
  if [ "$stale_rc" -gt 1 ]; then
    echo "stale-version check failed (git grep exit $stale_rc)" >&2
    exit 1
  fi
  if [ -s "$stale_tmp" ]; then
    # A binary hit reports only `Binary file <path> matches`, with no
    # line to filter: it cannot be exonerated, so it fails closed.
    binary_rc=0
    grep -q '^Binary file .* matches$' "$stale_tmp" || binary_rc=$?
    if [ "$binary_rc" -gt 1 ]; then
      echo "stale-version check failed (grep exit $binary_rc)" >&2
      exit 1
    fi
    if [ "$binary_rc" -eq 0 ]; then
      echo "old version $check_old still appears in a binary file:" >&2
      grep '^Binary file .* matches$' "$stale_tmp" >&2
      exit 1
    fi
    echo "old version $check_old still appears in:" >&2
    cut -d: -f1 "$stale_tmp" | uniq >&2
    exit 1
  fi
  rm -f "$stale_tmp"
  stale_tmp=""
}
seen_olds=" "
for check_old in "$old" "$locked_old" "$api_locked_old" "$ui_locked_old"; do
  [ "$check_old" = "$new" ] && continue
  case "$seen_olds" in
    *" $check_old "*) continue ;;
  esac
  seen_olds="$seen_olds$check_old "
  check_stale_version "$check_old"
done

# The old-version grep above cannot see a concrete image tag that
# lags further than the old version (the docs once pinned a tag two
# releases behind the tree, and no bump ever grepped for it), nor
# one that runs ahead of it. So refuse any concrete freshcrab image
# tag — `freshcrab:v<version>`, `freshcrab-ui:v<version>` or the
# locally built `freshcrab-worker:v<version>` at any precision (vX
# and vX.Y pin a release line just as surely), and the bare form
# without the `v` at any precision — and any digest pin, which pins
# the exact image without naming a version at all: a sha256, sha384
# or sha512 digest in any algorithm or hex case or length, alone or
# beside any tag. A floating or placeholder tag beside a digest
# still pins the exact image, so it refuses like a concrete tag;
# such a tag stays allowed only without the digest. The refusal
# applies anywhere outside source and test trees, where a pinned
# image reference would likewise be a copy of this repo's version:
# the placeholder `vX.Y.Z` is the only version form allowed, at any
# age. Floating tags (`latest`, the CI build's `ci`) name no
# version and stay allowed on their own. The pattern
# names this repo's image, so unrelated versions in those files —
# action pins, tool pins — do not match it. Source and tests stay
# out of scope: an image-tag string there is a fixture, not a
# published surface.
tag_tmp=$(mktemp)
tag_rc=0
git grep -E -n 'freshcrab(-ui|-worker)?(:v?[0-9]+(\.[0-9]+)*|(:[A-Za-z0-9_][A-Za-z0-9_.-]*)?@[Ss][Hh][Aa](256|384|512):[0-9a-fA-F]+)' -- . ':(exclude)src' ':(exclude)tests' ':(exclude,glob)crates/*/src/**' ':(exclude,glob)crates/*/tests/**' >"$tag_tmp" || tag_rc=$?
if [ "$tag_rc" -gt 1 ]; then
  echo "concrete image-tag check failed (git grep exit $tag_rc)" >&2
  exit 1
fi
if [ -s "$tag_tmp" ]; then
  binary_rc=0
  grep -q '^Binary file .* matches$' "$tag_tmp" || binary_rc=$?
  if [ "$binary_rc" -gt 1 ]; then
    echo "concrete image-tag check failed (grep exit $binary_rc)" >&2
    exit 1
  fi
  if [ "$binary_rc" -eq 0 ]; then
    echo "concrete freshcrab image tag still appears in a binary file:" >&2
    grep '^Binary file .* matches$' "$tag_tmp" >&2
    exit 1
  fi
  echo "concrete freshcrab image tag still appears in:" >&2
  cut -d: -f1 "$tag_tmp" | uniq >&2
  exit 1
fi
rm -f "$tag_tmp"
tag_tmp=""
