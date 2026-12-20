#!/usr/bin/env bash
# Regression tests for the stale-version check in scripts/bump-version.sh.
#
# [workspace.package] in Cargo.toml is the single source of the
# release version and every manifest inherits it, so a bump moves
# that one line, the lock entries and the man-page version. The docs
# name the published image with the placeholder tag
# `ghcr.io/geckonia/freshcrab:vX.Y.Z`, never a concrete copy. There
# is no image-tag exception in the stale check: a concrete tag on a
# release surface fails at any age — equal to the old version, older
# than it (the lag the exception hid), or ahead of it — as do a
# suffixed tag, a second stale occurrence on the same line, and a
# binary hit (fail-closed). The old-version grep is scoped to the
# release surfaces, so an unrelated version string that merely
# equals this repo's in source, tests, .github/ or a Dockerfile tool
# pin passes. A fail case must show the diagnostic for the branch it
# pins — the binary case requires the binary-specific one, so a
# generic stale rejection cannot count as its success — and a passing
# bump must move the workspace line, the lock entries and the
# man-page version while the member manifests stay put, so a no-op
# exit 0 cannot count as success. Each case runs the real script end
# to end in a scratch git repo with a stub `cargo` on PATH: the stub
# applies the workspace version already written to Cargo.toml to all
# lock entries and emits regenerated man pages, so the script
# reaches the stale check without a network fetch or a real build.
# The bumped fixture also exercises the release workflow's exact
# staging paths and stray-file allowlist (the shared post-release-bump
# action inputs, extracted from .github/workflows/release.yml, so the
# test cannot drift from the workflow it pins), and a lock entry
# lagging the workspace version
# must synchronize instead of failing the bump's diff guard. A
# manifest carrying a literal version instead of inheriting fails
# closed in both the bump and the workspace-version check, and a
# missing or duplicated workspace version fails closed too. The
# manifests are parsed as TOML, so every `version` key form TOML
# accepts counts (single-quoted, quoted key, dotted, a literal
# behind a multiline string), the inheritance check accepts the
# dotted, inline-table and quoted-key forms, a duplicated lock
# entry refuses in any spelling of its name line, a decoded
# workspace or lock version carrying a trailing newline refuses
# instead of reading as a clean X.Y.Z, and a multiline
# description in [workspace.package] does not shadow the version
# line the bump rewrites (a dotted, inline-table or
# multiline-string workspace version is the documented refusal
# bound). The stale scope is the enumeration in the bump script:
# stale markdown fails under every markdown extension and case
# spelling, in changelog-style doc names and in plain-text,
# markup and shell doc files outside source, test and CI trees,
# while config/data files and source/test/CI strings pass. A
# concrete tag on any freshcrab-prefixed image fails in its
# bare, partial-precision, uppercase-V and alpha-prefixed forms,
# a digit-carrying tag fails with or without a separator before
# the digit, dot and double-separator image names fail like the
# hyphenated ones, and a digest pin fails in its sha512,
# uppercase-hex and truncated forms and beside a floating or
# placeholder tag, on any surface outside source and test trees
# (benches, examples, fuzz and build.rs included in that
# exclusion) and in the release dirs whole, nested src/, tests/
# and build.rs included, with backslash-newline continuations
# joined before either scan. A stale copy at the end of a sentence fails like
# one mid-sentence, a symlinked surface is scanned through the
# link under its link path, the same directory reached through
# two link paths is scanned under both, and WHATS-NEW is a
# changelog-style doc name like WHATSNEW. An extra bump
# argument is a usage error that edits nothing, and a workspace
# behind the released version refuses the --released decision
# instead of reading as already past it.
#
# The fixtures use the synthetic version 9.9.9, not the repo's own:
# this file lives in the tree the real bump greps, so fixture literals
# at the repo's version would trip the real stale check on every bump.
# The last cases bump a copy of the real tree instead, deriving the
# current version from it: a synthetic fixture cannot prove the real
# docs, scripts and workflows carry no concrete copy, and the real
# tree is exactly where a stale pin hid last time.
#
# Run: bash scripts/bump-version-stale-check-test.sh
# (also run first in the `test` job in .github/workflows/test.yml).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BUMP="${SCRIPT_DIR}/bump-version.sh"
WORKSPACE_VERSION="${SCRIPT_DIR}/check-workspace-version.sh"
RELEASE_YML="${SCRIPT_DIR}/../.github/workflows/release.yml"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "${TMP}"' EXIT

failures=0

# Test double for cargo, used only inside the scratch repos below.
mkdir -p "${TMP}/bin"
cat > "${TMP}/bin/cargo" <<'STUB_EOF'
#!/usr/bin/env bash
# Applies the [workspace.package] version already written to Cargo.toml to
# all lock entries (`update`), or emits a regenerated man page
# (`run`). Anything else is a harness bug, not a bump.
set -euo pipefail
new="$(python3 -c 'import tomllib; print(tomllib.load(open("Cargo.toml", "rb"))["workspace"]["package"]["version"])')"
case "$1" in
  update)
    tmp="$(mktemp)"
    sed -e '/^name = "freshcrab"$/{n;s/^version = "[^"]*"/version = "'"$new"'"/;}' -e '/^name = "freshcrab-api"$/{n;s/^version = "[^"]*"/version = "'"$new"'"/;}' -e '/^name = "freshcrab-ui"$/{n;s/^version = "[^"]*"/version = "'"$new"'"/;}' Cargo.lock >"$tmp"
    cat "$tmp" > Cargo.lock
    rm -f "$tmp"
    ;;
  run)
    gen_dir="${@: -1}"
    mkdir -p "$gen_dir/man"
    # One regenerated page per page the tree already carries, so a
    # real-tree bump keeps its full man set instead of pruning it to
    # the fixture's single page.
    emitted=0
    for page in man/*.1; do
      [ -e "$page" ] || continue
      base="$(basename "$page" .1)"
      printf '.TH %s 1 "" "%s %s"\n' "$base" "$base" "$new" > "$gen_dir/man/$base.1"
      emitted=1
    done
    if [ "$emitted" -eq 0 ]; then
      printf '.TH freshcrab 1 "" "freshcrab %s"\n' "$new" > "$gen_dir/man/freshcrab.1"
    fi
    ;;
  *)
    echo "stub cargo: unexpected invocation: $*" >&2
    exit 1
    ;;
esac
STUB_EOF
chmod +x "${TMP}/bin/cargo"

# make_fixture DIR — a scratch repo at workspace version 9.9.9 whose
# docs carry the placeholder image tag in both forms the real docs
# use (a `podman pull` line ending at the tag, and a continuation
# line with the tag followed by a space and a backslash).
make_fixture() {
  local dir="$1"
  mkdir -p "$dir/scripts" "$dir/man" "$dir/docs" "$dir/crates/freshcrab-api" "$dir/crates/freshcrab-ui"
  cp "${BUMP}" "$dir/scripts/bump-version.sh"
  cat > "$dir/Cargo.toml" <<'EOF'
[workspace]
members = ["crates/freshcrab-api", "crates/freshcrab-ui"]
default-members = ["."]
resolver = "2"

[workspace.package]
version = "9.9.9" # workspace version

[package]
name = "freshcrab"
version.workspace = true
edition = "2021"
EOF
  cat > "$dir/crates/freshcrab-api/Cargo.toml" <<'EOF'
[package]
name = "freshcrab-api"
version.workspace = true
edition = "2021"
EOF
  cat > "$dir/crates/freshcrab-ui/Cargo.toml" <<'EOF'
[package]
name = "freshcrab-ui"
version.workspace = true
edition = "2021"
EOF
  cat > "$dir/Cargo.lock" <<'EOF'
# This file is automatically @generated by Cargo.
# It is not intended for manual editing.
version = 3

[[package]]
name = "freshcrab"
version = "9.9.9"

[[package]]
name = "freshcrab-api"
version = "9.9.9"

[[package]]
name = "freshcrab-ui"
version = "9.9.9"
EOF
  printf '.TH FRESHCRAB 1 "" "freshcrab 9.9.9"\n' > "$dir/man/freshcrab.1"
  cat > "$dir/README.md" <<'EOF'
podman pull ghcr.io/geckonia/freshcrab:vX.Y.Z
  ghcr.io/geckonia/freshcrab:vX.Y.Z \
    --some-flag
EOF
  cat > "$dir/docs/runbook.md" <<'EOF'
podman pull ghcr.io/geckonia/freshcrab:vX.Y.Z
  ghcr.io/geckonia/freshcrab:vX.Y.Z \
    --some-flag
EOF
  (cd "$dir" && git init -q -b main && git add -A \
    && git -c user.name=test -c user.email=test@example.com commit -qm fixture)
}

# plant DIR MSG — commit whatever the case changed in the fixture, so
# the script's clean-tree precondition holds and git grep sees it.
plant() {
  local dir="$1" msg="$2"
  (cd "$dir" && git add -A \
    && git -c user.name=test -c user.email=test@example.com commit -qm "$msg")
}

# make_real_tree DIR — a scratch repo holding a copy of this repo's
# tracked files as they stand, committed so the bump's clean-tree
# precondition holds and git grep sees exactly the real surfaces.
make_real_tree() {
  local dir="$1" file
  mkdir -p "$dir"
  (cd "$REPO_ROOT" && git ls-files -z) | while IFS= read -r -d '' file; do
    mkdir -p "$dir/$(dirname "$file")"
    cp "$REPO_ROOT/$file" "$dir/$file"
  done
  (cd "$dir" && git init -q -b main && git add -A \
    && git -c user.name=test -c user.email=test@example.com commit -qm real-tree)
}

# image_tag VERSION — the concrete published image reference for a
# version, assembled rather than written out: this file lives on a
# release surface (scripts/) that the real bump greps for concrete
# tags, so a literal tag here would fail every real bump.
image_tag() {
  printf 'ghcr.io/geckonia/freshcrab:v%s' "$1"
}

# run_case NAME EXPECT DIR [DIAG] [TARGET] — run the real bump to
# TARGET (default 9.9.10, the fixture's next version) in the tree;
# EXPECT is pass (exit 0) or fail (exit nonzero). A fail case
# must show DIAG in the output (default: the generic stale diagnostic);
# the binary case passes its binary-specific diagnostic, so a generic
# stale rejection cannot count as its success.
run_case() {
  local name="$1" expect="$2" dir="$3" diag="${4:-old version 9.9.9 still appears in}" target="${5:-9.9.10}"
  local rc=0 out="${TMP}/${name}.out"
  (cd "$dir" && PATH="${TMP}/bin:${PATH}" bash scripts/bump-version.sh "$target" >"$out" 2>&1) || rc=$?
  if [ "$expect" = pass ] && [ "$rc" -eq 0 ]; then
    echo "ok: ${name}"
    return
  fi
  if [ "$expect" = fail ] && [ "$rc" -ne 0 ]; then
    # A nonzero exit alone does not prove the stale check fired: an
    # unrelated fixture failure (stub cargo, manifest check) exits
    # nonzero too. Require the stale diagnostic in the output, so
    # such a failure cannot count as success.
    if grep -F -q "$diag" "$out"; then
      echo "ok: ${name} (failed as expected, exit ${rc})"
      return
    fi
    echo "FAIL: ${name} (expected a stale-check failure showing '${diag}', got exit ${rc} without it)" >&2
    sed 's/^/  /' "$out" >&2
    failures=1
    return
  fi
  echo "FAIL: ${name} (expected ${expect}, got exit ${rc})" >&2
  sed 's/^/  /' "$out" >&2
  failures=1
}

# assert_bumped DIR — a successful bump moved every version surface
# to 9.9.10: the workspace line, the lock entries, and the man page,
# while the member manifests still inherit and carry no literal.
# Exit 0 alone would also pass for a script that did nothing.
assert_bumped() {
  local dir="$1"
  local manifest locked api_locked ui_locked
  manifest=$(python3 -c 'import sys, tomllib; print(tomllib.load(open(sys.argv[1], "rb"))["workspace"]["package"]["version"])' "$dir/Cargo.toml")
  locked=$(sed -n '/^[[:space:]]*name[[:space:]]*=[[:space:]]*"freshcrab"$/,/^[[:space:]]*version[[:space:]]*=/s/^[[:space:]]*version[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' "$dir/Cargo.lock" | head -1)
  api_locked=$(sed -n '/^[[:space:]]*name[[:space:]]*=[[:space:]]*"freshcrab-api"$/,/^[[:space:]]*version[[:space:]]*=/s/^[[:space:]]*version[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' "$dir/Cargo.lock" | head -1)
  ui_locked=$(sed -n '/^[[:space:]]*name[[:space:]]*=[[:space:]]*"freshcrab-ui"$/,/^[[:space:]]*version[[:space:]]*=/s/^[[:space:]]*version[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' "$dir/Cargo.lock" | head -1)
  if [ "$manifest" != "9.9.10" ] || [ "$locked" != "9.9.10" ] || [ "$api_locked" != "9.9.10" ] || [ "$ui_locked" != "9.9.10" ]; then
    echo "FAIL: bumped versions wrong (Cargo.toml=$manifest Cargo.lock=$locked/$api_locked/$ui_locked, expected 9.9.10)" >&2
    failures=1
    return
  fi
  if ! grep -F -q 'version = "9.9.10" # workspace version' "$dir/Cargo.toml"; then
    echo "FAIL: bump dropped the trailing workspace version-line comment" >&2
    failures=1
    return
  fi
  if ! grep -F -q 'version.workspace = true' "$dir/Cargo.toml" \
    || ! grep -F -q 'version.workspace = true' "$dir/crates/freshcrab-api/Cargo.toml" \
    || ! grep -F -q 'version.workspace = true' "$dir/crates/freshcrab-ui/Cargo.toml"; then
    echo "FAIL: a manifest stopped inheriting the workspace version" >&2
    failures=1
    return
  fi
  if ! grep -F -q 'freshcrab 9.9.10' "$dir/man/freshcrab.1"; then
    echo "FAIL: man page still carries the old version:" >&2
    sed 's/^/  /' "$dir/man/freshcrab.1" >&2
    failures=1
    return
  fi
  echo "ok: bumped surfaces carry 9.9.10"
}

# assert_workspace_version DIR EXPECTED — the shared workspace check
# prints EXPECTED in the fixture, or fails showing the
# does-not-inherit diagnostic when EXPECTED is "diverge".
assert_workspace_version() {
  local dir="$1" expect="$2" diag="${3:-does not inherit the workspace version}" rc=0 out
  out=$(cd "$dir" && bash "$WORKSPACE_VERSION" 2>&1) || rc=$?
  if [ "$expect" = diverge ]; then
    case "$out" in
      *"$diag"*) ;;
      *) rc=0 ;;
    esac
    if [ "$rc" -ne 0 ]; then
      echo "ok: workspace version check refuses divergence in ${dir##*/}"
    else
      echo "FAIL: workspace version check in ${dir##*/} (expected divergence refusal, got exit ${rc}: ${out})" >&2
      failures=1
    fi
    return
  fi
  if [ "$rc" -eq 0 ] && [ "$out" = "$expect" ]; then
    echo "ok: workspace version is ${expect} in ${dir##*/}"
  else
    echo "FAIL: workspace version in ${dir##*/} (expected ${expect}, got exit ${rc}: ${out})" >&2
    failures=1
  fi
}

# assert_released_decision DIR RELEASED EXPECTED — the post-release
# current-version decision: bump when the workspace still carries the
# released version, nothing when it already moved past it, behind
# when it has not reached it yet, diverge when a manifest carries
# a literal instead of inheriting.
assert_released_decision() {
  local dir="$1" released="$2" expect="$3" rc=0 out diag
  out=$(cd "$dir" && bash "$WORKSPACE_VERSION" --released "$released" 2>&1) || rc=$?
  if [ "$expect" = diverge ] || [ "$expect" = behind ]; then
    if [ "$expect" = diverge ]; then
      diag="does not inherit the workspace version"
    else
      diag="behind the released version"
    fi
    case "$out" in
      *"$diag"*) ;;
      *) rc=0 ;;
    esac
    if [ "$rc" -ne 0 ]; then
      echo "ok: released decision refuses ${expect} in ${dir##*/}"
    else
      echo "FAIL: released decision in ${dir##*/} (expected ${expect} refusal, got exit ${rc}: ${out})" >&2
      failures=1
    fi
    return
  fi
  if [ "$rc" -eq 0 ] && [ "$out" = "$expect" ]; then
    echo "ok: released decision is ${expect} in ${dir##*/}"
  else
    echo "FAIL: released decision in ${dir##*/} (expected ${expect}, got exit ${rc}: ${out})" >&2
    failures=1
  fi
}

# assert_release_workflow_surfaces DIR — run the release workflow's
# exact staging paths and stray-file allowlist (the shared
# post-release-bump action's `paths` and `allowed` inputs, extracted
# from release.yml) against the bumped fixture: every version surface
# stages (the member manifests carry no copy and do not move),
# nothing is stray, and a further unstaged change is still caught, so
# the allowlist cannot pass vacuously.
assert_release_workflow_surfaces() {
  local dir="$1" paths allowed stray staged expected
  paths=$(awk '
    /^          paths: \|$/ { in_paths=1; next }
    in_paths && /^            / { sub(/^            /, ""); print; next }
    in_paths { exit }
  ' "$RELEASE_YML")
  allowed=$(awk '
    /^          allowed: \|$/ { in_allowed=1; next }
    in_allowed && /^            / { sub(/^            /, ""); print; next }
    in_allowed { exit }
  ' "$RELEASE_YML")
  if [ -z "$paths" ] || [ -z "$allowed" ]; then
    echo "FAIL: could not extract paths/allowed inputs from release.yml" >&2
    failures=1
    return
  fi
  # Stage exactly the declared paths, then report any changed path
  # the allowlist regexes do not cover. Status records are read
  # NUL-separated, one path per record: porcelain without -z
  # C-quotes paths carrying spaces or non-ASCII bytes, and an
  # unquoted expansion splits a path at its spaces and expands
  # any wildcard character in it.
  stray_paths() {
    local status_file record path re ok
    status_file=$(mktemp "${TMP}/stray-status.XXXXXX")
    if ! (cd "$dir" && git status --porcelain=v1 -z --no-renames) >"$status_file"; then
      rm -f "$status_file"
      return 1
    fi
    while IFS= read -r -d '' record; do
      path="${record:3}"
      ok=0
      # A newline in the path is never an allowed surface, and a
      # regex dot would span it: report such a path as stray
      # instead of matching it against the allowlist.
      case "$path" in
        *$'\n'*) ;;
        *)
          while IFS= read -r re; do
            if [ -n "$re" ] && [[ "$path" =~ $re ]]; then ok=1; break; fi
          done <<<"$allowed"
          ;;
      esac
      if [ "$ok" -eq 0 ]; then printf '%s\n' "$path"; fi
    done <"$status_file"
    rm -f "$status_file"
  }
  (cd "$dir" && while IFS= read -r path; do git add -- "$path"; done <<<"$paths")
  stray=$(stray_paths)
  # LC_ALL=C: the expected order is byte order ('-' before '.');
  # locale collation orders man/freshcrab.1 before
  # man/freshcrab-new.1 and fails this case under en_US.UTF-8.
  staged=$(cd "$dir" && git diff --cached --name-only | LC_ALL=C sort)
  expected=$(printf 'Cargo.lock\nCargo.toml\nman/freshcrab.1')
  if [ -n "$stray" ] || [ "$staged" != "$expected" ]; then
    echo "FAIL: release workflow surfaces (stray=[${stray}] staged=[${staged}])" >&2
    failures=1
    return
  fi
  printf 'stray change\n' >> "$dir/README.md"
  stray=$(stray_paths)
  if [ "$stray" != 'README.md' ]; then
    echo "FAIL: release workflow allowlist missed a stray change ([${stray}])" >&2
    failures=1
    return
  fi
  (cd "$dir" && git checkout -q -- README.md)
  # A stray filename carrying spaces and a literal wildcard is
  # reported intact, not split at the spaces or C-quoted.
  printf 'stray\n' > "$dir/stray file *.txt"
  stray=$(stray_paths)
  if [ "$stray" != 'stray file *.txt' ]; then
    echo "FAIL: release workflow allowlist mangled a literal stray path ([${stray}])" >&2
    failures=1
    return
  fi
  rm "$dir/stray file *.txt"
  # A command added or removed since the last release adds or prunes
  # its man page in the bump: both stage and pass the allowlist.
  printf '.TH FRESHCRAB-NEW 1 "" "freshcrab-new 9.9.10"\n' > "$dir/man/freshcrab-new.1"
  rm "$dir/man/freshcrab.1"
  (cd "$dir" && while IFS= read -r path; do git add -- "$path"; done <<<"$paths")
  stray=$(stray_paths)
  staged=$(cd "$dir" && git diff --cached --name-only | LC_ALL=C sort)
  expected=$(printf 'Cargo.lock\nCargo.toml\nman/freshcrab-new.1\nman/freshcrab.1')
  if [ -n "$stray" ] || [ "$staged" != "$expected" ]; then
    echo "FAIL: release workflow man add/prune (stray=[${stray}] staged=[${staged}])" >&2
    failures=1
    return
  fi
  echo "ok: release workflow stages every version surface and catches strays"
}

# The placeholder tag in both docs passes: it carries no version
# copy, so there is nothing to go stale.
dir="${TMP}/placeholder-tag"
make_fixture "$dir"
run_case "placeholder tag passes" pass "$dir"
assert_bumped "$dir"
assert_workspace_version "$dir" 9.9.10
assert_released_decision "$dir" 9.9.10 bump
assert_released_decision "$dir" 9.9.9 nothing
assert_release_workflow_surfaces "$dir"

# A lock entry lagging the workspace version (a workspace bump
# integrated beside a lockfile that has not moved yet) synchronizes
# on the next bump instead of failing the diff guard. The workspace
# check reads the manifests only, so it still prints the workspace
# version while the lock lags.
dir="${TMP}/lock-lags"
make_fixture "$dir"
sed -i.bak '/^name = "freshcrab-api"$/{n;s/^version = "9.9.9"/version = "9.9.8"/;}' "$dir/Cargo.lock"
rm -f "$dir/Cargo.lock.bak"
plant "$dir" "lock entry lags workspace"
assert_workspace_version "$dir" 9.9.9
assert_released_decision "$dir" 9.9.9 bump
assert_released_decision "$dir" 9.9.10 behind
assert_released_decision "$dir" 10.0.0 behind
assert_released_decision "$dir" 99999999999999999999.0.0 behind
assert_released_decision "$dir" 9.9.8 nothing
run_case "lagging lock entry synchronizes" pass "$dir"
assert_bumped "$dir"
assert_workspace_version "$dir" 9.9.10

# A stale reference to the lagging lock entry's old version fails
# the bump: every distinct surface old is stale-checked, not only
# the workspace version.
dir="${TMP}/lock-lags-stale-ref"
make_fixture "$dir"
sed -i.bak '/^name = "freshcrab-api"$/{n;s/^version = "9.9.9"/version = "9.9.8"/;}' "$dir/Cargo.lock"
rm -f "$dir/Cargo.lock.bak"
printf 'pinned at 9.9.8\n' > "$dir/notes.md"
plant "$dir" "lock lags with stale reference"
run_case "stale lock-old reference fails" fail "$dir" "old version 9.9.8 still appears in"

# Same for a lock entry lagging the manifests.
dir="${TMP}/lock-lags-stale"
make_fixture "$dir"
sed -i.bak '/^name = "freshcrab-api"$/{n;s/^version = "9.9.9"/version = "9.9.7"/;}' "$dir/Cargo.lock"
rm -f "$dir/Cargo.lock.bak"
printf 'pinned at 9.9.7\n' > "$dir/notes.md"
plant "$dir" "lock lags with stale reference"
run_case "stale lock-old reference fails" fail "$dir" "old version 9.9.7 still appears in"

# There is no docs image-tag exception, per old or otherwise: an
# exact tag for the lagging lock entry's version in the docs is a
# stale copy and fails, like the workspace version's would.
dir="${TMP}/lock-lags-doc-tag"
make_fixture "$dir"
sed -i.bak '/^name = "freshcrab-api"$/{n;s/^version = "9.9.9"/version = "9.9.8"/;}' "$dir/Cargo.lock"
rm -f "$dir/Cargo.lock.bak"
printf 'podman pull %s\n' "$(image_tag 9.9.8)" >> "$dir/README.md"
plant "$dir" "lock lags with docs tag"
run_case "docs tag for lock old fails" fail "$dir" "old version 9.9.8 still appears in"

# A member carrying a literal version instead of inheriting fails
# closed in the workspace check and the bump, before any edit: the
# literal is a second copy the bump does not own, even when it
# happens to equal the target.
dir="${TMP}/member-literal"
make_fixture "$dir"
sed -i.bak 's/version\.workspace = true/version = "9.9.10"/' "$dir/crates/freshcrab-api/Cargo.toml"
rm -f "$dir/crates/freshcrab-api/Cargo.toml.bak"
plant "$dir" "member carries a literal version"
assert_workspace_version "$dir" diverge
assert_released_decision "$dir" 9.9.9 diverge
run_case "literal member version fails" fail "$dir" "crates/freshcrab-api/Cargo.toml does not inherit the workspace version"
if [ -n "$(cd "$dir" && git status --porcelain)" ]; then
  echo "FAIL: literal-member refusal left edits behind" >&2
  failures=1
fi

# Same for the root package: a literal beside the workspace line is
# refused even when it equals the workspace version.
dir="${TMP}/root-literal"
make_fixture "$dir"
sed -i.bak 's/version\.workspace = true/version = "9.9.9"/' "$dir/Cargo.toml"
rm -f "$dir/Cargo.toml.bak"
plant "$dir" "root carries a literal version"
assert_workspace_version "$dir" diverge
run_case "literal root version fails" fail "$dir" "Cargo.toml does not inherit the workspace version"

# A missing workspace version fails closed in both scripts: there is
# no single source left to derive from.
dir="${TMP}/no-workspace-version"
make_fixture "$dir"
sed -i.bak '/^version = "9.9.9" # workspace version$/d' "$dir/Cargo.toml"
rm -f "$dir/Cargo.toml.bak"
plant "$dir" "workspace version removed"
run_case "missing workspace version fails" fail "$dir" "no single X.Y.Z [workspace.package] version found in Cargo.toml"

# A suffixed tag is a concrete tag with a suffix: the stale check
# matches the old version inside it and refuses it.
dir="${TMP}/suffixed-rc"
make_fixture "$dir"
printf 'podman pull %s-rc1\n' "$(image_tag 9.9.9)" > "$dir/README.md"
plant "$dir" "suffixed tag"
run_case "suffixed -rc1 tag fails" fail "$dir"

dir="${TMP}/suffixed-extra"
make_fixture "$dir"
printf 'podman pull %s_extra\n' "$(image_tag 9.9.9)" > "$dir/README.md"
plant "$dir" "suffixed tag"
run_case "suffixed _extra tag fails" fail "$dir"

# A suffixed tag followed by a space and command continuation still
# fails, even where the tag is not at EOL.
dir="${TMP}/suffixed-continuation"
make_fixture "$dir"
printf '  %s-rc1 \\\n    --some-flag\n' "$(image_tag 9.9.9)" > "$dir/README.md"
plant "$dir" "suffixed tag with continuation"
run_case "suffixed -rc1 tag with continuation fails" fail "$dir"

# A line with the exact tag AND a second stale occurrence fails.
dir="${TMP}/mixed-line"
make_fixture "$dir"
printf 'podman pull %s # pinned at 9.9.9\n' "$(image_tag 9.9.9)" > "$dir/README.md"
plant "$dir" "mixed line"
run_case "mixed line fails" fail "$dir"

# Two or three exact tags on one line fail like one: there is no
# exception left to strip them, however they are separated.
dir="${TMP}/two-tags-one-line"
make_fixture "$dir"
printf 'podman pull %s %s # trailing\n' "$(image_tag 9.9.9)" "$(image_tag 9.9.9)" > "$dir/README.md"
plant "$dir" "two tags one line"
run_case "two exact tags on one line fail" fail "$dir"

dir="${TMP}/three-tags-one-line"
make_fixture "$dir"
printf 'podman pull %s %s %s # trailing\n' "$(image_tag 9.9.9)" "$(image_tag 9.9.9)" "$(image_tag 9.9.9)" > "$dir/README.md"
plant "$dir" "three tags one line"
run_case "three exact tags on one line fail" fail "$dir"

# An exact tag for the old version in the docs fails: the placeholder
# is the only tag form the docs may carry.
dir="${TMP}/exact-tag"
make_fixture "$dir"
printf 'podman pull %s\n' "$(image_tag 9.9.9)" > "$dir/README.md"
plant "$dir" "exact tag"
run_case "exact tag fails" fail "$dir"

# A concrete tag older than the old version fails too. This is the
# lag that rotted unnoticed: the docs pinned a tag two releases
# behind the tree, and a grep for the old version alone never saw
# it. The concrete-tag check refuses it at any age, so the
# diagnostic is the tag one, not the old-version one.
dir="${TMP}/older-tag"
make_fixture "$dir"
printf 'podman pull %s\n' "$(image_tag 9.9.7)" > "$dir/README.md"
plant "$dir" "older tag"
run_case "older-than-old tag fails" fail "$dir" "concrete freshcrab image tag still appears in"

# A concrete tag ahead of the old version is still a pinned copy.
dir="${TMP}/newer-tag"
make_fixture "$dir"
printf 'podman pull %s\n' "$(image_tag 9.9.11)" > "$dir/docs/runbook.md"
plant "$dir" "newer tag"
run_case "newer-than-old tag fails" fail "$dir" "concrete freshcrab image tag still appears in"

# A concrete tag in a workflow or the Dockerfile is a pinned copy of
# this repo's version too, even though unrelated versions there are
# not grepped for the old version.
dir="${TMP}/workflow-tag"
make_fixture "$dir"
mkdir -p "$dir/.github/workflows"
printf 'image: %s\n' "$(image_tag 9.9.7)" > "$dir/.github/workflows/example.yml"
plant "$dir" "workflow tag"
run_case "concrete tag in a workflow fails" fail "$dir" "concrete freshcrab image tag still appears in"

# A binary file carrying the old version fails closed: git grep
# reports only `Binary file ... matches`, with no line to filter.
dir="${TMP}/binary-hit"
make_fixture "$dir"
mkdir -p "$dir/docs/assets"
printf 'freshcrab 9.9.9\x00binary\n' > "$dir/docs/assets/blob.bin"
plant "$dir" "binary hit"
run_case "binary hit fails" fail "$dir" "old version 9.9.9 still appears in a binary file:"

# An exact tag in a script fails: scripts/ is a release surface.
dir="${TMP}/script-tag"
make_fixture "$dir"
printf 'podman pull %s\n' "$(image_tag 9.9.9)" > "$dir/scripts/deploy.sh"
plant "$dir" "script tag"
run_case "exact tag in a script fails" fail "$dir"

# A different registry that merely ends in ghcr.io still carries the
# old version on a release surface, so the runbook line fails.
dir="${TMP}/other-registry"
make_fixture "$dir"
printf 'podman pull other%s\n' "$(image_tag 9.9.9)" > "$dir/docs/runbook.md"
plant "$dir" "other registry"
run_case "otherghcr.io tag fails" fail "$dir"

# A bare old-version sentence with no image tag still fails.
dir="${TMP}/plain-stale"
make_fixture "$dir"
printf 'The 9.9.9 release is out.\n' >> "$dir/README.md"
plant "$dir" "plain stale"
run_case "plain stale occurrence fails" fail "$dir"

# An unrelated version string that merely equals this repo's passes:
# source, tests, .github/ and a Dockerfile tool pin are not release
# surfaces, so the scoped grep never sees their 9.9.9. A repo-wide
# grep would fail this bump on strings that are not copies of this
# version at all.
dir="${TMP}/unrelated-equal"
make_fixture "$dir"
mkdir -p "$dir/src" "$dir/tests" "$dir/.github/workflows" "$dir/crates/freshcrab-api/tests"
printf 'pub const TOOL: &str = "9.9.9";\n' > "$dir/src/example.rs"
printf 'fixture version 9.9.9\n' > "$dir/tests/example.txt"
printf 'fixture version 9.9.9\n' > "$dir/crates/freshcrab-api/tests/example.txt"
printf 'uses: example/action@v9.9.9\n' > "$dir/.github/workflows/example.yml"
printf 'ARG TOOL_VERSION=9.9.9\n' > "$dir/Dockerfile"
# The documented bound: config/data files and generic doc files
# inside source, test and CI trees are not stale surfaces.
printf 'schema_version: 9.9.9\n' > "$dir/config.yaml"
mkdir -p "$dir/crates/freshcrab-ui/src" "$dir/tests/fixtures"
printf '<p>9.9.9</p>\n' > "$dir/crates/freshcrab-ui/src/dashboard.html"
printf '<p>9.9.9</p>\n' > "$dir/tests/fixtures/example.html"
plant "$dir" "unrelated equal versions"
run_case "unrelated equal versions pass" pass "$dir"
assert_bumped "$dir"

# A single-quoted literal beside the inheritance line fails: the
# literal check counts every version key form, not only a
# double-quoted one cargo would also reject.
dir="${TMP}/member-single-quote-literal"
make_fixture "$dir"
printf "version = '9.9.10'\n" >> "$dir/crates/freshcrab-api/Cargo.toml"
plant "$dir" "member carries a single-quoted literal"
assert_workspace_version "$dir" diverge
run_case "single-quoted literal member version fails" fail "$dir" "crates/freshcrab-api/Cargo.toml does not inherit the workspace version"

# Same for a quoted version key beside the inheritance line.
dir="${TMP}/member-quoted-key-literal"
make_fixture "$dir"
printf '"version" = "9.9.10"\n' >> "$dir/crates/freshcrab-api/Cargo.toml"
plant "$dir" "member carries a quoted-key literal"
assert_workspace_version "$dir" diverge
run_case "quoted-key literal member version fails" fail "$dir" "crates/freshcrab-api/Cargo.toml does not inherit the workspace version"

# The inline-table inheritance form is valid TOML and inherits.
dir="${TMP}/member-inline-inherit"
make_fixture "$dir"
sed -i.bak 's/version\.workspace = true/version = { workspace = true }/' "$dir/crates/freshcrab-api/Cargo.toml"
rm -f "$dir/crates/freshcrab-api/Cargo.toml.bak"
plant "$dir" "member inherits inline"
assert_workspace_version "$dir" 9.9.9
run_case "inline-table inheritance passes" pass "$dir"
assert_workspace_version "$dir" 9.9.10

# A single-quoted workspace version is valid TOML: it reads, and
# the bump rewrites it in its own quote style.
dir="${TMP}/single-quote-workspace"
make_fixture "$dir"
sed -i.bak "s/version = \"9.9.9\" # workspace version/version = '9.9.9' # workspace version/" "$dir/Cargo.toml"
rm -f "$dir/Cargo.toml.bak"
plant "$dir" "single-quoted workspace version"
assert_workspace_version "$dir" 9.9.9
run_case "single-quoted workspace version bumps" pass "$dir"
assert_workspace_version "$dir" 9.9.10
if ! grep -F -q "version = '9.9.10' # workspace version" "$dir/Cargo.toml"; then
  echo "FAIL: bump did not keep the single-quoted workspace line" >&2
  failures=1
fi

# A quoted workspace version key is valid TOML too: its own
# string span is not content shadowing the line.
dir="${TMP}/quoted-key-workspace"
make_fixture "$dir"
sed -i.bak 's/version = "9.9.9" # workspace version/"version" = "9.9.9" # workspace version/' "$dir/Cargo.toml"
rm -f "$dir/Cargo.toml.bak"
plant "$dir" "quoted-key workspace version"
assert_workspace_version "$dir" 9.9.9
run_case "quoted-key workspace version bumps" pass "$dir"
assert_workspace_version "$dir" 9.9.10

# A duplicated workspace version fails closed, including an empty
# duplicate beside the real line.
dir="${TMP}/duplicate-workspace-version"
make_fixture "$dir"
sed -i.bak 's/version = "9.9.9" # workspace version/version = "9.9.9"\nversion = "9.9.8" # workspace version/' "$dir/Cargo.toml"
rm -f "$dir/Cargo.toml.bak"
plant "$dir" "workspace version duplicated"
assert_workspace_version "$dir" diverge "no single X.Y.Z [workspace.package] version found"
run_case "duplicated workspace version fails" fail "$dir" "no single X.Y.Z [workspace.package] version found in Cargo.toml"

dir="${TMP}/duplicate-empty-workspace-version"
make_fixture "$dir"
sed -i.bak 's/version = "9.9.9" # workspace version/version = ""\nversion = "9.9.9" # workspace version/' "$dir/Cargo.toml"
rm -f "$dir/Cargo.toml.bak"
plant "$dir" "empty workspace version duplicated"
assert_workspace_version "$dir" diverge "no single X.Y.Z [workspace.package] version found"
run_case "duplicated empty workspace version fails" fail "$dir" "no single X.Y.Z [workspace.package] version found in Cargo.toml"

# A non-X.Y.Z workspace version fails the shared check too, and a
# malformed --released invocation is a usage error, not a decision.
dir="${TMP}/banana-workspace-version"
make_fixture "$dir"
sed -i.bak 's/version = "9.9.9" # workspace version/version = "banana" # workspace version/' "$dir/Cargo.toml"
rm -f "$dir/Cargo.toml.bak"
plant "$dir" "workspace version not semver"
assert_workspace_version "$dir" diverge "no single X.Y.Z [workspace.package] version found"
if (cd "$dir" && bash "$WORKSPACE_VERSION" --released 9.9.9 extra >/dev/null 2>&1); then
  echo "FAIL: --released with an extra argument printed a decision" >&2
  failures=1
fi
if (cd "$dir" && bash "$WORKSPACE_VERSION" --released banana >/dev/null 2>&1); then
  echo "FAIL: --released banana printed a decision" >&2
  failures=1
fi
if (cd "$dir" && bash "$WORKSPACE_VERSION" extra >/dev/null 2>&1); then
  echo "FAIL: workspace version check with an extra argument printed a version" >&2
  failures=1
fi

# An extra bump argument is a usage error, not a bump: it refuses
# before editing, so the tree stays clean at the old version. No
# argument refuses the same way.
dir="${TMP}/extra-argument"
make_fixture "$dir"
if (cd "$dir" && PATH="${TMP}/bin:${PATH}" bash scripts/bump-version.sh 9.9.10 extra >"${TMP}/extra-argument.out" 2>&1); then
  echo "FAIL: bump with an extra argument succeeded" >&2
  sed 's/^/  /' "${TMP}/extra-argument.out" >&2
  failures=1
elif ! grep -F -q "usage:" "${TMP}/extra-argument.out"; then
  echo "FAIL: bump with an extra argument showed no usage diagnostic" >&2
  sed 's/^/  /' "${TMP}/extra-argument.out" >&2
  failures=1
else
  echo "ok: bump with an extra argument fails"
fi
if (cd "$dir" && PATH="${TMP}/bin:${PATH}" bash scripts/bump-version.sh >/dev/null 2>&1); then
  echo "FAIL: bump with no argument succeeded" >&2
  failures=1
fi
if [ -n "$(cd "$dir" && git status --porcelain)" ]; then
  echo "FAIL: extra-argument refusal left edits behind" >&2
  failures=1
fi
assert_workspace_version "$dir" 9.9.9

# A workspace version carrying a trailing escaped newline is not
# X.Y.Z: command substitution strips trailing newlines, so the
# decoded string must be refused before it is printed, in the
# plain check, the --released decision and the bump alike.
dir="${TMP}/newline-workspace-version"
make_fixture "$dir"
sed -i.bak 's/version = "9.9.9" # workspace version/version = "9.9.9\\n" # workspace version/' "$dir/Cargo.toml"
rm -f "$dir/Cargo.toml.bak"
plant "$dir" "workspace version carries a trailing newline"
assert_workspace_version "$dir" diverge "no single X.Y.Z [workspace.package] version found"
if (cd "$dir" && bash "$WORKSPACE_VERSION" --released 9.9.9 >/dev/null 2>&1); then
  echo "FAIL: --released printed a decision for a newline-carrying workspace version" >&2
  failures=1
fi
run_case "newline workspace version fails" fail "$dir" "no single X.Y.Z [workspace.package] version found in Cargo.toml"

# A lock entry already past the target refuses the downgrade before
# any edit.
dir="${TMP}/lock-downgrade"
make_fixture "$dir"
sed -i.bak '/^name = "freshcrab-api"$/{n;s/^version = "9.9.9"/version = "9.9.11"/;}' "$dir/Cargo.lock"
rm -f "$dir/Cargo.lock.bak"
plant "$dir" "lock entry past target"
run_case "lock downgrade fails" fail "$dir" "refusing to downgrade Cargo.lock freshcrab-api from 9.9.11 to 9.9.10"
if [ -n "$(cd "$dir" && git status --porcelain)" ]; then
  echo "FAIL: lock-downgrade refusal left edits behind" >&2
  failures=1
fi

# A lock entry already at the target synchronizes with the rest.
dir="${TMP}/lock-at-target"
make_fixture "$dir"
sed -i.bak '/^name = "freshcrab-api"$/{n;s/^version = "9.9.9"/version = "9.9.10"/;}' "$dir/Cargo.lock"
rm -f "$dir/Cargo.lock.bak"
plant "$dir" "lock entry at target"
run_case "lock entry at target synchronizes" pass "$dir"
assert_bumped "$dir"

# A second lock entry under a workspace crate's name is ambiguous
# and refuses.
dir="${TMP}/lock-duplicate-entry"
make_fixture "$dir"
printf '\n[[package]]\nname = "freshcrab"\nversion = "1.2.3"\n' >> "$dir/Cargo.lock"
plant "$dir" "duplicate lock entry"
run_case "duplicate lock entry fails" fail "$dir" "expected exactly one Cargo.lock entry for freshcrab (got 2)"

# A lock version carrying a trailing escaped newline is not X.Y.Z
# either: line-splitting the printed entries would drop the
# newline and read a clean version, so the decoded string is
# refused before printing.
dir="${TMP}/lock-newline-version"
make_fixture "$dir"
sed -i.bak '/^name = "freshcrab"$/{n;s/^version = "9.9.9"/version = "9.9.9\\n"/;}' "$dir/Cargo.lock"
rm -f "$dir/Cargo.lock.bak"
plant "$dir" "lock version carries a trailing newline"
run_case "newline lock version fails" fail "$dir" "no X.Y.Z lock entries found in Cargo.lock"

# The refused lock version still counts as an entry: a duplicate
# whose version carries a trailing newline refuses as a duplicate,
# not as a single clean entry.
dir="${TMP}/lock-duplicate-newline-version"
make_fixture "$dir"
printf '\n[[package]]\nname = "freshcrab"\nversion = "9.9.9\\n"\n' >> "$dir/Cargo.lock"
plant "$dir" "duplicate lock entry with newline version"
run_case "duplicate lock entry with newline version fails" fail "$dir" "expected exactly one Cargo.lock entry for freshcrab (got 2)"

# A huge target version compares numerically, not by overflowing
# bash arithmetic.
dir="${TMP}/huge-target"
make_fixture "$dir"
run_case "huge target version bumps" pass "$dir" "" "99999999999999999999.0.0"

# Concrete tag forms beyond freshcrab:vX.Y.Z fail at any age: the
# ui image, the bare semver without `v`, and a partial-precision
# pin. Assembled, never written out (see image_tag).
dir="${TMP}/ui-tag"
make_fixture "$dir"
printf 'podman pull ghcr.io/geckonia/freshcrab-ui:v%s\n' "9.9.7" >> "$dir/README.md"
plant "$dir" "ui image tag"
run_case "concrete ui image tag fails" fail "$dir" "concrete freshcrab image tag still appears in"

dir="${TMP}/bare-tag"
make_fixture "$dir"
printf 'podman pull ghcr.io/geckonia/freshcrab:%s\n' "9.9.7" >> "$dir/README.md"
plant "$dir" "bare semver tag"
run_case "bare semver image tag fails" fail "$dir" "concrete freshcrab image tag still appears in"

dir="${TMP}/partial-tag"
make_fixture "$dir"
printf 'podman pull %s\n' "$(image_tag 9.9)" >> "$dir/README.md"
plant "$dir" "partial tag"
run_case "partial-precision image tag fails" fail "$dir" "concrete freshcrab image tag still appears in"

# A concrete tag in the Dockerfile fails like one in a workflow.
dir="${TMP}/dockerfile-tag"
make_fixture "$dir"
printf 'FROM %s\n' "$(image_tag 9.9.7)" > "$dir/Dockerfile"
plant "$dir" "dockerfile tag"
run_case "concrete tag in the Dockerfile fails" fail "$dir" "concrete freshcrab image tag still appears in"

# Markdown outside the root and docs/ is a release surface too: a
# stale version and a concrete tag in worker/ both fail.
dir="${TMP}/worker-stale"
make_fixture "$dir"
mkdir -p "$dir/worker"
printf 'pinned at 9.9.9\n' > "$dir/worker/brief.md"
plant "$dir" "stale version in worker markdown"
run_case "stale version in worker markdown fails" fail "$dir"

dir="${TMP}/worker-tag"
make_fixture "$dir"
mkdir -p "$dir/worker"
printf 'podman pull %s\n' "$(image_tag 9.9.7)" > "$dir/worker/brief.md"
plant "$dir" "tag in worker markdown"
run_case "concrete tag in worker markdown fails" fail "$dir" "concrete freshcrab image tag still appears in"

# A binary file carrying only an older concrete tag fails closed
# through the tag check's binary branch.
dir="${TMP}/binary-tag"
make_fixture "$dir"
mkdir -p "$dir/docs/assets"
printf '%s\x00binary\n' "$(image_tag 9.9.7)" > "$dir/docs/assets/blob.bin"
plant "$dir" "binary tag hit"
run_case "binary tag hit fails" fail "$dir" "concrete freshcrab image tag still appears in a binary file:"

# A literal hidden behind a multiline string whose content looks
# like a table header is still a second version key: the manifest
# does not parse, and neither check reads it as inherited.
dir="${TMP}/multiline-fake-header"
make_fixture "$dir"
cat >> "$dir/crates/freshcrab-api/Cargo.toml" <<'CASE_EOF'
description = """
[not-a-table]
"""
version = "9.9.10"
CASE_EOF
plant "$dir" "literal behind multiline string"
assert_workspace_version "$dir" diverge
run_case "literal behind multiline string fails" fail "$dir" "crates/freshcrab-api/Cargo.toml does not inherit the workspace version"

# A dotted package.version key beside the [package] table is a
# second version copy in the same way.
dir="${TMP}/dotted-package-version"
make_fixture "$dir"
printf 'package.version = "9.9.10"\n' | cat - "$dir/crates/freshcrab-api/Cargo.toml" > "$dir/api.toml"
mv "$dir/api.toml" "$dir/crates/freshcrab-api/Cargo.toml"
plant "$dir" "dotted package version"
assert_workspace_version "$dir" diverge
run_case "dotted package.version fails" fail "$dir" "crates/freshcrab-api/Cargo.toml does not inherit the workspace version"

# A dotted workspace version beside the [workspace.package] table
# duplicates the single source.
dir="${TMP}/dotted-workspace-version"
make_fixture "$dir"
printf 'workspace.package.version = "9.9.8"\n' | cat - "$dir/Cargo.toml" > "$dir/root.toml"
mv "$dir/root.toml" "$dir/Cargo.toml"
plant "$dir" "dotted workspace version"
assert_workspace_version "$dir" diverge "no single X.Y.Z [workspace.package] version found"
run_case "dotted workspace version fails" fail "$dir" "no single X.Y.Z [workspace.package] version found in Cargo.toml"

# A duplicated workspace version behind a multiline string fails
# the same way.
dir="${TMP}/multiline-workspace-duplicate"
make_fixture "$dir"
cat > "$dir/Cargo.toml" <<'CASE_EOF'
[workspace]
members = ["crates/freshcrab-api", "crates/freshcrab-ui"]
default-members = ["."]
resolver = "2"

[workspace.package]
version = "9.9.9" # workspace version
description = """
[not-a-table]
"""
version = "9.9.8"

[package]
name = "freshcrab"
version.workspace = true
edition = "2021"
CASE_EOF
plant "$dir" "workspace duplicate behind multiline string"
assert_workspace_version "$dir" diverge "no single X.Y.Z [workspace.package] version found"
run_case "workspace duplicate behind multiline string fails" fail "$dir" "no single X.Y.Z [workspace.package] version found in Cargo.toml"

# `version.workspace = 1` is not the boolean cargo requires.
dir="${TMP}/inherit-int"
make_fixture "$dir"
sed -i.bak 's/version\.workspace = true/version.workspace = 1/' "$dir/crates/freshcrab-api/Cargo.toml"
rm -f "$dir/crates/freshcrab-api/Cargo.toml.bak"
plant "$dir" "inheritance is an int"
assert_workspace_version "$dir" diverge
run_case "integer inheritance fails" fail "$dir" "crates/freshcrab-api/Cargo.toml does not inherit the workspace version"

# A quoted inheritance key is valid TOML and inherits.
dir="${TMP}/quoted-key-inherit"
make_fixture "$dir"
sed -i.bak 's/version\.workspace = true/"version".workspace = true/' "$dir/crates/freshcrab-api/Cargo.toml"
rm -f "$dir/crates/freshcrab-api/Cargo.toml.bak"
plant "$dir" "quoted inheritance key"
assert_workspace_version "$dir" 9.9.9
run_case "quoted-key inheritance passes" pass "$dir"
assert_workspace_version "$dir" 9.9.10

# Single-component and bare partial-precision tags pin a release
# line just as surely as a full version. Assembled, never written
# out (see image_tag).
dir="${TMP}/major-tag"
make_fixture "$dir"
printf 'podman pull ghcr.io/geckonia/freshcrab:v%s\n' "9" >> "$dir/README.md"
plant "$dir" "major-only tag"
run_case "major-only image tag fails" fail "$dir" "concrete freshcrab image tag still appears in"

dir="${TMP}/bare-partial-tag"
make_fixture "$dir"
printf 'podman pull ghcr.io/geckonia/freshcrab:%s\n' "9.9" >> "$dir/README.md"
plant "$dir" "bare partial tag"
run_case "bare partial-precision image tag fails" fail "$dir" "concrete freshcrab image tag still appears in"

dir="${TMP}/ui-major-tag"
make_fixture "$dir"
printf 'podman pull ghcr.io/geckonia/freshcrab-ui:v%s\n' "9" >> "$dir/README.md"
plant "$dir" "ui major-only tag"
run_case "major-only ui image tag fails" fail "$dir" "concrete freshcrab image tag still appears in"

# A digest pin pins the exact image just as surely as a concrete
# tag, so it fails in the same way: the ui image, a sha512 digest,
# uppercase hex and a truncated digest are the same pin shape, and
# a tag carrying a digest fails through either form. Assembled,
# never written out (see image_tag).
digest64=$(printf 'a%.0s' {1..64})
digest128=$(printf 'b%.0s' {1..128})
digest_upper=$(printf 'A%.0s' {1..64})

dir="${TMP}/digest-pin"
make_fixture "$dir"
printf 'podman pull ghcr.io/geckonia/freshcrab@sha256:%s\n' "$digest64" >> "$dir/README.md"
plant "$dir" "digest pin"
run_case "digest pin fails" fail "$dir" "concrete freshcrab image tag still appears in"

dir="${TMP}/ui-digest-pin"
make_fixture "$dir"
printf 'podman pull ghcr.io/geckonia/freshcrab-ui@sha256:%s\n' "$digest64" >> "$dir/README.md"
plant "$dir" "ui digest pin"
run_case "ui digest pin fails" fail "$dir" "concrete freshcrab image tag still appears in"

dir="${TMP}/sha512-digest-pin"
make_fixture "$dir"
printf 'podman pull ghcr.io/geckonia/freshcrab@sha512:%s\n' "$digest128" >> "$dir/README.md"
plant "$dir" "sha512 digest pin"
run_case "sha512 digest pin fails" fail "$dir" "concrete freshcrab image tag still appears in"

dir="${TMP}/uppercase-digest-pin"
make_fixture "$dir"
printf 'podman pull ghcr.io/geckonia/freshcrab@sha256:%s\n' "$digest_upper" >> "$dir/README.md"
plant "$dir" "uppercase hex digest pin"
run_case "uppercase hex digest pin fails" fail "$dir" "concrete freshcrab image tag still appears in"

dir="${TMP}/truncated-digest-pin"
make_fixture "$dir"
printf 'podman pull ghcr.io/geckonia/freshcrab@sha256:%s\n' "abc123" >> "$dir/README.md"
plant "$dir" "truncated digest pin"
run_case "truncated digest pin fails" fail "$dir" "concrete freshcrab image tag still appears in"

dir="${TMP}/tag-digest-pin"
make_fixture "$dir"
printf 'podman pull %s@sha256:%s\n' "$(image_tag 9.9.7)" "$digest64" >> "$dir/README.md"
plant "$dir" "tag and digest pin"
run_case "tag and digest pin fails" fail "$dir" "concrete freshcrab image tag still appears in"

# A digest beside a non-concrete tag is still a pin: floating and
# placeholder tags stay allowed only without one, so each of them
# carrying a digest fails like a concrete tag. The ui and worker
# images, a sha512 or sha384 digest, an uppercase algorithm
# spelling and a hyphenated, dotted tag are the same shape.
for digest_tag in latest ci vX.Y.Z X.Y.Z vX edge ci-2026.01; do
  dir="${TMP}/digest-beside-${digest_tag}"
  make_fixture "$dir"
  printf 'podman pull ghcr.io/geckonia/freshcrab:%s@sha256:%s\n' "$digest_tag" "$digest64" >> "$dir/README.md"
  plant "$dir" "digest beside ${digest_tag} tag"
  run_case "digest beside ${digest_tag} tag fails" fail "$dir" "concrete freshcrab image tag still appears in"
done

dir="${TMP}/ui-floating-digest-pin"
make_fixture "$dir"
printf 'podman pull ghcr.io/geckonia/freshcrab-ui:latest@sha512:%s\n' "$digest128" >> "$dir/README.md"
plant "$dir" "ui floating tag and digest pin"
run_case "ui floating tag and digest pin fails" fail "$dir" "concrete freshcrab image tag still appears in"

dir="${TMP}/worker-floating-digest-pin"
make_fixture "$dir"
printf 'podman pull localhost/freshcrab-worker:latest@sha256:%s\n' "$digest64" >> "$dir/README.md"
plant "$dir" "worker floating tag and digest pin"
run_case "worker floating tag and digest pin fails" fail "$dir" "concrete freshcrab image tag still appears in"

dir="${TMP}/uppercase-algo-digest-pin"
make_fixture "$dir"
printf 'podman pull ghcr.io/geckonia/freshcrab:latest@SHA256:%s\n' "$digest64" >> "$dir/README.md"
plant "$dir" "uppercase algorithm digest pin"
run_case "uppercase algorithm digest pin fails" fail "$dir" "concrete freshcrab image tag still appears in"

dir="${TMP}/sha384-digest-pin"
make_fixture "$dir"
printf 'podman pull ghcr.io/geckonia/freshcrab:ci@sha384:%s\n' "$digest64" >> "$dir/README.md"
plant "$dir" "sha384 digest pin"
run_case "sha384 digest pin fails" fail "$dir" "concrete freshcrab image tag still appears in"

# Floating tags are not version copies: the quadlet units and CI
# name the locally built image that way, so they pass.
dir="${TMP}/floating-tags"
make_fixture "$dir"
{
  printf 'Image=localhost/freshcrab:latest\n'
  printf 'tags="--tag freshcrab:ci"\n'
  printf 'podman build -t localhost/freshcrab-worker:latest .\n'
  printf 'podman pull ghcr.io/geckonia/freshcrab:main\n'
  printf 'podman pull ghcr.io/geckonia/freshcrab:stable\n'
  printf 'podman pull ghcr.io/geckonia/freshcrab:edge\n'
  printf 'Volume=freshcrab-state:/var/lib/freshcrab:U\n'
  printf 'the floating tag is freshcrab:latest.\n'
} >> "$dir/README.md"
plant "$dir" "floating tags"
run_case "floating image tags pass" pass "$dir"
assert_bumped "$dir"

# A service host with a port is not an image reference: the
# compose deployment names its upstreams as a URL authority and
# a Caddy reverse_proxy target, so those pass. A bare numeric
# tag outside a host context is still a pinned image copy.
dir="${TMP}/host-ports"
make_fixture "$dir"
{
  printf 'reverse_proxy freshcrab-ui:8080 {
'
  printf -- '--daemon-url http://freshcrab:8081
'
  printf 'reverse_proxy  freshcrab-ui:8080 {\n'
  printf 'http://user@freshcrab:8081/\n'
} >> "$dir/README.md"
plant "$dir" "host ports"
run_case "service host ports pass" pass "$dir"
assert_bumped "$dir"

dir="${TMP}/bare-numeric-tag"
make_fixture "$dir"
printf 'podman pull ghcr.io/geckonia/freshcrab:%s
' "8080" >> "$dir/README.md"
plant "$dir" "bare numeric tag"
run_case "bare numeric image tag fails" fail "$dir" "concrete freshcrab image tag still appears in"

# The host exemption is port-scoped: a version tag or digest in
# a host context is still a pinned image copy and fails.
host_pin_n=0
for host_pin in "//freshcrab:""v9.9.7" "reverse_proxy freshcrab:""v9" "reverse_proxy freshcrab:""0.1.4"; do
  host_pin_n=$((host_pin_n + 1))
  dir="${TMP}/host-pin-$(printf '%s' "$host_pin" | tr -c 'a-z0-9' '-')"
  make_fixture "$dir"
  printf '%s\n' "$host_pin" >> "$dir/README.md"
  plant "$dir" "host pin ${host_pin}"
  run_case "host-context pin ${host_pin_n} fails" fail "$dir" "concrete freshcrab image tag still appears in"
done

dir="${TMP}/host-digest-pin"
make_fixture "$dir"
printf 'reverse_proxy freshcrab@sha256:%s\n' "$digest64" >> "$dir/README.md"
plant "$dir" "host digest pin"
run_case "host-context digest pin fails" fail "$dir" "concrete freshcrab image tag still appears in"

# A digit run past the port range is not a port: a date-shaped
# numeric tag in a host context still fails.
dir="${TMP}/host-oversized-port"
make_fixture "$dir"
printf '//freshcrab:%s\n' "20261220" >> "$dir/README.md"
plant "$dir" "host oversized port"
run_case "host-context oversized port fails" fail "$dir" "concrete freshcrab image tag still appears in"

# A duplicated lock entry refuses in every TOML spelling of its
# name line, not only the canonical one cargo writes.
dir="${TMP}/lock-duplicate-comment"
make_fixture "$dir"
printf '\n[[package]]\nname = "freshcrab" # duplicate\nversion = "1.2.3"\n' >> "$dir/Cargo.lock"
plant "$dir" "duplicate lock entry with comment"
run_case "duplicate lock entry with comment fails" fail "$dir" "expected exactly one Cargo.lock entry for freshcrab (got 2)"

dir="${TMP}/lock-duplicate-single-quote"
make_fixture "$dir"
printf "\n[[package]]\nname = 'freshcrab'\nversion = \"1.2.3\"\n" >> "$dir/Cargo.lock"
plant "$dir" "duplicate lock entry single-quoted"
run_case "duplicate lock entry single-quoted fails" fail "$dir" "expected exactly one Cargo.lock entry for freshcrab (got 2)"

dir="${TMP}/lock-duplicate-quoted-key"
make_fixture "$dir"
printf '\n[[package]]\n"name" = "freshcrab"\nversion = "1.2.3"\n' >> "$dir/Cargo.lock"
plant "$dir" "duplicate lock entry quoted key"
run_case "duplicate lock entry quoted key fails" fail "$dir" "expected exactly one Cargo.lock entry for freshcrab (got 2)"

# Markdown is a release surface under every extension and case
# spelling, not only lowercase .md.
dir="${TMP}/worker-stale-upper-md"
make_fixture "$dir"
mkdir -p "$dir/worker"
printf 'pinned at 9.9.9\n' > "$dir/worker/UPPER.MD"
plant "$dir" "stale version in uppercase markdown"
run_case "stale version in uppercase markdown fails" fail "$dir"

dir="${TMP}/worker-stale-markdown-ext"
make_fixture "$dir"
mkdir -p "$dir/worker"
printf 'pinned at 9.9.9\n' > "$dir/worker/notes.markdown"
plant "$dir" "stale version in .markdown file"
run_case "stale version in .markdown file fails" fail "$dir"

dir="${TMP}/worker-stale-mdx"
make_fixture "$dir"
mkdir -p "$dir/worker"
printf 'pinned at 9.9.9\n' > "$dir/worker/notes.mdx"
plant "$dir" "stale version in mdx file"
run_case "stale version in mdx file fails" fail "$dir"

# The remaining markdown extensions are the same surface: a stale
# copy does not escape by spelling the extension .mdown, .livemd
# or .scd.
for ext in mdown mkd mkdn mdwn mkdown mdtxt mdtext mdc livemd ronn scd qmd rmd workbook; do
  dir="${TMP}/worker-stale-${ext}"
  make_fixture "$dir"
  mkdir -p "$dir/worker"
  printf 'pinned at 9.9.9\n' > "$dir/worker/notes.${ext}"
  plant "$dir" "stale version in .${ext} file"
  run_case "stale version in .${ext} file fails" fail "$dir"
done

dir="${TMP}/worker-stale-upper-mdown"
make_fixture "$dir"
mkdir -p "$dir/worker"
printf 'pinned at 9.9.9\n' > "$dir/worker/notes.MDOWN"
plant "$dir" "stale version in uppercase .MDOWN file"
run_case "stale version in uppercase .MDOWN file fails" fail "$dir"

dir="${TMP}/worker-stale-upper-livemd"
make_fixture "$dir"
mkdir -p "$dir/worker"
printf 'pinned at 9.9.9\n' > "$dir/worker/notes.LIVEMD"
plant "$dir" "stale version in uppercase .LIVEMD file"
run_case "stale version in uppercase .LIVEMD file fails" fail "$dir"

# Extensionless changelog-style files are markdown surfaces too,
# at the root and anywhere else, in any case spelling, and with a
# plain-text or markup suffix on the same basename.
dir="${TMP}/root-stale-changelog"
make_fixture "$dir"
printf 'pinned at 9.9.9\n' > "$dir/CHANGELOG"
plant "$dir" "stale version in root CHANGELOG"
run_case "stale version in root CHANGELOG fails" fail "$dir"

for doc_name in CHANGELOG CHANGES HISTORY NEWS README CONTRIBUTING INSTALL; do
  dir="${TMP}/worker-stale-extensionless-${doc_name}"
  make_fixture "$dir"
  mkdir -p "$dir/worker"
  printf 'pinned at 9.9.9\n' > "$dir/worker/${doc_name}"
  plant "$dir" "stale version in extensionless ${doc_name}"
  run_case "stale version in extensionless ${doc_name} fails" fail "$dir"
done

dir="${TMP}/worker-stale-lowercase-changelog"
make_fixture "$dir"
mkdir -p "$dir/worker"
printf 'pinned at 9.9.9\n' > "$dir/worker/changelog"
plant "$dir" "stale version in lowercase changelog"
run_case "stale version in lowercase changelog fails" fail "$dir"

for doc_file in CHANGELOG.txt README.rst NEWS.adoc; do
  dir="${TMP}/worker-stale-${doc_file}"
  make_fixture "$dir"
  mkdir -p "$dir/worker"
  printf 'pinned at 9.9.9\n' > "$dir/worker/${doc_file}"
  plant "$dir" "stale version in ${doc_file}"
  run_case "stale version in ${doc_file} fails" fail "$dir"
done

# Concrete tags in other valid Docker shapes fail like the plain
# form: an uppercase V, an alpha prefix before the version, and
# sibling freshcrab-prefixed image names. Assembled, never
# written out (see image_tag).
for tag_shape in 'V%s' 'release-%s' 'version-%s' 'v-%s' 'ci-%s'; do
  dir="${TMP}/tag-shape-${tag_shape%%\%*}"
  make_fixture "$dir"
  # shellcheck disable=SC2059 # the shape is the printf format
  printf "podman pull ghcr.io/geckonia/freshcrab:${tag_shape}\n" "9.9.7" >> "$dir/README.md"
  plant "$dir" "tag shape ${tag_shape}"
  run_case "concrete tag shape ${tag_shape} fails" fail "$dir" "concrete freshcrab image tag still appears in"
done

for image_name in freshcrab-api freshcrab-cli freshcrab-daemon freshcrab-ui-worker freshcrab-worker-ui freshcrab2 freshcrab_foo; do
  dir="${TMP}/image-name-${image_name}"
  make_fixture "$dir"
  printf 'podman pull ghcr.io/geckonia/%s:v%s\n' "$image_name" "9.9.7" >> "$dir/README.md"
  plant "$dir" "sibling image ${image_name}"
  run_case "concrete ${image_name} image tag fails" fail "$dir" "concrete freshcrab image tag still appears in"
done

# A reference split across a backslash-newline continuation is
# seen joined, in a shell file and a markdown snippet, for a tag
# and for a digest; the stale scan joins continuations too.
dir="${TMP}/continuation-tag"
make_fixture "$dir"
printf 'podman pull ghcr.io/geckonia/freshcrab:\\\n  v%s\n' "9.9.7" > "$dir/install.sh"
plant "$dir" "continuation tag"
run_case "continuation-split tag fails" fail "$dir" "concrete freshcrab image tag still appears in"

dir="${TMP}/continuation-digest"
make_fixture "$dir"
printf 'podman pull ghcr.io/geckonia/freshcrab@\\\n  sha256:%s\n' "$digest64" > "$dir/install.sh"
plant "$dir" "continuation digest"
run_case "continuation-split digest fails" fail "$dir" "concrete freshcrab image tag still appears in"

dir="${TMP}/continuation-markdown-tag"
make_fixture "$dir"
printf 'podman pull ghcr.io/geckonia/freshcrab:\\\n  v%s\n' "9.9.7" >> "$dir/README.md"
plant "$dir" "continuation tag in markdown"
run_case "continuation-split markdown tag fails" fail "$dir" "concrete freshcrab image tag still appears in"

dir="${TMP}/continuation-stale"
make_fixture "$dir"
printf 'pinned at 9.9.\\\n9\n' >> "$dir/README.md"
plant "$dir" "continuation stale version"
run_case "continuation-split stale version fails" fail "$dir"

# The stale enumeration covers the sibling doc names and doc
# file shapes, not only markdown and the changelog names: a
# stale copy does not escape by naming the file VERSION, adding
# .html to CHANGELOG, or using a plain-text, markup or shell
# file outside the release dirs.
for stale_file in VERSION VERSION.txt NOTES NOTES.txt TODO AUTHORS NOTICE RELEASE WHATSNEW WHATS-NEW WHATS_NEW worker/CHANGE-LOG worker/READ-ME CHANGELOG.html CHANGELOG.org CHANGELOG.text CHANGELOG.md.txt worker/README.html worker/README.asciidoc worker/README.md.txt worker/release-notes.txt worker/release-notes worker/notes.txt worker/notes.rst worker/notes.adoc worker/notes.asciidoc worker/notes.org worker/notes.html worker/notes.htm worker/guide.txt worker/guide.rst worker/guide.html install.sh worker/run.sh; do
  stale_label=$(printf '%s' "$stale_file" | tr '/.' '__')
  dir="${TMP}/stale-shape-${stale_label}"
  make_fixture "$dir"
  mkdir -p "$dir/$(dirname "$stale_file")"
  printf 'pinned at 9.9.9\n' > "$dir/$stale_file"
  plant "$dir" "stale version in ${stale_file}"
  run_case "stale version in ${stale_label} fails" fail "$dir"
done

# A digit-carrying tag fails even with no separator before the
# digit: release9, rc1 and a dated ci tag pin a build like the
# separated forms do. Assembled, never written out (see
# image_tag).
for digit_tag in release9 rc1 ci20261218 beta2 version9 alpha1; do
  dir="${TMP}/digit-tag-${digit_tag}"
  make_fixture "$dir"
  printf 'podman pull ghcr.io/geckonia/freshcrab:%s\n' "$digit_tag" >> "$dir/README.md"
  plant "$dir" "digit tag ${digit_tag}"
  run_case "digit tag ${digit_tag} fails" fail "$dir" "concrete freshcrab image tag still appears in"
done

# Dot and double-separator image names are the same surface as
# the hyphenated ones, for a concrete tag and for a digest pin
# beside a floating tag.
for image_name in freshcrab.ui freshcrab--ui freshcrab__ui freshcrab2.ui freshcrab-ui--worker; do
  dir="${TMP}/image-name-${image_name}"
  make_fixture "$dir"
  printf 'podman pull ghcr.io/geckonia/%s:v%s\n' "$image_name" "9.9.7" >> "$dir/README.md"
  plant "$dir" "sibling image ${image_name}"
  run_case "concrete ${image_name} image tag fails" fail "$dir" "concrete freshcrab image tag still appears in"
done

dir="${TMP}/dot-name-digest-pin"
make_fixture "$dir"
printf 'podman pull ghcr.io/geckonia/%s:latest@sha256:%s\n' "freshcrab.ui" "$digest64" >> "$dir/README.md"
plant "$dir" "dot-name digest pin"
run_case "dot-name digest pin fails" fail "$dir" "concrete freshcrab image tag still appears in"

# A stale copy at the end of a sentence is a stale copy: the
# sentence period after it does not hide it, alone or before the
# next sentence.
dir="${TMP}/sentence-end-stale"
make_fixture "$dir"
printf 'Pinned at 9.9.9.\n' >> "$dir/README.md"
plant "$dir" "sentence-end stale version"
run_case "sentence-end stale version fails" fail "$dir"

dir="${TMP}/sentence-end-stale-next"
make_fixture "$dir"
printf 'Pinned at 9.9.9. Upgrade soon.\n' >> "$dir/README.md"
plant "$dir" "sentence-end stale version before next sentence"
run_case "sentence-end stale version before next sentence fails" fail "$dir"

# A longer version that merely contains the old one is not the
# old version, on either side.
dir="${TMP}/longer-version-contains-old"
make_fixture "$dir"
printf 'Tool versions 19.9.9, 9.9.9.1 and 1.9.9.9 are unrelated.\n' >> "$dir/README.md"
plant "$dir" "longer versions containing the old one"
run_case "longer versions containing the old one pass" pass "$dir"
assert_bumped "$dir"

# A symlinked surface is scanned through the link under its
# link path: a docs page linking a source-tree file carries
# that file's stale copy and concrete tag onto the surface.
dir="${TMP}/symlinked-stale-surface"
make_fixture "$dir"
mkdir -p "$dir/src"
printf 'pinned at 9.9.9\n' > "$dir/src/fixture-data.txt"
ln -s ../src/fixture-data.txt "$dir/docs/linked.md"
plant "$dir" "symlinked stale surface"
run_case "symlinked stale surface fails" fail "$dir"

dir="${TMP}/symlinked-tag-surface"
make_fixture "$dir"
mkdir -p "$dir/src"
printf 'podman pull %s\n' "$(image_tag 9.9.7)" > "$dir/src/image-fixture.txt"
ln -s ../src/image-fixture.txt "$dir/docs/linked-image.md"
plant "$dir" "symlinked tag surface"
run_case "symlinked tag surface fails" fail "$dir" "concrete freshcrab image tag still appears in"

# A symlinked directory is scanned the same way, file by file
# under the link path; a link cycle inside it does not hang the
# scan.
dir="${TMP}/symlinked-dir-surface"
make_fixture "$dir"
mkdir -p "$dir/src/shared"
printf 'pinned at 9.9.9\n' > "$dir/src/shared/guide.txt"
ln -s . "$dir/src/shared/self"
ln -s ../src/shared "$dir/docs/linked-dir"
plant "$dir" "symlinked directory surface"
run_case "symlinked directory surface fails" fail "$dir"

# The same directory reached through two paths inside one
# symlinked directory is scanned under both paths: the src/
# spelling is excluded, the alias spelling is a surface, and
# visiting the excluded spelling first must not dedup the
# surface spelling away. Only the ancestor chain guards cycles.
dir="${TMP}/symlinked-dir-alias-stale"
make_fixture "$dir"
mkdir -p "$dir/src/shared/src"
printf 'pinned at 9.9.9\n' > "$dir/src/shared/src/guide.txt"
ln -s src "$dir/src/shared/alias"
ln -s src/shared "$dir/linked"
plant "$dir" "symlinked directory alias stale surface"
run_case "symlinked directory alias stale surface fails" fail "$dir"

dir="${TMP}/symlinked-dir-alias-tag"
make_fixture "$dir"
mkdir -p "$dir/src/shared/src"
printf 'podman pull %s\n' "$(image_tag 9.9.7)" > "$dir/src/shared/src/guide.txt"
ln -s src "$dir/src/shared/alias"
ln -s src/shared "$dir/linked"
plant "$dir" "symlinked directory alias tag surface"
run_case "symlinked directory alias tag surface fails" fail "$dir" "concrete freshcrab image tag still appears in"

# A broken symlink carries no content to scan and passes.
dir="${TMP}/broken-symlink-surface"
make_fixture "$dir"
ln -s no-such-target.md "$dir/docs/broken.md"
plant "$dir" "broken symlink surface"
run_case "broken symlink surface passes" pass "$dir"
assert_bumped "$dir"

# A concrete tag string in a cargo source/test tree is a
# fixture, not a published surface: benches, examples, fuzz,
# build.rs and a nested src pass like src/ and tests/ do.
dir="${TMP}/source-tree-tags"
make_fixture "$dir"
mkdir -p "$dir/benches" "$dir/examples" "$dir/crates/freshcrab-api/benches" "$dir/crates/freshcrab-api/examples" "$dir/fuzz/fuzz_targets" "$dir/worker/src"
for source_file in benches/bench.rs examples/demo.rs crates/freshcrab-api/benches/bench.rs crates/freshcrab-api/examples/demo.rs crates/freshcrab-api/build.rs build.rs fuzz/fuzz_targets/example.rs worker/src/main.rs; do
  printf 'const IMAGE: &str = "%s";\n' "$(image_tag 9.9.7)" > "$dir/$source_file"
done
plant "$dir" "tag fixtures in source trees"
run_case "tag fixtures in source and test trees pass" pass "$dir"
assert_bumped "$dir"

# The release dirs are scanned whole in tag mode too: a nested
# src/, tests/ or build.rs under one is a published surface, so a
# concrete tag or digest there fails like one at the top of the
# dir. The stale check reads them whole the same way.
for release_dir in docs contrib completions man scripts; do
  for nested in src tests; do
    dir="${TMP}/release-dir-${release_dir}-${nested}-tag"
    make_fixture "$dir"
    mkdir -p "$dir/${release_dir}/${nested}"
    printf 'podman pull %s\n' "$(image_tag 9.9.7)" > "$dir/${release_dir}/${nested}/install.md"
    plant "$dir" "tag in ${release_dir}/${nested}"
    run_case "tag in ${release_dir} ${nested} fails" fail "$dir" "concrete freshcrab image tag still appears in"
  done
  dir="${TMP}/release-dir-${release_dir}-build-rs-tag"
  make_fixture "$dir"
  mkdir -p "$dir/${release_dir}"
  printf 'podman pull %s\n' "$(image_tag 9.9.7)" > "$dir/${release_dir}/build.rs"
  plant "$dir" "tag in ${release_dir}/build.rs"
  run_case "tag in ${release_dir} build.rs fails" fail "$dir" "concrete freshcrab image tag still appears in"
done

dir="${TMP}/docs-src-digest"
make_fixture "$dir"
mkdir -p "$dir/docs/src"
printf 'podman pull ghcr.io/geckonia/freshcrab@sha256:%s\n' "$digest64" > "$dir/docs/src/install.md"
plant "$dir" "digest in docs/src"
run_case "digest in docs src fails" fail "$dir" "concrete freshcrab image tag still appears in"

dir="${TMP}/docs-src-stale"
make_fixture "$dir"
mkdir -p "$dir/docs/src"
printf 'pinned at 9.9.9\n' > "$dir/docs/src/guide.txt"
plant "$dir" "stale copy in docs/src"
run_case "stale copy in docs src fails" fail "$dir"

# A multiline description in [workspace.package] is string
# content, not keys or headers: one carrying a version line or a
# table-header line before the real version still bumps, and the
# description survives byte for byte.
for description_case in version-line table-line; do
  dir="${TMP}/multiline-description-${description_case}"
  make_fixture "$dir"
  if [ "$description_case" = version-line ]; then
    description_line='version = "9.9.9"'
  else
    description_line='[not-a-table]'
  fi
  cat > "$dir/Cargo.toml" <<CASE_EOF
[workspace]
members = ["crates/freshcrab-api", "crates/freshcrab-ui"]
default-members = ["."]
resolver = "2"

[workspace.package]
description = """
${description_line}
"""
version = "9.9.9" # workspace version

[package]
name = "freshcrab"
version.workspace = true
edition = "2021"
CASE_EOF
  plant "$dir" "multiline description ${description_case}"
  assert_workspace_version "$dir" 9.9.9
  run_case "multiline description ${description_case} bumps" pass "$dir"
  assert_bumped "$dir"
  assert_workspace_version "$dir" 9.9.10
  if ! grep -F -q "$description_line" "$dir/Cargo.toml"; then
    echo "FAIL: multiline description ${description_case} did not survive the bump" >&2
    failures=1
  fi
done

# The documented rewrite bound: a workspace version with no
# plain single-line string under [workspace.package] — an
# inline-table or multiline-string form — refuses instead of
# guessing at the edit, and restores the tree.
dir="${TMP}/inline-workspace-version"
make_fixture "$dir"
cat > "$dir/Cargo.toml" <<'CASE_EOF'
[workspace]
members = ["crates/freshcrab-api", "crates/freshcrab-ui"]
default-members = ["."]
resolver = "2"
package = { version = "9.9.9" }

[package]
name = "freshcrab"
version.workspace = true
edition = "2021"
CASE_EOF
plant "$dir" "inline workspace version"
assert_workspace_version "$dir" 9.9.9
run_case "inline workspace version refuses" fail "$dir" "no single plain [workspace.package] version line to rewrite"
if [ -n "$(cd "$dir" && git status --porcelain)" ]; then
  echo "FAIL: inline-workspace refusal left edits behind" >&2
  failures=1
fi

dir="${TMP}/multiline-workspace-version"
make_fixture "$dir"
sed -i.bak 's/version = "9.9.9" # workspace version/version = """9.9.9"""/' "$dir/Cargo.toml"
rm -f "$dir/Cargo.toml.bak"
plant "$dir" "multiline workspace version"
assert_workspace_version "$dir" 9.9.9
run_case "multiline workspace version refuses" fail "$dir" "no single plain [workspace.package] version line to rewrite"
if [ -n "$(cd "$dir" && git status --porcelain)" ]; then
  echo "FAIL: multiline-workspace refusal left edits behind" >&2
  failures=1
fi

# The real tree bumps clean: the workspace line, lock entries and
# man stamps move to the next patch version, every manifest still
# inherits, and the docs still carry only the placeholder tag. The
# current version is derived from the tree, never written here, so
# this case keeps proving the real surfaces at every version.
real_version=$(cd "$REPO_ROOT" && bash scripts/check-workspace-version.sh)
IFS=. read -r real_major real_minor real_patch <<<"$real_version"
real_next="${real_major}.${real_minor}.$((10#$real_patch + 1))"
if [ "$real_patch" -gt 0 ]; then
  real_older="${real_major}.${real_minor}.$((10#$real_patch - 1))"
elif [ "$real_minor" -gt 0 ]; then
  real_older="${real_major}.$((10#$real_minor - 1)).0"
else
  real_older="0.0.0"
fi

dir="${TMP}/real-tree"
make_real_tree "$dir"
run_case "real tree bumps" pass "$dir" "" "$real_next"
assert_workspace_version "$dir" "$real_next"
if ! grep -F -q "freshcrab ${real_next}" "$dir/man/freshcrab.1"; then
  echo "FAIL: real-tree man page does not carry ${real_next}" >&2
  failures=1
fi
if grep -E -q 'freshcrab:v[0-9]+\.[0-9]+\.[0-9]+' "$dir/README.md" "$dir/docs/runbook.md"; then
  echo "FAIL: real docs carry a concrete image tag" >&2
  failures=1
fi
if ! grep -F -q 'ghcr.io/geckonia/freshcrab:vX.Y.Z' "$dir/README.md" \
  || ! grep -F -q 'ghcr.io/geckonia/freshcrab:vX.Y.Z' "$dir/docs/runbook.md"; then
  echo "FAIL: real docs lost the placeholder image tag" >&2
  failures=1
fi
echo "ok: real tree carries no concrete version copy"

# A concrete tag older than the real version, planted in the real
# README, fails the real bump: the lag shape that rotted unnoticed,
# proven against the tree it rotted in.
dir="${TMP}/real-tree-older-tag"
make_real_tree "$dir"
printf 'podman pull %s\n' "$(image_tag "$real_older")" >> "$dir/README.md"
plant "$dir" "older tag in real docs"
run_case "real older-than-old tag fails" fail "$dir" "concrete freshcrab image tag still appears in" "$real_next"

# An unrelated string equal to the real version in the real source,
# tests and workflows does not fail the real bump.
dir="${TMP}/real-tree-unrelated"
make_real_tree "$dir"
printf 'pub const TOOL: &str = "%s";\n' "$real_version" > "$dir/src/example-version.rs"
printf 'fixture version %s\n' "$real_version" > "$dir/tests/example-version.txt"
printf 'uses: example/action@v%s\n' "$real_version" > "$dir/.github/workflows/example-version.yml"
plant "$dir" "unrelated equal versions in real tree"
run_case "real unrelated equal versions pass" pass "$dir" "" "$real_next"
assert_workspace_version "$dir" "$real_next"

if [ "${failures}" -ne 0 ]; then
  echo "bump-version stale-check tests failed" >&2
  exit 1
fi
echo "all bump-version stale-check tests passed"
