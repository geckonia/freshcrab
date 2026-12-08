#!/usr/bin/env bash
# Tests for lockfile-crates.awk, the crate-list parser the
# lockfile-refresh workflow feeds from the Cargo.lock diff.
# Run: bash .github/workflows/lockfile-crates-test.sh
# (also run first in the `test` job in .github/workflows/test.yml).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
AWK_FILE="${SCRIPT_DIR}/lockfile-crates.awk"
TMP="$(mktemp -d)"
trap 'rm -rf "${TMP}"' EXIT

failures=0
check() {
  local name="$1" input="$2" expected="$3"
  local expected_file="${TMP}/expected.out" actual_file="${TMP}/actual.out"
  # Compare via files, not strings: command substitution strips
  # trailing newlines, so a stray blank line in the parser output
  # would compare equal and hide.
  if [ -n "${expected}" ]; then printf '%s\n' "${expected}" > "${expected_file}"; else : > "${expected_file}"; fi
  # Guard the awk run: with `set -e` an awk failure (missing file,
  # syntax error) would abort the whole suite instead of failing
  # just this fixture.
  # awk stderr stays visible: a failed run must show why instead of
  # only the AWK_FAILED marker.
  if ! awk -f "${AWK_FILE}" "${input}" > "${actual_file}" 2>"${TMP}/awk.err"; then
    echo "awk failed for ${name}:" >&2
    cat "${TMP}/awk.err" >&2
    printf '%s\n' "AWK_FAILED" > "${actual_file}"
  fi
  if ! diff "${expected_file}" "${actual_file}" >/dev/null; then
    echo "FAIL: ${name}" >&2
    diff "${expected_file}" "${actual_file}" >&2 || true
    failures=1
  else
    echo "ok: ${name}"
  fi
}

# Version bump on one package, unchanged package next to it.
cat > "${TMP}/bump.diff" <<'EOF'
diff --git a/Cargo.lock b/Cargo.lock
--- a/Cargo.lock
+++ b/Cargo.lock
@@ -500,7 +500,7 @@
 [[package]]
 name = "foo"
-version = "1.0.0"
+version = "1.1.0"
 source = "registry+https://github.com/rust-lang/crates.io-index"
 checksum = "aaa"
 
 [[package]]
 name = "bar"
 version = "2.0.0"
 source = "registry+https://github.com/rust-lang/crates.io-index"
 checksum = "bbb"
EOF
check "version bump" "${TMP}/bump.diff" "- foo 1.0.0 -> 1.1.0"

# Two packages bumped in one diff: both lines, in order.
cat > "${TMP}/multi.diff" <<'EOF'
diff --git a/Cargo.lock b/Cargo.lock
--- a/Cargo.lock
+++ b/Cargo.lock
@@ -500,7 +500,7 @@
 [[package]]
 name = "foo"
-version = "1.0.0"
+version = "1.1.0"
 source = "registry+https://github.com/rust-lang/crates.io-index"
 checksum = "aaa"
 
 [[package]]
 name = "bar"
-version = "2.0.0"
+version = "2.1.0"
 source = "registry+https://github.com/rust-lang/crates.io-index"
 checksum = "bbb"
EOF
check "two packages bumped" "${TMP}/multi.diff" "- foo 1.0.0 -> 1.1.0
- bar 2.0.0 -> 2.1.0"

# Package added.
cat > "${TMP}/added.diff" <<'EOF'
diff --git a/Cargo.lock b/Cargo.lock
--- a/Cargo.lock
+++ b/Cargo.lock
@@ -600,0 +601,5 @@
+[[package]]
+name = "bar"
+version = "2.0.0"
+source = "registry+https://github.com/rust-lang/crates.io-index"
+checksum = "bbb"
EOF
check "package added" "${TMP}/added.diff" "- bar 2.0.0 (new)"

# Package dropped.
cat > "${TMP}/removed.diff" <<'EOF'
diff --git a/Cargo.lock b/Cargo.lock
--- a/Cargo.lock
+++ b/Cargo.lock
@@ -600,5 +600,0 @@
-[[package]]
-name = "baz"
-version = "3.0.0"
-source = "registry+https://github.com/rust-lang/crates.io-index"
-checksum = "ccc"
EOF
check "package removed" "${TMP}/removed.diff" "- baz 3.0.0 (removed)"

# Regression: a top-level `version = N` change (the lockfile format
# version, outside any [[package]] block) must not bleed into the
# next package as a bogus line. The old flush() early-returned on
# an empty name without clearing old/new, so this fixture used to
# emit a spurious "- qux 3 -> 4" line before the real foo line.
cat > "${TMP}/stale.diff" <<'EOF'
diff --git a/Cargo.lock b/Cargo.lock
--- a/Cargo.lock
+++ b/Cargo.lock
@@ -1,3 +1,3 @@
-version = 3
+version = 4
 
 [[package]]
 name = "qux"
 version = "0.5.0"
 source = "registry+https://github.com/rust-lang/crates.io-index"
 checksum = "abc"
 
 [[package]]
 name = "foo"
-version = "1.0.0"
+version = "1.1.0"
 source = "registry+https://github.com/rust-lang/crates.io-index"
 checksum = "def"
EOF
check "top-level version change does not bleed" "${TMP}/stale.diff" "- foo 1.0.0 -> 1.1.0"

# A diff that changes no package: no output at all. (A hunk touching
# only the lockfile format version and context lines.)
cat > "${TMP}/empty.diff" <<'EOF'
diff --git a/Cargo.lock b/Cargo.lock
--- a/Cargo.lock
+++ b/Cargo.lock
@@ -1,3 +1,3 @@
-version = 3
+version = 4
 
 [[package]]
 name = "qux"
 version = "0.5.0"
 source = "registry+https://github.com/rust-lang/crates.io-index"
 checksum = "abc"
EOF
check "no package change" "${TMP}/empty.diff" ""

# Only a checksum changes inside a package block: the crate list
# is unchanged, so the parser emits nothing.
cat > "${TMP}/checksum.diff" <<'EOF'
diff --git a/Cargo.lock b/Cargo.lock
--- a/Cargo.lock
+++ b/Cargo.lock
@@ -500,7 +500,7 @@
 [[package]]
 name = "foo"
 version = "1.0.0"
 source = "registry+https://github.com/rust-lang/crates.io-index"
-checksum = "aaa"
+checksum = "bbb"
EOF
check "checksum-only change" "${TMP}/checksum.diff" ""

if [ "${failures}" -ne 0 ]; then
  echo "lockfile-crates tests failed" >&2
  exit 1
fi
echo "all lockfile-crates tests passed"
