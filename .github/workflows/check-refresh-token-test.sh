#!/usr/bin/env bash
# Tests for check-refresh-token.sh, the token liveness probe the
# lockfile-refresh workflows run before cargo update.
# Run: bash .github/workflows/check-refresh-token-test.sh
# (also run in the `test` job in .github/workflows/test.yml).
#
# The probe talks to api.github.com, so the tests stub curl (and
# sleep, so a capped wait does not stall the suite) and drive the
# real script through canned HTTP answers: an abuse 403 with
# Retry-After must retry, an out-of-range Retry-After must cap at
# 60 s, and a plain 403 must still fail fast as a scope denial.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROBE="${CHECK_REFRESH_TOKEN_SH:-${SCRIPT_DIR}/check-refresh-token.sh}"
TMP="$(mktemp -d)"
trap 'rm -rf "${TMP}"' EXIT

failures=0

# Stub curl: answers from $STUB_SCENARIO, one call per line:
# CODE|headers|body, with \n inside headers for line breaks.
# Responses are consumed in call order, matching the probe's
# repos GET then pulls POST sequence.
curl() {
  local hdr_file="" resp_file="" prev="" arg
  for arg in "$@"; do
    case "${prev}" in
      -D) hdr_file="${arg}" ;;
      -o) resp_file="${arg}" ;;
    esac
    prev="${arg}"
  done
  local n line code rest headers body
  n="$(cat "${STUB_COUNTER}")"
  n="$((n + 1))"
  printf '%s' "${n}" > "${STUB_COUNTER}"
  line="$(sed -n "${n}p" "${STUB_SCENARIO}")"
  code="${line%%|*}"
  rest="${line#*|}"
  headers="${rest%%|*}"
  body="${rest#*|}"
  printf '%b\n' "${headers}" > "${hdr_file}"
  printf '%b' "${body}" > "${resp_file}"
  printf '%s' "${code}"
}
export -f curl

# Stub sleep: record the wait instead of waiting.
sleep() {
  printf '%s\n' "$*" >> "${STUB_SLEEPS}"
}
export -f sleep

# run_case <name> <scenario> <expected-exit> <expected-sleeps>
#   [stderr-must-match] [stderr-must-not-match]
# expected-sleeps is the newline-joined list of sleep durations.
run_case() {
  local name="$1" scenario="$2" expected_exit="$3" expected_sleeps="$4"
  local want_stderr="${5:-}" reject_stderr="${6:-}"
  local exit_code=0
  printf '%s' "0" > "${TMP}/counter"
  : > "${TMP}/sleeps"
  STUB_SCENARIO="${scenario}" STUB_COUNTER="${TMP}/counter" STUB_SLEEPS="${TMP}/sleeps" \
    GH_TOKEN="dummy" REPOSITORY="owner/repo" DEFAULT_BRANCH="main" \
    bash "${PROBE}" >"${TMP}/stdout" 2>"${TMP}/stderr" || exit_code="$?"
  local sleeps
  sleeps="$(cat "${TMP}/sleeps")"
  if [ "${exit_code}" != "${expected_exit}" ]; then
    echo "FAIL: ${name}: exit ${exit_code}, want ${expected_exit}" >&2
    sed 's/^/  stderr: /' "${TMP}/stderr" >&2
    failures=1
  elif [ "${sleeps}" != "${expected_sleeps}" ]; then
    echo "FAIL: ${name}: slept '${sleeps}', want '${expected_sleeps}'" >&2
    failures=1
  elif [ -n "${want_stderr}" ] && ! grep -q "${want_stderr}" "${TMP}/stderr"; then
    echo "FAIL: ${name}: stderr lacks '${want_stderr}'" >&2
    sed 's/^/  stderr: /' "${TMP}/stderr" >&2
    failures=1
  elif [ -n "${reject_stderr}" ] && grep -q "${reject_stderr}" "${TMP}/stderr"; then
    echo "FAIL: ${name}: stderr contains '${reject_stderr}'" >&2
    sed 's/^/  stderr: /' "${TMP}/stderr" >&2
    failures=1
  else
    echo "ok: ${name}"
  fi
}

# Abuse 403: Retry-After present, remaining quota left, abuse body
# with no rate-limit phrase — must retry, capped at 60 s.
cat > "${TMP}/abuse.scenario" <<'EOF'
403|Retry-After: 120\nX-RateLimit-Remaining: 59|{"message":"You have triggered an abuse detection mechanism. Please wait a few minutes before you try again."}
200||{"permissions":{"push":true}}
422||{"message":"Validation Failed"}
EOF
run_case "abuse 403 retries (Retry-After, remaining left)" "${TMP}/abuse.scenario" 0 "60"

# Out-of-range Retry-After: a 20-digit value must cap at 60 s, not
# error out of the numeric comparison.
cat > "${TMP}/huge.scenario" <<'EOF'
403|Retry-After: 99999999999999999999\nX-RateLimit-Remaining: 0|{"message":"API rate limit exceeded for user ID 1."}
200||{"permissions":{"push":true}}
422||{"message":"Validation Failed"}
EOF
run_case "out-of-range Retry-After caps at 60" "${TMP}/huge.scenario" 0 "60" "" "integer expression expected"

# Plain 403: no Retry-After, quota left, no rate-limit phrase —
# a scope denial, must still fail fast with no retry.
cat > "${TMP}/denied.scenario" <<'EOF'
403|X-RateLimit-Remaining: 59|{"message":"Resource not accessible by integration"}
EOF
run_case "plain 403 fails fast" "${TMP}/denied.scenario" 1 "" "refused on owner/repo (HTTP 403)"

if [ "${failures}" -ne 0 ]; then
  echo "check-refresh-token tests failed" >&2
  exit 1
fi
echo "all check-refresh-token tests passed"
