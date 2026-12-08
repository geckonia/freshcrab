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
#
# The probe payload is built with jq --arg, never interpolated into
# hand-built JSON. These tests lock that in: a branch name carrying
# quotes, backslashes, newlines and command-substitution syntax must
# round-trip through the payload byte-identical to what jq builds
# for the same value. A hand-built payload would mangle it instead:
# an unescaped quote or backslash yields invalid JSON, which the
# API rejects with a 400.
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
  local hdr_file="" resp_file="" prev="" arg data="" auth_header=0
  for arg in "$@"; do
    case "${prev}" in
      -D) hdr_file="${arg}" ;;
      -o) resp_file="${arg}" ;;
      -d) data="${arg}" ;;
      -H)
        case "${arg}" in
          "Authorization: Bearer "?*) auth_header=1 ;;
        esac
        ;;
    esac
    prev="${arg}"
  done
  # Record the POST payload and the auth marker, if the caller asked
  # for them: the payload capture is what the quoting test compares,
  # and only a fixed marker is ever recorded for the header, never
  # the token value.
  if [ -n "${data}" ] && [ -n "${STUB_CAPTURE:-}" ]; then
    printf '%s' "${data}" > "${STUB_CAPTURE}"
  fi
  if [ "${auth_header}" = 1 ] && [ -n "${STUB_AUTH:-}" ]; then
    printf '%s\n' "Authorization: Bearer <redacted>" >> "${STUB_AUTH}"
  fi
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

# check_payload <name> <branch>
#   The captured POST payload must be exactly what jq builds for the
#   same branch value, and must round-trip back to it. The probe
#   answers are canned: the GET reads 200 with push permission, the
#   POST reads 422, the authorized outcome for the invalid head.
check_payload() {
  local name="$1" branch="$2"
  local capture="${TMP}/captured-payload" expected="${TMP}/expected-payload"
  local auth_capture="${TMP}/captured-auth" expected_payload=""
  printf '%s' "0" > "${TMP}/counter"
  : > "${TMP}/sleeps"
  : > "${capture}"
  : > "${auth_capture}"
  cat > "${TMP}/payload.scenario" <<'EOF'
200||{"permissions":{"push":true}}
422||{"message":"Validation Failed"}
EOF
  # The probe exits non-zero on any failure: guard the run so a
  # failing probe fails just this case instead of aborting the suite.
  if ! STUB_SCENARIO="${TMP}/payload.scenario" STUB_COUNTER="${TMP}/counter" STUB_SLEEPS="${TMP}/sleeps" \
    STUB_CAPTURE="${capture}" STUB_AUTH="${auth_capture}" \
    GH_TOKEN="dummy" REPOSITORY=owner/repo DEFAULT_BRANCH="${branch}" \
    bash "${PROBE}" >"${TMP}/probe.out" 2>"${TMP}/probe.err"; then
    echo "FAIL: ${name}: probe exited non-zero" >&2
    cat "${TMP}/probe.err" >&2 || true
    failures=1
    return
  fi
  # Both probe calls must send an Authorization: Bearer <redacted>: a
  # probe regression dropping it would otherwise still pass
  # against the stub. The token value is never recorded, printed
  # or logged: the stub stores only a marker, never the value.
  if [ ! -f "${auth_capture}" ] || [ "$(wc -l < "${auth_capture}")" -ne 2 ]; then
    echo "FAIL: ${name}: expected an Authorization header on each of the 2 probe calls" >&2
    failures=1
    return
  fi
  while IFS= read -r header; do
    case "${header}" in
      "Authorization: Bearer "?*) ;;
      *)
        echo "FAIL: ${name}: probe call missing Authorization: Bearer <redacted>" >&2
        failures=1
        return
        ;;
    esac
  done < "${auth_capture}"
  # The captured payload must be exactly what jq builds for the
  # same branch value: compare via files, not strings, so a
  # trailing-newline difference cannot compare equal and hide.
  # Built the same way the probe builds it - plain jq -n through
  # command substitution, which strips the trailing newline.
  expected_payload="$(jq -n --arg head "__lockfile-refresh-scope-probe~__" --arg base "${branch}" '{head: $head, base: $base, title: "scope probe"}')"
  printf '%s' "${expected_payload}" > "${expected}"
  if ! diff "${expected}" "${capture}" >/dev/null; then
    echo "FAIL: ${name}: payload differs from the jq-built value" >&2
    diff "${expected}" "${capture}" >&2 || true
    failures=1
    return
  fi
  # The captured payload must parse back to the exact branch value.
  if ! jq -e --arg base "${branch}" '.base == $base and .head == "__lockfile-refresh-scope-probe~__"' "${capture}" >/dev/null; then
    echo "FAIL: ${name}: payload does not round-trip to the branch value" >&2
    failures=1
    return
  fi
  echo "ok: ${name}"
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

check_payload "plain branch" "main"
check_payload "hostile branch" $'we"ird\\br\nanch $(echo pwned)'

if [ "${failures}" -ne 0 ]; then
  echo "check-refresh-token tests failed" >&2
  exit 1
fi
echo "all check-refresh-token tests passed"
