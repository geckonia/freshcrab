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
# The stub records the HTTP method and URL of every call, so the
# cases also pin the probe's call sequence: repos GET then pulls
# POST, in that order, against the right endpoints — a probe
# regression calling the wrong endpoint or the wrong method fails
# here instead of passing against the stub.
#
# The probe payload is built with jq --arg, never interpolated into
# hand-built JSON. These tests lock that in: a branch name carrying
# quotes, backslashes, newlines and command-substitution syntax must
# round-trip through the payload byte-identical to what jq builds
# for the same value. A hand-built payload would mangle it instead:
# an unescaped quote or backslash yields invalid JSON, which the
# API rejects with a 400.
#
# Every auth-bearing case also asserts the token value never
# appears in the probe's stdout or stderr: the probe prints
# diagnostics, never the token, and a regression echoing it --
# into a curl error, or into the unexpected-response body dump --
# would leak the PAT into the workflow log. The stub records only
# a fixed marker for the Authorization header, never the value,
# so the only copy of the token in the suite is the TEST_TOKEN
# literal below.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROBE="${CHECK_REFRESH_TOKEN_SH:-${SCRIPT_DIR}/check-refresh-token.sh}"
TMP="$(mktemp -d)"
trap 'rm -rf "${TMP}"' EXIT

failures=0

# The token value the probe runs with in every auth-bearing case.
# run_case and check_payload grep the probe's captured stdout and
# stderr for this value after every run.
TEST_TOKEN="dummy"

# Stub curl: answers from $STUB_SCENARIO, one call per line:
# CODE|headers|body, with \n inside headers for line breaks.
# Responses are consumed in call order, matching the probe's
# repos GET then pulls POST sequence. Every call is recorded in
# $STUB_CALLS as "METHOD URL" when the caller sets it, so cases
# can assert on the exact call sequence, not just the answers.
curl() {
  local hdr_file="" resp_file="" prev="" arg data="" auth_header=0 method="GET" url=""
  for arg in "$@"; do
    case "${prev}" in
      -D) hdr_file="${arg}" ;;
      -o) resp_file="${arg}" ;;
      -d) data="${arg}" ;;
      -X) method="${arg}" ;;
      -H)
        case "${arg}" in
          "Authorization: Bearer "?*) auth_header=1 ;;
        esac
        ;;
    esac
    case "${arg}" in
      https://*) url="${arg}" ;;
    esac
    prev="${arg}"
  done
  # Record the call (method + URL) when the caller asked for it.
  if [ -n "${STUB_CALLS:-}" ]; then
    printf '%s %s\n' "${method}" "${url}" >> "${STUB_CALLS}"
  fi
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
#   [stderr-must-match] [stderr-must-not-match] [expected-calls]
# expected-sleeps is the newline-joined list of sleep durations;
# expected-calls the newline-joined "METHOD URL" list, one line
# per probe call, in order. stderr patterns are fixed strings,
# not regexes: a pattern carrying regex metacharacters must match
# literally, not loosely.
run_case() {
  local name="$1" scenario="$2" expected_exit="$3" expected_sleeps="$4"
  local want_stderr="${5:-}" reject_stderr="${6:-}" expected_calls="${7:-}"
  local exit_code=0
  printf '%s' "0" > "${TMP}/counter"
  : > "${TMP}/sleeps"
  : > "${TMP}/calls"
  STUB_SCENARIO="${scenario}" STUB_COUNTER="${TMP}/counter" STUB_SLEEPS="${TMP}/sleeps" STUB_CALLS="${TMP}/calls" \
    GH_TOKEN="${TEST_TOKEN}" REPOSITORY="owner/repo" DEFAULT_BRANCH="main" \
    bash "${PROBE}" >"${TMP}/stdout" 2>"${TMP}/stderr" || exit_code="$?"
  local sleeps calls
  sleeps="$(cat "${TMP}/sleeps")"
  calls="$(cat "${TMP}/calls")"
  # The token value must never appear in the probe's stdout or
  # stderr: a leak is reported as a leak even when the exit code
  # is also wrong, so this check runs before the other assertions.
  # These branches never print the captured output: dumping it
  # would print the token value into the log.
  if grep -Fq -- "${TEST_TOKEN}" "${TMP}/stdout"; then
    echo "FAIL: ${name}: stdout contains the token value" >&2
    failures=1
  elif grep -Fq -- "${TEST_TOKEN}" "${TMP}/stderr"; then
    echo "FAIL: ${name}: stderr contains the token value" >&2
    failures=1
  elif [ "${exit_code}" != "${expected_exit}" ]; then
    echo "FAIL: ${name}: exit ${exit_code}, want ${expected_exit}" >&2
    sed 's/^/  stderr: /' "${TMP}/stderr" >&2
    failures=1
  elif [ "${sleeps}" != "${expected_sleeps}" ]; then
    echo "FAIL: ${name}: slept '${sleeps}', want '${expected_sleeps}'" >&2
    failures=1
  elif [ -n "${expected_calls}" ] && [ "${calls}" != "${expected_calls}" ]; then
    echo "FAIL: ${name}: calls '${calls}', want '${expected_calls}'" >&2
    failures=1
  elif [ -n "${want_stderr}" ] && ! grep -Fq -- "${want_stderr}" "${TMP}/stderr"; then
    echo "FAIL: ${name}: stderr lacks '${want_stderr}'" >&2
    sed 's/^/  stderr: /' "${TMP}/stderr" >&2
    failures=1
  elif [ -n "${reject_stderr}" ] && grep -Fq -- "${reject_stderr}" "${TMP}/stderr"; then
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
  : > "${TMP}/calls"
  : > "${capture}"
  : > "${auth_capture}"
  cat > "${TMP}/payload.scenario" <<'EOF'
200||{"permissions":{"push":true}}
422||{"message":"Validation Failed"}
EOF
  # The probe exits non-zero on any failure: guard the run so a
  # failing probe fails just this case instead of aborting the suite.
  # The token check runs first, before the guard prints probe.err:
  # a leaking probe must fail as a leak, and the guard's dump must
  # never print the token value into the log.
  local probe_exit=0
  STUB_SCENARIO="${TMP}/payload.scenario" STUB_COUNTER="${TMP}/counter" STUB_SLEEPS="${TMP}/sleeps" STUB_CALLS="${TMP}/calls" \
    STUB_CAPTURE="${capture}" STUB_AUTH="${auth_capture}" \
    GH_TOKEN="${TEST_TOKEN}" REPOSITORY=owner/repo DEFAULT_BRANCH="${branch}" \
    bash "${PROBE}" >"${TMP}/probe.out" 2>"${TMP}/probe.err" || probe_exit="$?"
  if grep -Fq -- "${TEST_TOKEN}" "${TMP}/probe.out"; then
    echo "FAIL: ${name}: probe stdout contains the token value" >&2
    failures=1
    return
  fi
  if grep -Fq -- "${TEST_TOKEN}" "${TMP}/probe.err"; then
    echo "FAIL: ${name}: probe stderr contains the token value" >&2
    failures=1
    return
  fi
  if [ "${probe_exit}" -ne 0 ]; then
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
  # The probe must call the repos GET then the pulls POST, in that
  # order, against the right endpoints: the stub answers in call
  # order, so a swapped or misaddressed call would still pass the
  # payload checks below and only this assertion catches it.
  local want_calls
  want_calls="GET https://api.github.com/repos/owner/repo
POST https://api.github.com/repos/owner/repo/pulls"
  if [ "$(cat "${TMP}/calls")" != "${want_calls}" ]; then
    echo "FAIL: ${name}: probe calls are not GET repos then POST pulls" >&2
    cat "${TMP}/calls" >&2 || true
    failures=1
    return
  fi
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
run_case "abuse 403 retries (Retry-After, remaining left)" "${TMP}/abuse.scenario" 0 "60" "" "" $'GET https://api.github.com/repos/owner/repo\nGET https://api.github.com/repos/owner/repo\nPOST https://api.github.com/repos/owner/repo/pulls'

# Out-of-range Retry-After: a 20-digit value must cap at 60 s, not
# error out of the numeric comparison.
cat > "${TMP}/huge.scenario" <<'EOF'
403|Retry-After: 99999999999999999999\nX-RateLimit-Remaining: 0|{"message":"API rate limit exceeded for user ID 1."}
200||{"permissions":{"push":true}}
422||{"message":"Validation Failed"}
EOF
run_case "out-of-range Retry-After caps at 60" "${TMP}/huge.scenario" 0 "60" "" "integer expression expected" $'GET https://api.github.com/repos/owner/repo\nGET https://api.github.com/repos/owner/repo\nPOST https://api.github.com/repos/owner/repo/pulls'

# Plain 403: no Retry-After, quota left, no rate-limit phrase —
# a scope denial, must still fail fast with no retry.
cat > "${TMP}/denied.scenario" <<'EOF'
403|X-RateLimit-Remaining: 59|{"message":"Resource not accessible by integration"}
EOF
run_case "plain 403 fails fast" "${TMP}/denied.scenario" 1 "" "refused on owner/repo (HTTP 403)" "" $'GET https://api.github.com/repos/owner/repo'

# POST 403 rate-limited, exhausted: three rate-limited answers
# must retry twice, then fail as a rate limit, never as a denial.
cat > "${TMP}/post-rl-exhausted.scenario" <<'EOF'
200||{"permissions":{"push":true}}
403|Retry-After: 5\nX-RateLimit-Remaining: 0|{"message":"API rate limit exceeded for user ID 1."}
403|Retry-After: 5\nX-RateLimit-Remaining: 0|{"message":"API rate limit exceeded for user ID 1."}
403|Retry-After: 5\nX-RateLimit-Remaining: 0|{"message":"API rate limit exceeded for user ID 1."}
EOF
run_case "POST 403 rate-limited exhausts retries" "${TMP}/post-rl-exhausted.scenario" 1 $'5\n5' "rate limit reached while verifying pull-requests:write" "" $'GET https://api.github.com/repos/owner/repo\nPOST https://api.github.com/repos/owner/repo/pulls\nPOST https://api.github.com/repos/owner/repo/pulls\nPOST https://api.github.com/repos/owner/repo/pulls'

# POST 403 denied: no Retry-After, quota left, no rate-limit phrase —
# a scope denial, must still fail fast with no retry.
cat > "${TMP}/post-denied.scenario" <<'EOF'
200||{"permissions":{"push":true}}
403|X-RateLimit-Remaining: 59|{"message":"Resource not accessible by integration"}
EOF
run_case "POST 403 denied fails fast" "${TMP}/post-denied.scenario" 1 "" "lacks pull-requests:write" "" $'GET https://api.github.com/repos/owner/repo\nPOST https://api.github.com/repos/owner/repo/pulls'

# POST 401: the token stopped authenticating between the two probes.
cat > "${TMP}/post-401.scenario" <<'EOF'
200||{"permissions":{"push":true}}
401||{"message":"Bad credentials"}
EOF
run_case "POST 401 fails fast" "${TMP}/post-401.scenario" 1 "" "does not authenticate" "" $'GET https://api.github.com/repos/owner/repo\nPOST https://api.github.com/repos/owner/repo/pulls'

# POST 404: GitHub masks ungranted fine-grained access as not-found.
cat > "${TMP}/post-404.scenario" <<'EOF'
200||{"permissions":{"push":true}}
404||{"message":"Not Found"}
EOF
run_case "POST 404 fails fast" "${TMP}/post-404.scenario" 1 "" "refused on owner/repo (HTTP 404)" "" $'GET https://api.github.com/repos/owner/repo\nPOST https://api.github.com/repos/owner/repo/pulls'

# POST 000, exhausted: three synthesized failures must retry twice,
# then fail as unreachable, never as a denial.
cat > "${TMP}/post-000.scenario" <<'EOF'
200||{"permissions":{"push":true}}
000||
000||
000||
EOF
run_case "POST 000 exhausts retries" "${TMP}/post-000.scenario" 1 $'10\n10' "could not verify pull-requests:write" "" $'GET https://api.github.com/repos/owner/repo\nPOST https://api.github.com/repos/owner/repo/pulls\nPOST https://api.github.com/repos/owner/repo/pulls\nPOST https://api.github.com/repos/owner/repo/pulls'

# POST 5xx, exhausted: a sick API retries like a transient failure.
cat > "${TMP}/post-500.scenario" <<'EOF'
200||{"permissions":{"push":true}}
500||{"message":"Internal Server Error"}
500||{"message":"Internal Server Error"}
500||{"message":"Internal Server Error"}
EOF
run_case "POST 500 exhausts retries" "${TMP}/post-500.scenario" 1 $'10\n10' "could not verify pull-requests:write" "" $'GET https://api.github.com/repos/owner/repo\nPOST https://api.github.com/repos/owner/repo/pulls\nPOST https://api.github.com/repos/owner/repo/pulls\nPOST https://api.github.com/repos/owner/repo/pulls'

# GET 000, exhausted: the repos probe itself unreachable.
cat > "${TMP}/get-000.scenario" <<'EOF'
000||
000||
000||
EOF
run_case "GET 000 exhausts retries" "${TMP}/get-000.scenario" 1 $'10\n10' "could not verify secrets.SKILL_TAG_BUMP_PAT after 3 attempts" "" $'GET https://api.github.com/repos/owner/repo\nGET https://api.github.com/repos/owner/repo\nGET https://api.github.com/repos/owner/repo'

# GET 401: an expired token fails fast on the first probe.
cat > "${TMP}/get-401.scenario" <<'EOF'
401||{"message":"Bad credentials"}
EOF
run_case "GET 401 fails fast" "${TMP}/get-401.scenario" 1 "" "does not authenticate" "" $'GET https://api.github.com/repos/owner/repo'

# GET 404: the token cannot see the repo at all.
cat > "${TMP}/get-404.scenario" <<'EOF'
404||{"message":"Not Found"}
EOF
run_case "GET 404 fails fast" "${TMP}/get-404.scenario" 1 "" "refused on owner/repo (HTTP 404)" "" $'GET https://api.github.com/repos/owner/repo'

check_payload "plain branch" "main"
check_payload "hostile branch" $'we"ird\\br\nanch $(echo pwned)'

# No token: GH_TOKEN unset must fail fast before any curl call —
# the probe must not reach the API unauthenticated.
printf '%s' "0" > "${TMP}/counter"
: > "${TMP}/sleeps"
: > "${TMP}/calls"
if STUB_SCENARIO="${TMP}/payload.scenario" STUB_COUNTER="${TMP}/counter" STUB_SLEEPS="${TMP}/sleeps" STUB_CALLS="${TMP}/calls" \
  REPOSITORY=owner/repo DEFAULT_BRANCH=main \
  env -u GH_TOKEN bash "${PROBE}" >"${TMP}/notoken.out" 2>"${TMP}/notoken.err"; then
  echo "FAIL: no token fails fast: probe exited zero with GH_TOKEN unset" >&2
  failures=1
elif [ -s "${TMP}/calls" ]; then
  echo "FAIL: no token fails fast: probe called curl with GH_TOKEN unset" >&2
  failures=1
elif ! grep -Fq "GH_TOKEN is not set" "${TMP}/notoken.err"; then
  echo "FAIL: no token fails fast: stderr lacks 'GH_TOKEN is not set'" >&2
  failures=1
else
  echo "ok: no token fails fast"
fi

if [ "${failures}" -ne 0 ]; then
  echo "check-refresh-token tests failed" >&2
  exit 1
fi
echo "all check-refresh-token tests passed"
