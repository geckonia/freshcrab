#!/usr/bin/env bash
# Token liveness probe for the lockfile-refresh workflows.
#
# Verifies secrets.SKILL_TAG_BUMP_PAT authenticates, carries push
# permission on the repo, and carries the pull-requests:write scope
# the refresh needs to open its PR. Shared by
# .github/workflows/lockfile-refresh.yml and
# .github/workflows/lockfile-refresh-token.yml.
#
# Reads GH_TOKEN, REPOSITORY (owner/repo) and DEFAULT_BRANCH from
# the environment. Exits 0 when the token passes both probes, 1
# with a ::error:: message otherwise. Prints nothing secret.
#
# The repos API reports .permissions.push but has no PR-scope
# field, and fine-grained PATs send no X-OAuth-Scopes header, so
# the PR scope is probed, not read: POST /pulls with a head that
# cannot be a branch. The `~` makes it an invalid ref name (git
# check-ref-format rejects it), so validation can never pass and
# the probe can never create a PR, even if a branch of that name
# existed. A token with pull-requests:write passes authorization
# and fails validation (422); a token without it is refused (403,
# or 404, which GitHub uses to mask ungranted fine-grained access).
# Nothing is created either way.
#
# 422 is the only authorized outcome here: a fine-grained denial
# after an authenticated GET on the same repo reads 403 (or 404,
# which GitHub uses to mask ungranted fine-grained access), so an
# authorized token can only fail validation on the impossible head.
# If GitHub ever answers 404 for the invalid head shape instead,
# the probe below reads it as an auth failure — a false failure,
# not a real denial — and the probe must be revisited.
#
# Both calls are retried 3x with backoff: a transient API failure
# must not read as a dead token. A definitive answer (push
# true/false, 401, a non-rate-limit 403) fails fast instead of
# retrying; a rate-limited 403 retries like a transient failure.
# Both calls carry a connect and a max time: a hung TCP connection
# must fail into the retry instead of burning the job timeout.
# curl stderr stays visible: a failed call that synthesizes HTTP
# 000 is otherwise undebuggable.
set -euo pipefail

if [ -z "${GH_TOKEN:-}" ]; then
  echo "::error::GH_TOKEN is not set; set it to secrets.SKILL_TAG_BUMP_PAT in the calling workflow." >&2
  exit 1
fi
if [ -z "${REPOSITORY:-}" ]; then
  echo "::error::REPOSITORY is not set; set it to github.repository in the calling workflow." >&2
  exit 1
fi
if [ -z "${DEFAULT_BRANCH:-}" ]; then
  echo "::error::DEFAULT_BRANCH is not set; set it to the repository default branch in the calling workflow." >&2
  exit 1
fi

resp_file="$(mktemp)"
hdr_file="$(mktemp)"
trap 'rm -f "${resp_file}" "${hdr_file}"' EXIT

# A 403 from rate limiting is transient: retry it instead of
# failing fast like a scope denial. GitHub signals it with an
# empty remaining quota in the response headers, a Retry-After
# header (secondary and abuse limits carry one with remaining
# quota left and no rate-limit phrase in the body), or a
# rate-limit message in the body.
rate_limited() {
  grep -qi '^x-ratelimit-remaining: *0' "${hdr_file}" 2>/dev/null ||
    grep -qi '^retry-after:' "${hdr_file}" 2>/dev/null ||
    grep -qi 'rate limit' "${resp_file}" 2>/dev/null
}

# Seconds to wait before retrying a rate-limited call: the
# Retry-After header when GitHub sends one (capped so the retry
# cannot burn the whole job timeout), else the usual 10 s.
rate_limit_wait() {
  local retry_after
  retry_after="$(grep -i '^retry-after:' "${hdr_file}" 2>/dev/null | tail -n 1 | tr -d '\r' | tr '[:upper:]' '[:lower:]' | sed 's/^retry-after: *//' || true)"
  case "${retry_after}" in
    ''|*[!0-9]*) echo 10 ;;
    *)
      # Strip leading zeros, then cap on length before comparing:
      # a long digit string overflows [ ... -gt ... ] ("integer
      # expression expected"), so any value over two digits is
      # already past the 60 s cap.
      retry_after="$(printf '%s' "${retry_after}" | sed 's/^0*//')"
      [ -z "${retry_after}" ] && retry_after=0
      if [ "${#retry_after}" -gt 2 ] || [ "${retry_after}" -gt 60 ]; then echo 60; else echo "${retry_after}"; fi ;;
  esac
}

push_ok=""
for attempt in 1 2 3; do
  # curl, not gh api: the call must tell an auth failure (401/403,
  # fail fast) from a transient API failure (retry). gh api exits
  # non-zero on any HTTP error without surfacing the status, so an
  # expired PAT read as "API unreachable" after 3 tries.
  code="$(curl -sS --connect-timeout 10 --max-time 30 -D "${hdr_file}" -o "${resp_file}" -w '%{http_code}' "https://api.github.com/repos/${REPOSITORY}" -H "Authorization: Bearer ${GH_TOKEN}" -H "Accept: application/vnd.github+json" || true)"
  case "${code}" in
    200)
      # jq's status is captured separately: a parse failure is an
      # unexpected response, not a missing push permission.
      if ! push_value="$(jq -r '.permissions.push' "${resp_file}" 2>/dev/null)"; then
        echo "::error::token liveness probe got an unparseable response from the API." >&2
        exit 1
      fi
      if [ "${push_value}" = "true" ]; then push_ok=1; break; fi
      echo "::error::secrets.SKILL_TAG_BUMP_PAT does not authenticate with push permission on ${REPOSITORY}. Check the PAT is alive, scoped to this repo, and carries contents:write." >&2
      exit 1 ;;
    401)
      echo "::error::secrets.SKILL_TAG_BUMP_PAT does not authenticate on ${REPOSITORY}. Check the PAT is alive." >&2
      exit 1 ;;
    403)
      if rate_limited; then
        delay="$(rate_limit_wait)"
        if [ "${attempt}" -lt 3 ]; then
          echo "token liveness attempt ${attempt} got HTTP 403 (rate limited); retrying in ${delay}s..." >&2
          sleep "${delay}"
        else
          echo "::error::GitHub API rate limit reached while verifying secrets.SKILL_TAG_BUMP_PAT on ${REPOSITORY} after 3 attempts. Wait for the limit to reset and re-run." >&2
          exit 1
        fi
      else
        echo "::error::secrets.SKILL_TAG_BUMP_PAT is refused on ${REPOSITORY} (HTTP 403). Check the PAT is alive and scoped to this repo." >&2
        exit 1
      fi ;;
    404)
      # 404 reads as an auth and scope failure here, like 403: the
      # repo exists, so a not-found answer means the token cannot
      # see it.
      echo "::error::secrets.SKILL_TAG_BUMP_PAT is refused on ${REPOSITORY} (HTTP 404). Check the PAT is alive and scoped to this repo." >&2
      exit 1 ;;
    000|408|429|500|502|503|504)
      if [ "${attempt}" -lt 3 ]; then echo "token liveness attempt ${attempt} got HTTP ${code}; retrying..." >&2; sleep 10; fi ;;
    *)
      echo "::error::token liveness probe got unexpected HTTP ${code} from the API." >&2
      if [ -s "${resp_file}" ]; then cat "${resp_file}" >&2; fi
      exit 1 ;;
  esac
done
if [ -z "${push_ok}" ]; then
  echo "::error::could not verify secrets.SKILL_TAG_BUMP_PAT after 3 attempts; the API may be unreachable." >&2
  exit 1
fi

pr_write_ok=""
# jq builds the payload: the branch name is escaped, never
# interpolated into hand-built JSON.
payload="$(jq -n --arg head "__lockfile-refresh-scope-probe~__" --arg base "${DEFAULT_BRANCH}" '{head: $head, base: $base, title: "scope probe"}')"
for attempt in 1 2 3; do
  # curl, not gh api: the probe needs the HTTP status code (403 vs
  # 422) and gh api does not surface it.
  code="$(curl -sS --connect-timeout 10 --max-time 30 -D "${hdr_file}" -o "${resp_file}" -w '%{http_code}' -X POST "https://api.github.com/repos/${REPOSITORY}/pulls" -H "Authorization: Bearer ${GH_TOKEN}" -H "Accept: application/vnd.github+json" -d "${payload}" || true)"
  case "${code}" in
    422)
      # Authorized: validation failed on the nonexistent head. The
      # repos call above already proved the repo is reachable, so
      # 422 is the only authorized outcome here: a fine-grained
      # denial reads 403 (or 404, which GitHub uses to mask
      # ungranted fine-grained access), and a 404 for the invalid
      # head shape would be a false failure (see the header note).
      pr_write_ok=1; break ;;
    403)
      if rate_limited; then
        delay="$(rate_limit_wait)"
        if [ "${attempt}" -lt 3 ]; then
          echo "PR-scope probe attempt ${attempt} got HTTP 403 (rate limited); retrying in ${delay}s..." >&2
          sleep "${delay}"
        else
          echo "::error::GitHub API rate limit reached while verifying pull-requests:write for secrets.SKILL_TAG_BUMP_PAT on ${REPOSITORY} after 3 attempts. Wait for the limit to reset and re-run." >&2
          exit 1
        fi
      else
        echo "::error::secrets.SKILL_TAG_BUMP_PAT lacks pull-requests:write on ${REPOSITORY}. PR creation was refused (403). Add pull-requests:write to the PAT." >&2
        exit 1
      fi ;;
    401)
      echo "::error::secrets.SKILL_TAG_BUMP_PAT does not authenticate on ${REPOSITORY}. Check the PAT is alive." >&2
      exit 1 ;;
    404)
      # The GET above already proved the repo is reachable, so a
      # not-found answer here means the token cannot see the repo.
      echo "::error::secrets.SKILL_TAG_BUMP_PAT is refused on ${REPOSITORY} (HTTP 404). Check the PAT is alive and scoped to this repo." >&2
      exit 1 ;;
    000|408|429|500|502|503|504)
      if [ "${attempt}" -lt 3 ]; then echo "PR-scope probe attempt ${attempt} got HTTP ${code}; retrying..." >&2; sleep 10; fi ;;
    *)
      echo "::error::PR-scope probe got unexpected HTTP ${code} from the API." >&2
      if [ -s "${resp_file}" ]; then cat "${resp_file}" >&2; fi
      exit 1 ;;
  esac
done
if [ -z "${pr_write_ok}" ]; then
  echo "::error::could not verify pull-requests:write for secrets.SKILL_TAG_BUMP_PAT after 3 attempts; the API may be unreachable." >&2
  exit 1
fi
