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
# and fails validation (422); a token without it is refused (403).
# Nothing is created either way.
#
# Both calls are retried 3x with backoff: a transient API failure
# must not read as a dead token. A definitive answer (push
# true/false, 403, 401) fails fast instead of retrying.
set -euo pipefail

: "${GH_TOKEN:?GH_TOKEN is not set}"
: "${REPOSITORY:?REPOSITORY is not set}"
: "${DEFAULT_BRANCH:?DEFAULT_BRANCH is not set}"

resp_file="$(mktemp)"
trap 'rm -f "${resp_file}"' EXIT

push_ok=""
for attempt in 1 2 3; do
  # curl, not gh api: the call must tell an auth failure (401/403,
  # fail fast) from a transient API failure (retry). gh api exits
  # non-zero on any HTTP error without surfacing the status, so an
  # expired PAT read as "API unreachable" after 3 tries.
  code="$(curl -s -o "${resp_file}" -w '%{http_code}' "https://api.github.com/repos/${REPOSITORY}" -H "Authorization: Bearer ${GH_TOKEN}" -H "Accept: application/vnd.github+json" 2>/dev/null || true)"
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
    403|404)
      # 404 reads as an auth and scope failure here, like 403: the
      # repo exists, so a not-found answer means the token cannot
      # see it.
      echo "::error::secrets.SKILL_TAG_BUMP_PAT is refused on ${REPOSITORY} (HTTP ${code}). Check the PAT is alive and scoped to this repo." >&2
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
  code="$(curl -s -o "${resp_file}" -w '%{http_code}' -X POST "https://api.github.com/repos/${REPOSITORY}/pulls" -H "Authorization: Bearer ${GH_TOKEN}" -H "Accept: application/vnd.github+json" -d "${payload}" 2>/dev/null || true)"
  case "${code}" in
    422)
      # Authorized: validation failed on the nonexistent head. The
      # repos call above already proved the repo is reachable, so
      # 422 is the only authorized outcome here.
      pr_write_ok=1; break ;;
    403)
      echo "::error::secrets.SKILL_TAG_BUMP_PAT lacks pull-requests:write on ${REPOSITORY}. PR creation was refused (403). Add pull-requests:write to the PAT." >&2
      exit 1 ;;
    401)
      echo "::error::secrets.SKILL_TAG_BUMP_PAT does not authenticate on ${REPOSITORY}. Check the PAT is alive." >&2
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
