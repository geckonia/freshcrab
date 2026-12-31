#!/usr/bin/env bash
# Bump every tool pin to its registry latest and open or
# reuse the bump PR. Run by the maintenance workflow's
# command-bump job, which checks out the default branch
# with full history, probes the PAT, and sets GH_TOKEN,
# DEFAULT_BRANCH, and TOKEN_NAME. Dependabot cannot see
# the Dockerfile tool-version ARGs, the compose
# .env.example image pins, the quadlet runtime digest
# pin or the ui-a11y node image digest pin;
# scripts/check-tool-pins.py --fix rewrites pins
# behind their registry and pins ahead of their registry
# are skipped, never downgraded. Nothing behind: exits
# cleanly, no PR. The branch is pushed and the PR opened
# with the automation PAT (contents:write and
# pull-requests:write on geckonia/freshcrab): a PR opened
# with GITHUB_TOKEN starts no workflows, so CI would never
# run and the PR could never go green. A re-run reuses
# the branch and PR a previous run left behind,
# recomputed from the live default branch.
set -euo pipefail

# Fail fast when the default branch is empty: the bump
# resets to it before running the pin script with the
# PAT, so an empty value must not fall through.
if [ -z "${DEFAULT_BRANCH:-}" ]; then
  echo "::error::DEFAULT_BRANCH is empty; cannot reset to the default branch." >&2
  exit 1
fi
# Authenticate git with the PAT for this step only: the
# checkout persisted no credential, so the push below —
# and the branch delete on the no-op path — need it.
gh auth setup-git --hostname github.com
git config user.name "github-actions[bot]"
git config user.email "github-actions[bot]@users.noreply.github.com"
branch="tool-pin-bump"
# The pin files --fix may rewrite, defined once: both
# scope guards, the diff check and staging derive from
# this list, so a future pin file cannot be added to
# only some of them and be rejected or silently skipped.
pin_paths=(Dockerfile contrib/quadlet/Containerfile contrib/compose/.env.example scripts/ui-a11y.sh)
pin_grep_args=()
for pin_path in "${pin_paths[@]}"; do
  pin_grep_args+=(-e "${pin_path}")
done
# Idempotency: a previous run may have pushed this branch
# and opened the PR. The branch is automation-owned: its
# diff vs the default branch must be pin files only
# (pin_paths above). Anything else is a
# maintainer commit; refuse rather than overwrite or
# carry it. Reset to the current default branch first so
# the bump is always computed from the live pins, never
# from a stale branch.
# ls-remote --exit-code: 0 = exists, 2 = absent, anything
# else is a real failure that must not read as "absent".
rc=0
reused=0
verified_sha=""
git ls-remote --exit-code --heads origin "${branch}" >/dev/null || rc=$?
case "${rc}" in
  0)
    echo "branch ${branch} already exists; reusing it"
    reused=1
    git fetch origin "${branch}" "${DEFAULT_BRANCH}"
    git checkout "${branch}"
    if ! git diff --name-only "origin/${DEFAULT_BRANCH}...HEAD" -- . > /tmp/changed.txt; then
      echo "::error::git diff against origin/${DEFAULT_BRANCH} failed" >&2; exit 1
    fi
    others=$(grep -Fvx "${pin_grep_args[@]}" /tmp/changed.txt || true)
    if [ -n "${others}" ]; then echo "branch ${branch} carries non-pin changes; refusing to reuse it (delete ${branch} to re-create it)" >&2; exit 1; fi
    # Remember the exact SHA whose diff was just
    # verified: the registry lookups below take time,
    # and a push landing meanwhile was never checked.
    # The update and the no-op delete both lease
    # against this SHA, so a concurrent push fails
    # closed instead of being overwritten or deleted
    # unchecked.
    verified_sha=$(git rev-parse HEAD)
    git reset --hard "origin/${DEFAULT_BRANCH}"
    ;;
  2)
    git checkout -b "${branch}" "origin/${DEFAULT_BRANCH}"
    ;;
  *) echo "::error::git ls-remote failed (${rc})" >&2; exit 1 ;;
esac
# --fix rewrites behind pins, skips ahead declared pins,
# and writes nothing on a hard failure (registry lookup,
# unparsable pin). Its bumped: lines go into the PR body.
python3 scripts/check-tool-pins.py --fix | tee /tmp/pin-fix.log
# Scope: the bump touches pin files only. Refuse rather
# than commit a stray change.
if ! git status --porcelain=v1 --untracked-files=all > /tmp/status.txt; then
  echo "::error::git status failed after pin bump" >&2; exit 1
fi
others=$(cut -c4- /tmp/status.txt | grep -Fvx "${pin_grep_args[@]}" || true)
if [ -n "${others}" ]; then
  echo "::error::unexpected changed files after pin bump:" >&2
  printf '%s\n' "${others}" >&2
  exit 1
fi
if git diff --quiet -- "${pin_paths[@]}"; then
  echo "tool pins already current (ahead declared pins skipped); no PR."
  if [ "${reused}" = "1" ]; then
    # The reused branch holds a stale bump and its PR is
    # moot now: deleting the branch closes the PR with it.
    git push --force-with-lease="refs/heads/${branch}:${verified_sha}" origin --delete "${branch}"
    echo "deleted stale branch ${branch} (its PR closes with it)"
  fi
  exit 0
fi
git add "${pin_paths[@]}"
git commit -m "chore(deps): bump tool pins"
if [ "${reused}" = "1" ]; then
  git push --force-with-lease="refs/heads/${branch}:${verified_sha}" origin "${branch}"
else
  # Lease creation against absence (zero OID): if the
  # branch appeared remotely meanwhile, the push fails
  # closed instead of fast-forwarding it unchecked.
  git push --force-with-lease="refs/heads/${branch}:0000000000000000000000000000000000000000" origin "${branch}"
fi
{
  echo "Bump the tool pins that are behind their registry (Dependabot cannot see the version ARGs or compose image pins). Pins ahead of their registry are left untouched."
  echo ""
  echo "Bumped:"
  grep '^bumped:' /tmp/pin-fix.log | sed 's/^bumped: /- /' || echo "- (see the diff)"
  echo ""
  echo "Generated by .github/workflows/maintenance.yml via scripts/check-tool-pins.py --fix."
} > /tmp/pr-body.md
# Reuse the PR for this branch if one exists, else open
# it. --head matches fork PRs by branch name too: only
# this repo's own branch may be reused. The list is a
# read, so retry it: a transient API error must not fail
# the step, and a failed list must never read as "no PR".
list_pr() {
  local attempt listed
  for attempt in 1 2 3; do
    if listed=$(gh pr list --head "${branch}" --json number,isCrossRepository --jq 'map(select(.isCrossRepository | not)) | .[0].number // empty'); then
      printf '%s' "${listed}"
      return 0
    fi
    if [ "${attempt}" -lt 3 ]; then echo "pr-list attempt ${attempt} failed; retrying..." >&2; sleep 10; fi
  done
  return 1
}
if ! pr=$(list_pr); then echo "failed to list PRs for ${branch} after 3 attempts" >&2; exit 1; fi
if [ -z "${pr}" ]; then
  pr_url=$(gh pr create --base "${DEFAULT_BRANCH}" --title "chore(deps): bump tool pins" --body-file /tmp/pr-body.md)
  echo "opened PR: ${pr_url}"
else
  gh pr edit "${pr}" --body-file /tmp/pr-body.md
  echo "reusing PR #${pr}"
fi
