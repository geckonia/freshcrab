#!/usr/bin/env bash
# The grep patterns below are literal workflow text: no
# expansion wanted.
# shellcheck disable=SC2016
# Tests for the explicit branch lease in tool-pin-bump.yml, the
# in-repo automation workflow that reuses a branch.
# lockfile-refresh.yml delegates to the shared lockfile-refresh
# action, which leases its branch delete and update there.
# Run: bash .github/workflows/branch-lease-test.sh
# (also run in the `test` job in .github/workflows/test.yml).
#
# Both workflows verify the reused branch's diff, reset to the
# default branch, spend time computing (registry lookups / cargo
# update), then either force-push the recomputed branch or, on the
# no-op path, delete the stale branch. A push landing after the
# diff check was never verified, so both the update and the delete
# lease against the exact verified SHA: a concurrent push must
# make the delete (and the update) fail closed, never be removed
# or overwritten unchecked.
#
# The workflow assertions pin that shape in the YAML; the bare-repo
# cases then prove the lease form used there really rejects a
# moved branch and still deletes an unmoved one.
set -euo pipefail

fail() { echo "FAIL: $1" >&2; exit 1; }

workflow=tool-pin-bump
file=".github/workflows/${workflow}.yml"
grep -Fq 'verified_sha=$(git rev-parse HEAD)' "${file}" \
  || fail "${file}: verified SHA is not saved before reset"
grep -Fq 'git push --force-with-lease="refs/heads/${branch}:${verified_sha}" origin --delete "${branch}"' "${file}" \
  || fail "${file}: branch delete does not lease against the verified SHA"
grep -Fq 'git push --force-with-lease="refs/heads/${branch}:${verified_sha}" origin "${branch}"' "${file}" \
  || fail "${file}: branch update does not lease against the verified SHA"
if grep -Fq 'git push origin --delete' "${file}"; then
  fail "${file}: unconditional branch delete is back"
fi
grep -Fq 'git push --force-with-lease="refs/heads/${branch}:0000000000000000000000000000000000000000" origin "${branch}"' "${file}" \
  || fail "${file}: branch creation does not lease against absence (zero OID)"
if grep -Fq 'git push origin "${branch}"' "${file}"; then
  fail "${file}: plain new-branch push is back (fast-forwards a concurrent branch)"
fi
# Ordering: the SHA must be saved before the reset discards it.
save_line=$(grep -n -F 'verified_sha=$(git rev-parse HEAD)' "${file}" | cut -d: -f1)
reset_line=$(grep -n -F 'git reset --hard' "${file}" | cut -d: -f1)
[ "${save_line}" -lt "${reset_line}" ] \
  || fail "${file}: verified SHA saved after reset (line ${save_line} >= ${reset_line})"
echo "ok: ${file} leases update/delete against the verified SHA and creation against absence"

tmp=$(mktemp -d)
trap 'rm -rf "${tmp}"' EXIT
git init -q --bare "${tmp}/remote.git"
git clone -q "${tmp}/remote.git" "${tmp}/a" 2>/dev/null
cd "${tmp}/a"
git config user.email test@example.invalid
git config user.name test
echo base > file
git add file
git commit -qm base
git branch -M main
git push -q origin main
git checkout -qb automation-branch
echo bump >> file
git commit -qam bump
git push -q origin automation-branch
# The SHA the workflow verified before computing.
verified_sha=$(git rev-parse HEAD)

# A concurrent push lands after the verification.
git clone -q "${tmp}/remote.git" "${tmp}/b"
cd "${tmp}/b"
git config user.email test@example.invalid
git config user.name test
git checkout -q automation-branch
echo concurrent >> file
git commit -qam concurrent
git push -q origin automation-branch
concurrent_sha=$(git rev-parse HEAD)

cd "${tmp}/a"
branch=automation-branch
if git push --force-with-lease="refs/heads/${branch}:${verified_sha}" origin --delete "${branch}" 2>/dev/null; then
  fail "lease delete removed a branch moved by a concurrent push"
fi
[ "$(git ls-remote origin "refs/heads/${branch}" | cut -f1)" = "${concurrent_sha}" ] \
  || fail "concurrent push did not survive the rejected delete"
echo "ok: concurrent push makes the lease delete fail and survives"

# The same lease form still deletes when the branch is unmoved.
git push -q --force-with-lease="refs/heads/${branch}:${concurrent_sha}" origin --delete "${branch}"
[ -z "$(git ls-remote --heads origin "${branch}")" ] \
  || fail "lease delete with the current SHA did not delete the branch"
echo "ok: lease delete with the verified SHA deletes the branch"

# Creation lease (zero OID): creates an absent branch, and rejects
# one that appeared meanwhile at an ancestor of the pushed commit
# (a plain push would fast-forward it unchecked).
cd "${tmp}/a"
git checkout -qb created-branch main
echo created >> file
git commit -qam created
branch=created-branch
zero=0000000000000000000000000000000000000000
git push -q --force-with-lease="refs/heads/${branch}:${zero}" origin "${branch}"
[ "$(git ls-remote origin "refs/heads/${branch}" | cut -f1)" = "$(git rev-parse HEAD)" ] \
  || fail "zero-OID lease did not create the absent branch"
echo "ok: zero-OID lease creates an absent branch"

git checkout -qb raced-branch main
echo raced >> file
git commit -qam raced
# Concurrent creation at the ancestor (main), after the absent check.
git push -q origin "main:refs/heads/raced-branch"
branch=raced-branch
if git push --force-with-lease="refs/heads/${branch}:${zero}" origin "${branch}" 2>/dev/null; then
  fail "zero-OID lease fast-forwarded a concurrently created branch"
fi
[ "$(git ls-remote origin "refs/heads/${branch}" | cut -f1)" = "$(git rev-parse main)" ] \
  || fail "concurrently created branch moved despite the rejected push"
echo "ok: zero-OID lease rejects a concurrently created branch"
