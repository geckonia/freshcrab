#!/usr/bin/env bash
# The grep patterns below are literal workflow text: no
# expansion wanted.
# shellcheck disable=SC2016
# Tests for scripts/docker-image-gate.sh and the docker-image.yml
# wiring around it.
# Run: bash scripts/docker-image-gate-test.sh
# (also run in the `test` job in .github/workflows/test.yml).
#
# The gate skips the image build only on an explicit `false`
# from the paths filter on a main-branch push. A missing,
# empty or unexpected filter output must build, never silently
# skip. The image loads into the local daemon only on tag
# pushes, the one path that saves it for the publish job;
# main and pull request builds need no local image.
set -euo pipefail

fail() { echo "FAIL: $1" >&2; exit 1; }

tmp=$(mktemp -d)
trap 'rm -rf "${tmp}"' EXIT

# gate <event> <ref-type> <image-changed|__UNSET__> -> build value
gate() {
  local out="${tmp}/output"
  : > "${out}"
  if [ "$3" = __UNSET__ ]; then
    env -u IMAGE_CHANGED EVENT_NAME="$1" REF_TYPE="$2" \
      GITHUB_OUTPUT="${out}" bash scripts/docker-image-gate.sh
  else
    EVENT_NAME="$1" REF_TYPE="$2" IMAGE_CHANGED="$3" \
      GITHUB_OUTPUT="${out}" bash scripts/docker-image-gate.sh
  fi
  sed -n 's/^build=//p' "${out}"
}

expect() {
  local got
  got=$(gate "$2" "$3" "$4")
  [ "${got}" = "$5" ] \
    || fail "$1: expected build=$5, got build=${got}"
  echo "ok: $1 -> build=${got}"
}

expect "main push, image input changed" push branch true true
expect "main push, explicit false skips" push branch false false
expect "main push, missing filter output builds" \
  push branch __UNSET__ true
expect "main push, empty filter output builds" push branch "" true
expect "main push, unexpected filter output builds" \
  push branch garbage true
expect "tag push always builds" push tag false true
expect "pull request always builds" pull_request branch false true

workflow=.github/workflows/docker-image.yml

grep -Eq '^[[:space:]]+run: bash scripts/docker-image-gate\.sh$' \
  "${workflow}" \
  || fail "${workflow}: gate step does not run the gate script"
if grep -Fq '"${IMAGE_CHANGED}" != true' "${workflow}"; then
  fail "${workflow}: inline skip-on-not-true gate is back"
fi
# The env mapping feeds the gate; the output mapping and the
# build job condition carry its decision. The job skips only
# on an explicit false, so a missing build output builds.
grep -Fq 'IMAGE_CHANGED: ${{ steps.changes.outputs.image }}' \
  "${workflow}" \
  || fail "${workflow}: gate env does not pass the filter output"
grep -Fq 'build: ${{ steps.gate.outputs.build }}' "${workflow}" \
  || fail "${workflow}: validate does not expose the gate output"
grep -Fq "if: needs.validate.outputs.build != 'false'" \
  "${workflow}" \
  || fail "${workflow}: build job does not skip only on false"
# The gate script is a workflow input: both path lists name
# it, so a gate change retriggers this workflow.
[ "$(grep -Fc "'scripts/docker-image-gate.sh'" "${workflow}")" = 2 ] \
  || fail "${workflow}: gate script missing from a path list"
# Load only where the save step needs the local image: tag
# pushes. An unconditional load spends the export on every
# main and pull request build for nothing.
grep -Fq "          load: \${{ github.event_name == 'push' && github.ref_type == 'tag' }}" \
  "${workflow}" \
  || fail "${workflow}: image load is not limited to tag pushes"
if grep -Fq 'load: "true"' "${workflow}"; then
  fail "${workflow}: unconditional image load is back"
fi
echo "ok: ${workflow} runs the gate script and loads only on tags"
