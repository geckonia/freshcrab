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

# Wiring assertions run against the extracted job/step block,
# never the whole file: a whole-file grep matches the same
# text in a comment or on another step, so the wiring could
# be broken while the pin still passes.
# block <anchor-regex> <end-regex>: lines from the first
# anchor match up to (not including) the next end match.
block() {
  awk -v anchor="$1" -v end="$2" '
    $0 ~ anchor { inblock = 1 }
    inblock && $0 !~ anchor && $0 ~ end { exit }
    inblock { print }
  ' "${workflow}"
}
# A validate-job step block ends at the next step or job.
step_block() { block "$1" '^      - |^  [a-z][a-z0-9_-]*:$'; }
# A job block ends at the next job.
job_block() { block "$1" '^  [a-z][a-z0-9_-]*:$'; }
# assert_in <block> <regex> <message>
assert_in() {
  grep -Eq "$2" <<< "$1" || fail "$3"
}

changes_step=$(step_block '^      - uses: dorny/paths-filter@')
gate_step=$(step_block '^      - name: Decide whether to build$')
validate_job=$(job_block '^  validate:$')
build_job=$(job_block '^  build:$')
[ -n "${changes_step}" ] \
  || fail "${workflow}: paths-filter step not found"
[ -n "${gate_step}" ] \
  || fail "${workflow}: gate step not found"
[ -n "${validate_job}" ] \
  || fail "${workflow}: validate job not found"
[ -n "${build_job}" ] \
  || fail "${workflow}: build job not found"

# The original inline gate skipped on anything but exactly
# `true`, in the unbraced spelling; the braced, single-quoted
# and parameter-expansion spellings are the same regression.
# None may come back anywhere in the workflow outside a
# comment: only an explicit `false` skips, and that decision
# lives in the gate script.
if grep -Eq "['\"]?\\\$(\\{IMAGE_CHANGED(:?[-=+?][^}]*)?\\}|IMAGE_CHANGED)['\"]?[[:space:]]*!=[[:space:]]*['\"]?true['\"]?([^[:alnum:]_]|$)" < <(grep -Ev '^[[:space:]]*#' "${workflow}"); then
  fail "${workflow}: inline skip-on-not-true gate is back"
fi
# The step IDs and the env mapping feed the gate; the output
# mapping and the build job condition carry its decision.
# The gate runs for every event, not only branch pushes:
# tag pushes and pull requests get an explicit build=true
# from the script instead of relying on a missing gate
# output falling through the build job condition. The job
# skips only on an explicit false, so a missing build
# output still builds.
assert_in "${changes_step}" '^        id: changes([[:space:]]+#.*)?$' \
  "${workflow}: paths-filter step id is not changes"
# The filter runs only where its output is read: a branch
# push. A weakened condition or a renamed filter leaves
# steps.changes.outputs.image empty and the gate builds
# unconditionally, losing the main-push skip silently.
assert_in "${changes_step}" \
  "^        if: github\.event_name == 'push' && github\.ref_type == 'branch'([[:space:]]+#.*)?$" \
  "${workflow}: paths-filter step is not limited to branch pushes"
assert_in "${changes_step}" '^            image:([[:space:]]+#.*)?$' \
  "${workflow}: paths-filter output is not named image"
# The gate reads the filter output, so the filter step must
# come first in the validate job.
changes_at=$(printf '%s\n' "${validate_job}" \
  | grep -n '^      - uses: dorny/paths-filter@' | cut -d: -f1)
gate_at=$(printf '%s\n' "${validate_job}" \
  | grep -n '^      - name: Decide whether to build$' | cut -d: -f1)
[ -n "${changes_at}" ] && [ -n "${gate_at}" ] \
  && [ "${changes_at}" -lt "${gate_at}" ] \
  || fail "${workflow}: gate step does not follow the paths-filter step"
assert_in "${gate_step}" '^        id: gate([[:space:]]+#.*)?$' \
  "${workflow}: gate step id is not gate"
if grep -Eq '^        if:' <<< "${gate_step}"; then
  fail "${workflow}: gate step is conditional; it must always run"
fi
assert_in "${gate_step}" '^          EVENT_NAME: \$\{\{ github\.event_name \}\}([[:space:]]+#.*)?$' \
  "${workflow}: gate env does not pass the event name"
assert_in "${gate_step}" '^          REF_TYPE: \$\{\{ github\.ref_type \}\}([[:space:]]+#.*)?$' \
  "${workflow}: gate env does not pass the ref type"
assert_in "${gate_step}" '^          IMAGE_CHANGED: \$\{\{ steps\.changes\.outputs\.image \}\}([[:space:]]+#.*)?$' \
  "${workflow}: gate env does not pass the filter output"
assert_in "${gate_step}" '^        run: bash scripts/docker-image-gate\.sh([[:space:]]+#.*)?$' \
  "${workflow}: gate step does not run the gate script"
assert_in "${validate_job}" '^      build: \$\{\{ steps\.gate\.outputs\.build \}\}([[:space:]]+#.*)?$' \
  "${workflow}: validate does not expose the gate output"
# Without the dependency the needs context is empty and the
# condition below always builds.
assert_in "${build_job}" '^    needs: validate([[:space:]]+#.*)?$' \
  "${workflow}: build job does not need validate"
# Draft pull requests skip the build too; ready_for_review
# re-triggers it. The name expression keeps the skipped job
# from reporting under the plain build name.
assert_in "${build_job}" "^    if: needs\.validate\.outputs\.build != 'false' && !github\.event\.pull_request\.draft([[:space:]]+#.*)?$" \
  "${workflow}: build job does not skip only on false or draft"
assert_in "${build_job}" "^    name: \\$\{\{ github\.event\.pull_request\.draft && 'build \(draft\)' \|\| 'build' \}\}([[:space:]]+#.*)?$" \
  "${workflow}: build job name is not draft-suffixed on draft"
# The gate script is a workflow input: the trigger path list
# and the paths-filter list each name it once, so a gate
# change retriggers this workflow and the main-push gate.
entry="^[[:space:]]+- 'scripts/docker-image-gate\.sh'([[:space:]]+#.*)?$"
[ "$(printf '%s\n' "${changes_step}" | grep -Ec "${entry}")" = 1 ] \
  || fail "${workflow}: gate script missing from the filter list"
[ "$(sed -n '1,/^jobs:$/p' "${workflow}" | grep -Ec "${entry}")" = 1 ] \
  || fail "${workflow}: gate script missing from the trigger list"
# Load only where the save step needs the local image: tag
# pushes. An unconditional load spends the export on every
# main and pull request build for nothing.
assert_in "${build_job}" "^          load: \\$\{\{ github\.event_name == 'push' && github\.ref_type == 'tag' \}\}([[:space:]]+#.*)?$" \
  "${workflow}: image load is not limited to tag pushes"
if grep -Eq "^[[:space:]]+load: ['\"]?true['\"]?[[:space:]]*$" \
  <<< "${build_job}"; then
  fail "${workflow}: unconditional image load is back"
fi
echo "ok: ${workflow} runs the gate script and loads only on tags"
