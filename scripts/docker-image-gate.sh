#!/usr/bin/env bash
# Decide whether docker-image.yml builds the image.
#
# Inputs (environment): EVENT_NAME, REF_TYPE and IMAGE_CHANGED,
# the dorny/paths-filter `image` output. Writes build=true or
# build=false to $GITHUB_OUTPUT.
#
# Only a branch push whose filter output is exactly `false`
# skips the build; the workflow triggers branch pushes only
# for main, so that is the main-push gate. A missing, empty or unexpected
# filter output builds: the gate must never silently skip the
# image build because the filter said nothing. Tag pushes and
# pull requests always build.
set -euo pipefail

event_name=${EVENT_NAME:-}
ref_type=${REF_TYPE:-}
image_changed=${IMAGE_CHANGED:-}

if [ "${event_name}" = push ] && [ "${ref_type}" = branch ] \
  && [ "${image_changed}" = false ]; then
  echo "build=false" >> "${GITHUB_OUTPUT}"
else
  echo "build=true" >> "${GITHUB_OUTPUT}"
fi
