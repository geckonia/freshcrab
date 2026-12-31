# UI accessibility and standards gate

`scripts/ui-a11y.sh` renders the operator pages from the
canned test fixtures and validates the rendered HTML
with [html-validate](https://html-validate.org/) using
the `recommended`, `document` and `a11y` presets in
`.htmlvalidate.json`. No preset rule is disabled: the
pages pass the presets as shipped. The same script runs
in CI as the `ui-a11y` job in `.github/workflows/lint.yml`.

The dump covers the needs-you home, the queue with its
held, escalated, in-progress, parked, orphaned and
hygiene sections, the activity tab and detail (with
breakdown and cohort tables), the system tab (with
efficiency and tool metrics) and releaser surface, the
updater, review and incoming item pages, updater
scope, package spend (package totals and metered
rows), the 404 page, both sign-in pages, and the
daemon-unreachable page. The dump tests seed the data
those sections render from and assert each section is
present; the script asserts the exact dump file set,
so a page cannot drop out of the gate silently.

The pages are server-rendered, so a static validator
judges the exact markup production serves without a
browser. Browser-driven checkers (axe, pa11y,
Lighthouse) need a Chromium install and a running
server to reach the same markup; validator.nu checks
HTML conformance only and carries no accessibility
rules. html-validate covers document structure, HTML
conformance and the WCAG rules decidable from markup
alone (landmarks, heading order, labels, table header
scope, autocomplete, and similar).

Limits, stated plainly:

- Colour contrast is not judged here. The theme tokens
  are pinned to AA ratios by the theme tests instead.
- Rendered layout, visible focus, keyboard traversal in
  a live browser and screen-reader behaviour are not
  judged. The gate proves the markup carries the right
  structure and names; it does not prove the
  experience.
- Only states the fixtures render are covered. The
  seeded states are asserted present, but a section
  that renders only under data the fixtures lack is
  outside the gate until the fixture grows it.

`html-validate` is exact-pinned in `package.json` with
`package-lock.json` beside it; Dependabot proposes
bumps for this directory like every other ecosystem.
Locally the script uses node/npm when the node version
satisfies the validator's engines (`^22.22.0` or
`>=24.8.0`) and falls back to a digest-pinned node
container under podman. The validator installs once
per lockfile; with the pinned version and lockfile
stamp in place the gate runs offline, and podman
validation runs with no network and read-only mounts.
