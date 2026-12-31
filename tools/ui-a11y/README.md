# UI accessibility and standards gate

`scripts/ui-a11y.sh` renders every operator page from the
canned test fixtures (needs-you, queue, held, hygiene,
activity, system with the releaser decision surface,
activity detail, package spend, updater and review item
pages, updater scope, and the sign-in page) and validates
the rendered HTML with
[html-validate](https://html-validate.org/) using the
`recommended`, `document` and `a11y` presets in
`.htmlvalidate.json`. No preset rule is disabled: the
pages pass the presets as shipped. The same script runs
in CI as the `ui-a11y` job in `.github/workflows/lint.yml`.

The pages are server-rendered, so a static validator
judges the exact markup production serves, deterministically
and without a browser. Browser-driven checkers (axe,
pa11y, Lighthouse) need a Chromium install and a running
server to reach the same markup; validator.nu checks HTML
conformance only and carries no accessibility rules.
html-validate covers document structure, HTML conformance
and the WCAG rules decidable from markup alone (landmarks,
heading order, labels, table header scope, autocomplete,
and similar).

Limits, stated plainly:

- Colour contrast is not judged here. The theme tokens
  are pinned to AA ratios by the theme tests instead.
- Rendered layout, visible focus, keyboard traversal in a
  live browser and screen-reader behaviour are not judged.
  The gate proves the markup carries the right structure
  and names; it does not prove the experience.
- Only states the canned fixtures render are covered. A
  section that renders only under data the fixtures lack
  is outside the gate until the fixture grows it; the dump
  test asserts the releaser, hygiene and held sections are
  present so they cannot silently drop out.

`html-validate` is exact-pinned in `package.json` with
`package-lock.json` beside it; Dependabot proposes bumps
for this directory like every other ecosystem. Locally
the script uses node/npm when present and falls back to a
digest-pinned node container under podman.
