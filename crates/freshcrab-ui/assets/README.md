# Operator UI script assets

`htmx-2.0.11.min.js` is the vendored htmx release, served
static at `/assets/htmx.min.js`. Its licence is
`htmx-LICENSE` (0BSD). The pinned version is
`HTMX_VERSION` in `crates/freshcrab-ui/src/webui.rs`;
`scripts/check-tool-pins.py` compares it against the npm
`latest` tag for `htmx.org`.

To bump htmx: replace the vendored file and licence with
the new release's `dist/htmx.min.js` and `LICENSE`, rename
the file to carry the new version, and update
`HTMX_VERSION`, the `include_str!` path and the versioned
path in `.narration-allowlist` together. The
pin check fails until the vendored version matches the
registry, and never rewrites the pin on its own: the file
and the version move in one reviewed change.

`islands.js` is freshcrab's own vanilla JavaScript:
keyboard navigation, bulk reviewer decisions, and the
liveness stream trigger. It renders no domain content and
holds no domain state; htmx swaps server-rendered
fragments, and every page works as plain links and forms
with JavaScript off, apart from the script-driven
decision recording the item page already carried.
