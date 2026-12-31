# UI flow validation

Each document here describes one dashboard flow as the
operator walks it: entry, states, decision points, exit,
and the empty and unhealthy shapes. The description is
the spec. The conceptual flow tests in
`crates/freshcrab-ui/tests/webui.rs` drive the rendered
pages in sequence and assert against these documents; a
mismatch between a document and the rendered page is a
bug in one of them, fixed in the same change that finds
it, never a test loosened to match the page.

- [Needs you](needs-you.md) — the decision home.
- [Releaser](releaser.md) — the staging decision surface.
- [Hygiene](hygiene.md) — sweep findings to fix or clear.

The dashboard keeps four tabs: Needs you, Queue, Activity
& budget, and System. Releaser is a section of System and
hygiene is a section of Queue; neither earns a tab of its
own, because both are read beside the state that explains
them (roles and mode for the releaser, the queue rows for
hygiene) and a tab per surface would bury the decision
home the cockpit is built around. Section ids
(`?tab=releaser`, `?tab=hygiene`, and the other legacy ids)
land on their section inside its tab.
