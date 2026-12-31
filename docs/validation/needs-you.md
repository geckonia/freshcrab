# Needs-you flow

## Entry

The dashboard home (`/`, or `?tab=needs-you`) is the
decision list: every item awaiting the human, oldest wait
first, one row per item even when several predicates match
it. Sources: escalated updater entries and batches,
escalated or inconclusive review records, held filings
and held forwards, unknown items, cooldown-expired
records, blocked entries, incoming escalations, prepared
audit actions, and orphaned records when the instance
scan is known. Each row states the ask, the kind, the
reference, the instance, how long it has waited, and one
evidence line, and links to its decision page. Incoming
rows read the real incoming escalations (proposed action
as the ask, summary and author as evidence); prepared
rows read the real prepared action awaiting its click.
The header count, the Queue tab's Needs-you preset count,
and the escalated section count name the same set.

Every tab carries the trust strip: each surface's trust
mode, with a holding marker on every surface not acting
autonomously, including a surface whose operating gate
holds it while its mode reads agent.

## States and decision points

Opening a row lands on the item page: the evidence, the
decision form where a local decision endpoint exists, and
a next-item link to the following row. Decision buttons
name their outcome, including that recording a reviewer
decision is local and writes nothing to a forge. Kinds
with no local endpoint (incoming, unknown, held) offer
the forge action or the section that owns them, never an
invented form. A prepared audit action shows the exact
prepared act, states that nothing has been posted, and
waits for the approve click.

Reviewer escalations carry bulk checkboxes bound to their
decision revision. A bulk decision posts each selected
item to the same revision-checked endpoint and reports
every item's outcome on its own line: recorded, not
recorded with the refusal detail, or unknown when the
daemon is unreachable. Any failure keeps the page and the
failure list instead of reloading over them; full success
reloads.

## Exit

A recorded decision removes the item from the home and
the count drops; the next row becomes the first. The
item page's next link advances through the list in the
same order the home rendered.

## Empty and unhealthy

Nothing awaiting a decision: the home says so, carries
no list and no bulk bar, and the count is zero. Under a
healthy banner with a known instance scan the empty home
is an all-clear and says the queue is handling itself.
Under a warning, or with the instance scan unavailable
(orphaned state unknown, stated beside the list), an
empty home is not an all-clear and never claims it is.

## Flow tests

`flow_needs_you_open_item_decide_and_next_advances`,
`flow_empty_needs_you_state`,
`flow_held_escalated_sections_and_counts_agree`,
`flow_trust_strip_holding_matches_blocked_item_action`,
`flow_bulk_partial_failure_surfaces_per_item`, and
`flow_legacy_tab_ids_land_on_sane_pages` in
`crates/freshcrab-ui/tests/webui.rs`.
