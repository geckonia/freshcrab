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
Counts are per surface. The header count and the Queue
tab's Needs-you preset count name the same set: the rows
the home lists, incoming rows limited to the served
window (the newest 200, disclosed in the poll line beside
the rows). The escalated section count is its own set:
escalated entries, records, and batches, the full
retained incoming total (not only the served window),
and prepared actions not already counted as escalated
records, approved ones included. Held filings and
forwards, blocked, unknown, cooldown-expired, and
orphaned rows count on the home, not in the escalated
section, so the two counts differ whenever those kinds
stand or the incoming window cuts.

Every tab carries the trust strip: each surface's trust
mode, with a holding marker on every surface not acting
autonomously, including a surface whose operating gate
holds it while its mode reads agent. The mutations leg
reads the one cleanup-enforcement predicate (operating
gate and mutations trust together) and names the holding
cause; the releaser leg names its caps, the
per-invocation `--live` cap included, so a live releaser
never reads as acting on config alone.

## States and decision points

Opening a row lands on the item page: the evidence, the
decision form where a local decision endpoint exists, and
a next-item link to the following row in home order —
from any row, not back to the first. The last row has no
next link, and neither does a page whose row is no longer
listed; navigation returns home instead of looping to an
already-decided row. Decision buttons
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
reloads. Cancelling a bulk decision posts nothing and
keeps the previous outcomes listed.

## Exit

A recorded decision removes the item from the home and
the count drops; the next row becomes the first. The
item page's next link advances through the list in the
same order the home rendered, and the post-decision
navigation follows that same following-row link.

## Empty and unhealthy

Nothing awaiting a decision: the home says so, carries
no list and no bulk bar, and the count is zero. Under a
healthy banner with a known instance scan the empty home
is an all-clear and says the queue is handling itself.
Under a warning, or with the instance scan unavailable
(orphaned state unknown, stated beside the list), an
empty home is not an all-clear and never claims it is.

## Liveness

The home and the trust strip stay current without a
reload when JavaScript runs. The server pushes a bare
needs-you count over `/events/liveness` (server-sent
events, behind the same auth as the pages, bounded in
stream count and duration, with heartbeats) whenever the
needs-you set or the trust strip changes. The browser
then re-fetches the server-rendered fragments
(`/fragments/needs-you`, `/fragments/trust-strip`) through
htmx and swaps them in; JavaScript renders no domain
content and holds no domain state, and the count change
is announced to assistive tech without re-reading the
list. Focus, bulk selections and the bulk results list
inside a swapped fragment survive the swap, and the
needs-you swap is held back while a bulk decision loop
is in flight, so a refresh can neither erase a partial
failure's per-item outcomes nor re-enable its buttons
mid-flight. A dead stream (a terminal HTTP error such
as the connection cap, or repeated errors) marks the
page stale in a visible status line with a reload
action instead of leaving the count and rows looking
live; recovery reconnects a bounded number of times
with backoff when the session is still authorized, and
never retries an authorization refusal. Keyboard navigation
(`j`/`k` move, `Enter` open, `a`/`d` decide with confirm,
`e` edit) enhances the same server markup.

With JavaScript off, the home is plain links and forms:
rows link to their decision pages, the trust strip links
to System, queue filters submit as a form, and a manual
reload shows the current set. Bulk decisions and the
decision recording on the item page remain
script-driven; the bulk bar says so in a `noscript` note
and each item stays reachable by its link. The static
accessibility gate (`scripts/ui-a11y.sh`) validates the
rendered pages carrying the fragments, including the
enhanced home.

## Flow tests

`flow_needs_you_open_item_decide_and_next_advances`
(including opening a non-first row and the last row),
`flow_empty_needs_you_state` (healthy all-clear and
empty-under-warning not-all-clear),
`flow_held_escalated_sections_and_counts_agree`,
`flow_trust_strip_holding_matches_blocked_item_action`,
`flow_bulk_partial_failure_surfaces_per_item`,
`flow_needs_you_liveness_fragments_and_js_off`,
`liveness_fingerprint_moves_with_waiting_since`, and
`flow_legacy_tab_ids_land_on_sane_pages` in
`crates/freshcrab-ui/tests/webui.rs`. The bulk flow test
pins the bulk island's per-item outcome lines and its
reload-only-on-full-success conditional as asset text;
it does not execute the script in a browser, so script
execution itself is substring-pinned, not driven.
