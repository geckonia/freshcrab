# Hygiene flow

## Entry

The hygiene surface is the Hygiene section of the Queue
tab (`?tab=hygiene` lands there; the Queue section nav
names it beside held, escalated, parked, orphaned, and
in-progress). It is a queue section because its rows are
per-package state the operator works through, like the
other queue sections.

## What checks ran

The section names the checks: obsolete repositories in
the maintained devel and home projects, and packages
long-broken in every repository that counts and never
integrated. The sweep itself only reads. The section
states when the last sweep completed, or that no sweep
has run yet.

## States and decision points

Each finding still qualifying is one row: kind (package
or repository), project and name, the notified evidence
as the reason, when it first qualified, and its state:

- in grace — the needs-you window. A newly qualified
  finding is notified once and holds for the grace period
  (7 days); the operator fixes the package or objects
  before it ends. Nothing is enforced inside grace, and
  a finding whose notification was not recorded never
  enters grace.
- due — the auto-fix queue. A finding still qualifying
  after grace, on the same evidence it was notified with,
  is enforced at the next sweep: the package is deleted
  or the repository removed. Enforcement runs only when
  the one enforcement predicate is live — the operating
  gate open (kill switch, dry-run, report-only, and
  testing each hold it) and mutations trust agent
  (audit and human each hold it) — with the holding cause
  named in the section and in the trust strip's mutations
  leg, and only once the notification was confirmed
  delivered. A failed enforcement keeps the finding
  standing for retry at the next sweep.
- held — notified, never auto-fixed. An obsolete
  repository whose target project is not found or not
  visible to these credentials is ambiguous (the project
  is gone, or hidden from the credentials), so it is
  notified once and held however long it stands: age
  alone never makes it due, no auto-fix is queued, and
  the row says it needs the human to resolve it. The
  held state is published per finding, not derived from
  its age in the page.
- qualified but unrecorded — at the last completed sweep
  the entry qualified but its notification was not
  recorded: the notifier is disabled (no webhook
  configured), notify trust human suppressed the notice,
  or the notice was a duplicate. It never entered grace
  and stands outside the findings list, so the section
  publishes its count by cause in a warning and in the
  counts line. The remedy differs by cause: fixing the
  notification path lets the next sweep record a
  disabled/suppressed finding, while a duplicate is
  transient — the next sweep re-notifies and records it
  with no path fix needed.

The section counts every state beside the rows:
in-grace findings need the human, due findings are
auto-fixed, held findings are never auto-fixed, and
qualified-but-unrecorded findings are named by count.
The decision point is the grace window itself; the
section offers no enforcement button, because
enforcement is the sweep's gated act, not a page action.

## Exit: finding, fix, recheck

Every sweep rechecks every finding. One that no longer
qualifies — fixed, integrated, or gone — clears and
leaves the list; absence after a completed sweep is the
cleared state. Changed evidence re-qualifies with a fresh
notice and a fresh grace period instead of enforcing on
the old telling. An enforced or already-gone finding
clears its record, so a stale read cannot re-attempt a
landed delete.

## Empty and unhealthy

No findings after a completed sweep reads as clean only
when nothing qualified unrecorded either: the last sweep
found nothing still qualifying. With qualified-but-
unrecorded findings standing, an empty findings list is
not an all-clear and never claims the sweep found
nothing. No sweep yet is unknown, not clean, and the
section says so with a warning; no findings recorded
without a completed sweep is not an all-clear. A failing
sweep states its consecutive failure count and retry
time, and the findings below it are as of the last
completed sweep — frozen state is labelled, never
presented as current.

## Flow tests

`flow_hygiene_finding_grace_due_and_recheck_clears`,
`flow_hygiene_held_ambiguous_never_due_and_enforcement_causes`,
`flow_hygiene_unrecorded_qualified_never_reads_clean`,
`flow_hygiene_empty_unknown_and_failing_states`, and
`flow_legacy_tab_ids_land_on_sane_pages` in
`crates/freshcrab-ui/tests/webui.rs`. The recheck leg of
the grace/due flow test renders the post-recheck snapshot
the daemon publishes; the recheck transition itself —
a key that stopped qualifying leaves the first-seen
records — is pinned by the partition tests in
`src/cleanup.rs`, not driven through a live sweep in the
flow test.
