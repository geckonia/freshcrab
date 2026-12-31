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
  the live gate is open (kill switch, dry-run,
  report-only, and testing each hold it, named in the
  section) and the notification was confirmed delivered.
  A failed enforcement keeps the finding standing for
  retry at the next sweep.

The section counts both states beside the rows:
in-grace findings need the human, due findings are
auto-fixed. The decision point is the grace window
itself; the section offers no enforcement button, because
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

No findings after a completed sweep reads as clean: the
last sweep found nothing still qualifying. No sweep yet
is unknown, not clean, and the section says so with a
warning; no findings recorded without a completed sweep
is not an all-clear. A failing sweep states its
consecutive failure count and retry time, and the
findings below it are as of the last completed sweep —
frozen state is labelled, never presented as current.

## Flow tests

`flow_hygiene_finding_grace_due_and_recheck_clears`,
`flow_hygiene_empty_unknown_and_failing_states`, and
`flow_legacy_tab_ids_land_on_sane_pages` in
`crates/freshcrab-ui/tests/webui.rs`.
