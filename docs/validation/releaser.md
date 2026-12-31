# Releaser flow

## Entry

The releaser surface is the Releaser decisions section of
the System tab (`?tab=releaser` lands there; the System
section nav names Cycle, Trust & roles, and Releaser
decisions). It renders beside the roles state and the
trust modes because the mode is what judges every
decision, and the trust strip on every tab carries the
releaser mode and its holding state, cap included.

## States and decision points

The section is audit/read-only: it records no decision,
offers no decision form, and writes nothing to a forge.
Accept and decline are human-only decisions. The operator
takes each decision through the typed decision path
(`freshcrab releaser <decision>`), where its required
gates judge it under the configured mode:

- accept a request in new or review, judged by the gate
  set of its single action (a submit carries installcheck,
  build-cycles, duplicated-binaries, and downgrade-guard;
  accept never forces past open reviews);
- decline a request in new or review, with a required
  reason;
- supersede a request in new, review, or declined with a
  newer one in new, review, or accepted;
- rebuild a package cell with a known build status in
  its repository and arch; no request is involved.

Flow: the decision's required gates are judged — accept
and decline judge a request in new or review, supersede
judges both requests' states, rebuild judges the package
cell — the mode judges the outcome — disabled
refuses with no forge contact, dry-run records a would-do
line and writes nothing, live executes only a
gate-passing decision — and every judged decision lands
in the audit trail the section lists, newest first, with
its gates and outcome. The section summarises the shown
outcomes as executed, would-do, and refused counts. The
only write on the page is the loopback-only mode switch,
which persists the mode and is audit-logged; a remote
caller sees the state and the reason, never the form.

Submit accept judges openSUSE:Factory targets. A submit
to another target refuses UNJUDGED: target-repository
derivation is not wired, so non-Factory staging is not
judged and no accept is offered for it.
The section states this refusal honestly instead of
presenting a staging surface that cannot judge. No
external staging normalisation is assumed — the dimstar
staging shape is not a precondition; the gates judge the
request as served.

## Exit

A decision exits as executed, would-do, or refused with
its reason, recorded in the audit trail. A failed,
unproven, or missing required gate refuses fail-closed
and writes nothing. Reading the trail back is how the
operator confirms what landed; an executed-but-unaudited
record is read back before any retry, never retried
blind.

## Empty and unhealthy

No decisions recorded reads as exactly that. An audit
trail the daemon did not serve, and one it could not
read, each read as what they are — never as an empty
trail and never as one another. A capped live mode names
its cap (kill switch, dry-run, report-only, testing) in
the section and the strip, so a capped releaser never
reads as acting live. Live with no operating-gate cap is
still capped per invocation: a decision without the
explicit `--live` flag caps at dry-run, so the trust
strip names that cap and marks the releaser leg holding
— config alone never executes a decision.

## Flow tests

`flow_releaser_decision_surface_is_audit_read_only`,
`flow_releaser_audit_outcomes_and_empty_states`, and
`flow_legacy_tab_ids_land_on_sane_pages` in
`crates/freshcrab-ui/tests/webui.rs`.
