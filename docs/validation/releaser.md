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
Accept, decline, and accept-staging are human-only
decisions. The operator takes each decision through the
typed decision path (`freshcrab releaser <decision>`),
where its required gates judge it under the configured
mode. The daemon's autonomous source adds supersede
decisions for the acting login's own duplicate open
single-action submits (newest wins, at most 10 per cycle,
deduplicated against the audit trail); it refuses every
other kind, so the section lists its records beside the
operator's with the same gates and outcomes:

- accept a request in new or review, judged by the gate
  set of its action shape (a submit carries installcheck,
  build-cycles, duplicated-binaries, and downgrade-guard,
  plus accept-effects when it carries updatelink, cleanup
  of a source that is not a home branch, or
  makeoriginolder; a package,
  project, or repository delete, add-role, set-bugowner,
  change-devel, maintenance incident, maintenance
  release, or release carries its one shape gate, several
  actions (at most 128) of one non-submit shape
  aggregated in it, duplicate and conflicting actions —
  two landing in one release destination included —
  failing it; several submits or mixed shapes refuse
  UNJUDGED; accept
  never forces past open reviews);
- decline a request in new or review, with a required
  reason;
- supersede a request in new, review, or declined with a
  newer one in new, review, or accepted;
- rebuild a package cell with a known build status in
  its repository and arch; no request is involved;
- stage a request in new or review into a staging project
  that exists in the workflow, where it is not already
  staged and not excluded from the backlog;
- unstage a request staged in the named staging project;
- accept-staging a staging project whose status sections
  judge it acceptable: state acceptable, staged requests
  present, no missing review, building repository, broken
  package, or missing check, and every reported check
  successful; an absent section is UNJUDGED, never empty,
  and the accept is never forced past the staging checks;
- exclude a request in new or review that is not already
  excluded, with a required recorded reason;
- unexclude a currently excluded request;
- register-staging a project that exists and is not
  already a staging project of the workflow.

Flow: the decision's required gates are judged — accept
and decline judge a request in new or review, supersede
judges both requests' states, rebuild judges the package
cell, and the staging decisions judge request state,
staging target and membership, the staging project's
status sections, exclusion state, and registration state
as listed above — the mode judges the outcome — disabled
refuses with no forge contact, dry-run records a would-do
line and writes nothing, live executes only a
gate-passing decision — and every judged decision lands
in the audit trail the section lists, newest first, with
its gates and outcome. The section summarises the shown
outcomes as executed, would-do, and refused counts. The
only write on the page is the loopback-only mode switch,
which persists the mode and is audit-logged; a remote
caller sees the state and the reason, never the form.

Submit accept judges the derived landing cell: a
Factory target keeps its staging derivation, another
target derives its landing repository from its project
meta (judged-arch repositories, download-only ones
excluded, grouped by repository identity: exactly one
identity, or the single `standard` among several
identities), and an ambiguous or
unreadable derivation refuses UNJUDGED naming why. No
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
