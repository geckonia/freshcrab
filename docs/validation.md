# Validation flows

Each flow below is the contract a validation run exercises end to
end: the inputs that start it, the steps in order, the gates that
can stop it, the human decision points, and the durable evidence
each step leaves. A run that cannot reach a step leaves the item
escalated or refused with the exact blocker recorded; no step is
skipped silently and no filing happens on unproven evidence.

Modes bound every flow. Dry-run plans and writes only the shadow
preview. Report-only queues and reports, and files nothing.
Testing does the real work and holds every filing for a human
decision. Live files. The kill switch pauses the planner and
every queue together. A config reload may move a mode only toward
the safer side; leaving a safer mode takes a restart.

## Updater

Input: a watched package with a confirmed newer upstream version
for a configured target (Factory, or a maintained Leap release),
or a CVE entry for a Leap target. Discovery confirms the version
from its sources, deduplicates against open submit requests and
the version the devel project already carries, and queues one
entry per package, target, and instance. Security entries dispatch
before routine ones. Excluded packages never queue.

Steps, in order:

1. Dispatch takes the entry under the concurrency cap and the
   observer budget, stamps the assignment (package, devel project,
   branch project, instance), and spawns the worker. The worker
   holds no forge credential; OBS operations go through the daemon
   broker, authorized against the stamped assignment.
2. The worker branches the package from its devel project into the
   per-submission branch subproject, bumps the version and source,
   and adds exactly one `.changes` entry. A Leap security entry
   backports the fix instead of bumping, names the CVE in the
   `.changes` entry, and adds a `%check` regression test or states
   why none is feasible.
3. The worker commits through the broker and waits for the OBS
   build in the branch project. A settled build cell bound to the
   committed revision is the build evidence; scheduled, building,
   dirty, or unbound cells prove nothing.
4. The worker validates the built RPMs with rpmcrab and audits the
   final diff against the pristine source. The tree freezes; the
   gate-stamp tree key and the checked source revisions are
   captured through the broker at the freeze.
5. The worker writes its completion file once, transcribing tool
   output verbatim: the attested steps, the gate-stamp tree, the
   stamp and freeze source revisions, the pending filing, the
   rpmcrab metrics, and its token counts or `null`. The worker
   never files.
6. Collect recomputes the gate from the exact branch tree through
   typed surfaces: source validation, download files, rpmspec,
   prep, daemon-run spec-cleaner, changelog validation, branch
   attestation, the daemon grader over the final diff, build
   summary, spec notices, header, comments and patch tags, build
   cycle, reverse dependencies, source binaries, ownership,
   soname ABI, duplicated binaries, and installcheck. A red or
   unproven leg escalates with the leg named; the completion claim
   alone proves no leg.
7. A green collect records the pending filing. In testing mode the
   filing is held: `freshcrab decide` with fingerprint
   `testing-review:<tree>` and decision `approve` releases that
   exact tree, and any other decision declines it and returns the
   entry to the worker with the feedback. A fingerprint for another
   tree approves nothing.
8. The submitter files the pending filing only while the gate
   stamp still proves the filing's tree, the freeze pin still
   matches the branch, deduplication still passes, and the daily
   submit-request cap has room. The filed request id and time land
   on the entry, and the request is read back from the forge.

Failure shape: an invalid completion, a moved branch, a red gate
leg, or a failed build escalates the entry with the step reached,
the durable artifacts (branch project, gate-stamp tree, pending
filing), and the exact unknown. A human decision returns the
entry to pending and the next dispatch resumes from the unknown
step. An open submit request for the package, or the new version
already in devel, stops the update instead of filing a duplicate.

Evidence: the queue entry (status, lock, attempts, gate stamp,
pending filing, submit-request id), the branch project and its
build cells, the completion file, and the filed request read back
from the forge.

## Maintainer and incoming queue

Input: everything the acting login owns on the configured forges:
the OBS incoming-request queue (own declined requests, new
requests targeting maintained projects and packages,
review-requested items) and its comment, request, and review
notifications, plus the GitHub involvement queue
(changes-requested own pull requests, review-requested,
assigned, and items the login is mentioned in, commented on,
or reviewed — involved items only while active in the last
30 days and only when activity followed the login's own last
comment or review, with the reasons and that evidence named)
and the configured tracking-repo and organization queues
(open unassigned items for triage). Self-authored GitHub
items are not needs-action, except a changes-requested own
pull request, and an item assigned to someone else never
queues; a stored reviewer record a fresh detail read shows
assigned to someone else retires as terminal. Scope is
ownership; the update watch list never filters the incoming
queue.

Steps, in order:

1. Each poll reads the incoming queues and records one review
   record per item, keyed by forge, instance, and reference, with
   the head or revision binding the record was read at.
2. Classification judges the item against the review ruleset and
   the trust surface. Clear cases follow the enabled review
   stages in order: comment-only, then request-changes, then
   trivial-fix accept, then the grace-expiry follow-up. A stage
   runs only when explicitly enabled, and a later stage refuses
   while an earlier one is off.
3. The incoming surface is escalate-only by default: every new
   item escalates to the human in the UI queue with a proposed
   action. The poll accepts, declines, comments on, marks read,
   merges, and reviews nothing on its own.
4. Reviewer actions the stages do take are capped per run and per
   day, in total and per kind, with a canary size verified before
   a kind continues to its cap. A verdict binds to the exact
   reviewed revision; a moved head voids it.
5. Accept, decline, and merge are human acts on every forge. A
   human decision is recorded through `freshcrab decide` or the
   dashboard form and binds to the fingerprint of the exact
   content decided on.

Failure shape: an unreadable or truncated forge leg makes the run
incomplete and is named as such; records from a complete poll
sweep terminal only when absent from a complete re-poll, and
human-decided records never sweep. A binding change drops the
recorded decision instead of carrying it onto new content.

Evidence: the review record (classification, binding, verdict,
grader, decision), the escalation in the UI queue, and the audit
trail of every action taken or refused.

## Releaser

Input: one typed decision from the operator: accept, decline with
a reason, supersede, rebuild a named project, package,
repository, and arch cell, or a staging-workflow decision —
stage or unstage a request, accept a staging project, exclude
or unexclude a request, or register a staging project in a
workflow. There is no autonomous decision source; the role
judges and executes operator decisions only.

Steps, in order:

1. Invalid decision data — an empty id, a decline without a
   reason, a request superseding itself, control or format
   characters, an overlong field — refuses under every mode and
   records nothing.
2. The configured mode bounds the outcome. `disabled` refuses
   every decision with no forge contact. `dry-run` turns a
   gate-passing decision into a would-do line and writes nothing
   to the forge. `live` executes through the typed geectl surface.
   The global dry-run boundary, kill switch, report-only, and
   testing each cap `live`, and the capped record names its cap.
3. Every decision carries required gates, all passing, before it
   may would-do or execute: request state for accept, decline,
   supersede, stage, and exclude; the superseding request's
   state for supersede; the cell's known build status for
   rebuild; for accept, the gate set of the request's single
   action (merged-repo inventory for a submit, delete
   reverse-dependencies for a package delete, existence and
   grantee checks for add-role and set-bugowner, source and
   target checks for change-devel); and, for the staging
   decisions, the staging target for stage (the staging project
   exists in the workflow, the request is not already staged
   there and not excluded), staging membership for unstage,
   the staging project's status sections for accept-staging
   (state acceptable, staged requests present, no missing
   review, building repository, broken package, or missing
   check, every reported check successful; an absent section
   is UNJUDGED, never empty), the exclusion state for exclude
   and unexclude, and the registration state for
   register-staging (the project exists and is not already a
   staging project of the workflow).
4. A request shape the gates cannot judge, or an unreadable
   evidence read, judges UNJUDGED and refuses fail-closed. A
   proven-absent target or a settled request fails its gate.
   Accept never forces past open reviews and accept-staging
   never forces past the staging checks.
5. The outcome — executed, would-do, or refused, with each gate
   verdict — is printed as JSON and recorded in the audit trail.
   Exit 0 is executed or would-do, 1 a recorded refusal, 2 usage.

Evidence: the audit record naming the decision, mode, cap, gate
verdicts, and outcome, plus the forge state read back after a
live execution.

## Hygiene

Input: the projects the authenticated user maintains at project
level, minus the configured exclusions, or one project named with
`--project`.

Steps, in order:

1. The obsolete-repository sweep reads the swept project's meta
   and each distinct build-path target's meta. A path target that
   is not found, or that carries no such repository, marks the
   repository obsolete. Any other read failure fails the sweep
   loudly instead of reporting a partial list.
2. The long-broken sweep lists packages failing in every counting
   repository, with disposition and aging. A package qualifies as
   long-broken only with settled failure evidence in every
   counting repository, no successful build in the last 90 days
   in the job history, and no accepted submit request from the
   project or a branch of it. Missing, neutral, waiting, dirty,
   or successful evidence skips the package; history that does
   not reach past the threshold does not qualify.
3. The report prints as JSON. The sweeps mutate nothing.
4. Enforcement runs the same body on the daemon timer or on
   demand with `hygiene --enforce` (dry-run by default, `--live`
   for live). A qualified package is deleted only when the
   delete reverse-dependency judge clears it over every
   repository of the package project on every judged arch. A
   dependent, an unread meta or cell, or no judged cell refuses
   the delete and records the reason.

Failure shape: partial evidence never qualifies a package and
never deletes one. Dating caps truncate the aging view and are
counted in the report; truncated dating claims no age.

Evidence: the JSON report (obsolete repositories, broken
packages with disposition and age, truncation counts) and the
enforcement record for every delete executed or refused.

## Trust and audit

Input: the per-surface trust configuration. Each surface —
updater, review, releaser, notify, incoming, decide, unknown,
mutations — runs in one mode: `agent` acts autonomously, `audit`
prepares the exact act with its evidence for a human click in the
UI and makes no forge mutation before the click, and `human`
takes no autonomous act on that surface. Defaults preserve the
autonomous behaviour. A reload may move a surface only toward
`human`; moving toward `agent` takes a restart. An unknown
surface or value fails config load.

Steps, in order:

1. A flow reaching an act consults its surface mode before acting.
   In `agent` mode the act proceeds through its own gates. In
   `audit` mode the exact act and its evidence are prepared and
   held for a human click; the forge is untouched before the
   click, and the approval binds to the prepared content. The
   held shape is per surface: updater audit holds every filing
   for approval, review audit prepares the comment,
   request-changes, grace, or follow-up act, notify audit marks
   messages instead of sending them, incoming audit adds evidence
   to the escalation, decide audit shows the prepared evidence,
   unknown audit escalates without a re-spawn, and mutations
   audit plans cleanups and rebuilds only. In `human` mode the
   item escalates with a proposed action and no act is prepared
   or taken: review escalates instead of acting, notify sends
   nothing, unknown escalates without a re-spawn, and mutations
   plan only.
2. Accept, decline, and merge stay human in every mode. The
   incoming and decide surfaces refuse `agent`; the releaser
   surface mirrors `releaser_mode`, and only one spelling is set.
3. Every act, hold, approval, refusal, and escalation writes an
   audit record naming the surface, the mode, the content binding
   or fingerprint, the gates judged, and the outcome. A decision
   recorded for one binding never answers another: a moved head,
   a changed tree, or a rebound instance drops the decision and
   the item escalates afresh.
4. The observer budget bounds autonomous work: a live run needs a
   finite token or money cap, each dispatched unit reserves its
   estimate before the worker runs, and the spend commits when
   the unit finishes. An exhausted budget stops dispatch with the
   item still queued.

Failure shape: a surface that cannot prove its mode, binding, or
budget fails closed to escalation. No audit record, no act: an
act that cannot be recorded does not happen.

Evidence: the audit trail per item, the prepared act and its
approval in audit mode, and the escalation record in human mode.
