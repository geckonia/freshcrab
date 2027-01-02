# Releaser role

Freshcrab has three roles: the updater files updates, the
maintainer reviews them, and the releaser owns release
decisions — accept, decline, supersede, rebuild, and the
staging-workflow decisions stage, unstage, accept-staging,
exclude, unexclude, and register-staging.

Decisions come from two producers. The operator producer,
`freshcrab releaser <decision>`, judges one typed decision
through its required gates, acts under the configured
mode, and records the outcome in the audit trail. The
daemon also runs one bounded autonomous source per cycle
(below). Accept, decline, and accept-staging are human
decisions under both: the autonomous source never carries
them.

## Mode

`releaser_mode` in the config selects how far the role may go:

- `disabled` (the default): every decision refuses, with
  no forge contact.
- `dry-run`: a decision every required gate passed becomes a
  would-do line. A failed, unproven, or missing required
  gate refuses instead, fail first when several stand.
  Nothing is written on a forge.
- `live`: a gate-passing decision executes through the
  geectl typed surface. Accept never forces past open
  reviews and accept-staging never forces past the
  staging checks.

An absent `releaser_mode` key is `disabled`; a present
empty or unknown value refuses at load like any config typo.

A config reload may move the mode only toward `disabled`:
a config file edit alone never lifts it. Enabling a
less-safe mode takes a restart, like enabling a review
stage — or the audited operator switch on the dashboard's
Roles tab (below).

The global dry-run boundary caps the role: a dry-run
invocation (the default) caps `live` at `dry-run` and
records in the `.dry-run` shadow audit trail. A capped
record names its cap (`mode_cap`: kill switch, global
dry-run, report-only, testing, or missing `--live`), so
a kill-switch refusal never reads as a disabled role. Live
execution also requires the global live gate open (kill switch off, report-only off, testing off) and takes both `releaser_mode: live` and `--live`
before the subcommand:

```
freshcrab --live releaser decline --request 123 --reason "does not build"
freshcrab --live releaser supersede --request 123 --by 124
freshcrab --live releaser rebuild --project openSUSE:Factory \
    --package foo --repository standard --arch x86_64
freshcrab --live releaser accept --request 123
freshcrab --live releaser stage --workflow-project openSUSE:Factory \
    --staging openSUSE:Factory:Staging:A --request 123
freshcrab --live releaser accept-staging \
    --workflow-project openSUSE:Factory \
    --staging openSUSE:Factory:Staging:A
```

Each kind requires exactly its own fields; a missing or
foreign field is a usage error and records nothing. The
command prints the audit record as JSON and exits 0 for an
executed or would-do outcome, 1 for a recorded refusal,
2 for usage.

## Gates

Every decision carries required gates, all passing, before
it may would-do or execute:

- accept: `request-state` (new or review) plus the gate
  set of the request's action shape. An accept whose
  request-state does not pass records that verdict
  alone; its shape gates were never stated. A submit
  carries
  the merged-repo inventory — `installcheck`,
  `build-cycles`, `duplicated-binaries`,
  `downgrade-guard` — judged from the candidate build in
  its source project against the landing cell of the
  target project it lands in, with the config
  `build_cycle_allowlist` and `downgrade_overrides` as
  the operator policy. A Factory target keeps its staging
  derivation; another target derives its landing
  repository from its project meta: judged-arch
  (x86_64/aarch64) repositories, download-only ones
  (downloads, no rebuild paths) excluded, grouped by
  repository identity so spellings of one repository
  count once — exactly one identity, or the single
  `standard` among several identities — and an ambiguous or
  unreadable derivation refuses UNJUDGED, never a guessed
  cell. A non-Factory pass names the derived cell. A
  submit carrying accept effects — updatelink, cleanup
  of a source that is not a home branch, or
  makeoriginolder — carries the same four gates plus
  `accept-effects`: updatelink judges the source
  exists, is not the target itself or a home source,
  and names the devel link it moves;
  cleanup judges the source deletion through the
  delete-rdeps judge, no package recording the source
  as devel, and names the project deletion when the
  source was its last package; cleanup with updatelink
  fails as conflicting effects, and makeoriginolder
  judges UNJUDGED, its server effect not judged here.
  Cleanup of a home branch
  (`home:<user>:branches:<target...>`) is the plain
  submit shape; cleanup of any other home source
  carries `accept-effects` like any other source.
  A package delete carries `delete-rdeps`: the target
  package exists, every repository cell of the target
  project on a judged arch is read through
  `whatdependson` and none may name a dependent of the
  deleted package, and no package records it as its
  devel package. Dependents outside the target project
  are outside the judged bound. A project delete
  carries `delete-project`: the project exists and no
  package in it is the recorded devel package of a
  package outside it; subprojects and external projects
  building against its repositories are outside the
  judged bound, and one accept judges at most 100
  packages across its project-delete actions. A
  repository delete carries `delete-repository`: the
  project meta names the repository and no other
  repository of the project path-depends on it or
  releases into it; external projects path-depending
  on or building against the repository are outside
  the judged bound. An add-role carries `add-role`
  and a set-bugowner carries
  `set-bugowner`: the target project or package exists,
  exactly one grantee is named, the role is a known OBS
  role, the grantee is live (a confirmed person, or a
  group with members), and the grantee does not already
  hold the role there. A change-devel carries
  `change-devel`: the source and target packages exist,
  the source is not the target itself or a home source,
  and the source is not already the target's recorded
  devel package.
  A maintenance incident carries `maintenance-incident`:
  the source package exists at its pinned revision, the
  target is a maintenance project, a named target
  repository stands in its meta, a named release
  project exists, and the accept effects judge. A
  maintenance release carries `maintenance-release` and
  a release carries `release`: the source package
  exists at its pinned revision and built settled
  succeeded on a judged arch in the releasing
  repository derived from the source meta (the
  repository whose release target names the
  destination, or the source project's one judged
  repository; several with no such release target
  judge UNJUDGED — the action's target repository
  names a repository of the target project, never of
  the source) —
  a dirty or otherwise unsettled cell is not build
  evidence — with no settled failed, broken, or
  unresolvable judged cell for the main package or any
  multibuild flavor status in the cell, the target
  project and repository stand, the release
  destination exists
  (the named release project, plain release included,
  or the maintenance target's update project, or the
  target project itself), the downgrade guard judges
  against the destination package, and the accept
  effects judge. Several actions (at most 128) all of
  one non-submit shape judge aggregated in that shape's
  gate, aggregated deletes judging their deletion set
  together (a sibling-deleted dependent is no
  dependent), duplicate and conflicting actions
  failing it —
  two actions landing in one release destination, two
  deletes of one repository, and a cleanup deleting a
  source or release destination a sibling action uses,
  included; several submits or mixed shapes judge
  UNJUDGED, because per-candidate evidence does not
  judge sibling submits landing together — a Factory
  group lands through accept-staging instead. The 128
  cap bounds the group's evidence reads: each action
  reads its shape gate's fixed evidence set, and the
  one per-package sweep, the project-delete devel
  search, is group-budgeted at 100 packages across the
  group.
  The gate set stated names the judged shape; verdicts
  mixing sets refuse. A request shape the gates cannot
  judge (several submits, mixed shapes, no target, an
  ambiguous landing repository, an unpinned or moved
  source revision, makeoriginolder, a whole-project
  maintenance or release action naming no source
  package, a role grant naming no or several grantees
  or an unknown role) or an unreadable evidence read
  judges UNJUDGED and refuses fail-closed. A
  proven-absent target, grantee, or source, a grantee
  already holding the role, and a source already
  recorded as devel fail their gate.
- decline: `request-state` (new or review).
- supersede: `request-state` (new, review, or declined)
  and `superseding-request-state` (new, review, or
  accepted — the replacement exists and is not settled
  against it).
- rebuild: `rebuild-target` (the project/package cell has
  a known build status in the named repository/arch).
- stage: `request-state` (new or review) and
  `staging-target` (the staging project exists in the
  workflow, the request is not already staged there, and
  it is not excluded from the backlog).
- unstage: `staging-membership` (the request is staged
  in the named staging project).
- accept-staging: `staging-acceptable` (the staging
  project's status sections judge it acceptable: state
  acceptable, staged requests present, no missing
  review, building repository, broken package, or
  missing check, and every reported check successful; an
  absent section is UNJUDGED, never empty).
- exclude: `request-state` (new or review) and
  `staging-exclusion` (not already excluded); the reason
  is required and recorded.
- unexclude: `staging-exclusion` (currently excluded).
- register-staging: `staging-registration` (the project
  exists and is not already a staging project of the
  workflow).

Every staging decision also carries `staging-lock`: no
standing lock on the workflow staging container
(`<workflow>:Staging`, `LockedBy` attribute) — a foreign
lock, a manual hold, and another invocation under the
acting login all fail. Live execution re-reads the lock
immediately before taking it and refuses any standing
lock unwritten, verifies the exact signature it wrote
(user, reason, and timestamp) before mutating, and
clears only while that signature still stands, so a
replacement standing at verification or release is
never erased. The lock write is not conditional — the
attribute surface offers no compare-and-swap — so the
re-read narrows the race to the write itself: a lock
placed in that remaining window can still be
overwritten, and a replacement landing after the write
refuses the mutation at verification. Verification reads retry within a bound; when
ownership cannot be proven, nothing is cleared blind and
the error names the project and signature that may still
stand for operator reconciliation, without hiding the
mutation outcome. Audit records written before this gate
existed validate against the gate sets of their time, so
a pre-upgrade trail stays readable and appendable; the
lock verdict is mandatory for new decisions and records.

Staging decisions judge and execute through geectl's
typed staging surface; candidate evidence for a submit
accept binds to the derived landing identity, so a
wrong-arm parity cell never substitutes for the landing
cell in installcheck or build-cycles.

An unreadable request or cell judges UNJUDGED; a settled
one fails. A missing required verdict refuses as
UNJUDGED, never as judged. Accept never forces past open
reviews.

Live execution re-judges every gate immediately before
executing, and the audit record carries the re-read
verdicts: target state that moved since the first read
(a higher EVR accepted meanwhile, a new dependent on a
delete target) refuses as stale instead of landing
unjudged. The re-read narrows the race to the execute
call itself — an external accept landing between the
re-read and the accept still interleaves, and the
server's settled-request refusal is the bound there.

## Decisions

Decisions are typed data (`src/releaser.rs`): accept a
request, decline a request with a required reason,
supersede a request with a newer one, rebuild a package
in a named project/repository/arch cell, or a
staging-workflow decision — stage or unstage a request,
accept a staging project, exclude a request with a
required reason or unexclude it, or register a staging
project in a workflow. Invalid data — an
empty id, a decline without a reason, a request
superseding itself, control or format characters (bidi
overrides, zero-width) in any field, an overlong id or
reason — refuses under every mode and records nothing.
Constructing or deserializing a decision or a mode
authorizes nothing: unknown decision fields refuse at
deserialization, and the one path from a decision to an
outcome judges mode and gates with it.

## Audit

Every judged decision appends one record to
`releaser-audit.jsonl` beside the queue store, in the
`.dry-run` shadow fork when that namespace is selected:
when it was recorded, the mode, the typed decision, every
gate verdict, and the outcome — executed, would-do, or
refused with its reason. A forge write failure records as
a refusal naming the forge error; the decision may or may
not have landed, and the record says exactly that. The
append runs after a live execution, so an append failure
there is reported as executed-but-unaudited: read the
trail back before retrying, never retry blind.

Records persist append-only, one JSON object per line,
fsynced on append with the parent directory fsynced on the
first record. Appending validates the existing store first
and refuses loud on a torn, malformed, forged, or
oversized trail, or a record older than the trail's last;
reading the store back refuses whole on the same shapes,
unknown fields included. The outcome check binds mode and
gates: a would-do outside dry-run, an executed line
outside live or under a failed, unproven, or missing
gate, or a refusal judging would not make is forged
history and refuses. That check is consistency, not
authentication: a hand-written consistent record or
deleted lines are not detectable.

## Status and UI

`freshcrab status` carries a releaser section naming the
configured mode, what execution does under it, disabled
included, and the audit trail beside the queue store: how
many decisions it records and what the last one did, or the
trail named unreadable — which also degrades the status
verdict. The API config view carries `releaser_mode`, and
the published state carries the audit trail as of the last
publish: the total count and the latest records — at most
50, within a 256 KiB serialized window, the latest record
always whole — or a fixed unreadable marker. The
dashboard's System tab renders all
three roles with their current state — updater from the
operating gate, maintainer from the review stages and the
restrictions binding them (dry-run records reviewer
actions as planned, report-only suppresses reviewer
writes), releaser from its mode — plus the same execution wording,
the audit/read-only decision surface (accept, decline,
supersede, rebuild, and the staging-workflow decisions;
no decision form and no forge write from the page,
accept and decline human-only),
and that decision list, newest first, with shown outcome
counts; the trust strip on every tab carries each
surface's mode and holding state. Section id `releaser`
lands on the System tab. The flow is specified in
[validation/releaser.md](validation/releaser.md). The
System tab also offers the releaser mode switch to the loopback caller
only: `POST /api/roles/releaser-mode` persists
`releaser_mode` to the config file (validated, atomic;
an invalid result refuses without touching the file) and
moves the running boundary in the same step, audit-logged.
Switching toward safer always works; switching to live
requires typing the exact confirm word `live`, and the
switch binds the mode the operator saw, so a stale page
refuses. A signed-in remote caller sees the state but no
switch form.

## Autonomous daemon source

Each scheduled daemon cycle runs one autonomous releaser
pass. It reads the acting login's own open (`new` or
`review`) single-action submit requests and, where several
stand for one target project and package, sources a
supersede decision for each older request in favour of the
newest. A configured package scope filters by target
package and exclusions always filter; an empty scope
leaves the acting-login bound as the scope. At most 10
decisions run per cycle, and a truncated request search
sources nothing that cycle — a partial page cannot prove
which request is newest.

Accept, decline, and accept-staging stay human-only: the
pass refuses every decision kind except supersede before
any forge contact, unrecorded. Rebuild and the
staging-workflow decisions stay operator-sourced; no
deterministic daemon trigger for them is wired.

Sourced decisions run the same path as operator decisions:
the configured mode under the operating gate's caps (the
kill switch refuses, global dry-run, report-only, and
testing cap live at dry-run and name their cap; the
daemon's live gate is the explicit live invocation), the
supersede gates judged from forge reads, and the outcome
appended to the audit trail. Disabled sources nothing and
contacts no forge. A decision the trail already records
under the same mode is not recorded again — a would-do or
executed record stands for that mode, a refusal stands for
a day — so an idle cycle neither spams the trail nor
re-executes, and a mode change re-judges under the new
mode.
