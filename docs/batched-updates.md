# Batched (coordinated-release) updates

A coordinated upstream release — KDE Gear, Frameworks or Plasma shipping
a hundred packages at one version — is one operation: one queue item, one
branch subproject, one worker run, one submission. This document designs
that route. Solo submissions stay the default; a batch is an additional
route a set of updates takes only when the grouping signals below hold.

Status: implementation steps 1-6 are implemented and
`batch_min_size` defaults to 8. The batch dispatches as one
exclusive unit: member runs drive sequentially in dependency
order through the shared branch subproject under the batch
lock, each member keeping its own gate stamp and OCR verdict,
and the batch files as one multi-action submit request under
one pending filing, one action intent and one daily-SR-cap
slot. Step 7 is fake-proven (grouping, exclusive dispatch,
safe split, hold-all, testing hold and approval, one
multi-action filing with the SR mirrored to members); the
live testing-mode proof — a small real batch with
`batch_min_size` lowered, then a full-size release in testing
mode — remains. A lab proving the route lowers
`batch_min_size` explicitly; the first full-size run stays in
testing mode until a human approves the exact batch stamp.

## Current state

Every stage of the pipeline is per-package today:

- Discovery checks one package at a time and returns one entry per
  outdated package (`src/watcher.rs:212`, `src/watcher.rs:340`). The
  watcher entry carries package, factory version, upstream version, the
  confirming collector, status, target and kind (`src/watcher.rs:69`).
- The queue entry is one package. Its identity is `(package, instance)`
  (`src/queue.rs:1121`), and it carries one assignment lock, one
  `action_intent`, one `attempts` count, one `sr_id`, one gate stamp,
  one OCR verdict and one pending filing.
- The worker plan is one package: one devel project, one devel package,
  one branch project, one `.changes` entry (`src/worker.rs:91`). The
  branch project is resolved as `home:{login}` today
  (`src/worker.rs:2958`); section 3 designs against the per-submission
  subproject shape `home:<login>:branches:<package>-<upstream version>`
  — holding only that one package, with a deterministic hash-suffixed
  fallback when the name is occupied by another package and a refusal
  when it is occupied by a shared subproject — and generalises it to one
  subproject per batch.
- The dispatcher bounds live workers by the concurrency limit,
  unfinished parked spawn records from earlier cycles included
  (a proven-finished cap/settlement park holds no slot), and one run
  takes only the slots that remain (`src/dispatcher.rs:1237`); that
  remaining set is the only "batch" in the code, and it is a
  concurrency bound, not a coordinated release.
  Each dispatched entry reserves observer budget as one action unit
  (`src/dispatcher.rs:1941`, `src/observer.rs:1226`) and, at filing
  handoff, one daily-SR-cap slot (`src/queue.rs:5544`).

Two parts of the filing layer already generalise. A pending filing names
its source packages as a list, one submit action each, against one
target project (`src/queue.rs:1313`, `src/queue.rs:1322`,
`src/queue.rs:1326`), and the daily-cap counter deduplicates by SR id,
so one SR recorded on many entries counts once (`src/queue.rs:5624`).
A batch therefore needs no new filing shape; it needs grouping, a queue
model, and batch-aware dispatch, budgeting and failure handling.

## 1. Discovery grouping

Grouping is a separate pass after a watcher sweep and before dispatch,
re-run each cycle over pending entries so a release discovered across
several sweeps still groups. A set of pending entries becomes a batch
only when every hard signal holds:

- same target and same kind, and the kind is routine — security and
  hotfix entries never batch; their urgency and per-package CVE claims
  stay solo;
- same devel project, resolved at grouping time (the entry does not
  store it today; the worker plan resolves it per package,
  `src/worker.rs:104`). One submission targets one project
  (`src/queue.rs:1326`), so a release spanning several devel projects
  becomes one batch per devel project, linked by the release key below
  and filed as one submission per project;
- same upstream version **and** same factory version: every member moves
  from the same previous release to the same new one (24.08 → 24.12).
  Version equality alone is coincidence — unrelated packages share
  version strings constantly — but a shared from→to pair inside one
  devel project is a coordinated release;
- at least a configurable minimum size (`batch_min_size`,
  recommended 8, 0 disables grouping, 1 is refused): below it,
  solo submissions are cheaper than batch machinery and a shared
  version pair is not yet evidence;
- every member pending, unlocked, not escalated, and not already in a
  batch. A member with an open SR, a testing hold, or solo work
  already in flight (spawn, dispatch or action intent, pending
  filing, handoff, bounded wait) stays out; the rest may still
  group if the minimum holds without it. A testing-graduated
  member is not held and may batch.

The batch's release key is `(devel project, factory version, upstream
version)`. Where a collector can supply an upstream release identity
(a release name or date shared by the set), it is stored on the batch as
corroboration, but grouping never depends on it: the entry carries no
such field today (`src/watcher.rs:69`), and the from→to pair plus devel
project is sufficient. The confirming collector (`source`) is not a
signal; the same release is routinely confirmed by different collectors
for different members.

Grouping is reversible until dispatch: a member refreshed to a newer
upstream version, escalated, or filed solo leaves the batch, and a batch
that falls below the minimum dissolves back to solo entries. Nothing
about grouping changes a member's own state.

Devel resolution at grouping time is a tri-state — resolved, known-none
(Factory records no devel project), or unknown (the lookup failed).
Unknown is never read as known-none: a member whose lookup fails keeps
its standing batch whole, so a flaky read cannot dissolve a coordinated
release into solo dispatch or release one member ahead of it, while new
grouping still proceeds for fully-resolved sets. A noted auth rejection
skips the grouping pass entirely, with no mutation. Reads are spent
once: a standing member whose release key is unchanged resolves from
its batch record, the run's earlier devel resolutions are reused, and
only a candidate version pair already at the minimum spends a fresh
read. On load, batch records repair against the entry stamps — a stamp
naming no record clears and an inconsistent record drops — so a corrupt
store cannot hold entries from dispatch forever.

## 2. Queue model

Member entries stay. A batch is a new record in the queue store beside
the entries, and each member entry gains a `batch_id` naming it. A
single many-package entry type is rejected: identity, dedup, source
states, waits, gate stamps, testing graduation and filing history are
all per-package (`src/queue.rs:1121`), and collapsing them into one
entry would have to reinvent each one per member anyway. Keeping the
entries also keeps the daily-cap counter correct for free: the batch SR
id is written to every member, and the counter deduplicates it to one
(`src/queue.rs:5624`).

The batch record carries the operation-level state, mirroring the entry
fields it replaces for the duration:

- identity: a deterministic id from the release key plus a hash of the
  sorted member set, so re-grouping the same set re-derives the same
  batch and a changed set is visibly a different batch;
- members: the package names, with each member's from→to versions read
  from its entry, never duplicated into the record;
- status, one assignment lock, one `attempts` count, one spawn record,
  one handoff record — the batch is assigned, reclaimed and re-spawned
  as one item, under the same stale-lock and reclaim rules as an entry;
- one `action_intent`, recorded before the filing POST: the batch files
  once, so there is one possibly-landed write to guard, and reclaim
  parks the batch on an unreconciled intent exactly as it parks an
  entry. Members carry no intent while batched;
- one pending filing (section 5), one `sr_id` and `filed_at`, mirrored
  onto every member when the submission lands;
- the branch project (section 3), resolved once and stored, so collect
  re-resolves to the same subproject;
- one OCR verdict over the combined diff (section 4), bound to a batch
  stamp that hashes the member gate stamps; each member keeps its own
  gate stamp for its own tree (`src/queue.rs:1382`).

While a batch is live its members are not independently dispatchable:
the dispatcher skips batched entries and dispatches the batch as one
unit in the same priority order (a batch ranks by its members' kind —
routine by construction — and by its oldest member). Member locks stay
empty; only the batch lock is taken. Member `attempts` do not move
while batched; the batch `attempts` count is the retry budget. If the
batch dissolves or a member is split out (section 7), the member
returns to solo dispatch with its own state intact.

## 3. Branch subproject

One subproject holds the whole batch:
`home:<login>:branches:<release segment>`, where the segment is the
sanitised release key (for example `kde-gear-24.12`), built with the
same sanitising and length cap as the per-submission name. The
occupancy rules generalise from the solo shape:

- a subproject that does not exist, or holds only a subset of the
  batch's branch packages (a resumed run), is reused;
- a subproject holding any package outside the batch is foreign: fall
  back to the deterministic hash-suffixed name derived from the batch
  identity, as the solo route derives its suffix from the entry's
  stable identity;
- both names foreign is a refusal, never a share: sibling packages in a
  shared subproject can poison the build, which is the reason for the
  per-submission subproject shape. Inside a batch the siblings are
  the release itself and are meant to build against each other.

Occupancy is keyed on branch package names (the devel names), so a
renamed member reuses its place. The batch record retains every
branch/source name it is known to have branched — member Factory
names, renamed devel branch names recorded at grouping and at
dispatch graph resolution, proven source packages — as residue that
survives a member splitting out, landing, or losing its proof, and
both occupancy checks (branch resolution and filing) read that
residue, flavors included, as the batch's own. Only a name the
batch never recorded is foreign. The conditioned rpmcrab stanza is
injected once into the batch subproject's prjconf, under the same
per-release condition as the solo route. Repositories are added once
for the subproject, not once per package.

## 4. Worker run

One run updates the batch. The plan generalises `UpdatePlan`
(`src/worker.rs:91`) to a batch plan: the shared branch project, devel
project and release key, plus one member plan per package carrying its
own versions, devel package and `.changes` entry. The brief lists every
member with its from→to versions and a per-package checklist (branch,
bump, clean, build, validate), ordered so interdependent members build
in dependency order — libraries before their consumers — since members
build against the batch subproject's own updated packages.

Per package inside the run, nothing is waived: each member gets its own
build verdict, its own validator pass over its own diff, and its own
gate stamp on its own tree. The OCR pass is one independent verdict
over the combined diff of the whole batch, recorded on the batch and
bound to the batch stamp (section 2); a NO-GO finding names the member
package it belongs to. The handover/completion record is one file for
the run with a per-package outcome list, so a stopped run reports which
members are done, which failed, and at what step — the batch handoff
record names the blocking member and step. The spawn record lives on
the batch; heartbeat and collect key on the batch id.

## 5. Filing

The worker never files; the submitter files the pending filing after
re-checking the stamp. For a batch that is one pending filing on the
batch record: `source_project` is the batch subproject,
`source_packages` is every member's branch package (one submit action
each, `src/queue.rs:1322`), `target_project` is the shared devel
project. The description names the coordinated release and lists the
members with their version moves; each package's own `.changes` entry
is committed in its branch package as on the solo route. The submitter
files only when the batch stamp is GREEN and every member stamp still
proves its tree. The filed SR id is recorded on the batch and mirrored
to all members in one store write, immediately, so a crash cannot lose
it or file twice; the members then complete as filed, together.

Validators run per package before filing, as today, and a refusal names
the member and the rule. The deterministic-refusal escalation (third
consecutive refusal of the same filing) applies to the batch filing,
keyed on the refusing member and rule, so one broken member escalates
the batch with its name attached instead of retrying silently.

## 6. Budgets and caps

A batch is one operation for caps that count operations and many
packages for caps that count work:

- Daily SR cap (`src/config.rs:381`, default 10): a batch reserves
  exactly one slot at filing handoff (`src/queue.rs:5544` called once
  for the batch, not per member) and counts once when filed, through
  the SR-id deduplication (`src/queue.rs:5624`). A hundred-package
  release must not consume a hundred slots, and must not need a hundred
  free slots to file.
- Token and money caps (`src/config.rs:315`): the observer reservation
  for a batch scales with its size — a base action-unit estimate plus a
  per-package increment, both from the observer settings — instead of
  the single-unit estimate a solo entry reserves
  (`src/observer.rs:1226`). The reservation is taken whole or not at
  all: a batch that does not fit the remaining monthly cap waits, and
  is never split to fit under the cap. The scaled estimate commits
  once per member across dispatch cycles (the base for the first
  charged member, the increment for each other), never the whole
  remaining estimate per member spawn.
- Concurrency (`src/config.rs:378`, default 3): a batch run is
  exclusive — it takes the whole remaining dispatch set
  (`src/dispatcher.rs:1237`) — so a hundred-package build does not
  compete with solo runs for the same host, and its budget reservation
  is the run's only one. Solo entries wait for the next cycle; security
  entries still outrank the batch in dispatch order and go first.

Zero still means unlimited on every cap, and a testing-held batch
spends no SR slot, exactly as a testing-held entry spends none.

## 7. Failure handling

The default is hold-all: a coordinated release whose members build
against each other is not partially filed. Partial filing is a human
decision, never an automatic fallback. By failure class:

- Transient failure (build infrastructure, network, a member build that
  fails for reasons outside its diff): the batch retries as one item.
  Members already GREEN keep their stamps; the retry redoes only what
  is not proven. Batch `attempts` and the handoff re-spawn budget bound
  the loop, then the batch escalates with the blocking member named.
- One member deterministically broken (its bump does not build, its
  validator refuses): the batch holds and escalates with that member
  named, unless the member can be split out safely. Splitting is
  automatic only when no other member depends on the broken one —
  checked against the members' build requirements — in which case the
  member leaves the batch back to solo/escalated handling, the batch
  re-stamps without it, and the rest file together. If anything depends
  on it, there is no automatic split and no partial filing: the human
  chooses between holding the release, fixing the member, or explicitly
  filing partial through the decide surface.
- OCR NO-GO: findings name their member; the fix round is a batch
  re-run scoped to the named members, with a fresh verdict over the new
  combined diff. A tree move in any member clears the batch stamp and
  verdict, as a tree move clears a solo entry's.
- OCR GO-with-nits: the member proves, its nits ride the combined
  verdict, and the batch holds at filing for the fix loop or a
  stamp-bound `waive-nits` decision, mirroring solo — never an error
  loop. `retry` on the hold is the fix round: only the nits members
  re-run.
- Already landed (devel already has the version, or an open SR
  targets the member): the member leaves the batch done and the rest
  file together; it is not a failure and never split-escalates.
- Failure classification reads the outcome kind and reason, never
  the handoff kind alone (the worker attaches LLM handoffs to
  deterministic failures too), and classification runs before the
  attempt count: an already-landed member burns no attempt, so a
  landed member followed by a transient failure still has its retry
  budget. Batch `attempts` count routed failures only — lock takes,
  member spawns, budget holds and submitter locks never bump them —
  and a human `retry` resets the budget.
- A safe split reads only a complete proven dependency graph: every
  member resolved to its devel name, every repository/arch cell read,
  every member present in every cell, every dependency known.
  Anything less holds all.
- A partial filing files the proven subset without re-driving the
  blocker; the blocker's branch package in the shared subproject —
  under its renamed devel name where it has one — is known batch
  residue, not foreign, as is a split-out or landed member's. Unfiled
  members leave the filed batch escalated to solo handling. A human
  `retry` (the fix round) or `hold` supersedes a standing partial
  approval, and clearing a member's proof clears it with the subset
  it approved: the batch re-drives whole until a human decides
  again. `waive-nits` and `approve-testing` approve the standing
  stamp, subset or whole, and leave the partial scope beside them.
- A crashed submitter's stale batch lock reclaims like an entry
  lock, with the pending filing and action intent standing for exact
  reconciliation.
- A member proven in testing holds the whole batch until the
  stamp-bound `approve-testing`, even after the mode flips live.
- Human batch decisions recorded through the CLI/API while the
  daemon runs are adopted on the daemon's save merge, never
  overwritten by the in-memory copy. Each decision bumps a sequence
  on the batch record, so a repeat decision by the same decider
  after a re-escalation adopts like the first, and adoption carries
  the decision's full state effects — a nits-`retry` proof clear
  drops the member filing, batch filing, stamp and verdict in the
  daemon copy too, not only the decision fields.

Every escalation and decide action on a batch names the release key,
the member count, and the blocking member where there is one, so triage
never has to reconstruct the set.

## 8. Verification

The proof is a small real batch in testing mode before any large one:
three to five packages in one devel project moving between the same two
versions, grouped by the real signals (the minimum-size default is
lowered in that lab's config for the proof), run end to end — one
subproject holding all members, one worker run, per-package stamps, one
combined OCR verdict, one pending filing with every member as a source
package, held by testing mode for human review, then approved and filed
as one multi-action submission. The checks that must be observed, not
assumed: the daily cap moves by one, the observer reservation is the
scaled estimate, the SR id lands on every member, and no member was
dispatched solo at any point. The split path and the hold-all path are
proven against fakes (a member build failure with and without a
dependent), not live. Only after the small batch files clean does the
route take a full-size coordinated release, still in testing mode for
its first run.

The local route is tests/local-obs-batch/ in this repo: it
consumes the geectl consumer-harness env file (a local OBS + Gitea
stack seeding three packages), refuses any non-loopback OBS base
before any request, seeds a marker-checked local
openSUSE:Factory with devel linkage to consumer-devel, registers
the acting login's SSH key on the local instance (a local OBS
without SSH-signature support records that stage NOT-PROVEN),
generates the lab config below with a mechanics-only external
stub agent, runs the daemon bounded in testing mode, and judges
every leg from status --json into an evidence record where
absent legs read NOT-PROVEN; the filed capture must name the
held batch, the reservation must be the exact scaled estimate
committed for exactly the members, and the one multi-action SR
is proven by reading the filed request back from the local
instance, never from its id in status alone. Route
mechanics are NOT-PROVEN until that harness run completes against the local stack; the
live batch and live grader remain NOT-PROVEN until run live.

The home route is tests/home-obs-batch/ in this repo: the same
proof against live OBS, bounded hard to the acting login's home
project. The lab config names `factory_project` as a strict
subproject of `home_project` (for example
`home:<login>:batch-proof-factory`, with the devel project its
sibling subproject); config validation refuses any wider bound,
non-testing mode, qualified package lists, `watch_all_packages`,
non-OBS forges, review stages and the releaser in the lab, a
reload cannot widen the bound, the worker refuses a devel
project outside home, and the submitter refuses a filing whose
source or target leaves home. The harness seeds marker-owned
home subprojects, drives the batch with the mechanics-only stub
worker and a mechanics-only stub grader container (no model),
files the one multi-action SR from the home branch subproject
to the home devel subproject, reads it back, then revokes it
and deletes the marker-owned projects in the same run. No SR,
accept/decline, insert, upload or commit lands outside the home
project. This proves batch mechanics against live OBS inside
home; the live grader and a real/full-size Factory batch remain
NOT-PROVEN under their own issues.

The lab run needs, on the daemon host itself: OBS credentials the
daemon can act with (status reads degraded with no scannable
instance without them, and no batch leg runs), a finite observer
budget, an agent section whose model can finish a worker run and a
grade without a provider rate limit refusing mid-run, and a
candidate set the grouping signals actually form — three to five
pending routine entries in one devel project moving between the
same two versions, named explicitly in the lab config's `packages`
list with `batch_min_size` lowered to fit, `testing: true`,
`report_only: false`, `dry_run: false`, concurrency 1 and a daily
SR cap of 1. The evidence record names the batch id, the branch
subproject, the per-member filing trees (the combined batch stamp
recomputes from them), the combined verdict, the pending filing,
the one worker run (spawn run id and finished state), the
daily-SR-cap count and the scaled observer reservation amount
with its committed portion, and the SR id mirrored to every
member (done members included) after the stamp-bound
`approve-testing` decision files it; any leg that cannot run
reads NOT-PROVEN in the record, never attested from the fake
proof. The record reads from `freshcrab status` (the batches
section, with the held, escalated and in-progress sections
carrying the batch beside the solo items in the same state) and
`status --json` (the `batches` array, absent legs `null`, plus
`sr_id` on the open member items), beside the budget section's
reservation and spend rows — never from the raw queue store. The full-size run repeats the same record at the
default minimum before the route leaves testing mode.

## Implementation order

1. Grouping pass and batch record, with members marked and skipped by
   the dispatcher; solo behaviour unchanged when no batch forms.
   Implemented; grouping stays disabled by default until step 2
   flips the default to the recommended minimum.
2. Batch dispatch as one exclusive unit, scaled observer reservation,
   one SR-cap slot.
3. Batch branch subproject resolution and occupancy, generalising the
   per-submission shape.
4. Batch plan, brief and handover/completion shapes; per-package
   stamps, combined OCR verdict.
5. One pending filing and submitter handling for the batch; SR id
   mirrored to members.
6. Failure classes: retry, safe split, hold-all escalation, decide
   actions.
7. Testing-mode proof with a small real batch, then a full-size
   release in testing mode.

## Decisions

- Minimum batch size: 8, with no minimum-share requirement. A
  share threshold needs the devel project's whole outdated set,
  which grouping does not read; the version pair inside one
  devel project at size 8 is evidence enough. The minimum is
  configurable (`batch_min_size`) so a lab proof lowers it and
  an operator can raise it.
- Exclusive dispatch: a batch takes the whole remaining
  dispatch set at any size. A slot-count rule for small batches
  adds a second concurrency model for a case the minimum size
  already bounds; security entries still outrank the batch.
- Partial filing: hold-all for every devel project, with no
  per-project automatic-partial opt-in. The safe split (no
  member depends on the broken one) is the only automatic
  exception; anything else is a human decision through the
  decide surface.
- Member runs are sequential, not one agent spawn: the
  per-package collect, gate, grader and stamp machinery is
  proven per package, so the exclusive batch unit drives
  unproven members one by one in dependency order and
  accumulates each proven member filing on the batch. One
  batch operation, record and filing; member attempts and
  locks stay untouched while batched.
- Batch filing is unforced: the downgrade-waiver force is
  registry-wide and cannot scope to one action of many, so a
  validator refusal stands, backs off, and escalates at the
  refusal bound instead of filing forced.
- The batch SR description lists members inside the
  validator bounds (headline, per-line and total caps): a
  very large batch truncates the member list with a count of
  the remainder rather than refusing to file.
- Release identity: the from→to pair plus devel project stands
  alone. A collector-supplied release identity is stored as
  corroboration when one exists, but grouping never depends on
  it and no collector work blocks the route.
