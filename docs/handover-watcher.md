# The handover watcher contract

The handover protocol is how the daemon hands one update item to a
worker it does not spawn: the daemon writes a handover file, a
watcher claims it, runs the worker, and the daemon collects the
result. This document is the contract a third-party watcher is
written against. The file format is the schema: the field names in
`src/handover.rs` (`HandoverFile`) are the contract, and a missing
or mistyped field fails the reader fail-closed.

## The two backends

- `muse` — the Muse backend. The watcher runs on the configured
  worker host over SSH; the worker clones fresh into a worktree
  there, reports through the worktree's `freshcrab` (no binary on
  the host), cannot meter its own usage, and its verdict sidecar
  must name the pinned OCR delegate (`muse-ocr-delegate:<run_id>`).
- `external` — a generic external watcher (an `opencode serve`
  container, or any watcher written against this document). The
  watcher runs container-local: tools on PATH, the `freshcrab`
  binary available for the heartbeat, metered usage accepted, and
  the verdict sidecar must name the configured review agent
  (`{grader_prefix}:{run_id}`, from the `agent.grader_prefix`
  config key). The daemon never spawns the external watcher; the
  operator runs it and points it at the handover dir.

The daemon selects the backend from the `agent.backend` config
key (`opencode | muse | external | auto`). `auto` never selects
`external`: the daemon cannot spawn the watcher, so the backend
is explicit-only.

## The handover file

The daemon writes `<data-dir>/handover/<run_id>.json` and the
spawn record points at it. The watcher reads it read-only,
except for the claim rename and the state transitions below.

- `run_id` — the run id. It names the workdir, the completion
  and verdict paths, and the grader string.
- `backend` — `muse` or `external`. The brief variant, the
  grader binding, and the metering rule follow it.
- `package`, `instance` — the entry identity. The heartbeat
  carries the entry's own `(package, instance)` label, never
  the resolved alias: the queue entry is labeled with the raw
  label, and a heartbeat naming the alias lands on no entry.
- `brief_text` — the rendered worker brief for this run: the
  same seven steps, with the backend's variant spliced in.
- `workdir` — the per-run workdir. The completion file, the
  verdict sidecar, and the agent log live here. The watcher
  must make this directory visible to the worker at the path
  the file names (for the external backend, mount the daemon's
  data dir into the watcher container at the daemon's path).
- `completion_path`, `verdict_path`, `log_path` — the exact
  paths the worker and the review agent write.
- `config_path`, `queue_path` — the daemon's config and queue
  paths, so the watcher runs the heartbeat CLI against the
  same files (`freshcrab --config <config_path> --queue
  <queue_path> --live heartbeat ...`). For the external
  backend the operator mounts both into the watcher container
  at the daemon's paths.
- `expected_grader` — the grader string the verdict sidecar
  must carry (`{identity}:{run_id}`). The watcher hands this
  string to the review agent, which writes it verbatim.
- `max_run_secs` — the absolute backstop for the run, in
  seconds (default 6 hours).
- `state` — `requested`, `completed`, `collected`, `revoked`,
  or `failed` (see below).
- `heartbeat` — the entry identity for heartbeat reports
  (`package`, `instance` as labeled on the queue entry).

## States and who owns each transition

| State | Written by | Meaning |
| --- | --- | --- |
| `requested` | daemon | The item is handed over. The watcher has not claimed it yet. A live watcher with no free slot leaves it here; the daemon does not fall back while the watcher reports liveness (see Watcher liveness below). |
| `completed` | watcher | The worker finished and the completion + verdict pair is on disk. The watcher attests the pair by writing this state; the daemon collects only an attested pair. |
| `collected` | daemon | The daemon collected the pair and archives the file under `done/`. Never written or moved by the watcher. |
| `revoked` | daemon | The daemon revoked the run (see below). |
| `failed` | watcher | The worker stopped terminally without a completion. The daemon re-spawns or escalates from the report. |

The watcher claims a `requested` file by renaming it to
`<run_id>.claimed.json` — the rename is the claim; no lock
file, no second writer. The daemon reads the claimed variant
first, so a claimed run is never stranded. The watcher
transitions a claimed file to `completed` (both files present)
or `failed` (terminal stop, no completion) and nothing else.
The daemon transitions to `collected` after a successful
collect and renames the file to
`<data-dir>/handover/done/<run_id>.json` — the `.claimed`
marker names in-flight work and does not survive into the
archive, so a collected run is distinguishable by location
as well as by state and leaves the claimed scan. The watcher
never claims, moves, or rewrites anything under `done/`; a
`collected` file briefly standing at its claimed path is the
daemon's to archive, and its absence after collect is the
terminal state, not a lost run. The archive is retained for
audit and is not pruned automatically. The operator may
prune a `done/` entry once its collect acknowledgement has
settled; while the pending mark still stands, its replay
reads the archive to confirm the collect. The daemon
transitions to `revoked` on revoke. Clearing a run's spawn
also drops the run worktree's build cache
(`<data-dir>/worktrees/freshcrab-muse-<run_id>/target`) — but
only once the run is confirmed terminal: the handover reads
`completed` or `failed`, or the file is gone. A run still
`revoked`, `requested`, or claimed keeps its cache: publishing
`revoked` proves only that the daemon wrote the file, not that
the watcher observed it or the worker stopped, so deleting the
cache then could race a live Cargo build. The deletion defers
to a later reclaim cycle, which re-checks the file and deletes
the cache once the watcher reports the terminal stop. The run
id is never reused, so a cleared spawn's worktree is dead once
the spawn clears — the sources stay for forensics, only the
cargo `target/` dir goes. A symlinked `worktrees` or run
directory is refused: the cleanup removes only a real directory
under the data dir. A dry run removes nothing.
Daemon-side cleanup runs on the daemon host: it reaches the
worker's actual build dir only when the daemon's data dir is
shared with the worker host at the same path (a shared mount).
Without the shared mount the daemon deletes its own copy and
the worker host keeps its own `target/` — mount the data dir
for the cleanup to reach the build cache.

## Watcher liveness

Claiming is not the liveness signal. The daemon declares a
handover backend down when a live handover is still
`requested` past the claim window (20 minutes by default —
`agent.muse_claim_window_secs` for the Muse backend,
`agent.external_claim_window_secs` for the external backend)
with no fresh watcher liveness signal for that backend. A
live watcher with no free slot leaves handovers `requested`
past the window and the backend stays up: the item stays
queued with no fallback. A watcher that stops reporting
liveness past the window is declared down as before, and the
item falls back to opencode when that path is configured, or
to planning-only (`DryRunExecutor`) otherwise.

The signal is one file per backend,
`<data-dir>/handover/<backend>.alive` (`muse.alive`,
`external.alive`): the watcher touches it every cycle, and
the daemon reads its mtime, never its content. Report it
through the CLI — the contract surface, like the progress
heartbeat — every watcher cycle:

`freshcrab --config <config_path> --queue <queue_path> --live heartbeat --watcher muse`

(or `--watcher external` for the external backend; the Muse
watcher runs it through the worktree's cargo run, like the
progress heartbeat). Dry-run records into the shadow preview;
`--live` writes live. A watcher without the binary touches the file
directly — the file and its mtime are the contract, the CLI
is one way to write it. One file per backend: a Muse signal
never clears the external backend, and the reverse.

`claimed` means accepted, not started: when the watcher's
concurrency exceeds its worker slots it claims at once and
queues internally, so a claimed handover may sit with no
worker on it yet. The worker's first progress heartbeat is
what proves it started. The lock rules still run against a
claimed run — no progress for 30 minutes reads as stale, and
a stale claimed run with no completion takes collect's
crash path — routed as stuck (respawned or parked within
the handoff cap and budget, escalating only when those are
spent) — so a run queued inside the watcher past those
limits is routed like any other stalled run.

## The completion + verdict pair

When the worker finishes, it writes `completion.json` in the
workdir (see the brief's "Completion file" section for the
exact shape) and reports `--step file --pending-filing`
through the heartbeat CLI. The completion carries
`verdict: null` — the worker never writes its own verdict.

The review agent grades the final diff and writes
`verdict.json` in the same workdir, in the `OcrVerdictShape`
form: `verdict` (`Go` or `NoGo`), `findings` (each `file`,
`line`, `evidence`, `grade` — `Low` or `Nit`), `tree` (the
gate-stamp tree the agent recomputed from the branch files),
`grader` (the `expected_grader` string from the handover
file, verbatim), `model` (the grading model, or `null`), `at`
(the grading time, RFC 3339 UTC). A GO carries zero lows
(nits allowed); a NO-GO carries at least one low.

The watcher marks the handover `completed` only when both
files are present. The daemon never files on half a pair;
what collect does with a half pair depends on which half
is present and on attestation — see the routing table
below.

### Sidecar replacement

One verdict per tree: the first verdict for a tree stands.
When the worker fixes the tree after a NO-GO and the review
agent grades the new tree, the new verdict replaces the old
one — the latest grading of the latest tree supersedes. The
claim procedure is: write a temp file in the verdict dir,
read the verdict at the path if one is present — same tree,
stop and report (another delegate already graded this tree);
different tree, replace atomically with `mv` (same dir, so
the rename is atomic); absent, claim with `ln` (the link
fails if a verdict appeared between the read and the link,
so re-read and apply the rules instead of writing over it).
Terminal handover states route first, before any
completion or sidecar is read: `failed` crashes stuck,
`collected` parks without a heartbeat and never
escalates or attests, and `revoked` parks without a
heartbeat and triage-escalates past the attestation
window (invalid/unreadable completion crashes, vanished
parks). The tree, grader, own-verdict, and
missing-verdict routes below apply to a non-terminal
claimed run. The daemon binds the verdict to the
completion by tree anyway: a verdict grading any other tree than the
completion's gate-stamp tree is refused and never files:
valid in shape and attested, collect escalates at merge;
unattested with a readable sidecar, it parks with a
heartbeat until attestation, the backstop, or an
invalid `started_at` triage escalation
(cancelling/cancelled parking past it without a
heartbeat; `revoked` parks without a heartbeat and
triages past the attestation window); an invalid
completion or malformed sidecar crashes first (routing
table below) — so a stale verdict can never file.

### Grader binding

Collect refuses a sidecar whose `grader` differs from the
expected grader — pinned by the daemon to the run-derived
`muse-ocr-delegate:<run_id>` for Muse, and taken from the
handover file's `expected_grader` (validated to name this
run) for external — so the run never files on it:
valid in shape and attested, collect escalates at merge;
unattested with a readable sidecar, it parks with a
heartbeat until attestation, the backstop, or an
invalid `started_at` triage escalation
(cancelling/cancelled parking past it without a
heartbeat; `revoked` parks without a heartbeat and
triages past the attestation window); an invalid
completion or malformed sidecar crashes first (routing
table below), so a worker forging a GO with a free-form
grader cannot file on it. The run-id suffix binds the
verdict to this run; a verdict copied from another run names
another run id and fails the binding. The daemon binds the
verdict to the completion by tree anyway (see above), and a
completion carrying its own verdict never files (valid
in shape with no sidecar and not yet attested, or an
attested pair, it escalates at merge; attested
`completed` with the sidecar missing crashes stuck
before the merge; a present readable but unattested
sidecar parks first (a malformed one crashes on the
read), escalating after attestation, past the backstop,
or on an invalid `started_at`, cancelling/cancelled
parking past it without a heartbeat; an invalid one
crashes stuck before the merge).

The trust model, stated plainly: the binding is role
separation between two separate agent sessions — the worker
and the review agent, each spawned by the watcher with its
own brief — plus the grader string and the tree check. It is
NOT filesystem containment. The external worker shares the
watcher container's filesystem and can reach the workdir,
the verdict path, and the handover file; the Muse worker
likewise writes into the daemon-host workdir (the
completion lives there). A worker that deliberately forges
the verdict file and marks the handover `completed`
defeats the binding; the protocol assumes cooperative
agents in separate roles, as does the Muse backend. The bar
above the container backend still stands: there the worker
writes its own verdict with no separate reviewer, no grader
binding, and no attestation at all. The hardening that
would close the forgery path is watcher-side verdict
writing — the watcher writes `verdict.json` from the review
agent's report instead of the review agent writing the
file — which needs a watcher change and is not in this
protocol version.

## Heartbeat

Report progress through the CLI — it is the contract surface,
no library link needed. Run it live (dry-run records into the
shadow preview): `freshcrab --config <config_path> --queue
<queue_path> --live heartbeat <package> --step <step>
[--branch-project …] [--gate-stamp-tree …]
[--pending-filing]`. The Muse backend has no `freshcrab`
binary on the host and reports through the worktree's cargo
run instead (see the Muse brief variant); the external
backend reports through the binary on PATH.

The step names are fixed: `branch`, `bump`, `build`,
`validate`, `file`. Report at every step boundary, and at
least every 10 minutes inside a long step, even when nothing
new exists to report — a step that never reports reads as a
hung worker, except while an updater waits on a build (the
build step is reported once at submission and a long OBS
build is working, not stuck). A bare heartbeat with no step
and no refs is a keep-alive: it proves liveness, never new
content.

A failed report fails the step: if the lock is gone
(reclaimed mid-run, or never taken), stop and escalate
instead of working on an assignment the daemon no longer
believes is held. The daemon treats a lock with no progress
for 30 minutes as stale, and reclaims a stale lock once it
is over 1 hour old.

Watcher liveness is a separate heartbeat form:
`heartbeat --watcher <backend>` (see Watcher liveness
above) — it names no queue item and touches no lock.

## Revoke handling

The daemon revokes a run by writing `revoked` into the
handover file (or removing the file when the watcher never
claimed it). The watcher must notice the revoke and stop the
worker: close it, mutate nothing further, and report the
terminal stop. The worker never drops a finished run: when
the daemon revokes a run that already finished, the watcher
marks it `completed` instead of dropping it, and the
attested pair follows normal collection and may still
file; an unattested finished run escalates for triage
past the attestation window whatever caused the revoke
(unless its completion is unreadable or invalid, which
crashes, or has vanished, which parks) — the verdict
cannot be filed
without the watcher's attestation, but the finished work is
not lost. A handover already `collected` stays parked for
collect and is never revoked. The daemon deletes the run's
build cache only after the terminal-stop report lands: a
`revoked` file keeps its cache until the watcher writes
`failed` (or `completed`, when the run finished anyway), and
a later reclaim cycle does the deletion.

## Run time

Past `max_run_secs` the daemon revokes the run and the
watcher closes the worker. If the worker cannot complete in
time, it reports a terminal stop instead of going silent:
the watcher marks the handover `failed` and the daemon
re-spawns or escalates from the report. A silent worker is
indistinguishable from a dead one — the daemon reclaims its
lock and another worker redoes the item.

## Metering

A Muse worker cannot meter its own usage: its completion
carries `tokens_*` and `model` as `null`, and the daemon
commits the observer's estimate instead. Any reported tokens
on a Muse completion are refused fail-closed.

An external watcher meters its own usage: its completion
carries the metered token counts and model, or `null` when
its backend does not report them, and the daemon commits
the metered spend. Tokens without a model cannot be priced,
so a completion reporting tokens without a model is refused.
Never invent numbers: report what the backend metered,
nothing else. The spend is priced at the observer's
action-unit model, never at the agent-reported model.

## Fail-closed rules

- Anything missing or contradictory never files. What
  collect does instead — park, route as stuck (respawn or
  park within the handoff cap and budget), or escalate —
  depends on the cause and on attestation. Terminal
  handover states are checked first: `failed`, `collected`,
  and `revoked` route by their own rows below whatever
  halves are present, and an attested `completed` handover
  missing a half crashes — the completion/sidecar rows
  between them apply only to a non-terminal claimed run.
  Completion validation and the sidecar read also precede
  the merge rows: an invalid completion or a malformed
  sidecar crashes stuck before any merge escalation, and
  a malformed sidecar is only read when a completion is
  present:

  | State at collect | Route |
  |---|---|
  | Attested `completed` pair, bindings agree | Normal collection; may file |
  | Attested pair, valid in shape, grader/tree mismatch, worker-written verdict, or unattested steps | Refused, no filing; escalates at merge |
  | Valid completion (all steps attested, no own verdict), sidecar missing, not yet attested | Parks with a heartbeat (external: only with a bound `expected_grader` naming this run — an empty or wrong-run grader escalates at merge and never parks); inside `max_run_secs` — completion presence precedes the freshness check, so a stale lock does not crash it; past the backstop or with an invalid `started_at` it escalates for triage (a cancelling/cancelled entry parks past the backstop without a heartbeat); never the crash/stuck route |
  | Completion present, valid in shape, carrying its own verdict or unattested steps, sidecar missing | Escalates at merge immediately, no filing |
  | Invalid completion (metered Muse tokens, tokens without a model, malformed), or malformed sidecar with a completion present | Crash path: stuck respawn/park within cap and budget |
  | Readable sidecar present but unattested (handover not `completed`), completion valid in shape | Parks with a heartbeat inside `max_run_secs` until the watcher attests the pair, whatever verdict or steps the completion carries (an invalid completion or malformed sidecar crashes first, row above); past the backstop or with an invalid `started_at` it escalates for triage (cancelling/cancelled parks without a heartbeat) |
  | Attested `completed` handover missing a half | Crash path, spawn cleared — producing the missing half afterwards does not re-collect that run |
  | Completion missing (sidecar presence is never read on this path) | Parks without a heartbeat while the lock is fresh and `started_at` is inside the backstop, or for a live unclaimed request; stale lock, past the backstop, or invalid `started_at` takes the crash/stuck route, with no cancelling park-past-backstop exception |
  | Claimed, no completion, stale lock or past backstop | Crash path: stuck respawn/park within cap and budget, escalating only when spent |
  | `failed` handover | Crash path, as above |
  | `revoked`, watcher-attested `completed` pair | Normal collection; may still file |
  | `revoked`, no completion sidecar | Parks without a heartbeat; a reclaim-revoked run's spawn clears and requeues after the attestation window (a cancel-revoked run still needs its terminal watcher update) |
  | `revoked`, unattested completion sidecar | Parks without a heartbeat, spawn kept; past the attestation window, escalates for triage — unless the completion is unreadable or invalid (crash path) or has vanished (parks) |
  | `collected` | Stays parked for collect, never revoked |

  In handover collect, only the heartbeat parks — no
  handover path in the spawn record, an unattested
  sidecar, a merge-parked valid completion awaiting its
  sidecar, a mixed-union identity collect cannot resolve
  whole, and a daily-SR-cap-stopped attested
  ready-to-file pair — heartbeat so reclaim does not
  clear the spawn while the run may still mutate the
  branch. The cap park heartbeats at any age for the
  next collect and never escalates on the park path,
  cancelling/cancelled included — unless settlement
  deferral takes it first: a live collect needing
  journal settlement (external tokens present, or a
  cancellation collection) with the settlement slot
  occupied defers without a heartbeat before the cap
  pre-check runs, as does a token-carrying collect with
  the observer absent or the tokens unpriceable (a
  token-less cancellation collection with the
  settlement slot free reaches the cap pre-check and
  heartbeats; with the slot occupied it defers). The other four
  heartbeat inside `max_run_secs`; past the backstop
  (or with an invalid/unknown `started_at`) they
  escalate for triage instead, except a
  cancelling/cancelled entry, which parks without a
  heartbeat and never escalates on this path. A
  cancelling entry first goes through cancellation
  handling before handover collect: an escalated phase
  routes escalated and never reaches the rows, other
  unresolved phases continue without a heartbeat
  (uncertain/NeedsReview past the bound, escalation
  possible), and a cancelling entry with no cancellation
  collection to make continues with no handling — but a
  phase resolving completed or failed falls through to
  handover collect still cancelling, so the
  routing-table rows are reached by such a run and its
  park past the backstop is heartbeat-less, like a
  cancelled entry's. The other handover-collect parks
  carry no heartbeat inside the backstop: a fresh
  missing completion, a live unclaimed request, a
  `revoked` or `collected` handover, an absent handover
  file, a settlement-deferred collected outcome, a
  broker-busy routing deferral (spawn standing, routing
  deferred), a cancelling entry diverted to
  cancellation handling, a cancelling entry with no
  cancellation collection to make (continues with no
  handling), and a cancellation handover
  whose identity no longer matches; a missing completion past the backstop
  routes crash/stuck rather than escalating for triage.
- An unknown or unterminated brief placeholder fails the
  render instead of spawning a worker with a half-filled
  brief.
- A heartbeat against a gone lock stops the worker instead
  of continuing on an assignment the daemon no longer holds.
- A verdict for a tree the review agent did not grade is
  never written; a missing verdict parks only a valid,
  fully attested-steps completion — Muse, or external
  with a bound `expected_grader` naming this run; an
  external empty or wrong-run grader escalates at merge
  and never parks, an own-verdict or unattested-steps
  completion escalates, an attested handover missing
  its sidecar crashes, and an invalid completion crashes
  before any of those — and a wrong one files a bogus
  SR.

## Review handovers

A review handover hands one contributor submission to the
watcher for review. The daemon writes
`<data-dir>/handover/review-<instance>-<handle>-<stamp-key>.json`
— one file per (record, stamp key) — when a non-terminal
contributor record on a package the acting user maintains has no
verdict for the current stamp key. Only OBS records dispatch: the
stamp key is re-derived from the snapshot's held inputs, and a
Gitea key needs trees the daemon does not hold.

The file carries the handle (`obs:<id>` or
`gitea:<owner>/<repo>#<number>`), the instance alias, the target
package, the stamp key, the expected grader
(`skill-incoming-review`), the daemon's config and queue paths
(absolute), the state, and the creation time. The field names in
`src/handover.rs` (`ReviewHandoverFile`) are the contract, and a
missing or mistyped field fails the reader fail-closed. `kind`
is `review`, which tells a review handover from an update
handover in the same directory.

The states and the claim are the update handover's: the daemon
writes `requested`, the watcher claims by renaming the file to
`<name>.claimed.json`, and transitions it to `completed` (the
verdict was staged) or `failed` (the review stopped terminally
without staging one) and nothing else. The daemon never collects
a review handover: the verdict arrives through `record-verdict`,
and the reviewer stage records it. A `failed` file re-dispatches
— the daemon removes it and writes a fresh `requested` file for
the same (record, stamp key) — so a failed review agent run never
blocks the review of that content. A `completed` file whose verdict
never landed on the record re-dispatches the same way — unless a
grade for the key is staged on the record, in memory or stored on
disk: the outcome landed, it is just not recorded yet, so the
record defers until the next cycle's verdict stage records it.
A `completed` file on a record still parked after classification —
escalated, with its escalation fingerprint matching the current
snapshot — never re-dispatches: the review already happened and its
outcome escalated to a human, so the file stays until the server
state changes and the park releases. A fresh snapshot that reports
a closed submission never dispatches either — discovery saw an open
request, but the request closed before the refresh, so the same
open-or-unknown server-status gate that governs classification
governs dispatch too, and no existing file is replaced for a closed
submission. And an existing file is trusted only when it belongs
to this review: kind, instance, handle, and expected grader must
all match, and the stamp key must be the current one — a foreign
file defers instead of being replaced, and the reap leaves a
foreign superseded file alone.

The watcher runs the incoming-review agent for the handle at the
content the stamp key pins. The agent re-derives the key from
fresh forge reads and stages its verdict with the expected grader,
verbatim, through the CLI:

`freshcrab --config <config_path> --queue <queue_path> --live record-verdict <instance> <handle> contributor PASS|FIXABLE|BLOCK skill-incoming-review --stamp-key <stamp_key> [--grade low|nit]`

The role is always `contributor`: the review is ternary
PASS/FIXABLE/BLOCK, never binary. A FIXABLE verdict carries its
grade (`low` or `nit`); a PASS or BLOCK carries none. The agent
never accepts, declines, or comments — the handover dispatches
the review only, and the daemon's later stages decide what the
verdict does. A verdict whose key moved refuses the recording,
so the agent re-reviews what changed instead of recording onto
new content.
