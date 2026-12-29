# Releaser role

Freshcrab has three roles: the updater files updates, the
maintainer reviews them, and the releaser owns release
decisions — accept, decline, supersede, and rebuild.

The initial version is an operator decision producer:
`freshcrab releaser <decision>` judges one typed decision
through its required gates, acts under the configured
mode, and records the outcome in the audit trail. There
is no autonomous daemon decision source yet.

## Mode

`releaser_mode` in the config selects how far the role may go:

- `disabled` (the default): every decision refuses, with
  no forge contact.
- `dry-run`: a decision every required gate passed becomes a
  would-do line. A failed, unproven, or missing required
  gate refuses instead, fail first when several stand.
  Nothing is accepted, declined, superseded, or rebuilt on
  a forge.
- `live`: a gate-passing accept, decline, supersede, or
  rebuild executes through the geectl typed surface.
  Accept never forces past open reviews.

An absent `releaser_mode` key is `disabled`; a present
empty or unknown value refuses at load like any config typo.

A config reload may move the mode only toward `disabled`.
Enabling a less-safe mode takes a restart, like enabling a
review stage.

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
```

Each kind requires exactly its own fields; a missing or
foreign field is a usage error and records nothing. The
command prints the audit record as JSON and exits 0 for an
executed or would-do outcome, 1 for a recorded refusal,
2 for usage.

## Gates

Every decision carries required gates, all passing, before
it may would-do or execute:

- accept: `request-state` (new or review) plus the
  merged-repo inventory — `installcheck`, `build-cycles`,
  `duplicated-binaries`, `downgrade-guard` — judged from
  the request's single submit action: the candidate build
  in its source project against the target project it
  lands in, with the config `build_cycle_allowlist` and
  `downgrade_overrides` as the operator policy. A request
  shape the gates cannot judge (several actions, a
  non-submit action, no target, a non-Factory target, an
  unpinned or moved source revision, updatelink or
  makeoriginolder, cleanup of a non-home source) or an
  unreadable evidence read judges not-proven and refuses
  fail-closed.
- decline: `request-state` (new or review).
- supersede: `request-state` (new, review, or declined)
  and `superseding-request-state` (new, review, or
  accepted — the replacement exists and is not settled
  against it).
- rebuild: `rebuild-target` (the project/package cell has
  a known build status in the named repository/arch).

An unreadable request or cell judges not-proven; a settled
one fails. A missing required verdict refuses as not
proven, never as judged. Accept never forces past open
reviews.

## Decisions

Decisions are typed data (`src/releaser.rs`): accept a
request, decline a request with a required reason,
supersede a request with a newer one, or rebuild a package
in a named project/repository/arch cell. Invalid data — an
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
dashboard's Releaser tab renders the same mode and
execution wording plus that decision list, newest first.
These are config and store reads; the tab offers no action.

## Not wired yet

An autonomous daemon decision source is not wired yet.
Accept gates judge openSUSE:Factory targets; another
target refuses not-proven.
