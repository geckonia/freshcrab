# Releaser role

Freshcrab has three roles: the updater files updates, the
maintainer reviews them, and the releaser owns release
decisions — accept, decline, supersede, and rebuild.

The releaser is a scaffold. The role, its config, its typed
decisions, and its status section exist; execution does not.
No releaser decision reaches OBS or any other forge, and
nothing in this role writes live state.

## Mode

`releaser_mode` in the config selects how far the role may go:

- `disabled` (the default): every decision refuses.
- `dry-run`: a decision every gate passed becomes a
  would-do line for the dry-run plan. A failed or
  unproven gate refuses instead, fail first when both
  stand. Nothing is filed, accepted, declined,
  superseded, or rebuilt on a forge.
- `live`: refused at config load. Live execution is not
  proven, so a config asking for it fails instead of starting
  a daemon that claims a release authority it cannot
  exercise.

An absent `releaser_mode` key is `disabled`; a present
empty or unknown value refuses at load like any config typo.

A config reload may move the mode only toward `disabled`.
Enabling `dry-run` takes a restart, like enabling a review
stage.

## Decisions

Decisions are typed data (`src/releaser.rs`): accept a
request, decline a request with a required reason, supersede
a request with a newer one, or rebuild a package in a
project. Invalid data — an empty id, a decline without a
reason, a request superseding itself, control or format
characters (bidi overrides, zero-width) in any field, an
overlong id or reason — refuses under every mode.
Constructing or deserializing a decision or a mode
authorizes nothing: unknown decision fields refuse at
deserialization, config load still refuses `live`, and the
one path from a decision to an outcome judges the gate
verdicts with it: it refuses while disabled, would-does
in dry-run only when every gate passed, refuses a failed
or unproven gate, and refuses live as not proven. A
decision judged by no gate refuses as invalid data.

## Audit

`judge_and_record` is the one caller seam a decision
path records through: it judges a decision under its
gate verdicts and appends the audit record. Invalid
data records nothing, and a torn, malformed, forged, or
oversized trail refuses before anything is written. A
failure during or after the write itself — a partial
write, the file fsync, or the parent-directory fsync on
the first record — may leave the record standing in the
trail, whole or torn, with its durability unconfirmed;
a caller reads the trail back before retrying instead
of retrying blind and duplicating the record.
The store sits beside the queue store as
`releaser-audit.jsonl`, in the
`.dry-run` shadow fork when that namespace is selected.
No daemon decision source calls the seam yet, so no
history accumulates until one exists.

A record carries when it was recorded, the mode it was
judged under, the typed decision, the gate verdicts it was
judged with (pass, fail, or not-proven per gate, at least
one), and the outcome — a dry-run would-do line or the
refusal reason. There is no executed outcome to record
until live execution is proven. Records persist append-only,
one JSON object per line, fsynced on append with the parent
directory fsynced on the first record. Appending validates the
existing store first and refuses loud on a torn, malformed,
forged, or oversized trail, or a record older than the
trail's last; reading the store back refuses whole on the
same shapes, unknown fields included, so malformed or
outcome-inconsistent history never reads as the trail,
and no append reports
success into a store that cannot be read back. The
outcome check binds the gate verdicts: a would-do
claimed under a failed or unproven gate is forged
history and refuses. That check is consistency, not
authentication: a hand-written consistent record or
deleted lines are not detectable.

## Status and UI

`freshcrab status` carries a releaser section naming the
configured mode, what execution does under it, disabled
included, and the audit trail beside the queue store: how
many decisions it records and what the last one did, or the
trail named unreadable — which also degrades the status
verdict — never an empty trail where a torn one stands. The
API config view carries `releaser_mode`, and the published
state carries the audit trail as of the last publish: the
total count and the latest records — at most 50, within a
256 KiB serialized window, the latest record always whole —
or a fixed unreadable marker: the raw read error names the
store path and stays daemon-side, where status names it
locally. The dashboard's Releaser tab renders the same mode
and execution wording plus that decision list, newest first,
each record's decision, gate verdicts, and outcome escaped;
a trail the daemon did not serve, could not read, or has not
recorded into each read as what they are. These are config
and store reads; none contacts a forge, and the tab offers
no action the daemon would refuse.

## Not proven

Execution against a forge, the gate checks a decision
needs before it may act, and a daemon decision source
calling the recording seam do not exist yet. Each lands
as its own change with its own proof; until then the
refusals above are the behaviour, and no audit history accumulates.
