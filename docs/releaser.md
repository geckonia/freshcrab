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
- `dry-run`: a decision becomes a would-do line for the
  dry-run plan. Nothing is written, filed, accepted,
  declined, superseded, or rebuilt.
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
one path from a decision to an outcome refuses while
disabled, would-does in dry-run, and refuses live as not
proven.

## Audit

Every judged decision is an audit record: when it was
recorded, the mode it was judged under, the typed decision,
the gate verdicts it was judged with (pass, fail, or
not-proven per gate), and the outcome — a dry-run would-do
line or the refusal reason. There is no executed outcome to
record until live execution is proven. Records persist
append-only, one JSON object per line, fsynced on append;
reading the store back refuses whole on a malformed line or
a record whose outcome does not match its mode and
decision, so forged or partial history never reads as the
trail.

## Status and UI

`freshcrab status` carries a releaser section naming the
configured mode and what execution does under it, disabled
included. The API config view carries `releaser_mode`, and
the dashboard's Releaser tab renders the same mode and
execution wording. Both are config reads; neither contacts
a forge, and the tab offers no action the daemon would
refuse.

## Not proven

Execution against a forge and the gate checks a decision
needs before it may act do not exist yet. Each lands as its
own change with its own proof; until then the refusals
above are the behaviour, and the audit trail records them.
