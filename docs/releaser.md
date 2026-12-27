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

## Status

`freshcrab status` carries a releaser section naming the
configured mode and what execution does under it, disabled
included. The section is a config read; it never contacts a
forge.

## Not proven

Execution against a forge, the gate checks a decision needs
before it may act, decision persistence and audit, and a UI
surface do not exist yet. Each lands as its own change with
its own proof; until then the refusals above are the
behaviour.
