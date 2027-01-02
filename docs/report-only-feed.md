# Report-only feed

The default run (`report_only: true`, the default) prints one JSON
value on stdout: the report-only feed. A consumer — a heartbeat
waking an agent session on new candidates, a dashboard, a script —
reads the feed from stdout and needs no other state. This document
is the contract for that JSON: its fields, its versioning, what a
partial sweep looks like, and how to scope the run.

## Envelope

```json
{
  "schema_version": 1,
  "entries": [
    {
      "package": "foo",
      "factory_version": "1.9",
      "upstream_version": "2.0",
      "source": "repology",
      "status": "pending",
      "target": "factory",
      "kind": "routine"
    }
  ],
  "coverage": {
    "verdict": "partial",
    "checked": 2,
    "failed": ["baz"],
    "lost_sources": ["anitya"],
    "undetermined": ["bar", "baz"],
    "warnings": ["WARNING: source anitya lost for bar: 403"]
  },
  "save_failed": false,
  "review_classification": null,
  "paused": false,
  "notes": [
    {
      "package": "foo",
      "override_applied": "skip",
      "reason": "deliberately pinned upstream"
    }
  ]
}
```

| Field | Meaning |
| --- | --- |
| `schema_version` | The envelope version. Consumers check it and refuse a version they do not understand. |
| `entries` | The candidates this sweep found, in watcher order. Empty when nothing is behind. |
| `coverage` | What the sweep could and could not check (below). |
| `save_failed` | Whether the queue state file failed to save after the sweep. The entries are still the sweep's result; the failure is on stderr too. |
| `review_classification` | The review classification's health (`ruleset_path`, `error`, `at`), additive within schema version 1. A ruleset that failed to load at any review stage reads degraded here; `null` when the run classified nothing. |
| `paused` | Whether the kill switch paused the pipeline. A paused run prints the envelope with `paused: true` and empty entries (below). |
| `notes` | The override applications that suppressed an entry this sweep, in package order (below). Empty when no override applied. Additive within schema version 1. |

### Entries

An entry is a watcher entry — the candidate the watcher produced —
not the queue store's full record. The store record (`queue.json`)
holds the same entry plus `created_at` / `updated_at`, the full
status set (`pending`, `in_progress`, `done`, `blocked`,
`escalated`), `sr_id` once filed, and `cves` on security entries.

| Field | Meaning |
| --- | --- |
| `package` | The Factory package name. |
| `factory_version` | The version in Factory. |
| `upstream_version` | The newest upstream version the collector confirmed. |
| `source` | The collector that confirmed the upstream version (`repology`, `anitya`, `pypi`, …). |
| `status` | `pending` on a fresh candidate. |
| `target` | The distribution (`factory` or `leap-<version>`; see `docs/leap-and-cve.md`). |
| `kind` | `routine` (version bump), `security` (CVE-driven), or `hotfix` (fix work for a FIXABLE review record). |

### Coverage

`coverage` is how "no candidates" and "could not check" stay
distinguishable in the output. A run with no candidates reads
`verdict: "complete"` with empty `entries`; a run where a
collector failed reads `verdict: "partial"` with the lost sources
and the undetermined packages named. A failed read is never
treated as empty — the verdict is part of the feed, not a log
line (the same signal is also on stderr).

| Field | Meaning |
| --- | --- |
| `verdict` | `complete` when every source answered for every package; `partial` when a source was lost, a package was determined by no source, or the sweep was paused before anything was checked (zero checked, no lost or undetermined sources). |
| `checked` | How many packages the sweep checked. |
| `failed` | Packages the sweep errored on before probing any source — a spec read that failed outright. A package here was not checked at all. A queue write failure is not per-package: it rides the envelope's separate `save_failed` flag. |
| `lost_sources` | Collectors that failed for at least one package (`repology`, `anitya`, `pypi`, …). One lost source does not fail the whole sweep: the other collectors still answer. |
| `undetermined` | Packages no source determined — a collector error on the package, or every source for it lost. A package here may still be behind; the sweep could not say. |
| `warnings` | One collapsed line per warning class, with a count and examples: one per lost source (up to five packages named, then a count), e.g. `WARNING: source anitya lost for bar: 403`; one for upstream confirmation failures, e.g. `WARNING: upstream confirm failed for bar: 403`; one for failed git-maintainership reads, naming the project count and examples. The full per-package detail is on stderr. |

Not-probed is neither `failed` nor `undetermined`: a package
whose spec carries no version is skipped, not failed, and is not
counted in `checked`.

A source lost deliberately — a collector the operator disabled —
reads `complete` with a warning naming the skip, not `partial`:
the sweep checked everything it was asked to check.

### Notes

`notes` is how a per-package override (`package_overrides:` in
`config.yaml`) shows up in the feed instead of silently dropping a
package: every override application that suppressed an entry is one
note, with the package, the override that applied, and the reason.

| Field | Meaning |
| --- | --- |
| `package` | The Factory package name. |
| `override_applied` | Which override applied: `skip`, `pin`, `track`, or `lockstep`. |
| `reason` | Why no entry was produced. For `skip` it is the configured reason verbatim; for `pin` it names the pin and the candidate (`pinned at 4.7.1; candidate 5.0 not queued`); for `track` it names the rule and the rejected candidate or the unverifiable stream; for `lockstep` it names the partner with no surviving entry in this sweep. |

A skipped package is never probed, so it counts in neither
`coverage.checked` nor `coverage.undetermined` — its note is the only
trace of it in the sweep. A pinned or tracked package is probed and
counts as checked; only the entry is suppressed. Notes are additive
within schema version 1: a consumer that does not know them ignores
the field, and the schema version does not move for them.

### Exit codes

The run exits 0 on a partial sweep: the feed names the partial
state, and a collector 403 is common enough that failing the run
would break every cron that reads the feed. A run that could not
check at all — the OBS read failed, the scope lookup failed, the
config failed to load — exits 1 and prints nothing valid on
stdout. Consumers distinguish the two the same way: a partial
sweep is exit 0 with `verdict: "partial"`; a failed run is exit 1.

A save failure is not a failed run: the envelope is printed
before any final save, so a run with a mid-run save failure
still prints a valid envelope with `save_failed: true`. A
scoped pass exits 1 — it takes no final save, so the failure
stands. An unscoped pass whose final save succeeds exits 0:
the final save persisted the mutations, so the `save_failed:
true` in the printed envelope is stale by the time the run
exits. An unscoped pass whose final save also fails exits 1,
with the envelope already printed.

### Paused

When the kill switch is on, the run prints the envelope with
`paused: true`, empty `entries`, and `coverage` partial with
`checked: 0` — nothing was checked, so the verdict never reads
as a checked-empty complete sweep. The human message
goes to stderr.

## Scoping

The new flags (`--packages-file` and `--maintainer`) scope the
one-shot watcher run only. They are refused on `daemon`,
`decide`, `status`, `clear-backoff`, `record-verdict`,
`heartbeat`, and `hygiene` — `--packages` is the exception on
`status`, where the view scopes with it. The
`--review-decide` one-shot path is the exception: it records a
human decision on a review item and ignores the scope flags
entirely, like it ignores `--packages` — the flags scope the
watcher run, and a decision is not a watcher run. A scoped pass
takes no final save and records no last-cycle dispatch — it is a
read of the feed, not a pipeline step. A scoped report-only pass
returns the envelope right after the watcher sweep: it does not
run the review discovery, signal-refresh, or classify stages over
every maintained submission. The unscoped pass and the daemon run
the full review pipeline before their feed return. Dedup still
applies to the sweep: when the devel-packages index cannot be read
because no Gitea credential may be presented to it (none
configured, or the configured token belongs to another host), the
candidate is skipped (fail-closed) instead of queueing as an
unchecked false update.

### `--packages <name>`

Repeatable; one package per use. The scope is the named
packages, watched-filtered as usual (exclusions still apply).

### `--packages-file <path>`

One package per line. `#` starts a comment (the rest of the
line is ignored) and blank lines are skipped. Duplicates are
dropped, first-seen order kept. The file unions with
`--packages`: the scope is both lists together. The path must
name a regular file: a symlink, FIFO, directory or device
refuses instead of being followed or blocking the read. An
unreadable file fails the run loudly, naming the path and the
error; a line that is not a bare package name fails loudly,
naming the file and the line number. An empty file is an empty
scope: the feed
reads `checked: 0` with `verdict: "complete"`.

```sh
freshcrab --packages-file ./my-packages.txt
```

### `--maintainer <login>`

The scope is the packages `login` maintains: the OBS
membership search for role `maintainer` (group-held roles
count) unioned with the git `_maintainership.json` leg (see
below), intersected with the Factory package list — a maintained
package outside Factory would 404 its spec read and land in
coverage `failed`, so the intersection keeps the coverage
honest. A failed OBS lookup or Factory list fails the run
loudly, never silently scoping the feed to nothing or to
everything; the login is never written into the error. A failed
git read does not fail the run: it is recorded as a partial
failure (one stderr line, and the coverage degrades to
`partial` with the git-maintainership source lost) while the
OBS packages still resolve. The git leg reads through the same
named Gitea instance as the poll (`maintenance_gitea_host`):
the named pool host when set, else the one buildable
instance — the CLI and the daemon never read through
different instances. A maintainer with no maintained
packages in Factory is a genuine empty scope. Packages whose
meta read 404s are skipped, one stderr line each — a vanished
package is visible, never silently missing from the scope.

`--maintainer` conflicts with `--packages` and
`--packages-file`: the maintainer scope is the whole scope, not
an addition to another one.

```sh
freshcrab --maintainer alice
```

### `_maintainership.json`

The maintainer scope reads the git `_maintainership.json`
index as a second leg, alongside the OBS membership search:
for each scmsync devel project in the Factory devel mapping,
the project's file is read once per pass, and the packages
listing `login` — persons, and members of listed `@`-groups —
join the scope. The file's project scope does not bring
packages in: like the OBS leg, this leg is package-direct. A
project with no file contributes nothing and is not a failure;
a failed read records a partial failure (see `--maintainer`
above). The index is also consulted by the autoforward gate,
per package, at filing time: it decides whether a filed update
may be forwarded to the devel project. The two are different
reads for different moments: the feed scope asks OBS and git
who maintains a package; the filing gate asks the index
whether the package may be forwarded.

## Versioning

`schema_version` is the envelope version. Additive fields may
appear within a version; consumers must ignore unknown fields.
A breaking change bumps `schema_version`, and consumers must
check it and refuse a version they do not understand.

Consumers read `entries` out of the envelope; there is no bare
entries array.
