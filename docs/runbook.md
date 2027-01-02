# Runbook

## Read updater and devel outcomes

Open `/activity?range=30` on `freshcrab-ui` or query the daemon's
`/api/activity?from=2026-12-01&to=2026-12-07` for inclusive UTC dates.
The UI requests the same report with `/api/state?include=activity&range=30`;
ordinary state responses omit history.

Expand **Daily Counts** and select a date to inspect
the runs started and direct OBS devel submissions filed that day. `page=2`
selects the next 50 historical rows. Pass `sample=<cohort_sample>` from
the first JSON response with the same dates to limit each cohort to its
original prefix count. HTML links do this automatically. This excludes later
appends, but does not freeze identities: pruning, corrected dates or reordered
records can change page membership. Outcomes can also change.
`per_day[].cohort_coverage` distinguishes uncovered, partial and full UTC
days. Partial days include all recorded evidence, including today so far.

`updater.ready_pct` divides ready-to-file runs by ready plus failed runs.
Inline results use the dispatch start time and a generated ID. A parked
worker uses its spawn ID instead. A crash before the inline worker returns
leaves no result. External workers can supply `claim --run <id>` (up to 300
characters). An unnamed claim or working event gets a generated ID. Naming
that work later replaces the ID without starting a second attempt. Activity
HTML and JSON show longer historical IDs as a prefix and the SHA-256 digest
of the full UTF-8 ID (unpadded base64url). Repeat claims keep the original UTC
start. Use a new ID for a retry. A blocked or escalated
claim counts as failed, as do inline authentication failures and stuck attempts.
Held work can be ready without a filing. Pending,
cancelled (including skipped or reclaimed runs) and unknown runs do not
enter the rate. `outgoing_devel.accepted_pct` divides accepted submissions by
accepted plus declined: one of each and one open is 50%, not 33%. Open,
superseded, revoked and unknown submissions do not enter the rate. An empty
denominator displays as unavailable (`null`). Reviewer decisions are separate.

`coverage_start` (Unix seconds) is bounded by the 90-day UTC lookback.
Future timestamps survive clock rollback but stay hidden until the sample catches up.
Old queue journals cannot identify every run or distinguish maintenance
filings from direct submissions. Verified starts with missing results count
as unknown. When a legacy claim's start cannot be verified, the lock day
shows `unknown_run_start` and cannot have full coverage. The marker is not
an attempt count: there is no reliable start date for the denominator.
Work without a durable ID and timestamp,
maintenance requests and forwards are outside the devel figures. Live pipeline
cycles (including report-only, excluding dry runs) check at most 16
unresolved submissions, so results can lag. A missing
or unreadable request is unknown and retried. Later decisions change the
original filing day, even after the package row has been replaced.
Each submission pins a fingerprint of its OBS API endpoint. Host case,
default ports and trailing slashes are normalized. Scheme, nondefault port
and path remain significant; HTTP and HTTPS are distinct. Older fingerprints
cannot be reconstructed from their hashes. Reassigning an
alias cannot transfer decisions between servers. Unresolved legacy filings
without a fingerprint stay unknown from load, even in dry runs. Match the
history row's Server value to `cohort_rows[].server_id` in JSON to distinguish
identical request numbers on different servers. Missing server identity is
shown as “Server unknown” (`null`). In the API, `instance: ""` means
“Unlabeled instance” in the history list, distinct from the alias `default`.

Before downgrading, stop all writers and back up the queue. A version
predating outcome history can discard it on its next save. Upgrading again
cannot reconstruct lost rows or guarantee coverage across the downgrade.

## Run the container

Every release publishes the image to `ghcr.io/geckonia/freshcrab`,
tagged with the release version. Pull the image for the release you
want to run, substituting `X.Y.Z` with that version — the
[latest release](https://github.com/geckonia/freshcrab/releases) —
the tag is a placeholder here, never a pinned copy that can lag a
release:

```sh
podman pull ghcr.io/geckonia/freshcrab:vX.Y.Z
```

If the pull reports the image as not found or unauthorized, log in
first — `podman login ghcr.io` with a personal access token carrying
`read:packages` — then pull again. Main pushes build the image only
when an image input changed and never publish it, so there is no
`:main` tag.

Run the daemon from the image. The entrypoint is `freshcrab` with a
default `--config /app/config.yaml`; mount your config over it, mount
a writable directory for the queue state, and pass the credentials as
environment variables (names only — values never go in a file the
image reads):

```sh
export GEECTL_OBS_USERNAME=<username>
export GEECTL_OBS_SSH_KEY=/path/to/obs-key   # private key file, mode 0600
export GITHUB_TOKEN=<token>
mkdir -p state
podman run --rm \
  -e GEECTL_OBS_USERNAME -e GITHUB_TOKEN \
  -v "$GEECTL_OBS_SSH_KEY:/run/secrets/obs-key:ro,z" \
  -e GEECTL_OBS_SSH_KEY=/run/secrets/obs-key \
  -v "$PWD/config.yaml:/app/config.yaml:ro,z" \
  -v "$PWD/review_ruleset.json:/app/review_ruleset.json:ro,z" \
  -v "$PWD/state:/app/state:z" \
  --network host \
  ghcr.io/geckonia/freshcrab:vX.Y.Z \
  --live --testing --config /app/config.yaml --queue /app/state/queue.json daemon
```

A missing queue file starts as an empty queue; the daemon keeps
the state in it (copy an existing `queue.json` in to resume one).
Make the state directory first — the daemon writes the queue and
its lock file there. The `:z` on the mounts relabels them for the
container; on an SELinux-enforcing host the container cannot read
them without it. The review ruleset ships in the repo but not in the
image, so mount it too — without it review-queue classification
fails (the cycle still runs, but nothing classifies). `--live` turns live
mode on and `--testing` holds every filing for human review, so the
run does the real work and files nothing. `--network host` shares the
host's loopback with the container, which is what makes the
loopback-bound daemon API reachable (see the web UI below). The image
alone does not choose the network: without `--network host` the
API stays on the container's own loopback. A live
run needs a finite
observer budget (`token_cap` and/or `money_cap_micros` in the
`observer:` section of the config) or the daemon refuses to start;
see Run the daemon. The example passes the minimal set; the full
credential set is in Credentials below (`GITLAB_TOKEN`, the
Gitea token, the
Bugzilla/Redmine/Jira source keys, the webhook URLs, per-host
`GITHUB_TOKEN_<HOST>` / `GITLAB_TOKEN_<HOST>`, the
`GEECTL_OBS_*_<ALIAS>` per-instance variables, the provider key) —
pass each name the deployment uses with its own `-e`.
The agent runtime is deployment configuration and is not shipped in
this image; an opencode deployment points `agent: container_image`
at its own externally supplied agent image.

Build the image and run the watcher in report-only mode (it prints the
queue as JSON and files nothing):

```sh
podman build -t freshcrab -f Dockerfile .
podman run --rm -v "$PWD/config.yaml:/app/config.yaml:ro" freshcrab
```

The dashboard is a separate process, `freshcrab-ui`, in the same
image. The daemon serves JSON only on `api_bind:api_port`
(default `127.0.0.1:8081`; `api_port: 0` is headless); the UI
renders HTML from `GET /api/state` and proxies `/api/*` to the
daemon. Both bind loopback by default, so a published port
cannot reach either: the forward lands on the container's own
address, where nothing listens. Run both containers on the host
network instead, and the dashboard is at `http://127.0.0.1:8080`
on the host, host-local only. On loopback the UI container needs
no secrets, no config, and no volumes — forge credentials stay in
the daemon container alone:

```sh
podman run --rm --network host -v "$PWD/config.yaml:/app/config.yaml:ro" freshcrab
podman run --rm --network host --entrypoint freshcrab-ui freshcrab \
  --bind 127.0.0.1 --port 8080 --daemon-url http://127.0.0.1:8081
```

On a bridge network instead, set `api_bind: 0.0.0.0` in the
daemon config, run the UI with `--bind 0.0.0.0` and a
`--daemon-url` naming the daemon container, publish only
the dashboard port (`-p 127.0.0.1:8080:8080`), and set the
same `FRESHCRAB_API_TOKEN` in both processes: daemon reads
and mutations from a non-loopback peer require that token,
so a bridge neighbour cannot read the queue directly. A
non-loopback dashboard bind requires a UI password and
refuses to start without one: generate an argon2id hash with
`printf %s "$PASSWORD" | freshcrab-ui --hash-password`
(pipe the password in, never pass it on a command line) and
set `FRESHCRAB_UI_PASSWORD_HASH` (or
`FRESHCRAB_UI_PASSWORD_HASH_FILE`, a file whose trimmed
contents are the hash) in the UI environment;
`FRESHCRAB_UI_USER` overrides the default username
`freshcrab`. A loopback caller needs no password even when
one is configured: a loopback peer, or an operator-listed
loopback-publish source peer (`FRESHCRAB_UI_LOOPBACK_PEERS`,
comma-separated IP literals — the bridge hairpin address a
host-loopback published port arrives from), with a local
`Host` and no forwarded or unknown headers: attestation
fails closed on any header outside the known-safe
browser/protocol set, so a proxy identity header nobody
has named voids like a listed one (a client sending a
custom header faces the password instead). Forwarded
headers never create the bypass; a reverse proxy that
sets them (or a public `Host`) faces the password. Loopback mutations still require the CSRF token
the page carries. Every other peer signs in at `/login` (form, or the
browser Basic prompt via `/login/basic`, exchanged by POST)
for a session cookie (HttpOnly, SameSite=Strict, 12 hours;
`Secure` when the request carries `X-Forwarded-Proto:
https`); per-request Basic also works for scripts. The
browser `Origin` scheme is pinned to that header's first
value — absent pins plain `http`, the direct listener's
scheme, and a malformed value refuses every non-null `Origin` — so
the other scheme for the same authority (a plain-HTTP page
on the dashboard host riding a TLS deployment, or an
`https` claim no proxy attested) refuses at the parser on
every route; headerless clients carry no `Origin` to pin. On
guarded routes a live session takes precedence over any
`Authorization` header riding along (cached browser
Basic may be stale): the header is ignored while the
session lives and the session CSRF rules still decide
mutations. The sign-in POSTs are the exception: they
verify the credential they present (form password or
Basic exchange) even beside a live session, rotating
it. The sign-in form itself expires after 30 minutes (a
UI restart invalidates it too); submitting a stale form
says the form has expired,
with a fresh form to retry from, rather than reporting
invalid credentials. Login failures are rate-limited per
peer (5 in 15 minutes, locking 1 minute and doubling to
an hour) and globally (100 in 15 minutes, locking
5 minutes and doubling to an hour), checked before the
password: while a bucket is locked even a correct
sign-in answers `429` with `Retry-After`, so a
distributed guessing burst can lock correct sign-ins out
from every peer until the global lock expires — live
sessions keep working, and a successful sign-in clears
only that peer's bucket, never the global one. Credential
failures, lockouts, login successes and logouts audit-log
the peer and outcome, never the username or password;
audit lines an unauthenticated caller can trigger are
rate-bounded (60 a minute, then a suppressed count). With a
password configured a loopback caller (loopback or
attested loopback-publish peer, local `Host`, no forwarded
headers) needs no sign-in; every other peer signs in, so a
same-host reverse proxy — forwarded headers, public Host —
cannot bypass it. A headerless same-host proxy connecting
from literal loopback is indistinguishable from a local
client and attests: it must set forwarded headers, or not
connect via `127.0.0.1`/`::1` at all. Empty
`FRESHCRAB_UI_LOOPBACK_PEERS=` disables only the listed
and discovered peers; literal loopback still attests, so
disabling attestation also means binding the UI away from
loopback peers. Terminate TLS in that
proxy and have it set (overwrite) `X-Forwarded-Proto: https`,
or the password and session cookie cross the network in
clear and browser `Origin`s refuse against the plain-`http`
pin.
On loopback with no password configured there is no
sign-in and the loopback-peer rules apply as before, and
every route additionally requires a local `Host`
(`localhost`, a loopback address): a same-host reverse
proxy forwarding a public client — headerless requests
included — is refused at the UI edge instead of arriving
as a trusted loopback peer. A public-Host proxy deployment
needs the password.
Through a public-Host reverse proxy (loopback peer, public
`Host`) the browser shape still cannot use scope,
update-check or worker controls, signed in or not: those
keep the local-Host origin rules, so use the loopback
dashboard directly for them. A deep link followed from
another site into the dashboard through that proxy is
refused at the request parser — its `Origin` /
`Sec-Fetch-Site` names the other site — while typed or
bookmarked navigation and same-origin links pass to the
sign-in guard.

On a bridge neither mutation hop sees loopback (the browser
arrives via the bridge gateway, the UI via its container
address), so mutations there also need the daemon bearer
token: set `FRESHCRAB_API_TOKEN` (32-512 ASCII printable
characters, no whitespace) or `FRESHCRAB_API_TOKEN_FILE` (a
file whose trimmed contents are the token) in BOTH the
daemon and the UI environment. The UI holds it server-side
and forwards it only on authorized priority/decide/
review-decide mutations and loopback-only attestation; it is never sent to the browser,
and a browser-presented bearer token is refused on
guarded routes (ignored only beside a live session or the loopback caller
there, which already authorizes the request), and
never forwarded. A token
set in the UI but not the daemon (or an older daemon
that does not advertise token validation)
fails mutations closed at the UI edge. Without a token that
deployment's mutations answer 403 unless the daemon sees
the UI as a loopback peer. `POST /api/update-check`,
worker-control cancel/retry, scope, and the releaser role
switch (`POST /api/roles/releaser-mode`) stay loopback-
caller-only, signed in or not: the UI attests its validated
loopback caller to the daemon with the server-side token
plus the route protocol header. Daemon down, the UI
serves its last snapshot under a stale banner (or a 503
unreachable page when it never fetched one) and proxied
`/api/*` answers 503 JSON. `ui_bind`/`ui_port` in an
existing daemon config are accepted and ignored for one
release, with one startup warning naming them — remove
them; the dashboard bind is the UI's `--bind`/`--port` now.
A bind failure on `api_port` is fatal to the daemon when
the API is enabled.

The dashboard is a read-first view of the queue
(docs/architecture.md); the writes it offers are the priority
override, [updater scope](#change-updater-scope), the releaser
mode switch on the Roles tab, and human decisions (`POST /api/decide` and `POST
/api/review-decide`, the same decisions as the `freshcrab decide`
CLI), authorized by a loopback caller without a password, or
by dashboard sign-in from any other peer when a password
is configured (the daemon token itself stays server-side);
updater scope and the role switch stay loopback-only,
attested to the daemon by the UI on bridge deployments. The
item page carries the priority form for updater entries and
review records alike, posting to `POST /api/priority` with
the session or loopback CSRF header (Basic needs none) like the decision forms. In dry-run
the decisions record into the shadow preview with `-shadow`
labels; a mode/namespace mismatch answers 409 and records
nothing. Escalated items carry an interactive-review form
on their item page — the escalation reason and time, the
handoff options (or a free-text answer) for updater
entries, approve/decline/dismiss for review records —
recording through the same endpoints; non-escalated items
expose no decision actions. The form binds by fingerprint
hash, so a stale page refuses as a stale question instead of
deciding a re-escalated question. In dry-run the form records
the simulated outcome in the shadow preview. From the CLI,
`freshcrab decide --instance <instance>` names the entry when
a package exists on several instances (`--instance ''` is
the default instance); without it an ambiguous package
refuses.

Open **Package Spend** at `/budget` and select **Today** or **This Month**.
Choose a package to see its steps, models and backends, or follow the
spend link from an updater item. For example, to inspect `gcc`:

```sh
curl -s 'http://127.0.0.1:8080/api/budget?package=gcc' |
  jq '{month, total: .package_totals.month, rows: .attribution_month, coverage: .package_coverage.month}'
```

Totals sum recorded metered costs in millionths of a US dollar. Exact
names combine all instances and runs. The month includes today; never
add the periods. Missing attribution is unavailable, not zero. Check
`package_coverage.today` and `.month` for overflow and counts.
If `status` is `overflow`, some matching packages lack exact totals.
Exact totals come first, followed by `overflow_packages` and then
`unknown_packages`, each sorted by name and limited to this page.
All names link to their usage, including those without an exact total.
Paged detail flags rows with clamped counters or pricing inputs as
`overflow: true`; unpaged arrays retain their original fields.
Older rows lack an overflow marker. A maximum counter or an input plus
cache sum beyond that limit could reflect clamping or independently
priced reports. These rows show `overflow_unknown: true` in paged detail
and have no package total. Coverage reports `unknown` unless a confirmed
overflow takes precedence. Check `has_overflow` and `has_unknown` for
both conditions across all matching packages, even when the affected
names are on later pages. A package with both conditions appears once
under overflow, with both flags set. In `freshcrab status --json`, row
`overflow` is `false` for exact values (including verifiable older rows),
`true` for confirmed overflow, and absent when accuracy is unknown.
If a merged row contains both confirmed overflow and unverifiable
legacy usage, CLI JSON and paged detail report both `overflow: true`
and `overflow_unknown: true`.

Pricing combines input and cache tokens and subtracts any applicable
estimate before narrowing to the ledger’s token counter. A combined
count above that counter’s range can still have an exact cost.
If a metered cost exceeds the ledger’s integer range, the package row
records a clamped cost and an overflow marker. An unrepresentable
ledger charge still returns an error and adds no spend. If only the
full metered cost overflows, the observer records the representable
overshoot normally. An unpriced model still fails without recording a row.

Plain `GET /api/budget` returns the complete `attribution_today` and
`attribution_month` arrays in snapshot order. `package_totals` shows
the first 25 packages per period, highest cost first. Use `?page=1`,
`?page=2`, etc. to page both the usage rows and package totals independently
in groups of 25. `?package=gcc` also opts into paged rows, filtered by
exact name; every valid detail page repeats the full filtered total.
Pages beyond the last row return no rows or totals. `rows_paged` in each
period’s coverage indicates whether the usage rows are paged.

Reservations are separate. Ledger
spend includes estimates and overshoot, so subtracting metered costs
cannot recover unattributed estimates.
For a held Factory submission, open the package and check **Spec and
changelog** against the devel revision and gated tree. For example:

```sh
curl -s 'http://127.0.0.1:8080/api/item?kind=updater&package=foo&instance=obs' |
  jq '.comparison'
```

Use your configured public OBS alias. The worker pins the devel listing
at validation, checks the gate's branch file hashes, and reads only
anonymous `api.opensuse.org` source bytes at those revisions for display.
The dashboard never refreshes from a moving head. `available` shows
zero-context unified hunks (renames as removal plus addition); check
`truncated` before relying on the last hunk. The limits are 32 reads,
256 KiB combined, 2,000 lines per side and 64 KiB of patch. Non-UTF-8,
unverified, private, missing or stale evidence is `unavailable`, not a
clean comparison. Generated `_service:` specs and changelogs are outside
the gate tree and make the comparison unavailable. The adjacent
`<queue>.comparisons` cache drops superseded filings on save and holds up to
16 comparisons and 1 MiB. During publication, `<queue>.comparisons.pending`
holds at most two generations with the same limits per generation. The queue
digest selects the published generation. The next save recovers only records
matching the current filing and digest. Eviction or loss does not affect filing.
The comparison is informational and does not replace the gate.

Open `/item?kind=updater&package=foo` and check **OCR Findings** before
acting on a review. Add `&instance=default` if the package is ambiguous.
The same snapshot data is available as `ocr` alongside `item`:

```sh
curl -sS 'http://127.0.0.1:8080/api/item?kind=updater&package=foo' | jq .ocr
```

For example, **GO · proven · outstanding nits** on `foo.spec` line 42 means the
fix loop still has work, and **GO · attested · daemon grader required** means
only a grader-reported verdict is recorded. **BLOCK** is a NO-GO. Compare
the reviewed tree
with the pending filing: mismatched findings describe another tree.
**Unproved · recorded GO** means the stored GO does not establish a
current review for this filing. Even a matching stored review
does not authorize filing: the dashboard never rechecks the live tree.
A bound GO is labelled with its provenance (`GO · proven` for a
daemon-grader verdict, `GO · attested · daemon grader required` for a
grader-reported one); held filings in `status` read
`GREEN/attested` the same way. `attested` means the executor or
grader reported the evidence and the daemon recorded it without
independently verifying it; only evidence the daemon verified
itself reads `proven`. A filing whose stamp or verdict carries no
provenance (a legacy store record) drops stale instead of filing.
Line numbers refer to source files, not diff offsets.

The dashboard shows up to 50 findings and 1,024 bytes of evidence per
finding, marking truncation. Both views, including the raw record, show
evidence only for routine filings with a matching review and stored build
and review proof. CVEs and disclosure markers suppress evidence. Refreshing
into or out of a security, hotfix or CVE update clears the previous verdict.
Escalation notifications omit NO-GO findings. A blocked completion without
a filing keeps only a display summary when the verdict matches the valid
completion tree. This replaces any prior verdict without stamping the tree.
The latest BLOCK can therefore differ from the stored stamp.
The next spawn or gate reset clears the summary.
After a routine run crashes, its agent-log pointer can still appear beside
an older verdict if the run ID and configured work directory match it.
Older records may have no summary.

In **In progress**, `1 failed` means one target has
already failed. Open the item to check the branch, source MD5, sample
time and repository/architecture rows before retrying. For example:

```sh
curl -s 'http://127.0.0.1:8080/api/item?kind=updater&package=foo&instance=default' |
  jq '{summary: .obs_build, build: .item.obs_build}'
```

These are display observations, not submission gates. The live daemon
samples up to four active branch builds per cycle (at most once a minute
per build, four minutes after an error). A worker must supply the
revision in `obs-build.json`; older workers, local builds and unlinked
revisions show unknown. A matrix alone cannot identify the built source:
the daemon checks up to four target jobs per build. Running and pending
counts reflect `_jobstatus` and `_status` branch activity, **not** revision proof
(`unbound_progress` in JSON). A worker's `revision_bound` is an assertion.
Only `daemon_verified` indicates the daemon matched the job history
and source MD5, expanded at the pinned revision for linked packages.
`broken` and `unresolvable` without a revision binding retain their
labels but count as unknown. Targets missing from a partial response retain
their last state and time, marked stale. A verified failure still counts
until a newer bound result for that repository, architecture and flavor
resolves it or the run or revision changes. Other stale targets count as unknown.
Dirty, disabled and missing package states do
not count as successes. Counts cover reported targets; only 32 rows
are shown. An incomplete read or a sample over five minutes old is
stale at request time. Without observations, `/api/item` and each
`/api/queue` row return `obs_build: null`. Both APIs preserve the queue
publication time in `snapshot_at`; OBS `age_secs` is `served_at` minus
`observed_at` (minimum zero), even when the same snapshot is served again.
Use the top-level `/api/item` `obs_build` for freshness and run/target
identity. `item` is the redacted queue record: its optional `obs_build` holds
the retained rows and is omitted when absent. Check the
displayed revision before attributing retained counts to a new commit.
The last observation survives completion until
the next run. Only the public openSUSE OBS has a dashboard link.

The default config scope is everything the acting user is involved
in: packages they maintain on OBS (direct or through a group), the
incoming/review/declined queues (polled before update discovery),
queued work, and the configured forge lists, except the exclusions.
An empty `packages` list is never all of Factory. To watch all
of Factory instead, set `watch_all_packages: true` explicitly — a full run then
takes a while (one Repology/Anitya/Distrowatch query per package,
plus a PyPI, npm or crates.io query where the spec names one, at the
collectors' rate limits). For a quick smoke test, pass a package
list:

```sh
podman run --rm -v "$PWD/config.yaml:/app/config.yaml:ro" freshcrab --packages foo --packages bar
```

Anitya can carry several projects with one name: the upstream
project plus same-named packages bound to a language registry
or another ecosystem, told apart by the project's backend,
ecosystem, and homepage. When an upstream-tracked duplicate
exists and every duplicate is classified, the upstream
duplicates decide the Anitya candidate and the
ecosystem-bound duplicates are set aside. A duplicate that
cannot be classified is never set aside and blocks the
set-aside: every duplicate must then agree. Disagreeing
deciding duplicates read as a lost Anitya source for the
package, so coverage reads Partial rather than guessing
between them.

The container never executes package code locally: it ships no
sandbox tooling (`bubblewrap`, `rpm-build`) on purpose, because a
container refuses the mounts a bwrap sandbox needs (`/proc` and
`/dev/pts`). `rpmspec` and `%prep` are proven by the OBS build
instead, and an unproven check reads UNKNOWN, never green.

## Configure the package set

Copy `config.yaml` and edit it:

```yaml
# Distributions to watch. Several targets run together. A
# maintained Leap target (e.g. `leap-16.0`) runs in testing mode
# only, with `leap_cves` entries naming the CVEs to check; an
# explicit `packages` list narrows the Leap sweep, and with no
# list the maintained Leap set bounds it (see
# docs/leap-and-cve.md).
targets:
  - factory

# Leap only: `package:CVE-YYYY-NNNN` per entry.
#leap_cves:
#  - curl:CVE-2026-12345

# Watch only these packages (empty = only the packages the acting user
# maintains, unless watch_all_packages is true).
packages:
  - curl
  - git
  # `foo` and `bar` are the lockstep pair below: a lockstep partner
  # must be a watched package when the list names one.
  - foo
  - bar
  # The overridden packages below: an override names a watched
  # package when the list names one.
  - ffmpeg-4
  - rust
  - python3-requests
  - geectl
  - gcc13
  - linux-firmware
  - libfoo

# Outside auto-update (bare package names, or a single bug
# component/product name like "SUSE Studio": a qualified or
# project-shaped entry fails the config load):
exclusions:
  - gcc
  - qemu
  - kernel

# Per-package watcher overrides: a pin, a tracked upstream stream, a
# lockstep partner, a skip with a reason, a source-binaries
# allowlist, or a soname-removal allowlist for the daemon
# gate. One override per package;
# the fields combine, except `skip`, which wins over every other field
# for that package. An override never silently drops a package: what it
# suppresses shows up as a note in the report-only feed, with the reason.
package_overrides:
  # Never bump past 4.7.1: a newer candidate notes, never queues.
  # A bare pin is a YAML number: `4.70` reads as `4.7` — quote pins
  # with trailing zeros.
  ffmpeg-4:
    pin: 4.7.1
  # Only the `rust-v*` tags of the monorepo count for this package;
  # the sibling `rusty-v8-*` stream never yields a candidate.
  rust:
    track:
      forge: github
      repo: rust-lang/rust
      tag_prefix: rust-v
  # Only PyPI's version counts for this package; the other
  # collectors only corroborate that version, never supply one.
  # A track registry overrides the Source0 registry too: the
  # deciding candidate is searched only among the kept (tracked)
  # candidates, so a track naming another registry partitions the
  # Source0 candidate away — and if that Source0 registry is lost,
  # the track routes around it instead of leaving the package
  # undetermined.
  python3-requests:
    track:
      registry: pypi
  # A `_service` tar_scm package has a local `Source0:` naming no
  # registry; tracking crates (or npm, or pypi) runs that collector by
  # package name so a candidate exists for the forge checker to
  # confirm.
  geectl:
    track:
      registry: crates
  # Deliberately pinned upstream: never yields an entry; the reason
  # rides the feed note.
  gcc13:
    skip: "deliberately pinned to the GCC 13 line"
  # Valid only with its partner: an entry only when the partner also
  # has a surviving entry in this sweep.
  foo:
    lockstep_with: bar
  # Exact source file names the daemon source-binaries gate leg
  # allows for this package (legitimately shipped firmware/blob
  # files): exact names only, no globs or paths. Every other
  # prebuilt artifact name in the sources still reddens the run.
  linux-firmware:
    source_binaries_allow:
      - firmware.bin
      - blob.fw
  # The library was removed upstream with no successor soname
  # and no version bump: the daemon soname-abi gate leg allows
  # exactly this removal for this package. Exact soname names,
  # qualifiers as judged, no globs; a name the leg never judges
  # fails config load.
  libfoo:
    soname_removal_allow:
      - libfoo.so.1()(64bit)

# Intentional-downgrade decisions: the EVR downgrade guard refuses
# every downgrade (gate, review grading, devel-to-Factory forward)
# unless an entry here names exactly the OBS package, target
# project, and EVR pair, with who decided and why. Each leg judges
# against its own target -- the gate against the devel project,
# review grading against the SR target, the forward against
# openSUSE:Factory -- and binds the package name that leg files
# under, so one entry per leg name/target pair the downgrade
# crosses (a renamed devel package needs both names). The
# epoch-bump sibling (newer epoch, older version) records the
# same way. Quote the entry when the reason carries '#', ': ' or
# brackets: unquoted, ' #' starts a YAML comment, and config
# load refuses it rather than silently truncating the audit
# reason. A literal all-'?' release carries one extra '?' in
# the entry (1.0-?? records a literal Release: ?; 1.0-? is the
# ambiguous release). Remove entries once the downgrade has landed; an
# entry naming no downgrade fails config load, and a landed
# entry left in place re-authorizes the same EVR pair if it
# recurs.
# downgrade_overrides:
#   - foo@devel:foo 1.0-0 over 2.0-0 by tom -- bad upstream release
#   - foo@openSUSE:Factory 1.0-0 over 2.0-0 by tom -- bad upstream release

concurrency: 4
# 0 means unlimited.
daily_sr_cap: 20
# Minimum age of a git snapshot update, in days (default 30):
# a manual/localonly tar_scm snapshot package queues a new
# snapshot only when upstream HEAD is at least this far past
# the packaged snapshot.
git_snapshot_min_age_days: 30

# The review-action caps: how many reviewer actions
# (comments, request-changes, trivial-fix follow-ups) the daemon
# may post per run and per UTC day, in total and per kind — the
# per-kind caps sit inside the totals, so one kind cannot spend
# the whole budget. The canary size is how many first actions of
# a kind per day are the canary, verified before the kind
# continues to its cap. Values below are the defaults; the
# semantics are in docs/review-queue.md. An explicit 0 means
# unlimited for that cap.
max_review_actions_per_run: 25
max_review_actions_per_day: 100
max_comment_actions_per_run: 15
max_comment_actions_per_day: 60
max_request_changes_actions_per_run: 10
max_request_changes_actions_per_day: 40
max_follow_up_actions_per_run: 5
max_follow_up_actions_per_day: 20
review_canary_size: 3
kill_switch: false
report_only: true
dry_run: true

# The daemon API (docs/architecture.md): JSON/mutations for the
# standalone freshcrab-ui dashboard, bound at daemon startup, so
# changing the bind or the port needs a restart. api_port: 0 is
# a headless daemon. The dashboard itself is configured by the
# freshcrab-ui flags (--bind/--port/--daemon-url), not here;
# ui_bind/ui_port from older configs are accepted and ignored
# for one release, with a startup warning naming them.
# The base URL is reloaded each cycle; empty means notifications
# carry no dashboard link.
api_bind: 127.0.0.1
api_port: 8081
ui_base_url: ""

# The OBS home project the worker branches under (empty = derive it
# from the acting OBS login, home:{login}; a set value must name
# that same login, another user's home refuses): the base for the
# per-submission branch subprojects (home:<user>:branches:<package>-<version>),
# one per submission holding only that one package.
home_project: ""

# Intentional build cycles the build-cycle gate leg may let a
# submission close: one entry per known cycle, naming every
# member package comma-separated (a single name is a
# self-cycle). Empty/absent pre-approves nothing. Malformed
# or dead entries (duplicate member or entry, an entry
# contained in another) fail config load. The leg judges the
# target's standard cell on one arch (x86_64 where a
# non-empty x86_64 graph is readable, else aarch64); other
# repositories and architectures are not judged.
#build_cycle_allowlist:
#  - gcc, glibc
```

Mount your copy over the default:

```sh
podman run --rm -v "$PWD/my-config.yaml:/app/config.yaml:ro" freshcrab
```

An invalid config fails fast with an error naming the problem (unknown
key, wrong type, out-of-range value, tab indentation, inline flow
syntax).

## Request a Factory update check

On the loopback dashboard, enter a bare package name under **Factory update
check** and choose **Request check**. Or, on the daemon host:

```sh
curl -i -H 'Freshcrab-Update-Check: v1' \
  --json '{"instance":"obs/https/api.opensuse.org","target":"factory","package":"curl"}' \
  http://127.0.0.1:8081/api/update-check
```

Direct requests require a loopback connection or token-plus-protocol attestation, `application/json`, and exactly
one `Freshcrab-Update-Check: v1` header. The dashboard supplies this header
after validating the caller. Upgrade both components before using the form.

`202` means the daemon saved the check, not that it found an update. A pending
duplicate returns `200` with the same ID. Refresh **Recent checks** for the
outcome. A check requested during a cycle queues on disk and the
scheduled sweep picks it up. Retry a stale `409` after
checking configuration, or `429` after five minutes. The queue retains up to
32 checks and never evicts pending checks. For five minutes after completion,
the result stays available and the same package cannot be requested again.
Only the daemon’s default OBS updater and a single Factory target
are supported. Copy the instance key shown beside **Package** for a custom
OBS host. Browser writes require the local dashboard origin.

The daemon must be live, unpaused and outside report-only mode. A check wakes
discovery only; a restart or missed wake leaves it for the scheduled sweep.
Failed config reloads leave checks pending. The daemon rebuilds its OBS
client each cycle. A check for the old instance cannot follow a URL change;
request a new check for the new instance.
The planner checks budget, exclusions and the normal maintained scope again.
Missing OBS identity or lookup failure blocks maintained-only discovery.
An exhausted budget can stop the daemon with the request still pending.
No version can be forced. Filed versions may need manual review,
including declined requests. Testing, cooldown, concurrency and filing gates
still apply during scheduled processing.

## Configure the daemon sources and cleanup

The daemon polls the forges and runs cleanups on the schedule and
thresholds below. All five keys are optional; the defaults poll no
forge and run no timed or threshold cleanup.

```yaml
# The forges the daemon polls each cycle. An entry may carry the
# instance label after a colon — `obs:api.opensuse.org` — and the
# queue handle keys on it (`obs:api.opensuse.org:<id>`); a bare
# entry keys on the forge name. `obs`, `gitea`, `github`, and
# `gitlab` take an instance; the GitHub label is the host
# (`github.com` by default, an Enterprise host otherwise) and the
# GitLab label is the host (`gitlab.com` by default). Any number
# of GitHub and GitLab hosts per deployment: each host polls with
# its own token (`GITHUB_TOKEN_<HOST>` / `GITLAB_TOKEN_<HOST>`),
# and discovery reads every configured host, one arm per host.
# The single leg fields carry the primary host's leg: the default
# host when one is configured, else the first configured host.
# That primary is deliberate: the legs stay put when the primary
# is the host the first-entry-only source read — the default host
# when listed first for its forge, or the first entry for the
# forge when no default host is configured. A label
# never contains a colon, so an
# instance whose URL carries a port is addressed by its geectl
# alias, or by a bare entry. Empty (the default) polls no forge; a
# newly listed forge or instance is picked up on the next poll
# cycle, no restart.
forges:
  - obs:api.opensuse.org
  - gitea:src.opensuse.org
  - bugwarden
  - github
  - gitlab
  - redmine

# The Gitea instance the maintenance Gitea arm files to: the
# geectl alias of the pool host. Empty (the default) names no
# host: with one buildable Gitea instance the arm uses it, with
# more than one it refuses rather than guessing. When set, the arm
# uses the named instance when its client builds and refuses
# otherwise.
maintenance_gitea_host: ""

# Filing to more than one OBS instance: the queue tags each entry
# with its instance alias, and the filing path files through that
# instance's own client. Instances come from the geectl config
# file's `[instances]` table (alias to URL); credentials come from
# the alias variables in the daemon environment
# (`GEECTL_OBS_USERNAME_<ALIAS>` / `GEECTL_OBS_SSH_KEY_<ALIAS>`).
# An entry whose instance has no
# client escalates instead of filing through another instance's
# credentials. Worker containers receive no OBS credential:
# OBS operations go through the daemon broker scoped to the
# resolved instance (see Credentials).

# The Bugzilla search the bugwarden source polls (quicksearch text,
# e.g. a product/component query). Empty (the default) leaves the
# bugwarden source unconfigured: it reports NotConfigured and polls
# nothing.
bugzilla_search: product:openSUSE Tumbleweed

# The assignee emails the bugwarden poll selects for:
# only bugs assigned to one of these enter the queue; unassigned
# bugs never enter. Empty (the default) leaves the source
# unconfigured with the search, so a search without assignees
# polls nothing.
bugzilla_assignees:
  - someone@example.com

# The base JQL fragment the Jira source polls with:
# the operator's issue selection, e.g. an issuetype narrowing
# (`issuetype = Bug`). The source parenthesises it and appends
# the invariant clauses (`project IN`, `statusCategory != Done`,
# `assignee IN`), so an operator `OR` in the base cannot escape
# them. Empty (the default) leaves the Jira source unconfigured:
# it reports NotConfigured and polls nothing.
jira_search: issuetype = Bug

# The Jira accountIds the Jira source polls for: only issues
# assigned to one of these enter the queue; unassigned issues
# never enter. Empty (the default) leaves the source unconfigured
# with the search, so a search without assignees polls nothing.
# An email address can never match a JQL assignee, so it fails at
# load.
jira_assignees:
  - abc123def456

# The Jira project keys the Jira source polls. Empty (the
# default) leaves the source unconfigured: a Jira entry with no
# projects polls nothing, instead of polling every project the
# credential can see.
jira_projects:
  - FOO

# The Jira Cloud instance base URL, e.g.
# `https://<site>.atlassian.net`, validated at load as an `https`
# URL. Empty (the default) leaves the instance unnamed.
jira_base_url: https://example.atlassian.net

# The Redmine user ids the Redmine source polls for: only open
# issues assigned to one of these enter the queue; unassigned
# issues never enter. Ids are quoted decimal strings — a login
# or email can never match an assigned_to_id, so it fails at
# load. Empty (the default) leaves the source unconfigured.
redmine_assignees:
  - '1234'

# The Redmine instance base URL, e.g.
# `https://progress.opensuse.org`, validated at load as an
# `https` URL. Empty (the default) leaves the source
# unconfigured.
redmine_base_url: https://progress.opensuse.org

# The GitHub repos the GitHub source polls (`owner/repo`
# spellings). Required for the GitHub source: a GitHub entry with
# no repos polls nothing. Each entry is validated at load; an
# entry that is not `owner/repo` fails the config. GitLab needs no
# list: it polls the instance-wide open merge request list.
# One list per GitHub host: the default host reads this list, a
# second host reads its own suffixed key (`github_repos_<HOST>`,
# the host spelled the way the per-host token variables spell
# it); a host with no list polls nothing, and a repo listed for
# one host never polls on another. Entries are validated at load
# and duplicates dropped first-seen wins.
github_repos:
  - geckonia/freshcrab

# github_repos_GHE_EXAMPLE_COM:
#   - geckonia/other-repo

# Maintenance writes go through one Gitea instance, picked by
# `maintenance_gitea_host` (the geectl alias of the pool host).
# Empty (the default) names no host: with one buildable Gitea
# instance the arm uses it, with more than one it refuses with a
# named log rather than guessing. When set, the arm uses the named
# instance when its client builds and refuses otherwise. The
# maintainer scope reads through the same selection, so the CLI
# and the daemon agree on the instance.

# The cleanup timer interval in hours. 168 (the default) runs it
# weekly; 0 disables the timer; the threshold trigger still works.
cleanup_interval_hours: 168

# The queue-store item count that trips the cleanup threshold
# trigger. 0 (the default) disables the item-count leg.
cleanup_usage_items_threshold: 5000

# The queue-store file size in bytes that trips the cleanup
# threshold trigger. 0 (the default) disables the size leg.
cleanup_usage_bytes_threshold: 104857600

# Seconds between poll cycles. Default 600 (10 minutes); 0 is
# rejected (the loop would spin with no pause).
planner:
  poll_interval_seconds: 600
```

The Bugzilla API key is not a config key: it comes from
`BUGZILLA_API_KEY` in the environment or a mounted secret, and
public reads work without one. The GitHub and GitLab tokens are
the same, one per host: `GITHUB_TOKEN` and `GITLAB_TOKEN` serve
the default host, and `GITHUB_TOKEN_<HOST>` / `GITLAB_TOKEN_<HOST>`
serve a non-default host (host uppercased, dots and dashes to
underscores, e.g. `GITHUB_TOKEN_GHE_EXAMPLE_COM`), read once per
cycle. Empty or unset reads that host unconfigured: the poll report
names the gap and nothing is polled for it. A deployment with a
single non-default host (only `github:ghe.example.com`) must set
`GITHUB_TOKEN_GHE_EXAMPLE_COM`: the plain token serves the default
host only, so the plain token alone leaves that host unconfigured.
The Jira credential is the same shape: `JIRA_USER` + `JIRA_TOKEN`
in the environment or a mounted secret, read once per cycle; a
half-configured pair reads as no credential, so the Jira source
reports NotConfigured instead of polling with a missing half.
The Redmine API key is `REDMINE_API_KEY` (the variable
ruprogress-mcp reads) in the environment or a mounted secret,
read once per cycle; it travels in the `X-Redmine-API-Key`
header, never in a URL, and without it the Redmine source
reports NotConfigured — there is no anonymous Redmine read.
The tokens are never logged, never stored in the queue, and never
appear in an error.

## Bug records (bugwarden)

The daemon polls Bugzilla through the bugwarden source once per poll
cycle (`planner.poll_interval_seconds`, 600 seconds by default). A
bug becomes a review record like any other submission: backend
`bugwarden`, reference `bugzilla:<id>`, instance
`bugzilla.opensuse.org`. The record is binding-less and triage-only:
the acting stages refuse binding-less records, so a bug record is
visible for overview and triage and never acted on. Bugzilla writes
stay human-authorized, through the bugwarden helper; the daemon
never writes to Bugzilla.

Scope: the quicksearch is the bug scope. The OBS package list never
filters bugs — a bug's target is `product/component`, which the
package list never names — and the only scope filter is the
exclusions predicate on the component name (`Config::watched_bug`):
a bug whose component is excluded never enters. The poll selects
bugs assigned to one of the configured assignee emails (Bugzilla
`assigned_to`); unassigned bugs never enter. Seed the assignees
with the operator's own Bugzilla account only, expanding to the lab
reviewers once bug records flow end to end.

Status: the poll asks the server for the pinned open statuses
(`UNCONFIRMED`, `CONFIRMED`, `IN_PROGRESS`, `REOPENED` — the one
shared `OPEN_STATUSES` constant), so a bug outside the set never
reaches the client; the client-side open-status check runs at
ingest, after the poll counted the item. The record carries the
Bugzilla status (`bugzilla_status`), refreshed on re-poll. A bug
record absent from a complete bugwarden poll is swept terminal; a
truncated, down, or unconfigured poll never sweeps, and
human-decided records are never swept. The re-check retires an
excluded-component bug on fresh by-id state; the full split is in
`docs/review-queue.md` (Scope retirement). No severity, priority, or
keyword selection: the queue does not triage by them.

## Jira issues

The daemon polls Jira Cloud through the Jira source once per poll
cycle (`planner.poll_interval_seconds`, 600 seconds by default). An
issue becomes a review record like any other bug: backend `jira`,
reference `jira:<instance>:<key>`, instance the configured Jira
entry. The record is binding-less and triage-only: the acting
stages refuse binding-less records, so a Jira record is visible
for overview and triage and never acted on. Jira writes stay
human-authorized; the daemon never writes to Jira.

Scope: the base JQL fragment (`jira_search`) is the issue scope,
plus the three invariant clauses the source appends (`project IN`
the configured projects, `statusCategory != Done`, `assignee IN`
the configured accountIds). The poll selects issues assigned to
one of the configured accountIds; unassigned issues never enter.
A Jira entry with no projects polls nothing, instead of polling
every project the credential can see.

Status: the JQL asks the server for non-Done issues, so a Done
issue never reaches the client; the client-side open-status check
reads the status category key (`new` and `indeterminate` are
open), refreshed on re-poll. The record carries the Jira status.
An issue absent from a complete Jira poll is swept terminal; a
truncated, down, or unconfigured poll never sweeps, and
human-decided records are never swept. No severity, priority, or
keyword selection: the queue does not triage by them.

`freshcrab status` shows the Jira source health and the
configured projects: `health: configured` when the selection and
the credential are configured — a config check only, not a
reachability probe, so a down instance still reads `configured`
— otherwise `health: not configured` with the first missing
piece (the `jira` entry in `forges`, then search, projects,
assignees, base URL, credential, in that order).

## Redmine tasks

The daemon polls Redmine (progress.opensuse.org, the instance
ruprogress-mcp exposes to MCP clients) through the Redmine
source once per poll cycle (`planner.poll_interval_seconds`,
600 seconds by default), over the same REST API that server
wraps (`GET /issues.json`). A task becomes a review record like
any other bug: backend `redmine`, reference
`redmine:<id>`, instance the configured Redmine
entry. The record is binding-less and triage-only: the acting
stages refuse binding-less records, so a Redmine record is
visible for overview and triage and never acted on. Redmine
writes stay human-authorized, through ruprogress-mcp; the
daemon never writes to Redmine.

Scope: the assignee list is the task scope. The poll selects
open issues assigned to one of the configured user ids
(`redmine_assignees`), one request leg per id — Redmine filters
on one assignee per request — and deduplicates by issue id.
Unassigned issues never enter. The OBS package list never
filters tasks — a task's target is its project name, which the
package list never names — and the only scope filter is the
exclusions predicate on the project name
(`Config::watched_redmine_project`). The exclusions judge
admits bare package and single component/product names only,
so a Redmine project name containing `/` cannot be excluded
through the exclusions list.

Status: the query asks the server for open issues
(`status_id=open`), and the client-side backstop drops any
issue carrying `closed_on` — the status name is
workflow-defined per instance, so it never decides openness.
A task absent from a complete Redmine poll is swept terminal;
a truncated, down, or unconfigured poll never sweeps, and
human-decided records are never swept. No project, tracker,
priority, or severity selection: the queue does not triage by
them.

`freshcrab status` shows the Redmine source health and the
configured assignee ids: `health: configured` when the
selection and the key are configured — a config check only,
not a reachability probe — otherwise `health: not configured`
with the first missing piece (the `redmine` entry in
`forges`, then assignees, base URL, key, in that order).

## GitHub and GitLab discovery

The daemon polls GitHub and GitLab directly over the shared HTTP
client — no client crate, no geectl leaf — once per poll cycle
(`planner.poll_interval_seconds`, 600 seconds by default). The
handles are `github:<instance>:<owner>/<repo>#<number>` and
`gitlab:<instance>:<project-id>!<iid>`; the record references are
`github:<owner>/<repo>#<number>` and
`gitlab:<project-path>!<iid>`.

The GitHub source reads the acting identity once per cycle
(`GET /user`) and one open pull request list per configured repo
(`GET /repos/{owner}/{repo}/pulls?state=open`). The GitLab source
reads the acting identity once per cycle and the instance-wide open
merge request list (`GET /merge_requests?state=opened&scope=all`);
`scope=all` is required because the default scope is the acting
user's own merge requests. The lists carry author, assignees, and
review asks, so the discovery legs need no per-row detail read; a
GitHub team ask is re-verified per row through the membership read
(`GET /orgs/{org}/teams/{team}/memberships/{username}`), cached
per team per cycle. The search APIs are not used.

Each list page asks for at most 100 rows (`per_page` is capped at
100: both forges cap it there and silently serve 100 for a larger
value). A page that arrives full continues onto the next page; the
poll is capped at 10 pages shared across the repos, and hitting the
page cap — or more in-scope items arriving than the limit takes —
reports truncated, never a complete list. A 404 on one
GitHub repo skips that repo with a warning and the poll continues;
a rejected token fails the poll for that forge and the other forges
still poll. A 429 reads Down with a fixed string and the poll
retries next cycle; pacing relies on the cycle cadence and the page
cap, not on remaining-quota reads. A malformed response reads
`WrongResponse` with a fixed description, never forge text.

GitHub and GitLab records carry their head (GitHub list
`head.sha`, GitLab list `sha`) as the act binding. The direct
sources expose comment and request-changes, each re-reading the
request and refusing unless it is still open at that head;
accept, decline, and merge stay human-only. The queue's
auto-acting stages drive these acts through the shared
autonomous core, like OBS and Gitea.

## Run the daemon

```sh
freshcrab daemon
```

The daemon is the long-running queue planner: it reclaims stale locks at startup, then loops — reload the config, check the budget headroom, poll the forges and ingest submissions as review records, run one pipeline pass, run the cleanup sweeps when a trigger fires — and sleeps `poll_interval_seconds` between cycles. A cycle that fails (a forge down, a pipeline error, a sweep error) is logged and retried next cycle; only a spent monthly budget finishes the daemon cleanly (exit 0). Startup failures — an unreadable queue, a corrupt budget ledger, an unlimited budget on a live run, an unreclaimable store — exit 1.

The daemon reads its config from `--config` (`freshcrab daemon --config d.yaml`, or the top-level `--config` before `daemon`); the startup gates and the per-cycle reloads all read that file.

Dry-run is the default, like the one-shot path: the daemon polls and plans but files nothing until it starts live — `--live` / `FRESHCRAB_DRY_RUN=false`, or `dry_run: false` already in the config at startup. A live run needs a finite observer budget — `token_cap` and/or `money_cap_micros` in the `observer:` section — and refuses to start without one. The kill switch (`kill_switch: true`) pauses the loop: nothing is polled or filed, and the daemon sleeps and re-checks each cycle.

The mode boundary: a config reload may move only toward safe, never away from it. `dry_run`, `report_only`, `kill_switch`, and `testing` may turn on on reload but not off; the review stages may turn off but not on. The daemon loop and the API share one boundary, so a safe window either side observes binds both, however the file flips between a cycle and a request. Once a reload has moved toward safe, a later edit cannot move back — going live, leaving report-only, lifting the kill switch, ending testing, or enabling a review stage takes a restart, where the startup config and the explicit flag/env overrides are the deliberate choice. A refused flip is logged (`config reload refused to move away from safe mode …`) and the effective mode is served in the API config view (`mode`, `report_only`, `testing`, `dry_run`, `kill_switch`, `config_error`; `dry_run` labels the snapshot namespace, `mode` the operating gate, so a dry-on reload over a live store serves `dry_run: false` with `mode: dry-run` until the restart into the shadow namespace). Changing the observer budget caps (`token_cap`, `money_cap_micros`), prices, or the action-unit estimate is picked up on the next cycle, like other config changes. `budget_file` needs a restart: the ledger file is fixed at startup, so switching files mid-run would split the month's spend across two ledgers. Other config changes — forges, priorities, poll interval, review-action caps — are picked up on the next cycle.

The Repology dump download and scan never run inside a poll cycle. When the Repology API is unavailable or blocked, the fallback is the daily database dump (a multi-GB download plus a scan); a cycle lookup answers only from the already-prefetched dump map and otherwise reads Repology as lost for that cycle, with the deferral (or the remembered prefetch failure) named in the coverage reason — it never starts the download or scan and never waits behind either, even when a fresh dump file is cached but not yet scanned. One background prefetch thread per daemon downloads and scans the dump outside the cycle, sharing the warmed map with later cycles: it rechecks every 15 minutes (the generation rolls daily; a delayed publication is re-probed at that bound, not per lookup, and the previous dump answers until a recheck finds the identity changed or fails), retries a failed attempt at most hourly, and checks the shared mode boundary before each attempt — a dry-run gate over the live namespace or an engaged kill switch pauses prefetching as soon as the flip is observed, so downloads only ever land in the startup namespace while the gate matches it. The first cycle after a cold start may therefore read Repology lost until the prefetch lands; the other collectors still answer. An operator-invoked one-shot check is the one inline exception: it may download the dump during the check, with the size named in the log. Seeding the cache by hand (the dump file and its meta beside the queue file) still works: the prefetch scans a fresh seeded dump without any download, and lookups answer once that scan lands.

Each dispatched action unit also reserves observer budget before the worker runs and commits the configured estimate for the dispatched unit; when collect later validates a completion that reports metered usage (opencode, or an external watcher that meters itself), only the overshoot over the estimate is added to the ledger, priced at the estimate's model, with the full metered split in the attribution rows. A Muse completion reports no metered usage and a crash has no validated completion, so the estimate stands in both cases. The budget therefore covers the work, not just the per-cycle headroom probe. The estimate comes from the `observer:` section: `action_unit_model` (the model the unit runs on, priced under `prices`) plus `action_unit_estimate_input_tokens` / `action_unit_estimate_output_tokens` (the tokens one unit is estimated to cost). A nonzero estimate needs a priced model, or the config fails at load. The `prices:` values are hand-written by the lab, copied from the provider's published pricing page — there is no price table in the repo, no provider fetch, and no default price. A nonzero spend for a model with no price fails at cost time as well; zero-token records cost nothing and need no price. With no estimate configured the reservations are still taken, but hold nothing and record no estimate spend; a metered completion still records its overshoot over the zero estimate when a priced action-unit model is configured, and otherwise logs the pricing failure and records nothing.

Today's allowance is the remaining month budget over the days remaining in the month, today included, with the division remainder dealt to today — quiet days leave their budget usable later in the month, and on the last day the allowance is exactly what remains. The reservation is one flat estimate for every unit, held on a 1-hour lease; if the lease runs out while a unit works, `commit` finds no reservation — expired holds are pruned first, silently — and fails with "no such reservation", recording no spend, and the dispatcher stops the batch. A unit already running when the budget runs out is never interrupted: its spend is recorded even past the cap, and the daemon finishes on the next check with the overage named in the exhaustion reason (`month token budget spent: <spent> of <cap> tokens accounted for`).

The observer enforces the caps; `freshcrab status` and the web UI budget panel show the recorded spend and the per-package/per-step attribution rows, and the daemon names the overage in its exhaustion note (`budget exhausted (<reason>): daemon finishing`) when the month budget runs out.

```yaml
observer:
  token_cap: 1000000
  money_cap_micros: 5000000
  prices:
    - test-model=1.00:2.00
  action_unit_model: test-model
  action_unit_estimate_input_tokens: 1000
  action_unit_estimate_output_tokens: 500
```

## Dry-run

Dry-run is the default, and it is global: one mode governs the
watcher, the queue, the dispatcher, and the worker. Dry-run persists preview state to the `.dry-run` shadow fork beside
the live files (`queue.json.dry-run`, `budget.json.dry-run`, the
auth-breaker shadow, and `repology.dry-run/` for the Repology counter
and dump). Live state files are never written by dry-run and shadow
state is never adopted into live. A dry writer reseeds the queue and
budget shadow from live at startup; status, the API, and CLI operator
actions read and record the shadow preview with explicit labels.
Filing, dispatch, handover publication, notifications, and deletions
stay blocked as would-do. A fresh live Repology dump may be read
through; downloads land only in shadow. Explicit operator config
edits (scope apply, priority override) still write the config file:
they are config edits, not queue state. Running live and dry daemons
in parallel is possible (separate locks) but presents credentials and
consumes Repology quota twice. The namespace is fixed at startup:
a config reload may turn dry-run on over a live daemon (the gate
engages at once — would-do, no live writes, API mutations answer
409) but the shadow preview persists only after a restart into
the shadow namespace, and turning dry-run off always takes a
restart.

Live state paths must not end in `.dry-run`: that suffix names the
shadow namespace, and startup refuses such a path. A dry writer
takes the shadow writer lock before reseeding, so a second dry
writer fails instead of clobbering the running preview; the queue
comparisons sidecars seed with the queue shadow. Shadow seeding
and merging fail closed: a non-regular or dangling state file is
refused instead of read as missing or empty, a Repology shadow
seed failure blocks Repology for the day in that process instead
of granting a fresh quota, an auth-breaker trip for the current
credential is never discarded for a later trip for a different
one, and a state mutation whose mode does not match the store
namespace is refused in both directions. `freshcrab status`
selects its namespace from `FRESHCRAB_DRY_RUN` or the config (the
`--dry-run`/`--live` flags are refused there), reads the shadow
when present, otherwise shows live bytes as the preview, and
writes nothing. The env var selects even when the config is
unreadable; without it, an unreadable config reads live. API mutations whose mode does not match the
store namespace answer 409; restart to change mode. Planned
review actions and preview grace record in the shadow history
and count toward preview caps, so a re-run does not re-plan them.

The mode resolves as CLI flag > env var > config file:

| Source | How |
|---|---|
| CLI flag | `--dry-run` (force on) / `--live` (force off) |
| Env var | `FRESHCRAB_DRY_RUN=true|false` (also accepts `1`/`0`/`yes`/`no`; an empty value is unset) |
| Config | `dry_run:` in `config.yaml` (default `true`; only `true`/`false` — the config file does not accept `yes`/`no`) |

For the daemon the mode boundary applies on top of this resolution: a config reload may turn dry-run on but never off, so flipping `dry_run: false` in the file does not take a running daemon live — restart it (with `--live` / `FRESHCRAB_DRY_RUN=false`, or a config that already says `dry_run: false` at startup). The same holds for `report_only`, `kill_switch`, `testing`, and the review stages.

The effective mode is logged loudly at startup:

```
=== freshcrab DRY-RUN mode: no live changes will be made; state writes go to the .dry-run shadow ===
```

or, in live mode:

```
=== freshcrab LIVE mode: changes WILL be made ===
```

All plan output goes to stderr, so stdout stays machine-readable JSON.
To switch a run to live:

```sh
podman run --rm -v "$PWD/config.yaml:/app/config.yaml:ro" freshcrab --live --packages foo --packages bar
# or
FRESHCRAB_DRY_RUN=false podman run --rm -v "$PWD/config.yaml:/app/config.yaml:ro" freshcrab --packages foo --packages bar
```

## The dispatcher (report_only: false)

Leaving report-only takes a restart: a config reload may turn `report_only` on but never off (the mode boundary, see the daemon section). With `report_only: true` (the default) the watcher prints the
versioned feed envelope and stops (see
`docs/report-only-feed.md`). Report-only gates the dispatcher and the acting review
stages (no comments posted, no changes requested): the watcher still
enqueues, and in live mode `queue.json` is written (use `dry_run` to
prevent all writes). The operating mode resolves once per cycle through one gate
(kill switch, then dry-run, then report-only, then testing,
then live) and is stamped on each spawn record at dispatch.
Collect judges an in-flight run by the more restrictive of its
stamp and the current mode: a testing run still holds after
testing flips off, and flipping kill switch or report-only
mid-flight drains finished runs into the testing hold for
human review instead of leaving them parked to file on the
flip back. The submitter files nothing under kill switch or
report-only, whatever surface reached it.

With `report_only: false` the dispatcher runs after the
watcher: it picks pending queue entries — security (CVE-driven) first,
then routine. `concurrency` bounds live workers, not one run's
batch: entries parked with an unfinished spawn record from an
 earlier cycle still hold their slots (a proven-finished
cap/settlement park holds none), and a run dispatches only what remains —
with any reviewer stage enabled an entry counts two slots, so the
batch is the remaining slots / 2. The batch is at least 1 only
when nothing is live (a concurrency-1 reviewer-stage run still
dispatches); live workers filling the bound make it 0, and that
run spawns nothing. It stops when the daily SR cap
(`daily_sr_cap` SRs filed today) is reached, drives each picked
entry through the worker, and prints the dispatch report as JSON:

```json
{
  "dispatched": 2,
  "filed": 0,
  "planned": 2,
  "skipped": 0,
  "cap_stopped": 0,
  "escalated": 0,
  "save_failed": false,
  "review_classification": null,
  "stuck": 0,
  "parked": 0,
  "held": 0,
  "cap_remaining": 20,
  "dispatch_by_forge": {
    "obs/default": { "dispatched": 2, "skipped": 0, "cap_stopped": 0 }
  },
  "outcomes": [
    {
      "package": "foo",
      "forge": "obs",
      "instance": "default",
      "outcome": "planned",
      "reason": "dry-run: plan logged, nothing filed",
      "sr_id": null,
      "forward": false
    }
  ]
}
```

In dry-run (the default) every entry is `planned`: the plan and the
exact SR payload are logged to stderr, nothing is filed, and the queue
entry stays `pending`. In live mode the `agent:` config selects the
backend (see Muse backend operations below for the handover
backends): the opencode executor spawns the agent worker container,
the Muse and external executors write a handover file for the
operator's watcher, and either way dispatch returns `started` — the
entry stays `in_progress`, parked with its lock and spawn record
held, counted in `parked` and against `concurrency`. Later cycles
collect the finished run before reclaim, validate its completion
and verdict against the daemon's gate recomputation, and record a
pending filing; the worker never files. The submitter files the SR
(`POST /request?cmd=create`) after the gate-stamp re-check — or
holds it in testing mode, counted in `held` — and only then is the
entry marked `done` with the request id. With no `agent:` section,
or a handover backend declared down with no opencode fallback, the
dry-run executor refuses live execution and the entry escalates
instead of running unexecuted steps. The branch project
derives from the acting OBS login (`home:{username}`) the
Signature credential carries; a set `home_project` must name
that same login, another user's home refuses. Without a resolved
branch project, a live spawn fails closed and dry-run planning
notes the gap.

Durability: an entry with a live spawn record is never reset by a
restart — the next cycle re-attaches through the record (container
inspect for opencode, the handover file for Muse and external),
collects a finished run before reclaim, and reclaim kills the
recorded container or revokes the handover before clearing a stale
spawn. Only `in_progress` entries with no spawn record are reset
back to `pending` at startup. A filed
SR is saved to the queue file immediately (not only at the end of the
batch). An escalated entry is parked with its reason and timestamp in
`queue.json` — it stays parked until a newer upstream version arrives,
unless a human decision unparks it first (`freshcrab decide` records
the decision on the entry and returns it to `pending`, resuming from
the unknown step with the handoff record attached).
The daily SR cap counts SRs filed in the local queue file only;
filings from another host fall outside the cap.

Dispatch needs a complete reviewer-discovery record on the filing instance: the gate fails closed on any unknown item, any leg that is not Known, and any leg that drops rows. The discovery polls every open request on the instance and classifies each against the queued packages, so requests whose target names no package — delete requests targeting a bare project, and similar — read UNKNOWN and block dispatch, and a large open-request set can exceed the row and detail budgets derived from the queued-package count. The Gitea arm needs a token (GEECTL_GITEA_TOKEN or GEECTL_GITEA_TOKEN_FILE); without one its leg reads UNKNOWN and blocks dispatch the same way.

## Decide an escalation or a testing hold

```sh
freshcrab --live decide <package> --fingerprint <fingerprint> \
  --decision <decision> --decided-by <who> [--instance <instance>]
```

`decide` is dry-run by default and records in the shadow preview;
`--live` goes before `decide` to write live. `--instance` names the
entry when a package exists on several instances (`--instance ''`
is the default instance); without it an ambiguous package refuses.
The dashboard decision form records the same decisions.

- **Escalated entry.** Use the fingerprint recorded on the entry's
  handoff. The decision is attached to the entry, which returns to
  `pending` and resumes from the unknown step on the next dispatch.
- **Testing-held filing.** Use fingerprint `testing-review:<tree>`
  for the held filing's tree (the forward record's testing-review
  fingerprint for a held forward), as shown for the item, with
  `--decision approve`: the submitter files the held filing on the
  next cycle, after the gate-stamp, pin, dedup, and cap re-checks.
  A fingerprint for another tree approves nothing. Any other
  decision text declines that tree and is feedback the worker
  resumes from on the next dispatch; it holds the filing even for
  a graduated package.
- **Graduation.** After the configured consecutive clean-GO streak
  (`testing_graduate_after`, default one), `--fingerprint
  testing-graduation:<package> --decision approve` graduates the
  package: it then files live in testing runs, unless its current
  tree was declined. Eligibility alone never graduates a package,
  and a graduation decision never releases an unreviewed filing.

## Follow a worker

Open the running updater’s **Worker Activity** on its item page. Pause
updates to inspect a step; resume continues from the last sequence.
For example, with the run ID shown on that page:

```sh
curl -G "$dashboard/api/item/log" --data-urlencode kind=updater \
  --data-urlencode instance=default --data-urlencode package=foo \
  --data-urlencode "run_id=$run_id" --data-urlencode after=0 --data-urlencode limit=100
```

Reuse `next` as `after` **for that run only**. Pin the exact instance
(`instance=` for an unstamped entry). Drain `more` pages even when
`terminal` is true: the old run can still be read during a retry.
Pages contain at most 200 reports. `gap` flags missing history for a
known run, including after a daemon restart, expiry or eviction. If a
finished run has expired or been evicted, the API returns 409 instead;
reload the item. The daemon keeps 32 runs in memory, 256 reports each
(under 256 KiB/run). History expires after an hour of inactivity, but
live receivers keep their sequence. While filing is pending, each
confirmation that the worker has stopped resets the timer. Final
routing also starts a fresh hour of retention. When all slots
are occupied by live or parked workers, new runs lack a stream. Up to
32 additional exit markers let polling stop even without history.

The opencode backend needs a current externally supplied agent
image or host; freshcrab does not ship the agent runtime.
Live heartbeat invocations send
only fixed step names through a best-effort, nonblocking Unix datagram
socket in `/work`. If a send fails, the worker tries once to signal
loss on a separate socket. At exit the daemon reads up to 1,024 queued
datagrams and checks for overflow. Detected loss sets `gap` for the
rest of the run, even at the latest cursor. If both sockets are
unreachable, loss may go undetected. Times are daemon receipt times
in Unix seconds. A report proves neither a successful
heartbeat write nor a passed gate; an ended run need not have succeeded.
The worker can stop before filing, for example at the daily SR cap.
No console replay. Muse and external workers have only the stored
heartbeat and item history. Operating the Muse backend
is covered in Muse backend operations below. Hidden tabs stop polling.

## Report progress with `freshcrab heartbeat`

The spawned agent reports progress on the item it holds while it
works it: `freshcrab heartbeat <package-or-reference>` with
`--step` (one of `branch`, `bump`, `build`, `validate`, `file`,
`comment`, `request-changes`, `accept`, `follow-up`),
`--branch-project`, `--gate-stamp-tree`,
`--gate-stamp-source-rev` (repeatable, `<package>=<srcmd5>`),
`--gate-stamp-gitea-head-sha`, `--pending-filing`, and
`--instance`. Report at every step boundary and at least every 10
minutes inside a long step; a bare heartbeat with no flags is a
keep-alive that refreshes the progress timestamp only. Heartbeat
writes are dry-run by default and land in the shadow preview —
pass `--live` before `heartbeat` to write live. The daemon judges liveness on the heartbeat (no
heartbeat for 30 minutes means stale) and the takeover on the
content: a lock whose heartbeat continues but whose content is
unchanged for an hour escalates for human judgment with the frozen
step and refs in the reason, and is never auto-reclaimed. See the
progress-signal section in `docs/architecture.md`.

## External workers: `freshcrab event`, `claim`, `record-tokens`

A worker freshcrab did not spawn — an external watcher, a
handover worker — drives the queue through the same store the
daemon owns. All three commands are dry-run by default and
record in the shadow preview; pass `--live` before the
subcommand to write live. Bad input exits 2.

Record a board transition:

```sh
freshcrab --live event <package> --to <phase> [--agent <id>] [--event <name>] [--blocker <text>] [--ask <text>] [--options <a,b>] [--instance <instance>]
```

Phases: `queued`, `updating`, `gating`, `reviewing`, `fixing`,
`ready-to-file`, `blocked`, `waiting-user`. A `queued` event for
an unknown package creates the entry and needs
`--factory-version` and `--upstream-version`. `--ask` opens a
human decision and only goes with `--to waiting-user`; `--options`
needs `--ask`. `filed`, `landed` and `forwarded` are recorded by
the submitter/forward path, never by an event. `--agent`, `--ask`
and each `--options` choice must be nonblank, and `--options`
takes at most 10 choices. A `blocked` event on a `done` or
`escalated` entry is refused. A decision resolves through
`decide`, never through `event` — there is no `--resolve` flag.
The command prints `<package> <old>→<new>: <event>` on success;
in dry-run mode it records into the shadow preview and prints
`recorded in dry-run shadow: event: <package> <old>→<new>: <event>`.
Every accepted
transition appends to the entry's event journal, visible in
`status --json` and on the item page.

Take the queue lock for an external worker, so `heartbeat` works
for it:

```sh
freshcrab --live claim <package> --worker <id> [--run <id>] [--instance <instance>]
```

The entry must be `pending` or `in_progress`, and `--worker`
must be nonblank. A live holder is
refused; the same worker heartbeats; a stale lock is reclaimed.
After the claim, report progress with `heartbeat` as usual; lock
progress feeds stale reclaim and content-silence escalation.

Record metered tokens from an external watcher:

```sh
freshcrab --live record-tokens --package <pkg> --step <step> --model <model> --backend <backend> --input <n> --output <n> [--cache-read <n>] [--cache-write <n>]
```

The backend is `opencode` or `muse`; anything else exits 2.
The model must be priced in the config's `observer:` section;
an unpriced model errors. The numbers are metered, never
estimated, and land in the ledger and in the per-package/per-step
attribution rows `status` and the web UI budget panel show.

Read the queue as JSON, and gate on in-flight work:

```sh
freshcrab status --json [--packages <pkg,...>]
freshcrab status --in-flight [--json]
```

`status --json` lists open items with their board phase, step,
agent, blocker, ask, options, stale flag, journal and
`batch_id`, plus the `batches` records (members,
proven members, branch subproject, combined stamp, verdict,
pending filing, testing hold, SR id; absent legs `null`),
counts, the budget breakdown, the queue/config/ledger/
review-ruleset paths read, `review_ruleset_error`, and a
`verdict`: `ok`, or `degraded` with one reason per failed
surface (missing or unreadable queue store, unreadable
config, unreadable budget ledger, unloadable review
ruleset). A missing queue store is
not an empty one. The text view ends with the same verdict and
adds failed live legs. Either form exits 1 when degraded and 0
only when the verdict is `ok`, so a script never reads a
partial view as a clean bill of health. `status --in-flight`
exits 0 when idle and 1 when work is in flight (an
`in_progress` entry with a live lock, or a spawn record with
no lock) or when the store is missing or unreadable and idle
cannot be proven; `--json` prints
`{"in_flight": bool, "entries": [...], "verdict": {...},
"shadow": bool, "queue_path": path}` (the fail-closed form
adds `error`).
Both read the store only, so they survive a container restart.
In dry-run mode (`FRESHCRAB_DRY_RUN` or config `dry_run`) status
reads the `.dry-run` shadow fork instead — every surface labels
it: the text view and the `--in-flight` text answer carry a
shadow banner, and both JSON forms (`--json` and
`--in-flight --json`) carry `"shadow": true` and the shadow
queue path — seeding nothing on
disk: a missing shadow previews the live seed in memory and is
not a missing store, while missing both shadow and live seed
degrades the verdict like a missing live store.

Metered collection resumes after an interruption on the daemon or a
one-shot run: both carry the same budget observer and ledger, and a
live one-shot run refuses an unlimited budget like the daemon. A
one-shot run that finds the daemon's settlement slot already
occupied defers that entry's settlement instead of overwriting it,
and can still collect unrelated work. Restore the queue and budget
ledger together: replay keys bind the ledger’s own in-file
identity, so a different ledger restored at the same
path refuses the queue’s charge receipts instead of reusing them.

## Muse backend operations

The Muse backend hands dispatched items to a watcher the
operator runs, through handover files; the daemon spawns
no worker for it. The watcher contract is
`docs/handover-watcher.md`; this section is the operator
side: enabling it, what healthy looks like, and recovery
for each parked state. The same operations apply to the
`external` backend with its own claim window
(`agent.external_claim_window_secs`), `external.alive`
signal, and required `agent.grader_prefix` (config load
refuses `external` without it). External substitution
rule for every bullet below: read `backend: external`
with `external_claim_window_secs` and `grader_prefix`
where the example shows the Muse fields, `--watcher
external` and `external.alive` where it shows `--watcher
muse` and `muse.alive`; other external deltas are noted
in place.

### Enabling

Select the backend in the `agent:` section of the config:

```yaml
agent:
  backend: muse
  # Required on every backend: the daemon cleans specs with
  # this image's spec-cleaner in an isolated container (no
  # worker variant cleans); config load refuses without it,
  # and a live daemon without podman refuses at startup.
  container_image: localhost/freshcrab-worker:latest
  # Optional; default 1200 (20 minutes).
  muse_claim_window_secs: 1200
```

- `backend: muse` makes Muse the primary. `backend: auto`
  keeps opencode primary and falls back to Muse only on a
  declared LLM outage; `auto` never selects `external`.
  `auto` carries the full opencode-side load requirements —
  priced model, container image, workdir root, non-empty
  `egress_allowlist`, and an opencode command — so
  `backend: auto` alone refuses config load.
- A handover-only muse or external section needs the
  container image (above) but no model, workdir root, or
  egress allowlist; external also requires `grader_prefix`. Setting those fields
  with a valid model shape (no whitespace, `:`, or `=`)
  plus a non-empty `egress_allowlist` configures the
  opencode fallback used when the Muse backend is declared
  down; setting them without the allowlist refuses config
  load. An unpriceable model shape (whitespace, `:`, or
  `=`) does neither: the section loads handover-only with
  no fallback and no refusal, so a watcher outage falls
  through silently — check the model shape if the
  fallback never engages. With the default `opencode`
  command those fields also configure the daemon grader,
  so with nonzero observer action-unit estimates the
  model must also be priced, or config load refuses
  instead of configuring the fallback; an explicit
  non-opencode `command` (the Muse or external watcher
  shape) leaves the grader unconfigured, and an unpriced
  model then loads instead of refusing.
- The claim window (`agent.muse_claim_window_secs`, default
  20 minutes, minimum 1) is how long a handover may stay
  `requested` with no fresh watcher liveness signal before
  the backend is declared down. It is not a worker timeout:
  the run backstop is `agent.max_run_secs` (default
  6 hours), past which the daemon revokes the run.
- The watcher itself is operator-run — the daemon never
  starts it. Each watcher cycle it reports liveness
  (`freshcrab --config <config_path> --queue <queue_path>
  --live heartbeat --watcher muse`, which touches
  `<data-dir>/handover/muse.alive`; only the mtime is
  read), claims `requested` handovers by rename, runs the
  worker and the independent OCR delegate, and attests
  `completed` or `failed`. If `muse.alive` is not being
  touched, the backend will be declared down as soon as a
  handover ages past the claim window.

### What healthy looks like

- `freshcrab status` shows the item `in_progress` with a
  current step (`branch`, `bump`, `build`, `validate`,
  `file`) and no stale flag; the worker heartbeats at
  every step boundary and at least every 10 minutes inside
  a long step. Muse and external workers have no console
  replay — the stored heartbeat and item history are the
  record (see Follow a worker).
- In `<data-dir>/handover/`: `muse.alive` has a fresh
  mtime, a claimed run shows as `<run_id>.claimed.json`,
  and a finished run's handover reads `completed` until
  the daemon collects it, after which it stands archived
  at `done/<run_id>.json` reading `collected`. A `requested` file
  younger than the claim window, or older with a fresh
  `muse.alive`, is a busy watcher queueing internally, not
  an outage — the item stays queued with no fallback.
- The completion carries `verdict: null` and null
  `tokens_*`/`model` (a Muse worker cannot meter itself;
  the daemon commits the observer's estimate), and the
  verdict sidecar names `muse-ocr-delegate:<run_id>` and
  the completion's gate-stamp tree. External instead
  carries its metered counts and model when it reports
  them (null accepted when it does not), and its sidecar
  grader is `{agent.grader_prefix}:{run_id}`.

### Recovery by parked state

Do not hand-edit handover, completion, or verdict files
to unpark a run, and never write a verdict for a worker:
collect binds only the grader string and the gate-stamp
tree, both readable from the handover and completion,
so a correctly bound hand-made pair would file — that
is exactly what the role separation forbids. Restore
the watcher, or cancel and
retry the item (see Cancel a worker or retry a cancelled
update), and let the daemon's reclaim and escalation paths
run.

- **Unclaimed past the claim window.** With a fresh
  `muse.alive` this is a full watcher: nothing to do, the
  item waits. With a stale or absent signal the backend
  is declared down: new dispatch falls back to opencode
  when configured and not itself down (a declared LLM
  outage marks it down, and dispatch then refuses and
  escalates instead of falling back), otherwise live
  execution refuses and entries escalate rather than
  piling onto the dead backend. Fix the watcher (it must claim by rename and
  touch `muse.alive` every cycle); once liveness is fresh
  the backend is up again for the next dispatch.
- **Claimed with no completion.** `claimed` means accepted,
  not started — the run may be queued inside the watcher.
  The first progress heartbeat proves it started. No
  progress for 30 minutes reads as stale; collect routes
  a stale claimed run with no completion as stuck and
  respawns or parks it within the handoff cap and budget,
  escalating only when those are spent, and a lock with no
  progress is reclaimed once over 1 hour old. Past `max_run_secs` the
  daemon revokes the run. Operator action: check the
  watcher and worker; if the worker is gone, let the
  stale/escalation path run or cancel the item — do not
  start a replacement by hand.
- **Completion without verdict (or verdict without
  completion).** The daemon never files on half a pair.
  Which route collect takes — park, stuck respawn/park
  within cap and budget, or escalation — depends on
  which half is missing and on attestation; the routing
  table is the contract in `docs/handover-watcher.md`.
  Operator action depends on the route: for a parked,
  unattested half pair, restore the watcher/delegate so
  the missing half is produced against the exact final
  tree; for an attested-completed handover missing a
  half collect has already crashed it and cleared the
  spawn, so producing the missing half does not
  re-collect that run — let the routing run, then cancel
  and retry if it escalated. A stale verdict without a
  completion has not routed yet while the lock and
  `started_at` are fresh and the pair is unattested:
  collect parks without reading the sidecar, and
  producing the completion can still collect the run;
  attested `completed` with the completion missing
  crashes and clears the spawn regardless of freshness. Do not hand-write the missing half.
- **Revoked run.** The daemon wrote `revoked` (cancel,
  `max_run_secs`, or reclaim); the watcher must stop the
  worker and report the terminal stop. A watcher-attested
  `completed` pair after the revoke follows normal
  collection and may still file; triage escalation is for
  a finished run the watcher never attested. A claimed
  handover needs that terminal watcher update — a revoke
  or a missed heartbeat alone is insufficient — with
  exceptions that move without it: reclaim-revoked runs
  without a completion clear the spawn and requeue after
  the attestation window, and any revoked run (cancel
  included) with an unattested completion sidecar
  escalates for triage once that window passes, unless
  the completion is unreadable or invalid (crash path)
  or has vanished (parks). If
  the update never lands, restore the watcher; after
  `max_run_secs` from a cancel request the item shows
  **NeedsReview** with exit unconfirmed. The run's build
  cache is deleted only after the terminal stop is
  confirmed, but daemon-side cleanup reaches the worker
  host only with a shared data-dir mount at the same
  path, so a lingering `target/` under
  `<data-dir>/worktrees/freshcrab-muse-<run_id>/` does
  not by itself prove the stop is unconfirmed; external
  workers clone in a container temp dir and never use
  that path.
- **Verdict refused (wrong tree, wrong grader, metered
  tokens).** Fail-closed without filing: a sidecar
  grading another tree, a grader other than
  `muse-ocr-delegate:<run_id>` (external:
  `{agent.grader_prefix}:{run_id}`), a completion
  carrying its own verdict, or reported `tokens_*`/`model`
  on a Muse completion (it cannot meter itself) each
  refuse; whether collect parks, routes stuck, or
  escalates depends on the cause and attestation (the
  contract in `docs/handover-watcher.md`). Before
  attestation, the delegate re-grading the exact final
  tree fixes a wrong-tree sidecar; after collect has
  escalated, cancel and retry the item (a new run).
  Metered-token reporting belongs to the external
  backend, whose completion carries its metered counts
  and model when reported.
- **Watcher down.** Symptom: `muse.alive` stale, handovers
  stuck `requested` past the claim window, new dispatch
  falling back to opencode or refusing. A claimed run
  with no completion stales and routes as stuck above —
  respawned or parked within the handoff cap and budget,
  escalating only when spent — because the daemon cannot
  tell a dead watcher from a dead worker. A claimed run
  that did finish moves without a terminal watcher
  update: an attested pair collects and may file; a
  valid completion with a missing sidecar parks with a
  heartbeat only while not yet attested (attested
  `completed` missing the sidecar crashes) and then
  escalates past the backstop or on an invalid
  `started_at` (a cancelling entry that reached collect
  — phase resolved completed or failed — or a cancelled
  entry parks past it without a heartbeat, other
  cancelling phases diverting to cancellation handling
  or, with no cancellation collection to make,
  continuing with no handling;
  external with an unbound
  grader escalates at merge and never parks); a valid
  completion with a present readable unattested sidecar
  parks with a heartbeat the same way — including
  external with an unbound grader, since that park
  precedes the grader-binding check (a malformed
  sidecar crashes on the read, attested or not); an own-verdict or
  unattested-steps completion with a present readable
  unattested sidecar parks
  the same way, escalates at merge at once with no
  sidecar while unattested, escalates at merge as an
  attested pair, and crashes attested `completed` with
  no sidecar; an invalid or metered completion
  crashes. Restart the watcher; it resumes
  claiming `requested` files and reporting liveness. A
  claimed run with no completion that is neither stale
  nor reclaim-revoked still needs its terminal update
  before its item moves.

The chained handover collector integration test
covers the collect path in testing mode over simulated
watcher output (requested, claimed, completion,
verdict, collect, no-op recollect); no watcher logic
runs in it, and a live daemon run with a real watcher
is not covered.

## Cancel a worker or retry a cancelled update

Open the package in `freshcrab-ui` and check the instance and run ID.
Loopback-only mutations require the attested loopback caller.
Choose **Cancel Worker** and confirm. Refresh the item after the next live
cycle. **Requested** means the daemon saved the request, not that the
worker stopped. **Uncertain** keeps the assignment and spawn for another
check. Do not start a replacement by hand. A claimed handover needs a
terminal watcher update; a revoke, a missed heartbeat or a sidecar alone
is insufficient. An unclaimed request moves to `<run_id>.cancelled` in
the handover directory. Keep that receipt for recovery across a restart.
After `max_run_secs` from the request, **NeedsReview** means exit is
still unconfirmed. At that deadline the daemon escalates an accepted
stop signal to SIGKILL once; a worker still running after the accepted
force kill stays in **NeedsReview**. Check the recorded worker, restore the watcher and
let it report the matching run's terminal state. The planner keeps
checking and retains the assignment. If Podman confirms exit but the
kill or completion evidence is inconclusive, the planner instead
escalates for a human decision at that deadline. Verify the run log
and any submission before resuming.
A completion that wins the race follows normal collection
and may still file. Cancellation never withdraws a submission.

After **Cancelled**, choose **Retry Update** to return eligible work to
normal scheduling with fresh checks. Retry does not lift a wait, resolve
a human decision or clear a filing intent. If a filing has started, use
the normal submission reconciliation path instead. Paused, report-only
and dry-run configurations refuse both actions. A conflict means the item
or queue changed: reload and check the current run before trying again.

For direct requests from a loopback client, fetch
`GET /api/entry-view?package=…&instance=…&created_at=…` for the current
entry. POST the object under `worker_control.cancel` or `worker_control.retry`
unchanged to `/api/item/cancel` or `/api/item/retry`, respectively, with
`Content-Type: application/json` and `Freshcrab-Worker-Control: 1`.
If the action is absent, refresh the item and check eligibility. The header
identifies the protocol; it never replaces the peer or origin checks.
Older UI proxies cannot supply it. Upgrade the UI to enable these actions.

## Pause via the kill switch

Set `kill_switch: true` in `config.yaml` and restart the container.
The watcher prints "kill switch is on: pipeline paused, nothing
queued." and exits without doing anything. Set it back to `false` to
resume.

## Project hygiene

`freshcrab hygiene` sweeps a project for two kinds of staleness and
prints the findings as JSON. The CLI is report-only by default: the
sweeps read only and change nothing on OBS — nothing is deleted or
removed. `freshcrab hygiene --enforce` starts the enforcement run on
demand instead: the same sweep-plan-notify-enforce body the daemon
runs, dry-run by default (`--live`, before `hygiene`, runs it live). The kill switch
pauses the run like the pipeline. The enforcement run prints what it
did as JSON and exits 1 when an entry failed to enforce, or when the
sweep itself failed to run. A kill-switch pause is not a failure: the run exits 0 with `ran: false`. The run reads and writes the queue store
(first-seen records, last-run time): pass `--queue` when the daemon
uses a non-default store, or the starter reads the default
`queue.json` instead of the daemon's state.

The daemon enforces the same findings on its cleanup triggers
(timer, threshold): a qualified entry is notified once and
first-seen, and removed once it has stayed qualifying through a
7-day grace period — a stale package is deleted (never with force,
so geectl refuses a delete with open submit requests) and an
obsolete repository is removed from the project meta. Enforcement
runs only when the daemon is live (dry-run off and `report_only`
off); otherwise the due entries are listed and nothing is removed.
A failure on one entry is logged and the rest still run, and the
failed entry keeps its first-seen record, so it is retried at the
next cleanup trigger. Enforcement needs a notification channel:
with no webhook configured, first-seen is never recorded and
nothing becomes due, so nothing is enforced.

```sh
cargo run -- hygiene --project devel:languages:python
```

`freshcrab hygiene --rebuild-plan` prints the dry-run leaf rebuild
plan instead of the findings: stale succeeded leaf packages (dirty
result cell, no dependents in the cell) per project as JSON, capped
at 32 listed and 128 dependent checks per project, with truncated,
non-leaf, and unproven counts. It plans only and never triggers a
rebuild, and it cannot combine with `--enforce`.

`freshcrab hygiene --rebuild-trigger --rebuild-state <path>` records
each stale leaf sighting in the state file and triggers a rebuild
only for a leaf observed stale at least 7 days apart and still
stale, capped at 8 triggers per project per run. OBS marks dirty
cells for re-scheduling and carries no dirty-since timestamp, so
the recorded sightings are the persistence proof; a leaf that
resolves on complete evidence forgets its clock, and incomplete
(truncated/unproven) plans never prove absence. Dry-run is the
default: would-trigger only, with state in the `<path>.dry-run`
shadow fork seeded from the live file. Live triggering needs
`--live` before `hygiene` (or `dry_run: false` resolved the usual
CLI > env > config way) with `report_only` off and testing off:
`report_only` (the default) and testing keep triggering dry
despite `--live`, like `--enforce` — the run lists would-trigger
leaves and records sightings in the resolved namespace (the live
state file under `--live`, the shadow fork in dry-run), so the
first week of live runs only accumulates sightings and triggers
nothing. The state path must not end in `.dry-run`; that suffix
names the shadow namespace and is refused in both modes, and a
dry-run refuses to seed its shadow from a live file that is not a
regular file instead of previewing empty. There is no time
override flag; the run reads the real clock. A corrupt state file,
a backwards clock, or any sweep failure refuses the whole run
before anything triggers, and execution stops at the first trigger
failure. Triggered leaves are forgotten and the store re-saved
per project before the next project triggers, so a still-stale
leaf starts a fresh 7-day clock instead of re-triggering. If
that re-save fails, the report still prints (with
`persist_error` naming the triggered leaves' re-trigger risk),
later projects are not attempted, and the run exits 1; repair
the store before the next live run, which may otherwise
re-trigger those leaves.

With no `--project` flag the projects come from the authenticated
user's project-level maintainerships on OBS, listed once per run
through geectl's membership list, minus the `hygiene_projects`
exclusion list in `config.yaml` (empty by default: nothing is
excluded). On a lookup failure nothing is swept that run.
The sweeps need OBS credentials
(`GEECTL_OBS_USERNAME` / `GEECTL_OBS_SSH_KEY`, or the alias
forms; OBS authentication is SSH-only):
the build results and the request search are authenticated reads,
and without them the run fails closed. Discovery with no
`--project` needs the acting login the Signature credential
carries; explicit `--project` is the alternative.
The package list comes from geectl's authenticated read, so a project that
is not visible to these credentials cannot be swept — the run fails instead of
reporting an unchecked result.

- **Obsolete repositories.** A repository whose build path targets
  a project or repository that is not found: the target project
  is not found (404 — gone or not visible to these credentials),
  or the target project exists but carries no such
  repository. Each finding names the repository, the path, and the
  reason.
- **Long-broken packages.** A package with settled failure evidence
  in every repository that counts for it — a failure in a settled,
  clean cell; missing, neutral, waiting, dirty, or successful
  evidence vetoes the listing — that has not built successfully in
  90 days on any failing architecture or multibuild flavor, and was
  never integrated — no accepted submit request ever came from the
  project or a branch of it. A package in Factory counts Tumbleweed
  among its repositories; a package only in the devel project does
  not — failing on Tumbleweed is fine as long as it builds on the
  older releases. Each finding names the package, whether it is in
  Factory, the failing repositories with their codes, and the last
  successful build time (or none).
- **Broken packages and aging.** The report's `broken_packages`
  lists every package failing in every counting repository, long-
  broken or not, each with a disposition (`long_broken`,
  `integrated`, `not_sustained`), plus `partial_repository`
  packages failing in only some counting repositories while still
  building in the rest (named in `healthy_repositories`); the
  top-level `aging` view orders them oldest first with age
  buckets. Integrated and partial packages are dated from job
  history up to 32 per project each; the rest are listed undated
  and counted in `dating_truncated` / `partial_dating_truncated`,
  with no age claimed. Not-sustained packages are dated
  completely past the sustained-duration veto up to 32 per
  project; past that their dating stops at the veto, counted in
  `not_sustained_dating_truncated`, with no age claimed.
  Partial packages feed no enforcement.

## Check a forward with `freshcrab forward-check`

`freshcrab forward-check <package> [--instance <i>] [--json]`
prints the autoforward gate verdict and the forward verdict for
one package, from live OBS reads — the same reads the submitter
judges its candidates by, without a request record — and exits
with the gate verdict's code. It is read-only: it files nothing
and writes nothing, reads no freshcrab config, no queue store,
and no ruleset, and the kill switch never blocks it. The project
is discovered from Factory's own devel lookup, so it is the
devel project by construction.

```sh
freshcrab forward-check tmux
# package: tmux
# project: utilities
# instance: default
# gate: NOT_YOURS (the caller holds no maintainership the gate accepts)
# forward: FORWARDED (already forwarded)
```

Exit codes are the skill's `autoforward-gate.sh` mapping, one per
gate verdict:

| code | gate verdict | meaning |
| --- | --- | --- |
| 0 | ELIGIBLE | unattended accept + forward of an own request may proceed |
| 3 | BLOCKED | an explicit reviewer role is set |
| 4 | NOT_YOURS | the caller holds no maintainership the gate accepts |
| 5 | UNREADABLE | the project or package could not be read |
| 6 | WRONG-DEVEL | the project is not Factory's devel project for the package |
| 2 | USAGE | the gate was called wrong, or the CLI usage was wrong |

`--json` prints the same fields as JSON (`package`, `project`,
`instance`, `gate`, `gate_reason`, `forward`,
`forward_reason`); `project` is null when no devel project could
be found. `--instance` names a geectl instance alias; an unknown
alias is a usage error (exit 2), an unscannable one or one
without OBS credentials is exit 1.

A failed read is UNREADABLE, never ELIGIBLE: a failed meta read,
an undecidable state (over-limit open requests, a truncated
declined page), no acting login (the selected OBS credentials
provide no username, so maintainership cannot be judged),
or no devel project for the package all read UNREADABLE with exit 5, and the
forward reads UNKNOWN. WRONG-DEVEL cannot arise here: the
project comes from Factory's own devel lookup. The check does
not consult the review queue, so a FIXABLE hold on a review
record is not reflected — the submitter's verdict is HOLD there.

The check needs OBS credentials
(`GEECTL_OBS_USERNAME` / `GEECTL_OBS_SSH_KEY`, or the alias
forms; OBS authentication is SSH-only): without them the OBS
client cannot be built and the run exits 1. The Signature
credential carries the acting login maintainership is judged
under; a password or API-key credential is refused and never
presented.

## Change updater scope

Open **Updater Scope** (`/scope`) in `freshcrab-ui`. Reading scope, previewing
and applying changes require a loopback caller at the UI — a loopback peer,
or the attested loopback-publish source of a host-loopback published
container port (`FRESHCRAB_UI_LOOPBACK_PEERS`, or the
compose UI's `--discover-loopback-peers` default-route
discovery; only container-bridge-shaped peers attest, a
192.168 host-LAN gateway needs
`FRESHCRAB_UI_LOOPBACK_DISCOVERY_ACK=1` (the shipped compose networks pin 172.31.89.0/24 and 172.31.90.0/24; the silent shapes are only those two /24s — every other shape, including the docker default bridge 172.17.0.0/16 and the podman default 10.88.0.0/16, needs the ack or pinned peers, and a subnet collision on the host is resolved by overriding both networks together; with the ack, discovery attests gateway and own address on every default route — private/link-local IPv4, ULA/link-local IPv6 — and public addresses never attest), and each
candidate logs its interface and metric) — with a local `Host` (`localhost`, `127.0.0.1`
or `[::1]`, with optional port) and no forwarded headers: a DNS-rebound
site reaching loopback under its own name is refused, and a reverse
proxy's forwarded headers void the attestation, so signed-in remote
peers are refused 403 with that explanation in the response. The UI
attests its validated loopback caller to the daemon server-side, so the
bridge deployment needs no host networking. The same loopback-only rule
and message cover update-check, worker cancel/retry, and the
releaser role switch.
**Apply Change writes the config file even in dry-run mode.** Use **Preview
Change** to inspect the impact without writing. For example, choose
**Add Exclusion**, enter `vim`, and select **Preview Change**. Check the
mode and affected entries before choosing **Apply Change**. Exclusions
win. A nonempty `packages` list is explicit, including read-only repository
selectors shared with review discovery. Removing its last entry switches
to maintained-only, or **all Factory** if `watch_all_packages` is on.
Possible expansions require a separate confirmation.

`GET /api/scope` returns the validated scope, revision and read-only
`override_reasons`. A skip shows its configured reason instead of other
rules. Otherwise the view summarizes tracking, version limits and
lockstep partners. Edit overrides in the config file; a scope change
that would invalidate one is rejected.

For direct requests to the daemon, connect over loopback and send
`Content-Type: application/json` and `X-Freshcrab-Scope: 1` on both POSTs.
The header identifies the protocol, not a credential. The current UI adds
it after checking the caller; older UIs cannot forward it and receive 403
until upgraded. Browser requests must still be same-origin.

POST JSON to
`/api/scope/preview`, for example
`{"revision":"<revision>","edit":{"add_exclusion":"vim"}}`. POST to
`/api/scope/apply` with that exact object as `proposal`, the returned
`confirmation` string and `confirm_expansion` (true for an expansion).
Reload and preview again after a 409. A busy cycle or writer, invalid
config or failed save can return 503; check disk state before retrying.
Browser writes require the same HTTP origin; use the local listener.

Preview checks queued entries, Factory forward sources (including
deferred, escalated and terminal own-change records) and contributor
review records whose acting eligibility changes. Narrowing the scope
stops classification, verdict recording, handover dispatch, fix
routing and comment/accept actions on records that leave scope;
the next discovery re-check retires still-open out-of-scope
OBS/Gitea records to terminal (never deleted; human-decided and
escalated records stay), so a redeploy with a narrower scope
rescopes the stored queue without a state reset. A forward's possible
destinations combine its
`before_candidates` or `after_candidates` with `shared_candidates` when
`before_shared` or `after_shared` is true for that side. The next cycle resolves maintainer and renamed-package
mappings against OBS; preview makes no live lookups.
The daemon reloads at the next cycle and checks queued work against the
new scope and that pass's maintained set before dispatch. Out-of-scope
entries stay queued. In every mode a CLI package list limits dispatch
and submission to those names, intersected with config scope. An empty
list on the CLI admits nothing for that pass.
Review-generated Hotfix work uses its originating repository selector.
The router escalates idle fixes with missing or stale review provenance,
keeping the handoff for triage. A new grade can route next cycle.
Running work continues. Out-of-scope direct filings and Factory forwards
wait until eligible again. Bound fixes and forwards accept a bare package
or the full repository. Review discovery still requires a qualified selector
for an explicit repository match. Apply does not cancel workers or retract filings.

The daemon reads symlinked configs, but Scope and `prioritize` require
the real file path so both writers lock the same file. Mount a writable
config directory for editing. A read-only file, a single
bind-mounted file that cannot be replaced, links or incompatible ownership
prevent replacement. Writers refuse extended ACLs on the original or
inherited by the replacement, and refuse when the replacement would
drop extended attributes or a MAC label the original carries. They check
POSIX access ACLs on Linux and
native ACLs on macOS. An unsupported or unreadable ACL probe blocks
replacement because mode bits alone cannot establish equivalent access.
Scope and priority writers share `<config>.guard.lock`
and check the original bytes before rename. External editors that ignore
the lock can still race the final check and rename; avoid concurrent edits.

## Read the queue

The watcher prints the feed as JSON — the versioned envelope
documented in `docs/report-only-feed.md`:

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
    "verdict": "complete",
    "checked": 1,
    "failed": [],
    "lost_sources": [],
    "undetermined": [],
    "warnings": []
  },
  "save_failed": false,
  "review_classification": null,
  "paused": false
}
```

`target` is the distribution (`factory` or `leap-<version>`; see
`docs/leap-and-cve.md`). `kind` is
`routine` (version bump), `security` (CVE-driven), or `hotfix`
(fix work for a FIXABLE review record); security entries dispatch
first, then hotfix, then routine. The persistent queue
state file (`queue.json`, written by the queue module) holds the
same entries plus `created_at` / `updated_at` and the full status
set: `pending`, `in_progress`, `done`, `blocked`, `escalated`.
Filed entries also carry `sr_id` (the OBS request id) and security
entries carry `cves` (the CVE ids they fix); the dispatcher counts
`sr_id` entries filed today for the daily SR cap. `blocked` and
`escalated` entries need a human (see `worker/brief.md` for what
escalates).

Only one writer runs at a time: the queue takes an exclusive lock on
`<queue>.lock`, held until the process exits. A second writer (a
manual run racing the scheduled one, or the same process opening the
queue twice) fails fast with a lock error and exits 1 — that run is
skipped, not partial, and nothing is lost. Just re-run it; the next
scheduled run picks the packages up.

## Hotfix arrivals

A hotfix arrival means a review record was graded FIXABLE: an
OCR/review-graded low or nit, confined to the item under review.
The Factory forward for that submission is held while the target
still equals the reviewed source; a superseding PASS or BLOCK
verdict clears the hold and the hotfix membership. The fix work is
queued as a `hotfix` entry (see Read the queue) and dispatched
ahead of routine work, behind security work, through the LLM
handoff. The arrival notifies once per arrival (see Credentials);
a re-arrival after a PASS notifies again. A hotfix record still
gets the self-filed cooldown recorded, but the cooldown never
holds it back.

Nothing needs doing for an arrival: the hold, the queueing, and
the dispatch are automatic. Watch the `hotfix` entry in the queue:
while it is `pending` the fix work is queued; `blocked` or
`escalated` means it needs a human (see `worker/brief.md` for what
escalates).

## Validator freshness at accept

Before an accept posts, the accept stage re-proves the trees the
validator run graded: the source re-listed at the reviewed
revision, the target re-listed at current, the registry re-run on
the fresh trees when either moved. An accept refused on that
re-prove is refused for the run only — nothing is broken, and the
next cycle re-grades the submission and classifies it again. A
submission whose run never graded, or whose graded tree cannot be
proven, escalates for a human decision instead; that one needs a
human, the refused accept does not.

## Tools in the container

geectl, rpmcrab, spec-cleaner and open-code-review are
pinned to exact versions in the Dockerfile (crates.io / PyPI /
npm), so distro rebuilds cannot change tool versions. The
Tumbleweed base floats on `latest` (rolling distro); the quadlet build stage too; its runtime is digest-pinned
openSUSE BCI minimal. Distro runtime libraries come
from zypper; spec-cleaner's rpm-matching dependencies are
distro-sourced to match the image's rpm. The image build asserts
the exact pinned versions. Dependabot cannot see the version
ARGs: the weekly maintenance workflow's tool-pin bump bumps pins
behind their registry and opens a PR; pins ahead of their registry
are left untouched. Freshness fails on a pin differing from registry
latest, or a digest on the Tumbleweed base.
The agent invokes the tools by name, except spec-cleaner: cleaning is a daemon step in an isolated container from the configured image, and no worker variant runs it.

| Tool | What it is | How the agent invokes it |
|---|---|---|
| `rpmcrab` | the linter | `rpmcrab --format json <rpm>` — target 0 errors / 0 warnings; the `summary.metrics` object rides the completion file |
| `spec-cleaner` | the spec cleaner | daemon only: isolated container, full mode at collect; never invoked by a worker |
| `geectl` | the OBS client | branch, build, and commit — through the daemon broker (`freshcrab worker-obs …`) in the opencode container, which holds no OBS credential, and through the geectl equivalents on a trusted Muse/external host; the worker never files (`geectl request file` is the submitter's, daemon-side) |
| `ocr` | the review grader (open-code-review) | the agent runs it over the final diff |
| opensuse-packaging-skill docs | the packaging skill (fetched at build time, tag v4.12.1) | read at `/usr/share/doc/freshcrab/opensuse-packaging-skill/` — `SKILL.md` first, then the `references/` section for the block in progress |

The skill docs are NOT in this repo. They are fetched at image build
time from tag v4.12.1 of openSUSE/openSUSE-packaging-skill (see the
`ARG PACKAGING_SKILL_TAG` / `ARG PACKAGING_SKILL_SHA` in the Dockerfile —
the build verifies the clone matches the pinned SHA, so a tag that moves
fails the build) and copied into the image.
Apart from the pinned tools, they are the only thing in the image
that is not a distro package.
The tag is bumped by the weekly maintenance workflow's skill-tag
pin bump (`.github/workflows/maintenance.yml`), which opens a PR when a new
tag is released — Dependabot cannot track a git tag fetched in a
build stage.

## Worker image (live executor)

The agent runtime is deployment configuration: it runs outside
the freshcrab image, in another container or VM, or via the Muse
backend (which never invokes opencode; see Muse backend
operations above). The freshcrab worker image
carries the pinned tools only. Build it from the Dockerfile:

```sh
podman build -t localhost/freshcrab-worker:latest -f Dockerfile .
```

An opencode deployment points `agent: container_image` at its own
externally supplied agent image, not at this tools image. The
image carries every tool in the table above, and the build verifies
the executable inventory separately from that table: `rpmcrab`,
`spec-cleaner`, `geectl`, `ocr`, `freshcrab`
and `git` must be present; five of them — `ocr`,
`freshcrab`, `rpmcrab`, `spec-cleaner`, `geectl` —
must answer `--version`; every pinned tool must answer with
exactly the pinned version; `geectl --help` and `rpmcrab --help`
must succeed; and spec-cleaner must clean a real smoke spec in
full mode (`-i --remove-groups --suse-copyright`) using the
distro python-rpm-spec and rpm Python bindings from system
site-packages, with the bindings version equal to the distro rpm
version, or the build fails. The resolved tool versions are
recorded in the image
at `/usr/share/doc/freshcrab/worker-tool-versions.txt` (written by
the build's smoke-test step), so a later regression is traceable
without rebuilding to inspect.

Spec-cleaner's rpm-matching dependencies are distro packages; the
pinned tool code and the packaging-skill docs come from outside
the distro. The image sets `OCR_NO_UPDATE=1`: the tool otherwise
updates itself in the background.

No agent runtime or provider credential is in the image. Agent
credentials belong to the external agent deployment and are injected
there at run time; the freshcrab image never carries key material.

To re-check the inventory of a built image without rebuilding
(compare the pinned versions against the Dockerfile pins):

```sh
podman run --rm --entrypoint sh localhost/freshcrab-worker:latest -c 'for tool in rpmcrab spec-cleaner geectl ocr freshcrab git; do command -v "$tool" >/dev/null || { echo "$tool missing" >&2; exit 1; }; done; geectl --version; rpmcrab --version; spec-cleaner --version; cat /usr/share/doc/freshcrab/worker-tool-versions.txt'
```

## Credentials

Secrets stay outside the image. The OBS and Gitea credentials,
the GitHub and GitLab tokens, the Bugzilla/Redmine/Jira source
keys, the webhook URLs and the agent provider key are injected
at run time:

- **In the container:** pass environment variables by name,
  e.g. `podman run --rm -e GEECTL_OBS_USERNAME freshcrab ...` with the values pre-exported, and mount the SSH key file.
- **In CI:** GitHub Actions secrets.

Every run, report-only included, needs OBS credentials: since geectl 0.4.0
no anonymous OBS client is built, so the Factory and devel-project reads
are authenticated reads. OBS authentication is SSH-only. The credentials
for the default instance resolve through geectl's per-URL resolver
(`EnvObsAuth::credentials_for_url`) over the config file's `[instances]`
table and the environment, so the alias variables work the same for the
watcher, the pipeline, and the review queue — and only a username with
an SSH key (`GEECTL_OBS_USERNAME` / `GEECTL_OBS_SSH_KEY`, or the alias
forms; the key value is a private key file path, a public-key file whose
companion private key or agent signs, or an agent-held key fingerprint)
is accepted. Register the public half with the identity provider first
(SUSE ID: Settings, Credentials, Keys) or OBS rejects the signature.
A password pair, an API key, a bare SSH key with no username, or a blank
username resolving on its own is refused at resolution and never
presented: presenting a password risks an account lockout, and an
API key carries no acting login to bind filings, branch projects
and adoption to. Unset `GEECTL_OBS_PASSWORD`/`GEECTL_OBS_APIKEY`
(and their `_FILE`/alias forms) entirely as migration hygiene; a
password beside an SSH key in one scope is refused even when
blank, while an API-key variable left beside a winning Signature
credential is shadowed — ignored, never presented and never
forwarded to a worker. Without credentials the OBS client
cannot be constructed at all
(`MissingCredentials`), so the run fails at startup ("cannot build the
OBS client") before any package is processed — there is no per-package
anonymous dedup search, and no package is queued on an unchecked dedup.
The open-submit-request dedup check uses the OBS search API, which has
no public equivalent. Filing a submit request needs the Signature
credential too, and its username is the acting login: a configured
`home_project` must equal `home:{username}`, and adoption, stranded and
direct-submit judgements never abstain on a missing identity. Geectl
never reads an oscrc file, so no credential file is mounted. Pass the
username by name and mount the key:

```sh
export GEECTL_OBS_USERNAME=<username>
export GEECTL_OBS_SSH_KEY=/path/to/obs-key
podman run --rm -e GEECTL_OBS_USERNAME \
  -v "$GEECTL_OBS_SSH_KEY:/run/secrets/obs-key:ro,z" \
  -e GEECTL_OBS_SSH_KEY=/run/secrets/obs-key \
  -v "$PWD/config.yaml:/app/config.yaml:ro" freshcrab --packages foo
```

Host-path variables — the `_FILE` variants and the SSH key —
stay in the daemon: the worker container receives no OBS
credential name, file, agent socket, or geectl config, and OBS
operations go through the daemon broker (see below). A
Signature private key file therefore needs to be readable only
by the daemon user, never by the worker container user.
Blank geectl credentials are rejected, not read as
unconfigured: a blank username beside an SSH key refuses, and
a blank password beside an SSH key refuses by presence — unset
the password variable entirely. A shadowed API key beside a
winning Signature credential is ignored, never presented
(unsetting it is migration hygiene).

Logging excludes the values. Without them the run fails at startup as
above, and any live filing attempt fails loudly.

The GitHub and GitLab tokens (`GITHUB_TOKEN`, `GITLAB_TOKEN` for the default host, `GITHUB_TOKEN_<HOST>` / `GITLAB_TOKEN_<HOST>` per host) are
passed the same way (`-e GITHUB_TOKEN`, with the value pre-exported). Without a token the
forge registers inert and polls nothing; without the repo list the
GitHub source does the same. A rejected token fails the poll for
that forge with a fixed "token rejected" string and the other
forges still poll.

The Gitea token (`GEECTL_GITEA_TOKEN`, per-instance
`GEECTL_GITEA_TOKEN_<ALIAS>`) is passed the same way. Unset, the
Gitea arm reads unconfigured; set blank, geectl rejects it rather
than reading it as unconfigured, and the daemon records a Gitea
credential misconfiguration with that arm unscannable — there is
no blank placeholder for it. The `_FILE` variants are host paths
and are not passed into the container.

Per-instance alias variables alone do not create an instance:
aliases come from the geectl config file's `[instances]` table,
read from `$XDG_CONFIG_HOME/geectl/config.toml` (or
`~/.config/geectl/config.toml`). In the container, mount that
file read-only and point `XDG_CONFIG_HOME` at its parent, e.g.
`-v "$PWD/geectl:/etc/freshcrab/geectl:ro,z" -e
XDG_CONFIG_HOME=/etc/freshcrab`; without it an alias's
credentials are never enumerated and that instance is never
polled.

The source keys are `BUGZILLA_API_KEY`, `REDMINE_API_KEY` and the
`JIRA_USER` / `JIRA_TOKEN` pair, passed the same way. Blank or
unset reads as unconfigured: Bugzilla falls back to public reads,
and a half-configured Jira pair reads as no credential.

Host resolution and the worker broker are different steps. On the
host, the daemon resolves each instance's credentials through the
per-URL resolver above and constructs its OBS clients with them.
The opencode worker container receives no OBS credential at all:
no `GEECTL_OBS_*` name, no credential file mount, no agent socket,
and no geectl config mount. Instead the daemon serves a per-run
broker on a Unix socket in the run workdir and stamps the
assignment at spawn (plan arm, resolved instance URL, package,
devel project, branch project, release project). The worker
runs `freshcrab worker-obs <operation>`; the per-run token in
its environment authorizes only the typed operations for that
assignment (branch, maintenance-branch, prjconf-show/set,
checkout, commit, build-display, build-log, rebuild,
download-rpms, list-repositories,
ensure-specified-repository, source-files,
gate-stamp-identity), and the daemon executes them with its own
credential through geectl's typed library. That credential
is the SSH-only Signature credential: a password or API-key
resolution refuses the operation and latches the broker,
never presented. Branch vs
maintenance-branch is authorized from the stamped arm
(Factory / SLE-OBS / Leap-Gitea): a git-maintained Leap plan
carries the release project only as its
specified-repository baseline and cannot run either OBS
branch operation, an SLE incident plan runs
maintenance-branch only, and a Factory plan cannot run
ensure-specified-repository. A request
names no project or package, so a compromised worker cannot
reach another project, file a submit request, or read the
daemon credential. No new operation starts after the run
deadline or after the broker stops (spawn cleared or merged
away, replacement broker); an operation already executing
runs to completion and is not cancelled. Nothing watches
container exit: a worker that exits before collect leaves
the socket serving host-side until collect clears the spawn
or the deadline passes. A daemon restart orphans the socket
and the worker's next broker call fails closed. An unresolved branch project fails the spawn closed
before anything is written, because the worker holds no
credential to resolve one with.

The checkout lands at geectl's percent-encoded
`checkout_target` under `checkout/`; the checkout result's
`path` is the directory to edit, and commit derives the same
path. The `checkout/`, encoded project and `rpms/`
directories are daemon-created at spawn, and containment
inside the run workdir (no symlinked components — the
intermediate encoded project segment included — no planted
`.git`, no object alternates) is re-verified before every
daemon-side write; the shared writable filesystem leaves a
check-then-write race a path-based library call cannot
close. A commit re-derives the branch package's scmsync from
the server and binds the checkout record, backend, origin,
push URLs and upstream branch to the clone URL and tracked
branch geectl's typed scmsync derivation names (fragment
branch, `trackingbranch` query, empty fragment, or query
plus fragment), refusing any other git config key, a
scmsync pinning a commit, and a scmsync naming no branch to
bind the push to — a repointed origin or an executable
config surface (fsmonitor, sshCommand, credential helper,
filter driver, insteadOf rewrite) refuses instead of
steering the daemon's git. The Gitea transport credential
(token and/or SSH key) resolves for the stamped instance —
the plain credential scope is the fallback only for the
default instance, configured or synthesized, and is never
forwarded to another instance — and the token is dropped
when it does not cover the scmsync clone URL; only OBS
authentication failures latch the broker, so a Gitea
transport problem does not refuse later OBS reads.

The secrets that pass are the scoped broker token and the
provider key derived from the
configured model (`<PROVIDER>_API_KEY`), present with a non-blank
value: a process-environment value reaches the worker through
podman's `-e NAME` passthrough; a value supplied by the opt-in
`.env` file materializes into the podman child's environment and
passes by the same `-e NAME` — the value itself never enters the
podman argv either way, and a blank `.env` provider key is
dropped like a blank process-environment one. No forge token
passes, and neither do the Gitea token, the Bugzilla, Redmine and
Jira source keys, or the notification webhooks — including when
the model prefix would derive `BUGZILLA_API_KEY` or
`REDMINE_API_KEY` as the provider key: those names are reserved,
no provider key passes, and the agent fails at its first LLM call
instead of running on a daemon credential. The worker
container runs with `--network=none`: it has no route out,
to host and private addresses included. Its only egress is
the daemon egress proxy over a Unix socket in the per-run
workdir, reached through the in-container
`freshcrab worker-egress-proxy` forwarder on loopback,
which injects the broker token as `Proxy-Authorization`
and sets the child's `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`
(the FTP/SOCKS proxy variables are removed). The agent
image must carry a `freshcrab` binary with the
`worker-egress-proxy` subcommand — rebuild or update the
agent image with the daemon; an older image fails every
run closed at spawn. Set
`agent.egress_allowlist` to the model provider host and
every upstream host the worker may fetch from, redirect
targets included — the proxy judges each connection on
its own host, so a `github.com` tarball fetch also needs
`codeload.github.com` and a release-asset fetch needs
`objects.githubusercontent.com` or
`release-assets.githubusercontent.com` (both covered by
`*.githubusercontent.com`; an exact-host list needs both
named); the `config.yaml` example
lists a working GitHub set. Entries are exact hosts,
`*.suffix` wildcards (exactly one label, TLS semantics:
`*.example.com` allows `www.example.com`, never the apex
and never `a.b.example.com` — list deeper hosts
explicitly), or public IP literals, each pinned to one
port — 443 unless the entry names another, so an
`http://` upstream needs an explicit `host:80` entry. A
model server on the daemon host lists as
`127.0.0.1:<port>` with the port required: the proxy then
forwards plain-HTTP model API paths only (`/v1/*`, plus
`GET /api/tags` for model discovery), refuses CONNECT to
it, and keeps every other path and port on that host
unreachable. Point the agent image's model provider at
`http://freshcrab-local-model:<port>/v1`: the reserved
host name is not a DNS name, the proxy maps it onto the
listed endpoint, and naming it (rather than the loopback
literal, which HTTP clients commonly exempt from proxying)
keeps the traffic on the judged proxy path. A
tool in the image that ignores the
`HTTP_PROXY`/`HTTPS_PROXY` environment (ssh, a raw socket
client) has no route out and simply fails — it never
bypasses the proxy, so such a tool is unusable for
egress until it speaks to the proxy. The list is
required non-empty when the backend is `opencode` or
`auto`, at config load and at spawn, and for a handover
backend (`muse`/`external`) whose model, container image,
and workdir root configure the opencode fallback — without
a list that fallback is unavailable, so load refuses
instead of letting a watcher outage fall through to the
dry-run executor; a handover-only section needs no list.
The proxy resolves names daemon-side and
refuses the whole DNS answer when any resolved address is
non-public, and localhost, special-use names, and private
or reserved addresses are denied even if listed — the
listed `127.0.0.1:<port>` model endpoint is the one
exception, judged as above — so a
missing upstream host surfaces as a proxy refusal in the
worker log and is fixed by listing that host, never by
opening the network. Egress carries no OBS credential, and
authenticated OBS operations exist only through the
broker. The provider key and the scoped broker token are
the remaining readable secrets in the container: they can
be sent only to allowlisted hosts, so listing a host is a
trust decision about that host — and, for CONNECT, about
co-tenants sharing its resolved IP (shared hosting / CDN
addresses): the proxy connects to a resolved address, so
TLS SNI routing at that address is within the blast radius
of a listing. A wildcard is the same decision at breadth:
`*.co.uk` trusts every single-label subdomain under it. Plain HTTP
forwards exactly one framed request, then half-closes; a
pipelined second request is dropped.

Notification webhooks are credentials too: pass the Discord and
Slack webhook URLs with `-e` (`FRESHCRAB_DISCORD_WEBHOOK_URL`,
`FRESHCRAB_SLACK_WEBHOOK_URL`); blank or unset reads as
unconfigured and that channel sends nothing. Only `https://`
webhook URLs are accepted; any other non-blank value disables
that channel with a warning.
One URL per channel per deployment. All four review-queue events notify: the
review-queue landing, the escalation, the cooldown expiry, and
the hotfix arrival. Without either URL the run sends no
notifications.

The API mutation token is a credential like the others:
`FRESHCRAB_API_TOKEN` or `FRESHCRAB_API_TOKEN_FILE` in the
daemon environment, and in the UI environment too when the
dashboard must mutate across a bridge network (see above).
A malformed token refuses startup in either process; the
token never reaches the browser, worker containers,
responses, or logs. Unset means mutations rely on a
loopback peer at the daemon. The UI password hash
(`FRESHCRAB_UI_PASSWORD_HASH[_FILE]`, argon2id PHC) is a UI
credential only; the plaintext password is never configured
anywhere.

## Run the tests

```sh
cargo test
```

No live network is used in the tests; canned responses stand in for
Repology, Anitya, PyPI, npm, crates.io, Distrowatch, GitHub, GitLab, and
the OBS API.
