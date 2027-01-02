<img src="https://raw.githubusercontent.com/geckonia/freshcrab/main/docs/assets/logo.svg"
     align="right" width="130" alt="freshcrab logo">

# freshcrab

[![Maintenance](https://github.com/geckonia/freshcrab/actions/workflows/maintenance.yml/badge.svg)](https://github.com/geckonia/freshcrab/actions/workflows/maintenance.yml)
[![CodeQL](https://github.com/geckonia/freshcrab/actions/workflows/codeql.yml/badge.svg)](https://github.com/geckonia/freshcrab/actions/workflows/codeql.yml)

Automatic updater and validator for openSUSE Tumbleweed/Factory — the
updater crab, paired with rpmcrab (the linter crab).

It watches upstream releases, queues updates for packages that are behind
on Factory, and — via an agent — branches the package from its devel
project, bumps the version, cleans the spec, builds it in OBS, validates
it, and submits the update to the devel project when no newer version is
already in flight.

## Status

The live executor exists and files real submit requests. With
`report_only: false`, dry-run off, a finite observer budget, and an
`agent:` section configured, the dispatcher picks pending entries
(security first, within the concurrency limit and the daily SR cap)
and hands each to the configured agent backend — `opencode` (a
worker container the daemon spawns), `muse` or `external` (a
handover file a watcher claims), or `auto` (primary with fallback).
The agent branches the package from its devel project, bumps the
version, cleans the spec, builds in OBS, validates, and the daemon
files the submit request to the devel project when no newer version
is already in flight and no duplicate is open. Anything the agent
cannot settle escalates to a human instead of filing (see
`freshcrab decide` below).

The defaults file nothing: the shipped `config.yaml` is
`report_only: true` and `dry_run: true`; the daemon refuses to
start live without a finite observer budget, and without an
`agent:` section live entries escalate instead of filing. Start
there.

Leap and CVE validation run beside Factory — see
`docs/leap-and-cve.md`. A maintained Leap target runs in testing
mode only: the Leap watcher checks the configured `leap_cves`
against the Leap changelog, corroborates and discovers CVEs
against the SUSE CSAF/VEX tree, and holds embargoed listings
without filing anything public; Leap filings stay held for
testing review, and the SLE incident itself is not filed.

## Ten minutes to a first report

1. **Get the image.** Every release publishes
   `ghcr.io/geckonia/freshcrab` tagged with the release version
   (no `:main`, no `:latest`). Substitute `X.Y.Z` with the
   [latest release](https://github.com/geckonia/freshcrab/releases):

   ```sh
   podman pull ghcr.io/geckonia/freshcrab:vX.Y.Z
   podman run --rm ghcr.io/geckonia/freshcrab:vX.Y.Z --version
   podman run --rm ghcr.io/geckonia/freshcrab:vX.Y.Z --help
   ```

   From a checkout instead: `cargo build --release --locked -p
   freshcrab`, then `target/release/freshcrab --help`. The man
   pages are checked in under `man/` (`man ./man/freshcrab.1`,
   `man ./man/freshcrab-status.1`, `man ./man/freshcrab-decide.1`)
   and shell completions under `completions/` (bash and fish, for
   both `freshcrab` and `freshcrab-ui`); both are generated from
   the same CLI definition as `--help`, so they cannot drift from
   it.

2. **Copy the config and keep the safe defaults.**

   ```sh
   cp config.yaml my-config.yaml
   mkdir -p state
   ```

   Leave `report_only: true` and `dry_run: true` for the first
   run: the watcher polls, prints what it would queue, and files
   and writes no queue state. An empty `packages:` list watches
   only the packages the acting OBS login maintains (directly or
   through a group), minus `exclusions` — it does **not** watch
   all of Factory. List packages under `packages:` to watch
   exactly those, or set `watch_all_packages: true` to watch all
   of Factory minus the exclusions (a full sweep; expect it to
   take a while). `--packages foo` on the command line overrides
   the list for one run and is the fastest first check.

3. **Give it OBS credentials — SSH Signature only.** Every run,
   report-only included, needs them: there is no anonymous OBS
   client, the Factory and devel-project reads are authenticated,
   and without credentials the run fails at startup before any
   package is processed. The one accepted form is a username
   plus an SSH key whose public half is registered with the
   identity provider (SUSE ID: Settings, Credentials, Keys).
   Password and API-key credentials are refused, never
   presented — unset them entirely.

   ```sh
   export GEECTL_OBS_USERNAME=<username>
   export GEECTL_OBS_SSH_KEY=/path/to/obs-key   # private key file, mode 0600
   ```

4. **Run one package, report-only and dry-run.**

   ```sh
   podman run --rm \
     -e GEECTL_OBS_USERNAME \
     -v "$PWD/my-config.yaml:/app/config.yaml:ro,z" \
     -v "$PWD/state:/app/state:z" \
     -v "$GEECTL_OBS_SSH_KEY:/run/secrets/obs-key:ro,z" \
     -e GEECTL_OBS_SSH_KEY=/run/secrets/obs-key \
     ghcr.io/geckonia/freshcrab:vX.Y.Z \
     --config /app/config.yaml --queue /app/state/queue.json \
     --packages foo
   ```

   Stdout is machine-readable JSON (the feed envelope: candidates
   plus coverage); the would-do plan goes to stderr. Nothing is
   filed and no live state file is written: preview state lands in
   the `.dry-run` shadow fork beside the live files (see Dry-run
   below), so status can show what would queue.

5. **Look at status, then decide anything escalated.**

   ```sh
   podman run --rm \
     -e GEECTL_OBS_USERNAME \
     -v "$PWD/my-config.yaml:/app/config.yaml:ro,z" \
     -v "$PWD/state:/app/state:z" \
     -v "$GEECTL_OBS_SSH_KEY:/run/secrets/obs-key:ro,z" \
     -e GEECTL_OBS_SSH_KEY=/run/secrets/obs-key \
     ghcr.io/geckonia/freshcrab:vX.Y.Z \
     --config /app/config.yaml --queue /app/state/queue.json status
   ```

   Add `--json` after `status` for the store-read JSON form. (A
   locally built binary takes the same flags:
   `target/release/freshcrab --config my-config.yaml --queue
   state/queue.json status`.)

   `status` prints store-read sections first (held filings,
   batches, escalated entries, in-progress locks, parked records, review
   caps, budget), then the acting login's own OBS submit requests
   and Gitea pull requests, declines first. It is a live view
   inside a seconds-scale budget: a search leg that fails or runs
   past its deadline warns loudly and the rest still renders, so
   a partial view is labelled partial — never read a warned
   section as "nothing there". `--json` is store-read only, with
   no live forge scan.

   An escalated entry waits for a human decision, recorded with
   the fingerprint `status` shows:

   ```sh
   podman run --rm \
     -e GEECTL_OBS_USERNAME \
     -v "$PWD/my-config.yaml:/app/config.yaml:ro,z" \
     -v "$PWD/state:/app/state:z" \
     -v "$GEECTL_OBS_SSH_KEY:/run/secrets/obs-key:ro,z" \
     -e GEECTL_OBS_SSH_KEY=/run/secrets/obs-key \
     ghcr.io/geckonia/freshcrab:vX.Y.Z \
     --config /app/config.yaml --queue /app/state/queue.json decide \
     --fingerprint '<fingerprint>' --decision approve \
     --decided-by <you> <package>
   ```

   The entry returns to pending with the decision attached and
   the next dispatch resumes from the unknown step.

6. **Only then go live, in steps.** Both steps need
   `report_only: false` and an `agent:` section first — with
   `report_only: true` the dispatcher never runs, testing
   included. Then `--live --testing` does the real work (branch,
   bump, build, validate) and holds every filing for human
   review, and `--live` on its own files. Going live also needs
   a finite observer budget
   (`observer:` `token_cap` and/or `money_cap_micros`; unlimited
   is valid only for report-only and dry-run — the daemon refuses
   to start live without one) and an `agent:` section naming the
   backend (without one, live entries escalate instead of
   filing). The full sequence, credential set, and mounts are in
   `docs/runbook.md`.

### Config shape and state paths

`config.yaml` is YAML, but only a documented subset: top-level
`key: value` scalars (string, integer, boolean — `true`/`false`
only, no YAML 1.1 spellings), top-level `key:` followed by
`  - item` string lists, and the `observer:`, `planner:`,
`agent:`, `forges:`, and `package_overrides:` sections. Flow
syntax (`[a, b]`, `{a: b}`), anchors, tags, block scalars, and
quoted keys are rejected at load rather than silently misread;
unknown keys are rejected too. The shipped `config.yaml` is
commented key by key and is the reference for the common keys
(`packages`, `watch_all_packages`, `exclusions`, `concurrency`,
`daily_sr_cap`, `kill_switch`, `report_only`, `dry_run`,
`testing`, `home_project`, the review stages and caps, and the
commented `observer:` budget example); `docs/runbook.md` covers
the rest.

State lives beside the queue file (`--queue`, default
`queue.json` in the working directory): the queue store itself,
`budget.json` (the observer spend ledger, unless
`observer: budget_file` overrides it), and the Repology counter
and dump cache. Back up that directory as one unit, and give
each deployment its own — two daemons sharing one queue file is
not a supported shape. The daemon and dashboard deployment
shapes (compose, Quadlet) are under "Deployment" below.

## Collectors (priority order)

1. **Repology** (primary) — aggregates package versions across hundreds
   of distros and upstreams, JSON API.
2. **Anitya / release-monitoring.org** — tracks upstream releases
   (GitHub, GitLab, PyPI, ...), JSON API.
3. **PyPI JSON API** — for Python packages only.
4. **npm registry** — for packages whose `Source0:` names an npm tarball.
5. **crates.io** — for packages whose `Source0:` names a crates.io crate.
6. **Distrowatch** — secondary signal only.

The live watcher queries eligible collectors concurrently for one
package at a time (up to four requests). Results retain the priority
above. Repology requests start at least one second apart per watcher,
so fast responses can still leave a sweep waiting on that limit.
When the Repology API is unavailable or blocked, the daily dump
fallback is prefetched by a bounded background thread outside the
poll cycle; a cycle lookup with no prefetched dump map reads
Repology as lost for that cycle instead of starting the multi-GB
download or scan (see `docs/runbook.md`).

Freshmeat is excluded as a source. A
candidate version is confirmed before queueing when it comes from
Repology with status `newest` in at least two distinct repos, when at
least two collectors agree, when a direct upstream check confirms
it, or when it is the `Source0:` registry's latest version. See
`docs/architecture.md`.

## Run it (container)

### Container image

Every release publishes the image to `ghcr.io/geckonia/freshcrab`,
tagged with the release version (no `:main`, no `:latest`).
Substitute `X.Y.Z` below with the version you want to run — the
[latest release](https://github.com/geckonia/freshcrab/releases) —
the tag is a placeholder here, never a pinned copy that can lag a
release:

```sh
podman pull ghcr.io/geckonia/freshcrab:vX.Y.Z
```

Run the daemon from it. Export the credentials first — the run
passes only their names, never their values:

```sh
export GEECTL_OBS_USERNAME=<username>
export GEECTL_OBS_SSH_KEY=/path/to/obs-key   # preferred: SSH Signature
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

The example passes the minimal credential set. A deployment
using the other sources also passes, each with its own `-e` and
value pre-exported: `GITLAB_TOKEN`, `GEECTL_GITEA_TOKEN`,
`BUGZILLA_API_KEY`, `REDMINE_API_KEY`, `JIRA_USER` / `JIRA_TOKEN`,
the `FRESHCRAB_DISCORD_WEBHOOK_URL` / `FRESHCRAB_SLACK_WEBHOOK_URL`
notification URLs, and the deployment-specific names
(per-instance alias and per-host variables, the agent provider
key) — the full set and its
blank-value semantics are in `docs/runbook.md` (Credentials).

`--live --testing` does the real work and files nothing. `--network host`
shares the host's loopback with the container, which is what makes the
loopback-bound daemon API (`127.0.0.1:8081`) reachable from the host.
The dashboard is the standalone `freshcrab-ui` process in the same
image (no volumes; loopback needs no secrets), serving `http://127.0.0.1:8080` and
proxying `/api/*` to the daemon; run it beside the daemon container
with `--entrypoint freshcrab-ui` on the host network, or use the
shipped Quadlet units (`freshcrab.container` +
`freshcrab-ui.container`). The image alone does not choose the
network: without `--network host` both surfaces stay on the
container's own loopback. Full detail — credentials, mounts, and the observer budget a
live run needs — is in `docs/runbook.md` (Run the container).

Build the image and run the watcher in report-only mode:

```sh
podman build -t freshcrab -f Dockerfile .
podman run --rm -v "$PWD/config.yaml:/app/config.yaml:ro" freshcrab
```

That prints the queue: packages behind on Factory, and what would be
queued for each. Nothing is filed.

To run it against your own package set, copy `config.yaml`, edit the
`packages` section (list the packages you care about; leave it empty
to watch only the packages the acting login maintains, or set
`watch_all_packages: true` to watch all of Factory except the
exclusions), and mount your copy instead:

```sh
podman run --rm -v "$PWD/my-config.yaml:/app/config.yaml:ro" freshcrab
```

OBS credentials live outside the repo. In CI they come from GitHub
Actions secrets; in the container they are injected via environment
variables or a mounted file (see `docs/runbook.md`). Every run, report-only
included, needs OBS credentials: since geectl 0.4.0 no anonymous OBS client
is built, so the Factory and devel-project reads are authenticated reads. The
open-submit-request dedup check uses the OBS search API, which has no
public equivalent — without OBS credentials the run fails at startup
before any package is processed, so nothing is ever queued on an
unchecked dedup. OBS authentication is SSH-only: a username
plus an SSH key (`GEECTL_OBS_USERNAME` / `GEECTL_OBS_SSH_KEY`,
or the alias forms) is the one accepted credential; a password
or API-key credential resolving on its own is refused at
startup and never presented, and filing a submit request needs
the Signature credential too. An API-key variable left beside
a winning Signature credential is shadowed — ignored, never
presented or forwarded to a worker; unset it as migration
hygiene.

## Deployment

Two reference deployments ship in `contrib/`; there is no helm
chart and no custom orchestrator.

**Compose** (`contrib/compose/`) is the full stack for podman
compose or docker compose. Profiles keep the daemon and the
dashboard always together and make the rest opt-in:

| Profile | Services | Published ports |
|---|---|---|
| `core` | `freshcrab` daemon + `freshcrab-ui` dashboard | UI on `127.0.0.1:8080` only |
| `bugwarden` | Bugzilla MCP server (human/agent writes) | none |
| `ruprogress` | Redmine MCP server (human/agent writes) | none |
| `caddy` | TLS reverse proxy for the UI | `80`, `443` |

The networks are segmented, one intended peer each — daemon
with UI, UI with caddy, each MCP server alone on its own network
for its clients to join — and the daemon API, bugwarden and
ruprogress-mcp publish nothing. The UI reaches the daemon by
container name, waiting for its healthcheck before starting. The
daemon polls Bugzilla and Redmine directly — the MCP servers are
the write path beside it, never a daemon dependency. Image tags
are pinned release versions in `.env` (there is no `latest`; only
the core pin is required to render, an optional profile enabled
without its pin fails instead of floating); secrets
enter as compose secret files and env files under
`contrib/compose/`, never baked into an image — the OBS SSH
key, the Gitea token, the daemon/UI
bearer token and the UI password hash as secret files, and the
OBS username (not secret, no `_FILE` reader), forge tokens and
source keys through `daemon.env`. File secrets mount as-is with
no ownership remap, and every service drops all capabilities,
so secret files need the host ownership/ACL and SELinux-label
step in the compose README before the first start — the
uid-65532 services' under both runtimes, and the uid-0 core
services' under rootful docker, where cap_drop: ALL leaves
no DAC override over an operator-owned 0600 file. State lives in
named volumes (daemon state, queue store, memory, toolstate,
bugwarden audit, ruprogress attachments, Caddy certificates);
config and policy are bind mounts, the daemon config directory
writable so signed-in priority overrides persist in
`config/config.yaml` across restarts, the rest read-only. Live
opencode workers cannot spawn in this deployment — the image
ships no Podman and no runtime endpoint is provided — so a live
compose deployment uses a handover backend (`muse` or
`external`); report-only and dry-run are unaffected. The UI
requires a
release with UI password auth and loopback-peer discovery
(`--discover-loopback-peers`) and refuses to start on an
older image rather than serving without the attestation
shape the compose file wires.
`contrib/compose/README.md` is the step-by-step setup.

**Quadlet** (`contrib/quadlet/`) is the rootless systemd
deployment: daemon and dashboard units on the host network,
secrets as podman secrets, nightly image rebuild timer. Its
README covers install, secrets and volumes.

Upgrade is explicit because tags are pinned: back up, edit the
pin in `.env`, `podman compose pull`, `podman compose up -d`,
check `podman compose ps` health. Daemon and UI share one image
and pin, so they move together; rollback is the previous pin,
with the pre-upgrade backup as the way back if the queue store
format changed. Backup is the named volumes plus the operator
files (`.env`, `config/config.yaml`, `daemon.env`, `secrets/`,
`geectl/`, and for the bugwarden profile `bugwarden.env`,
`bugwarden-policy.toml` and `bugwarden-audit.toml`), taken with
every writing service stopped (all profiles) so the queue and
ledger, the bugwarden audit JSONL, the ruprogress attachments
and the caddy state are quiescent; restore untars each archive
into its volume on a stopped stack, restores secret file modes,
and starts the stack again, re-enabling the optional profiles
that were running. The exact commands are in
`contrib/compose/README.md` (Upgrade, Backup and restore).

## Tools in the container

geectl, rpmcrab, spec-cleaner and open-code-review are
pinned to exact versions in the Dockerfile (crates.io / PyPI /
npm), so distro rebuilds cannot change tool versions. The
Tumbleweed base floats on `latest` (rolling distro). Distro
runtime libraries come from zypper; spec-cleaner's rpm-matching
dependencies are distro-sourced to match the image's rpm. The
image provides:

- `rpmcrab` — the linter (`rpmcrab <rpm>`).
- `spec-cleaner` — the spec cleaner, run by the daemon alone
  in an isolated container at collect; no worker variant runs it.
- `geectl` — the OBS client.
- `ocr` — the review grader (open-code-review).
- opensuse-packaging-skill docs — at
  `/usr/share/doc/freshcrab/opensuse-packaging-skill/` (fetched at
  build time from tag v4.12.1 of openSUSE/openSUSE-packaging-skill,
  not in the repo; see `docs/runbook.md`).

The agent runtime is deployment configuration and is not shipped
in this image; it runs elsewhere and invokes these tools by name.
See `worker/brief.md` and `docs/runbook.md`.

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
writes nothing. Every status surface labels the namespace: the
text view and the `--in-flight` text answer carry a shadow
banner, and both JSON forms (`--json`, `--in-flight --json`)
carry `shadow` and the queue path read. The env var selects even when the config is
unreadable; without it, an unreadable config reads live. API mutations whose mode does not match the
store namespace answer 409; restart to change mode. Planned
review actions and preview grace record in the shadow history
and count toward preview caps, so a re-run does not re-plan them.
The effective mode is logged loudly at startup.

```sh
# Dry-run (default): prints the would-do plan, files nothing, writes
# only the .dry-run shadow preview.
podman run --rm -v "$PWD/config.yaml:/app/config.yaml:ro" freshcrab --packages foo --packages bar

# Live: writes the queue state file; with report_only: false, a finite
# observer budget, and an agent: section, the dispatcher hands entries to
# the live executor and files SRs. Add --testing to do the real work and
# hold every filing for human review instead.
podman run --rm -v "$PWD/config.yaml:/app/config.yaml:ro" freshcrab --live --packages foo --packages bar
```

The mode resolves as CLI flag (`--dry-run` / `--live`) > env var
(`FRESHCRAB_DRY_RUN=true|false`) > config file (`dry_run:` in
`config.yaml`, default `true`). All plan output goes to stderr, so
stdout stays machine-readable JSON. See `docs/runbook.md`.

## Keeping dependencies fresh

Dependabot is on (`.github/dependabot.yml`), weekly, for three
ecosystems: Rust dependencies (`cargo`), GitHub Actions
(`github-actions`) and the ui-a11y gate's html-validate
(`npm`, in `tools/ui-a11y`). The Tumbleweed base floats on
`latest` (rolling distro), so there is no container base pin
for Dependabot to bump. The setup is strict:

- **No grouping** — each dependency update gets its own PR, so nothing
  hides in a group.
- **Every update gets a PR** — the open-PR limit is set high enough
  that every update is surfaced.
- Dependabot PRs go through the same branch protection as any other
  change (green CI + at least 1 approving review) and are **not**
  auto-merged.

The Dockerfile worker-tool version ARGs are invisible to
Dependabot, so the weekly maintenance workflow,
`.github/workflows/maintenance.yml`, bumps pins that are behind
their registry and opens a PR; pins ahead of their registry are
left untouched.

The same workflow's freshness job keeps the repo from rotting.
It **fails** (not just reports) on:

- any outdated dependency (`cargo outdated`, failing exit code),
- any `cargo audit` advisory,
- any `cargo deny check` failure (licenses, advisories, sources —
  allowed licenses are in `deny.toml`),
- any unused dependency (`cargo machete`),
- a stale `Cargo.lock` (fails when the lockfile is not up to date with
  `Cargo.toml`).

The maintenance workflow is separate from `test.yml`, so a freshness
failure does not block feature PRs — but it is visible (badge above)
and it stays red on an unmerged Dependabot PR. The repo is kept
green by merging Dependabot PRs promptly, not by relaxing the checks.
If a check turns out too noisy in practice, it is relaxed
in a PR with a reason.

## Code scanning

CodeQL runs on every PR, on push to `main`, and weekly
(`.github/workflows/codeql.yml`), with the `security-and-quality`
query suite — security plus code quality, the strictest suite, not
security-only. Findings appear in the repo's Security tab, and the
workflow fails the PR when it finds issues (default behaviour).
All CodeQL rules run enabled.

Rust is extracted without a build (`build-mode: none`): CodeQL's
`autobuild` covers other languages, not Rust, so there is no
autobuild step.

## Repository protection

`main` is guarded:

- Pull requests only — direct pushes are blocked, even for the owner.
- At least 1 approving review before merge.
- The CI test workflow must pass, and branches must be up to date
  before merging.
- Linear history (rebase-only merges); force pushes and branch
  deletion are blocked.
- Conversation resolution required before merging.
- Enforced for admins too — the rule binds everyone.

Repo merge settings: rebase merges only (squash and merge commits
disabled), delete head branches on merge, auto-merge allowed.

`config.yaml` controls what is watched and how the pipeline behaves:

- `packages`: the set to monitor. Empty means only the packages the
  acting login maintains, except `exclusions`; set
  `watch_all_packages: true` for all of Factory except `exclusions`.
- `exclusions`: packages outside auto-update (hand-maintained or special).
- `concurrency`: the live-worker bound — how many dispatched workers
  (including entries parked with an unfinished spawn record from an
  earlier cycle; a proven-finished cap/settlement park holds no slot)
  may be live at once; one dispatch run handles only the slots that
  remain.
- `daily_sr_cap`: maximum submit requests filed per day.
- `batch_min_size`: minimum batched coordinated-release size;
  0 (the default) disables grouping (see
  `docs/batched-updates.md`).
- `git_snapshot_min_age_days`: minimum age, in days, before a
  manual/localonly `tar_scm` snapshot package queues a new
  snapshot of upstream HEAD. Default 30.
- `kill_switch`: when `true`, the pipeline pauses entirely.
- `report_only` / `dry_run` / `testing`: the mode gates — report-only
  queues and reports but files nothing, dry-run records the
  would-do plan in the `.dry-run` shadow preview, testing does
  the real work and
  holds filings for review. The shipped defaults are report-only
  and dry-run on, testing off.
- `observer`: the token/money budget; a live run needs a finite cap.

See `docs/runbook.md` for the full reference.

## Layout

```
config.yaml            broad defaults; exclusions; concurrency; SR cap; kill switch
Dockerfile             multi-stage: build the static binary and the pinned
                       worker tools, then a minimal image with them
deny.toml              cargo-deny policy: allowed licenses, advisories, sources
.github/
  dependabot.yml       Dependabot: cargo + github-actions + npm, weekly,
                       no grouping, no suppressing PR limit
  workflows/
    test.yml           cargo test on every PR
    maintenance.yml    weekly: freshness (cargo audit + deny + outdated +
                       machete + lockfile), lockfile refresh, pin bumps
    codeql.yml         CodeQL, security-and-quality, on PR / push / weekly
src/
  lib.rs               library root
  main.rs              CLI entry point
  config.rs            load + validate config.yaml (noyalib + strict subset validation)
  version.rs           rpmvercmp core (sandogasa-rpmvercmp) + EVR comparison
  http.rs              HTTP client trait (ureq) + fake for tests
  dry_run.rs           global dry-run mode + shadow namespace
                       guards (CLI > env > config)
  collectors/          Repology, Anitya, PyPI, npm, crates.io, Distrowatch, upstream check
  factory.rs           Factory version via geectl's authenticated reads
                       (`cat` for the spec, `list_packages` for the list)
  target.rs            distribution targets (Factory / Leap) + the
                       per-target update-policy hook
  cve.rs               CVE validation: the changelog-carries-the-CVE rule
  watcher.rs           collectors + confirmation + Factory compare
  queue.rs             queue state file, deduplication
  geectl (dependency)  OBS client for the Factory reads, the dedup
                       checks + filing a submit request
                       (POST /request?cmd=create)
  dispatcher.rs        picks pending entries (security first, concurrency
                       limit, daily SR cap), drives the worker, applies
                       outcomes to the queue, prints the dispatch report
  worker.rs            one queue entry through the pipeline: devel
                       resolution, dedup re-check, branch project, update
                       plan (.changes entry + SR description, CVE rules),
                       the executor trait + DryRunExecutor
worker/
  brief.md             agent brief for the update worker (the live executor step)
tests/
  test_version.rs      version comparison contract
  test_watcher.rs      watcher with canned fixtures (no live network)
  test_queue.rs        deduplication + persistence
  test_config.rs       config loading, validation, exclusions
  test_cve.rs          CVE id parsing + the changelog rule
  test_sr.rs           SR filing: dry-run logs the exact payload and
                       files nothing; live POSTs the XML and returns the
                       request id; no credentials fails closed
  fixtures/            canned Repology / Anitya / PyPI / Distrowatch / spec
contrib/
  compose/             compose reference deployment: daemon + UI core
                       profile, optional bugwarden/ruprogress/caddy
  quadlet/             rootless systemd units for daemon + dashboard
docs/
  architecture.md      system design: planner, queues, observer, updater
                       pipeline, gate rules
  leap-and-cve.md      Leap + CVE validation (watcher in testing mode)
  review-queue.md      reviewer queue design
  runbook.md           run the container, configure the package set, pause, read the queue
  validation.md        validation flows: updater, incoming, releaser,
                       hygiene, trust and audit
```

## Tests

```sh
cargo test
```

No live network is used in the tests; canned responses stand in for
Repology, Anitya, PyPI, npm, crates.io, Distrowatch, GitHub, GitLab, and
the OBS API.

Stable CI runs the offline performance fixtures serially after the main
suite. For comparable timings, run both revisions on the same host with
optimizations enabled:

```sh
cargo test --locked --release perf_ -- --ignored --nocapture --test-threads=1
```

Compare the reported timings at matching workload sizes. CI checks the
results and bounds total runtime rather than enforcing per-run timings
on shared runners.

## License

Apache License 2.0 — see `LICENSE`.
