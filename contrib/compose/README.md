# freshcrab — compose deployment

Reference deployment for podman compose and docker compose: the
daemon and the dashboard always together, optional bugwarden and
ruprogress-mcp MCP servers, and an optional Caddy TLS proxy. No
helm chart and no custom orchestrator — one `compose.yaml`, pinned
image tags, secrets outside the images.

| Profile | Services | Published ports |
|---|---|---|
| `core` | `freshcrab` daemon + `freshcrab-ui` dashboard | UI on `127.0.0.1:8080` only |
| `bugwarden` | Bugzilla MCP server | none |
| `ruprogress` | Redmine MCP server | none |
| `caddy` | TLS reverse proxy for the UI | `80`, `443` |

The networks are segmented, one intended peer each: the daemon
and the UI share `freshcrab_freshcrab`, the UI and caddy share
`freshcrab_dashboard`, and bugwarden and ruprogress-mcp each sit
alone on `freshcrab_bugwarden` / `freshcrab_ruprogress`. The
daemon API (`8081`), bugwarden (`8000`) and ruprogress-mcp
(`8000`) publish nothing: the UI reaches the daemon by container
name, caddy reaches only the UI (never the daemon API, whose
reads are unauthenticated), and an MCP client joins the one
server's network (or publishes `127.0.0.1:8000:8000` for one of
them in a local override file). Ruprogress-mcp in its default
legacy mode serves every client that can reach it under one
shared Redmine key, so joining `freshcrab_ruprogress` is the
access grant — treat it like the key itself, and never attach
another service to that network. The bridges are not
`internal:` — the daemon and the MCP servers need outbound
access to OBS, the collectors, Bugzilla and Redmine.

The daemon never calls bugwarden or ruprogress-mcp: it polls
Bugzilla and Redmine directly with its own source keys. The two
MCP servers are the human/agent write path for the same systems,
deployed beside the daemon so one host carries the whole stack.

For a rootless systemd deployment instead, use the Quadlet units
in `contrib/quadlet/`. `docs/runbook.md` is the full reference
for credentials, the dashboard and the bridge-network rules this
file follows.

## Setup

Work in this directory (`contrib/compose/`), or copy it elsewhere
and adjust the `review_ruleset.json` mount as noted in
`compose.yaml`.

```sh
cp .env.example .env
cp daemon.env.example daemon.env
chmod 600 daemon.env
mkdir -p secrets geectl
chmod 700 secrets
```

Edit `.env`: the image pins live there. Every tag is a pinned
release version — there is no `latest`. Only the core pin is
required to render the file; an optional profile's pin (and
`FRESHCRAB_DOMAIN`) may be deleted while the profile is off, and
enabling a profile without its pin fails at pull or build time
instead of floating. The
`ghcr.io/geckonia` packages are private, so log in before the
first pull with a token that can read packages:

```sh
podman login ghcr.io   # or: docker login ghcr.io
```

The UI service requires a freshcrab release with UI password
auth (the `--hash-password` flag) and refuses to start on an
older image rather than serving the dashboard unauthenticated
on the bridge. Set `FRESHCRAB_VERSION` to such a release before
the first start; the pin in `.env.example` is the latest
published tag and predates UI auth.

Edit `config/config.yaml` for the deployment (package set,
exclusions, report-only/dry-run). The shipped defaults file
nothing: `report_only: true` and `dry_run: true`. Going live
also needs a finite observer budget in the config; the daemon
refuses a live run without one, and live workers need the
runtime prerequisite in Live workers below.

The `config/` directory is the one writable bind mount: a
signed-in priority change replaces `config/config.yaml`
atomically (guard lock beside it), so the override persists in
that host file across restarts. The directory and file must be
owned by the uid the container runs as — rootless podman maps
that to the operator, a rootful docker daemon needs root
ownership — because the replacement refuses an owner change.
Everything else config-shaped (the review ruleset, `geectl/`,
the bugwarden policy) stays read-only.

### Secrets

Create every secret file the enabled profiles name, mode `0600`.
Values are trimmed on read, so a trailing newline is fine.
Nothing secret is baked into an image, written in `compose.yaml`
or passed on a command line. Ownership and the SELinux label are
part of creation, not an afterthought: see Secret ownership
below, after the per-profile files.

Core profile:

```sh
printf '%s' "$OBS_PASSWORD" > secrets/obs_password.txt
printf '%s' "$GITEA_TOKEN" > secrets/gitea_token.txt
# Daemon/UI bearer token: 32-512 printable ASCII, no whitespace.
openssl rand -hex 32 > secrets/api_token.txt
chmod 600 secrets/obs_password.txt
chmod 600 secrets/gitea_token.txt
chmod 600 secrets/api_token.txt
```

Every secret file is `chmod 600` at creation, in each block
below as here: the mode never depends on the shell's umask,
which a later block or a rotation in a fresh shell would not
carry.

The OBS login is required in one of its forms. Username/password
is the default above: the password is the secret file, and the
username — not secret, and read by geectl only as the plain
`GEECTL_OBS_USERNAME` variable, with no `_FILE` form — goes in
`daemon.env`. For the API-key form, create
`secrets/obs_apikey.txt` at mode `0600`, uncomment the
`obs_apikey` secret and
`GEECTL_OBS_APIKEY_FILE` in `compose.yaml`, leave
`GEECTL_OBS_USERNAME` blank, and set `home_project` in
`config/config.yaml` (a key provides no login to derive it from). For
the SSH-key (Signature) form, put the key at
`secrets/obs_ssh_key` at mode `0600`, uncomment its mount and
`GEECTL_OBS_SSH_KEY`, and keep the username in `daemon.env`.
A blank geectl credential is rejected, not
read as unconfigured: with no Gitea deployment, the token file
holds a single space and that arm stays unscannable, the same
placeholder the Quadlet unit uses.

The UI password hash is generated by the UI binary itself; the
plaintext is configured nowhere:

```sh
printf %s "$UI_PASSWORD" | podman run --rm -i \
  --entrypoint freshcrab-ui \
  ghcr.io/geckonia/freshcrab:<pinned-version> --hash-password \
  > secrets/ui_password_hash.txt
chmod 600 secrets/ui_password_hash.txt
```

The OBS username, forge tokens, source keys and webhook URLs
have no `_FILE` reader; fill in `daemon.env` (see
`daemon.env.example`). Blank reads
as unconfigured. Per-instance OBS/Gitea aliases
(`GEECTL_OBS_*_<ALIAS>`, `GEECTL_GITEA_TOKEN_<ALIAS>`) and
per-host forge tokens (`GITHUB_TOKEN_<HOST>`) go in `daemon.env`
too, and the alias definitions themselves in
`geectl/config.toml` (`[instances]` table), which rides the
config mount via `XDG_CONFIG_HOME=/etc/freshcrab`.

Optional profiles add their own files:

```sh
# bugwarden: bearer token env file, guard policy, audit config,
# server-held Bugzilla key. The policy and audit config are read
# by uid 65532 and hold no secret, so they stay world-readable
# (0644 below, once both files exist).
cp bugwarden.env.example bugwarden.env && chmod 600 bugwarden.env
cp bugwarden-audit.toml.example bugwarden-audit.toml
printf '%s' "$BUGZILLA_API_KEY" > secrets/bugzilla_api_key.txt
chmod 600 secrets/bugzilla_api_key.txt

# ruprogress: the Redmine key as a secret file.
printf '%s' "$REDMINE_API_KEY" > secrets/redmine_api_key.txt
chmod 600 secrets/redmine_api_key.txt
```

Write `bugwarden-policy.toml` from `examples/policy.toml` in the
bugwarden repo. It is mandatory and has no safe default. Once it
exists, make it and the audit config world-readable — uid 65532
reads both and neither holds a secret:

```sh
chmod 644 bugwarden-policy.toml bugwarden-audit.toml
```

### Secret ownership and the SELinux label

A compose file secret is a bind mount of the host file exactly
as it sits on disk. `uid`/`gid`/`mode` on the secret mount are
Swarm-only: docker compose ignores them, and the docker-compose
provider `podman compose` delegates to warns that it ignores
them too. Nothing remaps ownership, so a secret is readable
only if the host file already is — by the uid the service runs
as, under that runtime's uid mapping, and with an SELinux label
the container may read.

On an SELinux-enforcing host every secret file first needs the
`container_file_t` label, core files included: secret mounts
have no `:z` relabel option, and an unlabelled file under the
operator's home is denied to the container even for uid 0 and
even with the ownership below right. (The bind mounts in
`compose.yaml` — config, policy, Caddyfile, the optional SSH
key — carry `:z` and relabel themselves.) Label the files
after creating them, and again after recreating one —
before the ownership handover below, because the operator
cannot relabel a file already handed to the uid-65532 mapping:

```sh
chcon -t container_file_t secrets/*.txt
```

`chcon` lasts until a filesystem relabel; for a label that
survives one, record it in the file-context policy and apply
it with `restorecon -Rv secrets`:

```sh
sudo semanage fcontext -a -t container_file_t "$PWD/secrets(/.*)?" \
  || sudo semanage fcontext -m -t container_file_t "$PWD/secrets(/.*)?"
```

`-a` adds the entry the first time and fails when it already
exists (a re-run, a moved deployment); the `-m` form then
modifies the existing entry to this type, so the pair is safe
to re-run and the recorded entry always matches. Skip this on
a host without SELinux.

The daemon, the UI and caddy run as uid 0: a rootful docker
daemon's root reads the operator's `0600` files, and rootless
podman maps container root to the operator, so the core secret
files stay operator-owned at `0600` either way. Bugwarden and
ruprogress-mcp run as uid 65532 (their images' `nonroot` user),
so their two secret files need one extra step, per runtime:

Rootless podman maps container uid 65532 to a host subuid, not
to host uid 65532. Hand the files to that mapping with
`podman unshare` (only the files of the profiles enabled):

```sh
podman unshare chown 65532:65532 secrets/bugzilla_api_key.txt
podman unshare chown 65532:65532 secrets/redmine_api_key.txt
```

The operator can then no longer read those files; rotating one
is remove, recreate, `chmod 600`, relabel, chown again — the
chmod explicit, because the rotation shell carries no umask
from setup and a recreated file under a default umask would be
world-readable until the chown. `secrets/` itself stays
`0700` — the container process reads the bind-mounted file, it
does not traverse the host directory.

Rootful docker maps container uid 65532 to host uid 65532. An
ACL grants that uid read while the operator keeps ownership
and edit access, with no sudo:

```sh
setfacl -m u:65532:r-- secrets/bugzilla_api_key.txt
setfacl -m u:65532:r-- secrets/redmine_api_key.txt
```

(`sudo chown 65532:65532` plus `chmod 0400` works too, at the
same rotation cost as the podman form.) On rotation,
`chmod 600` the recreated file before reapplying the ACL,
and do not `chmod 600` after `setfacl` — that
rewrites the ACL mask and silently revokes the grant. A docker
daemon with user-namespace remapping (or rootless docker) maps
uid 65532 to a host subuid like rootless podman does; there the
ACL must name the mapped host uid instead of 65532, and the
probe below is what tells you it is right.

Verify readability as the service uid before the first start.
The probe bind-mounts the file with no relabel option, exactly
like the secret mount, so it catches ownership, ACL and label
mistakes; it opens the file and reads one byte to
/dev/null, so it never prints a value. The open matters:
`test -r` checks mode bits only and would report an
ACL-granted file unreadable:

```sh
# uid-65532 profiles (podman shown; docker takes the same flags):
podman run --rm --network none --user 65532:65532 \
  -v "$PWD/secrets/redmine_api_key.txt:/run/secrets/redmine_api_key:ro" \
  docker.io/library/alpine:3.22 head -c 1 /run/secrets/redmine_api_key >/dev/null
podman run --rm --network none --user 65532:65532 \
  -v "$PWD/secrets/bugzilla_api_key.txt:/run/secrets/bugzilla_api_key:ro" \
  docker.io/library/alpine:3.22 head -c 1 /run/secrets/bugzilla_api_key >/dev/null
# Core files, as the uid-0 daemon/UI read them (catches the label):
podman run --rm --network none \
  -v "$PWD/secrets/obs_password.txt:/run/secrets/obs_password:ro" \
  docker.io/library/alpine:3.22 head -c 1 /run/secrets/obs_password >/dev/null
```

A silent exit 0 is readable; the open failing is the same
permission error the service would hit at startup, found
before it. Repeat the core probe for each core secret file
created.

The two uid-65532 named volumes — bugwarden's audit volume and
the ruprogress attachment store — must be writable by uid
65532. Rootful docker named volumes start root-owned, so chown
each enabled profile's volume once before the first start
(rootless podman volumes are already operator-mapped and
writable; the same commands are harmless there):

```sh
podman volume create freshcrab_bugwarden-audit
podman run --rm -v freshcrab_bugwarden-audit:/var/log/bugwarden \
  docker.io/library/alpine:3.22 chown 65532:65532 /var/log/bugwarden
podman volume create freshcrab_ruprogress-attachments
podman run --rm -v freshcrab_ruprogress-attachments:/attachments \
  docker.io/library/alpine:3.22 chown 65532:65532 /attachments
```

(With docker, the volume names are the same — the project
prefix comes from `name: freshcrab` in `compose.yaml` — and
`docker` replaces `podman` in these commands.) No bugwarden
image is published yet, so the profile builds the pinned git
tag; once the image exists the same tag pulls instead.

### Migrating an existing deployment

Stop the old daemon first; never run two daemons against one
queue. Seed the volumes before the first compose start (the
Backup and restore section below has the volume mechanics),
and seed the Repology dump cache with them: it lives beside
the queue file, which in this deployment is
`/var/lib/freshcrab/queue/queue.json`, so the cache belongs at
the root of the `freshcrab-queue` volume — not in
`freshcrab-state`, and not beside a `queue.json` at the state
root as in the Quadlet layout. Without the seed the first
Repology fallback lookup re-downloads the daily dump
(~2.6 GB, resumable, at most once a day): correct, but a slow
first sweep. Copy the dump and its meta together, plus the
limiter count beside them:

```sh
podman volume create freshcrab_freshcrab-queue
# OLD_STATE_VOLUME is the old deployment's state volume (the
# Quadlet unit's state volume, or an absolute path to a
# directory holding the old queue file and the state beside it).
podman run --rm -v "$OLD_STATE_VOLUME:/old:ro,z" \
  -v freshcrab_freshcrab-queue:/queue \
  docker.io/library/alpine:3.22 sh -c '
    cp /old/repology-dump.sql.zst /old/repology-dump.json /queue/
    cp /old/repology-limiter.json /queue/ 2>/dev/null || true'
```

The meta records the dump date and size, and the daemon
reuses the seed only when the date is today (UTC) and the
size matches; a stale or partial seed is ignored and the
dump re-downloads, so seed on the day of the move. The queue
store and the rest of the state beside it seed into the same
`freshcrab-queue` volume root the same way.

### Run

```sh
podman compose up -d          # core pair (COMPOSE_PROFILES=core)
podman compose ps             # daemon healthy, then UI healthy
podman compose logs -f freshcrab freshcrab-ui
```

`docker compose` takes the same commands. The dashboard is at
`http://127.0.0.1:8080`; sign-in is required from every peer,
loopback included. The UI waits for the daemon healthcheck
(`GET /api/state` answering) before starting. Scope,
update-check and worker-control actions stay loopback-peer-only
at both hops, so on this bridge deployment they answer 403 in
the dashboard; priority and decide actions work signed in, with
the bearer token held server-side by the UI, and a priority
override persists in `config/config.yaml` across restarts.

Optional profiles:

```sh
podman compose --profile core --profile bugwarden up -d
podman compose --profile core --profile ruprogress up -d
```

### TLS (caddy profile)

Set `FRESHCRAB_DOMAIN` in `.env` to a public DNS name pointing
at the host (it is validated when the caddy service starts, so
leaving it empty while the profile is off breaks nothing), then:

```sh
podman compose --profile core --profile caddy up -d
```

Caddy terminates TLS with an automatically obtained certificate
and proxies to the UI, overwriting `X-Forwarded-Proto` so the
session cookie gets its `Secure` flag. Sign-in still applies;
TLS protects the password and cookie in transit, it does not
replace authentication. The loopback UI port stays published
for local access; remove it in an override file if the proxy
must be the only way in. Never widen the UI port bind to plain
HTTP on a network instead.

Inside the container caddy binds 80/443 as root with the one
re-added `NET_BIND_SERVICE` capability in `compose.yaml` (the
binary carries a file capability, so `cap_drop: ALL` alone
refuses even exec). Publishing 80/443 on the host is separate:
a rootless runtime may only publish them when the host sysctl
`net.ipv4.ip_unprivileged_port_start` is 0
(`sudo sysctl -w net.ipv4.ip_unprivileged_port_start=0`, made
persistent in `/etc/sysctl.d/`), and otherwise the profile
needs a rootful runtime. The capability inside the container
grants nothing on the host side.

## Volumes

| Volume | Service | Holds |
|---|---|---|
| `freshcrab-state` | daemon | daemon state under `/var/lib/freshcrab` outside the queue, memory and toolstate mounts |
| `freshcrab-queue` | daemon | queue store (`queue/queue.json`) and the state beside it: queue lock, budget ledger, auth-breaker, Repology limiter/dump cache |
| `freshcrab-memory` | daemon | durable observer memory |
| `freshcrab-toolstate` | daemon | tool state (geectl working state) |
| `bugwarden-audit` | bugwarden | operator-only audit JSONL |
| `ruprogress-attachments` | ruprogress-mcp | attachment store |
| `caddy-data`, `caddy-config` | caddy | certificates and Caddy state |

Config and policy are bind mounts, not volumes, so they stay
in version control or the operator's config management: the
review ruleset, `geectl/` and the bugwarden policy/audit config
read-only, and `config/` writable so priority overrides persist
in `config/config.yaml`. Root filesystems are read-only with
tmpfs for `/tmp` and the daemon cache.

## Live workers

The opencode backend spawns each worker container itself, with
`podman run`, and supervises it with `podman inspect`/`kill`.
The freshcrab image ships no Podman binary, and this deployment
provides no runtime endpoint (no host socket mount, no
`CONTAINER_HOST`), so live opencode workers cannot spawn here —
a live run configured with that backend fails at dispatch, not
at startup. Report-only and dry-run deployments never spawn and
are unaffected. A live compose deployment uses a handover
backend (`muse` or `external`), whose watcher runs outside this
stack and claims items through the handover directory; running
the opencode backend needs a daemon deployment where Podman and
its runtime endpoint are available to the daemon process.

## Upgrade

Releases are pinned, so an upgrade is explicit:

```sh
# 1. Read the release notes; back up first (below).
# 2. Edit the pin(s) in .env.
podman compose pull
podman compose up -d
# ... re-enabling the optional profiles that were running,
# e.g. podman compose --profile core --profile caddy up -d
podman compose ps
```

Daemon and UI share one image and one pin, so they upgrade
together; upgrade the daemon before any separately deployed UI,
because a UI presenting the bearer token to a daemon that does
not advertise token validation fails mutations closed. Rollback
is the same steps with the previous pin, provided the queue
store format did not change in between — the backup taken
before the upgrade is the way back when it did.

## Backup and restore

Back up the named volumes plus the operator files (`.env`,
`config/config.yaml`, `daemon.env`, `secrets/`, `geectl/`, and
for the bugwarden profile `bugwarden.env`,
`bugwarden-policy.toml` and `bugwarden-audit.toml`). The
archives land in `./backup/`, which is git-ignored with the rest
of the operator files.
The queue store is the state that matters most; a missing queue
file starts as an empty queue. Stop every writing service first
so the queue and ledger, the bugwarden audit JSONL, the
ruprogress attachments and the caddy state are all quiescent —
stopping only the core pair would tar the optional volumes
mid-write:

```sh
podman compose --profile core --profile bugwarden \
  --profile ruprogress --profile caddy stop
for v in freshcrab-state freshcrab-queue freshcrab-memory \
         freshcrab-toolstate bugwarden-audit \
         ruprogress-attachments caddy-data caddy-config; do
  podman run --rm -v "freshcrab_$v:/data:ro" -v "$PWD/backup:/backup:z" \
    docker.io/library/alpine:3.22 \
    tar czf "/backup/$v.tar.gz" -C /data .
done
podman compose up -d
# ... and re-enable the optional profiles that were running,
# e.g. podman compose --profile core --profile caddy up -d
```

Restore is the inverse on a stopped stack: create the volumes,
untar each archive into its volume, restore the operator files
with their modes (`0600` secrets and the `daemon.env` /
`bugwarden.env` files, `0700` the secrets directory,
`0644` the bugwarden policy/audit config, which uid 65532
must read), then reapply the secret ownership/ACL and SELinux label from
Secret ownership above — neither rides along in a file copy —
and chown the bugwarden audit and ruprogress attachment
volumes to `65532:65532` if they were recreated. Run the
readability probe, then `podman compose up -d` — re-enabling
the optional profiles that were running, e.g.
`podman compose --profile core --profile caddy up -d` — and
check `ps` health before trusting the dashboard. Test a restore
before relying on it; an untested backup is a hope, not a backup.
