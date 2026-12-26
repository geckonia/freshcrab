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
auth and loopback-peer discovery (the
`--discover-loopback-peers` flag the entrypoint passes) and
refuses to start on an older image — password auth alone is
not enough — rather than serving the dashboard without the
attestation shape this file wires. Set `FRESHCRAB_VERSION`
to such a release before the first start; the pin in
`.env.example` is the latest published tag and predates UI
auth.

Edit `config/config.yaml` for the deployment (package set,
exclusions, report-only/dry-run). The shipped defaults file
nothing: `report_only: true` and `dry_run: true`. Going live
is a restart with the live config already in place
(`report_only: false`, `dry_run: false`): a config reload may
move only toward safe, so editing the file never flips a
running daemon live. Going live also needs a finite observer
budget in the config; the daemon refuses a live run without
one, and live workers need the runtime prerequisite in Live
workers below.

The `config/` directory is the one writable bind mount: a
signed-in priority change replaces `config/config.yaml`
atomically (guard lock beside it), so the override persists in
that host file across restarts. The directory and file must be
owned by the uid the container runs as — rootless podman maps
that to the operator, a rootful docker daemon needs root
ownership — because the replacement refuses an owner change
and `cap_drop: ALL` (below) leaves uid 0 no DAC override to
write through foreign ownership. An ACL is not a substitute
here: the replacement refuses extended ACLs on the file.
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
install -m 600 "$HOME/.ssh/id_ed25519" secrets/obs_ssh_key
printf '%s' "$GITEA_TOKEN" > secrets/gitea_token.txt
# Daemon/UI bearer token: 32-512 printable ASCII, no whitespace.
openssl rand -hex 32 > secrets/api_token.txt
chmod 600 secrets/obs_ssh_key
chmod 600 secrets/gitea_token.txt
chmod 600 secrets/api_token.txt
```

Every secret file is `chmod 600` at creation, in each block
below as here: the mode never depends on the shell's umask,
which a later block or a rotation in a fresh shell would not
carry.

The OBS login is SSH-only: the private key at
`secrets/obs_ssh_key` at mode `0600`, mounted read-only and named by
`GEECTL_OBS_SSH_KEY` in `compose.yaml`, and the username —
not secret, and read by geectl only as the plain
`GEECTL_OBS_USERNAME` variable, with no `_FILE` form — goes in
`daemon.env`. Register the key's public half with the identity
provider first (SUSE ID: Settings, Credentials, Keys) or OBS
rejects the signature. Password and API-key OBS credentials
resolving on their own are refused, never presented: do not
create those files, and leave no
`GEECTL_OBS_PASSWORD`/`GEECTL_OBS_APIKEY` variable in
`daemon.env` (an API-key variable beside the Signature
credential would only be shadowed — ignored, never presented
or forwarded — but unset it as migration hygiene). A blank geectl credential is rejected, not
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

The daemon, the UI and caddy run as uid 0, and every service
drops all capabilities (`cap_drop: ALL` in `compose.yaml`).
Rootless podman maps container root to the operator, so the
core secret files stay operator-owned at `0600` and readable.
Rootful docker maps container root to host root, but with no
capabilities uid 0 has no DAC override: ordinary file
permissions bind it exactly as any other uid, and an
operator-owned `0600` secret is unreadable to it. Grant uid 0
read with an ACL, keeping operator ownership and edit access
(no sudo needed):

```sh
setfacl -m u:0:r-- secrets/obs_ssh_key
setfacl -m u:0:r-- secrets/gitea_token.txt
setfacl -m u:0:r-- secrets/api_token.txt
setfacl -m u:0:r-- secrets/ui_password_hash.txt
# (secrets/obs_ssh_key above is the OBS SSH private key)
```

(`sudo chown 0:0` at mode `0600` works too, at the rotation
cost of the podman form below.) On rotation, `chmod 600` the
recreated file before reapplying the ACL, and never after —
that rewrites the ACL mask and silently revokes the grant. A
docker daemon with user-namespace remapping (or rootless
docker) maps uid 0 to a host subuid instead of host root;
there the ACL must name the mapped host uid, and the probe
below is what tells you it is right.

The same rule covers every other host file a uid-0 service
reads through a bind mount under rootful docker: the
`geectl/` directory must stay traversable and
`geectl/config.toml` readable by uid 0 (the `0755`/`0644`
they are created with, or ACLs `u:0:--x` on the directory
and `u:0:r--` on the file — neither holds a secret, so do
not tighten them to `0700`/`0600`), and the `Caddyfile` and
`review_ruleset.json` stay world-readable (`0644`, as
shipped) or take the same `u:0:r--` ACL. Named volumes need
no step for the core services: rootful docker creates them
root-owned and rootless podman operator-mapped, writable by
uid 0 either way. The env files (`.env`, `daemon.env`,
`bugwarden.env`) are read by compose on the host and never
by a container, so operator ownership at `0600` is right
under both runtimes with no ACL.

Bugwarden and ruprogress-mcp run as uid 65532 (their images'
`nonroot` user), so their two secret files need one extra
step, per runtime:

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

Verify readability as the service uid, under the service's
capability set, before the first start. The probe drops all
capabilities and sets `no-new-privileges` exactly as
`compose.yaml` does — without `--cap-drop ALL` a rootful
docker probe runs with DAC override and reports an
operator-owned `0600` core secret readable that the service
itself cannot open. Secret probes bind-mount with no relabel
option, exactly like the secret mount, so they catch
ownership, ACL and label mistakes; the plain bind-mount
probes carry `:z` like their compose mounts. Each probe
opens the file and reads one byte to /dev/null, so it never
prints a value. The open matters: `test -r` checks mode
bits only and would report an ACL-granted file unreadable:

```sh
# Core secret files, as the uid-0 daemon/UI read them
# (podman shown; docker takes the same flags). The OBS SSH
# key carries no .txt suffix and is probed after the loop:
for f in gitea_token api_token ui_password_hash; do
  podman run --rm --network none --cap-drop ALL \
    --security-opt no-new-privileges:true \
    -v "$PWD/secrets/$f.txt:/run/secrets/$f:ro" \
    docker.io/library/alpine:3.22 head -c 1 "/run/secrets/$f" >/dev/null \
    || echo "unreadable as uid 0 with cap_drop ALL: secrets/$f.txt"
done
podman run --rm --network none --cap-drop ALL \
  --security-opt no-new-privileges:true \
  -v "$PWD/secrets/obs_ssh_key:/run/secrets/obs_ssh_key:ro,z" \
  docker.io/library/alpine:3.22 head -c 1 /run/secrets/obs_ssh_key >/dev/null \
  || echo "unreadable as uid 0 with cap_drop ALL: secrets/obs_ssh_key"
# uid-65532 profiles, only the ones enabled:
podman run --rm --network none --cap-drop ALL \
  --security-opt no-new-privileges:true --user 65532:65532 \
  -v "$PWD/secrets/redmine_api_key.txt:/run/secrets/redmine_api_key:ro" \
  docker.io/library/alpine:3.22 head -c 1 /run/secrets/redmine_api_key >/dev/null
podman run --rm --network none --cap-drop ALL \
  --security-opt no-new-privileges:true --user 65532:65532 \
  -v "$PWD/secrets/bugzilla_api_key.txt:/run/secrets/bugzilla_api_key:ro" \
  docker.io/library/alpine:3.22 head -c 1 /run/secrets/bugzilla_api_key >/dev/null
# The uid-0 bind mounts (geectl only when config.toml exists;
# Caddyfile only with the caddy profile):
podman run --rm --network none --cap-drop ALL \
  --security-opt no-new-privileges:true \
  -v "$PWD/geectl:/etc/freshcrab/geectl:ro,z" \
  docker.io/library/alpine:3.22 head -c 1 /etc/freshcrab/geectl/config.toml >/dev/null
podman run --rm --network none --cap-drop ALL \
  --security-opt no-new-privileges:true \
  -v "$PWD/Caddyfile:/etc/caddy/Caddyfile:ro,z" \
  docker.io/library/alpine:3.22 head -c 1 /etc/caddy/Caddyfile >/dev/null
```

A silent exit 0 is readable; the open failing is the same
permission error the service would hit at startup, found
before it.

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
root as in the Quadlet layout. Without the seed the
background prefetch re-downloads the daily dump outside
the poll cycle (~2.6 GB, resumable, at most once a day),
and Repology reads lost until that download and scan
land — the first sweep is not slowed, it just has no
Repology fallback yet. Copy the dump and its meta
together, plus the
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

The meta records the dump date and size, and the prefetch
scans the seed without downloading only when the date is
the current dump generation and the size matches; a stale
or partial seed is ignored and the dump re-downloads in
the background, so seed on the day of the move. The queue
store and the rest of the state beside it seed into the same
`freshcrab-queue` volume root the same way.

### Run

```sh
podman compose up -d          # core pair (COMPOSE_PROFILES=core)
podman compose ps             # daemon healthy, then UI healthy
podman compose logs -f freshcrab freshcrab-ui
```

`docker compose` takes the same commands. The dashboard is at
`http://127.0.0.1:8080`. The host-loopback dashboard is
passwordless: the UI discovers the bridge hairpin peers
(gateway and own address on every bridge-shaped default route;
`--discover-loopback-peers`, each peer logged at start
with its interface and metric; a 192.168 host-LAN gateway
is refused unless `FRESHCRAB_UI_LOOPBACK_DISCOVERY_ACK=1` (the shipped compose networks pin 172.31.89.0/24 and 172.31.90.0/24; the silent shapes are those two /24s, the docker default bridge 172.17.0.0/16, and the podman default 10.88.0.0/16 — overriding the compose subnets into one of those shapes attests without the ack, any other shape needs the ack or pinned peers, and a subnet collision on the host is resolved by overriding both networks together; with the ack, discovery attests gateway and own address on every default route — private/link-local IPv4, ULA/link-local IPv6 — and public addresses never attest)
as the loopback-publish source,
so a local browser needs no sign-in, while every other peer
— the caddy profile included, whose forwarded headers void
the attestation — still signs in with the UI password.
Mutations from the loopback dashboard still require the
CSRF token the page carries. The UI waits for the daemon
healthcheck (`GET /api/state` answering) before starting.
Scope, update-check and worker-control actions work from
the loopback dashboard (the UI attests its validated
loopback caller to the daemon server-side) and stay refused
for signed-in remote peers; priority and decide actions
work either way, and a priority override persists in
`config/config.yaml` across restarts. Widening the
published UI bind beyond host loopback voids the
attestation: network clients would arrive from the attested
hairpin peer, so disable the attestation before doing so by
overriding `FRESHCRAB_UI_LOOPBACK_PEERS` to an explicit empty
string. Unsetting it does not disable discovery; the
UI discovers the hairpin peers again at start and logs
them (or logs that none was found and the password will
be required).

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
and proxies to the UI, overwriting `X-Forwarded-Proto: https`
so the session cookie gets its `Secure` flag and the browser
`Origin` scheme pin admits the `https` origin (a plain-HTTP
page on the same host refuses). Sign-in still applies;
TLS protects the password and cookie in transit, it does not
replace authentication. The loopback UI port stays published
for local access; remove it in an override file if the proxy
must be the only way in. Never widen the UI port bind to plain
HTTP on a network instead.

The image is the official upstream Caddy image, which is
Alpine-based, not an openSUSE build. openSUSE publishes no
caddy container image; the Tumbleweed `caddy` package cannot
carry the `CADDY_VERSION` pin, because the rolling repository
serves only the current snapshot — an exact-version install
breaks when the snapshot rolls, and an unpinned install floats
past the pin, so the running version would stop being the
named one. Building an image around the upstream release
binary instead would make this deployment own the base-image
rebuild cadence and the per-architecture checksums, for a
static Go binary that uses none of the larger userland. The
freshcrab image is openSUSE Tumbleweed because its worker
tools must match the distro rpm; caddy terminates TLS and
proxies to the UI, and has no such coupling. The Alpine probe
image in the secret-readability checks above is the same call
at smaller scale: a throwaway container that only opens a
file or chowns a volume needs `head`/`chown`, nothing
distro-specific.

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
