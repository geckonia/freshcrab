# freshcrab — Quadlet deployment

Rootless podman user units for the daemon and the dashboard,
ported from the
packaging skill's `contrib/container/` skeleton (issue #44).

| File | What it is |
|---|---|
| `freshcrab.container` | the daemon unit: `freshcrab daemon --config /etc/freshcrab/config.yaml`, secrets + state |
| `freshcrab-ui.container` | the dashboard unit: `freshcrab-ui` against the daemon API, no secrets, no volumes |
| `freshcrab-update.service` | rebuilds the image once, restarts both units |
| `freshcrab-update.timer` | nightly update, enabled deliberately |
| `Containerfile` | minimal image (builds both release binaries) |

## Install

```sh
mkdir -p ~/.config/containers/systemd
cp contrib/quadlet/freshcrab.* ~/.config/containers/systemd/
systemctl --user daemon-reload
```

The daemon needs a checkout to build from until its image is
published: keep one at `~/src/freshcrab` (the path the update
service builds from), and point the unit's image at it — the unit
uses `localhost/freshcrab:latest` with `Pull=never` until a
published image exists, at which point the `Containerfile` moves
to the repo root as the Dockerfile and the units point at the
published image.

## Secrets

Create the five podman secrets before the first start. They are
scoped to the daemon's executor process only (environment of the
daemon process); no secret is mounted into any worker sandbox.

```sh
printf '%s' "$GEECTL_OBS_USERNAME" | podman secret create freshcrab-geectl-obs-username -
printf '%s' "$GEECTL_OBS_PASSWORD" | podman secret create freshcrab-geectl-obs-password -
printf '%s' "$GEECTL_GITEA_TOKEN" | podman secret create freshcrab-gitea-token -
printf '%s' "$BUGZILLA_API_KEY" | podman secret create freshcrab-bugzilla-api-key -
printf '%s' "$REDMINE_API_KEY" | podman secret create freshcrab-redmine-api-key -
```

The skill's human-run `secrets` subcommand ("run it yourself,
never from an agent") does not transfer: provisioning is the
operator's job, by the commands above. Podman keeps secrets
unencrypted under the home directory (mode 0600).

## Volumes

| Volume | In the container | What it holds |
|---|---|---|
| `freshcrab-state` | `/var/lib/freshcrab` | queue store and daemon state |
| `freshcrab-memory` | `/var/lib/freshcrab/memory` | durable observer memory |
| `freshcrab-toolstate` | `/var/lib/freshcrab/toolstate` | tool state (geectl working state) |
| `freshcrab-scratch` | `/var/tmp` | scratch |
| tmpfs | `/var/cache/freshcrab` | cache, gone on stop |
| `%h/.config/freshcrab` (ro) | `/etc/freshcrab` | `config.yaml` |

## Run

The daemon entry point exists: the unit runs the daemon as
`freshcrab daemon --config /etc/freshcrab/config.yaml`, reading
`config.yaml` from the read-only config volume:

```sh
systemctl --user enable --now freshcrab.service freshcrab-ui.service
systemctl --user enable --now freshcrab-update.timer
```

The dashboard is at `http://127.0.0.1:8080` on the host: both
units run on the host network, so the UI binds the host loopback
and reaches the daemon API at `127.0.0.1:8081`. The UI unit
holds no secrets and no volumes — forge credentials and state
stay in the daemon unit. To move the dashboard, edit the UI
unit's `Exec=` (`--bind`/`--port`/`--daemon-url`); to move the
API, set `api_bind`/`api_port` in the daemon config and point
`--daemon-url` at it. `ui_bind`/`ui_port` in an existing daemon
config are accepted and ignored for one release, with one
startup warning naming them — remove them. The network is
the units' choice, not the image's: the image alone runs on its
own loopback. Daemon down, the dashboard serves its last
snapshot under a stale banner; proxied `/api/*` answers 503.

The timer is enabled deliberately: unlike the skill's timer, which
exists but is not enabled by install ("enable it after one watched
run"), the daemon is meant to run unattended, so the nightly
update runs from the start.

## What changed from the skill shape

- The `opencode serve` process, the socat relay service and the
  host workdir mount are gone: the unit runs the daemon binary as
  `freshcrab daemon --config /etc/freshcrab/config.yaml` (it reads
  `config.yaml` from the read-only config volume).
- The six agent secrets (oscrc, tea config, GitHub hosts, Bugzilla
  API key, SSH key, agent password) are four executor-scoped ones
  (OBS login, Gitea token, Bugzilla API key). The SSH key, tea
  config, GitHub hosts and agent password were the interactive
  agent's, not the daemon's.
- No relay, no drop-ins for relay/teardown, no per-instance
  templating: the daemon is a single unit, not a per-instance
  agent server.
