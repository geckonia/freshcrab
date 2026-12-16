# freshcrab daemon — Quadlet deployment

Rootless podman user units for the daemon, ported from the
packaging skill's `contrib/container/` skeleton (issue #44).

| File | What it is |
|---|---|
| `freshcrab.container` | the daemon unit: `freshcrab daemon --config /etc/freshcrab/config.yaml` |
| `freshcrab-update.service` | rebuilds the image, restarts the daemon |
| `freshcrab-update.timer` | nightly update, enabled deliberately |
| `Containerfile` | minimal daemon image (builds the release binary) |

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

Create the four podman secrets before the first start. They are
scoped to the daemon's executor process only (environment of the
daemon process); no secret is mounted into any worker sandbox.

```sh
printf '%s' "$GEECTL_OBS_USERNAME" | podman secret create freshcrab-geectl-obs-username -
printf '%s' "$GEECTL_OBS_PASSWORD" | podman secret create freshcrab-geectl-obs-password -
printf '%s' "$GEECTL_GITEA_TOKEN" | podman secret create freshcrab-gitea-token -
printf '%s' "$BUGZILLA_API_KEY" | podman secret create freshcrab-bugzilla-api-key -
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
systemctl --user enable --now freshcrab.service
systemctl --user enable --now freshcrab-update.timer
```

The dashboard is at `http://127.0.0.1:8080` on the host: the unit
runs on the host network, which is what makes the loopback-bound
dashboard reachable. That address assumes the default loopback
`ui_bind` — a configured `ui_bind` moves the dashboard: a specific
address is reachable at that address, while a wildcard (`0.0.0.0` or
`::`) listens on all interfaces and is reached at a host address
with the configured `ui_port` — and the network is the unit's choice, not the
image's: the image alone runs on its own loopback.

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
