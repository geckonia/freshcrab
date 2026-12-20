# freshcrab — Quadlet deployment

Rootless podman user units for the daemon and the dashboard,
ported from the
packaging skill's `contrib/container/` skeleton (issue #44).

| File | What it is |
|---|---|
| `freshcrab.container` | the daemon unit: queue store in the state volume, config and review ruleset in the config volume, secrets as the daemon environment |
| `freshcrab-ui.container` | the dashboard unit: `freshcrab-ui` against the daemon API, no volumes (loopback: no secrets) |
| `freshcrab-update.service` | rebuilds the image once, restarts both units |
| `freshcrab-update.timer` | nightly update, enabled deliberately |
| `Containerfile` | minimal image (builds both release binaries) |

## Install

```sh
mkdir -p ~/.config/containers/systemd ~/.config/freshcrab
cp contrib/quadlet/freshcrab.* ~/.config/containers/systemd/
cp config.yaml review_ruleset.json ~/.config/freshcrab/
systemctl --user daemon-reload
```

Edit `~/.config/freshcrab/config.yaml` for the deployment. The
unit mounts that directory read-only at `/etc/freshcrab` and
runs the daemon as
`freshcrab --queue /var/lib/freshcrab/queue.json --review-ruleset /etc/freshcrab/review_ruleset.json daemon --config /etc/freshcrab/config.yaml`.
Without `review_ruleset.json` beside the config, review-queue
classification fails (the cycle still runs, but nothing
classifies). The read-only mount also means a dashboard priority
change cannot replace the config file: priority overrides are
unavailable in this deployment (edit `priority_overrides` in the
config by hand and restart), unlike the compose deployment,
whose config directory is writable for exactly that write.

An existing deployment creates the secrets it does not have yet
and copies `review_ruleset.json` into `~/.config/freshcrab/`
before restarting on the updated unit: a missing secret stops
the unit starting, and the ruleset is read from the config
volume, not the state volume.

The daemon needs a checkout to build from until its image is
published: keep one at `~/src/freshcrab` (the path the update
service builds from), and point the unit's image at it — the unit
uses `localhost/freshcrab:latest` with `Pull=never` until a
published image exists, at which point the `Containerfile` moves
to the repo root as the Dockerfile and the units point at the
published image.

## Secrets

Create every podman secret the unit names before the first
start: a missing secret stops the unit starting, and podman
secrets cannot be empty. The secrets enter the daemon process
as its environment. The live executor passes a subset on to
worker containers as environment variables: the OBS login/API
key (the plain names for the default instance, the selected
instance's alias names for any other) and the agent provider
key. The forge tokens (plain and per-host), the Gitea token,
the Bugzilla, Redmine and Jira source keys, and the webhook
URLs stay in the daemon process only — no forge token passes
to a worker. Only the winning OBS credential form's file (an
SSH key file with its companion private key or agent socket,
or a `_FILE` secret) mounts read-only into a worker sandbox;
no other secret is mounted as a file.

The OBS login is required in one of its forms, in geectl's
precedence order — Signature, then Bearer, then Basic. With a
username/password pair, both secrets hold real values. With
the `GEECTL_OBS_APIKEY` drop-in below instead, the key wins
over the Basic pair and the pair is never validated, but the
unit still names both secrets, so they are still created,
each holding a single space. The SSH-key drop-in below does
not compose with that placeholder: a password source beside
an SSH key is refused even when blank, and the shipped unit
always names the password secret, so the Signature form
needs a local unit copy with the password `Secret=` line
removed (the username secret then holds the real username). The Gitea token secret likewise always exists:
a real token when the deployment uses Gitea, otherwise a
single space — geectl rejects a blank token rather than
reading it as unconfigured, so the daemon records a Gitea
credential misconfiguration and that arm stays unscannable;
no placeholder reads as no Gitea configured. The `${VAR:- }`
form below creates the single-space placeholder automatically
when the variable is unset or empty:

```sh
printf '%s' "${GEECTL_OBS_USERNAME:- }" | podman secret create freshcrab-geectl-obs-username -
printf '%s' "${GEECTL_OBS_PASSWORD:- }" | podman secret create freshcrab-geectl-obs-password -
printf '%s' "${GEECTL_GITEA_TOKEN:- }" | podman secret create freshcrab-gitea-token -
```

The forge tokens, the source keys and the notification webhook
URLs are optional:
the daemon reads a blank value as unconfigured, so an unused
one is created holding a single space. The `${VAR:- }` form
below does that automatically when the variable is unset or
empty, and uses the real value when it is set. The Jira pair is
both-or-neither: a half-configured pair reads as no credential.

```sh
printf '%s' "${BUGZILLA_API_KEY:- }" | podman secret create freshcrab-bugzilla-api-key -
printf '%s' "${REDMINE_API_KEY:- }" | podman secret create freshcrab-redmine-api-key -
printf '%s' "${GITHUB_TOKEN:- }" | podman secret create freshcrab-github-token -
printf '%s' "${GITLAB_TOKEN:- }" | podman secret create freshcrab-gitlab-token -
printf '%s' "${JIRA_USER:- }" | podman secret create freshcrab-jira-user -
printf '%s' "${JIRA_TOKEN:- }" | podman secret create freshcrab-jira-token -
printf '%s' "${FRESHCRAB_DISCORD_WEBHOOK_URL:- }" | podman secret create freshcrab-discord-webhook-url -
printf '%s' "${FRESHCRAB_SLACK_WEBHOOK_URL:- }" | podman secret create freshcrab-slack-webhook-url -
```

### Credentials the unit cannot list

Some credential names depend on the deployment, so the unit
cannot name them: the OBS API key alternative
(`GEECTL_OBS_APIKEY`: Bearer auth, which wins over the
username/password pair when both are set), the OBS SSH key
alternative (`GEECTL_OBS_SSH_KEY`, with `GEECTL_OBS_USERNAME`:
Signature auth, which wins over an API key, with a password
beside the key refused — see the placeholder warning above;
its value names a private key file, a public-key file whose
companion private key or agent signs, or an agent-held key
fingerprint, so a container deployment must also make that
key, companion, or agent socket available to the daemon and
its worker containers), the
per-instance alias variables (`GEECTL_OBS_USERNAME_<ALIAS>`,
`GEECTL_OBS_PASSWORD_<ALIAS>`, `GEECTL_OBS_APIKEY_<ALIAS>`,
`GEECTL_OBS_SSH_KEY_<ALIAS>`, `GEECTL_GITEA_TOKEN_<ALIAS>`), the per-host forge tokens
(`GITHUB_TOKEN_<HOST>`, `GITLAB_TOKEN_<HOST>`, host uppercased
with dots and dashes as underscores), and the agent provider
key (`<PROVIDER>_API_KEY`, from the configured model). Add each
one the deployment uses as a quadlet drop-in: create the
podman secret, then name it in
`~/.config/containers/systemd/freshcrab.container.d/10-credentials.conf`:

```ini
[Container]
Secret=freshcrab-geectl-obs-apikey,type=env,target=GEECTL_OBS_APIKEY
Secret=freshcrab-github-token-ghe-example-com,type=env,target=GITHUB_TOKEN_GHE_EXAMPLE_COM
```

```sh
printf '%s' "$GEECTL_OBS_APIKEY" | podman secret create freshcrab-geectl-obs-apikey -
printf '%s' "$GITHUB_TOKEN_GIT_EXAMPLE_COM" | podman secret create freshcrab-github-token-git-example-com -
systemctl --user daemon-reload
systemctl --user restart freshcrab.service
```

Alias secrets alone do not create an instance: aliases come
from the geectl config file's `[instances]` table (alias to
URL), which the daemon reads from
`$XDG_CONFIG_HOME/geectl/config.toml`. Put that file at
`~/.config/freshcrab/geectl/config.toml` (it rides the config
volume to `/etc/freshcrab/geectl/config.toml`) and name the
config home in the same drop-in:

```ini
[Container]
Environment=XDG_CONFIG_HOME=/etc/freshcrab
```

Without it, an alias's credentials are never enumerated and
that instance is never polled.

Only add a drop-in secret that holds a real value: a blank
winning geectl credential (`GEECTL_OBS_APIKEY`, the alias
variables) is rejected, not read as unconfigured. A blank
losing form is never validated — a blank alias
username/password pair beside a real alias API key resolves
as Bearer, and a blank alias API key beside an alias SSH key
resolves as Signature, the same precedence as the plain
names — but a blank alias password beside an alias SSH key
is refused, like the plain names. The `_FILE` credential
variants name host paths and are not used in the container;
the secret is the file's content, delivered as the plain
variable.

The skill's human-run `secrets` subcommand ("run it yourself,
never from an agent") does not transfer: provisioning is the
operator's job, by the commands above. Podman keeps secrets
unencrypted under the home directory (mode 0600).

## Volumes

| Volume | In the container | What it holds |
|---|---|---|
| `freshcrab-state` | `/var/lib/freshcrab` | the queue store (`/var/lib/freshcrab/queue.json`) and the state beside it: queue lock, budget ledger, auth-breaker state, comparison cache, Repology limiter/dump cache |
| `freshcrab-memory` | `/var/lib/freshcrab/memory` | durable observer memory |
| `freshcrab-toolstate` | `/var/lib/freshcrab/toolstate` | tool state (geectl working state) |
| `freshcrab-scratch` | `/var/tmp` | scratch |
| tmpfs | `/var/cache/freshcrab` | cache, gone on stop |
| `%h/.config/freshcrab` (ro) | `/etc/freshcrab` | `config.yaml`, `review_ruleset.json`, and for instance aliases `geectl/config.toml` |

The queue path is named in the unit's `Exec=` (and the image
`CMD`), not left to the relative `queue.json` default in the
image workdir: the state volume is the queue store's home
regardless of the image's workdir.

## Run

```sh
systemctl --user enable --now freshcrab.service freshcrab-ui.service
systemctl --user enable --now freshcrab-update.timer
```

The dashboard is at `http://127.0.0.1:8080` on the host: both
units run on the host network, so the UI binds the host loopback
and reaches the daemon API at `127.0.0.1:8081`. The UI unit
holds no secrets and no volumes on loopback — forge credentials
and state stay in the daemon unit. To move the dashboard, edit
the UI unit's `Exec=` (`--bind`/`--port`/`--daemon-url`); a
non-loopback bind also needs `FRESHCRAB_UI_PASSWORD_HASH[_FILE]`
in the UI unit's environment (see `docs/runbook.md`). To move the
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

Live workers have a runtime prerequisite this deployment does
not meet: the opencode backend spawns each worker container
itself, with `podman run`, and supervises it with `podman
inspect`/`kill`, but the image ships no Podman binary and the
units provide no runtime endpoint (no host socket mount, no
`CONTAINER_HOST`), so live opencode workers cannot spawn here.
Report-only and dry-run deployments never spawn and are
unaffected; a live deployment uses a handover backend (`muse`
or `external`) whose watcher runs outside, or a daemon
deployment where Podman and its runtime endpoint are available
to the daemon process.

## What changed from the skill shape

- The `opencode serve` process, the socat relay service and the
  host workdir mount are gone: the unit runs the daemon binary
  with the queue store in the state volume and the config and
  review ruleset in the read-only config volume.
- The six agent secrets (oscrc, tea config, GitHub hosts, Bugzilla
  API key, SSH key, agent password) are the daemon's own
  credentials: the OBS login, the Gitea token, the source keys
  and the webhook URLs above. The SSH key, tea config, GitHub
  hosts and agent password were the interactive agent's, not the
  daemon's.
- No relay, no drop-ins for relay/teardown, no per-instance
  templating: the daemon is a single unit, not a per-instance
  agent server. A drop-in adds deployment-specific credentials
  only (see Secrets).
