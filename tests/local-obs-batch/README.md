# Local-OBS batch proof harness

End-to-end proof of the batched-update route (docs/batched-updates.md
section 8) against a local OBS instance only. No live OBS insert at
any point; the live delta (a real batch on live OBS, #1184, and the
live grader, #1150) stays NOT-PROVEN and is labelled as such in the
evidence record.

The stack is not duplicated here: bring up the geectl consumer
harness (geectl#1526, `tests/consumer-harness/harness.sh up` in
geectl), which seeds `consumer-{home,devel,target}` with
`consumer-pkg-{a,b,c}` and writes the env file this harness
consumes.

```sh
python3 tests/local-obs-batch/harness.py \
  --env-file /path/to/geectl/tests/consumer-harness/.env.local \
  --workdir /tmp/local-obs-batch-$(date +%s) \
  --freshcrab-bin ./target/debug/freshcrab \
  --approve-testing
```

Stages, each logged as it runs: loopback preflight, seed check,
local `openSUSE:Factory` seed (marker-checked; the three packages
at 1.0 with devel linkage to `consumer-devel`, so batch grouping
can resolve the devel project), waiting for the seeded
previous surface to build (every package succeeded in both
repositories of `consumer-devel` and the local Factory, so
the daemon gate never judges against an existing previous
package with no binaries), bringing the `consumer-devel`
fixture specs to the warning-clean seed shape (fixture-shape
checked; foreign specs refuse) with a package rpmlintrc filtering
only `unknown-key` — the local OBS development signing key is
unknown to rpmcrab's keyring, a fixture artifact, not a gate
waiver — declining the consumer seed's
open SR on the local instance (verified by id/action/state;
freshcrab would dedup that package's proof entry against it and
split it out of the batch — re-seeding files it fresh),
acting-login SSH key generation
(or `--ssh-key`) and registration on the local instance, lab
config generation (`batch_min_size: 3`, `testing: true`,
`report_only: false`, concurrency 1, daily SR cap 1,
`home_project: home:<acting-login>`, external stub agent),
bounded daemon run with the stub watcher live, `status --json`
capture of the held batch, optional
stamp-bound `approve-testing` through the decide CLI plus a second
bounded daemon run, final capture, and `evidence.json` judging
every leg — batch formed, one branch subproject, one worker run,
per-package stamps, combined verdict, pending filing held by
testing, approve-testing filing one multi-action SR, daily cap
moving by one, scaled observer reservation, SR id on every member,
no solo dispatch. A leg with no evidence reads NOT-PROVEN with the
reason; nothing is attested from the fake proof. Evidence binds to
the one held batch: the filed capture must name that batch id, the
pending filing must name its branch subproject, devel target and
approved stamp, the observer reservation must be the exact scaled
estimate committed for exactly the members, and the multi-action
leg is proven only by reading the filed request back from the
local instance — exactly one submit action per member, branch to
devel — never from the SR id in status alone.

Fail-closed bounds:

- The OBS (and Gitea) base must be a bare `http://` loopback URL.
  `https://api.opensuse.org`, a foreign host, userinfo, or a path
  refuses before any request or subprocess.
- A workdir holding a previous run's `queue.json`, `status-*.json`,
  `evidence.json` or `review_ruleset.json` refuses before any request or subprocess:
  stale state is never judged as this run's evidence. Use a fresh
  workdir per run.
- The Factory seed is marker-checked: existing
  `openSUSE:Factory` project/package state without the exact
  geectl consumer-harness marker title refuses before any
  mutation. Marker-owned state is reused.
- Freshcrab presents SSH Signature only: the daemon environment is
  an allowlist pinning both instance URLs to the local stack and
  stripping `GEECTL_OBS_PASSWORD`, `FRESHCRAB_*` overrides and
  proxies. The seed/registration stages use the local instance's
  development credential from the env file (loopback only, never
  printed, never in the daemon env) to seed Factory and register
  the acting login's SSH key. A local OBS without SSH-signature
  support answers 404 on `/person/<login>/ssh_keys`; the harness
  records that stage NOT-PROVEN with the reason and the batch
  legs stay NOT-PROVEN — the seed password is never substituted
  for the daemon's SSH credential.
- The agent section is an external stub watcher in the harness:
  mechanics-only, no model. It claims handovers, branches, bumps,
  runs spec-cleaner, waits for the OBS build, runs rpmcrab over
  the built RPMs, audits that only spec/.changes moved, captures
  the gate-stamp identity, and writes the completion/verdict pair
  labelled `local-obs-batch-stub`. A step that does not run marks
  the handover failed; nothing is attested unrun. The live grader
  stays NOT-PROVEN.
- The daemon gate runs the pinned rpmcrab and spec-cleaner
  from `/usr/local/bin` only (the daemon image carries them).
  A host without them reads those legs NOT-PROVEN and collect
  respawns/escalates; run the daemon where the pinned tools
  stand.
- The geectl stack build worker is opt-in
  (`CONSUMER_HARNESS_WORKER=1`); without it build-result legs
  stay unproven and the stub records the build wait outcome
  as the failure reason.

Unit tests need no containers:

```sh
python3 -m unittest discover -s tests/local-obs-batch -p "test_*.py"
```
