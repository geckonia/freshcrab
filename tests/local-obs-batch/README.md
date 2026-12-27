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
lab config generation (`batch_min_size: 3`, `testing: true`,
`report_only: false`, concurrency 1, daily SR cap 1), bounded
daemon run, `status --json` capture of the held batch, optional
stamp-bound `approve-testing` through the decide CLI plus a second
bounded daemon run, final capture, and `evidence.json` judging
every leg — batch formed, one branch subproject, one worker run,
per-package stamps, combined verdict, pending filing held by
testing, approve-testing filing one multi-action SR, daily cap
moving by one, scaled observer reservation, SR id on every member,
no solo dispatch. A leg with no evidence reads NOT-PROVEN with the
reason; nothing is attested from the fake proof.

Fail-closed bounds:

- The OBS (and Gitea) base must be a bare `http://` loopback URL.
  `https://api.opensuse.org`, a foreign host, userinfo, or a path
  refuses before any request or subprocess.
- A workdir holding a previous run's `queue.json`, `status-*.json`,
  `evidence.json` or `review_ruleset.json` refuses before any request or subprocess:
  stale state is never judged as this run's evidence. Use a fresh
  workdir per run.
- Freshcrab presents SSH Signature only: the daemon environment is
  an allowlist pinning both instance URLs to the local stack and
  stripping `GEECTL_OBS_PASSWORD`, `FRESHCRAB_*` overrides and
  proxies. The local
  instance needs the acting login's SSH key registered for the
  batch legs to run; without it they read NOT-PROVEN, honestly.
- The worker/grader leg is mechanics-only unless the configured
  agent model run is real (a non-free credential); the evidence
  record says which.
- The geectl stack has no build worker, so build-result legs stay
  unproven here (geectl#1522).

Unit tests need no containers:

```sh
python3 -m unittest discover -s tests/local-obs-batch -p "test_*.py"
```
