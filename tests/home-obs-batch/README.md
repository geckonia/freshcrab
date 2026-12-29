# Home-project batch proof harness

End-to-end batch proof against live OBS, bounded hard to the
acting login's home project (`home:<login>`). The Factory-role
and devel projects are marker-owned subprojects
(`home:<login>:batch-proof-factory` /
`home:<login>:batch-proof-devel`), the branch project is the
usual `home:<login>:branches:...` subproject, and the one filed
SR goes from that branch to the home devel subproject.

Bounds, enforced in code, not just documented:

- the daemon config carries `factory_project` inside
  `home_project`; config validation refuses any wider bound,
  non-testing mode, qualified package lists, `watch_all_packages`,
  non-OBS forges, review stages and the releaser in the lab;
- every geectl call the harness makes names a project inside
  home, checked before the subprocess runs;
- no SR, accept/decline, insert, upload or commit outside home;
- cleanup in the same run: the filed SR is revoked, the
  marker-owned projects (and the batch branch project) are
  deleted and verified gone, the stub grader image removed.

The worker is the mechanics-only external stub watcher from
`tests/local-obs-batch/` and the daemon grader is a
mechanics-only stub container image (no model). This proves
batch mechanics against live OBS inside home; the live grader
and a real/full-size Factory batch stay NOT-PROVEN under their
own issues.

Run (fresh workdir per run; SSH Signature auth only):

```sh
cargo build
python3 tests/home-obs-batch/harness.py \
  --login <login> --ssh-key <key-path> \
  --workdir /tmp/home-obs-batch-run \
  --freshcrab-bin target/debug/freshcrab \
  --approve-testing
```

Evidence lands in `<workdir>/evidence.json` with every leg
proven or NOT-PROVEN, the home objects created, and the cleanup
record.

Known lab deltas, stated NOT-PROVEN: dependency-graph ordering
(reads the real Factory project, unknown in the lab), live grader,
real/full-size Factory batch. Manual `hygiene --enforce` is an
explicit operator leaf outside the daemon lab gate; do not run it
against a lab config. An OBS auth failure stops the run with no
cleanup attempt and no retry; marker projects may stand and are
cleaned first on the next verified-auth attempt. Exit 0 requires
proven legs and cleanup revoked/deleted/verified-gone.
