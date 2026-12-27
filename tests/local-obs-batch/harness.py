#!/usr/bin/env python3
"""Local-OBS end-to-end batch proof harness (freshcrab #1225).

Drives a small (3-5 package) batch in testing mode against a local
OBS instance only, capturing `freshcrab status` / `status --json`
evidence for every step-7 leg (docs/batched-updates.md section 8).
It reuses the geectl consumer harness (geectl#1526) env-file
contract instead of duplicating a stack: bring that stack up first,
then point this harness at its env file.

Fail-closed: the OBS base must be a bare http:// loopback URL.
Anything else -- https, a foreign host, userinfo, a path -- refuses
before any request or subprocess, so this harness cannot insert
into live OBS. Legs that do not run read NOT-PROVEN in the evidence
record, never attested. The worker/grader leg is labelled by the
configured agent: a stub command is mechanics-only.
"""
import argparse
import base64
import json
import os
import subprocess
import sys
import urllib.parse
import urllib.request

LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
LEGS = [
    "batch_formed",
    "one_branch_subproject",
    "one_worker_run",
    "per_package_stamps",
    "combined_verdict",
    "pending_filing_held_by_testing",
    "approve_testing_files_one_multi_action_sr",
    "daily_cap_moves_by_one",
    "scaled_observer_reservation",
    "sr_id_on_every_member",
    "no_solo_dispatch",
]


def validate_loopback_url(url, what="OBS"):
    """Return the normalised base or raise ValueError.

    Only a bare http:// loopback base passes; live OBS
    (https://api.opensuse.org) and every other shape refuse.
    """
    if not url or url.strip() != url:
        raise ValueError(f"{what} URL is empty or padded: {url!r}")
    parts = urllib.parse.urlsplit(url)
    if parts.scheme != "http":
        raise ValueError(f"{what} URL must be http:// loopback, got {url!r}")
    if parts.hostname not in LOOPBACK_HOSTS:
        raise ValueError(f"{what} URL host is not loopback: {url!r}")
    if parts.username or parts.password:
        raise ValueError(f"{what} URL must carry no userinfo: {url!r}")
    try:
        port = parts.port
    except ValueError:
        raise ValueError(f"{what} URL port is invalid: {url!r}")
    if port is not None and not 1 <= port <= 65535:
        raise ValueError(f"{what} URL port is invalid: {url!r}")
    if parts.path not in ("", "/") or parts.query or parts.fragment:
        raise ValueError(f"{what} URL must be a bare base: {url!r}")
    return url.rstrip("/")


def parse_env_file(text):
    env = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
            value = value[1:-1]
        env[key.strip()] = value
    return env


def render_config(packages, batch_min_size=3):
    """The lab config section 8 names: small batch, testing held."""
    if not 3 <= len(packages) <= 5:
        raise ValueError("proof batch is 3-5 packages")
    if not 2 <= batch_min_size <= len(packages):
        raise ValueError("batch_min_size must fit the proof batch")
    pkgs = "\n".join(f"  - {p}" for p in packages)
    return f"""targets:
  - factory
packages:
{pkgs}
watch_all_packages: false
forges:
  - obs
concurrency: 1
daily_sr_cap: 1
batch_min_size: {batch_min_size}
kill_switch: false
report_only: false
testing: true
dry_run: false
observer:
  token_cap: 1000000
  prices:
    - test-model=1.00:2.00
  action_unit_model: test-model
  action_unit_estimate_input_tokens: 1000
  action_unit_estimate_output_tokens: 500
  batch_per_package_estimate_input_tokens: 100
  batch_per_package_estimate_output_tokens: 50
"""


def _leg(proven, detail):
    return {"state": "proven" if proven else "NOT-PROVEN", "detail": detail}


def evidence_from_status(status, packages, cap_before=None):
    """Judge every leg from one status --json document.

    Absent evidence is NOT-PROVEN with the reason, never a pass.
    """
    batches = status.get("batches") or []
    batch = next(
        (b for b in batches if set(packages) <= set(b.get("members") or [])),
        None,
    )
    if batch is None:
        return {leg: _leg(False, "no batch holding the proof packages")
                for leg in LEGS}
    members = batch.get("members") or []
    filings = batch.get("member_filings") or []
    pending = batch.get("pending_filing") or {}
    verdict = batch.get("verdict") or {}
    spawn = batch.get("spawn_record") or {}
    cap = batch.get("daily_sr_cap") or {}
    reservation = batch.get("observer_reservation") or {}
    member_srs = batch.get("member_sr_ids") or []
    sr_id = batch.get("sr_id")
    solo = [
        item for item in (status.get("open") or [])
        if item.get("package") in packages and not item.get("batch_id")
        and (item.get("status") == "in_progress" or item.get("step"))
    ]
    cap_moved = (
        cap_before is not None
        and cap.get("filed_today") is not None
        and cap["filed_today"] - cap_before == 1
    )
    return {
        "batch_formed": _leg(True, f"batch {batch.get('id')} members {members}"),
        "one_branch_subproject": _leg(
            bool(batch.get("branch_project")),
            f"branch_project={batch.get('branch_project')!r}"),
        "one_worker_run": _leg(
            bool(spawn.get("run_id")) and bool(spawn.get("finished")),
            f"spawn={spawn!r}"),
        "per_package_stamps": _leg(
            set(packages) <= {f.get("package") for f in filings}
            and all((f.get("filing") or {}).get("tree") for f in filings),
            f"proven={batch.get('proven_members')!r}"),
        "combined_verdict": _leg(
            verdict.get("kind") == "GO" and bool(batch.get("batch_stamp"))
            and verdict.get("tree") == batch.get("batch_stamp"),
            f"verdict={verdict!r} stamp={batch.get('batch_stamp')!r}"),
        "pending_filing_held_by_testing": _leg(
            bool(pending) and batch.get("testing") is True
            and set(packages) <= set(pending.get("source_packages") or []),
            f"testing={batch.get('testing')!r} pending={pending!r}"),
        "approve_testing_files_one_multi_action_sr": _leg(
            bool(sr_id) and bool(batch.get("testing_approved_stamp"))
            and batch.get("testing_approved_stamp") == batch.get("batch_stamp"),
            f"sr_id={sr_id!r} approved_stamp="
            f"{batch.get('testing_approved_stamp')!r}"),
        "daily_cap_moves_by_one": _leg(
            cap_moved, f"cap_before={cap_before!r} cap={cap!r}"),
        "scaled_observer_reservation": _leg(
            (reservation.get("scaled_input_tokens") or 0) > 1000
            and set(packages) <= set(reservation.get("charged_members") or []),
            f"reservation={reservation!r}"),
        "sr_id_on_every_member": _leg(
            bool(sr_id)
            and {row.get("package") for row in member_srs} >= set(packages)
            and all(str(row.get("sr_id")) == str(sr_id)
                    for row in member_srs
                    if row.get("package") in packages),
            f"member_sr_ids={member_srs!r}"),
        "no_solo_dispatch": _leg(not solo, f"solo in-progress={solo!r}"),
    }


def merge_legs(*leg_sets):
    """Proven in any capture wins: filing clears the held fields,
    so held+filed evidence must merge, never overwrite."""
    merged = {}
    for legs in leg_sets:
        for leg, result in legs.items():
            if leg not in merged or result["state"] == "proven":
                merged[leg] = result
    return merged


def child_environment(env, obs_url, gitea_url):
    """Daemon env pinned to the local stack, nothing inherited
    that can override the lab config or reach a live instance."""
    child = {
        k: v for k, v in os.environ.items()
        if k in ("PATH", "HOME", "LANG", "LC_ALL", "TZ", "TMPDIR")
    }
    child["GEECTL_OBS_URL"] = obs_url
    child["GEECTL_GITEA_URL"] = gitea_url
    child["NO_PROXY"] = "127.0.0.1,localhost"
    child["no_proxy"] = "127.0.0.1,localhost"
    for key in ("GEECTL_OBS_USERNAME", "GEECTL_OBS_SSH_KEY",
                "GEECTL_GITEA_TOKEN_FILE"):
        if env.get(key):
            child[key] = env[key]
    return child


STALE_STATE_FILES = ("queue.json", "evidence.json", "status-before.json",
                     "status-held.json", "status-filed.json",
                     "review_ruleset.json")


def refuse_stale_workdir(workdir):
    """Refuse a workdir holding a previous run's state.

    Stale queue/status/evidence judged as this run's evidence is
    exactly the false-proven rerun shape: cap_before from the old
    batch, held legs proven from the old queue, approve-testing
    deciding the old batch id. Refuse before any request or
    subprocess; the operator uses a fresh workdir per run.
    """
    stale = [name for name in STALE_STATE_FILES
             if os.path.exists(os.path.join(workdir, name))]
    if stale:
        raise ValueError(
            f"workdir {workdir} holds stale state {stale}; refusing "
            "to judge a previous run as this run's evidence, use a "
            "fresh workdir")


def subprocess_outcome(name, proc):
    """Stage detail judging a subprocess exit, output tail bounded.

    A non-zero exit is named as a failure with the last output
    lines, so evidence shows why legs did not run instead of
    discarding stdout/stderr/exit.
    """
    tail = "\n".join(
        line[:200] for line in
        ((proc.stdout or "") + (proc.stderr or "")).splitlines()[-5:])
    verdict = "ok" if proc.returncode == 0 else "FAILED"
    detail = f"{name} exit={proc.returncode} ({verdict})"
    if tail:
        detail += f" output-tail: {tail}"
    return detail


def worker_grader_label(config_text):
    """Label derived from the generated config, never hardcoded:
    no agent section means no real model run can be claimed."""
    if "\nagent:" in "\n" + config_text:
        return ("agent section present in generated config; grader "
                "leg still judged from status evidence only")
    return ("no agent section in generated config: worker/grader "
            "mechanics-only, live grader NOT-PROVEN")


def preflight(obs_url, projects, packages, timeout=10, auth=None):
    """Read-only seed check against the local instance."""
    base = validate_loopback_url(obs_url)
    seen = {}
    for project in projects:
        req = urllib.request.Request(f"{base}/source/{project}")
        if auth:
            token = base64.b64encode(auth.encode()).decode()
            req.add_header("Authorization", f"Basic {token}")
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}))
        with opener.open(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", "replace")
        seen[project] = [p for p in packages if f'name="{p}"' in body]
        if seen[project] != list(packages):
            raise ValueError(
                f"seed project {project} holds {seen[project]}, "
                f"expected {list(packages)}")
    return seen


def run(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--env-file", required=True,
                        help="geectl consumer-harness env file")
    parser.add_argument("--workdir", required=True)
    parser.add_argument("--freshcrab-bin", default="freshcrab")
    parser.add_argument("--daemon-seconds", type=int, default=120)
    parser.add_argument("--approve-testing", action="store_true",
                        help="record approve-testing once held, then "
                             "capture the filed evidence")
    args = parser.parse_args(argv)

    with open(args.env_file, encoding="utf-8") as fh:
        env = parse_env_file(fh.read())
    # Refuse before any request/subprocess if not loopback.
    obs_url = validate_loopback_url(env.get("GEECTL_OBS_URL", ""))
    gitea_url = validate_loopback_url(
        env.get("GEECTL_GITEA_URL", ""), "Gitea")
    projects = [p for p in env.get(
        "CONSUMER_HARNESS_SEED_PROJECTS",
        "consumer-home,consumer-devel,consumer-target").split(",") if p]
    packages = [p for p in env.get(
        "CONSUMER_HARNESS_SEED_PACKAGES",
        "consumer-pkg-a,consumer-pkg-b,consumer-pkg-c").split(",") if p]

    refuse_stale_workdir(args.workdir)
    os.makedirs(args.workdir, exist_ok=True)
    stages = []

    def stage(name, detail):
        stages.append({"stage": name, "detail": detail})
        print(f"[{name}] {detail}", flush=True)

    stage("preflight", f"loopback OBS {obs_url} projects={projects}")
    auth = None
    if env.get("GEECTL_OBS_USERNAME") and env.get("GEECTL_OBS_PASSWORD"):
        # Local seed read only; stripped from the daemon env below.
        auth = env["GEECTL_OBS_USERNAME"] + ":" + env["GEECTL_OBS_PASSWORD"]
    seen = preflight(obs_url, projects, packages, auth=auth)
    stage("seed", f"seed packages present: {seen}")

    config_path = os.path.abspath(os.path.join(args.workdir, "config.yaml"))
    queue_path = os.path.abspath(os.path.join(args.workdir, "queue.json"))
    ruleset_path = os.path.abspath(
        os.path.join(args.workdir, "review_ruleset.json"))
    repo_ruleset = os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "..", "..",
        "review_ruleset.json")
    if os.path.exists(repo_ruleset) and not os.path.exists(ruleset_path):
        with open(repo_ruleset, encoding="utf-8") as src, \
                open(ruleset_path, "w", encoding="utf-8") as dst:
            dst.write(src.read())
    # event/decide refuse an explicit --review-ruleset
    # (refuse_operator_unused); only daemon/status take it.
    base_args = [args.freshcrab_bin, "--config", config_path,
                 "--queue", queue_path]
    daemon_args = base_args + ["--review-ruleset", ruleset_path]
    config_text = render_config(packages)
    with open(config_path, "w", encoding="utf-8") as fh:
        fh.write(config_text)
    stage("config", f"wrote {config_path} (testing, batch_min_size=3)")

    # Freshcrab presents SSH Signature only; no password or alias
    # credential, no proxy, no FRESHCRAB_* override reaches the
    # daemon, and both instance URLs pin to the local stack. The
    # local instance needs the acting login's SSH key registered,
    # or the batch legs honestly read NOT-PROVEN below.
    child_env = child_environment(env, obs_url, gitea_url)

    def status_json(label):
        try:
            proc = subprocess.run(
                daemon_args + ["status", "--json"],
                capture_output=True, text=True, env=child_env, timeout=120,
                cwd=args.workdir)
        except (OSError, subprocess.TimeoutExpired) as exc:
            stage(f"status-{label}", f"unavailable: {exc}")
            return {}
        path = os.path.join(args.workdir, f"status-{label}.json")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(proc.stdout)
        stage(f"status-{label}",
              subprocess_outcome(f"status-{label}", proc)
              + f" captured {path}")
        try:
            return json.loads(proc.stdout)
        except json.JSONDecodeError:
            return {}

    before = status_json("before")
    cap_before = 0 if before.get("queue_missing") else None
    for batch in before.get("batches") or []:
        if cap_before is None:
            cap_before = (batch.get("daily_sr_cap") or {}).get("filed_today")
    # Seed pending routine entries (seed versions 1.0 -> 1.1) so
    # grouping has its signals; discovery against a Factory project
    # the local seed does not create is not invented here.
    for package in packages:
        try:
            proc = subprocess.run(
                base_args + ["--live", "event", package, "--to", "queued",
                             "--factory-version", "1.0",
                             "--upstream-version", "1.1"],
                env=child_env, timeout=120, capture_output=True,
                text=True, cwd=args.workdir)
            stage("seed-entry", subprocess_outcome(package, proc))
        except (OSError, subprocess.TimeoutExpired) as exc:
            stage("seed-entry", f"{package} unavailable: {exc}")

    stage("daemon", f"bounded run {args.daemon_seconds}s (testing mode)")
    try:
        proc = subprocess.run(
            daemon_args + ["daemon"],
            env=child_env, timeout=args.daemon_seconds,
            capture_output=True, text=True, cwd=args.workdir)
        stage("daemon", subprocess_outcome("daemon", proc))
    except OSError as exc:
        stage("daemon", f"unavailable: {exc}")
    except subprocess.TimeoutExpired as exc:
        def _text(value):
            if isinstance(value, bytes):
                return value.decode("utf-8", "replace")
            return value or ""
        tail = "\n".join(
            line[:200] for line in
            (_text(exc.stdout) + _text(exc.stderr)).splitlines()[-5:])
        stage("daemon", "bound reached, daemon stopped by harness"
              + (f" output-tail: {tail}" if tail else ""))

    held = status_json("held")
    legs = evidence_from_status(held, packages, cap_before)

    if args.approve_testing:
        batch = next((b for b in held.get("batches") or []
                      if set(packages) <= set(b.get("members") or [])), None)
        if batch and legs["pending_filing_held_by_testing"]["state"] == "proven":
            stage("approve-testing", f"batch {batch['id']}")
            try:
                proc = subprocess.run(
                    base_args + ["--live",
                                 "decide", batch["id"], "--fingerprint",
                                 f"batch:{batch['id']}", "--decision",
                                 "approve-testing", "--decided-by",
                                 "local-obs-batch-harness"],
                    env=child_env, timeout=120, capture_output=True,
                    text=True, cwd=args.workdir)
                stage("decide", subprocess_outcome("decide", proc))
                if proc.returncode == 0:
                    proc = subprocess.run(
                        daemon_args + ["daemon"],
                        env=child_env, timeout=args.daemon_seconds,
                        capture_output=True, text=True, cwd=args.workdir)
                    stage("daemon-after-decide",
                          subprocess_outcome("daemon", proc))
            except subprocess.TimeoutExpired as exc:
                def _text(value):
                    if isinstance(value, bytes):
                        return value.decode("utf-8", "replace")
                    return value or ""
                tail = "\n".join(
                    line[:200] for line in
                    (_text(exc.stdout) + _text(exc.stderr))
                    .splitlines()[-5:])
                stage("approve-testing",
                      f"bound reached in {exc.cmd!r}"
                      + (f" output-tail: {tail}" if tail else ""))
            except OSError as exc:
                stage("approve-testing", f"unavailable: {exc}")
            filed = status_json("filed")
            legs = merge_legs(
                legs, evidence_from_status(filed, packages, cap_before))
        else:
            stage("approve-testing",
                  "no held batch; leg stays NOT-PROVEN")

    evidence = {
        "obs_url": obs_url,
        "packages": packages,
        "projects": projects,
        "worker_grader": worker_grader_label(config_text),
        "live_delta": "NOT-PROVEN: live OBS batch (#1184) and live "
                      "grader (#1150) are not proven by this harness",
        "stages": stages,
        "legs": legs,
    }
    out = os.path.join(args.workdir, "evidence.json")
    with open(out, "w", encoding="utf-8") as fh:
        json.dump(evidence, fh, indent=2)
    stage("evidence", f"wrote {out}")
    for leg, result in legs.items():
        print(f"  {leg}: {result['state']} ({result['detail']})")
    if args.approve_testing and any(
            r["state"] != "proven" for r in legs.values()):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(run())
