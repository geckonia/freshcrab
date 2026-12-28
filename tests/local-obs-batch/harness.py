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
import datetime
import hashlib
import json
import os
import re
import shlex
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
FACTORY_PROJECT = "openSUSE:Factory"
MARKER_TITLE = "geectl consumer harness fixture"
STUB_GRADER_PREFIX = "local-obs-batch-stub"
STUB_MODEL = "local-obs-batch-stub (mechanics-only, no model)"
_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:+-]*$")
_LOGIN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")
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
        # The geectl env file is shell-quoted (commas escaped):
        # parse it as shell words, never as raw text.
        try:
            words = shlex.split(value, posix=True)
        except ValueError:
            words = [value]
        env[key.strip()] = " ".join(words)
    return env


def render_config(packages, batch_min_size=3, login="Admin"):
    """The lab config section 8 names: small batch, testing held.

    The agent section is the mechanics-only external stub watcher
    in this file: it branches, bumps, cleans, builds and validates
    deterministically, and its verdict is labelled stub in the
    evidence record. It is not a model run and proves no grader.
    """
    if not 3 <= len(packages) <= 5:
        raise ValueError("proof batch is 3-5 packages")
    if not 2 <= batch_min_size <= len(packages):
        raise ValueError("batch_min_size must fit the proof batch")
    if not _LOGIN_RE.match(login or ""):
        raise ValueError(f"acting login is not a plain OBS login: {login!r}")
    for package in packages:
        if not _NAME_RE.match(package):
            raise ValueError(f"package name is not plain: {package!r}")
    pkgs = "\n".join(f"  - {p}" for p in packages)
    return f"""targets:
  - factory
packages:
{pkgs}
watch_all_packages: false
forges:
  - obs
home_project: home:{login}
concurrency: 1
daily_sr_cap: 1
batch_min_size: {batch_min_size}
kill_switch: false
report_only: false
testing: true
dry_run: false
planner:
  poll_interval_seconds: 5
agent:
  backend: external
  grader_prefix: {STUB_GRADER_PREFIX}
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


def child_environment(env, obs_url, gitea_url, ssh_key_path=None):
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
    for key in ("GEECTL_OBS_USERNAME", "GEECTL_GITEA_TOKEN_FILE"):
        if env.get(key):
            child[key] = env[key]
    if ssh_key_path:
        child["GEECTL_OBS_SSH_KEY"] = ssh_key_path
    elif env.get("GEECTL_OBS_SSH_KEY"):
        child["GEECTL_OBS_SSH_KEY"] = env["GEECTL_OBS_SSH_KEY"]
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
    """Label derived from the generated config, never hardcoded."""
    if f"grader_prefix: {STUB_GRADER_PREFIX}" in config_text:
        return ("external stub watcher (mechanics-only, no model): "
                "worker mechanics may be proven locally, live "
                "grader NOT-PROVEN")
    if "\nagent:" in "\n" + config_text:
        return ("agent section present in generated config; grader "
                "leg still judged from status evidence only")
    return ("no agent section in generated config: worker/grader "
            "mechanics-only, live grader NOT-PROVEN")


def _xml_root(body):
    if len(body) > 1024 * 1024:
        raise ValueError("OBS XML response over 1 MiB; refusing")
    try:
        return ET.fromstring(body)
    except ET.ParseError as exc:
        raise ValueError(f"OBS XML response does not parse: {exc}") from exc


def _meta_title(body):
    root = _xml_root(body)
    title = root.findtext("title")
    return title.strip() if title else None


def _package_devel(body):
    root = _xml_root(body)
    devel = root.find("devel")
    if devel is None:
        return None
    return devel.get("project"), devel.get("package")


def _directory_entries(body):
    root = _xml_root(body)
    entries = {}
    for entry in root.findall("entry"):
        name = entry.get("name") or ""
        if not name or "/" in name:
            raise ValueError(f"OBS directory entry name is not plain: {name!r}")
        entries[name] = entry.get("md5") or ""
    return root.get("srcmd5") or "", entries


def _quote(value):
    return urllib.parse.quote(value, safe="")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse redirects: a 3xx from the loopback endpoint must
    never carry the request or its Authorization header to
    another host. The 3xx surfaces as an HTTPError refusal."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def loopback_opener():
    """Proxy-free, redirect-free opener for loopback requests."""
    return urllib.request.build_opener(
        urllib.request.ProxyHandler({}), _NoRedirect())


class ObsClient:
    """Loopback OBS client for the local seed/registration stages.

    Basic auth here is the local instance's development credential
    from the geectl env file, used only to seed Factory and to
    register the acting login's SSH key on the local instance. It
    is never printed and never reaches the freshcrab daemon, which
    presents SSH Signature only.
    """

    def __init__(self, base, username=None, password=None, timeout=10):
        self.base = validate_loopback_url(base)
        self.username = username
        self.password = password
        self.timeout = timeout
        self.opener = loopback_opener()

    def request(self, method, path, body=None, content_type=None,
                query=None):
        url = self.base + path
        if query:
            url += "?" + urllib.parse.urlencode(query)
        req = urllib.request.Request(url, data=body, method=method)
        if content_type:
            req.add_header("Content-Type", content_type)
        if self.username and self.password:
            token = base64.b64encode(
                f"{self.username}:{self.password}".encode()).decode()
            req.add_header("Authorization", f"Basic {token}")
        try:
            with self.opener.open(req, timeout=self.timeout) as resp:
                return resp.status, resp.read(64 * 1024 * 1024 + 1)
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read(1024 * 1024 + 1)
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise ValueError(f"local OBS {method} {path} failed: {exc}") from exc

    def get_meta(self, project, package=None):
        path = f"/source/{_quote(project)}"
        if package:
            path += f"/{_quote(package)}"
        return self.request("GET", path + "/_meta")

    def put_meta(self, project, package, xml):
        path = f"/source/{_quote(project)}"
        if package:
            path += f"/{_quote(package)}"
        return self.request("PUT", path + "/_meta", xml.encode(),
                            "application/xml")

    def list_files(self, project, package, expand=False):
        query = {"expand": "1"} if expand else None
        return self.request(
            "GET", f"/source/{_quote(project)}/{_quote(package)}",
            query=query)

    def get_file(self, project, package, name, expand=False):
        query = {"expand": "1"} if expand else None
        return self.request(
            "GET",
            f"/source/{_quote(project)}/{_quote(package)}/{_quote(name)}",
            query=query)

    def put_file(self, project, package, name, text):
        return self.request(
            "PUT",
            f"/source/{_quote(project)}/{_quote(package)}/{_quote(name)}",
            text.encode(), "text/plain")

    def delete_file(self, project, package, name):
        return self.request(
            "DELETE",
            f"/source/{_quote(project)}/{_quote(package)}/{_quote(name)}")

    def delete_package(self, project, package):
        return self.request(
            "DELETE", f"/source/{_quote(project)}/{_quote(package)}")

    def branch_package(self, source_project, package, target_project):
        return self.request(
            "POST", f"/source/{_quote(source_project)}/{_quote(package)}",
            query={"cmd": "branch", "target_project": target_project,
                   "target_package": package, "add_repositories": "1"})

    def build_result(self, project, package):
        return self.request(
            "GET", f"/build/{_quote(project)}/_result",
            query={"package": package})

    def list_build_files(self, project, repository, arch, package):
        return self.request(
            "GET",
            f"/build/{_quote(project)}/{_quote(repository)}/"
            f"{_quote(arch)}/{_quote(package)}")

    def get_build_file(self, project, repository, arch, package, name):
        return self.request(
            "GET",
            f"/build/{_quote(project)}/{_quote(repository)}/"
            f"{_quote(arch)}/{_quote(package)}/{_quote(name)}")


def _project_meta_xml(project, login, devel_project):
    return (
        f'<project name="{project}"><title>{MARKER_TITLE}</title>'
        f"<description>Local Factory-shaped seed for the freshcrab "
        f"batch proof harness. Marker-owned fixture state only."
        f"</description>"
        f'<person userid="{login}" role="maintainer"/>'
        # Both repository names the daemon gate reads: the
        # judged Tumbleweed arm and the target graph /
        # installcheck `standard` scope.
        f'<repository name="openSUSE_Tumbleweed">'
        f'<path project="{devel_project}" '
        f'repository="openSUSE_Tumbleweed"/>'
        f"<arch>x86_64</arch></repository>"
        f'<repository name="standard">'
        f'<path project="{devel_project}" repository="standard"/>'
        f"<arch>x86_64</arch></repository></project>")


def _package_meta_xml(project, package, devel_project, login):
    return (
        f'<package name="{package}" project="{project}">'
        f"<title>{MARKER_TITLE}</title>"
        f"<description>Local batch proof fixture.</description>"
        f'<devel project="{devel_project}" package="{package}"/>'
        f'<person userid="{login}" role="maintainer"/></package>')


def seed_spec(package):
    return f"""#
# spec file for package {package}
#
# Copyright (c) 2025 SUSE LLC
#
# All modifications and additions to the file contributed by third parties
# remain the property of their copyright owners, unless otherwise agreed
# upon. The license for this file, and modifications and additions to the
# file, is the same license as for the pristine package itself (unless the
# license for the pristine package is not an Open Source License, in which
# case the license is the MIT License). An "Open Source License" is a
# license that conforms to the Open Source Definition (Version 1.9)
# published by the Open Source Initiative.

Name:           {package}
Version:        1.0
Release:        0
Summary:        Local batch proof fixture
License:        MIT
URL:            https://example.invalid/{package}
BuildArch:      noarch

%description
Local batch proof fixture package.

%prep

%build

%install
mkdir -p %{{buildroot}}%{{_datadir}}/{package}
echo {package} > %{{buildroot}}%{{_datadir}}/{package}/fixture

%check
test -f %{{buildroot}}%{{_datadir}}/{package}/fixture

%files
%dir %{{_datadir}}/{package}
%{{_datadir}}/{package}/fixture

%changelog
"""


def seed_rpmlintrc(package):
    # The local OBS instance signs with its development key,
    # which rpmcrab's keyring does not know: unknown-key is a
    # fixture artifact of the local stack, filtered in the
    # package rpmlintrc the daemon stages beside the spec.
    # Nothing else is filtered.
    return (
        "# Local batch proof fixture: the local OBS development\n"
        "# signing key is unknown to rpmcrab's keyring.\n"
        'addFilter("unknown-key")\n')


def seed_changes(package):
    return (
        "-------------------------------------------------------------------\n"
        "Wed Jan  1 00:00:00 UTC 2025 - Tomáš Chvátal "
        "<tomas.chvatal@gmail.com>\n\n"
        f"- Local batch proof fixture {package} 1.0.\n")


def seed_factory(client, packages, devel_project, login):
    """Seed local openSUSE:Factory with devel linkage to consumer-devel.

    Marker-checked and fail-closed: every project/package meta is
    read before the first mutation, and existing state without the
    exact marker title refuses untouched. Marker-owned state is
    reused; spec/.changes are brought to the fixture content and
    the devel linkage is set and read back.
    """
    if not _LOGIN_RE.match(login or ""):
        raise ValueError(f"acting login is not plain: {login!r}")
    for package in packages:
        if not _NAME_RE.match(package):
            raise ValueError(f"package name is not plain: {package!r}")
    status, body = client.get_meta(FACTORY_PROJECT)
    project_state = None
    if status == 200:
        project_state = _meta_title(body)
        if project_state != MARKER_TITLE:
            raise ValueError(
                f"{FACTORY_PROJECT} exists without the marker title "
                f"({project_state!r}); refusing to touch foreign state")
    elif status != 404:
        raise ValueError(
            f"{FACTORY_PROJECT} meta read failed: HTTP {status}")
    package_state = {}
    for package in packages:
        status, body = client.get_meta(FACTORY_PROJECT, package)
        if status == 200:
            title = _meta_title(body)
            if title != MARKER_TITLE:
                raise ValueError(
                    f"{FACTORY_PROJECT}/{package} exists without the "
                    f"marker title ({title!r}); refusing to touch "
                    "foreign state")
            package_state[package] = _package_devel(body)
        elif status == 404:
            package_state[package] = "absent"
        else:
            raise ValueError(
                f"{FACTORY_PROJECT}/{package} meta read failed: "
                f"HTTP {status}")
    if project_state is None:
        status, _ = client.put_meta(
            FACTORY_PROJECT, None,
            _project_meta_xml(FACTORY_PROJECT, login, devel_project))
        if status not in (200, 201):
            raise ValueError(
                f"creating {FACTORY_PROJECT} failed: HTTP {status}")
    else:
        # Marker-owned reuse: bring the project meta to the seed
        # shape (the Tumbleweed repository the daemon gate reads
        # the target graph and installcheck scope from).
        status, body = client.get_meta(FACTORY_PROJECT)
        if status == 200 and (
                b'<repository name="openSUSE_Tumbleweed">' not in body
                or b'<repository name="standard">' not in body):
            status, _ = client.put_meta(
                FACTORY_PROJECT, None,
                _project_meta_xml(FACTORY_PROJECT, login, devel_project))
            if status not in (200, 201):
                raise ValueError(
                    f"seeding {FACTORY_PROJECT} repository failed: "
                    f"HTTP {status}")
    seeded = {}
    for package in packages:
        if package_state[package] == "absent":
            status, _ = client.put_meta(
                FACTORY_PROJECT, package,
                _package_meta_xml(FACTORY_PROJECT, package,
                                  devel_project, login))
            if status not in (200, 201):
                raise ValueError(
                    f"creating {FACTORY_PROJECT}/{package} failed: "
                    f"HTTP {status}")
        for name, text in ((f"{package}.spec", seed_spec(package)),
                           (f"{package}.changes", seed_changes(package))):
            status, body = client.get_file(FACTORY_PROJECT, package, name)
            if status == 200 and body.decode("utf-8", "replace") == text:
                continue
            if status not in (200, 404):
                raise ValueError(
                    f"reading {FACTORY_PROJECT}/{package}/{name} "
                    f"failed: HTTP {status}")
            status, _ = client.put_file(
                FACTORY_PROJECT, package, name, text)
            if status not in (200, 201):
                raise ValueError(
                    f"uploading {FACTORY_PROJECT}/{package}/{name} "
                    f"failed: HTTP {status}")
        status, body = client.get_meta(FACTORY_PROJECT, package)
        if status != 200:
            raise ValueError(
                f"{FACTORY_PROJECT}/{package} meta read-back failed: "
                f"HTTP {status}")
        if _package_devel(body) != (devel_project, package):
            status, _ = client.put_meta(
                FACTORY_PROJECT, package,
                _package_meta_xml(FACTORY_PROJECT, package,
                                  devel_project, login))
            if status not in (200, 201):
                raise ValueError(
                    f"setting devel linkage on "
                    f"{FACTORY_PROJECT}/{package} failed: HTTP {status}")
            status, body = client.get_meta(FACTORY_PROJECT, package)
            if status != 200 or _package_devel(body) != (
                    devel_project, package):
                raise ValueError(
                    f"devel linkage read-back for "
                    f"{FACTORY_PROJECT}/{package} is "
                    f"{_package_devel(body) if status == 200 else status!r}, "
                    f"expected {(devel_project, package)!r}")
        seeded[package] = {"devel_project": devel_project,
                           "devel_package": package, "version": "1.0"}
    return {"state": "proven", "project": FACTORY_PROJECT,
            "packages": seeded}


def seed_devel_fixture(client, packages, devel_project):
    """Bring the devel fixture packages to the clean seed shape.

    The branch the stub drives is branched from devel, and the
    daemon gate judges the built RPMs with rpmcrab: the devel
    spec must be warning-clean and carry the rpmlintrc filter
    for the local development signing key, or collect reads
    the leg unclean and respawns forever. Preflight first:
    every devel spec must already be a harness fixture spec
    (consumer seed or this seed shape); foreign state refuses
    untouched.
    """
    for package in packages:
        if not _NAME_RE.match(package):
            raise ValueError(f"package name is not plain: {package!r}")
        status, body = client.get_file(
            devel_project, package, f"{package}.spec")
        if status != 200:
            raise ValueError(
                f"{devel_project}/{package} spec read failed: "
                f"HTTP {status}")
        text = body.decode("utf-8", "replace")
        if ("Consumer harness fixture" not in text
                and "Local batch proof fixture" not in text):
            raise ValueError(
                f"{devel_project}/{package} spec is not a harness "
                "fixture spec; refusing to touch foreign state")
    # The daemon build scope judges the Tumbleweed repository
    # arm; a devel project carrying only `standard` builds
    # outside that scope and no cell is credited. Add the
    # judged repository beside it, same download base.
    status, body = client.get_meta(devel_project)
    if status != 200 or MARKER_TITLE.encode() not in body:
        raise ValueError(
            f"{devel_project} meta is not the consumer fixture; "
            "refusing to touch foreign state")
    # Path onto the consumer seed's standard repository (the
    # download base it already syncs), not a second download
    # repository: a fresh download repo re-syncs the whole
    # Tumbleweed metadata before any build settles.
    repo = (
        '<repository name="openSUSE_Tumbleweed">'
        f'<path project="{devel_project}" repository="standard"/>'
        '<arch>x86_64</arch></repository>')
    meta = body.decode("utf-8", "replace")
    if repo not in meta:
        meta = re.sub(
            r'<repository name="openSUSE_Tumbleweed">.*?</repository>',
            repo, meta, flags=re.S)
        if '<repository name="openSUSE_Tumbleweed">' not in meta:
            if "</project>" not in meta:
                raise ValueError(
                    f"{devel_project} meta shape unrecognized")
            meta = meta.replace("</project>", repo + "</project>")
        status, _ = client.put_meta(devel_project, None, meta)
        if status not in (200, 201):
            raise ValueError(
                f"seeding {devel_project} repository failed: "
                f"HTTP {status}")
    seeded = {}
    for package in packages:
        for name, text in (
                (f"{package}.spec", seed_spec(package)),
                (f"{package}.changes", seed_changes(package)),
                (f"{package}-rpmlintrc", seed_rpmlintrc(package))):
            status, body = client.get_file(devel_project, package, name)
            if status == 200 and body.decode("utf-8", "replace") == text:
                continue
            if status not in (200, 404):
                raise ValueError(
                    f"reading {devel_project}/{package}/{name} "
                    f"failed: HTTP {status}")
            status, _ = client.put_file(devel_project, package, name, text)
            if status not in (200, 201):
                raise ValueError(
                    f"uploading {devel_project}/{package}/{name} "
                    f"failed: HTTP {status}")
        seeded[package] = {"spec": "clean fixture",
                           "rpmlintrc": "unknown-key filter"}
    return {"state": "proven", "project": devel_project,
            "packages": seeded}


def ensure_ssh_key(workdir, explicit_path=None):
    """The acting login's local keypair: explicit or generated 0600."""
    if explicit_path:
        private = os.path.abspath(explicit_path)
        public_path = private + ".pub"
        if not os.path.isfile(private) or not os.path.isfile(public_path):
            raise ValueError(
                f"explicit SSH key {private} or its .pub is missing")
    else:
        private = os.path.abspath(
            os.path.join(workdir, "acting-login-ed25519"))
        public_path = private + ".pub"
        if not os.path.isfile(private):
            proc = subprocess.run(
                ["ssh-keygen", "-t", "ed25519", "-N", "",
                 "-C", "local-obs-batch-harness", "-f", private],
                capture_output=True, text=True, timeout=30)
            if proc.returncode != 0:
                raise ValueError(
                    "ssh-keygen failed: "
                    + (proc.stderr or proc.stdout).strip()[:200])
        os.chmod(private, 0o600)
    with open(public_path, encoding="utf-8") as fh:
        public_key = fh.read().strip()
    parts = public_key.split()
    if len(parts) < 2 or parts[0] not in (
            "ssh-ed25519", "ssh-rsa", "ecdsa-sha2-nistp256",
            "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521"):
        raise ValueError(f"public key {public_path} is not an SSH key")
    return private, public_key


def parse_ssh_keys(body):
    root = _xml_root(body)
    keys = []
    for entry in root.iter():
        public_key = entry.findtext("public_key")
        if public_key:
            keys.append({
                "id": entry.findtext("id"),
                "title": entry.findtext("title"),
                "fingerprint": entry.findtext("fingerprint"),
                "public_key": public_key.strip(),
            })
    return keys


def register_ssh_key(client, login, public_key):
    """Register the key on the local instance, or say NOT-PROVEN.

    A local OBS without the SSH-signature feature answers 404 on
    /person/<login>/ssh_keys: that is recorded as the exact
    blocker, never papered over with the seed password.
    """
    if not _LOGIN_RE.match(login or ""):
        raise ValueError(f"acting login is not plain: {login!r}")
    path = f"/person/{_quote(login)}/ssh_keys"
    status, body = client.request("GET", path)
    if status == 404:
        return {"state": "NOT-PROVEN",
                "detail": "local OBS has no /person/<login>/ssh_keys "
                          "endpoint (HTTP 404): SSH-signature support "
                          "is absent from this local instance, so the "
                          "acting login's key cannot be registered"}
    if status != 200:
        return {"state": "NOT-PROVEN",
                "detail": f"ssh_keys index read failed: HTTP {status}"}
    material = " ".join(public_key.split()[:2])
    for key in parse_ssh_keys(body):
        if " ".join(key["public_key"].split()[:2]) == material:
            return {"state": "proven", "detail": "already registered",
                    "id": key["id"], "fingerprint": key["fingerprint"]}
    form = urllib.parse.urlencode(
        {"title": "local-obs-batch-harness",
         "public_key": public_key}).encode()
    status, body = client.request(
        "POST", path, form, "application/x-www-form-urlencoded")
    if status == 404:
        return {"state": "NOT-PROVEN",
                "detail": "local OBS ssh_keys create endpoint absent "
                          "(HTTP 404)"}
    if status not in (200, 201):
        return {"state": "NOT-PROVEN",
                "detail": f"ssh_keys create failed: HTTP {status} "
                          + body.decode("utf-8", "replace")[:200]}
    try:
        root = _xml_root(body)
        key_id = root.findtext("id")
        fingerprint = root.findtext("fingerprint")
    except ValueError:
        key_id = fingerprint = None
    return {"state": "proven", "detail": "registered",
            "id": key_id, "fingerprint": fingerprint}


def bump_spec(spec_text, upstream_version):
    bumped, count = re.subn(
        r"(?m)^Version:\s*\S+\s*$", f"Version:        {upstream_version}",
        spec_text, count=1)
    if count != 1:
        raise ValueError("spec has no single Version: line to bump")
    return bumped


def prepend_changes(changes_text, entry):
    entry = entry.strip("\n")
    if entry and entry in changes_text:
        return changes_text
    return entry + "\n\n" + changes_text


def gate_tree(files):
    """The gate-stamp tree key over expanded files (digest.rs rule)."""
    lines = "".join(
        f"{md5}  {name}\n" for name, md5 in sorted(files.items())
        if name != "_link" and not name.startswith("_service:"))
    return hashlib.sha256(lines.encode()).hexdigest()


def parse_build_result(body, package):
    root = _xml_root(body)
    rows = []
    for result in root.iter("result"):
        for status in result.iter("status"):
            if status.get("package") in (None, package):
                rows.append({
                    "repository": result.get("repository"),
                    "arch": result.get("arch"),
                    "code": status.get("code"),
                })
    return rows


def decline_seed_sr(client, sr_id, packages, devel_project):
    """Decline the consumer seed's open SR on the local instance.

    The geectl seed files consumer-home/consumer-pkg-a to
    consumer-devel; freshcrab dedups a proof entry for that
    package against any open SR to the devel project, splitting
    it out of the batch. The seed SR is fixture state on a
    disposable local instance (re-seeding files it fresh), so the
    harness declines exactly that SR -- verified by id, action
    and state -- before seeding entries. Anything else is left
    untouched and reported.
    """
    if not sr_id:
        return {"state": "NOT-PROVEN",
                "detail": "env file carries no CONSUMER_HARNESS_SR_ID"}
    if not str(sr_id).isdigit():
        return {"state": "NOT-PROVEN",
                "detail": f"seed SR id is not numeric: {sr_id!r}"}
    status, body = client.request("GET", f"/request/{sr_id}")
    if status != 200:
        return {"state": "NOT-PROVEN",
                "detail": f"seed SR {sr_id} read failed: HTTP {status}"}
    root = _xml_root(body)
    state = root.find("state")
    state_name = state.get("name") if state is not None else None
    action = root.find("action")
    target = action.find("target") if action is not None else None
    source = action.find("source") if action is not None else None
    target_project = target.get("project") if target is not None else None
    target_package = target.get("package") if target is not None else None
    source_project = source.get("project") if source is not None else None
    if (target_project != devel_project
            or target_package not in packages
            or source_project != "consumer-home"):
        return {"state": "NOT-PROVEN",
                "detail": f"SR {sr_id} is {source_project} -> "
                          f"{target_project}/{target_package}, not the "
                          "consumer seed SR; left untouched"}
    if state_name == "declined":
        return {"state": "proven", "detail": f"seed SR {sr_id} already declined"}
    if state_name != "new":
        return {"state": "NOT-PROVEN",
                "detail": f"seed SR {sr_id} state is {state_name!r}, "
                          "not new; left untouched"}
    status, body = client.request(
        "POST", f"/request/{sr_id}",
        query={"cmd": "changestate", "newstate": "declined"})
    if status not in (200, 201):
        return {"state": "NOT-PROVEN",
                "detail": f"declining seed SR {sr_id} failed: "
                          f"HTTP {status} "
                          + body.decode("utf-8", "replace")[:200]}
    return {"state": "proven", "detail": f"seed SR {sr_id} declined"}


class StubWatcher(threading.Thread):
    """External-backend stub watcher: mechanics only, no model.

    Claims handover files, branches the devel package into the
    plan's branch subproject, bumps Version and .changes, runs
    spec-cleaner, waits for the OBS build, runs rpmcrab over the
    built RPMs, audits that only spec/.changes moved, captures the
    gate-stamp identity through the freshcrab CLI, and writes the
    completion + verdict pair. A step that does not run is never
    attested: the handover is marked failed with the reason.
    """

    def __init__(self, handover_dir, client, freshcrab_bin, child_env,
                 build_timeout=180, spec_cleaner_bin="spec-cleaner",
                 rpmcrab_bin="rpmcrab"):
        super().__init__(daemon=True, name="local-obs-batch-stub")
        self.handover_dir = handover_dir
        self.client = client
        self.freshcrab_bin = freshcrab_bin
        self.child_env = child_env
        self.build_timeout = build_timeout
        self.spec_cleaner_bin = spec_cleaner_bin
        self.rpmcrab_bin = rpmcrab_bin
        self.events = []
        self.stop_event = threading.Event()

    def stop(self):
        self.stop_event.set()

    def _alive_loop(self):
        alive = os.path.join(self.handover_dir, "external.alive")
        while not self.stop_event.is_set():
            with open(alive, "a", encoding="utf-8"):
                os.utime(alive, None)
            self.stop_event.wait(5)

    def run(self):
        os.makedirs(self.handover_dir, exist_ok=True)
        threading.Thread(target=self._alive_loop, daemon=True,
                         name="local-obs-batch-stub-alive").start()
        while not self.stop_event.is_set():
            try:
                names = sorted(os.listdir(self.handover_dir))
            except OSError:
                names = []
            for name in names:
                if self.stop_event.is_set():
                    break
                if not name.endswith(".json") or name.endswith(
                        ".claimed.json"):
                    continue
                path = os.path.join(self.handover_dir, name)
                claimed = path[:-len(".json")] + ".claimed.json"
                try:
                    os.rename(path, claimed)
                except OSError:
                    continue
                self._process_claimed(claimed)
            self.stop_event.wait(0.2)

    def _event(self, kind, detail):
        self.events.append({"kind": kind, "detail": detail})
        print(f"[agent-stub] {kind}: {detail}", flush=True)

    def _heartbeat(self, handover, step, branch_project=None,
                   tree=None, source_revs=None, pending=False):
        config = handover.get("config_path")
        queue = handover.get("queue_path")
        if not config or not queue:
            return
        args = [self.freshcrab_bin, "--config", config, "--queue", queue,
                "--live", "heartbeat", handover["package"],
                "--step", step]
        instance = (handover.get("heartbeat") or {}).get("instance")
        if instance:
            args += ["--instance", instance]
        if branch_project:
            args += ["--branch-project", branch_project]
        if tree:
            args += ["--gate-stamp-tree", tree]
            for package, rev in sorted((source_revs or {}).items()):
                args += ["--gate-stamp-source-rev", f"{package}={rev}"]
        if pending:
            args.append("--pending-filing")
        try:
            proc = subprocess.run(args, capture_output=True, text=True,
                                  env=self.child_env, timeout=60)
        except (OSError, subprocess.TimeoutExpired) as exc:
            self._event("heartbeat-failed", f"{step}: {exc}")
            return
        if proc.returncode != 0:
            self._event(
                "heartbeat-failed",
                f"{step}: exit={proc.returncode} "
                + (proc.stderr or proc.stdout).strip()[:200])

    def _mark(self, claimed_path, handover, state):
        handover["state"] = state
        tmp = claimed_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(handover, fh)
        os.rename(tmp, claimed_path)

    def _process_claimed(self, claimed_path):
        try:
            with open(claimed_path, encoding="utf-8") as fh:
                handover = json.load(fh)
        except (OSError, json.JSONDecodeError) as exc:
            self._event("failed", f"{claimed_path}: unreadable: {exc}")
            return
        package = handover.get("package") or "?"
        try:
            self._drive(handover)
            self._mark(claimed_path, handover, "completed")
            self._event("completed", f"{package} run "
                                     f"{handover.get('run_id')}")
        except Exception as exc:  # stub failure is evidence, not a crash
            self._mark(claimed_path, handover, "failed")
            self._event("failed", f"{package} run "
                                  f"{handover.get('run_id')}: {exc}")

    def _checked_path(self, handover, key):
        path = os.path.abspath(handover[key])
        root = os.path.abspath(self.handover_dir)
        if os.path.commonpath([path, root]) != root:
            raise ValueError(f"handover {key} escapes the handover dir")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        return path

    def _drive(self, handover):
        started = int(time.time())
        log = [f"{STUB_MODEL}: driving {handover.get('package')}"]
        plan = handover.get("plan") or {}
        package = handover["package"]
        devel = plan.get("devel_project")
        devel_package = plan.get("devel_package") or package
        branch = plan.get("branch_project")
        upstream = plan.get("upstream_version") or handover.get(
            "upstream_version")
        if not devel or not branch or not upstream:
            raise ValueError(
                f"plan lacks devel/branch/upstream: devel={devel!r} "
                f"branch={branch!r} upstream={upstream!r}")
        for name in (package, devel_package):
            if not _NAME_RE.match(name):
                raise ValueError(f"package name is not plain: {name!r}")
        steps = {"branch": False, "bump": False, "spec_cleaner": False,
                 "obs_build": False, "rpmcrab": False,
                 "adversarial_audit": False}
        self._heartbeat(handover, "branch", branch)
        status, _ = self.client.get_meta(branch, package)
        if status == 200:
            # A reused branch package whose link conflicts with
            # the current devel base (fixture reseeded under an
            # edited branch) cannot build: delete and re-branch
            # fresh, like a worker resolving the conflict by
            # starting from the current devel tree.
            probe, _ = self.client.get_file(
                branch, package, f"{package}.spec", expand=True)
            _, branch_meta = self.client.get_meta(branch)
            if b'<repository name="openSUSE_Tumbleweed">' not in branch_meta:
                # Reused branch predates the judged repository:
                # re-branch so add_repositories copies it.
                probe = 409
            if probe != 200:
                status, body = self.client.delete_package(branch, package)
                if status not in (200, 201, 404):
                    raise ValueError(
                        f"deleting conflicted branch {branch}/{package} "
                        f"failed: HTTP {status} "
                        + body.decode("utf-8", "replace")[:200])
                status = 404
                log.append("conflicted branch package deleted, re-branching")
        if status == 404:
            status, body = self.client.branch_package(
                devel, devel_package, branch)
            if status not in (200, 201):
                raise ValueError(
                    f"branch {devel}/{devel_package} -> {branch} "
                    f"failed: HTTP {status} "
                    + body.decode("utf-8", "replace")[:200])
        elif status != 200:
            raise ValueError(f"branch package read failed: HTTP {status}")
        steps["branch"] = True
        log.append(f"branched {devel}/{devel_package} -> {branch}")
        _, devel_files = self._expanded(devel, devel_package)
        spec_name = f"{package}.spec"
        changes_name = f"{package}.changes"
        # Drive from the devel base, not whatever a reused
        # branch package carries from an earlier proof run:
        # the bump is devel -> upstream, and the audit below
        # judges exactly that delta.
        spec = self._expanded_file(devel, devel_package, spec_name)
        changes = self._expanded_file(devel, devel_package, changes_name)
        for name in sorted(devel_files):
            if name.endswith("-rpmlintrc") or name.endswith(".rpmlintrc"):
                text = self._expanded_file(devel, devel_package, name)
                status, body = self.client.get_file(branch, package, name)
                if status != 200 or body.decode(
                        "utf-8", "replace") != text:
                    self._put(branch, package, name, text)
        self._heartbeat(handover, "bump", branch)
        bumped = bump_spec(spec, upstream)
        new_changes = prepend_changes(changes, plan.get("changes_entry") or "")
        self._put(branch, package, spec_name, bumped)
        self._put(branch, package, changes_name, new_changes)
        steps["bump"] = True
        log.append(f"bumped Version to {upstream}, .changes entry added")
        workdir = self._checked_path(handover, "completion_path")
        workdir = os.path.dirname(workdir)
        cleaned = self._spec_cleaner(workdir, spec_name, bumped)
        if cleaned != bumped:
            self._put(branch, package, spec_name, cleaned)
        steps["spec_cleaner"] = True
        log.append("spec-cleaner ran")
        # Expand the branch link: every devel file now stands
        # in the branch as an uploaded file, so the plain
        # listing is the tree the daemon gate judges. A
        # standing _link leaves linked files unjudged and the
        # signing state unread.
        status, body = self.client.list_files(branch, package)
        if status == 200:
            _, plain = _directory_entries(body)
            if "_link" in plain:
                status, body = self.client.delete_file(
                    branch, package, "_link")
                if status not in (200, 201, 404):
                    raise ValueError(
                        f"expanding branch link {branch}/{package} "
                        f"failed: HTTP {status} "
                        + body.decode("utf-8", "replace")[:200])
                log.append("branch link expanded")
        self._heartbeat(handover, "build", branch)
        built = self._wait_build(branch, package, log)
        steps["obs_build"] = True
        log.append(f"OBS build succeeded: {built}")
        self._heartbeat(handover, "validate", branch)
        metrics, tool = self._rpmcrab(workdir, branch, package, built, log)
        steps["rpmcrab"] = True
        _, branch_files = self._expanded(branch, package)
        moved = sorted(
            name for name in set(devel_files) | set(branch_files)
            if devel_files.get(name) != branch_files.get(name)
            and name not in (spec_name, changes_name, "_link")
            and not name.startswith("_service:"))
        if moved:
            raise ValueError(
                f"adversarial audit: files beyond spec/.changes moved: "
                f"{moved}")
        steps["adversarial_audit"] = True
        log.append("adversarial audit: only spec/.changes moved")
        tree = gate_tree(branch_files)
        identity = self._gate_identity(branch, package, tree)
        source_revs = identity.get("source_revs") or {}
        if not source_revs:
            raise ValueError(
                f"gate-stamp identity unproven: {identity!r}")
        pending = {
            "kind": "submit",
            "source_project": branch,
            "source_packages": [package],
            "target_project": devel,
            "target_releaseproject": None,
            "description": plan.get("description") or "",
            "changes_entry": plan.get("changes_entry") or "",
            "cves": plan.get("cves") or [],
            "tree": tree,
            "source_revs": source_revs,
            "gitea_head_sha": None,
            "gitea_owner": None,
            "gitea_repo": None,
            "gitea_head": None,
            "gitea_base": None,
            "gitea_title": None,
            "retry_after": None,
            "validator_refusal_rule": None,
            "validator_refusal_count": 0,
        }
        completion = {
            "run_id": handover["run_id"],
            "package": package,
            "steps": steps,
            "gate_stamp_tree": tree,
            "gate_stamp_source_revs": source_revs,
            "gate_stamp_gitea_head_sha": None,
            "branch_project": branch,
            "pending_filing": pending,
            "verdict": None,
            "tokens_input": None,
            "tokens_cache_read": None,
            "tokens_cache_write": None,
            "tokens_out": None,
            "started_at": started,
            "finished_at": int(time.time()),
            "model": STUB_MODEL,
            "rpmcrab_metrics": metrics,
            "rpmcrab_tool": tool,
            "log_tail": log[-100:],
        }
        verdict = {
            "verdict": "Go",
            "findings": [],
            "tree": tree,
            "grader": handover.get("expected_grader") or
                      f"{STUB_GRADER_PREFIX}:{handover['run_id']}",
            "model": STUB_MODEL,
            "at": datetime.datetime.now(datetime.timezone.utc).strftime(
                "%Y-%m-%dT%H:%M:%SZ"),
        }
        self._write_json(self._checked_path(handover, "verdict_path"),
                         verdict)
        self._write_json(self._checked_path(handover, "completion_path"),
                         completion)
        log_path = self._checked_path(handover, "log_path")
        with open(log_path, "w", encoding="utf-8") as fh:
            fh.write("\n".join(log) + "\n")
        self._heartbeat(handover, "file", branch, tree, source_revs,
                        pending=True)

    def _write_json(self, path, document):
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(document, fh)
        os.rename(tmp, path)

    def _expanded(self, project, package):
        status, body = self.client.list_files(project, package, expand=True)
        if status != 200:
            raise ValueError(
                f"expanded listing {project}/{package} failed: "
                f"HTTP {status}")
        return _directory_entries(body)

    def _expanded_file(self, project, package, name):
        status, body = self.client.get_file(
            project, package, name, expand=True)
        if status != 200:
            raise ValueError(
                f"reading {project}/{package}/{name} failed: "
                f"HTTP {status}")
        return body.decode("utf-8", "replace")

    def _put(self, project, package, name, text):
        status, body = self.client.put_file(project, package, name, text)
        if status not in (200, 201):
            raise ValueError(
                f"uploading {project}/{package}/{name} failed: "
                f"HTTP {status} "
                + body.decode("utf-8", "replace")[:200])

    def _spec_cleaner(self, workdir, spec_name, spec_text):
        path = os.path.join(workdir, spec_name)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(spec_text)
        proc = subprocess.run(
            [self.spec_cleaner_bin, "-i", "--remove-groups",
              "--suse-copyright", path],
            capture_output=True, text=True, timeout=120)
        if proc.returncode != 0:
            raise ValueError(
                "spec-cleaner failed: "
                + (proc.stderr or proc.stdout).strip()[:300])
        with open(path, encoding="utf-8") as fh:
            return fh.read()

    def _wait_build(self, branch, package, log):
        deadline = time.time() + self.build_timeout
        last = None
        while True:
            try:
                status, body = self.client.build_result(branch, package)
            except ValueError:
                # Transient local OBS read failure (backend busy
                # syncing a download repository): retry until
                # the build deadline, never fail the handover
                # on one timed-out poll.
                status, body = 0, b""
            if status == 200:
                rows = parse_build_result(body, package)
                last = rows
                codes = {row["code"] for row in rows}
                if rows and codes == {"succeeded"}:
                    return rows
                if codes & {"failed", "unresolvable", "broken"}:
                    raise ValueError(f"OBS build not succeeded: {rows}")
            if time.time() >= deadline:
                raise ValueError(
                    f"OBS build did not succeed within "
                    f"{self.build_timeout}s (no build worker or no "
                    f"settled result): last={last!r}")
            time.sleep(2)

    def _rpmcrab(self, workdir, branch, package, built, log):
        rpms = []
        for row in built:
            repository, arch = row["repository"], row["arch"]
            if not _NAME_RE.match(repository or "") or not _NAME_RE.match(
                    arch or ""):
                raise ValueError(f"build row not plain: {row!r}")
            status, body = self.client.list_build_files(
                branch, repository, arch, package)
            if status != 200:
                raise ValueError(
                    f"built file listing {repository}/{arch} failed: "
                    f"HTTP {status}")
            root = _xml_root(body)
            names = [entry.get("filename") or ""
                     for entry in root.findall("binary")]
            for name in sorted(names):
                if not name or "/" in name:
                    raise ValueError(
                        f"built file name is not plain: {name!r}")
                if not name.endswith(".rpm"):
                    continue
                status, payload = self.client.get_build_file(
                    branch, repository, arch, package, name)
                if status != 200 or len(payload) > 64 * 1024 * 1024:
                    raise ValueError(
                        f"downloading built {name} failed: HTTP {status}")
                path = os.path.join(workdir, name)
                with open(path, "wb") as fh:
                    fh.write(payload)
                rpms.append(path)
        if not rpms:
            raise ValueError("OBS build succeeded but produced no RPMs")
        proc = subprocess.run(
            [self.rpmcrab_bin, "--format", "json"] + rpms,
            capture_output=True, text=True, timeout=300)
        log.append(f"rpmcrab exit={proc.returncode} over "
                   f"{[os.path.basename(p) for p in rpms]}")
        metrics = tool = None
        try:
            report = json.loads(proc.stdout)
            summary = report.get("summary") or {}
            metrics = summary.get("metrics")
            if report.get("program") and report.get("version"):
                tool = f"{report['program']} {report['version']}"
        except (json.JSONDecodeError, AttributeError):
            pass
        if metrics is None or tool is None:
            # A crashed or unparsable rpmcrab run attests
            # nothing: fail the handover rather than writing a
            # Go verdict over an unrun step. A findings-bearing
            # report with metrics still completes; the daemon
            # gate judges the counters itself.
            raise ValueError(
                f"rpmcrab exit={proc.returncode} produced no "
                "parseable report with metrics/tool identity")
        return metrics, tool

    def _gate_identity(self, branch, package, tree):
        proc = subprocess.run(
            [self.freshcrab_bin, "gate-stamp-identity",
             "--project", branch, "--package", package,
             "--tree", tree],
            capture_output=True, text=True, env=self.child_env,
            timeout=120)
        if proc.returncode != 0:
            raise ValueError(
                "gate-stamp-identity failed: "
                + (proc.stderr or proc.stdout).strip()[:300])
        try:
            return json.loads(proc.stdout)
        except json.JSONDecodeError as exc:
            raise ValueError(
                f"gate-stamp-identity output is not JSON: {exc}") from exc



def preflight(obs_url, projects, packages, timeout=10, auth=None):
    """Read-only seed check against the local instance."""
    base = validate_loopback_url(obs_url)
    seen = {}
    for project in projects:
        req = urllib.request.Request(f"{base}/source/{project}")
        if auth:
            token = base64.b64encode(auth.encode()).decode()
            req.add_header("Authorization", f"Basic {token}")
        opener = loopback_opener()
        try:
            with opener.open(req, timeout=timeout) as resp:
                body = resp.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as exc:
            raise ValueError(
                f"seed project {project} read failed: "
                f"HTTP {exc.code}") from exc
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
    parser.add_argument("--ssh-key", default=None,
                        help="acting login SSH key (default: generate "
                             "one in the workdir and register it on "
                             "the local instance)")
    parser.add_argument("--build-timeout-seconds", type=int, default=180,
                        help="stub watcher OBS build wait bound")
    parser.add_argument("--approve-testing", action="store_true",
                        help="record approve-testing once held, then "
                             "capture the filed evidence")
    args = parser.parse_args(argv)
    if os.sep in args.freshcrab_bin:
        # Subprocesses run with cwd=workdir; a relative binary path
        # must resolve against the operator's cwd, not the workdir.
        args.freshcrab_bin = os.path.abspath(args.freshcrab_bin)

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
    login = env.get("GEECTL_OBS_USERNAME") or ""
    if not _LOGIN_RE.match(login):
        raise ValueError(
            "env file carries no plain GEECTL_OBS_USERNAME acting login")
    if "consumer-devel" not in projects:
        raise ValueError(
            f"seed projects {projects} carry no consumer-devel to "
            "link Factory devel to")
    client = ObsClient(obs_url, env.get("GEECTL_OBS_USERNAME"),
                       env.get("GEECTL_OBS_PASSWORD"))
    # Devel first: the Factory repository path names the
    # devel Tumbleweed repository this stage seeds.
    devel_fixture = seed_devel_fixture(client, packages, "consumer-devel")
    stage("devel-fixture",
          f"consumer-devel fixture specs clean: "
          f"{sorted(devel_fixture['packages'])}")
    factory_seed = seed_factory(client, packages, "consumer-devel", login)
    stage("factory-seed",
          f"{FACTORY_PROJECT} seeded, devel -> consumer-devel: "
          f"{sorted(factory_seed['packages'])}")
    seed_sr = decline_seed_sr(
        client, env.get("CONSUMER_HARNESS_SR_ID"), packages,
        "consumer-devel")
    stage("seed-sr", f"{seed_sr['state']}: {seed_sr['detail']}")
    try:
        ssh_key_path, public_key = ensure_ssh_key(
            args.workdir, args.ssh_key)
        ssh_key = register_ssh_key(client, login, public_key)
    except ValueError as exc:
        ssh_key_path = None
        ssh_key = {"state": "NOT-PROVEN", "detail": str(exc)}
    stage("ssh-key", f"{ssh_key['state']}: {ssh_key['detail']}")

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
    config_text = render_config(packages, login=login)
    with open(config_path, "w", encoding="utf-8") as fh:
        fh.write(config_text)
    stage("config", f"wrote {config_path} (testing, batch_min_size=3, "
                    f"home_project home:{login}, external stub agent)")

    # Freshcrab presents SSH Signature only; no password or alias
    # credential, no proxy, no FRESHCRAB_* override reaches the
    # daemon, and both instance URLs pin to the local stack. The
    # local instance needs the acting login's SSH key registered,
    # or the batch legs honestly read NOT-PROVEN below.
    child_env = child_environment(env, obs_url, gitea_url, ssh_key_path)
    watcher = StubWatcher(
        os.path.join(args.workdir, "handover"), client,
        args.freshcrab_bin, child_env,
        build_timeout=args.build_timeout_seconds)
    watcher.start()
    stage("agent-stub", f"{STUB_MODEL} watcher running")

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

    try:
        return _run_daemon_stages(
            args, stage, stages, status_json, base_args, daemon_args,
            child_env, packages, config_path, config_text, obs_url,
            projects, factory_seed, devel_fixture, seed_sr, ssh_key, watcher)
    finally:
        watcher.stop()
        watcher.join(timeout=5)


def _write_daemon_log(workdir, name, proc):
    def _text(value):
        if isinstance(value, bytes):
            return value.decode("utf-8", "replace")
        return value or ""
    with open(os.path.join(workdir, name), "w", encoding="utf-8") as fh:
        fh.write(_text(getattr(proc, "stdout", None)))
        fh.write(_text(getattr(proc, "stderr", None)))


def _run_daemon_stages(args, stage, stages, status_json, base_args,
                       daemon_args, child_env, packages, config_path,
                       config_text, obs_url, projects, factory_seed,
                       devel_fixture, seed_sr, ssh_key, watcher):
    before = status_json("before")
    cap_before = 0 if before.get("queue_missing") else None
    for batch in before.get("batches") or []:
        if cap_before is None:
            cap_before = (batch.get("daily_sr_cap") or {}).get("filed_today")
    # Seed pending routine entries (Factory 1.0 -> upstream 1.2) so
    # grouping has its signals. Upstream is 1.2, not the seed's
    # 1.1: the consumer seed carries an open SR filing
    # consumer-home/consumer-pkg-a 1.1 to consumer-devel, and a
    # 1.1 entry for that package dedups against it and splits out
    # of the batch before grouping.
    for package in packages:
        try:
            proc = subprocess.run(
                base_args + ["--live", "event", package, "--to", "queued",
                             "--factory-version", "1.0",
                             "--upstream-version", "1.2"],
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
        _write_daemon_log(args.workdir, "daemon.log", proc)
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
        _write_daemon_log(args.workdir, "daemon.log", exc)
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
                    _write_daemon_log(
                        args.workdir, "daemon-after-decide.log", proc)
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
        "factory_seed": factory_seed,
        "devel_fixture": devel_fixture,
        "seed_sr": seed_sr,
        "ssh_key": ssh_key,
        "agent_stub_events": watcher.events,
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
