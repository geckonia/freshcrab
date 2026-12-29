#!/usr/bin/env python3
"""Home-project end-to-end batch proof harness (freshcrab #1225).

Drives a small (3-5 package) batch in testing mode against the
live OBS instance, bounded hard to the acting login's home
project: the Factory-role and devel projects are marker-owned
subprojects of `home:<login>`, the branch project is the usual
`home:<login>:branches:...` subproject, and the one filed SR
goes from that branch to the home devel subproject. No SR,
accept/decline, insert, upload or commit outside the home
project: every geectl call this harness makes names a project
inside home, checked before the subprocess runs, and the
daemon config carries the bounded `factory_project` lab bound
(config validation refuses anything wider). Everything created
is cleaned up in the same run: the filed SR is revoked and the
marker-owned projects are deleted, then verified gone.

The worker is the mechanics-only external stub watcher from
the local-OBS harness and the daemon grader is a mechanics-only
stub container image (no model): this proves batch mechanics
against live OBS inside home, never the live grader (#1150)
and never a real/full-size Factory batch (#1184).
"""
import argparse
import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from xml.sax.saxutils import escape, quoteattr

_HERE = os.path.dirname(os.path.abspath(__file__))
_LOCAL = os.path.join(_HERE, "..", "local-obs-batch", "harness.py")
_spec = importlib.util.spec_from_file_location("local_obs_batch", _LOCAL)
local = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(local)

MARKER_TITLE = "freshcrab home batch proof fixture"
DEFAULT_PACKAGES = ["freshcrab-batch-proof-a", "freshcrab-batch-proof-b",
                    "freshcrab-batch-proof-c"]
STUB_GRADER_IMAGE = "localhost/freshcrab-batch-stub-grader:latest"
OBS_URL = "https://api.opensuse.org"


class AuthStop(RuntimeError):
    """Authentication failed: stop, never retry (one probe rule)."""


def project_in_home(home, project):
    return project == home or project.startswith(home + ":")


class GeectlClient:
    """The stub watcher's client surface over geectl leaves.

    Every call names its projects explicitly and each one is
    checked inside the home project before the subprocess runs;
    a project outside home refuses here, never reaches OBS.
    Mutations pass --live; reads retry a bounded number of
    times on timeout only. An auth failure raises AuthStop at
    once: no retry volume toward the identity provider.
    """

    def __init__(self, home, env, geectl_bin="geectl"):
        self.home = home
        self.env = env
        self.geectl_bin = geectl_bin
        self.created = []

    def _check(self, projects):
        for project in projects:
            if not project_in_home(self.home, project):
                raise ValueError(
                    f"refusing geectl call naming {project!r} outside "
                    f"the home project {self.home!r}")

    def run(self, args, projects=(), live=False, timeout=180,
            retries=0):
        self._check(projects)
        cmd = [self.geectl_bin] + list(args)
        if live:
            cmd.append("--live")
        last = None
        for attempt in range(retries + 1):
            try:
                proc = subprocess.run(cmd, capture_output=True,
                                      text=True, env=self.env,
                                      timeout=timeout)
            except subprocess.TimeoutExpired:
                last = (0, "", "geectl call timed out")
                if attempt < retries:
                    time.sleep(5)
                    continue
                return last
            out = proc.stdout or ""
            err = proc.stderr or ""
            code = ""
            try:
                code = (json.loads(out).get("error") or {}).get(
                    "code", "")
            except (json.JSONDecodeError, AttributeError):
                pass
            if "auth" in str(code) or "401" in err:
                # One-probe rule: an auth failure stops the
                # run at once, read or mutation. Never retry
                # volume toward the identity provider.
                raise AuthStop(
                    f"geectl {' '.join(args[:3])} auth failed "
                    f"({code or err.strip()[:160]}); stopping, "
                    "no retry")
            last = (proc.returncode, out, err)
            if proc.returncode == 0 or code != "timeout" \
                    or attempt >= retries:
                return last
            time.sleep(5)
        return last

    def json_call(self, args, projects=(), live=False, retries=2):
        rc, out, err = self.run(args, projects, live=live,
                                retries=retries)
        try:
            doc = json.loads(out) if out.strip() else {}
        except json.JSONDecodeError:
            doc = {}
        if rc != 0:
            code = str((doc.get("error") or {}).get("code", ""))
            if code in ("not_found", "not-found", "404") \
                    or "404" in err or "not found" in err.lower() \
                    or "unknown project" in err.lower() \
                    or "unknown package" in err.lower():
                return 404, doc, err
            return 500, doc, err or out
        return 200, doc, err

    # -- stub watcher surface: (status, body bytes) --

    def get_meta(self, project, package=None):
        if package:
            status, doc, _ = self.json_call(
                ["remote", "package-meta", project, package],
                [project])
            if status != 200:
                return status, b""
            devel = doc.get("devel") or {}
            devel_project = devel.get("project") \
                or doc.get("devel_project") or ""
            devel_package = devel.get("package") \
                or doc.get("devel_package") or package
            title = doc.get("title") or ""
            xml = (f"<package name={quoteattr(package)} "
                   f"project={quoteattr(project)}>"
                   f"<title>{escape(title)}</title>")
            if devel_project:
                xml += (f"<devel project={quoteattr(devel_project)} "
                        f"package={quoteattr(devel_package)}/>")
            return 200, (xml + "</package>").encode()
        status, doc, _ = self.json_call(
            ["remote", "project-meta", project], [project])
        if status != 200:
            return status, b""
        title = doc.get("title") or ""
        repos = ""
        for repo in doc.get("repositories") or []:
            name = repo.get("name") if isinstance(repo, dict) else repo
            if name:
                repos += f"<repository name={quoteattr(str(name))}/>"
        return 200, (f"<project name={quoteattr(project)}>"
                     f"<title>{escape(title)}</title>{repos}"
                     "</project>").encode()

    def list_files(self, project, package, expand=False):
        args = ["remote", "list-files", project, package]
        if expand:
            args.append("--expand")
        status, doc, _ = self.json_call(args, [project])
        if status != 200:
            return status, b""
        entries = "".join(
            f"<entry name={quoteattr(f.get('name', ''))} "
            f"md5={quoteattr(f.get('md5', ''))}/>"
            for f in doc.get("files") or [])
        return 200, (f"<directory srcmd5="
                     f"{quoteattr(doc.get('srcmd5') or '')}>"
                     f"{entries}</directory>").encode()

    def get_file(self, project, package, name, expand=False):
        rc, out, err = self.run(
            ["remote", "cat", "--format", "text", project, package,
             name], [project], retries=2)
        if rc == 0:
            return 200, out.encode()
        if expand and name != "_link":
            # geectl cat has no expand arm: resolve the link
            # ourselves, bounded to home like every other call.
            link_status, link_body = self.get_file(
                project, package, "_link")
            print(f"[geectl-adapter] expand {project}/{package}/"
                  f"{name}: direct rc={rc}, _link HTTP "
                  f"{link_status}", flush=True)
            if link_status == 200:
                root = ET.fromstring(link_body)
                target_project = root.get("project") or project
                target_package = root.get("package") or package
                return self.get_file(target_project, target_package,
                                     name)
        if "404" in err or "not found" in err.lower():
            return 404, b""
        return 500, err.encode()

    def put_file(self, project, package, name, text):
        with tempfile.NamedTemporaryFile(
                "w", encoding="utf-8", delete=False) as fh:
            fh.write(text)
            path = fh.name
        try:
            rc, out, err = self.run(
                ["remote", "upload-file", "--from", path, project,
                 package, name], [project], live=True)
        finally:
            os.unlink(path)
        return (200 if rc == 0 else 500), (out + err).encode()

    def delete_file(self, project, package, name):
        rc, out, err = self.run(
            ["remote", "delete-file", project, package, name],
            [project], live=True)
        return (200 if rc == 0 else 500), (out + err).encode()

    def delete_package(self, project, package):
        rc, out, err = self.run(
            ["remote", "delete-package", "--force", project, package],
            [project], live=True)
        return (200 if rc == 0 else 500), (out + err).encode()

    def branch_package(self, source_project, package, target_project):
        rc, out, err = self.run(
            ["branch", "branch-package", "--project", source_project,
             "--package", package, "--target-project", target_project,
             "--add-repositories"],
            [source_project, target_project], live=True)
        if rc == 0:
            self._enable_publish(target_project)
        return (200 if rc == 0 else 500), (out + err).encode()

    def _enable_publish(self, project):
        # Home branch projects publish nothing by default; the
        # installcheck leg reads the candidate repository's
        # published repodata. Preserve the meta the branch
        # created, add publish enable.
        status, doc, _ = self.json_call(
            ["remote", "project-meta", project], [project])
        if status != 200:
            print(f"[geectl-adapter] publish enable {project}: "
                  f"meta HTTP {status}", flush=True)
            return
        repos = ""
        for repo in doc.get("repositories") or []:
            paths = "".join(
                f"<path project={quoteattr(path.get('project', ''))} "
                f"repository={quoteattr(path.get('repository', ''))}/>"
                for path in repo.get("paths") or [])
            arches = "".join(
                f"<arch>{escape(arch)}</arch>"
                for arch in repo.get("arch") or [])
            repos += (f"<repository name="
                      f"{quoteattr(repo.get('name', ''))}>"
                      f"{paths}{arches}</repository>")
        persons = "".join(
            f"<person userid={quoteattr(person.get('name', ''))} "
            f"role={quoteattr(person.get('role', ''))}/>"
            for person in doc.get("persons") or [])
        xml = (f"<project name={quoteattr(project)}>"
               f"<title>{escape(doc.get('title') or '')}</title>"
               f"<description>"
               f"{escape(doc.get('description') or '')}</description>"
               f"{persons}<publish><enable/></publish>{repos}"
               "</project>")
        try:
            self.set_project_meta_xml(project, xml)
        except ValueError as exc:
            print(f"[geectl-adapter] publish enable {project}: "
                  f"{exc}", flush=True)

    def build_result(self, project, package):
        status, doc, _ = self.json_call(
            ["build", "results", project, "--package", package],
            [project])
        if status != 200:
            return status, b""
        # Candidate publish lag: a branch build reading
        # succeeded before its repodata publishes blocks the
        # daemon installcheck leg. Report building until the
        # published repodata is reachable.
        publish_pending = False
        if ":branches:" in project:
            path = project.replace(":", ":/")
            for repo in ("standard", "openSUSE_Tumbleweed"):
                url = ("https://download.opensuse.org/repositories/"
                       f"{path}/{repo}/repodata/repomd.xml")
                req = urllib.request.Request(url, method="HEAD")
                try:
                    with urllib.request.urlopen(req,
                                                timeout=30) as resp:
                        publish_pending = resp.status != 200
                except (urllib.error.URLError, OSError):
                    publish_pending = True
                if publish_pending:
                    break
        rows = ""
        for result in doc.get("results") or []:
            if result.get("arch") != "x86_64":
                continue
            for cell in result.get("statuses") or []:
                if cell.get("package") in (None, package):
                    code = cell.get("code", "")
                    if publish_pending and code == "succeeded":
                        code = "building"
                    rows += (
                        f"<result repository="
                        f"{quoteattr(result.get('repository', ''))} "
                        f"arch=\"x86_64\"><status package="
                        f"{quoteattr(package)} code="
                        f"{quoteattr(code)}/></result>")
        return 200, f"<resultlist>{rows}</resultlist>".encode()

    def list_build_files(self, project, repository, arch, package):
        status, doc, _ = self.json_call(
            ["build", "list-binaries", project, repository, arch,
             "--package", package], [project])
        if status != 200:
            return status, b""
        names = []
        for key in ("binaries", "files", "built_files"):
            for row in doc.get(key) or []:
                if isinstance(row, dict):
                    names.append(row.get("filename")
                                 or row.get("name") or "")
                else:
                    names.append(str(row))
        entries = "".join(
            f"<binary filename={quoteattr(name)}/>"
            for name in names if name)
        return 200, f"<binarylist>{entries}</binarylist>".encode()

    def get_build_file(self, project, repository, arch, package, name):
        with tempfile.TemporaryDirectory() as tmp:
            out_path = os.path.join(tmp, "payload")
            rc, out, err = self.run(
                ["build", "download-binary", "--output", out_path,
                 project, package, repository, arch, name],
                [project], retries=2)
            if rc != 0 or not os.path.exists(out_path):
                return 500, (out + err).encode()
            with open(out_path, "rb") as fh:
                return 200, fh.read()

    # -- seed / cleanup leaves --

    def create_project(self, project, description):
        rc, out, err = self.run(
            ["remote", "create-project", "--title", MARKER_TITLE,
             "--description", description, project],
            [project], live=True)
        if rc != 0:
            raise ValueError(
                f"create-project {project} failed: "
                + (err or out).strip()[:300])
        self.created.append(project)

    def set_project_meta_xml(self, project, xml):
        with tempfile.NamedTemporaryFile(
                "w", encoding="utf-8", suffix=".xml",
                delete=False) as fh:
            fh.write(xml)
            path = fh.name
        try:
            rc, out, err = self.run(
                ["remote", "set-project-meta", "--from-file", path,
                 project], [project], live=True)
        finally:
            os.unlink(path)
        if rc != 0:
            raise ValueError(
                f"set-project-meta {project} failed: "
                + (err or out).strip()[:300])

    def create_package(self, project, package):
        rc, out, err = self.run(
            ["remote", "create-package", "--title", MARKER_TITLE,
             "--description", "Home batch proof fixture.",
             project, package], [project], live=True)
        if rc != 0:
            raise ValueError(
                f"create-package {project}/{package} failed: "
                + (err or out).strip()[:300])
        self.created.append(f"{project}/{package}")

    def set_package_devel(self, project, package, devel_project):
        rc, out, err = self.run(
            ["remote", "set-package-meta", "--title", MARKER_TITLE,
             "--devel-project", devel_project,
             "--devel-package", package, project, package],
            [project, devel_project], live=True)
        if rc != 0:
            raise ValueError(
                f"set-package-meta {project}/{package} failed: "
                + (err or out).strip()[:300])

    def delete_project(self, project):
        rc, out, err = self.run(
            ["remote", "delete-project", "--recursive", "--force",
             "--comment", "freshcrab home batch proof cleanup",
             project], [project], live=True, timeout=300)
        return rc, (out + err).strip()

    def request_show(self, sr_id):
        return self.json_call(["request", "show", str(sr_id)],
                              retries=2)

    def request_revoke(self, sr_id):
        rc, out, err = self.run(
            ["request", "revoke", "--comment",
             "freshcrab home batch proof cleanup", str(sr_id)],
            live=True)
        return rc, (out + err).strip()


def _project_meta_xml(project, login):
    # Both repository names the daemon gate reads. The paths
    # name the real Factory snapshot/standard repositories as
    # build dependencies only; nothing writes there.
    return (
        f'<project name="{project}"><title>{MARKER_TITLE}</title>'
        "<description>Marker-owned fixture for the freshcrab home "
        "batch proof. Deleted by the harness after the run."
        "</description>"
        f'<person userid="{login}" role="maintainer"/>'
        # Publish enabled: the installcheck leg reads the
        # published repodata of the Factory-role standard
        # repository; home subprojects publish nothing by
        # default.
        "<publish><enable/></publish>"
        '<repository name="openSUSE_Tumbleweed">'
        '<path project="openSUSE:Factory" repository="snapshot"/>'
        "<arch>x86_64</arch></repository>"
        '<repository name="standard">'
        '<path project="openSUSE:Factory" repository="standard"/>'
        "<arch>x86_64</arch></repository></project>")


def seed_home(client, home, login, packages, factory_project,
              devel_project):
    """Seed the marker-owned Factory-role and devel subprojects.

    Marker-checked and fail-closed: existing state without the
    exact marker title refuses untouched. Marker-owned state
    from an interrupted run is reused and brought back to the
    fixture content.
    """
    for project in (devel_project, factory_project):
        status, body = client.get_meta(project)
        if status == 200:
            title = local._meta_title(body)
            if title != MARKER_TITLE:
                raise ValueError(
                    f"{project} exists without the marker title "
                    f"({title!r}); refusing to touch foreign state")
        elif status == 404:
            client.create_project(
                project,
                "Marker-owned fixture for the freshcrab home batch "
                "proof; deleted by the harness after the run.")
        else:
            raise ValueError(
                f"reading {project} meta failed: HTTP {status}")
        client.set_project_meta_xml(
            project, _project_meta_xml(project, login))
    for project in (devel_project, factory_project):
        for package in packages:
            status, body = client.get_meta(project, package)
            if status == 200:
                if local._meta_title(body) != MARKER_TITLE:
                    raise ValueError(
                        f"{project}/{package} exists without the "
                        "marker title; refusing to touch it")
            elif status == 404:
                client.create_package(project, package)
            else:
                raise ValueError(
                    f"reading {project}/{package} meta failed: "
                    f"HTTP {status}")
            for name, text in (
                    (f"{package}.spec", local.seed_spec(package)),
                    (f"{package}.changes",
                     local.seed_changes(package)),
                    (f"{package}-rpmlintrc",
                     local.seed_rpmlintrc(package))):
                status, body = client.put_file(
                    project, package, name, text)
                if status not in (200, 201):
                    raise ValueError(
                        f"uploading {project}/{package}/{name} "
                        f"failed: HTTP {status} "
                        + body.decode("utf-8", "replace")[:200])
    for package in packages:
        client.set_package_devel(factory_project, package,
                                 devel_project)
    return {"factory_project": factory_project,
            "devel_project": devel_project,
            "packages": sorted(packages)}


def wait_seed_builds(client, packages, projects, timeout):
    """Both repositories of both home projects succeeded."""
    repositories = {"standard", "openSUSE_Tumbleweed"}
    deadline = time.time() + timeout
    last = {}
    while True:
        pending = []
        for project in projects:
            for package in packages:
                status, body = client.build_result(project, package)
                if status != 200:
                    pending.append(f"{project}/{package}: HTTP {status}")
                    continue
                rows = local.parse_build_result(body, package)
                last[f"{project}/{package}"] = rows
                seen = {row["repository"] for row in rows}
                codes = {row["code"] for row in rows}
                if codes & {"failed", "unresolvable", "broken"}:
                    return {"state": "NOT-PROVEN",
                            "detail": "seed build not succeeded: "
                                      f"{project}/{package} {rows}"}
                if seen != repositories or codes != {"succeeded"}:
                    pending.append(f"{project}/{package}: {rows}")
        if not pending:
            return {"state": "proven",
                    "detail": f"seed builds succeeded in {projects} "
                              f"{sorted(repositories)} for "
                              f"{sorted(packages)}"}
        if time.time() >= deadline:
            return {"state": "NOT-PROVEN",
                    "detail": f"seed builds did not succeed within "
                              f"{timeout}s: {pending}"}
        # Each round is six SSH-Signature calls; poll slowly
        # so the harness itself does not trip OBS auth limits
        # (401 under parallel load stopped two proof runs).
        time.sleep(30)


def wait_published_repodata(projects, timeout):
    """Published repodata reachable for both repositories.

    The installcheck leg reads the published target repository;
    OBS publishing lags the seed builds, and a daemon started
    before repodata lands blocks the first member on it.
    """
    deadline = time.time() + timeout
    pending = []
    while True:
        pending = []
        for project in projects:
            path = project.replace(":", ":/")
            for repo in ("standard", "openSUSE_Tumbleweed"):
                url = ("https://download.opensuse.org/repositories/"
                       f"{path}/{repo}/repodata/repomd.xml")
                req = urllib.request.Request(url, method="HEAD")
                try:
                    with urllib.request.urlopen(req,
                                                timeout=30) as resp:
                        if resp.status != 200:
                            pending.append(f"{url}: {resp.status}")
                except (urllib.error.URLError, OSError) as exc:
                    pending.append(f"{url}: {exc}")
        if not pending:
            return {"state": "proven",
                    "detail": f"published repodata reachable for "
                              f"{projects}"}
        if time.time() >= deadline:
            return {"state": "NOT-PROVEN",
                    "detail": f"published repodata not reachable "
                              f"within {timeout}s: {pending}"}
        time.sleep(15)


def render_config(packages, login, factory_project, workdir,
                  freshcrab_bin):
    """The bounded lab config: local harness shape plus the
    factory_project bound and the mechanics-only stub grader
    container (no model; the live grader stays NOT-PROVEN)."""
    base = local.render_config(packages, login=login)
    agent_extra = (
        f"  command: /usr/local/bin/opencode\n"
        f"  model: test-model\n"
        f"  container_image: {STUB_GRADER_IMAGE}\n"
        f"  workdir_root: {workdir}/grader-work\n"
        f"  egress_allowlist:\n"
        f"    - example.invalid:443\n")
    base = base.replace(
        f"  grader_prefix: {local.STUB_GRADER_PREFIX}\n",
        f"  grader_prefix: {local.STUB_GRADER_PREFIX}\n"
        + agent_extra)
    base = base.replace(
        f"home_project: home:{login}\n",
        f"home_project: home:{login}\n"
        f"factory_project: {factory_project}\n")
    for needle in (factory_project, STUB_GRADER_IMAGE,
                   "command: /usr/local/bin/opencode"):
        if needle not in base:
            raise ValueError(
                f"render_config injection missing: {needle!r}")
    return base


STUB_OPENCODE = """#!/bin/sh
# Mechanics-only grader stub (no model): reads the brief the
# daemon staged at /work/brief.md and writes a Go verdict bound
# to the tree/grader identity the brief names.
exec python3 - "$@" <<'PY'
import datetime, json, re, sys
brief = open("/work/brief.md", encoding="utf-8").read()
tree = re.search(r"tree[^0-9a-f]*([0-9a-f]{64})", brief)
grader = re.search(r"grader[^\\n]*?([A-Za-z0-9_.:-]+:[A-Za-z0-9_.:-]+)",
                   brief)
verdict = {
    "verdict": "Go",
    "findings": [],
    "tree": tree.group(1) if tree else "",
    "grader": grader.group(1) if grader else "",
    "model": None,
    "at": datetime.datetime.now(datetime.timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ"),
}
with open("/work/verdict.json", "w", encoding="utf-8") as fh:
    json.dump(verdict, fh)
print(json.dumps({"type": "stub-grader", "verdict": "Go"}))
PY
"""


def build_stub_grader_image(workdir, freshcrab_bin, env):
    """Build the mechanics-only grader image: openSUSE base,
    the freshcrab binary (egress forwarder) and the opencode
    stub script. Returns (ok, detail)."""
    ctx = os.path.join(workdir, "stub-grader-image")
    os.makedirs(ctx, exist_ok=True)
    with open(os.path.join(ctx, "opencode"), "w",
              encoding="utf-8") as fh:
        fh.write(STUB_OPENCODE)
    os.chmod(os.path.join(ctx, "opencode"), 0o755)
    proc = subprocess.run(
        ["cp", os.path.abspath(freshcrab_bin),
         os.path.join(ctx, "freshcrab")],
        capture_output=True, text=True, timeout=120)
    if proc.returncode != 0:
        return False, f"copying freshcrab binary failed: {proc.stderr}"
    with open(os.path.join(ctx, "Containerfile"), "w",
              encoding="utf-8") as fh:
        fh.write(
            "FROM registry.opensuse.org/opensuse/tumbleweed:latest\n"
            "COPY freshcrab /usr/local/bin/freshcrab\n"
            "COPY opencode /usr/local/bin/opencode\n"
            "RUN chmod +x /usr/local/bin/freshcrab "
            "/usr/local/bin/opencode\n")
    proc = subprocess.run(
        ["podman", "build", "-t", STUB_GRADER_IMAGE, ctx],
        capture_output=True, text=True, timeout=900, env=env)
    if proc.returncode != 0:
        return False, ("podman build failed: "
                       + (proc.stderr or proc.stdout).strip()[-400:])
    return True, f"built {STUB_GRADER_IMAGE} (mechanics-only stub)"


def verify_filed_sr(client, batch, packages, home):
    """Prove the approve-testing leg from the request itself:
    exactly one submit action per proof package, branch to the
    home devel subproject, both inside home, under the approved
    stamp. Status alone never proves this leg."""
    batch = batch or {}
    sr_id = batch.get("sr_id")
    branch = batch.get("branch_project")
    devel = batch.get("devel_project")
    stamp = batch.get("batch_stamp")
    if not sr_id or not str(sr_id).isdigit():
        return local._leg(False, f"batch sr_id not numeric: {sr_id!r}")
    if not stamp or batch.get("testing_approved_stamp") != stamp:
        return local._leg(
            False, "approved stamp does not name the batch stamp")
    if not branch or not devel:
        return local._leg(False, "batch branch/devel missing")
    if not (project_in_home(home, branch)
            and project_in_home(home, devel)):
        return local._leg(
            False, f"branch/devel outside home: {branch} -> {devel}")
    status, doc, err = client.request_show(sr_id)
    if status != 200:
        return local._leg(
            False, f"SR {sr_id} read failed: HTTP {status} {err[:160]}")
    # geectl request show emits the request flat: id,
    # creator, state{name}, actions with source_project/
    # source_package/target_project/target_package.
    request = doc
    if str(request.get("id")) != str(sr_id):
        return local._leg(
            False, f"SR readback id {request.get("id")!r} "
                   f"is not {sr_id}")
    creator = request.get("creator")
    if creator != home.split(":", 1)[1]:
        return local._leg(
            False, f"SR creator {creator!r} is not the home login")
    state = request.get("state")
    if isinstance(state, dict):
        state = state.get("name")
    if state not in ("new", "review"):
        return local._leg(
            False, f"SR {sr_id} state {state!r} is not standing")
    seen = []
    for action in request.get("actions") or []:
        # target_package is optional in the geectl shape;
        # absent beside the exact branch/devel/source bound
        # is the same-name submit, a different name refuses.
        if (action.get("type") != "submit"
                or action.get("source_project") != branch
                or action.get("target_project") != devel
                or action.get("target_package") not in (
                    None, action.get("source_package"))):
            return local._leg(
                False, f"SR {sr_id} action {action!r} is not a "
                       f"{branch} -> {devel} submit")
        seen.append(action.get("source_package"))
    if sorted(seen) != sorted(packages):
        return local._leg(
            False, f"SR {sr_id} actions {sorted(seen)} are not "
                   f"exactly {sorted(packages)}")
    return local._leg(
        True, f"SR {sr_id} state={state} carries {len(seen)} submit "
              f"actions {branch} -> {devel} for {sorted(seen)}")


def cleanup(client, home, projects, sr_id, stage, packages=()):
    """Revoke our SR, delete marker-owned projects, verify gone.

    Only projects the marker check owns are deleted; a project
    whose title is not the marker is left untouched and named.
    """
    record = {"sr_revoked": None, "projects": {}}
    if sr_id and str(sr_id).isdigit():
        # Ownership bound before revoke: read the request back
        # and refuse unless every action is a submit inside
        # home for a proof package.
        status, doc, err = client.request_show(sr_id)
        request = doc if status == 200 else {}
        actions = request.get("actions") or []
        owned = bool(actions) and all(
            a.get("type") == "submit"
            and project_in_home(
                home, a.get("source_project") or "")
            and project_in_home(
                home, a.get("target_project") or "")
            and a.get("source_package") in packages
            and a.get("target_package") in (
                None, a.get("source_package"))
            for a in actions)
        if not owned:
            record["sr_revoked"] = {
                "sr_id": str(sr_id), "rc": None,
                "detail": "refused: readback does not prove a "
                          "home proof SR; left standing"}
            stage("cleanup-sr",
                  f"refuse revoke SR {sr_id}: not proven ours")
            sr_id = None
    if sr_id and str(sr_id).isdigit():
        rc, detail = client.request_revoke(sr_id)
        record["sr_revoked"] = {"sr_id": str(sr_id), "rc": rc,
                                "detail": detail[:200]}
        stage("cleanup-sr", f"revoke SR {sr_id}: rc={rc}")
    for project in [x for x in projects if x]:
        if not project_in_home(home, project) \
                or project == home:
            record["projects"][project] = "refused: outside bound"
            continue
        status, body = client.get_meta(project)
        if status == 404:
            record["projects"][project] = "already gone"
            continue
        if status != 200:
            record["projects"][project] = \
                f"meta read HTTP {status}; left in place"
            continue
        title = local._meta_title(body)
        # The branch project is created by the daemon branch
        # action and carries no marker title; it is ours by the
        # batch record (home branches subproject naming the
        # proof release). Seed projects must carry the marker.
        # Branch project ownership: exact proof naming for
        # this home devel project, and only proof packages.
        login = home.split(":", 1)[1]
        branch_prefix = (
            f"{home}:branches:home-{login}-batch-proof-devel-")
        is_branch = project.startswith(branch_prefix)
        if is_branch:
            status, doc, _ = client.json_call(
                ["remote", "list-packages", project], [project])
            listed = doc.get("packages") or []                 if status == 200 else None
            if listed is None or not set(listed) <= set(packages):
                record["projects"][project] = (
                    f"branch packages {listed!r} are not only "
                    "proof packages; left untouched")
                continue
        if title != MARKER_TITLE and not is_branch:
            record["projects"][project] = \
                f"title {title!r} is not the marker; left untouched"
            continue
        rc, detail = client.delete_project(project)
        status, _ = client.get_meta(project)
        record["projects"][project] = (
            f"delete rc={rc}, verify meta HTTP {status}")
        stage("cleanup", f"{project}: delete rc={rc}, "
                         f"verify HTTP {status}")
    return record


def child_environment(login, ssh_key, workdir):
    """Daemon/stub env: SSH Signature only, OBS pinned, isolated
    geectl config naming no Gitea instance, no password, token,
    proxy or FRESHCRAB_* override inherited."""
    child = {k: v for k, v in os.environ.items()
             if k in ("PATH", "LANG", "LC_ALL", "TZ", "TMPDIR")}
    # Isolated HOME: geectl refuses two config files (XDG plus
    # the operator's), and the stub grader image is built and
    # run under this same HOME so podman sees one storage.
    home_dir = os.path.join(workdir, "home")
    os.makedirs(home_dir, exist_ok=True)
    child["HOME"] = home_dir
    child["GEECTL_OBS_URL"] = OBS_URL
    child["GEECTL_OBS_USERNAME"] = login
    child["GEECTL_OBS_SSH_KEY"] = ssh_key
    xdg = os.path.join(home_dir, ".config")
    os.makedirs(os.path.join(xdg, "geectl"), exist_ok=True)
    with open(os.path.join(xdg, "geectl", "config.toml"), "w",
              encoding="utf-8") as fh:
        # Empty gitea_url: no Gitea instance is configured, so
        # geectl leaves never demand a Gitea token in the lab.
        fh.write(f'obs_url = "{OBS_URL}"\n')
    child["XDG_CONFIG_HOME"] = xdg
    return child


def run(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--login", required=True,
                        help="acting OBS login; home is home:<login>")
    parser.add_argument("--workdir", required=True)
    parser.add_argument("--freshcrab-bin", default="freshcrab")
    parser.add_argument("--geectl-bin", default="geectl")
    parser.add_argument("--ssh-key", required=True,
                        help="SSH key registered for the login "
                             "(SSH Signature auth only)")
    parser.add_argument("--daemon-seconds", type=int, default=900)
    parser.add_argument("--build-timeout-seconds", type=int,
                        default=1800)
    parser.add_argument("--approve-testing", action="store_true",
                        help="record approve-testing once held, "
                             "then capture the filed evidence")
    parser.add_argument("--keep", action="store_true",
                        help="skip cleanup (debugging only; the "
                             "proof run cleans up)")
    args = parser.parse_args(argv)
    if not local._LOGIN_RE.match(args.login):
        raise ValueError(f"login is not plain: {args.login!r}")
    if os.sep in args.freshcrab_bin:
        args.freshcrab_bin = os.path.abspath(args.freshcrab_bin)
    home = f"home:{args.login}"
    factory_project = f"{home}:batch-proof-factory"
    devel_project = f"{home}:batch-proof-devel"
    packages = list(DEFAULT_PACKAGES)

    local.refuse_stale_workdir(args.workdir)
    os.makedirs(args.workdir, exist_ok=True)
    stages = []

    def stage(name, detail):
        stages.append({"stage": name, "detail": detail})
        print(f"[{name}] {detail}", flush=True)

    child_env = child_environment(args.login, args.ssh_key,
                                  args.workdir)
    client = GeectlClient(home, child_env, args.geectl_bin)
    # Verify the exact home project live before any mutation.
    # list-packages, not project-meta: the meta read on a large
    # home project can outlive the client timeout.
    try:
        status, doc, err = client.json_call(
            ["remote", "list-packages", home], [home])
        if status != 200:
            raise ValueError(
                f"home project {home} read failed: HTTP "
                f"{status} {err[:160]}; refusing to seed")
    except Exception as exc:
        # Nothing created yet; record and refuse, with the
        # evidence file the run would otherwise lack.
        stage("home", f"verify failed, refusing to seed: {exc}")
        evidence = {
            "bound": f"live OBS writes only inside {home}",
            "home_project": home,
            "factory_project": factory_project,
            "devel_project": devel_project,
            "packages": packages,
            "created": client.created,
            "cleanup": None,
            "run_error": f"{type(exc).__name__}: {exc}",
            "stages": stages,
            "legs": {},
        }
        out = os.path.join(args.workdir, "evidence.json")
        with open(out, "w", encoding="utf-8") as fh:
            json.dump(evidence, fh, indent=2)
        stage("evidence", f"wrote {out}")
        return 1
    stage("home", f"{home} verified live "
                  f"({len(doc.get('packages') or [])} packages); "
                  "bound: no write outside this project")

    config_path = os.path.abspath(
        os.path.join(args.workdir, "config.yaml"))
    queue_path = os.path.abspath(
        os.path.join(args.workdir, "queue.json"))
    ruleset_path = os.path.abspath(
        os.path.join(args.workdir, "review_ruleset.json"))
    repo_ruleset = os.path.join(_HERE, "..", "..",
                                "review_ruleset.json")
    if os.path.exists(repo_ruleset) \
            and not os.path.exists(ruleset_path):
        with open(repo_ruleset, encoding="utf-8") as src, \
                open(ruleset_path, "w", encoding="utf-8") as dst:
            dst.write(src.read())
    base_args = [args.freshcrab_bin, "--config", config_path,
                 "--queue", queue_path]
    daemon_args = base_args + ["--review-ruleset", ruleset_path]
    config_text = render_config(packages, args.login,
                                factory_project, args.workdir,
                                args.freshcrab_bin)
    with open(config_path, "w", encoding="utf-8") as fh:
        fh.write(config_text)
    stage("config", f"testing, batch_min_size=3, home {home}, "
                    f"factory_project {factory_project}, external "
                    "stub worker, stub grader container")

    legs = {leg: local._leg(False, "harness did not reach the leg")
            for leg in local.LEGS}
    seed = seed_builds = None
    branch_project = sr_id = None
    watcher = None
    cleanup_record = None
    run_error = None
    auth_stopped = False
    try:
        ok, detail = build_stub_grader_image(
            args.workdir, args.freshcrab_bin, child_env)
        stage("stub-grader-image", detail)
        if not ok:
            raise ValueError(detail)
        seed = seed_home(client, home, args.login, packages,
                         factory_project, devel_project)
        stage("seed", f"{factory_project} + {devel_project} "
                      f"seeded, devel linkage set: {packages}")
        seed_builds = wait_seed_builds(
            client, packages, [devel_project, factory_project],
            args.build_timeout_seconds)
        stage("seed-builds",
              f"{seed_builds['state']}: {seed_builds['detail']}")
        if seed_builds["state"] != "proven":
            raise ValueError(seed_builds["detail"])
        published = wait_published_repodata(
            [devel_project, factory_project],
            args.build_timeout_seconds)
        stage("published-repodata",
              f"{published['state']}: {published['detail']}")
        if published["state"] != "proven":
            raise ValueError(published["detail"])

        watcher = local.StubWatcher(
            os.path.join(args.workdir, "handover"), client,
            args.freshcrab_bin, child_env,
            build_timeout=args.build_timeout_seconds)
        watcher.start()
        stage("agent-stub", f"{local.STUB_MODEL} watcher running")

        def status_json(label):
            try:
                proc = subprocess.run(
                    daemon_args + ["status", "--json"],
                    capture_output=True, text=True, env=child_env,
                    timeout=180, cwd=args.workdir)
            except (OSError, subprocess.TimeoutExpired) as exc:
                stage(f"status-{label}", f"unavailable: {exc}")
                return {}
            path = os.path.join(args.workdir,
                                f"status-{label}.json")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(proc.stdout)
            stage(f"status-{label}",
                  local.subprocess_outcome(f"status-{label}", proc))
            try:
                return json.loads(proc.stdout)
            except json.JSONDecodeError:
                return {}

        before = status_json("before")
        cap_before = 0 if before.get("queue_missing") else None
        for package in packages:
            proc = subprocess.run(
                base_args + ["--live", "event", package, "--to",
                             "queued", "--factory-version", "1.0",
                             "--upstream-version", "1.2"],
                env=child_env, timeout=180, capture_output=True,
                text=True, cwd=args.workdir)
            stage("seed-entry",
                  local.subprocess_outcome(package, proc))

        def bounded_daemon(label):
            stage(label, f"bounded run {args.daemon_seconds}s "
                         "(testing mode)")
            try:
                proc = subprocess.run(
                    daemon_args + ["daemon"], env=child_env,
                    timeout=args.daemon_seconds,
                    capture_output=True, text=True,
                    cwd=args.workdir)
                local._write_daemon_log(
                    args.workdir, f"{label}.log", proc)
                stage(label, local.subprocess_outcome(label, proc))
            except subprocess.TimeoutExpired as exc:
                local._write_daemon_log(
                    args.workdir, f"{label}.log", exc)
                stage(label, "bound reached, daemon stopped by "
                             "harness")

        bounded_daemon("daemon")
        held = status_json("held")
        legs = local.evidence_from_status(held, packages, cap_before)
        batch = next(
            (b for b in local._dict_list(held.get("batches"))
             if local._exact_names(b.get("members"), packages)),
            None)
        if batch:
            branch_project = batch.get("branch_project")
        if args.approve_testing and batch and legs[
                "pending_filing_held_by_testing"]["state"] == "proven":
            stage("approve-testing", f"batch {batch['id']}")
            proc = subprocess.run(
                base_args + ["--live", "decide", batch["id"],
                             "--fingerprint", f"batch:{batch['id']}",
                             "--decision", "approve-testing",
                             "--decided-by", "home-obs-batch-harness"],
                env=child_env, timeout=180, capture_output=True,
                text=True, cwd=args.workdir)
            stage("decide", local.subprocess_outcome("decide", proc))
            if proc.returncode == 0:
                bounded_daemon("daemon-after-decide")
            filed = status_json("filed")
            legs = local.merge_legs(
                legs, local.evidence_from_status(
                    filed, packages, cap_before,
                    batch_id=batch["id"]))
            filed_batch = next(
                (b for b in local._dict_list(filed.get("batches"))
                 if b.get("id") == batch["id"]), None)
            if filed_batch:
                branch_project = filed_batch.get(
                    "branch_project") or branch_project
                sr_id = filed_batch.get("sr_id")
            filed_sr = verify_filed_sr(client, filed_batch,
                                       packages, home)
            legs["approve_testing_files_one_multi_action_sr"] = \
                filed_sr
            stage("filed-sr",
                  f"{filed_sr['state']}: {filed_sr['detail']}")
        elif args.approve_testing:
            stage("approve-testing",
                  "no held batch; leg stays NOT-PROVEN")
    except AuthStop as exc:
        # No cleanup OBS traffic after an auth rejection.
        auth_stopped = True
        run_error = f"auth stop, no retry: {exc}"
        stage("auth-stop", run_error)
    except Exception as exc:  # evidence still written below
        run_error = f"{type(exc).__name__}: {exc}"
        stage("run-error", run_error)
    finally:
        if watcher is not None:
            watcher.stop()
            watcher.join(timeout=5)
            if getattr(watcher, "auth_stop", None):
                auth_stopped = True
                run_error = run_error or (
                    "auth stop in stub watcher, no retry: "
                    + watcher.auth_stop)
        if auth_stopped:
            cleanup_record = {
                "auth_stop": run_error, "projects": {},
                "detail": "cleanup skipped: no OBS attempt "
                          "after auth rejection; marker "
                          "projects may stand"}
            stage("cleanup", cleanup_record["detail"])
        elif not args.keep:
            # Wait for a stub drive still in flight: cleanup
            # racing its branch/upload calls fails deletes.
            handover_dir = os.path.join(args.workdir, "handover")
            deadline = time.time() + 300
            while time.time() < deadline:
                claimed = []
                if os.path.isdir(handover_dir):
                    for name in os.listdir(handover_dir):
                        if name.endswith(".claimed.json"):
                            try:
                                with open(os.path.join(
                                        handover_dir, name),
                                        encoding="utf-8") as fh:
                                    if json.load(fh).get(
                                            "state") not in (
                                            "completed", "failed"):
                                        claimed.append(name)
                            except (OSError, json.JSONDecodeError):
                                claimed.append(name)
                if not claimed:
                    break
                time.sleep(5)
            # A stub drive that outlived the join may have
            # hit the auth stop during the claimed-wait:
            # re-read the latch before any cleanup OBS call.
            if watcher is not None and getattr(
                    watcher, "auth_stop", None):
                cleanup_record = {
                    "auth_stop": watcher.auth_stop,
                    "projects": {},
                    "detail": "cleanup skipped: auth stop in "
                              "stub watcher during "
                              "claimed-wait; marker projects "
                              "may stand"}
                stage("cleanup", cleanup_record["detail"])
                projects = []
            else:
                projects = [branch_project, factory_project,
                            devel_project]
            if projects:
                try:
                    cleanup_record = cleanup(
                        client, home, projects, sr_id, stage,
                        packages)
                except AuthStop as exc:
                    # Auth stop during cleanup: no further
                    # OBS attempt, marker projects may stand;
                    # record it, evidence still writes below.
                    cleanup_record = {"auth_stop": str(exc),
                                      "projects": {}}
                    stage("cleanup",
                          f"auth stop, no retry: {exc}")
                except Exception as exc:
                    cleanup_record = {
                        "error": f"{type(exc).__name__}: {exc}",
                        "projects": {}}
                    run_error = run_error or (
                        f"cleanup: {type(exc).__name__}: {exc}")
                    stage("cleanup", f"failed: {exc}")
            try:
                proc = subprocess.run(
                    ["podman", "rmi", "-f", STUB_GRADER_IMAGE],
                    capture_output=True, text=True, timeout=300,
                    env=child_env)
                stage("cleanup-image",
                      f"podman rmi rc={proc.returncode}")
            except (OSError, subprocess.TimeoutExpired) as exc:
                stage("cleanup-image", f"podman rmi failed: {exc}")
                run_error = run_error or f"cleanup-image: {exc}"

    evidence = {
        "bound": f"live OBS writes only inside {home}; no SR, "
                 "accept/decline, insert, upload or commit "
                 "outside home",
        "home_project": home,
        "factory_project": factory_project,
        "devel_project": devel_project,
        "branch_project": branch_project,
        "sr_id": sr_id,
        "packages": packages,
        "seed": seed,
        "seed_builds": seed_builds,
        "created": client.created,
        "cleanup": cleanup_record,
        "agent_stub_events": watcher.events if watcher else [],
        "worker_grader": "mechanics-only stub worker + stub "
                         "grader container (no model)",
        "run_error": run_error,
        "live_delta": "NOT-PROVEN: real/full-size Factory batch "
                      "(#1184), live grader (#1150), dependency-"
                      "graph ordering in the lab",
        "stages": stages,
        "legs": legs,
    }
    out = os.path.join(args.workdir, "evidence.json")
    with open(out, "w", encoding="utf-8") as fh:
        json.dump(evidence, fh, indent=2)
    stage("evidence", f"wrote {out}")
    for leg, result in legs.items():
        print(f"  {leg}: {result['state']} ({result['detail']})")
    if run_error:
        return 1
    if any(r["state"] != "proven" for r in legs.values()):
        return 1
    # Proven legs with failed/skipped cleanup is not success:
    # docs claim revoked, deleted and verified gone.
    if args.keep:
        return 1
    record = cleanup_record or {}
    if "auth_stop" in record:
        return 1
    sr = record.get("sr_revoked")
    if sr_id and (not sr or sr.get("rc") != 0):
        return 1
    for detail in (record.get("projects") or {}).values():
        if detail == "already gone":
            continue
        if "delete rc=0, verify meta HTTP 404" not in detail:
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(run())
