import unittest

from harness import (
    FACTORY_PROJECT,
    MARKER_TITLE,
    StubWatcher,
    bump_spec,
    child_environment,
    evidence_from_status,
    gate_tree,
    loopback_opener,
    merge_legs,
    parse_build_result,
    parse_env_file,
    prepend_changes,
    refuse_stale_workdir,
    register_ssh_key,
    render_config,
    decline_seed_sr,
    seed_devel_fixture,
    seed_factory,
    subprocess_outcome,
    validate_loopback_url,
    verify_filed_sr,
    wait_seed_builds,
    worker_grader_label,
)

PKGS = ["consumer-pkg-a", "consumer-pkg-b", "consumer-pkg-c"]


class LoopbackRefusal(unittest.TestCase):
    def test_loopback_bases_pass(self):
        for url in ("http://127.0.0.1:3120", "http://localhost:3120/",
                    "http://[::1]:3120"):
            self.assertTrue(validate_loopback_url(url))

    def test_live_and_foreign_refuse(self):
        for url in ("https://api.opensuse.org", "http://api.opensuse.org",
                    "https://127.0.0.1:3120", "http://192.168.1.5:3120",
                    "http://user@127.0.0.1:3120", "http://127.0.0.1:3120/x",
                    "http://127.0.0.1:3120?q=1", "", "127.0.0.1:3120"):
            with self.assertRaises(ValueError, msg=url):
                validate_loopback_url(url)


class EnvAndConfig(unittest.TestCase):
    def test_env_file_parse(self):
        env = parse_env_file(
            "# comment\nGEECTL_OBS_URL=http://127.0.0.1:3120\n"
            "CONSUMER_HARNESS_SEED_PACKAGES='a,b,c'\nbad line\n")
        self.assertEqual(env["GEECTL_OBS_URL"], "http://127.0.0.1:3120")
        self.assertEqual(env["CONSUMER_HARNESS_SEED_PACKAGES"], "a,b,c")
        escaped = parse_env_file(
            "CONSUMER_HARNESS_SEED_PROJECTS="
            "consumer-home\\,consumer-devel\\,consumer-target\n")
        self.assertEqual(
            escaped["CONSUMER_HARNESS_SEED_PROJECTS"],
            "consumer-home,consumer-devel,consumer-target")

    def test_config_is_testing_small_batch(self):
        cfg = render_config(PKGS)
        for needle in ("batch_min_size: 3", "testing: true",
                       "report_only: false", "daily_sr_cap: 1",
                       "concurrency: 1"):
            self.assertIn(needle, cfg)

    def test_config_refuses_wrong_sizes(self):
        with self.assertRaises(ValueError):
            render_config(["only-one"])
        with self.assertRaises(ValueError):
            render_config(PKGS, batch_min_size=8)


def full_status():
    return {
        "batches": [{
            "id": "batch-1",
            "members": PKGS,
            "proven_members": PKGS,
            "devel_project": "consumer-devel",
            "member_filings": [
                {"package": p, "filing": {
                    "kind": "submit",
                    "source_project": "home:Admin:branches:consumer-1.2",
                    "source_packages": [p],
                    "target_project": "consumer-devel",
                    "tree": f"tree-{p}"}}
                for p in PKGS],
            "member_sr_ids": [
                {"package": p, "sr_id": "7", "status": "done"}
                for p in PKGS],
            "branch_project": "home:Admin:branches:consumer-1.2",
            "batch_stamp": "stamp",
            "verdict": {"kind": "GO", "tree": "stamp"},
            "pending_filing": {
                "kind": "submit",
                "source_project": "home:Admin:branches:consumer-1.2",
                "source_packages": PKGS,
                "target_project": "consumer-devel",
                "tree": "stamp"},
            "testing": True,
            "testing_approved_stamp": "stamp",
            "sr_id": "7",
            "spawn_record": {"run_id": "run-1", "finished": True,
                             "backend": "external"},
            "daily_sr_cap": {"filed_today": 1},
            "observer_reservation": {
                # Base 1000/500 plus 100/50 per additional member,
                # committed whole for exactly the three members.
                "scaled_input_tokens": 1200,
                "scaled_output_tokens": 600,
                "committed_input_tokens": 1200,
                "committed_output_tokens": 600,
                "charged_members": PKGS,
                "split_out_charged_members": [],
            },
        }],
        "open": [],
    }


class Evidence(unittest.TestCase):
    def test_full_record_proves_every_status_leg(self):
        # Every leg status can prove; the multi-action SR leg
        # needs the local request read, never status alone.
        legs = evidence_from_status(full_status(), PKGS, cap_before=0)
        for leg, result in legs.items():
            expected = ("NOT-PROVEN" if leg ==
                        "approve_testing_files_one_multi_action_sr"
                        else "proven")
            self.assertEqual(result["state"], expected, (leg, legs))

    def test_no_batch_is_not_proven_never_pass(self):
        legs = evidence_from_status({"batches": []}, PKGS)
        self.assertTrue(
            all(v["state"] == "NOT-PROVEN" for v in legs.values()))

    def test_held_without_approval_keeps_filing_legs_unproven(self):
        status = full_status()
        status["batches"][0]["sr_id"] = None
        status["batches"][0]["testing_approved_stamp"] = None
        legs = evidence_from_status(status, PKGS, cap_before=0)
        self.assertEqual(
            legs["pending_filing_held_by_testing"]["state"], "proven")
        self.assertEqual(
            legs["approve_testing_files_one_multi_action_sr"]["state"],
            "NOT-PROVEN")
        self.assertEqual(legs["sr_id_on_every_member"]["state"],
                         "NOT-PROVEN")


if __name__ == "__main__":
    unittest.main()


class FixRoundRegressions(unittest.TestCase):
    def test_solo_in_progress_member_is_not_proven(self):
        status = full_status()
        status["open"] = [{"package": PKGS[0], "batch_id": None,
                           "status": "in_progress", "step": "build"}]
        legs = evidence_from_status(status, PKGS, cap_before=0)
        self.assertEqual(legs["no_solo_dispatch"]["state"], "NOT-PROVEN")

    def test_held_and_filed_evidence_merge(self):
        held = evidence_from_status(full_status(), PKGS, cap_before=0)
        filed_status = full_status()
        filed_status["batches"][0]["pending_filing"] = None
        filed_status["batches"][0]["testing"] = False
        filed = evidence_from_status(filed_status, PKGS, cap_before=0)
        merged = merge_legs(held, filed)
        self.assertEqual(
            merged["pending_filing_held_by_testing"]["state"], "proven")

    def test_filed_capture_of_another_batch_completes_nothing(self):
        held_status = full_status()
        held_status["batches"][0]["sr_id"] = None
        held_status["batches"][0]["testing_approved_stamp"] = None
        held_status["batches"][0]["daily_sr_cap"] = {"filed_today": 0}
        held_status["batches"][0]["member_sr_ids"] = [
            {"package": p, "sr_id": None, "status": "held"}
            for p in PKGS]
        held = evidence_from_status(held_status, PKGS, cap_before=0)
        filed_status = full_status()
        filed_status["batches"][0]["id"] = "batch-2"
        filed_status["batches"][0]["pending_filing"] = None
        filed_status["batches"][0]["testing"] = False
        filed = evidence_from_status(
            filed_status, PKGS, cap_before=0, batch_id="batch-1")
        self.assertTrue(
            all(v["state"] == "NOT-PROVEN" for v in filed.values()), filed)
        merged = merge_legs(held, filed)
        self.assertEqual(
            merged["sr_id_on_every_member"]["state"], "NOT-PROVEN")
        self.assertEqual(
            merged["daily_cap_moves_by_one"]["state"], "NOT-PROVEN")

    def test_reservation_must_be_exact_scaled_and_committed(self):
        for mutate in (
                {"scaled_input_tokens": 1300},
                {"scaled_output_tokens": 650},
                {"committed_input_tokens": 1100},
                {"charged_members": PKGS[:2]},
                {"split_out_charged_members": [PKGS[0]]}):
            status = full_status()
            status["batches"][0]["observer_reservation"].update(mutate)
            legs = evidence_from_status(status, PKGS, cap_before=0)
            self.assertEqual(
                legs["scaled_observer_reservation"]["state"],
                "NOT-PROVEN", mutate)

    def test_pending_filing_must_name_branch_devel_and_stamp(self):
        for mutate in (
                {"source_project": "home:Admin:branches:other"},
                {"target_project": "openSUSE:Factory"},
                {"tree": "other-stamp"},
                {"source_packages": PKGS[:2]},
                {"kind": "maintenance"}):
            status = full_status()
            status["batches"][0]["pending_filing"].update(mutate)
            legs = evidence_from_status(status, PKGS, cap_before=0)
            self.assertEqual(
                legs["pending_filing_held_by_testing"]["state"],
                "NOT-PROVEN", mutate)

    def test_child_env_pins_local_and_strips_overrides(self):
        import os
        os.environ["FRESHCRAB_TESTING"] = "false"
        os.environ["HTTPS_PROXY"] = "http://proxy.invalid:8080"
        try:
            child = child_environment(
                {"GEECTL_OBS_USERNAME": "Admin",
                 "GEECTL_OBS_PASSWORD": "opensuse"},
                "http://127.0.0.1:3120", "http://127.0.0.1:3121")
        finally:
            del os.environ["FRESHCRAB_TESTING"]
            del os.environ["HTTPS_PROXY"]
        self.assertEqual(child["GEECTL_OBS_URL"], "http://127.0.0.1:3120")
        self.assertEqual(child["GEECTL_GITEA_URL"], "http://127.0.0.1:3121")
        self.assertNotIn("FRESHCRAB_TESTING", child)
        self.assertNotIn("HTTPS_PROXY", child)
        self.assertNotIn("GEECTL_OBS_PASSWORD", child)


class StaleWorkdirAndOutcomes(unittest.TestCase):
    def test_stale_state_refuses_fresh_passes(self):
        import os
        import tempfile
        with tempfile.TemporaryDirectory() as workdir:
            refuse_stale_workdir(workdir)
            for name in ("queue.json", "evidence.json",
                         "status-held.json", "review_ruleset.json"):
                path = os.path.join(workdir, name)
                with open(path, "w", encoding="utf-8") as fh:
                    fh.write("{}")
                with self.assertRaises(ValueError, msg=name):
                    refuse_stale_workdir(workdir)
                os.unlink(path)
            refuse_stale_workdir(workdir)

    def test_subprocess_outcome_judges_exit_and_tail(self):
        import subprocess
        ok = subprocess.CompletedProcess([], 0, "done\n", "")
        self.assertIn("exit=0 (ok)", subprocess_outcome("event", ok))
        bad = subprocess.CompletedProcess([], 3, "", "boom\n")
        detail = subprocess_outcome("decide", bad)
        self.assertIn("exit=3 (FAILED)", detail)
        self.assertIn("boom", detail)

    def test_worker_grader_label_from_config(self):
        self.assertIn("mechanics-only, no model",
                      worker_grader_label(render_config(PKGS)))
        self.assertIn("agent section present",
                      worker_grader_label("agent:\n  model: x\n"))
        self.assertIn("no agent section",
                      worker_grader_label("targets:\n  - factory\n"))


class FakeObs:
    def __init__(self):
        self.metas = {}
        self.files = {}
        self.mutations = []
        self.ssh_get = (404, b"not found")
        self.ssh_post = (201, b"<ssh_key><id>7</id>"
                               b"<fingerprint>SHA256:abc</fingerprint>"
                               b"</ssh_key>")

    def get_meta(self, project, package=None):
        body = self.metas.get((project, package))
        return (200, body.encode()) if body else (404, b"unknown")

    def put_meta(self, project, package, xml):
        self.mutations.append(("put_meta", project, package))
        self.metas[(project, package)] = xml
        return 200, b"<status/>"

    def get_file(self, project, package, name, expand=False):
        body = self.files.get((project, package, name))
        return (200, body.encode()) if body is not None else (404, b"")

    def put_file(self, project, package, name, text):
        self.mutations.append(("put_file", project, package, name))
        self.files[(project, package, name)] = text
        return 200, b"<status/>"

    def request(self, method, path, body=None, content_type=None,
                query=None):
        if method == "GET":
            return self.ssh_get
        self.mutations.append(("ssh_post", path))
        return self.ssh_post


class FactorySeed(unittest.TestCase):
    def test_foreign_factory_refuses_before_mutation(self):
        fake = FakeObs()
        fake.metas[(FACTORY_PROJECT, None)] = (
            "<project><title>someone else</title></project>")
        with self.assertRaises(ValueError):
            seed_factory(fake, PKGS, "consumer-devel", "Admin")
        self.assertEqual(fake.mutations, [])

    def test_foreign_package_refuses_before_mutation(self):
        fake = FakeObs()
        fake.metas[(FACTORY_PROJECT, PKGS[1])] = (
            "<package><title>foreign</title></package>")
        with self.assertRaises(ValueError):
            seed_factory(fake, PKGS, "consumer-devel", "Admin")
        self.assertEqual(fake.mutations, [])

    def test_seed_creates_factory_with_devel_linkage(self):
        fake = FakeObs()
        result = seed_factory(fake, PKGS, "consumer-devel", "Admin")
        self.assertEqual(result["state"], "proven")
        for package in PKGS:
            meta = fake.metas[(FACTORY_PROJECT, package)]
            self.assertIn(MARKER_TITLE, meta)
            self.assertIn(
                f'<devel project="consumer-devel" package="{package}"/>',
                meta)
            self.assertIn("Version:        1.0",
                          fake.files[(FACTORY_PROJECT, package,
                                      f"{package}.spec")])
        again = seed_factory(fake, PKGS, "consumer-devel", "Admin")
        self.assertEqual(again["state"], "proven")


class SeedBuilds(unittest.TestCase):
    def _result(self, code, package="consumer-pkg-a"):
        rows = "".join(
            f'<result repository="{repo}" arch="x86_64">'
            f'<status package="{package}" code="{code}"/></result>'
            for repo in ("standard", "openSUSE_Tumbleweed"))
        return 200, f"<resultlist>{rows}</resultlist>".encode()

    def test_waits_until_every_seed_cell_succeeds(self):
        calls = []

        class Fake:
            def build_result(self, project, package):
                calls.append((project, package))
                # First sweep still building, then settled.
                code = "building" if len(calls) <= 6 else "succeeded"
                return SeedBuilds()._result(code, package)

        result = wait_seed_builds(
            Fake(), PKGS, "consumer-devel", 60,
            sleep=lambda _s: None, clock=lambda: 0)
        self.assertEqual(result["state"], "proven")

    def test_failed_seed_cell_is_not_proven(self):
        class Fake:
            def build_result(self, project, package):
                return SeedBuilds()._result("failed", package)

        result = wait_seed_builds(
            Fake(), PKGS, "consumer-devel", 60,
            sleep=lambda _s: None, clock=lambda: 0)
        self.assertEqual(result["state"], "NOT-PROVEN")
        self.assertIn("failed", result["detail"])

    def test_timeout_is_not_proven(self):
        ticks = iter([0, 0, 100])

        class Fake:
            def build_result(self, project, package):
                return SeedBuilds()._result("scheduled", package)

        result = wait_seed_builds(
            Fake(), PKGS, "consumer-devel", 60,
            sleep=lambda _s: None, clock=lambda: next(ticks))
        self.assertEqual(result["state"], "NOT-PROVEN")
        self.assertIn("did not succeed", result["detail"])


class LoopbackRedirectRefusal(unittest.TestCase):
    def test_redirect_never_followed(self):
        # A loopback endpoint answering 302 to a foreign host
        # must not carry the request or its Authorization
        # header there: the opener refuses the redirect.
        import http.server
        import threading
        import urllib.error
        import urllib.request

        hits = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                hits.append(self.headers.get("Authorization"))
                self.send_response(302)
                self.send_header(
                    "Location", "http://127.0.0.1:9/foreign")
                self.end_headers()

            def log_message(self, *args):
                pass

        server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever,
                                  daemon=True)
        thread.start()
        try:
            req = urllib.request.Request(
                f"http://127.0.0.1:{server.server_port}/redir")
            req.add_header("Authorization", "Basic local-dev")
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                loopback_opener().open(req, timeout=5)
            self.assertEqual(ctx.exception.code, 302)
            self.assertEqual(hits, ["Basic local-dev"])
        finally:
            server.shutdown()

    def test_rpmcrab_unparsable_report_fails(self):
        import tempfile

        class Fake:
            def list_build_files(self, *args):
                return 200, (b'<binarylist><binary '
                             b'filename="x-1.0-1.noarch.rpm"/>'
                             b"</binarylist>")

            def get_build_file(self, *args):
                return 200, b"rpm-bytes"

        with tempfile.TemporaryDirectory() as root:
            watcher = StubWatcher(root, Fake(), "freshcrab", {},
                                  rpmcrab_bin="/bin/false")
            with self.assertRaises(ValueError):
                watcher._rpmcrab(
                    root, "branch", "x",
                    [{"repository": "standard", "arch": "x86_64"}],
                    [])


class DevelFixture(unittest.TestCase):
    def _seeded(self):
        fake = FakeObs()
        fake.metas[("consumer-devel", None)] = (
            f"<project><title>{MARKER_TITLE}</title></project>")
        for package in PKGS:
            fake.files[("consumer-devel", package,
                        f"{package}.spec")] = (
                f"Name: {package}\nSummary: Consumer harness "
                "fixture package\n")
        return fake

    def test_clean_spec_and_rpmlintrc_seeded(self):
        fake = self._seeded()
        result = seed_devel_fixture(fake, PKGS, "consumer-devel")
        self.assertEqual(result["state"], "proven")
        for package in PKGS:
            spec = fake.files[("consumer-devel", package,
                               f"{package}.spec")]
            self.assertIn("URL:", spec)
            self.assertIn("%check", spec)
            rc = fake.files[("consumer-devel", package,
                             f"{package}-rpmlintrc")]
            self.assertIn('addFilter("unknown-key")', rc)
        self.assertIn(
            '<repository name="openSUSE_Tumbleweed">',
            fake.metas[("consumer-devel", None)])
        again = seed_devel_fixture(fake, PKGS, "consumer-devel")
        self.assertEqual(again["state"], "proven")

    def test_foreign_devel_spec_refuses_before_mutation(self):
        fake = self._seeded()
        fake.files[("consumer-devel", PKGS[1],
                    f"{PKGS[1]}.spec")] = "Name: real\n"
        with self.assertRaises(ValueError):
            seed_devel_fixture(fake, PKGS, "consumer-devel")
        self.assertEqual(fake.mutations, [])


class SshKeyRegistration(unittest.TestCase):
    KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFake local"

    def test_missing_endpoint_is_not_proven(self):
        result = register_ssh_key(FakeObs(), "Admin", self.KEY)
        self.assertEqual(result["state"], "NOT-PROVEN")
        self.assertIn("ssh_keys", result["detail"])

    def test_existing_key_reused(self):
        fake = FakeObs()
        fake.ssh_get = (200, (
            "<ssh_keys><ssh_key><id>3</id><title>x</title>"
            "<fingerprint>SHA256:abc</fingerprint>"
            f"<public_key>{self.KEY}</public_key>"
            "</ssh_key></ssh_keys>").encode())
        result = register_ssh_key(fake, "Admin", self.KEY)
        self.assertEqual(result["state"], "proven")
        self.assertEqual(result["id"], "3")
        self.assertEqual(fake.mutations, [])

    def test_new_key_registered(self):
        fake = FakeObs()
        fake.ssh_get = (200, b"<ssh_keys/>")
        result = register_ssh_key(fake, "Admin", self.KEY)
        self.assertEqual(result["state"], "proven")
        self.assertEqual(result["fingerprint"], "SHA256:abc")


class StubConfigAndHelpers(unittest.TestCase):
    def test_config_carries_home_and_stub_agent(self):
        cfg = render_config(PKGS, login="Admin")
        self.assertIn("home_project: home:Admin", cfg)
        self.assertIn("backend: external", cfg)
        self.assertIn("grader_prefix: local-obs-batch-stub", cfg)
        with self.assertRaises(ValueError):
            render_config(PKGS, login="bad login")

    def test_child_env_carries_ssh_key_never_password(self):
        child = child_environment(
            {"GEECTL_OBS_USERNAME": "Admin",
             "GEECTL_OBS_PASSWORD": "opensuse"},
            "http://127.0.0.1:3120", "http://127.0.0.1:3121",
            ssh_key_path="/tmp/key")
        self.assertEqual(child["GEECTL_OBS_SSH_KEY"], "/tmp/key")
        self.assertNotIn("GEECTL_OBS_PASSWORD", child)

    def test_bump_changes_tree_and_build_parse(self):
        self.assertIn("Version:        1.1",
                      bump_spec("Version:        1.0\n", "1.1"))
        self.assertTrue(prepend_changes("old\n", "entry").startswith(
            "entry"))
        files = {"a.spec": "aa", "_link": "bb", "_service:x": "cc"}
        self.assertEqual(gate_tree(files), gate_tree({"a.spec": "aa"}))
        import hashlib
        self.assertEqual(
            gate_tree({"a.spec": "aa"}),
            hashlib.sha256(b"aa  a.spec\n").hexdigest())
        rows = parse_build_result(
            b'<resultlist><result repository="standard" arch="x86_64">'
            b'<status package="consumer-pkg-a" code="succeeded"/>'
            b"</result></resultlist>", "consumer-pkg-a")
        self.assertEqual(rows[0]["code"], "succeeded")


class StubDriveFake(FakeObs):
    def get_meta(self, project, package=None):
        if package is None:
            return 200, (b'<project><repository '
                         b'name="openSUSE_Tumbleweed"/></project>')
        return 200, b"<package><title>x</title></package>"

    def branch_package(self, source_project, package, target_project):
        return 200, b"<status/>"

    def delete_package(self, project, package):
        return 200, b"<status/>"

    def list_files(self, project, package, expand=False):
        if project == "consumer-devel":
            body = (f'<directory srcmd5="{"a" * 32}">'
                    f'<entry name="{package}.spec" md5="{"1" * 32}"/>'
                    f'<entry name="{package}.changes" md5="{"2" * 32}"/>'
                    "</directory>")
        else:
            body = (f'<directory srcmd5="{"b" * 32}">'
                    f'<entry name="{package}.spec" md5="{"3" * 32}"/>'
                    f'<entry name="{package}.changes" md5="{"4" * 32}"/>'
                    f'<entry name="_link" md5="{"5" * 32}"/>'
                    "</directory>")
        return 200, body.encode()

    def get_file(self, project, package, name, expand=False):
        if name.endswith(".spec"):
            return 200, b"Name: x\nVersion:        1.0\n"
        return 200, b"old changes\n"

    def build_result(self, project, package):
        return 200, (
            '<resultlist><result repository="standard" arch="x86_64">'
            f'<status package="{package}" code="succeeded"/>'
            "</result></resultlist>").encode()

    def delete_file(self, project, package, name):
        self.mutations.append(("delete_file", project, package, name))
        return 200, b"<status/>"


class StubWatcherDrive(unittest.TestCase):
    def test_drive_writes_completion_and_stub_verdict(self):
        import json
        import os
        import tempfile
        with tempfile.TemporaryDirectory() as root:
            handover_dir = os.path.join(root, "handover")
            workdir = os.path.join(handover_dir, "work", "run-1")
            os.makedirs(workdir)
            watcher = StubWatcher(handover_dir, StubDriveFake(),
                                  "freshcrab", {})
            watcher._heartbeat = lambda *a, **k: None
            watcher._spec_cleaner = lambda wd, name, text: text
            watcher._rpmcrab = lambda *a: (None, "rpmcrab 0.4.8")
            watcher._gate_identity = lambda *a: {
                "source_revs": {"consumer-pkg-a": "b" * 32}}
            handover = {
                "run_id": "run-1",
                "package": "consumer-pkg-a",
                "expected_grader": "local-obs-batch-stub:run-1",
                "completion_path": os.path.join(workdir, "completion.json"),
                "verdict_path": os.path.join(workdir, "verdict.json"),
                "log_path": os.path.join(workdir, "log.txt"),
                "plan": {
                    "devel_project": "consumer-devel",
                    "devel_package": "consumer-pkg-a",
                    "branch_project": "home:Admin:branches:consumer-1.1",
                    "upstream_version": "1.1",
                    "changes_entry": "- Update to 1.1.",
                    "description": "Update consumer-pkg-a to 1.1.",
                    "cves": [],
                },
            }
            watcher._drive(handover)
            with open(handover["completion_path"], encoding="utf-8") as fh:
                completion = json.load(fh)
            with open(handover["verdict_path"], encoding="utf-8") as fh:
                verdict = json.load(fh)
            self.assertTrue(all(completion["steps"].values()))
            self.assertIn("mechanics-only", completion["model"])
            self.assertEqual(verdict["grader"],
                             "local-obs-batch-stub:run-1")
            self.assertEqual(
                completion["pending_filing"]["source_revs"],
                {"consumer-pkg-a": "b" * 32})

    def test_failed_handover_marked_failed(self):
        import json
        import os
        import tempfile
        with tempfile.TemporaryDirectory() as root:
            claimed = os.path.join(root, "run-1.claimed.json")
            with open(claimed, "w", encoding="utf-8") as fh:
                json.dump({"run_id": "run-1", "package": "x",
                           "plan": {}, "state": "requested"}, fh)
            watcher = StubWatcher(root, FakeObs(), "freshcrab", {})
            watcher._process_claimed(claimed)
            with open(claimed, encoding="utf-8") as fh:
                self.assertEqual(json.load(fh)["state"], "failed")
            self.assertEqual(watcher.events[0]["kind"], "failed")


class SeedSrDecline(unittest.TestCase):
    class Fake:
        def __init__(self, state="new", target="consumer-devel"):
            self.state = state
            self.target = target
            self.posts = []

        def request(self, method, path, body=None, content_type=None,
                    query=None):
            if method == "POST":
                self.posts.append((path, query))
                return 200, b"<status/>"
            return 200, (
                f'<request id="1"><action type="submit">'
                f'<source project="consumer-home" '
                f'package="consumer-pkg-a"/>'
                f'<target project="{self.target}" '
                f'package="consumer-pkg-a"/></action>'
                f'<state name="{self.state}"/></request>').encode()

    def test_seed_sr_declined(self):
        fake = self.Fake()
        result = decline_seed_sr(fake, "1", PKGS, "consumer-devel")
        self.assertEqual(result["state"], "proven")
        self.assertEqual(fake.posts[0][1]["newstate"], "declined")

    def test_foreign_sr_left_untouched(self):
        fake = self.Fake(target="devel:tools")
        result = decline_seed_sr(fake, "1", PKGS, "consumer-devel")
        self.assertEqual(result["state"], "NOT-PROVEN")
        self.assertEqual(fake.posts, [])


class FiledSrVerification(unittest.TestCase):
    def _client(self, actions, state="new", sr_id="7"):
        xml = (
            f'<request id="{sr_id}">' + "".join(
                f'<action type="submit"><source '
                f'project="home:Admin:branches:consumer-1.2" '
                f'package="{pkg}"/><target '
                f'project="consumer-devel" package="{pkg}"/>'
                f'</action>' for pkg in actions)
            + f'<state name="{state}"/></request>').encode()

        class Client:
            def request(self, method, path, body=None,
                        content_type=None, query=None):
                assert method == "GET" and path == "/request/7"
                return 200, xml
        return Client()

    def test_one_multi_action_sr_proves(self):
        batch = full_status()["batches"][0]
        result = verify_filed_sr(self._client(PKGS), batch, PKGS)
        self.assertEqual(result["state"], "proven", result)

    def test_single_action_or_wrong_set_is_not_proven(self):
        batch = full_status()["batches"][0]
        for actions in (PKGS[:1], PKGS[:2], PKGS + ["extra"],
                        [PKGS[0], PKGS[0], PKGS[1]]):
            result = verify_filed_sr(self._client(actions), batch, PKGS)
            self.assertEqual(result["state"], "NOT-PROVEN", actions)

    def test_declined_or_unapproved_stamp_is_not_proven(self):
        batch = full_status()["batches"][0]
        result = verify_filed_sr(
            self._client(PKGS, state="declined"), batch, PKGS)
        self.assertEqual(result["state"], "NOT-PROVEN", result)
        batch["testing_approved_stamp"] = "other"
        result = verify_filed_sr(self._client(PKGS), batch, PKGS)
        self.assertEqual(result["state"], "NOT-PROVEN", result)


class MalformedStatusShapes(unittest.TestCase):
    def test_dict_members_and_string_cap_prove_nothing(self):
        status = full_status()
        status["batches"][0]["members"] = {p: 1 for p in PKGS}
        legs = evidence_from_status(status, PKGS, cap_before=0)
        self.assertTrue(
            all(v["state"] == "NOT-PROVEN" for v in legs.values()), legs)
        status = full_status()
        status["batches"][0]["daily_sr_cap"] = {"filed_today": "1"}
        legs = evidence_from_status(status, PKGS, cap_before=0)
        self.assertEqual(
            legs["daily_cap_moves_by_one"]["state"], "NOT-PROVEN")

    def test_malformed_nested_filing_and_branch_prove_nothing(self):
        status = full_status()
        status["batches"][0]["member_filings"][0]["filing"] = "junk"
        legs = evidence_from_status(status, PKGS, cap_before=0)
        self.assertEqual(
            legs["per_package_stamps"]["state"], "NOT-PROVEN")
        status = full_status()
        status["batches"][0]["branch_project"] = 123
        legs = evidence_from_status(status, PKGS, cap_before=0)
        self.assertEqual(
            legs["one_branch_subproject"]["state"], "NOT-PROVEN")
        self.assertEqual(
            legs["per_package_stamps"]["state"], "NOT-PROVEN")
        self.assertEqual(
            legs["pending_filing_held_by_testing"]["state"],
            "NOT-PROVEN")
        # Unhashable package names in filing/SR rows are the same
        # malformed shape: NOT-PROVEN, never a crash.
        status = full_status()
        status["batches"][0]["member_filings"][0]["package"] = ["junk"]
        status["batches"][0]["member_sr_ids"][0]["package"] = {"junk": 1}
        legs = evidence_from_status(status, PKGS, cap_before=0)
        self.assertEqual(
            legs["per_package_stamps"]["state"], "NOT-PROVEN")
        self.assertEqual(
            legs["sr_id_on_every_member"]["state"], "NOT-PROVEN")

    def test_malformed_filings_and_open_list_prove_nothing(self):
        status = full_status()
        status["batches"][0]["member_filings"] = ["junk"]
        status["open"] = ["junk"]
        legs = evidence_from_status(status, PKGS, cap_before=0)
        self.assertEqual(
            legs["per_package_stamps"]["state"], "NOT-PROVEN")
        self.assertEqual(
            legs["no_solo_dispatch"]["state"], "NOT-PROVEN")
