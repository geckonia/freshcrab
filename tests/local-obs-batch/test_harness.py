import unittest

from harness import (
    child_environment,
    evidence_from_status,
    merge_legs,
    parse_env_file,
    refuse_stale_workdir,
    render_config,
    subprocess_outcome,
    validate_loopback_url,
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
            "member_filings": [
                {"package": p, "filing": {"tree": f"tree-{p}"}}
                for p in PKGS],
            "member_sr_ids": [
                {"package": p, "sr_id": "7"} for p in PKGS],
            "branch_project": "home:Admin:branches:consumer-1.1",
            "batch_stamp": "stamp",
            "verdict": {"kind": "GO", "tree": "stamp"},
            "pending_filing": {"source_packages": PKGS},
            "testing": True,
            "testing_approved_stamp": "stamp",
            "sr_id": "7",
            "spawn_record": {"run_id": "run-1", "finished": True},
            "daily_sr_cap": {"filed_today": 1},
            "observer_reservation": {
                "scaled_input_tokens": 1300,
                "charged_members": PKGS,
            },
        }],
        "open": [],
    }


class Evidence(unittest.TestCase):
    def test_full_record_proves_every_leg(self):
        legs = evidence_from_status(full_status(), PKGS, cap_before=0)
        self.assertTrue(
            all(v["state"] == "proven" for v in legs.values()), legs)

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
        self.assertIn("no agent section",
                      worker_grader_label(render_config(PKGS)))
        self.assertIn("agent section present",
                      worker_grader_label("agent:\n  model: x\n"))
