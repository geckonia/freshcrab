import importlib.util
import os
import unittest

_HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location(
    "home_obs_batch", os.path.join(_HERE, "harness.py"))
harness = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(harness)


def test_project_in_home_bound():
    assert harness.project_in_home("home:alice", "home:alice")
    assert harness.project_in_home(
        "home:alice", "home:alice:branches:proof-1.2")
    assert not harness.project_in_home(
        "home:alice", "home:alice2:branches:proof-1.2")
    assert not harness.project_in_home("home:alice", "devel:tools")
    assert not harness.project_in_home(
        "home:alice", "openSUSE:Factory")


def test_client_refuses_outside_home_before_subprocess():
    client = harness.GeectlClient("home:alice", {}, "geectl")
    try:
        client.run(["remote", "list-packages", "devel:tools"],
                   ["devel:tools"])
    except ValueError as exc:
        assert "outside" in str(exc)
    else:
        raise AssertionError("outside-home call was not refused")


def test_render_config_carries_bound_and_stub_grader():
    text = harness.render_config(
        harness.DEFAULT_PACKAGES, "alice",
        "home:alice:batch-proof-factory", "/tmp/run", "freshcrab")
    assert "home_project: home:alice\n" in text
    assert "factory_project: home:alice:batch-proof-factory\n" in text
    assert "testing: true\n" in text
    assert "container_image: localhost/freshcrab-batch-stub-grader" \
        in text
    assert "command: /usr/local/bin/opencode\n" in text


class _FakeClient:
    def __init__(self, doc):
        self.doc = doc

    def request_show(self, sr_id):
        return 200, self.doc, ""


def _batch():
    return {"sr_id": 42, "branch_project": "home:alice:branches:x",
            "devel_project": "home:alice:batch-proof-devel",
            "batch_stamp": "abc", "testing_approved_stamp": "abc"}


def test_verify_filed_sr_requires_exact_home_actions():
    packages = ["a", "b", "c"]
    doc = {"id": 42, "creator": "alice",
           "state": {"name": "new"}, "actions": [
        {"type": "submit",
         "source_project": "home:alice:branches:x",
         "source_package": p,
         "target_project": "home:alice:batch-proof-devel",
         "target_package": p} for p in packages]}
    leg = harness.verify_filed_sr(
        _FakeClient(doc), _batch(), packages, "home:alice")
    assert leg["state"] == "proven", leg
    doc["actions"][0]["target_project"] = "devel:tools"
    leg = harness.verify_filed_sr(
        _FakeClient(doc), _batch(), packages, "home:alice")
    assert leg["state"] == "NOT-PROVEN", leg


def test_cleanup_refuses_outside_bound():
    client = harness.GeectlClient("home:alice", {}, "geectl")
    record = harness.cleanup(
        client, "home:alice", ["devel:tools", "home:alice"], None,
        lambda name, detail: None)
    assert record["projects"]["devel:tools"].startswith("refused")
    assert record["projects"]["home:alice"].startswith("refused")


class HomeBatchHarness(unittest.TestCase):
    def test_bound(self):
        test_project_in_home_bound()
        test_client_refuses_outside_home_before_subprocess()
        test_cleanup_refuses_outside_bound()

    def test_config(self):
        test_render_config_carries_bound_and_stub_grader()

    def test_verify(self):
        test_verify_filed_sr_requires_exact_home_actions()

    def test_auth_stop(self):
        test_auth_failure_stops_without_retry()

    def test_cleanup_ownership(self):
        test_cleanup_refuses_foreign_branch_and_sr()


if __name__ == "__main__":
    unittest.main()


def test_auth_failure_stops_without_retry():
    calls = []

    class _Proc:
        returncode = 1
        stdout = "{\"error\": {\"code\": \"auth_failed\"}}"
        stderr = ""

    orig = harness.subprocess.run
    harness.subprocess.run = lambda *a, **k: (
        calls.append(a), _Proc())[1]
    try:
        client = harness.GeectlClient("home:alice", {}, "geectl")
        try:
            client.run(["remote", "list-packages", "home:alice"],
                       ["home:alice"], retries=2)
        except harness.AuthStop:
            pass
        else:
            raise AssertionError("auth failure did not stop")
    finally:
        harness.subprocess.run = orig
    assert len(calls) == 1, calls


class _CleanupClient:
    def __init__(self, packages, sr_doc=None):
        self.packages = packages
        self.sr_doc = sr_doc or {}
        self.deleted = []
        self.revoked = []

    def get_meta(self, project):
        return 200, b"<project><title>foreign</title></project>"

    def json_call(self, args, projects=(), live=False, retries=2):
        return 200, {"packages": self.packages}, ""

    def request_show(self, sr_id):
        return 200, self.sr_doc, ""

    def request_revoke(self, sr_id):
        self.revoked.append(sr_id)
        return 0, "revoked"

    def delete_project(self, project):
        self.deleted.append(project)
        return 0, "deleted"


def test_cleanup_refuses_foreign_branch_and_sr():
    branch = "home:alice:branches:devel-tools-9.9"
    client = _CleanupClient(["other-pkg"], {"actions": [{
        "type": "submit",
        "source_project": "devel:tools",
        "source_package": "a",
        "target_project": "home:alice:x",
        "target_package": "a"}]})
    record = harness.cleanup(
        client, "home:alice", [branch], 42,
        lambda n, d: None, ["a", "b", "c"])
    assert client.deleted == [], record
    assert client.revoked == [], record
    assert "left untouched" in record["projects"][branch] or \
        "not the marker" in record["projects"][branch]
