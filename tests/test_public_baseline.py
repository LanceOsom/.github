"""Offline tests for the public baseline: never invoke a real GitHub CLI."""
import copy
import hashlib
import importlib.util
import json
import tempfile
import unittest
from argparse import Namespace
from pathlib import Path
from subprocess import CompletedProcess
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location("public_baseline", Path(__file__).resolve().parents[1] / "scripts/public_baseline.py")
gate = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(gate)

REPO = "LanceOsom/fixture"
PREFIX = "repos/" + REPO
SHA = "a" * 40
PR_SHA = "b" * 40
SIGNER_SHA = "c" * 40
CHECK = "windows-locked"
APP = {"id": 15368, "slug": "github-actions"}


def check_run(sha, check_id):
    return {"id": check_id, "name": CHECK, "head_sha": sha,
            "app": APP, "status": "completed", "conclusion": "success"}


def job(sha, check_id, run_id):
    return {"name": CHECK, "head_sha": sha, "run_id": run_id,
            "status": "completed", "conclusion": "success",
            "check_run_url": f"https://api.github.com/{PREFIX}/check-runs/{check_id}"}


def run(sha, event, run_id):
    return {"id": run_id, "head_sha": sha, "event": event, "head_branch": "main",
            "status": "completed", "conclusion": "success"}


def analysis(language, analysis_id):
    return {
        "id": analysis_id, "ref": "refs/heads/main", "commit_sha": SHA,
        "tool": {"name": "CodeQL"}, "environment": json.dumps({"language": language}),
        "category": "workflow:analyze/language:" + language,
        "error": "", "warning": "", "rules_count": 20, "results_count": 0,
    }


class Fixture:
    def __init__(self, args):
        rule_types = gate.ruleset_body(args)["rules"]
        self.data = {
            PREFIX: {"full_name": REPO, "id": 123, "owner": {"login": gate.OWNER, "type": "User"},
                     "visibility": "public", "private": False, "archived": False, "fork": False,
                     "default_branch": "main", "permissions": {"admin": True},
                     "security_and_analysis": {
                         "secret_scanning": {"status": "enabled"},
                         "secret_scanning_push_protection": {"status": "enabled"},
                     }},
            PREFIX + "/branches/main": {"name": "main", "commit": {"sha": SHA}, "protected": True},
            PREFIX + "/branches/main/protection": None,
            PREFIX + "/rules/branches/main": [
                dict(rule, ruleset_id=42, ruleset_source_type="Repository", ruleset_source=REPO)
                for rule in rule_types
            ],
            PREFIX + "/rulesets/42": {"id": 42, "enforcement": "active", "bypass_actors": []},
            PREFIX + "/vulnerability-alerts": True,
            PREFIX + "/automated-security-fixes": {"enabled": True, "paused": False},
            PREFIX + "/private-vulnerability-reporting": {"enabled": True},
            PREFIX + "/immutable-releases": {"enabled": True},
            PREFIX + f"/commits/{SHA}/check-runs?filter=latest": [check_run(SHA, 81)],
            PREFIX + f"/actions/runs?event=push&head_sha={SHA}": [run(SHA, "push", 91)],
            PREFIX + "/actions/runs/91/jobs?filter=latest": [job(SHA, 81, 91)],
            PREFIX + f"/commits/{PR_SHA}/check-runs?filter=latest": [check_run(PR_SHA, 82)],
            PREFIX + f"/actions/runs?event=pull_request&head_sha={PR_SHA}": [run(PR_SHA, "pull_request", 92)],
            PREFIX + "/actions/runs/92/jobs?filter=latest": [job(PR_SHA, 82, 92)],
            PREFIX + "/pulls/12": {"base": {"ref": "main"}, "head": {"sha": PR_SHA}},
            PREFIX + "/code-scanning/default-setup": {"state": "configured", "languages": ["actions", "rust"]},
            PREFIX + "/code-scanning/analyses?tool_name=CodeQL&ref=refs%2Fheads%2Fmain": [
                analysis("rust", 71), analysis("actions", 72)
            ],
        }
        self.attested = False
        self.requests = []

    def get(self, endpoint, allow_missing=False):
        self.requests.append(endpoint)
        if endpoint not in self.data:
            raise AssertionError("Unexpected GET " + endpoint)
        result = self.data[endpoint]
        if result is None and not allow_missing:
            raise gate.Blocked("Not found")
        return copy.deepcopy(result)

    def pages(self, endpoint, key=None):
        return self.get(endpoint)

    def attest(self, args, artifact):
        if self.attested == "fail":
            raise gate.Blocked("Artifact provenance verification failed")
        self.attested = True
        return 1


class BaselineTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.artifact = Path(self.tmp.name) / "candidate.zip"
        self.artifact.write_bytes(b"synthetic test")
        self.args = Namespace(repo=REPO, repo_id=123, sha=SHA, branch="main",
                              required_check=[CHECK], language=["rust", "actions"],
                              plan=False, pr_witness=12, artifact=str(self.artifact),
                              artifact_sha256=hashlib.sha256(self.artifact.read_bytes()).hexdigest(),
                              signer="LanceOsom/.github/.github/workflows/windows-candidate-provenance.yml",
                              signer_sha=SIGNER_SHA)
        self.api = Fixture(self.args)

    def reject(self, text):
        with self.assertRaisesRegex(gate.Blocked, text):
            gate.preflight(self.api, self.args)

    def test_green_exact_source(self):
        receipt = gate.preflight(self.api, self.args)
        self.assertTrue(receipt["ready_for_release"])
        self.assertEqual(receipt["checks"], {CHECK: 81})
        self.assertEqual(receipt["codeql"]["rust"]["analysis_id"], 71)
        self.assertTrue(self.api.attested)

    def test_wrong_repo_id(self):
        self.api.data[PREFIX]["id"] = 124
        self.reject("identity changed")

    def test_private_repo_never_queries_settings(self):
        self.api.data[PREFIX]["private"] = True
        self.reject("eligible public")
        self.assertEqual(self.api.requests, [PREFIX])

    def test_source_moved(self):
        self.api.data[PREFIX + "/branches/main"]["commit"]["sha"] = PR_SHA
        self.reject("current default-branch")

    def test_native_settings_disabled(self):
        self.api.data[PREFIX + "/automated-security-fixes"]["paused"] = True
        self.reject("security settings")

    def test_bypass_actor(self):
        self.api.data[PREFIX + "/rulesets/42"]["bypass_actors"] = [{"actor_id": 2}]
        self.reject("bypass")

    def test_missing_rules(self):
        self.api.data[PREFIX + "/rules/branches/main"] = []
        self.api.data[PREFIX + "/branches/main"]["protected"] = False
        self.reject("branch rules")

    def test_human_review_lock(self):
        self.api.data[PREFIX + "/rules/branches/main"][2]["parameters"]["required_approving_review_count"] = 1
        self.reject("another human")

    def test_app_unpinned(self):
        self.api.data[PREFIX + "/rules/branches/main"][3]["parameters"]["required_status_checks"][0]["integration_id"] = -1
        self.reject("Unpinned")

    def test_wrong_check_app(self):
        self.api.data[PREFIX + f"/commits/{SHA}/check-runs?filter=latest"][0]["app"] = {"id": 4, "slug": "fake"}
        self.reject("not green")

    def test_check_skipped_and_pending(self):
        for conclusion, status in [("skipped", "completed"), (None, "in_progress")]:
            with self.subTest(conclusion=conclusion):
                entry = self.api.data[PREFIX + f"/commits/{SHA}/check-runs?filter=latest"][0]
                entry["conclusion"], entry["status"] = conclusion, status
                self.reject("not green")

    def test_duplicate_check_name(self):
        self.api.data[PREFIX + f"/commits/{SHA}/check-runs?filter=latest"].append(check_run(SHA, 84))
        self.reject("ambiguous")

    def test_check_not_from_push_run(self):
        self.api.data[PREFIX + "/actions/runs/91/jobs?filter=latest"][0]["check_run_url"] += "4"
        self.reject("exact push")


    def test_push_witness_rejects_wrong_branch(self):
        item = self.api.data[PREFIX + f"/actions/runs?event=push&head_sha={SHA}"][0]
        item["head_branch"] = "not-main"
        self.reject("exact push")

    def test_boolean_and_nonpositive_ids_rejected(self):
        checks = self.api.data[PREFIX + f"/commits/{SHA}/check-runs?filter=latest"]
        for value in (True, 0, -1, "81"):
            with self.subTest(check_id=value):
                checks[0]["id"] = value
                self.reject("not green")
        checks[0]["id"] = 81
        runs = self.api.data[PREFIX + f"/actions/runs?event=push&head_sha={SHA}"]
        for value in (True, 0, -1, "91"):
            with self.subTest(run_id=value):
                runs[0]["id"] = value
                self.reject("workflow run ID")
        runs[0]["id"] = 91
        rules = self.api.data[PREFIX + "/rules/branches/main"]
        for value in (True, 0, -1, "42"):
            with self.subTest(ruleset_id=value):
                rules[0]["ruleset_id"] = value
                self.reject("effective rule source")

    def test_codeql_boolean_counts_and_invalid_ids_rejected(self):
        record = self.api.data[PREFIX + "/code-scanning/analyses?tool_name=CodeQL&ref=refs%2Fheads%2Fmain"][0]
        for field, value in (("id", True), ("id", -1), ("rules_count", True), ("results_count", False)):
            with self.subTest(field=field, value=value):
                original = record[field]
                record[field] = value
                self.reject("CodeQL")
                record[field] = original

    def test_argument_path_and_control_char_validation(self):
        common = ["--repo", REPO, "--repo-id", "123", "--sha", SHA, "--language", "rust"]
        for extra in (["--plan", "--required-check", "a\rb"],
                      ["--plan", "--required-check", CHECK, "--pr-witness", "0"],
                      ["--plan", "--required-check", CHECK, "--pr-witness", "-1"],
                      ["--required-check", CHECK, "--artifact", "fixture.zip", "--artifact-sha256", "a"*64,
                       "--signer", "LanceOsom/../.github/workflows/a.yml", "--signer-sha", SIGNER_SHA]):
            with self.subTest(extra=extra), self.assertRaises(gate.Blocked):
                gate.parse_args(common + extra)

    def test_codeql_missing_language(self):
        self.api.data[PREFIX + "/code-scanning/default-setup"]["languages"] = ["rust"]
        self.reject("language configuration")

    def test_codeql_stale_or_degraded(self):
        items = self.api.data[PREFIX + "/code-scanning/analyses?tool_name=CodeQL&ref=refs%2Fheads%2Fmain"]
        for field, value in [("commit_sha", PR_SHA), ("warning", "incomplete"), ("error", "bad"), ("rules_count", 0)]:
            with self.subTest(field=field):
                original = items[0][field]
                items[0][field] = value
                self.reject("missing, stale or degraded")
                items[0][field] = original

    def test_codeql_language_mismatch(self):
        self.api.data[PREFIX + "/code-scanning/analyses?tool_name=CodeQL&ref=refs%2Fheads%2Fmain"][0]["category"] = "x/language:python"
        self.reject("disagrees")

    def test_artifact_digest_mismatch(self):
        self.artifact.write_bytes(b"modified")
        self.reject("digest differs")
        self.assertFalse(self.api.attested)

    def test_unverified_provenance(self):
        self.api.attested = "fail"
        self.reject("provenance verification failed")

    def test_plan_creates_disabled_rules_only_with_green_pr_witness(self):
        self.args.plan = True
        self.api.data[PREFIX + "/rules/branches/main"] = []
        self.api.data[PREFIX + "/branches/main"]["protected"] = False
        receipt = gate.preflight(self.api, self.args)
        self.assertFalse(receipt["ready_for_release"])
        self.assertEqual(len(receipt["operations"]), 1)
        operation = receipt["operations"][0]
        self.assertEqual(operation["method"], "POST")
        self.assertEqual(operation["body"]["enforcement"], "disabled")
        self.assertFalse(self.api.attested)

    def test_plan_never_replaces_existing_protection(self):
        self.args.plan = True
        self.api.data[PREFIX + "/rules/branches/main"].pop()
        receipt = gate.preflight(self.api, self.args)
        self.assertFalse(receipt["operations"])
        self.assertIn("Existing branch protection", receipt["blockers"][0])

    def test_plan_outputs_only_free_feature_actions(self):
        self.args.plan = True
        self.api.data[PREFIX]["security_and_analysis"]["secret_scanning"]["status"] = "disabled"
        self.api.data[PREFIX + "/automated-security-fixes"] = None
        self.api.data[PREFIX + "/code-scanning/default-setup"] = {"state": "not-configured"}
        receipt = gate.preflight(self.api, self.args)
        self.assertEqual(len(receipt["operations"]), 3)
        self.assertEqual(receipt["operations"][0]["body"], {
            "security_and_analysis": {"secret_scanning": {"status": "enabled"}}})
        self.assertTrue(receipt["operations"][-1]["requires_check_first"])
        self.assertFalse(receipt["ready_for_release"])


class CliTests(unittest.TestCase):
    def setUp(self):
        self.api = gate.GitHub.__new__(gate.GitHub)
        self.api.executable = "gh"
        self.api.env = {}

    def test_get_explicit_method_and_host(self):
        with patch.object(self.api, "run", return_value=CompletedProcess([], 0, "HTTP/2.0 200 OK\nX: y\n\n{}", "")) as fake:
            self.assertEqual(self.api.get("repos/test/repo"), {})
            args = fake.call_args.args[0]
            self.assertEqual(args[:6], ["api", "--hostname", "github.com", "--method", "GET", "--include"])

    def test_missing_and_unauthorized_different(self):
        for code, expected in [(404, None), (204, True)]:
            with self.subTest(code=code), patch.object(
                    self.api, "run", return_value=CompletedProcess([], int(code == 404), f"HTTP/2.0 {code}\n\n", "")):
                self.assertEqual(self.api.get("x", allow_missing=True), expected)
        with patch.object(self.api, "run", return_value=CompletedProcess([], 1, "HTTP/2.0 403\n\n", "")), self.assertRaisesRegex(gate.Blocked, "403"):
            self.api.get("x", allow_missing=True)

    def test_attestation_pins_source_and_signer(self):
        args = Namespace(repo=REPO, sha=SHA, branch="main", signer="LanceOsom/.github/.github/workflows/a.yml",
                         signer_sha=SIGNER_SHA)
        response = CompletedProcess([], 0, '[{"attestation":{"bundle":1},"verificationResult":{"statement":1}}]', "")
        with patch.object(self.api, "run", return_value=response) as fake:
            self.assertEqual(self.api.attest(args, Path("fixture.zip")), 1)
            command = fake.call_args.args[0]
            self.assertIn("--deny-self-hosted-runners", command)
            for option, value in (("--source-digest", SHA), ("--source-ref", "refs/heads/main"),
                                  ("--signer-digest", SIGNER_SHA), ("--signer-workflow", args.signer)):
                self.assertEqual(command[command.index(option) + 1], value)


if __name__ == "__main__":
    unittest.main()
