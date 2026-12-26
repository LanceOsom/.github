"""Local, read-only preflight and provisioning plan for public releases."""
import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from urllib.parse import quote

OWNER = "LanceOsom"
ACTIONS_APP = 15368
API_VERSION = "2026-03-10"
SHA = re.compile(r"[0-9a-f]{40}")
REPO = re.compile(r"LanceOsom/[A-Za-z0-9_.-]+")
SIGNER = re.compile(r"LanceOsom/[A-Za-z0-9_.-]+/\.github/workflows/[A-Za-z0-9_.-]+\.ya?ml")
LANGUAGES = {
    "actions", "c-cpp", "csharp", "go", "java-kotlin",
    "javascript-typescript", "python", "ruby", "rust", "swift",
}
LANGUAGE_ALIASES = {
    "javascript": "javascript-typescript", "typescript": "javascript-typescript",
    "java": "java-kotlin", "kotlin": "java-kotlin", "cpp": "c-cpp",
}
GATE_RULES = {"deletion", "non_fast_forward", "pull_request", "required_status_checks"}


class Blocked(RuntimeError):
    """Expected fail-closed release blocker."""


def require(condition, reason):
    if not condition:
        raise Blocked(reason)


def positive_id(value):
    return type(value) is int and value > 0


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


class GitHub:
    """Every API call is explicit GET. No token lookup, shell, or remote mutation."""

    def __init__(self):
        executable = shutil.which("gh")
        require(executable is not None, "GitHub CLI unavailable")
        self.executable = str(Path(executable).resolve())
        self.env = dict(os.environ, GH_HOST="github.com", GH_PROMPT_DISABLED="1",
                        GH_NO_UPDATE_NOTIFIER="1", GH_NO_EXTENSION_UPDATE_NOTIFIER="1")

    def run(self, args):
        try:
            return subprocess.run(
                [self.executable, *args], cwd=Path(__file__).resolve().parents[1],
                env=self.env, shell=False, capture_output=True, text=True,
                encoding="utf-8", errors="strict", timeout=60, check=False,
            )
        except (OSError, UnicodeError, subprocess.TimeoutExpired) as exc:
            raise Blocked("GitHub CLI unavailable or timed out") from exc

    def get(self, endpoint, allow_missing=False):
        response = self.run([
            "api", "--hostname", "github.com", "--method", "GET", "--include",
            "-H", "Accept: application/vnd.github+json",
            "-H", f"X-GitHub-Api-Version: {API_VERSION}", endpoint,
        ])
        header, separator, body = response.stdout.partition("\n\n")
        status = re.match(r"HTTP/\S+\s+(\d{3})(?:\s|$)", header)
        require(separator and status is not None, "GitHub response had no HTTP status")
        code = int(status.group(1))
        if allow_missing and code == 404:
            return None
        require(response.returncode == 0 and code in (200, 204),
                f"GitHub GET failed ({code}) at {endpoint.split('?')[0]}")
        if code == 204:
            return True
        return json.loads(body)

    def pages(self, endpoint, key=None):
        # Explicit pagination: a full last page never silently drops results.
        result = []
        for page in range(1, 101):
            sep = "&" if "?" in endpoint else "?"
            payload = self.get(f"{endpoint}{sep}per_page=100&page={page}")
            if key is not None:
                payload = payload[key]
            require(isinstance(payload, list), "Unexpected paginated response")
            result.extend(payload)
            if len(payload) < 100:
                return result
        raise Blocked("GitHub pagination limit reached; evidence incomplete")

    def attest(self, args, artifact):
        response = self.run([
            "attestation", "verify", str(artifact), "--hostname", "github.com",
            "--repo", args.repo, "--source-digest", args.sha,
            "--source-ref", f"refs/heads/{args.branch}", "--signer-workflow", args.signer,
            "--signer-digest", args.signer_sha, "--predicate-type",
            "https://slsa.dev/provenance/v1", "--deny-self-hosted-runners",
            "--digest-alg", "sha256", "--format", "json",
        ])
        require(response.returncode == 0, "Artifact provenance verification failed")
        evidence = json.loads(response.stdout)
        require(isinstance(evidence, list) and len(evidence) > 0
                and all(x.get("verificationResult") and x.get("attestation") for x in evidence),
                "Attestation verifier returned no verified evidence")
        return len(evidence)


def identity(api, args):
    prefix = f"repos/{args.repo}"
    repo = api.get(prefix)
    require(repo.get("full_name") == args.repo and positive_id(repo.get("id"))
            and repo.get("id") == args.repo_id
            and repo.get("owner", {}).get("login") == OWNER
            and repo.get("owner", {}).get("type") == "User",
            "Repository identity changed")
    require(repo.get("visibility") == "public" and repo.get("private") is False
            and repo.get("archived") is False and repo.get("fork") is False,
            "Repository is not an eligible public original")
    require(repo.get("default_branch") == args.branch and repo.get("permissions", {}).get("admin") is True,
            "Default branch or admin-read scope unavailable")
    branch = api.get(f"{prefix}/branches/{quote(args.branch, safe='')}")
    require(branch.get("name") == args.branch and branch.get("commit", {}).get("sha") == args.sha,
            "Approved source is not current default-branch HEAD")
    return prefix, repo, branch


def native_status(api, prefix, repo):
    settings = repo.get("security_and_analysis", {})
    require(isinstance(settings, dict), "Security settings were not returned")
    statuses = {}
    for feature in ("secret_scanning", "secret_scanning_push_protection"):
        raw = settings.get(feature, {}).get("status")
        require(raw in {"enabled", "disabled"}, f"{feature} unreadable")
        statuses[feature] = raw == "enabled"
    statuses["vulnerability-alerts"] = api.get(prefix + "/vulnerability-alerts", allow_missing=True) is True
    for feature in ("automated-security-fixes", "private-vulnerability-reporting", "immutable-releases"):
        raw = api.get(prefix + "/" + feature, allow_missing=True)
        if raw is None:
            require(feature != "private-vulnerability-reporting", "Private reporting unreadable")
            statuses[feature] = False
            continue
        require(type(raw.get("enabled")) is bool, f"{feature} unreadable")
        if feature == "automated-security-fixes":
            require(type(raw.get("paused")) is bool, "Dependabot pause status unreadable")
            statuses[feature] = raw["enabled"] and not raw["paused"]
        else:
            statuses[feature] = raw["enabled"]
    return statuses


def pull_request_gate(parameters):
    return (parameters.get("required_approving_review_count") == 0
            and parameters.get("require_code_owner_review") is False
            and parameters.get("require_last_push_approval") is False)


def actual_rules(api, prefix, repo, branch):
    name = quote(branch["name"], safe="")
    rules = api.pages(f"{prefix}/rules/branches/{name}")
    classic = api.get(f"{prefix}/branches/{name}/protection", allow_missing=True)
    # Existing protection must be read successfully or be provably absent. The
    # endpoint returns 404 for ruleset-only branches; effective rules prove that.
    require(branch.get("protected") is False or classic is not None or rules,
            "Branch reported protected but rule details unavailable")
    if not rules and classic is None:
        return set(), set()
    types, checks = set(), set()
    if classic is not None:
        pr = classic.get("required_pull_request_reviews") or {}
        require(pr.get("required_approving_review_count", 0) == 0
                and not pr.get("require_code_owner_reviews") and not pr.get("require_last_push_approval"),
                "Classic protection requires another human reviewer")
        if classic.get("enforce_admins", {}).get("enabled") is True:
            if classic.get("allow_deletions", {}).get("enabled") is False:
                types.add("deletion")
            if classic.get("allow_force_pushes", {}).get("enabled") is False:
                types.add("non_fast_forward")
            # Classic PR protection can be absent, even while CI is required.
            if pr and pr.get("required_approving_review_count") == 0:
                bypass = pr.get("bypass_pull_request_allowances", {})
                if not any(bypass.get(x, []) for x in ("users", "teams", "apps")):
                    types.add("pull_request")
            classic_checks = classic.get("required_status_checks") or {}
            for check in classic_checks.get("checks", []):
                require(check.get("app_id") == ACTIONS_APP, "Unpinned or non-Actions required check")
                checks.add(check["context"])
            require(not set(classic_checks.get("contexts", [])) - checks, "Unattributed classic check")
            if checks:
                types.add("required_status_checks")
    validated = set()
    for rule in rules:
        rule_id = rule.get("ruleset_id")
        require(positive_id(rule_id) and rule.get("ruleset_source_type") == "Repository"
                and rule.get("ruleset_source") == repo["full_name"],
                "Unexpected effective rule source")
        if rule_id not in validated:
            detail = api.get(f"{prefix}/rulesets/{rule_id}")
            require(positive_id(detail.get("id")) and detail.get("id") == rule_id
                    and detail.get("enforcement") == "active"
                    and detail.get("bypass_actors") == [], "Ruleset bypass or enforcement unreadable")
            validated.add(rule_id)
        rule_type = rule.get("type")
        parameters = rule.get("parameters", {})
        if rule_type == "pull_request":
            require(pull_request_gate(parameters), "Ruleset requires another human reviewer")
        if rule_type == "required_status_checks":
            for check in parameters["required_status_checks"]:
                require(check.get("integration_id") == ACTIONS_APP, "Unpinned or non-Actions required check")
                checks.add(check["context"])
        types.add(rule_type)
    return types, checks


def green_checks(api, prefix, sha, expected):
    all_checks = api.pages(f"{prefix}/commits/{sha}/check-runs?filter=latest", "check_runs")
    evidence = {}
    for context in sorted(expected):
        matches = [x for x in all_checks if x.get("name") == context]
        require(len(matches) == 1, f"Missing or ambiguous check: {context}")
        check = matches[0]
        require(check.get("head_sha") == sha and check.get("status") == "completed"
                and check.get("conclusion") == "success" and positive_id(check.get("id"))
                and check.get("app", {}).get("id") == ACTIONS_APP
                and check.get("app", {}).get("slug") == "github-actions",
                f"Required check not green at exact SHA: {context}")
        evidence[context] = check["id"]
    return evidence


def workflow_witness(api, prefix, sha, checks, event, target_branch=None):
    """Bind actual app check-run IDs to successful jobs in the specified event."""
    runs = api.pages(f"{prefix}/actions/runs?event={event}&head_sha={sha}", "workflow_runs")
    proved = set()
    for run in runs:
        if (run.get("event") != event or run.get("head_sha") != sha
                or (event == "push" and run.get("head_branch") != target_branch)
                or run.get("status") != "completed" or run.get("conclusion") != "success"):
            continue
        run_id = run.get("id")
        require(positive_id(run_id), "Missing workflow run ID")
        jobs = api.pages(f"{prefix}/actions/runs/{run_id}/jobs?filter=latest", "jobs")
        for job in jobs:
            check_id = checks.get(job.get("name"))
            if (check_id and job.get("head_sha") == sha and positive_id(job.get("run_id"))
                    and job.get("run_id") == run_id
                    and job.get("status") == "completed" and job.get("conclusion") == "success"
                    and job.get("check_run_url") == f"https://api.github.com/{prefix}/check-runs/{check_id}"):
                proved.add(job["name"])
    require(proved == set(checks), f"Required CI jobs not proven on exact {event} workflow")


def codeql(api, prefix, args):
    setup = api.get(prefix + "/code-scanning/default-setup")
    require(setup.get("state") == "configured", "CodeQL default setup is not configured")
    require(setup.get("runner_type") in (None, "standard") and not setup.get("runner_label"),
            "CodeQL is configured for a nonstandard runner")
    configured = setup.get("languages")
    require(isinstance(configured, list) and len(configured) > 0
            and all(x in LANGUAGES for x in configured)
            and set(args.language) <= set(configured), "CodeQL language configuration incomplete")
    ref = f"refs/heads/{args.branch}"
    analyses = api.pages(f"{prefix}/code-scanning/analyses?tool_name=CodeQL&ref={quote(ref, safe='')}")
    evidence = {}
    for language in sorted(set(configured)):
        # The documented environment is a JSON-encoded string; the documented
        # category suffix is an alternative if the environment has no language.
        matches = []
        for item in analyses:
            if item.get("ref") != ref or item.get("tool", {}).get("name") != "CodeQL":
                continue
            environment = json.loads(item.get("environment", "{}"))
            raw_language = environment.get("language")
            category = re.search(r"/language:([a-z-]+)$", item.get("category", ""))
            label = raw_language or (category.group(1) if category else "")
            if raw_language and category:
                require(LANGUAGE_ALIASES.get(raw_language, raw_language)
                        == LANGUAGE_ALIASES.get(category.group(1), category.group(1)),
                        "CodeQL language evidence disagrees")
            if LANGUAGE_ALIASES.get(label, label) == language:
                matches.append(item)
        require(matches, f"No CodeQL analysis for {language}")
        # API order is most recent first; reject stale, failed or degraded
        # latest analysis instead of choosing an older passing scan.
        latest = matches[0]
        require(latest.get("commit_sha") == args.sha and latest.get("error") == ""
                and latest.get("warning") == "" and positive_id(latest.get("id"))
                and positive_id(latest.get("rules_count")),
                f"CodeQL analysis missing, stale or degraded for {language}")
        require(type(latest.get("results_count")) is int and latest["results_count"] >= 0,
                f"CodeQL result count unavailable for {language}")
        evidence[language] = {"analysis_id": latest["id"], "results_count": latest["results_count"]}
    return evidence


def ruleset_body(args):
    return {
        "name": "Public release baseline", "target": "branch", "enforcement": "disabled",
        "bypass_actors": [],
        "conditions": {"ref_name": {"include": ["~DEFAULT_BRANCH"], "exclude": []}},
        "rules": [
            {"type": "deletion"}, {"type": "non_fast_forward"},
            {"type": "pull_request", "parameters": {
                "dismiss_stale_reviews_on_push": False, "require_code_owner_review": False,
                "require_last_push_approval": False, "required_approving_review_count": 0,
                "required_review_thread_resolution": False,
            }},
            {"type": "required_status_checks", "parameters": {
                "strict_required_status_checks_policy": False,
                "required_status_checks": [
                    {"context": name, "integration_id": ACTIONS_APP}
                    for name in sorted(set(args.required_check))
                ],
            }},
        ],
    }


def plan(api, args, prefix, repo, branch, native, types, checks):
    """Produce a declarative plan; no method except GET is callable."""
    operations, blockers = [], []
    missing = {name: {"status": "enabled"} for name in ("secret_scanning", "secret_scanning_push_protection")
               if not native[name]}
    if missing:
        operations.append({"method": "PATCH", "endpoint": prefix,
                           "body": {"security_and_analysis": missing}})
    for feature in ("vulnerability-alerts", "automated-security-fixes",
                    "private-vulnerability-reporting", "immutable-releases"):
        if not native[feature]:
            operations.append({"method": "PUT", "endpoint": f"{prefix}/{feature}"})
    setup = api.get(prefix + "/code-scanning/default-setup")
    if setup.get("state") == "not-configured":
        # Default setup can disable existing advanced configuration. Never
        # authorize such a conversion based on the absence of scan results.
        blockers.append("Confirm no existing advanced CodeQL workflow before configuring default setup")
        operations.append({"method": "PATCH", "endpoint": prefix + "/code-scanning/default-setup",
                           "body": {"state": "configured", "runner_type": "standard",
                                    "query_suite": "default"}, "requires_check_first": True})
    elif setup.get("state") != "configured":
        blockers.append("CodeQL default setup status unknown")
    if not GATE_RULES <= types or not set(args.required_check) <= checks:
        if branch.get("protected") is not False or types or checks:
            blockers.append("Existing branch protection must be preserved and reconciled")
        elif not args.pr_witness:
            blockers.append("No successful pull-request CI witness supplied")
        else:
            pr = api.get(f"{prefix}/pulls/{args.pr_witness}")
            witness_sha = pr.get("head", {}).get("sha")
            require(isinstance(witness_sha, str) and SHA.fullmatch(witness_sha)
                    and pr.get("base", {}).get("ref") == args.branch,
                    "PR witness is not targeting the default branch")
            witness_checks = green_checks(api, prefix, witness_sha, set(args.required_check))
            workflow_witness(api, prefix, witness_sha, witness_checks, "pull_request")
            operations.append({"method": "POST", "endpoint": prefix + "/rulesets",
                               "body": ruleset_body(args),
                               "requires_check_first": True,
                               "note": "Inspect disabled rule and recheck current PR CI before activation"})
    # Narrow to selected repo and source; the controller must compare again
    # before approved execution, never execute a stale plan.
    return {"mode": "plan", "repository": repo["full_name"], "repository_id": repo["id"],
            "sha": args.sha, "operations": operations, "blockers": blockers,
            "ready_for_release": False}


def preflight(api, args):
    prefix, repo, branch = identity(api, args)
    statuses = native_status(api, prefix, repo)
    types, checks = actual_rules(api, prefix, repo, branch)
    if args.plan:
        return plan(api, args, prefix, repo, branch, statuses, types, checks)
    require(all(statuses.values()), "Native security settings not all enabled")
    require(GATE_RULES <= types and set(args.required_check) <= checks, "Required branch rules or CI checks missing")
    ci = green_checks(api, prefix, args.sha, checks)
    workflow_witness(api, prefix, args.sha, ci, "push", args.branch)
    scans = codeql(api, prefix, args)
    artifact = Path(args.artifact).resolve(strict=True)
    require(artifact.is_file() and digest(artifact) == args.artifact_sha256, "Candidate artifact digest differs")
    count = api.attest(args, artifact)
    require(digest(artifact) == args.artifact_sha256, "Artifact changed during verification")
    identity(api, args)
    return {"mode": "check", "repository": args.repo, "repository_id": args.repo_id,
            "sha": args.sha, "ready_for_release": True, "native": statuses, "checks": ci,
            "codeql": scans, "coverage_scope": "Exact-SHA per-language analysis; not per-file or Windows coverage",
            "artifact_sha256": args.artifact_sha256, "verified_attestations": count,
            "signer_workflow": args.signer, "signer_sha": args.signer_sha}


def parse_args(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="Read-only release gate (default)")
    mode.add_argument("--plan", action="store_true", help="Read-only provisioning plan, never applies")
    parser.add_argument("--repo", required=True)
    parser.add_argument("--repo-id", required=True, type=int)
    parser.add_argument("--branch", default="main")
    parser.add_argument("--sha", required=True)
    parser.add_argument("--required-check", action="append", required=True)
    parser.add_argument("--language", action="append", required=True, choices=sorted(LANGUAGES))
    parser.add_argument("--pr-witness", type=int)
    parser.add_argument("--artifact")
    parser.add_argument("--artifact-sha256")
    parser.add_argument("--signer")
    parser.add_argument("--signer-sha")
    args = parser.parse_args(argv)
    require(REPO.fullmatch(args.repo) and args.repo.split("/")[1] not in {".", ".."}
            and args.repo_id > 0 and SHA.fullmatch(args.sha), "Invalid repository identity or SHA")
    require(re.fullmatch(r"[A-Za-z0-9_.-]+", args.branch) and args.branch not in {".", ".."},
            "Invalid target branch")
    require(all(x and len(x) <= 150 and not any(ord(c) < 32 or ord(c) == 127 for c in x)
                for x in args.required_check), "Invalid check name")
    require(args.pr_witness is None or positive_id(args.pr_witness), "Invalid PR witness")
    if not args.plan:
        require(args.artifact and args.artifact_sha256 and re.fullmatch(r"[0-9a-f]{64}", args.artifact_sha256)
                and args.signer and SIGNER.fullmatch(args.signer)
                and args.signer.split("/")[1] not in {".", ".."}
                and args.signer_sha and SHA.fullmatch(args.signer_sha),
                "Exact artifact digest and pinned signer required")
    return args


def main(argv=None):
    try:
        args = parse_args(argv)
        sys.stdout.write(json.dumps(preflight(GitHub(), args), sort_keys=True) + "\n")
        return 2 if args.plan else 0
    except Blocked as exc:
        sys.stdout.write(json.dumps({"ready_for_release": False, "blocker": str(exc)}) + "\n")
    except (OSError, UnicodeError, ValueError, KeyError, TypeError, AttributeError):
        # Do not print raw API output, exception repr, or credential material.
        sys.stdout.write(json.dumps({"ready_for_release": False, "blocker": "Missing or malformed evidence"}) + "\n")
    return 1


if __name__ == "__main__":
    sys.exit(main())
