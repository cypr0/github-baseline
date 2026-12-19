"""The checks behind the baseline controls.

Each check takes a RepoContext and the control's params and returns a Result.
Checks only read: every call is a GET against the GitHub REST API.
"""

from __future__ import annotations

import base64
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from .client import Client

PASS = "pass"  # noqa: S105 (a result status, not a password)
FAIL = "fail"
NOT_APPLICABLE = "not-applicable"
ERROR = "error"
EXCEPTION = "exception"

RENOVATE_FILES = {
    "renovate.json",
    "renovate.json5",
    ".renovaterc",
    ".renovaterc.json",
    ".renovaterc.json5",
    ".github/renovate.json",
    ".github/renovate.json5",
    ".gitlab/renovate.json",
    ".gitlab/renovate.json5",
}
DEPENDABOT_FILES = {".github/dependabot.yml", ".github/dependabot.yaml"}
MANIFESTS = {
    "package.json",
    "requirements.txt",
    "pyproject.toml",
    "pipfile",
    "go.mod",
    "cargo.toml",
    "gemfile",
    "composer.json",
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
    "dockerfile",
    "chart.yaml",
    "mise.toml",
    ".mise.toml",
    ".tool-versions",
}
CODEQL_LANGUAGES = {
    "C",
    "C#",
    "C++",
    "Go",
    "Java",
    "JavaScript",
    "Kotlin",
    "Python",
    "Ruby",
    "Rust",
    "Swift",
    "TypeScript",
}
FAILED_CONCLUSIONS = {"failure", "startup_failure", "timed_out"}
_USES = re.compile(r"^\s*(?:-\s*)?uses:\s*[\"']?([^\s\"'#]+)", re.MULTILINE)
_SHA = re.compile(r"^[0-9a-f]{40}$")


@dataclass
class Result:
    status: str
    detail: str
    evidence: list[str] = field(default_factory=list)


class RepoContext:
    """One repository plus cached API reads."""

    def __init__(self, client: Client, repo: dict, owner: str) -> None:
        self.client = client
        self.summary = repo
        self.full_name: str = repo["full_name"]
        self.owner = owner
        self._cache: dict[str, tuple[int, object]] = {}
        self.reads: list[str] = []

    # -- raw access -----------------------------------------------------

    def get(self, path: str) -> tuple[int, object]:
        url = f"/repos/{self.full_name}{path}"
        if url not in self._cache:
            self._cache[url] = self.client.get(url)
            self.reads.append(url)
        return self._cache[url]

    def paginate(self, path: str, key: str | None = None) -> list:
        url = f"/repos/{self.full_name}{path}"
        cache_key = "paginate:" + url
        if cache_key not in self._cache:
            self._cache[cache_key] = (200, self.client.paginate(url, key))
            self.reads.append(url)
        return self._cache[cache_key][1]  # type: ignore[return-value]

    # -- derived facts --------------------------------------------------

    @property
    def details(self) -> dict:
        status, data = self.get("")
        if status != 200 or not isinstance(data, dict):
            return self.summary
        return data

    @property
    def archived(self) -> bool:
        return bool(self.summary.get("archived"))

    @property
    def public(self) -> bool:
        return self.summary.get("visibility", "public") == "public" and not self.summary.get("private")

    @property
    def default_branch(self) -> str:
        return self.summary.get("default_branch") or "main"

    @property
    def is_profile(self) -> bool:
        return self.summary.get("name", "").lower() == self.owner.lower()

    def files(self) -> list[str]:
        """Paths of all files on the default branch (empty for an empty repository)."""
        status, data = self.get(f"/git/trees/{self.default_branch}?recursive=1")
        if status != 200 or not isinstance(data, dict):
            return []
        return [item["path"] for item in data.get("tree", []) if item.get("type") == "blob"]

    def workflow_files(self) -> list[str]:
        return [
            p
            for p in self.files()
            if (p.startswith(".github/workflows/") and p.endswith((".yml", ".yaml")))
            or re.match(r"^\.github/actions/.+/action\.ya?ml$", p)
        ]

    def read_file(self, path: str) -> str:
        status, data = self.get(f"/contents/{path}?ref={self.default_branch}")
        if status != 200 or not isinstance(data, dict) or data.get("encoding") != "base64":
            return ""
        return base64.b64decode(data.get("content", "")).decode(errors="replace")

    def has_dependencies(self) -> bool:
        if self.workflow_files():
            return True
        return any(p.rsplit("/", 1)[-1].lower() in MANIFESTS for p in self.files())

    def codeql_supported(self) -> bool:
        return bool(self.workflow_files()) or self.summary.get("language") in CODEQL_LANGUAGES


# -- applicability ---------------------------------------------------------

CONDITIONS: dict[str, Callable[[RepoContext], bool]] = {
    "active": lambda c: not c.archived,
    "archived": lambda c: c.archived,
    "public": lambda c: c.public,
    "not-profile": lambda c: not c.is_profile,
    "has-workflows": lambda c: bool(c.workflow_files()),
    "has-dependencies": lambda c: c.has_dependencies(),
    "codeql-supported": lambda c: c.codeql_supported(),
}


def applies(ctx: RepoContext, conditions: list[str]) -> bool:
    for name in conditions:
        if name not in CONDITIONS:
            raise ValueError(f"unknown applies_to condition: {name}")
        if not CONDITIONS[name](ctx):
            return False
    return True


# -- checks ----------------------------------------------------------------

CHECKS: dict[str, Callable[[RepoContext, dict], Result]] = {}


def check(name: str):
    def register(func: Callable[[RepoContext, dict], Result]):
        CHECKS[name] = func
        return func

    return register


def _security_feature(ctx: RepoContext, feature: str) -> Result:
    analysis = ctx.details.get("security_and_analysis")
    if analysis is None:
        return Result(ERROR, "security_and_analysis is not visible: the token needs Administration (read).")
    status = (analysis.get(feature) or {}).get("status", "disabled")
    return Result(PASS if status == "enabled" else FAIL, f"{feature}: {status}", [f"GET /repos/{ctx.full_name}"])


@check("secret_scanning")
def secret_scanning(ctx: RepoContext, params: dict) -> Result:
    return _security_feature(ctx, "secret_scanning")


@check("push_protection")
def push_protection(ctx: RepoContext, params: dict) -> Result:
    return _security_feature(ctx, "secret_scanning_push_protection")


@check("dependabot_alerts")
def dependabot_alerts(ctx: RepoContext, params: dict) -> Result:
    status, _ = ctx.get("/vulnerability-alerts")
    evidence = [f"GET /repos/{ctx.full_name}/vulnerability-alerts"]
    if status == 204:
        return Result(PASS, "Dependabot alerts are enabled.", evidence)
    if status == 404:
        return Result(FAIL, "Dependabot alerts are disabled.", evidence)
    return Result(ERROR, f"Unexpected status {status}.", evidence)


@check("dependency_updates")
def dependency_updates(ctx: RepoContext, params: dict) -> Result:
    files = set(ctx.files())
    found = sorted(files & (RENOVATE_FILES | DEPENDABOT_FILES))
    evidence = [f"GET /repos/{ctx.full_name}/git/trees/{ctx.default_branch}"]
    if found:
        return Result(PASS, "Update configuration: " + ", ".join(found), evidence)
    return Result(FAIL, "No Renovate or Dependabot configuration found.", evidence)


def unpinned_uses(text: str) -> list[str]:
    """Return `uses:` references that are not pinned to a commit SHA or image digest."""
    bad: list[str] = []
    for ref in dict.fromkeys(_USES.findall(text)):
        if ref.startswith("./"):
            continue
        if ref.startswith("docker://"):
            if "@sha256:" not in ref:
                bad.append(ref)
            continue
        _, _, version = ref.partition("@")
        if not _SHA.match(version):
            bad.append(ref)
    return bad


@check("actions_pinned")
def actions_pinned(ctx: RepoContext, params: dict) -> Result:
    problems = []
    evidence = []
    for path in ctx.workflow_files():
        evidence.append(f"GET /repos/{ctx.full_name}/contents/{path}")
        problems += [f"{path}: {ref}" for ref in unpinned_uses(ctx.read_file(path))]
    if problems:
        return Result(FAIL, f"{len(problems)} unpinned: " + "; ".join(problems[:5]), evidence)
    return Result(PASS, "All third-party actions are pinned to a commit SHA or digest.", evidence)


@check("default_branch_protected")
def default_branch_protected(ctx: RepoContext, params: dict) -> Result:
    required = set(params.get("required_rules", ["non_fast_forward", "deletion"]))
    branch = ctx.default_branch
    evidence = [f"GET /repos/{ctx.full_name}/rules/branches/{branch}"]
    status, rules = ctx.get(f"/rules/branches/{branch}")
    active = {r.get("type") for r in rules} if status == 200 and isinstance(rules, list) else set()
    if required <= active:
        return Result(PASS, "Ruleset rules in force: " + ", ".join(sorted(required)), evidence)
    evidence.append(f"GET /repos/{ctx.full_name}/branches/{branch}/protection")
    status, protection = ctx.get(f"/branches/{branch}/protection")
    if status == 200 and isinstance(protection, dict):
        force = (protection.get("allow_force_pushes") or {}).get("enabled", False)
        delete = (protection.get("allow_deletions") or {}).get("enabled", False)
        if not force and not delete:
            return Result(PASS, "Classic branch protection blocks force pushes and deletion.", evidence)
    missing = sorted(required - active)
    return Result(FAIL, f"'{branch}' lacks: " + ", ".join(missing), evidence)


def _workflow_permissions(ctx: RepoContext) -> tuple[int, dict]:
    status, data = ctx.get("/actions/permissions/workflow")
    return status, data if isinstance(data, dict) else {}


@check("token_read_only")
def token_read_only(ctx: RepoContext, params: dict) -> Result:
    status, data = _workflow_permissions(ctx)
    evidence = [f"GET /repos/{ctx.full_name}/actions/permissions/workflow"]
    if status != 200:
        return Result(ERROR, f"Unexpected status {status}.", evidence)
    value = data.get("default_workflow_permissions")
    return Result(PASS if value == "read" else FAIL, f"default_workflow_permissions: {value}", evidence)


@check("actions_cannot_approve")
def actions_cannot_approve(ctx: RepoContext, params: dict) -> Result:
    status, data = _workflow_permissions(ctx)
    evidence = [f"GET /repos/{ctx.full_name}/actions/permissions/workflow"]
    if status != 200:
        return Result(ERROR, f"Unexpected status {status}.", evidence)
    value = data.get("can_approve_pull_request_reviews")
    return Result(FAIL if value else PASS, f"can_approve_pull_request_reviews: {value}", evidence)


@check("ci_healthy")
def ci_healthy(ctx: RepoContext, params: dict) -> Result:
    max_age = timedelta(days=int(params.get("max_age_days", 90)))
    now = params.get("_now") or datetime.now(UTC)
    status, data = ctx.get("/actions/runs?per_page=100")
    evidence = [f"GET /repos/{ctx.full_name}/actions/runs"]
    if status != 200 or not isinstance(data, dict):
        return Result(ERROR, f"Unexpected status {status}.", evidence)
    latest: dict[str, dict] = {}
    for run in data.get("workflow_runs", []):
        key = run.get("path") or run.get("name")
        if key not in latest:
            latest[key] = run
    failing = []
    for run in latest.values():
        created = datetime.fromisoformat(run["created_at"].replace("Z", "+00:00"))
        if now - created > max_age:
            continue
        if run.get("conclusion") in FAILED_CONCLUSIONS:
            failing.append(f"{run.get('name')} ({run.get('conclusion')}, {run['created_at'][:10]})")
    if failing:
        return Result(FAIL, "Latest run failed: " + "; ".join(failing), evidence)
    return Result(PASS, f"{len(latest)} workflow(s) checked, none failing.", evidence)


@check("private_vuln_reporting")
def private_vuln_reporting(ctx: RepoContext, params: dict) -> Result:
    status, data = ctx.get("/private-vulnerability-reporting")
    evidence = [f"GET /repos/{ctx.full_name}/private-vulnerability-reporting"]
    if status != 200 or not isinstance(data, dict):
        return Result(ERROR, f"Unexpected status {status}.", evidence)
    enabled = bool(data.get("enabled"))
    return Result(PASS if enabled else FAIL, f"enabled: {enabled}", evidence)


@check("security_policy")
def security_policy(ctx: RepoContext, params: dict) -> Result:
    candidates = {"security.md", ".github/security.md", "docs/security.md"}
    found = [p for p in ctx.files() if p.lower() in candidates]
    evidence = [f"GET /repos/{ctx.full_name}/git/trees/{ctx.default_branch}"]
    if found:
        return Result(PASS, "Security policy: " + found[0], evidence)
    owner_policy, _ = ctx.client.get(f"/repos/{ctx.owner}/.github/contents/SECURITY.md")
    if owner_policy == 200:
        return Result(PASS, f"Account-wide policy in {ctx.owner}/.github.", evidence)
    return Result(FAIL, "No SECURITY.md found.", evidence)


@check("delete_branch_on_merge")
def delete_branch_on_merge(ctx: RepoContext, params: dict) -> Result:
    value = ctx.details.get("delete_branch_on_merge")
    if value is None:
        return Result(ERROR, "delete_branch_on_merge is not visible: the token needs Administration (read).")
    return Result(PASS if value else FAIL, f"delete_branch_on_merge: {value}", [f"GET /repos/{ctx.full_name}"])


@check("stale_branches")
def stale_branches(ctx: RepoContext, params: dict) -> Result:
    branches = [b["name"] for b in ctx.paginate("/branches?per_page=100")]
    pulls = ctx.paginate("/pulls?state=all&per_page=100")
    by_head: dict[str, list[str]] = {}
    for pr in pulls:
        head = pr.get("head") or {}
        if (head.get("repo") or {}).get("full_name") != ctx.full_name:
            continue
        by_head.setdefault(head.get("ref", ""), []).append(pr.get("state", ""))
    stale = [b for b in branches if b != ctx.default_branch and by_head.get(b) and "open" not in by_head[b]]
    evidence = [f"GET /repos/{ctx.full_name}/branches", f"GET /repos/{ctx.full_name}/pulls?state=all"]
    limit = int(params.get("max_stale", 0))
    if len(stale) > limit:
        sample = ", ".join(sorted(stale)[:5])
        return Result(FAIL, f"{len(stale)} stale branch(es), e.g. {sample}", evidence)
    return Result(PASS, f"{len(stale)} stale branch(es).", evidence)


@check("webhooks_healthy")
def webhooks_healthy(ctx: RepoContext, params: dict) -> Result:
    status, hooks = ctx.get("/hooks")
    evidence = [f"GET /repos/{ctx.full_name}/hooks"]
    if status != 200 or not isinstance(hooks, list):
        return Result(ERROR, f"Unexpected status {status}.", evidence)
    problems = []
    for hook in hooks:
        if not hook.get("active"):
            continue
        # Name the hook by id only: its URL can reveal internal hosts.
        name = f"hook {hook.get('id')}"
        if ctx.archived:
            problems.append(f"{name} is active on an archived repository")
            continue
        code = (hook.get("last_response") or {}).get("code")
        if code is not None and not 200 <= int(code) < 300:
            problems.append(f"{name} last answered {code}")
    if problems:
        return Result(FAIL, "; ".join(problems), evidence)
    return Result(PASS, f"{len(hooks)} webhook(s), none failing.", evidence)


@check("wiki_disabled")
def wiki_disabled(ctx: RepoContext, params: dict) -> Result:
    value = ctx.details.get("has_wiki")
    return Result(FAIL if value else PASS, f"has_wiki: {value}", [f"GET /repos/{ctx.full_name}"])


@check("license_present")
def license_present(ctx: RepoContext, params: dict) -> Result:
    lic = ctx.details.get("license") or {}
    spdx = lic.get("spdx_id")
    if spdx and spdx != "NOASSERTION":
        return Result(PASS, f"Licence: {spdx}", [f"GET /repos/{ctx.full_name}"])
    if spdx == "NOASSERTION":
        return Result(FAIL, "A LICENSE file exists but GitHub does not recognise it.", [f"GET /repos/{ctx.full_name}"])
    return Result(FAIL, "No licence.", [f"GET /repos/{ctx.full_name}"])


@check("description_and_topics")
def description_and_topics(ctx: RepoContext, params: dict) -> Result:
    missing = []
    if not (ctx.details.get("description") or "").strip():
        missing.append("description")
    if not ctx.details.get("topics"):
        missing.append("topics")
    if missing:
        return Result(FAIL, "Missing: " + ", ".join(missing), [f"GET /repos/{ctx.full_name}"])
    return Result(PASS, f"{len(ctx.details['topics'])} topic(s).", [f"GET /repos/{ctx.full_name}"])


@check("code_scanning")
def code_scanning(ctx: RepoContext, params: dict) -> Result:
    evidence = [f"GET /repos/{ctx.full_name}/code-scanning/default-setup"]
    status, data = ctx.get("/code-scanning/default-setup")
    if status == 200 and isinstance(data, dict) and data.get("state") == "configured":
        return Result(PASS, "CodeQL default setup: " + ", ".join(data.get("languages") or []), evidence)
    evidence.append(f"GET /repos/{ctx.full_name}/code-scanning/analyses")
    status, analyses = ctx.get("/code-scanning/analyses?per_page=1")
    if status == 200 and isinstance(analyses, list) and analyses:
        return Result(PASS, "Code scanning analyses are uploaded (advanced setup).", evidence)
    return Result(FAIL, "No code scanning configured.", evidence)
