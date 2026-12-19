"""An offline stand-in for Client: canned responses keyed by API path."""

from __future__ import annotations

import base64


class FakeClient:
    def __init__(self, responses: dict[str, tuple[int, object]]) -> None:
        self.responses = responses
        self.calls: list[str] = []

    def get(self, path: str) -> tuple[int, object]:
        self.calls.append(path)
        return self.responses.get(path, (404, {"message": "Not Found"}))

    def get_json(self, path: str) -> object:
        status, data = self.get(path)
        assert status == 200, path
        return data

    def paginate(self, path: str, key: str | None = None) -> list:
        status, data = self.get(path)
        assert status == 200, path
        return data  # type: ignore[return-value]


def b64(text: str) -> dict:
    return {"encoding": "base64", "content": base64.b64encode(text.encode()).decode()}


def repo_summary(name: str, **extra: object) -> dict:
    summary = {
        "name": name,
        "full_name": f"octo/{name}",
        "default_branch": "main",
        "visibility": "public",
        "private": False,
        "archived": False,
        "fork": False,
        "language": "Python",
    }
    summary.update(extra)
    return summary


def hardened_repo(name: str = "good") -> tuple[dict, dict[str, tuple[int, object]]]:
    """A repository that passes every control."""
    base = f"/repos/octo/{name}"
    workflow = (
        "on: push\n"
        "permissions: {}\n"
        "jobs:\n"
        "  test:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1\n"
        "      - uses: ./.github/actions/local\n"
        "      - uses: docker://ghcr.io/example/tool:v1@sha256:" + "a" * 64 + "\n"
    )
    details = {
        **repo_summary(name),
        "description": "A well kept repository",
        "topics": ["security"],
        "has_wiki": False,
        "delete_branch_on_merge": True,
        "license": {"spdx_id": "MIT"},
        "security_and_analysis": {
            "secret_scanning": {"status": "enabled"},
            "secret_scanning_push_protection": {"status": "enabled"},
        },
    }
    responses: dict[str, tuple[int, object]] = {
        base: (200, details),
        f"{base}/git/trees/main?recursive=1": (
            200,
            {
                "tree": [
                    {"path": ".github/workflows/ci.yml", "type": "blob"},
                    {"path": ".github/dependabot.yml", "type": "blob"},
                    {"path": "SECURITY.md", "type": "blob"},
                    {"path": "pyproject.toml", "type": "blob"},
                ]
            },
        ),
        f"{base}/contents/.github/workflows/ci.yml?ref=main": (200, b64(workflow)),
        f"{base}/vulnerability-alerts": (204, None),
        f"{base}/rules/branches/main": (200, [{"type": "deletion"}, {"type": "non_fast_forward"}]),
        f"{base}/actions/permissions/workflow": (
            200,
            {"default_workflow_permissions": "read", "can_approve_pull_request_reviews": False},
        ),
        f"{base}/actions/runs?per_page=100": (
            200,
            {
                "workflow_runs": [
                    {
                        "path": ".github/workflows/ci.yml",
                        "name": "CI",
                        "conclusion": "success",
                        "created_at": "2026-12-18T10:00:00Z",
                    },
                    {
                        "path": ".github/workflows/ci.yml",
                        "name": "CI",
                        "conclusion": "failure",
                        "created_at": "2026-12-17T10:00:00Z",
                    },
                ]
            },
        ),
        f"{base}/private-vulnerability-reporting": (200, {"enabled": True}),
        f"{base}/branches?per_page=100": (200, [{"name": "main"}, {"name": "feature/open"}]),
        f"{base}/pulls?state=all&per_page=100": (
            200,
            [{"state": "open", "head": {"ref": "feature/open", "repo": {"full_name": f"octo/{name}"}}}],
        ),
        f"{base}/hooks": (200, [{"id": 1, "active": True, "last_response": {"code": 200}}]),
        f"{base}/code-scanning/default-setup": (200, {"state": "configured", "languages": ["python"]}),
    }
    return repo_summary(name), responses


def neglected_repo(name: str = "bad") -> tuple[dict, dict[str, tuple[int, object]]]:
    """A repository that fails most controls, modelled on a real audit."""
    base = f"/repos/octo/{name}"
    workflow = (
        "on: [push]\n"
        "jobs:\n"
        "  build:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - uses: actions/checkout@v4\n"
        "      - uses: actions/setup-python@v5\n"
        "      - uses: 'actions/checkout@v4'\n"
        "      - name: run\n"
        "        uses: docker://ghcr.io/example/tool:v1\n"
    )
    details = {
        **repo_summary(name),
        "description": "",
        "topics": [],
        "has_wiki": True,
        "delete_branch_on_merge": False,
        "license": None,
        "security_and_analysis": {
            "secret_scanning": {"status": "enabled"},
            "secret_scanning_push_protection": {"status": "disabled"},
        },
    }
    responses: dict[str, tuple[int, object]] = {
        base: (200, details),
        f"{base}/git/trees/main?recursive=1": (
            200,
            {"tree": [{"path": ".github/workflows/build.yml", "type": "blob"}, {"path": "app.py", "type": "blob"}]},
        ),
        f"{base}/contents/.github/workflows/build.yml?ref=main": (200, b64(workflow)),
        f"{base}/vulnerability-alerts": (404, {"message": "Vulnerability alerts are disabled."}),
        f"{base}/rules/branches/main": (200, []),
        f"{base}/branches/main/protection": (404, {"message": "Branch not protected"}),
        f"{base}/actions/permissions/workflow": (
            200,
            {"default_workflow_permissions": "write", "can_approve_pull_request_reviews": True},
        ),
        f"{base}/actions/runs?per_page=100": (
            200,
            {
                "workflow_runs": [
                    {
                        "path": ".github/workflows/labeler.yml",
                        "name": "Labeler",
                        "conclusion": "startup_failure",
                        "created_at": "2026-12-17T10:00:00Z",
                    },
                    {
                        "path": ".github/workflows/old.yml",
                        "name": "Old",
                        "conclusion": "failure",
                        "created_at": "2025-01-01T10:00:00Z",
                    },
                ]
            },
        ),
        f"{base}/private-vulnerability-reporting": (200, {"enabled": False}),
        f"{base}/branches?per_page=100": (
            200,
            [{"name": "main"}, {"name": "renovate/a"}, {"name": "fix/b"}, {"name": "wip"}],
        ),
        f"{base}/pulls?state=all&per_page=100": (
            200,
            [
                {"state": "closed", "head": {"ref": "renovate/a", "repo": {"full_name": f"octo/{name}"}}},
                {"state": "closed", "head": {"ref": "fix/b", "repo": {"full_name": f"octo/{name}"}}},
                {"state": "closed", "head": {"ref": "wip", "repo": {"full_name": "someone/fork"}}},
            ],
        ),
        f"{base}/hooks": (
            200,
            [
                {
                    "id": 7,
                    "active": True,
                    "config": {"url": "https://internal.example.net/hook"},
                    "last_response": {"code": 404},
                }
            ],
        ),
        f"{base}/code-scanning/default-setup": (200, {"state": "not-configured"}),
        f"{base}/code-scanning/analyses?per_page=1": (404, {"message": "no analysis found"}),
    }
    return repo_summary(name), responses


def archived_repo(name: str = "old") -> tuple[dict, dict[str, tuple[int, object]]]:
    base = f"/repos/octo/{name}"
    details = {**repo_summary(name, archived=True), "license": {"spdx_id": "MIT"}}
    responses: dict[str, tuple[int, object]] = {
        base: (200, details),
        f"{base}/hooks": (200, [{"id": 9, "active": True, "last_response": {"code": 200}}]),
    }
    return repo_summary(name, archived=True), responses
