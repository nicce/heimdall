from __future__ import annotations

import base64
from typing import Any

import pytest

import heimdall.providers.github.checks  # noqa: F401
from heimdall.cli import main
from heimdall.core import ScanContext, Status, default_registry
from heimdall.providers.github.environment import GithubEnvironment
from heimdall.providers.github.errors import NotFoundError


class FakeGithubApi:
    def __init__(self) -> None:
        self.org_data: dict[str, Any] = {
            "two_factor_requirement_enabled": True,
            "default_repository_permission": "none",
            "members_can_create_public_repositories": False,
            "members_can_create_teams": False,
        }
        self.repo_data: dict[str, Any] = {
            "full_name": "acme/app",
            "default_branch": "main",
            "visibility": "private",
            "archived": False,
            "security_and_analysis": {
                "secret_scanning": {"status": "enabled"},
                "secret_scanning_push_protection": {"status": "enabled"},
            },
        }
        self.workflow_entries: list[dict[str, Any]] = []
        self.workflow_content = ""
        self.workflow_contents: dict[str, str] = {}
        self.code_scanning_state = "configured"

    def get_org(self, org: str) -> dict[str, Any]:
        return self.org_data

    def list_org_repos(self, org: str) -> list[dict[str, Any]]:
        return [self.repo_data]

    def get_repo(self, owner: str, repo: str) -> dict[str, Any]:
        return self.repo_data

    def list_org_members(self, org: str, role: str = "admin") -> list[dict[str, Any]]:
        return [{"login": "one"}, {"login": "two"}]

    def get_branch_protection(self, owner: str, repo: str, branch_name: str) -> dict[str, Any]:
        return {
            "required_pull_request_reviews": {"required_approving_review_count": 2},
            "required_status_checks": {"strict": True, "contexts": ["ci"]},
            "required_conversation_resolution": {"enabled": True},
            "required_linear_history": {"enabled": True},
            "enforce_admins": {"enabled": True},
            "allow_force_pushes": {"enabled": False},
            "allow_deletions": {"enabled": False},
            "required_signatures": {"enabled": True},
        }

    def get_branch_rules(self, owner: str, repo: str, branch_name: str) -> list[dict[str, Any]]:
        return []

    def list_rulesets(self, owner: str, repo: str) -> list[dict[str, Any]]:
        return []

    def get_content(
        self, owner: str, repo: str, path: str, ref: str | None = None
    ) -> dict[str, Any]:
        if path == ".github/CODEOWNERS":
            return {"name": "CODEOWNERS"}
        raise NotFoundError(path)

    def get_actions_permissions(self, owner: str, repo: str) -> dict[str, Any]:
        return {"allowed_actions": "selected"}

    def get_actions_workflow_permissions(self, owner: str, repo: str) -> dict[str, Any]:
        return {"default_workflow_permissions": "read"}

    def get_org_actions_permissions(self, org: str) -> dict[str, Any]:
        return {"allowed_actions": "selected", "sha_pinning_required": True}

    def get_org_actions_workflow_permissions(self, org: str) -> dict[str, Any]:
        return {"default_workflow_permissions": "read", "can_approve_pull_request_reviews": False}

    def get_org_members(self, org: str) -> list[dict[str, Any]]:
        return self.list_org_members(org)

    def list_repo_collaborators(
        self, owner: str, repo: str, permission: str = "admin"
    ) -> list[dict[str, Any]]:
        return [{"login": "one"}, {"login": "two"}]

    def get_code_scanning_default_setup(self, owner: str, repo: str) -> dict[str, Any]:
        return {"state": self.code_scanning_state}

    def get_vulnerability_alerts(self, owner: str, repo: str) -> bool:
        return True

    def get_community_profile(self, owner: str, repo: str) -> dict[str, Any]:
        return {}

    def list_workflow_files(
        self, owner: str, repo: str, ref: str | None = None
    ) -> list[dict[str, Any]]:
        return self.workflow_entries

    def get_workflow_file(
        self, owner: str, repo: str, path: str, ref: str | None = None
    ) -> dict[str, Any]:
        return {"content": self.workflow_contents.get(path, self.workflow_content)}


def test_github_registry_has_spec_0006_checks() -> None:
    """REQ-0006-16: register the organisation and repository check catalog."""
    ids = {
        check.metadata.id
        for check in default_registry.select(providers=["github"], engines=["native", "analyzers"])
    }
    assert len(ids) == 10
    assert "github.org.team_creation_restricted" in ids
    assert "github.repo.branch_up_to_date_required" in ids


def test_retired_github_checks_are_not_registered() -> None:
    """REQ-0019-02/03/06: retirement preserves unrelated checks and Prowler."""
    ids = {check.metadata.id for check in default_registry.select()}
    assert not ids.intersection(
        {
            "github.org.two_factor_required",
            "github.org.base_permission_restricted",
            "github.org.actions_default_token_read_only",
            "github.org.actions_cannot_approve_prs",
            "github.org.actions_sha_pinning_required",
            "github.repo.actions_default_token_read_only",
            "github.org.repo_creation_restricted",
            "github.repo.branch_admins_not_exempt",
            "github.repo.branch_deletion_denied",
            "github.repo.codeowners_present",
            "github.repo.conversation_resolution_required",
            "github.repo.default_branch_protected",
            "github.repo.dependabot_alerts_enabled",
            "github.repo.force_push_denied",
            "github.repo.inactive_not_archived",
            "github.repo.linear_history_required",
            "github.repo.pr_approvals_required",
            "github.repo.secret_scanning_enabled",
            "github.repo.security_policy_present",
            "github.repo.signed_commits_required",
            "github.repo.stale_reviews_dismissed",
            "github.repo.status_checks_required",
        }
    )
    assert {
        "github.org.team_creation_restricted",
        "github.actions.zizmor",
        "prowler.github.scan",
    } <= ids


def test_environment_filters_archived_and_forks() -> None:
    """REQ-0006-04: exclude archived repositories and forks by default."""
    api = FakeGithubApi()
    api.repo_data = {**api.repo_data, "archived": True, "fork": True}
    env = GithubEnvironment(api, org="acme")
    assert env.repositories() == []


def test_push_protection_passes_secure_fixture() -> None:
    """REQ-0006-11, REQ-0019-02: retain non-overlapping settings checks."""
    api = FakeGithubApi()
    check = default_registry.get("github.repo.push_protection_enabled")()
    findings = list(
        check.run(
            ScanContext(clients={"github": GithubEnvironment(api, repositories=["acme/app"])})
        )
    )
    assert findings[0].status is Status.PASS


def test_code_scanning_detects_advanced_codeql_workflow() -> None:
    """REQ-0007-10: CodeQL advanced setup counts as code scanning."""
    api = FakeGithubApi()
    api.workflow_entries = [{"path": ".github/workflows/codeql.yml", "type": "file"}]
    api.workflow_content = base64.b64encode(
        b"steps:\n  - uses: github/codeql-action/analyze@v3\n"
    ).decode()
    api.code_scanning_state = "not-configured"
    check = default_registry.get("github.repo.code_scanning_enabled")()
    findings = list(
        check.run(
            ScanContext(clients={"github": GithubEnvironment(api, repositories=["acme/app"])})
        )
    )
    assert findings[0].status is Status.PASS
    assert findings[0].evidence["workflow"] == ".github/workflows/codeql.yml"


def test_cli_uses_token_environment_and_inline_report(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """REQ-0006-02: load the token from the environment."""
    api = FakeGithubApi()
    monkeypatch.setenv("GITHUB_TOKEN", "test-token")
    code = main(
        [
            "scan",
            "github",
            "--org",
            "acme",
            "--check",
            "github.org.team_creation_restricted",
            "--inline",
        ],
        github_api_factory=lambda token: api,
    )
    assert code == 0
    assert "github.org.team_creation_restricted" in capsys.readouterr().out


def test_cli_requires_github_token(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """REQ-0006-02: reject a scan when no token is configured."""
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.delenv("GH_TOKEN", raising=False)
    assert main(["scan", "github", "--org", "acme"]) == 2
    assert "GITHUB_TOKEN" in capsys.readouterr().err
