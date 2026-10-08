"""GitHub organisation checks."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

from secassess.core import Finding, ScanContext, Severity
from secassess.providers.github.checks.base import (
    GithubCheck,
    cis,
    field_check,
    github_guidance,
    scorecard,
)


def _org_field(  # noqa: PLR0913 - check metadata is intentionally explicit
    field: str,
    *,
    check_id: str,
    title: str,
    severity: Severity,
    references: tuple[Any, ...],
    remediation: str,
    secure: Any,
    message: str,
) -> type[GithubCheck]:
    def run(self: GithubCheck, context: ScanContext) -> Iterator[Finding]:
        def evaluate(env: Any) -> Finding:
            data = env.api.get_org(env.org)
            if field not in data:
                return self.skipped(
                    f"orgs/{env.org}", f"Required API field {field!r} is unavailable"
                )
            value = data[field]
            evidence = {field: value}
            passed = secure(value) if callable(secure) else value == secure
            return (
                self.passed(f"orgs/{env.org}", message, evidence)
                if passed
                else self.failed(f"orgs/{env.org}", f"{message} (actual={value!r})", evidence)
            )

        env = self.env(context)
        yield self.guarded(f"orgs/{env.org}", lambda: evaluate(env))

    return field_check(
        check_id=check_id,
        title=title,
        description=title,
        scope="org",
        severity=severity,
        references=references,
        remediation=remediation,
        runner=run,
    )


_org_field(
    "two_factor_requirement_enabled",
    check_id="github.org.two_factor_required",
    title="Organisation requires two-factor authentication",
    severity=Severity.CRITICAL,
    references=cis("1.3.5"),
    remediation="Require MFA for all organisation members and collaborators.",
    secure=True,
    message="Organisation-wide two-factor authentication is required",
)
_org_field(
    "default_repository_permission",
    check_id="github.org.base_permission_restricted",
    title="Organisation base repository permission is restricted",
    severity=Severity.HIGH,
    references=cis("1.3.8"),
    remediation="Set the organisation base repository permission to read or none.",
    secure=lambda value: value in {"read", "none"},
    message="Organisation base repository permission is restricted",
)
_org_field(
    "members_can_create_public_repositories",
    check_id="github.org.repo_creation_restricted",
    title="Members cannot create public repositories",
    severity=Severity.LOW,
    references=cis("1.2.2"),
    remediation="Restrict public repository creation to approved administrators.",
    secure=False,
    message="Public repository creation is restricted",
)
_org_field(
    "members_can_create_teams",
    check_id="github.org.team_creation_restricted",
    title="Members cannot create teams",
    severity=Severity.LOW,
    references=cis("1.3.2"),
    remediation="Restrict team creation to approved administrators.",
    secure=False,
    message="Team creation is restricted",
)


def _owner_count(self: GithubCheck, context: ScanContext) -> Iterator[Finding]:
    def evaluate(env: Any) -> Finding:
        owners = env.api.list_org_members(env.org)
        count = len(owners)
        evidence = {"owner_count": count}
        if 2 <= count <= 5:
            return self.passed(f"orgs/{env.org}", "Organisation has 2-5 owners", evidence)
        return self.warn(
            f"orgs/{env.org}", f"Organisation has {count} owners; review the count", evidence
        )

    env = self.env(context)
    yield self.guarded(f"orgs/{env.org}", lambda: evaluate(env))


field_check(
    check_id="github.org.owner_count",
    title="Organisation owner count is reviewed",
    description="Organisation owner access should be limited and resilient.",
    scope="org",
    severity=Severity.MEDIUM,
    references=cis("1.3.3"),
    remediation="Keep two to five named organisation owners.",
    runner=_owner_count,
)


def _actions(self: GithubCheck, context: ScanContext) -> Iterator[Finding]:
    def evaluate(env: Any) -> Finding:
        data = env.api.get_org_actions_permissions(env.org)
        value = data.get("allowed_actions")
        if value is None:
            return self.skipped(
                f"orgs/{env.org}", "Actions policy field is unavailable", {"allowed_actions": value}
            )
        evidence = {
            "allowed_actions": value,
            "sha_pinning_required": data.get("sha_pinning_required"),
        }
        return (
            self.passed(f"orgs/{env.org}", "Organisation Actions policy is restricted", evidence)
            if value != "all"
            else self.failed(
                f"orgs/{env.org}", "All Actions are allowed by organisation policy", evidence
            )
        )

    env = self.env(context)
    yield self.guarded(f"orgs/{env.org}", lambda: evaluate(env))


field_check(
    check_id="github.org.actions_allowed_actions_restricted",
    title="Organisation Actions policy is restricted",
    description="Only approved Actions and reusable workflows should run.",
    scope="org",
    severity=Severity.HIGH,
    references=(*cis("3.2.1"), *github_guidance()),
    remediation="Restrict Actions to selected or local actions.",
    runner=_actions,
)


def _actions_field(  # noqa: PLR0913 - check metadata is intentionally explicit
    field: str,
    *,
    check_id: str,
    title: str,
    severity: Severity,
    references: tuple[Any, ...],
    remediation: str,
    secure: Any,
) -> type[GithubCheck]:
    def run(self: GithubCheck, context: ScanContext) -> Iterator[Finding]:
        def evaluate(env: Any) -> Finding:
            data = (
                env.api.get_org_actions_permissions(env.org)
                if field == "sha_pinning_required"
                else env.api.get_org_actions_workflow_permissions(env.org)
            )
            if field not in data:
                return self.skipped(
                    f"orgs/{env.org}", f"Required API field {field!r} is unavailable"
                )
            value = data[field]
            evidence = {field: value}
            return (
                self.passed(f"orgs/{env.org}", title, evidence)
                if secure(value)
                else self.failed(f"orgs/{env.org}", title, evidence)
            )

        env = self.env(context)
        yield self.guarded(f"orgs/{env.org}", lambda: evaluate(env))

    return field_check(
        check_id=check_id,
        title=title,
        description=title,
        scope="org",
        severity=severity,
        references=references,
        remediation=remediation,
        runner=run,
    )


_actions_field(
    "sha_pinning_required",
    check_id="github.org.actions_sha_pinning_required",
    title="Organisation requires Actions to be pinned by SHA",
    severity=Severity.MEDIUM,
    references=(*cis("2.4.2"), *cis("3.1.7")),
    remediation="Require full-length commit SHA pinning for Actions.",
    secure=lambda value: value is True,
)
_actions_field(
    "default_workflow_permissions",
    check_id="github.org.actions_default_token_read_only",
    title="Organisation default Actions token is read-only",
    severity=Severity.HIGH,
    references=(*cis("2.3.5"), *scorecard("Token-Permissions")),
    remediation="Set the default GITHUB_TOKEN permission to read.",
    secure=lambda value: value == "read",
)
_actions_field(
    "can_approve_pull_request_reviews",
    check_id="github.org.actions_cannot_approve_prs",
    title="Actions cannot approve pull requests",
    severity=Severity.HIGH,
    references=(*cis("1.1.3"), *github_guidance()),
    remediation="Prevent workflows from approving pull requests.",
    secure=lambda value: value is False,
)
