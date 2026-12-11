"""GitHub repository security checks."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

from heimdall.core import Finding, ScanContext, Severity
from heimdall.providers.github.checks.base import (
    GithubCheck,
    cis,
    field_check,
    github_guidance,
    scorecard,
)
from heimdall.providers.github.errors import GithubApiError, NotFoundError


def _repo_field(  # noqa: PLR0913 - check metadata is intentionally explicit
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
        def evaluate(env: Any, repo: Any) -> Finding:
            value = repo.data.get(field)
            if field not in repo.data:
                return self.skipped(repo.resource, f"Required API field {field!r} is unavailable")
            passed = secure(value) if callable(secure) else value == secure
            evidence = {field: value}
            return (
                self.passed(repo.resource, message, evidence)
                if passed
                else self.failed(repo.resource, f"{message} (actual={value!r})", evidence)
            )

        yield from self.per_repo(context, evaluate)

    return field_check(
        check_id=check_id,
        title=title,
        description=title,
        scope="repo",
        severity=severity,
        references=references,
        remediation=remediation,
        runner=run,
    )


_repo_field(
    "visibility",
    check_id="github.repo.visibility_reviewed",
    title="Repository visibility is explicit",
    severity=Severity.MEDIUM,
    references=cis("1.2.6"),
    remediation="Review and approve repository visibility changes.",
    secure=lambda value: value in {"public", "private", "internal"},
    message="Repository visibility is known",
)


def _security(  # noqa: PLR0913 - check metadata is intentionally explicit
    name: str,
    *,
    check_id: str,
    title: str,
    severity: Severity,
    references: tuple[Any, ...],
    remediation: str,
) -> type[GithubCheck]:
    def run(self: GithubCheck, context: ScanContext) -> Iterator[Finding]:
        def evaluate(env: Any, repo: Any) -> Finding:
            data = env.api.get_repo(repo.owner, repo.name)
            settings = data.get("security_and_analysis")
            if not isinstance(settings, dict) or name not in settings:
                return self.skipped(repo.resource, f"Security setting {name!r} is unavailable")
            value = (
                settings[name].get("status") if isinstance(settings[name], dict) else settings[name]
            )
            evidence = {name: value}
            return (
                self.passed(repo.resource, f"{name} is enabled", evidence)
                if value == "enabled"
                else self.failed(repo.resource, f"{name} is not enabled", evidence)
            )

        yield from self.per_repo(context, evaluate)

    return field_check(
        check_id=check_id,
        title=title,
        description=title,
        scope="repo",
        severity=severity,
        references=references,
        remediation=remediation,
        runner=run,
    )


_security(
    "secret_scanning_push_protection",
    check_id="github.repo.push_protection_enabled",
    title="Secret scanning push protection is enabled",
    severity=Severity.HIGH,
    references=(*cis("1.5.1"), *github_guidance()),
    remediation="Enable secret scanning push protection.",
)


def _dependency_config(self: GithubCheck, context: ScanContext) -> Iterator[Finding]:
    def evaluate(env: Any, repo: Any) -> Finding:
        for path in (".github/dependabot.yml", "renovate.json", ".renovaterc"):
            try:
                env.api.get_content(repo.owner, repo.name, path, repo.default_branch or None)
                return self.passed(
                    repo.resource, "Dependency update configuration is present", {"path": path}
                )
            except NotFoundError:
                continue
        return self.failed(repo.resource, "No dependency update configuration was found")

    yield from self.per_repo(context, evaluate)


field_check(
    check_id="github.repo.dependency_updates_configured",
    title="Dependency update automation is configured",
    description="Repositories should receive automated dependency updates.",
    scope="repo",
    severity=Severity.LOW,
    references=(*cis("3.2.2"), *scorecard("Dependency-Update-Tool")),
    remediation="Add Dependabot or Renovate configuration.",
    runner=_dependency_config,
)


def _code_scanning(self: GithubCheck, context: ScanContext) -> Iterator[Finding]:
    def evaluate(env: Any, repo: Any) -> Finding:
        setup_error: GithubApiError | None = None
        try:
            default_setup = env.api.get_code_scanning_default_setup(repo.owner, repo.name)
            if default_setup.get("state") == "configured":
                return self.passed(repo.resource, "Code scanning default setup is configured")
        except GithubApiError as exc:
            setup_error = exc
        workflows = env.workflows(repo)
        codeql_workflow = next(
            (
                workflow.path
                for workflow in workflows
                if "github/codeql-action/" in workflow.content
            ),
            None,
        )
        if codeql_workflow:
            return self.passed(
                repo.resource,
                "CodeQL advanced setup workflow is present",
                {"workflow": codeql_workflow},
            )
        if setup_error is not None:
            raise setup_error
        return self.failed(repo.resource, "Code scanning is not configured")

    yield from self.per_repo(context, evaluate)


field_check(
    check_id="github.repo.code_scanning_enabled",
    title="Code scanning is enabled",
    description="Code scanning default or advanced setup should be configured.",
    scope="repo",
    severity=Severity.MEDIUM,
    references=cis("1.5.4"),
    remediation="Enable code scanning default setup or an equivalent approved configuration.",
    runner=_code_scanning,
)
