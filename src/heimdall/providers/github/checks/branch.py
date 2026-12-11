"""GitHub default-branch protection checks."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

from heimdall.core import Finding, ScanContext, Severity
from heimdall.providers.github.checks.base import GithubCheck, cis, field_check
from heimdall.providers.github.errors import NotFoundError


def _rules(env: Any, repo: Any) -> dict[str, Any]:
    try:
        classic = env.api.get_branch_protection(repo.owner, repo.name, repo.default_branch)
    except NotFoundError:
        classic = {}
    try:
        effective = env.api.get_branch_rules(repo.owner, repo.name, repo.default_branch)
    except NotFoundError:
        effective = []
    active = [
        rule
        for rule in effective
        if rule.get("type") != "deletion" and rule.get("enforcement") != "evaluate"
    ]
    return {"classic": classic, "rules": active}


def _value(data: dict[str, Any], name: str) -> Any:
    protection = data["classic"]
    reviews = protection.get("required_pull_request_reviews")
    if isinstance(reviews, dict):
        if name == "required_approving_review_count":
            return reviews.get("required_approving_review_count")
        if name in {"dismiss_stale_reviews", "require_code_owner_reviews"}:
            return reviews.get(name)
    if name in protection:
        value = protection[name]
        return value.get("enabled") if isinstance(value, dict) else value
    for rule in data["rules"]:
        if rule.get("type") == name:
            return rule.get("parameters", rule.get("value", True))
    return None


def _branch_check(  # noqa: PLR0913 - metadata fields are intentionally explicit
    field: str,
    *,
    check_id: str,
    title: str,
    severity: Severity,
    references: tuple[Any, ...],
    remediation: str,
    predicate: Any,
) -> type[GithubCheck]:
    def run(self: GithubCheck, context: ScanContext) -> Iterator[Finding]:
        def evaluate(env: Any, repo: Any) -> Finding:
            if not repo.default_branch:
                return self.skipped(repo.resource, "Repository has no default branch")
            data = _rules(env, repo)
            value = _value(data, field)
            evidence = {
                "branch": repo.default_branch,
                field: value,
                "protection_present": bool(data["classic"] or data["rules"]),
            }
            if value is None:
                return self.failed(repo.resource, f"{title} is not configured", evidence)
            return (
                self.passed(repo.resource, title, evidence)
                if predicate(value)
                else self.failed(repo.resource, f"{title} is not satisfied", evidence)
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


_branch_check(
    "strict",
    check_id="github.repo.branch_up_to_date_required",
    title="Branches must be up to date before merging",
    severity=Severity.LOW,
    references=cis("1.1.10"),
    remediation="Require branches to be up to date before merging.",
    predicate=lambda value: (
        value is True or (isinstance(value, dict) and value.get("strict") is True)
    ),
)
