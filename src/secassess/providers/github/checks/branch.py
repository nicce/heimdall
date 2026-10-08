"""GitHub default-branch protection checks."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

from secassess.core import Finding, ScanContext, Severity
from secassess.providers.github.checks.base import GithubCheck, cis, field_check, scorecard
from secassess.providers.github.errors import NotFoundError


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
    "required_pull_request_reviews",
    check_id="github.repo.default_branch_protected",
    title="Default branch is protected",
    severity=Severity.HIGH,
    references=(*cis("1.1.16"), *scorecard("Branch-Protection")),
    remediation="Protect the default branch with branch protection or an active ruleset.",
    predicate=bool,
)
_branch_check(
    "required_approving_review_count",
    check_id="github.repo.pr_approvals_required",
    title="Pull requests require two approvals",
    severity=Severity.HIGH,
    references=(*cis("1.1.3"), *scorecard("Code-Review")),
    remediation="Require at least two approving reviews before merging.",
    predicate=lambda value: (
        (value.get("required_approving_review_count", 0) if isinstance(value, dict) else value) >= 2
    ),
)
_branch_check(
    "dismiss_stale_reviews",
    check_id="github.repo.stale_reviews_dismissed",
    title="Stale reviews are dismissed",
    severity=Severity.MEDIUM,
    references=cis("1.1.4"),
    remediation="Dismiss approvals when new commits are pushed.",
    predicate=lambda value: (
        value is True or (isinstance(value, dict) and value.get("dismiss_stale_reviews") is True)
    ),
)
_branch_check(
    "required_status_checks",
    check_id="github.repo.status_checks_required",
    title="Required status checks are configured",
    severity=Severity.MEDIUM,
    references=cis("1.1.9"),
    remediation="Require relevant CI status checks before merging.",
    predicate=bool,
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
_branch_check(
    "required_conversation_resolution",
    check_id="github.repo.conversation_resolution_required",
    title="Conversations must be resolved",
    severity=Severity.LOW,
    references=cis("1.1.11"),
    remediation="Require all review conversations to be resolved before merging.",
    predicate=lambda value: (
        value is True or (isinstance(value, dict) and value.get("enabled") is True)
    ),
)
_branch_check(
    "required_signatures",
    check_id="github.repo.signed_commits_required",
    title="Signed commits are required",
    severity=Severity.LOW,
    references=cis("1.1.12"),
    remediation="Require signed commits on the default branch.",
    predicate=bool,
)
_branch_check(
    "required_linear_history",
    check_id="github.repo.linear_history_required",
    title="Linear history is required",
    severity=Severity.LOW,
    references=cis("1.1.13"),
    remediation="Require linear history on the default branch.",
    predicate=lambda value: (
        value is True or (isinstance(value, dict) and value.get("enabled") is True)
    ),
)
_branch_check(
    "enforce_admins",
    check_id="github.repo.branch_admins_not_exempt",
    title="Administrators cannot bypass branch protection",
    severity=Severity.HIGH,
    references=cis("1.1.14"),
    remediation="Enforce branch protection for administrators and restrict ruleset bypass actors.",
    predicate=lambda value: (
        value is True or (isinstance(value, dict) and value.get("enabled") is True)
    ),
)
_branch_check(
    "allow_force_pushes",
    check_id="github.repo.force_push_denied",
    title="Force pushes are denied",
    severity=Severity.HIGH,
    references=cis("1.1.16"),
    remediation="Deny force pushes on the default branch.",
    predicate=lambda value: (
        value is False or (isinstance(value, dict) and value.get("enabled") is False)
    ),
)
_branch_check(
    "allow_deletions",
    check_id="github.repo.branch_deletion_denied",
    title="Branch deletion is denied",
    severity=Severity.MEDIUM,
    references=cis("1.1.17"),
    remediation="Deny deletion of the default branch.",
    predicate=lambda value: (
        value is False or (isinstance(value, dict) and value.get("enabled") is False)
    ),
)
