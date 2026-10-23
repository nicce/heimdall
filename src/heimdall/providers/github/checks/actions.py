"""GitHub Actions workflow checks backed by external analyzers."""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import replace
from typing import Any

from heimdall.core import Finding, ScanContext, Severity
from heimdall.engines import ANALYZERS
from heimdall.providers.github.checks.base import GithubCheck, field_check, github_guidance
from heimdall.providers.github.errors import GithubApiError
from heimdall.providers.github.workflow import ToolResult, run_tool

# zizmor's own per-finding severity; "unknown" falls back to the check severity.
_TOOL_SEVERITY = {
    "informational": Severity.INFO,
    "low": Severity.LOW,
    "medium": Severity.MEDIUM,
    "high": Severity.HIGH,
}


def _run_analyzer(self: GithubCheck, context: ScanContext, tool: str) -> Iterator[Finding]:
    env = self.env(context)
    try:
        repositories = env.repositories()
    except GithubApiError as exc:
        yield self.error("github", f"Could not discover repositories: {exc}")
        return
    for repo in repositories:
        try:
            workflows = env.workflows(repo)
        except (GithubApiError, ValueError) as exc:
            yield self.error(repo.resource, f"Could not load workflows: {exc}")
            continue
        if not workflows:
            yield self.skipped(
                f"{repo.resource}/.github/workflows",
                "Repository has no YAML workflow files",
            )
            continue
        for workflow in workflows:
            result = run_tool(tool, workflow)
            yield from _findings(self, workflow.resource, result)


def _findings(check: GithubCheck, resource: str, result: ToolResult) -> Iterator[Finding]:
    evidence_base: dict[str, Any] = {"tool": result.tool, "version": result.version or "unknown"}
    if result.unavailable or result.skipped:
        yield check.skipped(
            resource, result.error or f"{result.tool} is unavailable", evidence_base
        )
        return
    if result.error:
        yield check.error(resource, result.error, evidence_base)
        return
    if not result.diagnostics:
        yield check.passed(resource, f"{result.tool} found no issues", evidence_base)
        return
    for diagnostic in result.diagnostics:
        evidence = {
            **evidence_base,
            "rule_id": diagnostic.rule_id,
            "level": diagnostic.level,
            "line": diagnostic.line,
            "column": diagnostic.column,
            "message": diagnostic.message,
            "confidence": diagnostic.confidence,
        }
        message = f"{result.tool} reported {diagnostic.rule_id}: {diagnostic.message}"
        if diagnostic.confidence == "low":
            finding = check.warn(resource, message, evidence)
        else:
            finding = check.failed(resource, message, evidence)
        severity = _TOOL_SEVERITY.get(diagnostic.level) if result.tool == "zizmor" else None
        yield replace(finding, severity=severity) if severity else finding


def _analyzer_check(tool: str, check_id: str, title: str, severity: Severity) -> None:
    field_check(
        check_id=check_id,
        title=title,
        description=title,
        scope="actions",
        severity=severity,
        references=github_guidance(),
        remediation=f"Review and remediate the {tool} finding.",
        runner=lambda self, context: _run_analyzer(self, context, tool),
        engine=ANALYZERS,
    )


_analyzer_check(
    "zizmor",
    "github.actions.zizmor",
    "GitHub Actions workflows pass zizmor security analysis",
    Severity.HIGH,
)
_analyzer_check(
    "actionlint",
    "github.actions.actionlint",
    "GitHub Actions workflows pass actionlint validation",
    Severity.MEDIUM,
)
