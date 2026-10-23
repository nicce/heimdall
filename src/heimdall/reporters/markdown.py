"""Markdown reporter."""

from __future__ import annotations

import json
from typing import ClassVar

from heimdall.core.runner import Assessment, ScanResult


def _cell(value: str) -> str:
    return value.replace("|", "\\|").replace("\r\n", "<br>").replace("\n", "<br>")


def _assessment_lines(assessment: Assessment) -> list[str]:
    lines = [
        "",
        "## Assessment",
        "",
        f"- **Completeness**: {_cell(assessment.completeness)}",
        "",
        "| Provider | State | Requested scope | Resolved scope | Started | Finished "
        "| Checks | Counts | Reason |",
        "|----------|-------|-----------------|----------------|---------|----------"
        "|--------|--------|--------|",
    ]
    for run in assessment.providers:
        data = run.to_dict()
        cells = [
            run.provider,
            run.state,
            json.dumps(data["requested_scope"], sort_keys=True, default=str),
            json.dumps(data["resolved_scope"], sort_keys=True, default=str),
            str(data["started_at"] or ""),
            str(data["finished_at"] or ""),
            ", ".join(run.checks),
            ", ".join(f"{k}={v}" for k, v in sorted(run.counts.items())),
            run.reason,
        ]
        lines.append("| " + " | ".join(_cell(c) for c in cells) + " |")
    return lines


class MarkdownReporter:
    name: ClassVar[str] = "markdown"
    file_extension: ClassVar[str] = "md"

    def render(self, result: ScanResult) -> str:
        assessed = any(f.assessment is not None for f in result.findings)
        lines = [
            "# Security assessment report",
            "",
            f"- **Started**: {result.started_at.isoformat()}",
            f"- **Finished**: {result.finished_at.isoformat()}",
            f"- **Checks executed**: {len(result.checks)}",
            "",
            "## Summary",
            "",
            "| Status | Count |",
            "|--------|-------|",
        ]
        lines += [f"| {status.value} | {count} |" for status, count in result.summary().items()]
        header = "| Check | Status | Severity | Resource | Message | References | Remediation |"
        separator = "|-------|--------|----------|----------|---------|------------|-------------|"
        header += " Engine | Provider |"
        separator += "--------|----------|"
        if assessed:
            header += " Original status | Assessment source | Assessment reason |"
            separator += "-----------------|-------------------|-------------------|"
        if result.assessment is not None:
            lines += _assessment_lines(result.assessment)
        lines += [
            "",
            "## Findings",
            "",
            header,
            separator,
        ]
        for finding in result.findings:
            refs = ", ".join(str(ref) for ref in finding.references)
            row = [
                f"`{finding.check_id}`",
                finding.status.value,
                finding.severity.value,
                _cell(finding.resource),
                _cell(finding.message),
                _cell(refs),
                _cell(finding.remediation),
                _cell(finding.engine),
                _cell(finding.provider),
            ]
            if assessed:
                audit = finding.assessment
                row.extend(
                    [
                        audit.original_status.value if audit else finding.status.value,
                        _cell(audit.source) if audit else "",
                        _cell(audit.reason) if audit else "",
                    ]
                )
            lines.append("| " + " | ".join(row) + " |")
        return "\n".join(lines) + "\n"
