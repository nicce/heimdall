"""Markdown reporter."""

from __future__ import annotations

from typing import ClassVar

from secassess.core.runner import ScanResult


def _cell(value: str) -> str:
    return value.replace("|", "\\|").replace("\r\n", "<br>").replace("\n", "<br>")


class MarkdownReporter:
    name: ClassVar[str] = "markdown"
    file_extension: ClassVar[str] = "md"

    def render(self, result: ScanResult) -> str:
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
        lines += [
            "",
            "## Findings",
            "",
            "| Check | Status | Severity | Resource | Message | References | Remediation |",
            "|-------|--------|----------|----------|---------|------------|-------------|",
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
            ]
            lines.append("| " + " | ".join(row) + " |")
        return "\n".join(lines) + "\n"
