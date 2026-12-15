"""Markdown reporter."""

from __future__ import annotations

import json
from html import escape
from typing import ClassVar

from heimdall.core.runner import Assessment, ScanResult
from heimdall.core.security_analysis import SecurityAnalysisResult, source_finding_ref


def _cell(value: str) -> str:
    return value.replace("|", "\\|").replace("\r\n", "<br>").replace("\n", "<br>")


def _analysis_text(value: str) -> str:
    escaped = value
    for character in "\\`*_{}[]()#+-.!~":
        escaped = escaped.replace(character, f"\\{character}")
    return _cell(escape(escaped).replace(":", "&#58;").replace("@", "&#64;"))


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


def _security_analysis_lines(analysis: SecurityAnalysisResult) -> list[str]:
    model = (
        f"{analysis.model_id or ''} ({analysis.model_version or ''})".strip()
        if analysis.model_id
        else "unavailable"
    )
    lines = [
        "",
        "## Cross-cutting security analysis",
        "",
        f"- **Status**: {_cell(analysis.status.value)}",
        f"- **Model**: {_analysis_text(model)}",
        f"- **Analyzer version**: {_cell(analysis.analyzer_version)}",
        f"- **Prompt version**: {_cell(analysis.prompt_version)}",
        f"- **ATT&CK version**: {_cell(analysis.attack_version)}",
    ]
    if analysis.reason:
        lines.append(f"- **Details**: {_cell(analysis.reason)}")
    lines.extend(
        ["", "AI-generated hypotheses are informational, unreviewed and may be inaccurate.", ""]
    )
    if analysis.coverage_notes:
        lines.extend(["### Coverage notes", ""])
        for note in analysis.coverage_notes:
            provider = f" ({_cell(note.provider)})" if note.provider else ""
            refs = (
                f" — source findings: {', '.join(f'`{_cell(ref)}`' for ref in note.source_refs)}"
                if note.source_refs
                else ""
            )
            lines.append(f"- **{_cell(note.category)}**{provider}: {_cell(note.description)}{refs}")
    if analysis.claims:
        lines.extend(["### Security condition hypotheses", ""])
        for claim in analysis.claims:
            technique = ""
            if claim.technique is not None:
                url = _cell(claim.technique.to_dict()["url"])
                technique = f" — [{_cell(claim.technique.technique_id)}]({url})"
            refs = ", ".join(f"`{_cell(ref)}`" for ref in claim.source_refs)
            lines.extend(
                [
                    f"- **{_cell(claim.id)} — {_analysis_text(claim.title)}** "
                    f"(hypothesis){technique}",
                    f"  - {_analysis_text(claim.summary)}",
                    f"  - Uncertainty: **{_cell(claim.uncertainty.value)}** — "
                    f"{_analysis_text(claim.rationale)}",
                    f"  - Source findings: {refs}",
                ]
            )
            if claim.assumption:
                lines.append(
                    f"  - Prerequisites and assumptions: {_analysis_text(claim.assumption)}"
                )
    if analysis.attack_chains:
        lines.extend(["", "### Potential attack-chain hypotheses", ""])
        for chain in analysis.attack_chains:
            lines.extend(
                [
                    f"- **{_cell(chain.id)} — {_analysis_text(chain.title)}** "
                    f"(hypothesis; {_cell(chain.uncertainty.value)})",
                    f"  - {_analysis_text(chain.rationale)}",
                ]
            )
            for index, step in enumerate(chain.steps, start=1):
                relation = (
                    f" ({_cell(step.relation_from_previous.value)})"
                    if step.relation_from_previous is not None
                    else ""
                )
                technique = ""
                if step.technique is not None:
                    url = _cell(step.technique.to_dict()["url"])
                    technique = f" — [{_cell(step.technique.technique_id)}]({url})"
                refs = ", ".join(f"`{_cell(ref)}`" for ref in step.source_refs)
                lines.append(
                    f"  {index}. {_analysis_text(step.description)}{technique}{relation} [{refs}]"
                )
                if step.assumption:
                    lines.append(f"     - Assumption: {_analysis_text(step.assumption)}")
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
        if result.security_analysis is not None:
            header += " Source ref |"
            separator += "------------|"
        if assessed:
            header += " Original status | Assessment source | Assessment reason |"
            separator += "-----------------|-------------------|-------------------|"
        if result.assessment is not None:
            lines += _assessment_lines(result.assessment)
        if result.security_analysis is not None:
            lines += _security_analysis_lines(result.security_analysis)
        lines += [
            "",
            "## Findings",
            "",
            header,
            separator,
        ]
        for index, finding in enumerate(result.findings, start=1):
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
            if result.security_analysis is not None:
                row.append(source_finding_ref(index))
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
