"""CSV reporter."""

from __future__ import annotations

import csv
import io
import json
from typing import ClassVar

from heimdall.core.runner import ScanResult
from heimdall.core.security_analysis import source_finding_ref

COLUMNS = (
    "check_id",
    "status",
    "severity",
    "resource",
    "message",
    "references",
    "remediation",
    "engine",
    "provider",
)
AUDIT_COLUMNS = ("original_status", "assessment_source", "assessment_reason")
# Present only in combined assessments, where each row has a record_type of
# assessment, provider or finding.
RECORD_COLUMNS = (
    "completeness",
    "state",
    "requested_scope",
    "resolved_scope",
    "started_at",
    "finished_at",
    "executed_checks",
    "counts",
    "reason",
)


def _json(value: object) -> str:
    return json.dumps(value, sort_keys=True, default=str)


class CsvReporter:
    name: ClassVar[str] = "csv"
    file_extension: ClassVar[str] = "csv"

    def render(self, result: ScanResult) -> str:
        buffer = io.StringIO()
        writer = csv.writer(buffer, lineterminator="\n")
        assessed = any(f.assessment is not None for f in result.findings)
        combined = result.assessment is not None
        has_analysis = result.security_analysis is not None
        finding_columns = (["source_ref"] if has_analysis else []) + list(COLUMNS)
        if assessed:
            finding_columns.extend(AUDIT_COLUMNS)
        record_columns = [*RECORD_COLUMNS] if combined else []
        analysis_columns = ["analysis_json"] if has_analysis else []
        header = [*finding_columns, *record_columns, *analysis_columns]
        if combined or has_analysis:
            header = ["record_type", *header]
        writer.writerow(header)
        finding_width = len(finding_columns)
        if result.assessment is not None:
            blank = [""] * finding_width
            writer.writerow(
                [
                    "assessment",
                    *blank,
                    result.assessment.completeness,
                    "",
                    "",
                    "",
                    result.started_at.isoformat(),
                    result.finished_at.isoformat(),
                    "; ".join(result.checks),
                    "",
                    "",
                    *[""] * len(analysis_columns),
                ]
            )
            for run in result.assessment.providers:
                data = run.to_dict()
                provider_blank = [""] * finding_width
                provider_blank[finding_columns.index("provider")] = run.provider
                writer.writerow(
                    [
                        "provider",
                        *provider_blank,
                        "",
                        run.state,
                        _json(data["requested_scope"]),
                        _json(data["resolved_scope"]),
                        data["started_at"] or "",
                        data["finished_at"] or "",
                        "; ".join(run.checks),
                        _json(dict(run.counts)),
                        run.reason,
                        *[""] * len(analysis_columns),
                    ]
                )
        if result.security_analysis is not None:
            analysis = result.security_analysis.to_dict()
            status_data = {
                key: value
                for key, value in analysis.items()
                if key not in {"claims", "attack_chains"}
            }
            blank = [""] * finding_width
            writer.writerow(
                [
                    "security_analysis",
                    *blank,
                    *[""] * len(record_columns),
                    _json(status_data),
                ]
            )
            for claim in result.security_analysis.claims:
                writer.writerow(
                    [
                        "security_claim",
                        *blank,
                        *[""] * len(record_columns),
                        _json(claim.to_dict()),
                    ]
                )
            for chain in result.security_analysis.attack_chains:
                writer.writerow(
                    [
                        "attack_chain",
                        *blank,
                        *[""] * len(record_columns),
                        _json(chain.to_dict()),
                    ]
                )
        for index, finding in enumerate(result.findings, start=1):
            row = [
                *([source_finding_ref(index)] if has_analysis else []),
                finding.check_id,
                finding.status.value,
                finding.severity.value,
                finding.resource,
                finding.message,
                "; ".join(str(ref) for ref in finding.references),
                finding.remediation,
                finding.engine,
                finding.provider,
            ]
            if assessed:
                audit = finding.assessment
                row.extend(
                    [
                        audit.original_status.value if audit else finding.status.value,
                        audit.source if audit else "",
                        audit.reason if audit else "",
                    ]
                )
            if combined:
                row = ["finding", *row, *[""] * len(record_columns), *[""] * len(analysis_columns)]
            elif has_analysis:
                row = ["finding", *row, *[""] * len(analysis_columns)]
            writer.writerow(row)
        return buffer.getvalue()
