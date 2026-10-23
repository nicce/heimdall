"""CSV reporter."""

from __future__ import annotations

import csv
import io
import json
from typing import ClassVar

from heimdall.core.runner import ScanResult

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
        header = [*COLUMNS, *AUDIT_COLUMNS] if assessed else list(COLUMNS)
        if combined:
            header = ["record_type", *header, *RECORD_COLUMNS]
        writer.writerow(header)
        finding_width = len(COLUMNS) + (len(AUDIT_COLUMNS) if assessed else 0)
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
                ]
            )
            for run in result.assessment.providers:
                data = run.to_dict()
                provider_blank = [""] * finding_width
                provider_blank[COLUMNS.index("provider")] = run.provider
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
                    ]
                )
        for finding in result.findings:
            row = [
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
                row = ["finding", *row, *[""] * len(RECORD_COLUMNS)]
            writer.writerow(row)
        return buffer.getvalue()
