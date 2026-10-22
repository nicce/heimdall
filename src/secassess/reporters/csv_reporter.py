"""CSV reporter."""

from __future__ import annotations

import csv
import io
from typing import ClassVar

from secassess.core.runner import ScanResult

COLUMNS = (
    "check_id",
    "status",
    "severity",
    "resource",
    "message",
    "references",
    "remediation",
    "engine",
)


class CsvReporter:
    name: ClassVar[str] = "csv"
    file_extension: ClassVar[str] = "csv"

    def render(self, result: ScanResult) -> str:
        buffer = io.StringIO()
        writer = csv.writer(buffer, lineterminator="\n")
        assessed = any(f.assessment is not None for f in result.findings)
        audit_columns = ("original_status", "assessment_source", "assessment_reason")
        writer.writerow((*COLUMNS, *audit_columns) if assessed else COLUMNS)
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
            writer.writerow(row)
        return buffer.getvalue()
