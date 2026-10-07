"""CSV reporter."""

from __future__ import annotations

import csv
import io
from typing import ClassVar

from secassess.core.runner import ScanResult

COLUMNS = ("check_id", "status", "severity", "resource", "message", "references", "remediation")


class CsvReporter:
    name: ClassVar[str] = "csv"
    file_extension: ClassVar[str] = "csv"

    def render(self, result: ScanResult) -> str:
        buffer = io.StringIO()
        writer = csv.writer(buffer, lineterminator="\n")
        writer.writerow(COLUMNS)
        for finding in result.findings:
            writer.writerow(
                (
                    finding.check_id,
                    finding.status.value,
                    finding.severity.value,
                    finding.resource,
                    finding.message,
                    "; ".join(str(ref) for ref in finding.references),
                    finding.remediation,
                )
            )
        return buffer.getvalue()
