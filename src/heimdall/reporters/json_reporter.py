"""JSON reporter."""

from __future__ import annotations

import json
from typing import Any, ClassVar

from heimdall.core.runner import ScanResult
from heimdall.core.security_analysis import source_finding_ref


def result_to_dict(result: ScanResult) -> dict[str, Any]:
    data: dict[str, Any] = {
        "started_at": result.started_at.isoformat(),
        "finished_at": result.finished_at.isoformat(),
        "checks": list(result.checks),
        "summary": {status.value: count for status, count in result.summary().items()},
        "findings": [
            {
                **finding.to_dict(),
                **(
                    {"source_ref": source_finding_ref(index)}
                    if result.security_analysis is not None
                    else {}
                ),
            }
            for index, finding in enumerate(result.findings, start=1)
        ],
    }
    if result.assessment is not None:
        data["assessment"] = result.assessment.to_dict()
    if result.security_analysis is not None:
        data["security_analysis"] = result.security_analysis.to_dict()
    return data


class JsonReporter:
    name: ClassVar[str] = "json"
    file_extension: ClassVar[str] = "json"

    def render(self, result: ScanResult) -> str:
        return json.dumps(result_to_dict(result), indent=2, sort_keys=True, default=str) + "\n"
