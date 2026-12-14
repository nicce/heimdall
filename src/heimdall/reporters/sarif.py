"""SARIF 2.1.0 reporter, for GitHub code scanning and other SARIF consumers."""

from __future__ import annotations

import json
from typing import Any, ClassVar

from heimdall import __version__
from heimdall.core.models import Finding, Severity, Status
from heimdall.core.runner import ScanResult
from heimdall.core.security_analysis import source_finding_ref

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"

_REPORTED_STATUSES = frozenset({Status.FAIL, Status.WARN, Status.ERROR})

_LEVELS = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}


def _rule(finding: Finding) -> dict[str, Any]:
    rule: dict[str, Any] = {
        "id": finding.check_id,
        "defaultConfiguration": {"level": _LEVELS[finding.severity]},
        "properties": {
            "severity": finding.severity.value,
            "references": [str(ref) for ref in finding.references],
        },
    }
    if finding.remediation:
        rule["help"] = {"text": finding.remediation}
    urls = [ref.url for ref in finding.references if ref.url]
    if urls:
        rule["helpUri"] = urls[0]
    return rule


def _result(finding: Finding, rule_index: int, source_ref: str | None = None) -> dict[str, Any]:
    result: dict[str, Any] = {
        "ruleId": finding.check_id,
        "ruleIndex": rule_index,
        "level": _LEVELS[finding.severity],
        "message": {"text": finding.message},
        "properties": {
            "status": finding.status.value,
            "engine": finding.engine,
            "provider": finding.provider,
        },
    }
    if finding.assessment is not None:
        result["properties"]["assessment"] = finding.assessment.to_dict()
        if finding.status not in _REPORTED_STATUSES:
            result["kind"] = {
                Status.MANUAL: "review",
                Status.PASS: "pass",
                Status.SKIPPED: "notApplicable",
            }[finding.status]
            result["level"] = "none"
    if source_ref is not None:
        result["properties"]["source_ref"] = source_ref
    if finding.resource:
        result["locations"] = [
            {"logicalLocations": [{"fullyQualifiedName": finding.resource, "kind": "resource"}]}
        ]
    return result


class SarifReporter:
    name: ClassVar[str] = "sarif"
    file_extension: ClassVar[str] = "sarif"

    def render(self, result: ScanResult) -> str:
        rules: dict[str, dict[str, Any]] = {}
        for finding in result.findings:
            rules.setdefault(finding.check_id, _rule(finding))
        rule_ids = list(rules)
        results = [
            _result(
                finding,
                rule_ids.index(finding.check_id),
                source_finding_ref(index) if result.security_analysis is not None else None,
            )
            for index, finding in enumerate(result.findings, start=1)
            if finding.status in _REPORTED_STATUSES or finding.assessment is not None
        ]
        invocation: dict[str, Any] = {
            "executionSuccessful": True,
            "startTimeUtc": result.started_at.isoformat(),
            "endTimeUtc": result.finished_at.isoformat(),
        }
        run_properties: dict[str, Any] = {}
        if result.assessment is not None:
            invocation["executionSuccessful"] = result.assessment.completeness == "complete"
            invocation["properties"] = {"assessment": result.assessment.to_dict()}
            run_properties["properties"] = {"assessment": result.assessment.to_dict()}
        if result.security_analysis is not None:
            analysis_data = result.security_analysis.to_dict()
            analysis_data["source_findings"] = [
                {
                    "source_ref": source_finding_ref(index),
                    "check_id": finding.check_id,
                    "status": finding.status.value,
                    "resource": finding.resource,
                }
                for index, finding in enumerate(result.findings, start=1)
            ]
            run_properties.setdefault("properties", {})["security_analysis"] = analysis_data
        document = {
            "$schema": SARIF_SCHEMA,
            "version": SARIF_VERSION,
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "heimdall",
                            "version": __version__,
                            "rules": list(rules.values()),
                        }
                    },
                    "invocations": [invocation],
                    "results": results,
                    **run_properties,
                }
            ],
        }
        return json.dumps(document, indent=2) + "\n"
