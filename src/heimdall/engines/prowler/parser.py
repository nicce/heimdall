"""Normalise Prowler OCSF detection findings into ``Finding`` objects."""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping, Sequence
from typing import Any

from heimdall.core.check import CHECK_ID_PATTERN
from heimdall.core.models import Finding, Reference, Severity, Status

MAX_MESSAGE_CHARS = 500
ENGINE = "prowler"

_SEVERITIES = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
}
_STATUSES = {"PASS": Status.PASS, "FAIL": Status.FAIL, "MANUAL": Status.MANUAL}
_MUTED = "suppressed"

RecordFilter = Callable[[Mapping[str, Any]], bool]


def record_cluster(record: Mapping[str, Any]) -> str | None:
    """``LOCATION/NAME`` of the resource in a Prowler GKE record, when present."""
    resource = _first_resource(record)
    name, region = resource.get("name"), resource.get("region")
    return f"{region}/{name}" if name and region else None


def record_cluster_name(record: Mapping[str, Any]) -> str | None:
    name = _first_resource(record).get("name")
    return str(name) if name else None


def parse_records(
    records: Iterable[Mapping[str, Any]],
    *,
    version: str,
    fallback_check_id: str,
    min_severity: Severity = Severity.INFO,
    keep: RecordFilter | None = None,
) -> list[Finding]:
    findings: list[Finding] = []
    for record in records:
        try:
            if keep is not None and not keep(record):
                continue
            finding = _parse_record(record, version)
        except (AttributeError, KeyError, TypeError, ValueError) as exc:
            findings.append(
                Finding(
                    check_id=fallback_check_id,
                    status=Status.ERROR,
                    severity=Severity.INFO,
                    resource="prowler",
                    message=f"Malformed Prowler record ({type(exc).__name__}); skipped",
                    evidence={"engine": ENGINE, "engine_version": version},
                    engine=ENGINE,
                )
            )
            continue
        if finding.status is Status.ERROR or finding.severity >= min_severity:
            findings.append(finding)
    return findings


def _parse_record(record: Mapping[str, Any], version: str) -> Finding:
    metadata = record["metadata"]
    unmapped = record.get("unmapped") or {}
    prowler_id = str(metadata["event_code"]).lower()
    provider = str(unmapped.get("provider") or "unknown").lower()
    check_id = f"{ENGINE}.{provider}.{prowler_id}"
    if not CHECK_ID_PATTERN.match(check_id):
        raise ValueError("invalid Prowler check id")

    if str(record.get("status", "")).lower() == _MUTED:
        status = Status.SKIPPED
    else:
        status = _STATUSES[str(record["status_code"]).upper()]
    severity = _SEVERITIES.get(str(record.get("severity", "")).lower(), Severity.INFO)

    resource = _first_resource(record)
    cloud = record.get("cloud") or {}
    evidence = {
        "engine": ENGINE,
        "engine_version": version,
        "prowler_check_id": prowler_id,
        "region": resource.get("region") or (cloud.get("region") if cloud else None),
        "project": ((cloud.get("account") or {}).get("uid") if cloud else None),
        "namespace": resource.get("namespace"),
    }
    if provider == "github" and prowler_id == "organization_members_mfa_required":
        resource_name = resource.get("name")
        if isinstance(resource_name, str) and resource_name:
            evidence["resource_name"] = resource_name
    remediation = record.get("remediation") or {}
    return Finding(
        check_id=check_id,
        status=status,
        severity=severity,
        resource=str(
            resource.get("uid") or resource.get("name") or unmapped.get("provider_uid") or "unknown"
        ),
        message=str(record.get("status_detail") or record.get("message") or "")[:MAX_MESSAGE_CHARS],
        evidence={key: value for key, value in evidence.items() if value},
        references=_references(prowler_id, version, unmapped.get("compliance"), remediation),
        remediation=str(remediation.get("desc") or ""),
        engine=ENGINE,
    )


def _first_resource(record: Mapping[str, Any]) -> Mapping[str, Any]:
    resources = record.get("resources") or [{}]
    first = resources[0]
    return first if isinstance(first, Mapping) else {}


def _references(
    prowler_id: str, version: str, compliance: Any, remediation: Mapping[str, Any]
) -> Sequence[Reference]:
    urls = remediation.get("references") or []
    references = [Reference("Prowler", prowler_id, version, urls[0] if urls else None)]
    if isinstance(compliance, Mapping):
        for framework, requirements in sorted(compliance.items()):
            for requirement in requirements if isinstance(requirements, list) else []:
                references.append(Reference(str(framework), str(requirement)))
    return references
