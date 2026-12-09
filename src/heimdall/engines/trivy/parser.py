"""Normalise Trivy JSON reports into ``Finding`` objects.

Trivy's ``Match`` and ``Code`` fields (which can echo secrets or file contents) are never read.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from typing import Any

from heimdall.core.check import CHECK_ID_PATTERN
from heimdall.core.models import Finding, Reference, Severity, Status

ENGINE = "trivy"
MAX_MESSAGE_CHARS = 500
SCANNERS = ("vuln", "secret", "misconfig", "license")

_SEVERITIES = {
    "CRITICAL": Severity.CRITICAL,
    "HIGH": Severity.HIGH,
    "MEDIUM": Severity.MEDIUM,
    "LOW": Severity.LOW,
    "UNKNOWN": Severity.INFO,
}
_NON_ID = re.compile(r"[^a-z0-9_]+")
_SUPPRESSED_KEYS = ("ModifiedFindings", "ExperimentalModifiedFindings")
_ROTATE_ADVICE = "Revoke and rotate the credential, then remove it from the source."


def severity_of(value: Any) -> Severity:
    return _SEVERITIES.get(str(value).upper(), Severity.INFO)


def finding_id(scanner: str, trivy_id: Any) -> str:
    """``trivy.<scanner>.<id>`` with the Trivy id lowercased into the check-id alphabet."""
    slug = _NON_ID.sub("_", str(trivy_id).lower()).strip("_")
    check_id = f"{ENGINE}.{scanner}.{slug}"
    if not slug or not CHECK_ID_PATTERN.match(check_id):
        raise ValueError("invalid Trivy id")
    return check_id


def artifact_name(report: Mapping[str, Any], fallback: str) -> str:
    """Prefer the digest-qualified reference of an image when Trivy reports one."""
    metadata = report.get("Metadata")
    digests = metadata.get("RepoDigests") if isinstance(metadata, Mapping) else None
    if isinstance(digests, list) and digests and isinstance(digests[0], str):
        return digests[0]
    return fallback


def parse_report(
    report: Mapping[str, Any],
    *,
    version: str,
    artifact: str,
    fallback_check_id: str,
    filters: Mapping[str, Any] | None = None,
) -> list[Finding]:
    """One finding per vulnerability, secret, misconfiguration or license in the report."""
    name = artifact_name(report, artifact)
    base = {"engine": ENGINE, "engine_version": version, **(filters or {})}
    findings: list[Finding] = []
    results = report.get("Results")
    for result in results if isinstance(results, list) else []:
        findings.extend(_parse_result(result, name, base, fallback_check_id))
    return findings


def _parse_result(
    result: Any, artifact: str, base: Mapping[str, Any], fallback_check_id: str
) -> list[Finding]:
    findings: list[Finding] = []
    for scanner, key, build in (
        ("vuln", "Vulnerabilities", _vulnerability),
        ("secret", "Secrets", _secret),
        ("misconfig", "Misconfigurations", _misconfiguration),
        ("license", "Licenses", _license),
    ):
        try:
            items = result.get(key) or []
            target = str(result.get("Target") or "")
        except AttributeError:
            return [_malformed(fallback_check_id, base, "AttributeError")]
        for item in items:
            findings.append(_safe(build, item, scanner, artifact, target, base, fallback_check_id))
        findings.extend(_suppressed(result, scanner, key, build, artifact, target, base))
    return findings


def _suppressed(  # noqa: PLR0913, PLR0917 - mirrors the builder signature
    result: Mapping[str, Any],
    scanner: str,
    key: str,
    build: Any,
    artifact: str,
    target: str,
    base: Mapping[str, Any],
) -> list[Finding]:
    findings: list[Finding] = []
    for modified_key in _SUPPRESSED_KEYS:
        for entry in result.get(modified_key) or []:
            inner = entry.get("Finding") if isinstance(entry, Mapping) else None
            if not isinstance(inner, Mapping) or not _belongs(scanner, entry, inner, key):
                continue
            try:
                finding = build(inner, scanner, artifact, target, base)
            except (AttributeError, KeyError, TypeError, ValueError):
                continue
            findings.append(_with_status(finding, Status.SKIPPED))
    return findings


def _belongs(scanner: str, entry: Mapping[str, Any], inner: Mapping[str, Any], key: str) -> bool:
    kind = str(entry.get("Type") or "").lower()
    if kind:
        return {
            "vulnerability": "vuln",
            "secret": "secret",
            "misconfiguration": "misconfig",
            "license": "license",
        }.get(kind) == scanner
    return {"Vulnerabilities": "VulnerabilityID", "Secrets": "RuleID"}.get(key, "ID") in inner


def _with_status(finding: Finding, status: Status) -> Finding:
    return Finding(
        check_id=finding.check_id,
        status=status,
        severity=finding.severity,
        resource=finding.resource,
        message=finding.message,
        evidence=finding.evidence,
        references=finding.references,
        remediation=finding.remediation,
        engine=finding.engine,
    )


def _safe(  # noqa: PLR0913, PLR0917 - mirrors the builder signature
    build: Any,
    item: Any,
    scanner: str,
    artifact: str,
    target: str,
    base: Mapping[str, Any],
    fallback_check_id: str,
) -> Finding:
    try:
        return build(item, scanner, artifact, target, base)  # type: ignore[no-any-return]
    except (AttributeError, KeyError, TypeError, ValueError) as exc:
        return _malformed(fallback_check_id, base, type(exc).__name__)


def _malformed(check_id: str, base: Mapping[str, Any], reason: str) -> Finding:
    return Finding(
        check_id=check_id,
        status=Status.ERROR,
        severity=Severity.INFO,
        resource=ENGINE,
        message=f"Malformed Trivy record ({reason}); skipped",
        evidence=dict(base),
        engine=ENGINE,
    )


def _evidence(base: Mapping[str, Any], scanner: str, target: str, **extra: Any) -> dict[str, Any]:
    values = {**base, "scanner": scanner, "target": target, **extra}
    return {key: value for key, value in values.items() if value not in (None, "")}


def _references(trivy_id: str, version: str, item: Mapping[str, Any]) -> Sequence[Reference]:
    return [Reference("Trivy", trivy_id, version, item.get("PrimaryURL") or None)]


def _vulnerability(
    item: Mapping[str, Any], scanner: str, artifact: str, target: str, base: Mapping[str, Any]
) -> Finding:
    vuln_id = str(item["VulnerabilityID"])
    package = str(item["PkgName"])
    installed = str(item.get("InstalledVersion") or "")
    fixed = str(item.get("FixedVersion") or "")
    title = str(item.get("Title") or vuln_id)
    return Finding(
        check_id=finding_id(scanner, vuln_id),
        status=Status.FAIL,
        severity=severity_of(item.get("Severity")),
        resource=f"{artifact}/{package}@{installed}" if installed else f"{artifact}/{package}",
        message=f"{vuln_id}: {title} ({package} {installed})".strip()[:MAX_MESSAGE_CHARS],
        evidence=_evidence(
            base,
            scanner,
            target,
            package=package,
            installed_version=installed,
            fixed_version=fixed,
        ),
        references=_references(vuln_id, str(base["engine_version"]), item),
        remediation=f"Upgrade {package} to {fixed}." if fixed else "No fixed version is available.",
        engine=ENGINE,
    )


def _secret(
    item: Mapping[str, Any], scanner: str, artifact: str, target: str, base: Mapping[str, Any]
) -> Finding:
    rule = str(item["RuleID"])
    line = item.get("StartLine")
    location = f"{target}:{line}" if line else target
    title = str(item.get("Title") or rule)
    return Finding(
        check_id=finding_id(scanner, rule),
        status=Status.FAIL,
        severity=severity_of(item.get("Severity")),
        resource=f"{artifact}/{location}",
        message=f"Secret detected: {title}"[:MAX_MESSAGE_CHARS],
        evidence=_evidence(
            base,
            scanner,
            target,
            category=item.get("Category"),
            start_line=line,
            end_line=item.get("EndLine"),
        ),
        references=[Reference("Trivy", rule, str(base["engine_version"]))],
        remediation=_ROTATE_ADVICE,
        engine=ENGINE,
    )


def _misconfiguration(
    item: Mapping[str, Any], scanner: str, artifact: str, target: str, base: Mapping[str, Any]
) -> Finding:
    rule = str(item["ID"])
    status = Status.PASS if str(item.get("Status", "FAIL")).upper() == "PASS" else Status.FAIL
    title = str(item.get("Title") or rule)
    detail = str(item.get("Message") or "")
    return Finding(
        check_id=finding_id(scanner, rule),
        status=status,
        severity=severity_of(item.get("Severity")),
        resource=f"{artifact}/{target}",
        message=f"{title}: {detail}"[:MAX_MESSAGE_CHARS] if detail else title[:MAX_MESSAGE_CHARS],
        evidence=_evidence(base, scanner, target, avd_id=item.get("AVDID")),
        references=_references(rule, str(base["engine_version"]), item),
        remediation=str(item.get("Resolution") or ""),
        engine=ENGINE,
    )


def _license(
    item: Mapping[str, Any], scanner: str, artifact: str, target: str, base: Mapping[str, Any]
) -> Finding:
    name = str(item["Name"])
    package = str(item.get("PkgName") or item.get("FilePath") or target)
    category = str(item.get("Category") or "")
    return Finding(
        check_id=finding_id(scanner, name),
        status=Status.FAIL,
        severity=severity_of(item.get("Severity")),
        resource=f"{artifact}/{package}",
        message=f"License {name} ({category})".strip()[:MAX_MESSAGE_CHARS],
        evidence=_evidence(base, scanner, target, package=package, category=category),
        references=[
            Reference("Trivy", name, str(base["engine_version"]), item.get("Link") or None)
        ],
        remediation="Review the license against your policy.",
        engine=ENGINE,
    )
