"""Tests for Trivy report normalisation (spec 0018)."""

from __future__ import annotations

from typing import Any

from heimdall.core.models import Severity, Status
from heimdall.engines.trivy.parser import finding_id, parse_report

SECRET_VALUE = "ghp_" + "a" * 36
REPORT: dict[str, Any] = {
    "Metadata": {"RepoDigests": ["alpine@sha256:" + "0" * 64]},
    "Results": [
        {
            "Target": "alpine (alpine 3.1)",
            "Vulnerabilities": [
                {
                    "VulnerabilityID": "CVE-2019-19844",
                    "PkgName": "django",
                    "InstalledVersion": "1.1",
                    "FixedVersion": "1.2, 2.0",
                    "Severity": "CRITICAL",
                    "Title": "bad",
                    "PrimaryURL": "https://avd.example/cve",
                },
                {"VulnerabilityID": "CVE-1", "PkgName": "x", "Severity": "UNKNOWN"},
                {"PkgName": "broken"},
            ],
            "Secrets": [
                {
                    "RuleID": "github-pat",
                    "Severity": "CRITICAL",
                    "Title": "GitHub PAT",
                    "StartLine": 3,
                    "Match": SECRET_VALUE,
                    "Code": {"Lines": [{"Content": SECRET_VALUE}]},
                }
            ],
            "Misconfigurations": [
                {
                    "ID": "KSV-0001",
                    "Status": "FAIL",
                    "Severity": "MEDIUM",
                    "Title": "t",
                    "Message": "m",
                    "Resolution": "fix it",
                },
                {"ID": "KSV-0002", "Status": "PASS", "Severity": "LOW", "Title": "t2"},
            ],
            "ModifiedFindings": [
                {
                    "Type": "vulnerability",
                    "Finding": {"VulnerabilityID": "CVE-9", "PkgName": "y", "Severity": "HIGH"},
                }
            ],
        }
    ],
}


def parse() -> list[Any]:
    return parse_report(
        REPORT,
        version="0.77.0",
        artifact="alpine",
        fallback_check_id="trivy.image.scan",
        filters={"min_vuln_severity": "HIGH", "ignore_unfixed": False},
    )


def test_ids_statuses_and_severities() -> None:
    """REQ-0018-20/21/22"""
    found = {f.check_id + "|" + f.resource: f for f in parse()}
    vuln = next(f for f in found.values() if f.check_id == "trivy.vuln.cve_2019_19844")
    assert vuln.status is Status.FAIL
    assert vuln.severity is Severity.CRITICAL
    assert vuln.resource == "alpine@sha256:" + "0" * 64 + "/django@1.1"
    assert vuln.remediation == "Upgrade django to 1.2, 2.0."
    assert vuln.engine == "trivy"
    assert vuln.references[0].url == "https://avd.example/cve"
    assert vuln.evidence["min_vuln_severity"] == "HIGH"
    by_id = {f.check_id: f for f in parse()}
    assert by_id["trivy.vuln.cve_1"].severity is Severity.INFO
    assert by_id["trivy.misconfig.ksv_0001"].status is Status.FAIL
    assert by_id["trivy.misconfig.ksv_0001"].remediation == "fix it"
    assert by_id["trivy.misconfig.ksv_0002"].status is Status.PASS
    assert by_id["trivy.vuln.cve_9"].status is Status.SKIPPED


def test_malformed_record_is_error_and_secret_values_dropped() -> None:
    """REQ-0018-23/24: malformed records yield ERROR; secret values never appear."""
    findings = parse()
    assert [f.status for f in findings].count(Status.ERROR) == 1
    secret = next(f for f in findings if f.check_id == "trivy.secret.github_pat")
    assert secret.resource.endswith("/alpine (alpine 3.1):3")
    assert SECRET_VALUE not in repr([f.to_dict() for f in findings])


def test_finding_id_is_sanitized() -> None:
    """REQ-0018-20"""
    assert finding_id("misconfig", "KSV-0001") == "trivy.misconfig.ksv_0001"
