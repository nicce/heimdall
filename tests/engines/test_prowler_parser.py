"""REQ-0010-20..24, REQ-0010-30."""

from __future__ import annotations

from typing import Any

from secassess.core import (
    AssessmentPolicy,
    ReferenceSelector,
    ScanResult,
    Severity,
    Status,
    apply_policy,
)
from secassess.engines.prowler.parser import parse_records, record_cluster
from tests.conftest import FIXED_TIME


def record(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "metadata": {"event_code": "cloudstorage_bucket_public_access"},
        "status_code": "FAIL",
        "status": "New",
        "severity": "High",
        "status_detail": "Bucket b is publicly accessible.",
        "remediation": {"desc": "Remove allUsers.", "references": ["https://example.test/fix"]},
        "resources": [{"uid": "b", "name": "b", "region": "eu", "data": {"secret_key": "x"}}],
        "cloud": {"account": {"uid": "proj-1"}, "region": "eu"},
        "unmapped": {"provider": "gcp", "compliance": {"CIS-3.0": ["5.1"]}},
    }
    base.update(overrides)
    return base


def parse(*records: dict[str, Any], **kwargs: Any) -> list[Any]:
    return parse_records(records, version="5.44.0", fallback_check_id="prowler.gcp.scan", **kwargs)


def test_fail_record_is_normalised() -> None:
    """REQ-0010-20, REQ-0010-21, REQ-0010-22, REQ-0010-23"""
    (finding,) = parse(record())
    assert finding.check_id == "prowler.gcp.cloudstorage_bucket_public_access"
    assert finding.engine == "prowler"  # REQ-0015-01
    assert finding.status is Status.FAIL
    assert finding.severity is Severity.HIGH
    assert finding.resource == "b"
    assert finding.evidence == {
        "engine": "prowler",
        "engine_version": "5.44.0",
        "prowler_check_id": "cloudstorage_bucket_public_access",
        "region": "eu",
        "project": "proj-1",
    }
    assert "data" not in str(finding.evidence)
    assert [str(ref) for ref in finding.references] == [
        "Prowler v5.44.0 cloudstorage_bucket_public_access",
        "CIS-3.0 5.1",
    ]
    assert finding.remediation == "Remove allUsers."


def test_status_and_severity_mapping() -> None:
    """REQ-0010-20, REQ-0010-21"""
    passed, manual, muted, info = parse(
        record(status_code="PASS", severity="Critical"),
        record(status_code="MANUAL", severity="Low"),
        record(status="Suppressed"),
        record(severity="Informational"),
    )
    assert (passed.status, passed.severity) == (Status.PASS, Severity.CRITICAL)
    assert (manual.status, manual.severity) == (Status.MANUAL, Severity.LOW)
    assert muted.status is Status.SKIPPED
    assert info.severity is Severity.INFO


def test_malformed_record_yields_error_without_aborting() -> None:
    """REQ-0010-24"""
    findings = parse({"status_code": "FAIL"}, record(status_code="BOGUS"), record())
    assert [f.status for f in findings] == [Status.ERROR, Status.ERROR, Status.FAIL]
    assert findings[0].check_id == "prowler.gcp.scan"
    assert all(f.engine == "prowler" for f in findings)  # REQ-0015-01


def test_min_severity_filters_results_but_not_errors() -> None:
    """REQ-0010-21"""
    findings = parse(record(severity="Low"), {"bad": 1}, min_severity=Severity.HIGH)
    assert [f.status for f in findings] == [Status.ERROR]


def test_kubernetes_provider_and_namespace() -> None:
    """REQ-0010-20"""
    (finding,) = parse(
        record(
            unmapped={"provider": "kubernetes"},
            resources=[{"uid": "pod-1", "name": "pod-1", "namespace": "default"}],
            cloud=None,
        )
    )
    assert finding.check_id == "prowler.kubernetes.cloudstorage_bucket_public_access"
    assert finding.evidence["namespace"] == "default"


def test_record_filter_and_cluster_key() -> None:
    """REQ-0010-14"""
    rec = record(resources=[{"uid": "u", "name": "c1", "region": "europe-north1"}])
    assert record_cluster(rec) == "europe-north1/c1"
    assert record_cluster({}) is None
    assert parse(rec, keep=lambda r: record_cluster(r) == "other") == []


def test_all_compliance_references_are_retained_for_policy_selection() -> None:
    """REQ-0013-08: references past the former cap must remain usable for assessment."""
    compliance = {"AAA": [str(i) for i in range(75)], "ISO27001-2022": ["A.5.1"]}
    (finding,) = parse(record(unmapped={"provider": "gcp", "compliance": compliance}))
    assert len(finding.references) == 77
    result = ScanResult(FIXED_TIME, FIXED_TIME, (), (finding,))
    assessed = apply_policy(
        result, AssessmentPolicy((ReferenceSelector("iso27001", "2022", ("A.5.1",)),))
    )
    assert assessed.findings[0].status is Status.FAIL
