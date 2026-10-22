from __future__ import annotations

import dataclasses

import pytest

from secassess.core import REDACTED, Finding, Reference, Severity, Status


def test_severity_members_and_ordering() -> None:
    """REQ-0001-10"""
    assert {s.value for s in Severity} == {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}
    assert Severity.CRITICAL > Severity.HIGH > Severity.MEDIUM > Severity.LOW > Severity.INFO
    assert Severity.LOW <= Severity.LOW
    assert Severity.HIGH >= Severity.MEDIUM
    assert sorted([Severity.HIGH, Severity.INFO, Severity.CRITICAL]) == [
        Severity.INFO,
        Severity.HIGH,
        Severity.CRITICAL,
    ]


def test_severity_comparison_with_other_type_is_unsupported() -> None:
    """REQ-0001-10"""
    with pytest.raises(TypeError):
        _ = Severity.HIGH < "LOW"


def test_status_members() -> None:
    """REQ-0001-11"""
    assert {s.value for s in Status} == {"PASS", "FAIL", "WARN", "ERROR", "SKIPPED", "MANUAL"}


def test_reference_fields_and_str() -> None:
    """REQ-0001-12"""
    ref = Reference("CIS GCP", "1.4", version="5.0.0", url="https://example.test")
    assert (ref.framework, ref.control_id, ref.version, ref.url) == (
        "CIS GCP",
        "1.4",
        "5.0.0",
        "https://example.test",
    )
    assert str(ref) == "CIS GCP v5.0.0 1.4"
    assert str(Reference("GCP-BP", "iam-1")) == "GCP-BP iam-1"


def _finding(**evidence: object) -> Finding:
    return Finding(
        check_id="test.example",
        status=Status.FAIL,
        severity=Severity.HIGH,
        resource="projects/p",
        message="msg",
        evidence=evidence,
        references=[Reference("CIS GCP", "1.4")],
        remediation="Fix",
    )


def test_finding_is_immutable() -> None:
    """REQ-0001-13"""
    finding = _finding(a=1)
    with pytest.raises(dataclasses.FrozenInstanceError):
        finding.message = "changed"  # type: ignore[misc]
    with pytest.raises(TypeError):
        finding.evidence["a"] = 2  # type: ignore[index]
    assert isinstance(finding.references, tuple)


def test_finding_to_dict() -> None:
    """REQ-0001-13"""
    data = _finding(a=1).to_dict()
    assert data["status"] == "FAIL"
    assert _finding().engine == "native"  # REQ-0015-01
    assert data["engine"] == "native"  # REQ-0015-02
    assert data["severity"] == "HIGH"
    assert data["evidence"] == {"a": 1}
    assert data["references"] == [
        {"framework": "CIS GCP", "control_id": "1.4", "version": None, "url": None}
    ]


@pytest.mark.parametrize(
    "key",
    [
        "password",
        "db_PASSWORD",
        "clientSecret",
        "access_token",
        "private_key",
        "privateKey",
        "credentials",
        "api_key",
        "apiKey",
        "Authorization",
    ],
)
def test_evidence_secret_keys_are_redacted(key: str) -> None:
    """REQ-0001-14"""
    assert _finding(**{key: "s3cr3t"}).evidence[key] == REDACTED


def test_evidence_redaction_is_recursive() -> None:
    """REQ-0001-14"""
    finding = _finding(
        config={"user": "bob", "nested": {"token": "t"}},
        items=[{"secret": "x", "name": "n"}, "plain"],
    )
    assert finding.evidence["config"] == {"user": "bob", "nested": {"token": REDACTED}}
    assert finding.evidence["items"] == [{"secret": REDACTED, "name": "n"}, "plain"]


def test_evidence_without_secrets_is_unchanged() -> None:
    """REQ-0001-14"""
    assert dict(_finding(role="roles/owner", count=3).evidence) == {
        "role": "roles/owner",
        "count": 3,
    }
