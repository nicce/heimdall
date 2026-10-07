from __future__ import annotations

from collections.abc import Iterable

import pytest

from secassess.core import (
    Check,
    CheckMetadata,
    Finding,
    MissingClientError,
    ScanContext,
    Severity,
    Status,
)
from tests.conftest import CheckFactory, make_metadata


@pytest.mark.parametrize(
    "check_id", ["gcp.iam.no_primitive_roles", "gke.workload_identity", "a.b", "x1.y_2.z3"]
)
def test_valid_check_ids(check_id: str) -> None:
    """REQ-0001-15"""
    assert make_metadata(check_id).id == check_id


@pytest.mark.parametrize(
    "check_id", ["", "nodots", "GCP.iam", "gcp..iam", "gcp.iam.", ".gcp", "gcp-iam.x", "gcp iam.x"]
)
def test_invalid_check_ids_are_rejected(check_id: str) -> None:
    """REQ-0001-15"""
    with pytest.raises(ValueError, match="Invalid check id"):
        make_metadata(check_id)


def test_metadata_fields() -> None:
    """REQ-0001-15"""
    meta = make_metadata("test.fields", provider="gcp", scope="foundation")
    assert isinstance(meta, CheckMetadata)
    assert (meta.provider, meta.scope, meta.severity) == ("gcp", "foundation", Severity.HIGH)
    assert meta.title
    assert meta.description
    assert meta.remediation
    assert isinstance(meta.references, tuple)


def test_check_is_abstract() -> None:
    """REQ-0001-16"""
    with pytest.raises(TypeError):
        Check()  # type: ignore[abstract]


def test_check_helpers_prefill_metadata(check_factory: CheckFactory) -> None:
    """REQ-0001-16"""
    check = check_factory("test.helpers", severity=Severity.CRITICAL)()
    helpers = {
        Status.PASS: check.passed,
        Status.FAIL: check.failed,
        Status.WARN: check.warn,
        Status.MANUAL: check.manual,
    }
    for status, helper in helpers.items():
        finding = helper("res/1", "message", {"k": "v"})
        assert isinstance(finding, Finding)
        assert finding.status is status
        assert finding.check_id == "test.helpers"
        assert finding.severity is Severity.CRITICAL
        assert finding.references == check.metadata.references
        assert finding.remediation == check.metadata.remediation
        assert dict(finding.evidence) == {"k": "v"}


def test_check_run_contract(check_factory: CheckFactory) -> None:
    """REQ-0001-16"""

    def run(self: Check, context: ScanContext) -> Iterable[Finding]:
        return [self.failed(context.targets["project"], "bad")]

    findings = list(check_factory(run=run)().run(ScanContext(targets={"project": "p1"})))
    assert [f.resource for f in findings] == ["p1"]


def test_scan_context_client_lookup() -> None:
    """REQ-0001-17"""
    client = object()
    context = ScanContext(targets={"org_id": "123"}, clients={"iam": client})
    assert context.client("iam") is client
    assert context.targets["org_id"] == "123"
    with pytest.raises(MissingClientError, match="'gke'"):
        context.client("gke")


@pytest.mark.parametrize(
    ("helper", "status"),
    [
        ("passed", Status.PASS),
        ("failed", Status.FAIL),
        ("warn", Status.WARN),
        ("manual", Status.MANUAL),
        ("error", Status.ERROR),
        ("skipped", Status.SKIPPED),
    ],
)
def test_finding_helpers(check_factory: CheckFactory, helper: str, status: Status) -> None:
    """REQ-0001-16, REQ-0003-26"""
    check = check_factory("test.helpers")()
    finding = getattr(check, helper)("res/1", "msg", {"k": 1})
    assert isinstance(finding, Finding)
    assert (finding.check_id, finding.status, finding.resource) == ("test.helpers", status, "res/1")
    assert (finding.message, dict(finding.evidence)) == ("msg", {"k": 1})
    assert finding.severity is Severity.HIGH
