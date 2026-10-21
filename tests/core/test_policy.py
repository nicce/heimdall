from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest

from secassess.core import (
    REDACTED,
    AssessmentPolicy,
    Finding,
    PolicyError,
    Reference,
    ReferenceSelector,
    ReviewDecision,
    ScanResult,
    Severity,
    Status,
    apply_policy,
    load_policy,
)
from tests.conftest import FIXED_TIME


def _finding(
    status: Status = Status.FAIL,
    refs: tuple[Reference, ...] = (),
    resource: str = "res/one",
) -> Finding:
    return Finding(
        "test.example", status, Severity.HIGH, resource, "Scanner message",
        {"token": "secret", "setting": "value"}, refs, "Fix the setting.",
    )  # fmt: skip


def _result(*findings: Finding) -> ScanResult:
    return ScanResult(FIXED_TIME, FIXED_TIME, ("test.example",), findings)


@pytest.mark.parametrize(
    ("selector", "reference", "check_id", "matches"),
    [
        (
            ReferenceSelector("iso27001", "2022"),
            Reference("ISO27001-2022", "A.5.1"),
            "prowler.gcp.test",
            True,
        ),
        (
            ReferenceSelector("iso27001", "2022"),
            Reference("ISO27001-2013", "A.5.1"),
            "prowler.gcp.test",
            False,
        ),
        (
            ReferenceSelector("iso27001", "2022"),
            Reference("ISO27001", "A.5.1", "2022"),
            "test.example",
            True,
        ),
        (
            ReferenceSelector("cis-gcp", "5.0.0"),
            Reference("CIS-5.0", "1.4"),
            "prowler.gcp.test",
            True,
        ),
        (
            ReferenceSelector("cis-gcp", "5.0.0"),
            Reference("CIS GCP", "1.4", "5.0.0"),
            "gcp.iam.test",
            True,
        ),
        (ReferenceSelector("cis-gcp"), Reference("CIS-5.0", "1.4"), "prowler.github.test", False),
        (ReferenceSelector("cis-gcp"), Reference("CIS-5.0", "1.4"), "test.example", False),
        (
            ReferenceSelector("cis-gcp", "4.0"),
            Reference("CIS-5.0", "1.4"),
            "prowler.gcp.test",
            False,
        ),
        (ReferenceSelector("cis-gke"), Reference("CIS GKE", "1.4", "1.6.0"), "gke.test", True),
        (
            ReferenceSelector("cis-gke"),
            Reference("CIS-1.11.1", "1.4"),
            "prowler.kubernetes.test",
            False,
        ),
        (
            ReferenceSelector("cis-kubernetes"),
            Reference("CIS-1.11.1", "1.4"),
            "prowler.kubernetes.test",
            True,
        ),
        (
            ReferenceSelector("cis-kubernetes"),
            Reference("CIS Kubernetes", "1.4"),
            "test.example",
            True,
        ),
        (
            ReferenceSelector("cis-github", "1.2.0"),
            Reference("CIS-1.2.0", "1.4"),
            "prowler.github.test",
            True,
        ),
        (ReferenceSelector("cis-github"), Reference("CIS GitHub", "1.4"), "github.test", True),
        (ReferenceSelector("cis-github"), Reference("CIS-1.2.0", "1.4"), "prowler.gcp.test", False),
        (ReferenceSelector("cis-gcp", "5.0.0"), Reference("CIS GCP", "1.4"), "gcp.test", False),
        (
            ReferenceSelector("custom", "one", ("A",)),
            Reference("CUSTOM", "A", "one"),
            "test.example",
            True,
        ),
        (
            ReferenceSelector("custom", "one", ("A",)),
            Reference("CUSTOM", "a", "one"),
            "test.example",
            False,
        ),
        (
            ReferenceSelector("custom", "one", ("A",)),
            Reference("CUSTOM", "A", "two"),
            "test.example",
            False,
        ),
        (
            ReferenceSelector("CIS-5.0", "5.0.0"),
            Reference("CIS-5.0", "1.4"),
            "prowler.gcp.test",
            True,
        ),
        (
            ReferenceSelector("iso27001"),
            Reference("Prowler", "test", "5.44.0"),
            "prowler.gcp.test",
            False,
        ),
    ],
)
def test_reference_matching(
    selector: ReferenceSelector, reference: Reference, check_id: str, *, matches: bool
) -> None:
    """REQ-0013-02, REQ-0013-03: exact controls, explicit versions and provider-safe aliases."""
    assert selector.matches(reference, check_id) is matches


@pytest.mark.parametrize("status", list(Status))
@pytest.mark.parametrize("matching", [True, False])
def test_every_scanner_outcome(status: Status, *, matching: bool) -> None:
    """REQ-0013-04, REQ-0013-06: raw outcomes preserved, execution outcomes protected."""
    refs = (Reference("CUSTOM", "1"),) if matching else ()
    raw = _finding(status, refs)
    result = _result(raw)
    assessed = apply_policy(result, AssessmentPolicy((ReferenceSelector("custom"),)))
    finding = assessed.findings[0]
    expected = (
        Status.MANUAL
        if not matching and status in (Status.PASS, Status.FAIL, Status.WARN)
        else status
    )
    assert finding.status is expected
    assert finding.assessment is not None
    assert finding.assessment.original_status is status
    assert finding.assessment.reason
    assert finding.assessment.source
    assert replace(finding, status=status, assessment=None) == raw
    assert raw.assessment is None
    assert result.findings[0] is raw
    assert finding.evidence["token"] == REDACTED


def test_multiple_references_and_selectors_match_any_pair() -> None:
    """REQ-0013-02: OR matching, not all-framework/all-control matching."""
    policy = AssessmentPolicy(
        (
            ReferenceSelector("other"),
            ReferenceSelector("custom", controls=("2", "3")),
        )
    )
    finding = _finding(refs=(Reference("irrelevant", "0"), Reference("CUSTOM", "3")))
    assessed = apply_policy(_result(finding), policy).findings[0]
    assert assessed.status is Status.FAIL
    assert assessed.assessment is not None
    assert "custom controls 2, 3" in assessed.assessment.reason


@pytest.mark.parametrize("reverse", [False, True])
def test_decision_specificity_and_reassessment(*, reverse: bool) -> None:
    """REQ-0013-05, REQ-0013-06, REQ-0013-07: exact resource wins and decisions do not compound."""
    decisions: tuple[ReviewDecision, ...] = (
        ReviewDecision("test.example", Status.PASS, "Reviewed whole check"),
        ReviewDecision("test.example", Status.FAIL, "Exception needs remediation", "res/one"),
    )
    if reverse:
        decisions = tuple(reversed(decisions))
    policy = AssessmentPolicy((ReferenceSelector("custom"),), decisions)
    raw = _result(_finding(resource="res/one"), _finding(Status.PASS, resource="res/two"))
    assessed = apply_policy(raw, policy)
    assert [f.status for f in assessed.findings] == [Status.FAIL, Status.PASS]
    assert [f.assessment.source for f in assessed.findings if f.assessment] == [
        "decision",
        "decision",
    ]
    assert assessed.has_failures(Severity.HIGH)
    assert not assessed.has_failures(Severity.CRITICAL)
    assert assessed.summary()[Status.FAIL] == 1
    assert assessed.findings[0].assessment is not None
    assert assessed.findings[0].assessment.reason == "Exception needs remediation"
    unreviewed = apply_policy(assessed, AssessmentPolicy((ReferenceSelector("different"),)))
    assert all(f.status is Status.MANUAL for f in unreviewed.findings)
    assert not unreviewed.has_failures()
    assert [f.assessment.original_status for f in unreviewed.findings if f.assessment] == [
        Status.FAIL,
        Status.PASS,
    ]
    assert apply_policy(assessed, policy) == assessed


@pytest.mark.parametrize(
    "status", [Status.ERROR, Status.SKIPPED, Status.PASS, Status.FAIL, Status.WARN]
)
def test_decisions_on_non_reviewable_findings_are_explicit_errors(status: Status) -> None:
    """REQ-0013-04, REQ-0013-05: never hide execution problems or override scoped outcomes."""
    policy = AssessmentPolicy(
        (ReferenceSelector("custom"),),
        (ReviewDecision("test.example", Status.PASS, "Reviewed"),),
    )
    with pytest.raises(PolicyError, match="only pending MANUAL"):
        apply_policy(_result(_finding(status, (Reference("custom", "1"),))), policy)


def test_native_manual_findings_are_reviewable_even_when_in_scope() -> None:
    """REQ-0013-04, REQ-0013-05: a matching reference alone cannot resolve manual work."""
    policy = AssessmentPolicy(
        (ReferenceSelector("custom"),),
        (ReviewDecision("test.example", Status.FAIL, "Human review identified a gap"),),
    )
    assessed = apply_policy(_result(_finding(Status.MANUAL, (Reference("custom", "1"),))), policy)
    assert assessed.findings[0].status is Status.FAIL
    assert assessed.has_failures()


@pytest.mark.parametrize(
    "source",
    [
        "",
        "unexpected = true",
        "references = []",
        "references = {}",
        '[[references]]\nframework = ""',
        '[[references]]\nframework = "  "',
        '[[references]]\nframework = "custom "\n',
        "[[references]]\nframework = 1",
        '[[references]]\nframework = "custom"\nversion = 5',
        '[[references]]\nframework = "custom"\ncontrols = []',
        '[[references]]\nframework = "custom"\ncontrols = "1"',
        '[[references]]\nframework = "custom"\ncontrols = [1]',
        '[[references]]\nframework = "custom"\ncontrol = "1"',
        '[[references]]\nframework = "custom"\n[[decisions]]\ncheck_id = "test.example"',
        '[[references]]\nframework = "custom"\n'
        '[[decisions]]\ncheck_id = "test.example"\nstatus = "MANUAL"\nreason = "Reviewed"',
        '[[references]]\nframework = "custom"\n'
        '[[decisions]]\ncheck_id = "test.*"\nstatus = "PASS"\nreason = "Reviewed"',
        '[[references]]\nframework = "custom"\n'
        '[[decisions]]\ncheck_id = "test.example"\nstatus = "PASS"\nreason = ""',
        '[[references]]\nframework = "custom"\n'
        '[[decisions]]\ncheck_id = "test.example"\nstatus = "PASS"\n'
        'reason = "Reviewed"\nresource = 1',
        '[[references]]\nframework = "custom"\n'
        '[[decisions]]\ncheck_id = "test.example"\nstatus = "PASS"\nreason = "Reviewed"\nextra = 1',
        '[[references]]\nframework = "custom"\n'
        '[[decisions]]\ncheck_id = "test.example"\nstatus = "PASS"\nreason = "Reviewed"\n'
        '[[decisions]]\ncheck_id = "test.example"\nstatus = "FAIL"\nreason = "Conflict"',
    ],
)
def test_invalid_policy_is_rejected(tmp_path: Path, source: str) -> None:
    """REQ-0013-01: no typos, silent defaults, broad selectors or invalid review rules."""
    path = tmp_path / "policy.toml"
    path.write_text(source, encoding="utf-8")
    with pytest.raises(PolicyError):
        load_policy(path)


def test_policy_file_loads_and_absent_decisions_are_reusable(tmp_path: Path) -> None:
    """REQ-0013-01, REQ-0013-05: standard-library TOML and reusable exact decisions."""
    path = tmp_path / "policy.toml"
    path.write_text(
        '[[references]]\nframework = "iso27001"\nversion = "2022"\ncontrols = ["A.5.1"]\n'
        '[[decisions]]\ncheck_id = "test.absent"\nresource = "res/missing"\n'
        'status = "PASS"\nreason = "Reviewed elsewhere"\n',
        encoding="utf-8",
    )
    policy = load_policy(path)
    assert policy.references == (ReferenceSelector("iso27001", "2022", ("A.5.1",)),)
    assert policy.decisions == (
        ReviewDecision("test.absent", Status.PASS, "Reviewed elsewhere", "res/missing"),
    )
    assert apply_policy(_result(), policy).findings == ()
