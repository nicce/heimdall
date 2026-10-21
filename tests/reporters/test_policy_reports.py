from __future__ import annotations

import csv
import io
import json
from dataclasses import replace
from html import escape

from secassess.core import (
    AssessmentPolicy,
    ReferenceSelector,
    ReviewDecision,
    ScanResult,
    Status,
    apply_policy,
)
from secassess.reporters import get_reporter


def test_policy_json_includes_original_outcomes_and_redacted_evidence(
    sample_result: ScanResult,
) -> None:
    """REQ-0013-06, REQ-0013-07: structured audit data with effective summaries."""
    assessed = apply_policy(sample_result, AssessmentPolicy((ReferenceSelector("iso27001"),)))
    report = json.loads(get_reporter("json").render(assessed))
    assert report["summary"]["MANUAL"] == 4
    assert report["summary"]["FAIL"] == 0
    assert {f["assessment"]["original_status"] for f in report["findings"]} == {
        "PASS",
        "FAIL",
        "WARN",
    }
    assert all(f["status"] == "MANUAL" for f in report["findings"])
    assert all(f["assessment"]["source"] == "unmatched" for f in report["findings"])


def test_policy_report_audit_details_and_escape_review_text(sample_result: ScanResult) -> None:
    """REQ-0013-06, REQ-0013-07: every format exposes original status, source and reason."""
    reason = 'Approved | after review\n<script>alert("review")</script>'
    policy = AssessmentPolicy(
        (ReferenceSelector("iso27001"),),
        (ReviewDecision("test.high", Status.PASS, reason),),
    )
    assessed = apply_policy(sample_result, policy)
    output = get_reporter("html").render(assessed)
    assert "Assessment policy applied" in output
    assert "Original scanner status: <strong>FAIL</strong>" in output
    assert escape(reason) in output
    assert reason not in output
    assert "Assessment source: decision" in output

    markdown = get_reporter("markdown").render(assessed)
    assert "Original status | Assessment source | Assessment reason" in markdown
    assert "Approved \\| after review<br>" in markdown
    assert "FAIL | decision |" in markdown

    rows = list(csv.DictReader(io.StringIO(get_reporter("csv").render(assessed))))
    reviewed = [r for r in rows if r["assessment_source"] == "decision"]
    assert len(reviewed) == 3
    assert all(r["status"] == "PASS" for r in reviewed)
    assert all(r["assessment_reason"] == reason for r in reviewed)
    assert {r["original_status"] for r in reviewed} == {"PASS", "FAIL", "WARN"}

    sarif = json.loads(get_reporter("sarif").render(assessed))
    results = sarif["runs"][0]["results"]
    assert len(results) == len(sample_result.findings)
    assert {r["kind"] for r in results} == {"pass", "review"}
    assert all(r["level"] == "none" for r in results)
    assert all("assessment" in r["properties"] for r in results)
    assert {
        r["properties"]["assessment"]["reason"]
        for r in results
        if r["properties"]["assessment"]["source"] == "decision"
    } == {reason}


def test_sarif_policy_outcomes_have_correct_kinds(sample_result: ScanResult) -> None:
    """REQ-0013-07: manual findings and reviewed passes are not SARIF failures."""
    base = sample_result.findings[0]
    result = replace(
        sample_result,
        findings=tuple(replace(base, status=status, resource=status.value) for status in Status),
    )
    assessed = apply_policy(result, AssessmentPolicy((ReferenceSelector("CIS GCP"),)))
    results = json.loads(get_reporter("sarif").render(assessed))["runs"][0]["results"]
    by_status = {r["properties"]["status"]: r for r in results}
    for status, kind in {"PASS": "pass", "MANUAL": "review", "SKIPPED": "notApplicable"}.items():
        assert by_status[status]["kind"] == kind
        assert by_status[status]["level"] == "none"
    for status in ("FAIL", "WARN", "ERROR"):
        assert "kind" not in by_status[status]
        assert by_status[status]["level"] == "error"
