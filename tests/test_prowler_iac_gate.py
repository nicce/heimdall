from __future__ import annotations

import json
from pathlib import Path

import pytest

from scripts.prowler_iac_gate import evaluate_report


@pytest.mark.parametrize(
    ("severity", "expected"),
    [("Low", 0), ("Medium", 0), ("High", 1), ("Critical", 1)],
)
def test_passing_threshold(tmp_path: Path, severity: str, expected: int) -> None:
    """REQ-0020-03: only high and critical IaC failures block."""
    report = tmp_path / "report.json"
    report.write_text(
        json.dumps(
            [
                {
                    "status_code": "FAIL",
                    "severity": severity,
                    "finding_info": {"title": "Finding", "analytic": {"uid": "RULE-1"}},
                }
            ]
        )
    )
    assert evaluate_report(report, 3) == expected


@pytest.mark.parametrize(
    ("contents", "exit_code"),
    [
        ("not json", 0),
        ("[]", 0),
        ('[{"status_code": "FAIL", "severity": "Unknown"}]', 3),
        ('[{"status_code": "ERROR", "severity": "High"}]', 3),
        ('[{"status_code": "FAIL", "severity": "Low"}]', 0),
        ('[{"status_code": "PASS", "severity": "High"}]', 3),
        ('[{"status_code": "PASS", "severity": "High"}]', 1),
    ],
)
def test_invalid_scan_fails_closed(tmp_path: Path, contents: str, exit_code: int) -> None:
    """REQ-0020-03: malformed, incomplete or failed scans never pass."""
    report = tmp_path / "report.json"
    report.write_text(contents)
    with pytest.raises(ValueError, match=r"Prowler|Invalid"):
        evaluate_report(report, exit_code)


def test_missing_report_fails_closed(tmp_path: Path) -> None:
    """REQ-0020-03: missing output is an error."""
    with pytest.raises(ValueError, match="Cannot read"):
        evaluate_report(tmp_path / "missing.json", 0)
