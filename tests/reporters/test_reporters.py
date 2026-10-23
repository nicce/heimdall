from __future__ import annotations

import csv
import io
import json

import pytest

from heimdall.core import REDACTED, Finding, ScanResult, Severity, Status
from heimdall.reporters import (
    CsvReporter,
    HtmlReporter,
    JsonReporter,
    MarkdownReporter,
    SarifReporter,
    available_reporters,
    get_reporter,
)
from tests.conftest import FIXED_TIME


@pytest.mark.parametrize(
    ("name", "cls", "ext"),
    [
        ("json", JsonReporter, "json"),
        ("markdown", MarkdownReporter, "md"),
        ("csv", CsvReporter, "csv"),
        ("sarif", SarifReporter, "sarif"),
        ("html", HtmlReporter, "html"),
    ],
)
def test_get_reporter(name: str, cls: type, ext: str, sample_result: ScanResult) -> None:
    """REQ-0001-40"""
    reporter = get_reporter(name)
    assert isinstance(reporter, cls)
    assert reporter.name == name
    assert reporter.file_extension == ext
    assert isinstance(reporter.render(sample_result), str)


def test_get_unknown_reporter_lists_available() -> None:
    """REQ-0001-40"""
    assert available_reporters() == ["csv", "html", "json", "markdown", "sarif"]
    with pytest.raises(ValueError, match="csv, html, json, markdown, sarif"):
        get_reporter("xml")


def test_json_reporter(sample_result: ScanResult) -> None:
    """REQ-0001-41"""
    output = JsonReporter().render(sample_result)
    data = json.loads(output)
    assert list(data) == sorted(data)
    assert set(data) == {"started_at", "finished_at", "checks", "summary", "findings"}
    assert data["started_at"] == "2026-01-01T12:00:00+00:00"
    assert data["checks"] == ["test.high", "test.medium"]
    assert data["summary"]["PASS"] == 2
    assert data["summary"]["FAIL"] == 1
    fail = next(f for f in data["findings"] if f["status"] == "FAIL")
    assert fail["severity"] == "HIGH"
    assert fail["evidence"] == {"role": "roles/owner", "token": REDACTED}
    assert fail["references"][0]["control_id"] == "1.4"
    assert JsonReporter().render(sample_result) == output


def test_markdown_reporter(sample_result: ScanResult) -> None:
    """REQ-0001-42"""
    output = MarkdownReporter().render(sample_result)
    assert "## Summary" in output
    assert "| PASS | 2 |" in output
    assert "| FAIL | 1 |" in output
    assert "## Findings" in output
    assert "projects/bad\\|pipe" in output
    assert "Line one<br>line two" in output
    assert "CIS GCP v5.0.0 1.4" in output
    assert "Fix it." in output
    findings_rows = [line for line in output.splitlines() if line.startswith("| `test.")]
    assert len(findings_rows) == len(sample_result.findings)
    for row in findings_rows:
        assert row.count(" | ") == 8


def test_csv_reporter(sample_result: ScanResult) -> None:
    """REQ-0001-43"""
    rows = list(csv.reader(io.StringIO(CsvReporter().render(sample_result))))
    assert rows[0] == [
        "check_id",
        "status",
        "severity",
        "resource",
        "message",
        "references",
        "remediation",
        "engine",
        "provider",
    ]
    assert len(rows) == 1 + len(sample_result.findings)
    fail = next(r for r in rows[1:] if r[1] == "FAIL")
    assert fail[3] == "projects/bad|pipe"
    assert fail[4] == "Line one\nline two"
    assert fail[5] == "CIS GCP v5.0.0 1.4"
    assert fail[6] == "Fix it."


def test_sarif_reporter(sample_result: ScanResult) -> None:
    """REQ-0001-44"""
    sarif = json.loads(SarifReporter().render(sample_result))
    assert sarif["version"] == "2.1.0"
    assert "sarif-2.1.0" in sarif["$schema"]
    run = sarif["runs"][0]
    rules = run["tool"]["driver"]["rules"]
    assert [r["id"] for r in rules] == ["test.high", "test.medium"]
    assert rules[0]["helpUri"] == "https://example.test/cis"
    assert rules[0]["help"]["text"] == "Fix it."
    results = run["results"]
    assert sorted(r["properties"]["status"] for r in results) == ["FAIL", "WARN"]
    for result in results:
        assert result["ruleId"] == rules[result["ruleIndex"]]["id"]
        assert result["level"] == "error"
    fail = next(r for r in results if r["properties"]["status"] == "FAIL")
    assert fail["locations"][0]["logicalLocations"][0]["fullyQualifiedName"] == (
        "projects/bad|pipe"
    )


@pytest.mark.parametrize(
    ("severity", "level"),
    [
        ("CRITICAL", "error"),
        ("HIGH", "error"),
        ("MEDIUM", "warning"),
        ("LOW", "note"),
        ("INFO", "note"),
    ],
)
def test_sarif_level_mapping(severity: str, level: str) -> None:
    """REQ-0001-44"""
    finding = Finding("test.sev", Status.ERROR, Severity(severity), "", "boom")
    result = ScanResult(FIXED_TIME, FIXED_TIME, ("test.sev",), (finding,))
    sarif = json.loads(SarifReporter().render(result))
    sarif_result = sarif["runs"][0]["results"][0]
    assert sarif_result["level"] == level
    assert "locations" not in sarif_result
