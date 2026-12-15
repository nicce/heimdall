from __future__ import annotations

import csv
import io
import json
from dataclasses import replace
from html import unescape

import pytest

from heimdall.core import (
    REDACTED,
    AnalysisUncertainty,
    AttackChainHypothesis,
    AttackChainStep,
    ChainRelation,
    CoverageNote,
    Finding,
    ScanResult,
    SecurityAnalysisResult,
    SecurityAnalysisStatus,
    SecurityClaim,
    Severity,
    Status,
    TechniqueMapping,
)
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


def test_security_analysis_is_linked_and_separate_in_every_report(
    sample_result: ScanResult,
) -> None:
    """REQ-0021-03, REQ-0021-05, REQ-0021-06, REQ-0021-07, REQ-0021-10, REQ-0021-11."""
    claim = SecurityClaim(
        id="C00001",
        title="Possible configuration concern",
        summary="The source finding may increase exposure.",
        rationale="A reviewer should verify the relationship.",
        uncertainty=AnalysisUncertainty.TENTATIVE,
        source_refs=("F00001",),
        technique=TechniqueMapping("T1001", "Data Obfuscation"),
        condition_id="other",
        assumption="An <unverified> prerequisite.",
    )
    chain = AttackChainHypothesis(
        id="A00001",
        title="Possible exposure sequence",
        rationale="The link between observations is an assumption.",
        uncertainty=AnalysisUncertainty.INSUFFICIENT_EVIDENCE,
        steps=(
            AttackChainStep(
                "A configuration may create exposure.",
                ("F00001",),
                TechniqueMapping("T1001", "Data Obfuscation"),
            ),
            AttackChainStep(
                "A second finding may be relevant.",
                ("F00002",),
                relation_from_previous=ChainRelation.ASSUMPTION,
                assumption="Requires <unverified> access.",
            ),
        ),
    )
    analysis = SecurityAnalysisResult(
        SecurityAnalysisStatus.COMPLETE,
        "local-model",
        "local-model-v1",
        "1",
        "20.1",
        "1",
        claims=(claim,),
        attack_chains=(chain,),
        coverage_notes=(
            CoverageNote(
                "coverage_unavailable",
                "Provider execution coverage was not recorded; missing findings are not passes.",
            ),
        ),
    )
    result = replace(sample_result, security_analysis=analysis)

    json_report = json.loads(JsonReporter().render(result))
    assert json_report["security_analysis"]["review_status"] == "unreviewed"
    assert json_report["security_analysis"]["analyzer_version"] == "1"
    assert (
        json_report["security_analysis"]["coverage_notes"][0]["category"] == "coverage_unavailable"
    )
    assert json_report["findings"][0]["source_ref"] == "F00001"
    assert json_report["security_analysis"]["claims"][0]["source_refs"] == ["F00001"]
    assert {
        key: json_report["security_analysis"]["claims"][0][key]
        for key in ("status", "condition_id")
    } == {"status": "hypothesis", "condition_id": "other"}

    csv_rows = list(csv.DictReader(io.StringIO(CsvReporter().render(result))))
    assert {row["record_type"] for row in csv_rows} == {
        "finding",
        "security_analysis",
        "security_claim",
        "attack_chain",
    }
    assert all(len(row) == len(csv_rows[0]) for row in csv_rows)
    claim_row = next(row for row in csv_rows if row["record_type"] == "security_claim")
    assert json.loads(claim_row["analysis_json"])["source_refs"] == ["F00001"]
    assert json.loads(claim_row["analysis_json"])["assumption"] == "An <unverified> prerequisite."
    status_row = next(row for row in csv_rows if row["record_type"] == "security_analysis")
    assert json.loads(status_row["analysis_json"])["analyzer_version"] == "1"
    assert json.loads(status_row["analysis_json"])["coverage_notes"][0]["category"] == (
        "coverage_unavailable"
    )
    finding_rows = [row for row in csv_rows if row["record_type"] == "finding"]
    assert finding_rows[0]["source_ref"] == "F00001"

    markdown = MarkdownReporter().render(result)
    assert "## Cross-cutting security analysis" in markdown
    assert "**Analyzer version**: 1" in markdown
    assert "Potential attack-chain hypotheses" in markdown
    assert "Prerequisites and assumptions:" in markdown
    assert "unreviewed and may be inaccurate" in markdown
    assert "Source ref |" in markdown
    assert "`F00001`" in markdown
    assert "(assumption)" in markdown
    assert "coverage_unavailable" in markdown

    sarif = json.loads(SarifReporter().render(result))["runs"][0]
    sarif_analysis = sarif["properties"]["security_analysis"]
    assert sarif_analysis["review_status"] == "unreviewed"
    assert {key: sarif_analysis["claims"][0][key] for key in ("status", "condition_id")} == {
        "status": "hypothesis",
        "condition_id": "other",
    }
    assert sarif_analysis["analyzer_version"] == "1"
    assert sarif_analysis["coverage_notes"][0]["category"] == "coverage_unavailable"
    assert sarif_analysis["source_findings"][0]["source_ref"] == "F00001"
    assert any("source_ref" in item["properties"] for item in sarif["results"])

    html = HtmlReporter().render(result)
    assert "Cross-cutting security analysis" in html
    assert "Analyzer version: 1" in html
    assert 'id="finding-F00001"' in html
    assert 'href="#finding-F00001"' in html
    assert "does not affect scan status" in html
    assert "coverage_unavailable" in html
    assert "An &lt;unverified&gt; prerequisite." in html
    assert "may be inaccurate" in html


def test_chain_techniques_and_assumptions_are_reported(sample_result: ScanResult) -> None:
    """REQ-0021-17: each chain step retains its technique, sources and assumptions."""
    step = AttackChainStep(
        "Potential service access.",
        ("F00001",),
        TechniqueMapping("T1190", "Exploit Public-Facing Application"),
        assumption="An <unverified> vulnerability exists.",
    )
    chain = AttackChainHypothesis(
        "A00001", "Possible sequence", "Unverified.", AnalysisUncertainty.TENTATIVE, (step, step)
    )
    analysis = SecurityAnalysisResult(
        SecurityAnalysisStatus.COMPLETE,
        "model",
        "model",
        "13",
        "20.1",
        "5",
        attack_chains=(chain,),
    )
    result = replace(sample_result, security_analysis=analysis)
    json_step = json.loads(JsonReporter().render(result))["security_analysis"]["attack_chains"][0][
        "steps"
    ][0]
    assert json_step["technique"]["id"] == "T1190"
    assert json_step["source_refs"] == ["F00001"]
    assert json_step["assumption"] == "An <unverified> vulnerability exists."
    csv_rows = list(csv.DictReader(io.StringIO(CsvReporter().render(result))))
    csv_chain = next(row for row in csv_rows if row["record_type"] == "attack_chain")
    assert json.loads(csv_chain["analysis_json"])["steps"][0] == json_step
    sarif = json.loads(SarifReporter().render(result))["runs"][0]
    assert sarif["properties"]["security_analysis"]["attack_chains"][0]["steps"][0] == json_step
    html = HtmlReporter().render(result)
    assert 'href="https://attack.mitre.org/techniques/T1190/"' in html
    assert "An &lt;unverified&gt; vulnerability exists." in html
    markdown = MarkdownReporter().render(result)
    assert "[T1190](https://attack.mitre.org/techniques/T1190/)" in markdown
    assert "Assumption: An &lt;unverified&gt; vulnerability exists\\." in markdown


def test_model_text_and_version_cannot_inject_markdown_or_html(sample_result: ScanResult) -> None:
    """REQ-0021-10: untrusted analysis text and model metadata cannot add active content."""
    payload = '![image](https://example.test/scan) <img src="https://example.test"> attacker\'s'
    claim = SecurityClaim(
        "C00001", payload, payload, payload, AnalysisUncertainty.TENTATIVE, ("F00001",)
    )
    analysis = SecurityAnalysisResult(
        SecurityAnalysisStatus.COMPLETE,
        "model",
        payload,
        "1",
        "20.1",
        "1",
        claims=(claim,),
    )

    markdown = MarkdownReporter().render(replace(sample_result, security_analysis=analysis))

    assert payload not in markdown
    assert "\\!\\[image\\]\\(https&#58;//example\\.test/scan\\)" in markdown
    assert "&lt;img src=&quot;https&#58;//example\\.test&quot;&gt;" in markdown
    assert "attacker's" in unescape(markdown)
    assert "&\\#x27;" not in markdown


def test_sarif_analysis_preserves_manual_finding_evidence(sample_result: ScanResult) -> None:
    """REQ-0021-03, REQ-0021-10: manual sources remain reviewable and sanitized."""
    finding = Finding(
        "test.manual",
        Status.MANUAL,
        Severity.HIGH,
        "synthetic/resource",
        "Review this observation.",
        evidence={"observation": "synthetic evidence", "token": "synthetic secret"},
    )
    claim = SecurityClaim(
        "C00001",
        "Possible concern",
        "Summary",
        "Rationale",
        AnalysisUncertainty.TENTATIVE,
        ("F00001",),
    )
    analysis = SecurityAnalysisResult(
        SecurityAnalysisStatus.COMPLETE, "model", "model", "1", "20.1", "1", claims=(claim,)
    )
    result = replace(sample_result, findings=(finding,), security_analysis=analysis)

    run = json.loads(SarifReporter().render(result))["runs"][0]

    assert run["results"] == []
    analysis_data = run["properties"]["security_analysis"]
    assert analysis_data["claims"][0]["source_refs"] == ["F00001"]
    assert analysis_data["source_findings"] == [{**finding.to_dict(), "source_ref": "F00001"}]
    assert analysis_data["source_findings"][0]["evidence"]["token"] == REDACTED


def test_partial_analysis_and_reason_are_visible_in_every_report(sample_result: ScanResult) -> None:
    """REQ-0021-13, REQ-0021-17: omitted invalid hypotheses are not hidden."""
    reason = "1 model-proposed condition omitted because its mapping is invalid."
    analysis = SecurityAnalysisResult(
        SecurityAnalysisStatus.PARTIAL, "model", "model", "12", "20.1", "4", reason=reason
    )
    result = replace(sample_result, security_analysis=analysis)

    json_analysis = json.loads(JsonReporter().render(result))["security_analysis"]
    assert (json_analysis["status"], json_analysis["reason"]) == ("partial", reason)
    csv_rows = list(csv.DictReader(io.StringIO(CsvReporter().render(result))))
    csv_status = next(row for row in csv_rows if row["record_type"] == "security_analysis")
    assert json.loads(csv_status["analysis_json"])["reason"] == reason
    sarif = json.loads(SarifReporter().render(result))["runs"][0]
    assert sarif["properties"]["security_analysis"]["reason"] == reason
    for document in (MarkdownReporter().render(result), HtmlReporter().render(result)):
        assert "partial" in document
        assert reason in document
