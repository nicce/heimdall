from __future__ import annotations

import csv
import io
import json
from dataclasses import replace
from html import escape

from heimdall.core import (
    AssessmentPolicy,
    ReferenceSelector,
    ScanResult,
    apply_policy,
)
from heimdall.reporters import get_reporter
from tests.reporters.test_html import Document


def test_every_report_format_includes_engine(sample_result: ScanResult) -> None:
    """REQ-0015-02: engine is structured/visible in all five report formats."""
    findings = tuple(
        replace(f, engine=engine)
        for f, engine in zip(
            sample_result.findings, ("prowler", "analyzers", "native", "custom"), strict=True
        )
    )
    result = replace(sample_result, findings=findings)
    data = json.loads(get_reporter("json").render(result))
    assert [f["engine"] for f in data["findings"]] == [f.engine for f in findings]
    rows = list(csv.DictReader(io.StringIO(get_reporter("csv").render(result))))
    assert [row["engine"] for row in rows] == [f.engine for f in findings]
    markdown = get_reporter("markdown").render(result)
    assert " Engine |" in markdown
    for finding in findings:
        assert f" {finding.engine} |" in markdown
    sarif = json.loads(get_reporter("sarif").render(result))
    assert [r["properties"]["engine"] for r in sarif["runs"][0]["results"]] == [
        "prowler",
        "analyzers",
    ]
    document = Document(get_reporter("html").render(result))
    rows_html = [attrs for attrs in document.attributes("tr") if "data-engine" in attrs]
    assert [attrs["data-engine"] for attrs in rows_html] == [f.engine for f in findings]
    assert "<button" in get_reporter("html").render(result)
    assert "Engine" in "".join(document.text)


def test_engine_checkboxes_are_sorted_checked_and_safe(sample_result: ScanResult) -> None:
    """REQ-0015-03, REQ-0015-05: custom values are data, not HTML; no synthetic All."""
    custom = 'custom"><img src=x onerror="alert(1)"> & extra'
    findings = tuple(
        replace(f, engine=engine)
        for f, engine in zip(
            sample_result.findings, ("prowler", "native", custom, "native"), strict=True
        )
    )
    result = replace(sample_result, findings=findings)
    output = get_reporter("html").render(result)
    document = Document(output)
    checkboxes = [
        attrs
        for attrs in document.attributes("input")
        if attrs.get("type") == "checkbox" and (attrs.get("id") or "").startswith("engine-")
    ]
    assert [attrs["value"] for attrs in checkboxes] == sorted({f.engine for f in findings})
    assert all("checked" in attrs for attrs in checkboxes)
    assert all(attrs["value"] != "all" for attrs in checkboxes)
    assert not document.attributes("img")
    assert escape(custom) in output
    assert custom not in output
    labels = {attrs["for"] for attrs in document.attributes("label")}
    assert all(attrs["id"] in labels for attrs in checkboxes)
    assert "<legend>Engines</legend>" in output
    assert all("hidden" not in attrs for attrs in document.attributes("tr"))
    empty = get_reporter("html").render(replace(result, findings=()))
    assert "No engines" in empty
    assert not [
        attrs for attrs in Document(empty).attributes("input") if attrs.get("type") == "checkbox"
    ]


def test_policy_keeps_engine_without_changing_assessment(sample_result: ScanResult) -> None:
    """REQ-0015-06: engine survives reassessment and all policy-enabled reporters."""
    result = replace(
        sample_result,
        findings=tuple(replace(f, engine="prowler") for f in sample_result.findings),
    )
    policy = AssessmentPolicy((ReferenceSelector("iso27001"),))
    assessed = apply_policy(result, policy)
    baseline = apply_policy(sample_result, policy)
    assert assessed.summary() == baseline.summary()
    assert assessed.has_failures() == baseline.has_failures()
    assert all(f.engine == "prowler" for f in assessed.findings)
    assert [f.assessment for f in assessed.findings] == [f.assessment for f in baseline.findings]
    assert all(f.engine == "prowler" for f in apply_policy(assessed, policy).findings)
    for name in ("json", "csv", "markdown", "sarif", "html"):
        assert "prowler" in get_reporter(name).render(assessed)
