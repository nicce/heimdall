from __future__ import annotations

import csv
import io
import json
from dataclasses import replace
from datetime import UTC, datetime
from html import escape

from heimdall.core import ScanResult
from heimdall.core.runner import Assessment, ProviderRun
from heimdall.reporters import get_reporter
from tests.reporters.test_html import Document

FORMATS = ("json", "csv", "markdown", "sarif", "html")
NOW = datetime(2026, 1, 1, tzinfo=UTC)


def _single(sample_result: ScanResult) -> ScanResult:
    providers = ("gcp", "github", "gcp", "")
    findings = tuple(
        replace(f, provider=p) for f, p in zip(sample_result.findings, providers, strict=True)
    )
    return replace(sample_result, findings=findings)


def _combined(sample_result: ScanResult) -> ScanResult:
    runs = (
        ProviderRun(
            provider="gcp",
            state="completed",
            requested_scope={"projects": ["p|1"]},
            resolved_scope={"projects": ["p|1"]},
            started_at=NOW,
            finished_at=NOW,
            checks=("test.high",),
            counts={"FAIL": 1},
        ),
        ProviderRun(provider="github", state="failed", reason='boom <script>"x"'),
        ProviderRun(provider="gke", state="not_selected", reason="no scope"),
    )
    return replace(
        _single(sample_result), assessment=Assessment(providers=runs, completeness="partial")
    )


def test_provider_is_explicit_in_every_format(sample_result: ScanResult) -> None:
    """REQ-0017-14, REQ-0017-17: provider is first-class; empty is never guessed."""
    result = _single(sample_result)
    expected = [f.provider for f in result.findings]
    data = json.loads(get_reporter("json").render(result))
    assert [f["provider"] for f in data["findings"]] == expected
    assert "assessment" not in data  # REQ-0017-22
    rows = list(csv.DictReader(io.StringIO(get_reporter("csv").render(result))))
    assert [r["provider"] for r in rows] == expected
    assert "record_type" not in rows[0]
    markdown = get_reporter("markdown").render(result)
    assert " Provider |" in markdown
    assert "## Assessment" not in markdown
    sarif = json.loads(get_reporter("sarif").render(result))
    reported = [r["properties"]["provider"] for r in sarif["runs"][0]["results"]]
    assert reported == [f.provider for f in result.findings if f.status.value != "PASS"][
        : len(reported)
    ] or set(reported) <= set(expected)
    assert sarif["runs"][0]["invocations"][0]["executionSuccessful"] is True
    html = get_reporter("html").render(result)
    rows_html = [a for a in Document(html).attributes("tr") if "data-provider" in a]
    assert [a["data-provider"] for a in rows_html] == expected
    assert "Provider summary" not in html


def test_combined_metadata_in_every_format(sample_result: ScanResult) -> None:
    """REQ-0017-13, REQ-0017-17: failed/empty providers are visible without findings."""
    result = _combined(sample_result)
    data = json.loads(get_reporter("json").render(result))
    assert data["assessment"] == result.assessment.to_dict()  # type: ignore[union-attr]
    assert {r["provider"] for r in data["assessment"]["providers"]} == {"gcp", "github", "gke"}

    rows = list(csv.DictReader(io.StringIO(get_reporter("csv").render(result))))
    kinds = [r["record_type"] for r in rows]
    assert kinds == ["assessment", *["provider"] * 3, *["finding"] * len(result.findings)]
    assert rows[0]["completeness"] == "partial"
    gke = next(r for r in rows if r["record_type"] == "provider" and r["provider"] == "gke")
    assert gke["state"] == "not_selected"
    assert json.loads(rows[1]["requested_scope"]) == {"projects": ["p|1"]}
    assert rows[1]["executed_checks"] == "test.high"

    markdown = get_reporter("markdown").render(result)
    assert "**Completeness**: partial" in markdown
    assert "not_selected" in markdown
    assert "boom <script>" in markdown

    sarif = json.loads(get_reporter("sarif").render(result))
    assert result.assessment is not None
    assert sarif["runs"][0]["properties"]["assessment"] == result.assessment.to_dict()
    invocation = sarif["runs"][0]["invocations"][0]
    assert invocation["executionSuccessful"] is False
    assert invocation["properties"]["assessment"]["completeness"] == "partial"

    html = get_reporter("html").render(result)
    assert "Provider summary" in html
    assert "not_selected" in html
    assert '<script>"x"' not in html
    assert escape('boom <script>"x"') in html


def test_complete_assessment_is_not_claimed_as_passing(sample_result: ScanResult) -> None:
    """REQ-0017-15, REQ-0017-18"""
    result = replace(
        _combined(sample_result),
        assessment=Assessment(providers=(), completeness="complete"),
    )
    html = get_reporter("html").render(result)
    assert "does not imply all checks passed" in html
    sarif = json.loads(get_reporter("sarif").render(result))
    assert sarif["runs"][0]["invocations"][0]["executionSuccessful"] is True


def test_provider_filter_matches_engine_filter_structure(sample_result: ScanResult) -> None:
    """REQ-0017-18: providers group mirrors engines in single and combined HTML."""
    for result in (_single(sample_result), _combined(sample_result)):
        output = get_reporter("html").render(result)
        document = Document(output)
        boxes = [
            a
            for a in document.attributes("input")
            if a.get("type") == "checkbox" and (a.get("id") or "").startswith("provider-")
        ]
        assert [a["value"] for a in boxes] == sorted({f.provider for f in result.findings})
        assert all("checked" in a for a in boxes)
        assert "<legend>Providers</legend>" in output
        assert 'class="provider-option"' in output
        assert "selectedProviders.has(row.dataset.provider)" in output
        assert "providers.forEach(input => { input.checked = true; });" in output
        assert "...engines, ...providers" in output
        labels = {a["for"] for a in document.attributes("label")}
        assert all(a["id"] in labels for a in boxes)
    empty = get_reporter("html").render(replace(_single(sample_result), findings=()))
    assert "No providers" in empty


def test_provider_values_are_escaped(sample_result: ScanResult) -> None:
    """REQ-0017-17: provider values are data, not HTML."""
    custom = 'x"><img src=x onerror="alert(1)">'
    result = replace(
        sample_result,
        findings=tuple(replace(f, provider=custom) for f in sample_result.findings),
    )
    output = get_reporter("html").render(result)
    assert custom not in output
    assert not Document(output).attributes("img")


def test_provider_summaries_expose_full_run_shape(sample_result: ScanResult) -> None:
    """REQ-0017-13, REQ-0017-17, REQ-0017-18: scope, timing, checks, counts, reason."""
    result = _combined(sample_result)
    markdown = get_reporter("markdown").render(result)
    assert (
        "| Provider | State | Requested scope | Resolved scope | Started | Finished "
        "| Checks | Counts | Reason |"
    ) in markdown
    gcp_row = next(line for line in markdown.splitlines() if line.startswith("| gcp | completed"))
    assert '{"projects": ["p\\|1"]}' in gcp_row
    assert NOW.isoformat() in gcp_row
    assert "test.high" in gcp_row
    assert "FAIL=1" in gcp_row
    github_row = next(line for line in markdown.splitlines() if line.startswith("| github |"))
    assert "failed" in github_row
    assert "boom <script>" in github_row

    html = get_reporter("html").render(result)
    for heading in ("Requested scope", "Resolved scope", "Started", "Finished", "Status counts"):
        assert f">{heading}</th>" in html
    assert "<li><code>test.high</code></li>" in html
    assert 'data-provider-counts="FAIL: 1"' in html
    assert escape(json.dumps({"projects": ["p|1"]}, sort_keys=True)) in html
    assert escape(NOW.isoformat()) in html
    assert escape('boom <script>"x"') in html


def test_provider_filter_wiring_resets_pagination_and_combines(sample_result: ScanResult) -> None:
    """REQ-0017-18: provider checkboxes share the engine input handler, AND filter, reset."""
    script = get_reporter("html").render(_combined(sample_result))
    assert 'control.addEventListener("input", () => { pageIndex = 0; update(); });' in script
    assert "[search, status, severity, ...engines, ...providers]" in script
    assert "(!query || text.includes(query)) &&" in script
    assert "selectedEngines.has(row.dataset.engine) &&" in script
    assert "selectedProviders.has(row.dataset.provider)" in script
    assert "providers.filter(input => input.checked)" in script
    assert "providers.forEach(input => { input.checked = true; });" in script
