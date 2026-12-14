from __future__ import annotations

import base64
import hashlib
import re
from dataclasses import replace
from html import escape
from html.parser import HTMLParser

import pytest

from heimdall.core import (
    REDACTED,
    AnalysisUncertainty,
    CoverageNote,
    Finding,
    Reference,
    ScanResult,
    SecurityAnalysisResult,
    SecurityAnalysisStatus,
    SecurityClaim,
    Severity,
    Status,
)
from heimdall.reporters import HtmlReporter
from tests.conftest import FIXED_TIME


class Document(HTMLParser):
    def __init__(self, source: str) -> None:
        super().__init__()
        self.elements: list[tuple[str, dict[str, str | None]]] = []
        self.text: list[str] = []
        self.feed(source)

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.elements.append((tag, dict(attrs)))

    def handle_data(self, data: str) -> None:
        self.text.append(data)

    def attributes(self, tag: str) -> list[dict[str, str | None]]:
        return [attrs for name, attrs in self.elements if name == tag]


def test_html_document_is_standalone_and_deterministic(sample_result: ScanResult) -> None:
    """REQ-0012-02, REQ-0012-04: offline document, stable output and original order."""
    output = HtmlReporter().render(sample_result)
    assert output == HtmlReporter().render(sample_result)
    assert output.startswith('<!DOCTYPE html>\n<html lang="en">')
    assert output.endswith("</html>\n")
    document = Document(output)
    assert {"charset": "utf-8"} in document.attributes("meta")
    assert len(document.attributes("style")) == 1
    assert document.attributes("script") == [{}]
    assert not any(document.attributes(tag) for tag in ("link", "img", "iframe", "object"))
    script = output.split("<script>", 1)[1].split("</script>", 1)[0]
    digest = base64.b64encode(hashlib.sha256(script.encode()).digest()).decode("ascii")
    policy = next(
        attrs["content"]
        for attrs in document.attributes("meta")
        if attrs.get("http-equiv") == "Content-Security-Policy"
    )
    assert policy is not None
    assert f"script-src 'sha256-{digest}'" in policy
    assert "default-src 'none'" in policy
    assert "innerHTML" not in script
    assert "eval(" not in script
    rows = [attrs for attrs in document.attributes("tr") if "data-status" in attrs]
    assert [row["data-status"] for row in rows] == [f.status.value for f in sample_result.findings]
    assert len(document.attributes("details")) == len(sample_result.findings)
    text = "".join(document.text)
    for finding in sample_result.findings:
        for value in (finding.check_id, finding.resource, finding.message, finding.remediation):
            assert value in text
    assert "CIS GCP v5.0.0 1.4" in text
    assert "https://example.test/cis" in text
    assert REDACTED in text
    assert '"abc"' not in text


def test_html_summary_counts_every_outcome_and_only_failed_severities() -> None:
    """REQ-0012-03: errors/skips/manual/warnings are never counted as passes."""
    findings = [
        Finding(f"test.{status.value}", status, severity, "res/shared", "message")
        for status in Status
        for severity in Severity
    ]
    findings.append(Finding("test.no-resource", Status.ERROR, Severity.HIGH, "", "denied"))
    result = ScanResult(FIXED_TIME, FIXED_TIME, ("test.one", "test.two"), findings)
    output = HtmlReporter().render(result)
    for status in Status:
        count = 6 if status is Status.ERROR else 5
        assert (
            f'data-summary-status="{status.value}"><span class="badge {status.value}">'
            f"{status.value}</span><strong>{count}</strong>"
        ) in output
    meters = Document(output).attributes("meter")
    assert {m["aria-label"] for m in meters} == {f"{s.value} failed findings" for s in Severity}
    assert all(m["value"] == "1" for m in meters)
    assert "<strong>2</strong> checks executed" in output
    assert "<strong>31</strong> findings" in output
    assert "<strong>1</strong> unique resources" in output
    assert output.count(f"<time>{FIXED_TIME.isoformat()}</time>") == 2


def test_html_empty_scan_and_optional_fields() -> None:
    """REQ-0012-03, REQ-0012-04, REQ-0012-07: explicit empty states, no division by zero."""
    output = HtmlReporter().render(ScanResult(FIXED_TIME, FIXED_TIME))
    assert '<p id="empty" class="empty">No findings to display.</p>' in output
    assert "<strong>0</strong> checks executed" in output
    assert "<strong>0</strong> findings" in output
    assert "<strong>0</strong> unique resources" in output
    assert all(m["value"] == "0" and m["max"] == "1" for m in Document(output).attributes("meter"))
    finding = Finding("test.empty", Status.SKIPPED, Severity.INFO, "", "")
    output = HtmlReporter().render(ScanResult(FIXED_TIME, FIXED_TIME, (), (finding,)))
    assert "No remediation provided." in output
    assert "No references provided." in output
    assert "<pre>{}</pre>" in output


@pytest.mark.parametrize(
    ("url", "linked"),
    [
        ("https://example.test/control?a=1&b=2", True),
        ('HTTP://example.test/"quoted"', True),
        ("javascript:alert(1)", False),
        ("data:text/html,<script>alert(1)</script>", False),
        ("file:///etc/passwd", False),
        ("//example.test/control", False),
        (" javaScript:alert(1)", False),
        ("https:\n//example.test", False),
    ],
)
def test_html_escapes_all_finding_content_and_restricts_links(url: str, linked: bool) -> None:
    """REQ-0012-06: no executable data, unsafe links, attribute breakout or secrets."""
    payload = '</script><script>alert("x")</script><img src=x onerror="alert(1)"> & \u00e9'
    finding = Finding(
        check_id=payload,
        status=Status.FAIL,
        severity=Severity.CRITICAL,
        resource=payload,
        message=payload,
        remediation=payload,
        evidence={"value": payload, "nested": {"api_key": "DO-NOT-RENDER"}},
        references=(Reference(payload, payload, version=payload, url=url),),
    )
    output = HtmlReporter().render(ScanResult(FIXED_TIME, FIXED_TIME, (), (finding,)))
    document = Document(output)
    assert not document.attributes("img")
    assert len(document.attributes("script")) == 1
    assert payload not in output
    assert escape(payload) in output
    assert payload in "".join(document.text)
    assert "DO-NOT-RENDER" not in output
    assert REDACTED in output
    assert len(document.attributes("a")) == int(linked)
    if linked:
        assert document.attributes("a") == [{"href": url, "rel": "noreferrer"}]
    else:
        assert url in "".join(document.text)
    assert not any(
        key.startswith("on") for _, attributes in document.elements for key in attributes
    )


def test_html_static_fallback_and_accessible_interaction_hooks(sample_result: ScanResult) -> None:
    """REQ-0012-05, REQ-0012-07: progressive enhancement; browser-tested interactions."""
    output = HtmlReporter().render(sample_result)
    document = Document(output)
    assert document.attributes("noscript")
    assert all("hidden" not in attrs for attrs in document.attributes("tr"))
    assert all(attrs.get("aria-sort") == "none" for attrs in document.attributes("th"))
    assert {attrs["for"] for attrs in document.attributes("label")} == {
        "search",
        "status",
        "severity",
        "engine-0",
        "provider-0",
    }
    controls = [
        attrs for _, attrs in document.elements if attrs.get("id") in ("filters", "pagination")
    ]
    assert len(controls) == 2
    assert all("hidden" in attrs for attrs in controls)
    assert 'aria-live="polite"' in output
    assert "const pageSize = 50;" in output
    assert re.search(r"@media print.*?tbody tr\[hidden\].*?table-row", output, re.DOTALL)


def test_html_analysis_links_have_targets_beyond_first_page(sample_result: ScanResult) -> None:
    """REQ-0021-10, REQ-0021-15: source links resolve to original static finding rows."""
    findings = tuple(
        replace(sample_result.findings[0], resource=f"synthetic-{index}") for index in range(101)
    )
    claim = SecurityClaim(
        "C00001",
        "Review findings",
        "A possible concern.",
        "Evidence needs review.",
        AnalysisUncertainty.TENTATIVE,
        ("F00001", "F00075"),
    )
    analysis = SecurityAnalysisResult(
        SecurityAnalysisStatus.COMPLETE,
        "model",
        "model",
        "5",
        "20.1",
        "1",
        claims=(claim,),
        coverage_notes=(CoverageNote("check_error", "Check failed.", source_refs=("F00101",)),),
    )
    document = Document(
        HtmlReporter().render(replace(sample_result, findings=findings, security_analysis=analysis))
    )
    rows = {attrs.get("id") for attrs in document.attributes("tr")}
    links = {attrs.get("href") for attrs in document.attributes("a")}
    for ref in ("F00001", "F00075", "F00101"):
        assert f"finding-{ref}" in rows
        assert f"#finding-{ref}" in links
