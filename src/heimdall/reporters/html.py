"""Dependency-free, offline HTML assessment dashboard."""

from __future__ import annotations

import base64
import hashlib
import json
from collections import Counter
from html import escape
from typing import ClassVar

from heimdall.core.models import Finding, Reference, Severity, Status
from heimdall.core.runner import ScanResult
from heimdall.core.security_analysis import SecurityAnalysisResult, source_finding_ref

_STYLES = """
:root {
  color-scheme: dark;
  --bg: #0b1220; --panel: #131e30; --border: #2b3b52;
  --text: #e8eef7; --muted: #a7b7cc; --accent: #70d8ca;
}
* { box-sizing: border-box; }
body {
  margin: 0; background: var(--bg); color: var(--text);
  font: 14px/1.6 system-ui, -apple-system, sans-serif;
}
main { max-width: 1600px; margin: auto; padding: 32px; }
header { border-bottom: 1px solid var(--border); padding-bottom: 24px; }
.brand { color: var(--accent); font-weight: 750; letter-spacing: .14em; }
.eyebrow { color: var(--muted); text-transform: uppercase; letter-spacing: .1em; }
h1 { font-size: clamp(26px, 4vw, 38px); margin: 8px 0; line-height: 1.2; }
h2 { font-size: 20px; margin: 0 0 16px; }
p { margin: 8px 0; }
.muted, .metadata { color: var(--muted); }
.metadata { display: flex; flex-wrap: wrap; gap: 12px 28px; margin-top: 16px; }
.metrics { display: grid; grid-template-columns: repeat(6, 1fr); gap: 12px; margin: 24px 0; }
.card, .panel { background: var(--panel); border: 1px solid var(--border); border-radius: 12px; }
.card { padding: 18px; border-top: 3px solid var(--tone); }
.card strong { display: block; font-size: 30px; line-height: 1.3; margin-top: 8px; }
.panel { padding: 24px; margin-bottom: 24px; }
.PASS { --tone: #70dfb3; }
.FAIL, .CRITICAL { --tone: #ff8c99; }
.WARN, .HIGH { --tone: #ffb580; }
.ERROR, .MEDIUM { --tone: #f5d67b; }
.SKIPPED, .LOW { --tone: #a9c4ef; }
.MANUAL, .INFO { --tone: #c8b4f5; }
.badge {
  display: inline-block; padding: 2px 9px; border: 1px solid var(--tone);
  border-radius: 5px; color: var(--tone); font-size: 12px; font-weight: 700;
}
.severity-grid { display: grid; grid-template-columns: repeat(5, 1fr); gap: 24px; }
.severity-label { display: flex; justify-content: space-between; color: var(--tone); }
meter { display: block; width: 100%; height: 12px; margin-top: 8px; }
meter::-webkit-meter-bar { background: var(--bg); border: 0; }
meter::-webkit-meter-optimum-value { background: var(--tone); }
meter::-moz-meter-bar { background: var(--tone); }
.toolbar { display: flex; flex-wrap: wrap; gap: 12px; align-items: end; margin: 20px 0; }
label { display: grid; gap: 6px; color: var(--muted); }
fieldset { border: 1px solid var(--border); border-radius: 6px; margin: 0; padding: 8px 12px; }
legend { color: var(--muted); padding: 0 4px; }
.engine-options, .provider-options { display: flex; flex-wrap: wrap; gap: 12px; }
.engine-option, .provider-option { display: flex; align-items: center; overflow-wrap: anywhere; }
.engine-option input, .provider-option input { accent-color: var(--accent); }
.search { flex: 1; min-width: 200px; }
input, select, button {
  font: inherit; color: var(--text); background: var(--bg);
  border: 1px solid var(--border); border-radius: 6px; padding: 9px 12px;
}
button { cursor: pointer; }
button:hover:not(:disabled) { border-color: var(--accent); }
button:disabled { opacity: .45; cursor: default; }
:focus-visible { outline: 2px solid var(--accent); outline-offset: 3px; }
.table-scroll { overflow-x: auto; }
table { width: 100%; border-collapse: collapse; text-align: left; }
caption { text-align: left; color: var(--muted); padding-bottom: 12px; }
th, td { border-bottom: 1px solid var(--border); padding: 14px 12px; vertical-align: top; }
th { font-size: 12px; text-transform: uppercase; color: var(--muted); white-space: nowrap; }
th button { font: inherit; text-transform: inherit; padding: 0; border: 0; background: none; }
th button:disabled { opacity: 1; }
th[aria-sort="ascending"] button::after { content: " +"; color: var(--accent); }
th[aria-sort="descending"] button::after { content: " -"; color: var(--accent); }
td { min-width: 105px; }
.provider-summary td, .provider-summary th { min-width: 0; }
td:nth-child(3), td:nth-child(4) { min-width: 190px; max-width: 320px; }
td:last-child { min-width: 300px; }
code, pre { font-family: ui-monospace, monospace; font-size: 12px; }
code, .message, .detail-text, li { overflow-wrap: anywhere; white-space: pre-wrap; }
.message { margin: 0; }
details { margin-top: 12px; }
summary { cursor: pointer; color: var(--accent); }
details h3 { font-size: 13px; margin: 16px 0 4px; }
pre { white-space: pre-wrap; overflow-wrap: anywhere; background: var(--bg); padding: 12px; }
ul { padding-left: 20px; }
a { color: var(--accent); }
.pagination {
  display: flex; gap: 12px; align-items: center; justify-content: end; margin-top: 20px;
}
.empty { text-align: center; padding: 32px; color: var(--muted); }
footer { text-align: center; color: var(--muted); padding-bottom: 24px; }
[hidden] { display: none !important; }
@media (max-width: 900px) {
  .metrics { grid-template-columns: repeat(3, 1fr); }
  .severity-grid { grid-template-columns: repeat(3, 1fr); }
}
@media (max-width: 560px) {
  main { padding: 16px; }
  .panel { padding: 16px; }
  .metrics, .severity-grid { grid-template-columns: repeat(2, 1fr); }
  .toolbar label { width: 100%; }
}
@media print {
  :root { color-scheme: light; --bg: white; --panel: white; --text: black; --muted: #333; }
  main { max-width: none; padding: 0; }
  .toolbar, .pagination, #result-count, #empty { display: none !important; }
  .table-scroll { overflow: visible; }
  tbody tr[hidden] { display: table-row !important; }
  td, td:nth-child(3), td:nth-child(4), td:last-child { min-width: 0; max-width: none; }
  .badge, .severity-label { color: black; }
  .panel, .card { break-inside: avoid; }
}
"""

_SCRIPT = """
(() => {
  const body = document.querySelector("#findings-table tbody");
  const headers = [...document.querySelectorAll("#findings-table th")];
  const rows = [...body.rows].map((row) => ({
    row,
    search: row.textContent.toLowerCase(),
    values: [
      Number(row.dataset.statusRank), Number(row.dataset.severityRank),
      row.cells[2].textContent.toLowerCase(), row.cells[3].textContent.toLowerCase(),
      row.cells[4].textContent.toLowerCase(), row.cells[5].textContent.toLowerCase(),
      row.querySelector(".message").textContent.toLowerCase()
    ]
  }));
  const search = document.querySelector("#search");
  const status = document.querySelector("#status");
  const severity = document.querySelector("#severity");
  const engines = [...document.querySelectorAll("#engines input")];
  const providers = [...document.querySelectorAll("#providers input")];
  const previous = document.querySelector("#previous");
  const next = document.querySelector("#next");
  const empty = document.querySelector("#empty");
  const count = document.querySelector("#result-count");
  let pageIndex = 0;
  let column = null;
  let direction = 1;
  const pageSize = 50;

  function matchingRows() {
    const query = search.value.trim().toLowerCase();
    const selectedEngines = new Set(
      engines.filter(input => input.checked).map(input => input.value)
    );
    const selectedProviders = new Set(
      providers.filter(input => input.checked).map(input => input.value)
    );
    const matches = rows.filter(({row, search: text}) =>
      (!query || text.includes(query)) &&
      (!status.value || row.dataset.status === status.value) &&
      (!severity.value || row.dataset.severity === severity.value) &&
      selectedEngines.has(row.dataset.engine) &&
      selectedProviders.has(row.dataset.provider)
    );
    if (column !== null) {
      matches.sort((a, b) => {
        const left = a.values[column], right = b.values[column];
        return (left < right ? -1 : left > right ? 1 : 0) * direction;
      });
    }
    return matches;
  }

  function clearFilters() {
    search.value = status.value = severity.value = "";
    engines.forEach(input => { input.checked = true; });
    providers.forEach(input => { input.checked = true; });
  }

  function update(targetRow = null) {
    let matches = matchingRows();
    let filtersCleared = false;
    if (targetRow && !matches.some(({row}) => row === targetRow)) {
      clearFilters();
      filtersCleared = true;
      matches = matchingRows();
    }
    if (targetRow) {
      const targetIndex = matches.findIndex(({row}) => row === targetRow);
      if (targetIndex >= 0) pageIndex = Math.floor(targetIndex / pageSize);
    }
    rows.forEach(({row}) => { row.hidden = true; });
    const start = pageIndex * pageSize;
    matches.slice(start, start + pageSize).forEach(({row}) => {
      row.hidden = false;
      body.append(row);
    });
    empty.hidden = matches.length !== 0;
    empty.textContent = rows.length ? "No findings match your filters." : "No findings to display.";
    count.textContent = matches.length
      ? `Showing ${start + 1}-${Math.min(start + pageSize, matches.length)} of ` +
        `${matches.length} matching findings (${rows.length} total)`
      : `0 matching findings (${rows.length} total)`;
    if (filtersCleared) count.textContent += " — Filters cleared to show the linked finding.";
    document.querySelector("#page").textContent =
      `Page ${pageIndex + 1} of ${Math.max(1, Math.ceil(matches.length / pageSize))}`;
    previous.disabled = pageIndex === 0;
    next.disabled = start + pageSize >= matches.length;
    headers.forEach((header, index) => header.setAttribute(
      "aria-sort", index === column ? (direction === 1 ? "ascending" : "descending") : "none"
    ));
  }

  [search, status, severity, ...engines, ...providers].forEach((control) => {
    control.addEventListener("input", () => { pageIndex = 0; update(); });
  });
  headers.forEach((header, index) => {
    const button = header.querySelector("button");
    button.disabled = false;
    button.addEventListener("click", () => {
      direction = column === index ? -direction : 1;
      column = index;
      pageIndex = 0;
      update();
    });
  });
  previous.addEventListener("click", () => { pageIndex--; update(); });
  next.addEventListener("click", () => { pageIndex++; update(); });
  document.querySelector("#reset").addEventListener("click", () => {
    clearFilters();
    column = null;
    direction = 1;
    pageIndex = 0;
    rows.forEach(({row}) => body.append(row));
    update();
  });
  document.querySelector("#filters").hidden = false;
  document.querySelector("#pagination").hidden = false;
  update();

  function showLinkedFinding(id) {
    const target = rows.find(({row}) => row.id === id);
    if (!target || !target.row.hidden) return;
    update(target.row);
    target.row.scrollIntoView({block: "start"});
  }
  document.querySelectorAll('a[href^="#finding-"]').forEach((link) => {
    link.addEventListener("click", () => showLinkedFinding(link.getAttribute("href").slice(1)));
  });
  window.addEventListener("hashchange", () => showLinkedFinding(window.location.hash.slice(1)));
  showLinkedFinding(window.location.hash.slice(1));
})();
"""


def _reference(ref: Reference) -> str:
    label = escape(str(ref))
    if not ref.url:
        return label
    url = escape(ref.url)
    if ref.url.lower().startswith(("https://", "http://")):
        return f'<a href="{url}" rel="noreferrer">{label}</a> <span class="muted">{url}</span>'
    return f'{label} <span class="muted">{url}</span>'


def _finding_row(finding: Finding, source_ref: str | None = None) -> str:
    status = finding.status.value
    severity = finding.severity.value
    refs = "".join(f"<li>{_reference(ref)}</li>" for ref in finding.references)
    evidence = escape(json.dumps(dict(finding.evidence), indent=2, sort_keys=True))
    assessment = ""
    if finding.assessment is not None:
        audit = finding.assessment
        assessment = (
            "<h3>Assessment</h3>"
            f"<p>Original scanner status: <strong>{audit.original_status.value}</strong></p>"
            f"<p>Assessment source: {escape(audit.source)}</p>"
            f'<p class="detail-text">{escape(audit.reason)}</p>'
        )
    source_marker = (
        f'<span class="muted">Source ref {escape(source_ref)}</span>'
        if source_ref is not None
        else ""
    )
    source_id = f' id="finding-{escape(source_ref)}"' if source_ref is not None else ""
    source_attr = f' data-source-ref="{escape(source_ref)}"' if source_ref is not None else ""
    return (
        f'<tr{source_id} data-status="{status}" data-severity="{severity}" '
        f"{source_attr} "
        f'data-engine="{escape(finding.engine)}" '
        f'data-provider="{escape(finding.provider)}" '
        f'data-status-rank="{list(Status).index(finding.status)}" '
        f'data-severity-rank="{finding.severity.rank}">'
        f'<td><span class="badge {status}">{status}</span></td>'
        f'<td><span class="badge {severity}">{severity}</span></td>'
        f"<td><code>{escape(finding.check_id)}</code></td>"
        f"<td><code>{escape(finding.resource)}</code></td>"
        f"<td><code>{escape(finding.provider)}</code></td>"
        f"<td><code>{escape(finding.engine)}</code></td>"
        f'<td>{source_marker}<p class="message">{escape(finding.message)}</p>'
        "<details><summary>Finding details</summary>"
        f"{assessment}"
        f'<h3>Remediation</h3><p class="detail-text">'
        f"{escape(finding.remediation) or 'No remediation provided.'}</p>"
        f"<h3>References</h3>{f'<ul>{refs}</ul>' if refs else '<p>No references provided.</p>'}"
        f"<h3>Evidence</h3><pre>{evidence}</pre>"
        "</details></td></tr>"
    )


def _analysis_source_links(source_refs: tuple[str, ...]) -> str:
    return ", ".join(
        f'<a href="#finding-{escape(source_ref)}" rel="noreferrer">{escape(source_ref)}</a>'
        for source_ref in source_refs
    )


def _security_analysis_section(analysis: SecurityAnalysisResult) -> str:
    model = escape(analysis.model_id or "unavailable")
    if analysis.model_version:
        model = f"{model} ({escape(analysis.model_version)})"
    parts = [
        '<section class="panel" aria-labelledby="security-analysis-heading">',
        '<h2 id="security-analysis-heading">Cross-cutting security analysis</h2>',
        f"<p>Status: <strong>{escape(analysis.status.value)}</strong></p>",
        f"<p>Model: {model}</p>",
        f"<p>Analyzer version: {escape(analysis.analyzer_version)}; "
        f"Prompt version: {escape(analysis.prompt_version)}; "
        f"ATT&amp;CK version: {escape(analysis.attack_version)}</p>",
        '<p class="muted">Informational only; AI-generated hypotheses have not been reviewed '
        "and may be inaccurate; analysis does not affect scan status.</p>",
    ]
    if analysis.reason:
        parts.append(f'<p class="detail-text">{escape(analysis.reason)}</p>')
    if analysis.coverage_notes:
        parts.append("<h3>Coverage notes</h3><ul>")
        for note in analysis.coverage_notes:
            provider = f" ({escape(note.provider)})" if note.provider else ""
            refs = (
                f"; source findings: {_analysis_source_links(note.source_refs)}"
                if note.source_refs
                else ""
            )
            parts.append(
                f"<li><strong>{escape(note.category)}</strong>{provider}: "
                f"{escape(note.description)}{refs}</li>"
            )
        parts.append("</ul>")
    for claim in analysis.claims:
        technique = ""
        if claim.technique is not None:
            mapping = claim.technique.to_dict()
            technique = (
                f'<p>ATT&amp;CK: <a href="{escape(mapping["url"])}" rel="noreferrer">'
                f"{escape(claim.technique.technique_id)} — {escape(claim.technique.name)}</a></p>"
            )
        assumption = (
            f"<p>Prerequisites and assumptions: {escape(claim.assumption)}</p>"
            if claim.assumption
            else ""
        )
        parts.append(
            '<article class="analysis-item">'
            f"<h3>{escape(claim.id)} — {escape(claim.title)} (hypothesis)</h3>"
            f"<p>{escape(claim.summary)}</p>"
            f"<p>Uncertainty: <strong>{escape(claim.uncertainty.value)}</strong> — "
            f"{escape(claim.rationale)}</p>"
            f"<p>Source findings: {_analysis_source_links(claim.source_refs)}</p>"
            f"{technique}{assumption}</article>"
        )
    for chain in analysis.attack_chains:
        steps = []
        for step in chain.steps:
            relation = (
                f" — {escape(step.relation_from_previous.value)}"
                if step.relation_from_previous is not None
                else ""
            )
            technique = ""
            if step.technique is not None:
                url = escape(step.technique.to_dict()["url"])
                technique = (
                    f' (<a href="{url}" rel="noreferrer">'
                    f"{escape(step.technique.technique_id)} — {escape(step.technique.name)}</a>)"
                )
            assumption = f"; assumption: {escape(step.assumption)}" if step.assumption else ""
            steps.append(
                f"<li>{escape(step.description)}{technique}{relation}; "
                f"source findings: {_analysis_source_links(step.source_refs)}{assumption}</li>"
            )
        parts.append(
            '<article class="analysis-item">'
            f"<h3>{escape(chain.id)} — {escape(chain.title)} (hypothesis)</h3>"
            f"<p>Uncertainty: <strong>{escape(chain.uncertainty.value)}</strong> — "
            f"{escape(chain.rationale)}</p>"
            f"<ol>{''.join(steps)}</ol></article>"
        )
    parts.append("</section>")
    return "".join(parts)


def _provider_section(result: ScanResult) -> str:
    assessment = result.assessment
    if assessment is None:
        return ""
    rows = []
    for run in assessment.providers:
        data = run.to_dict()
        counts = ", ".join(f"{k}: {v}" for k, v in sorted(run.counts.items()))
        check_ids = "".join(f"<li><code>{escape(check)}</code></li>" for check in run.checks)
        rows.append(
            "<tr>"
            f"<td><code>{escape(run.provider)}</code></td>"
            f'<td data-provider-state="{escape(run.state)}">{escape(run.state)}</td>'
            f"<td><pre>{escape(json.dumps(data['requested_scope'], sort_keys=True))}</pre></td>"
            f"<td><pre>{escape(json.dumps(data['resolved_scope'], sort_keys=True))}</pre></td>"
            f"<td>{escape(str(data['started_at'] or ''))}</td>"
            f"<td>{escape(str(data['finished_at'] or ''))}</td>"
            f"<td>{len(run.checks)}<ul>{check_ids}</ul></td>"
            f'<td data-provider-counts="{escape(counts)}">{escape(counts)}</td>'
            f"<td>{escape(run.reason)}</td>"
            "</tr>"
        )
    labels = (
        "Provider",
        "State",
        "Requested scope",
        "Resolved scope",
        "Started",
        "Finished",
        "Checks",
    )
    head = "".join(
        f'<th scope="col">{label}</th>' for label in (*labels, "Status counts", "Reason")
    )
    return (
        '<section class="panel" aria-labelledby="providers-heading">'
        '<h2 id="providers-heading">Provider summary</h2>'
        f'<p class="muted">Completeness: <strong>{escape(assessment.completeness)}'
        "</strong>. Complete execution does not imply all checks passed or full coverage.</p>"
        '<div class="table-scroll" tabindex="0" role="region" aria-label="Provider summary">'
        f'<table class="provider-summary"><thead><tr>{head}</tr></thead>'
        f"<tbody>{''.join(rows)}</tbody></table></div></section>"
    )


class HtmlReporter:
    name: ClassVar[str] = "html"
    file_extension: ClassVar[str] = "html"

    def render(self, result: ScanResult) -> str:
        summary = result.summary()
        cards = "".join(
            f'<div class="card {status.value}" data-summary-status="{status.value}">'
            f'<span class="badge {status.value}">{status.value}</span>'
            f"<strong>{count}</strong></div>"
            for status, count in summary.items()
        )
        failed = Counter(f.severity for f in result.findings if f.status is Status.FAIL)
        maximum = max(failed.values(), default=1)
        severity_bars = "".join(
            f'<div class="{severity.value}" data-failed-severity="{severity.value}">'
            f'<div class="severity-label"><span>{severity.value}</span>'
            f"<strong>{failed[severity]}</strong></div>"
            f'<meter min="0" max="{maximum}" value="{failed[severity]}" '
            f'aria-label="{severity.value} failed findings">{failed[severity]}</meter></div>'
            for severity in reversed(Severity)
        )
        statuses = "".join(f"<option>{status.value}</option>" for status in Status)
        severities = "".join(
            f"<option>{severity.value}</option>" for severity in reversed(Severity)
        )
        headers = "".join(
            f'<th scope="col" aria-sort="none"><button type="button" disabled '
            f'title="Sort by {label.lower()}">{label}</button></th>'
            for label in (
                "Status",
                "Severity",
                "Check",
                "Resource",
                "Provider",
                "Engine",
                "Message",
            )
        )
        engines = "".join(
            f'<label class="engine-option" for="engine-{index}">'
            f'<input id="engine-{index}" type="checkbox" value="{escape(engine)}" checked>'
            f"{escape(engine)}</label>"
            for index, engine in enumerate(sorted({f.engine for f in result.findings}))
        )
        providers = "".join(
            f'<label class="provider-option" for="provider-{index}">'
            f'<input id="provider-{index}" type="checkbox" value="{escape(provider)}" checked>'
            f"{escape(provider) or '(unspecified)'}</label>"
            for index, provider in enumerate(sorted({f.provider for f in result.findings}))
        )
        rows = "\n".join(
            _finding_row(
                finding,
                source_finding_ref(index) if result.security_analysis is not None else None,
            )
            for index, finding in enumerate(result.findings, start=1)
        )
        resources = len({f.resource for f in result.findings if f.resource})
        script_hash = base64.b64encode(hashlib.sha256(_SCRIPT.encode()).digest()).decode("ascii")
        empty_hidden = " hidden" if result.findings else ""
        policy_note = (
            '<p class="muted">Assessment policy applied. Statuses and summaries reflect assessment '
            "decisions; expand findings for original scanner outcomes and reasons.</p>"
            if any(f.assessment is not None for f in result.findings)
            else ""
        )
        completeness = (
            f"<span>Assessment <strong>{escape(result.assessment.completeness)}</strong></span>"
            if result.assessment is not None
            else ""
        )
        provider_section = _provider_section(result)
        security_analysis_section = (
            _security_analysis_section(result.security_analysis)
            if result.security_analysis is not None
            else ""
        )
        return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none';
style-src 'unsafe-inline'; script-src 'sha256-{script_hash}'; base-uri 'none'; form-action 'none'">
<title>Security assessment report | heimdall</title>
<style>{_STYLES}</style>
</head>
<body>
<main>
<header>
<div class="brand">HEIMDALL</div>
<p class="eyebrow">Security posture overview</p>
<h1>Security assessment report</h1>
<p class="muted">Read-only assessment &middot; All providers and engines</p>
{policy_note}
<div class="metadata">
<span>Started <time>{escape(result.started_at.isoformat())}</time></span>
<span>Finished <time>{escape(result.finished_at.isoformat())}</time></span>
</div>
<div class="metadata">
<span><strong>{len(result.checks)}</strong> checks executed</span>
<span><strong>{len(result.findings)}</strong> findings</span>
<span><strong>{resources}</strong> unique resources</span>
{completeness}
</div>
</header>
<section class="metrics" aria-label="Scan-wide status summary">{cards}</section>
{provider_section}
{security_analysis_section}
<section class="panel" aria-labelledby="severity-heading">
<h2 id="severity-heading">Failed findings by severity</h2>
<p class="muted">FAIL outcomes only. Warnings, errors, skipped and manual reviews are separate.</p>
<div class="severity-grid">{severity_bars}</div>
</section>
<section class="panel" aria-labelledby="findings-heading">
<h2 id="findings-heading">Findings</h2>
<noscript><p>JavaScript is disabled. All findings are shown; expand details to review evidence.</p>
</noscript>
<div class="toolbar" id="filters" hidden>
<label class="search" for="search">Search findings
<input id="search" type="search" placeholder="Check, resource, message, evidence..." /></label>
<label for="status">Status<select id="status">
<option value="">All statuses</option>{statuses}</select></label>
<label for="severity">Severity<select id="severity">
<option value="">All severities</option>{severities}</select></label>
<fieldset id="engines"><legend>Engines</legend>
<div class="engine-options">{engines or '<span class="muted">No engines</span>'}</div>
</fieldset>
<fieldset id="providers"><legend>Providers</legend>
<div class="provider-options">{providers or '<span class="muted">No providers</span>'}</div>
</fieldset>
<button id="reset" type="button">Reset filters &amp; sorting</button>
</div>
<p id="result-count" class="muted" role="status" aria-live="polite">
Showing all {len(result.findings)} findings</p>
<div class="table-scroll" tabindex="0" role="region" aria-label="Findings table">
<table id="findings-table">
<caption>Assessment findings &mdash; expand for remediation, references and evidence.</caption>
<thead><tr>{headers}</tr></thead>
<tbody>{rows}</tbody>
</table>
</div>
<p id="empty" class="empty"{empty_hidden}>No findings to display.</p>
<div class="pagination" id="pagination" hidden>
<button id="previous" type="button">Previous</button><span id="page"></span>
<button id="next" type="button">Next</button>
</div>
</section>
</main>
<footer>heimdall &middot; Offline report &middot; Treat scan evidence as sensitive</footer>
<script>{_SCRIPT}</script>
</body>
</html>
"""
