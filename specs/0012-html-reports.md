# 0012 - Standalone HTML assessment reports

- **Status**: Implemented
- **Created**: 2026-10-21
- **Related**: [0001](0001-core-scaffold.md), [0010](0010-prowler-integration.md)

## Context

The existing text and machine-readable formats do not provide an interactive
overview for reviewers. Add an original, Prowler-style HTML dashboard for
normalized findings from any provider and engine.

## Goals

- A portable, offline report with summary cards and a triage-oriented table.
- Search, status/severity filters, sorting, pagination and finding details.
- No additional dependencies, network requests or changes to scan semantics.

## Non-goals

- Reproducing Prowler's UI, assets or raw report schema.
- Hosting a dashboard, importing saved scans, or changing existing formats.
- New security checks or benchmark mappings.

## Requirements

- **REQ-0012-01**: The reporter registry MUST expose `html` with file extension
  `html`. All scan providers MUST accept `--format html` for the existing
  default-file, `--output` and `--inline` destinations without changing exit
  codes or the default Markdown format.
- **REQ-0012-02**: The report MUST be a complete UTF-8 HTML document with inline
  styles and JavaScript, no external assets or runtime dependencies, and
  byte-identical output for the same `ScanResult`.
- **REQ-0012-03**: The dashboard MUST show scan timestamps, executed-check,
  finding and unique nonempty-resource counts, all six status counts, and
  failed-finding counts for every severity. Errors, warnings and skipped/manual
  findings MUST NOT be presented as passes.
- **REQ-0012-04**: Every finding MUST appear in the input order initially, with
  check ID, status, severity, resource, message and expandable details containing
  sanitized evidence, versioned references (including URLs) and remediation.
  The report MUST handle empty scans and missing optional fields.
- **REQ-0012-05**: With JavaScript enabled, reviewers MUST be able to combine
  case-insensitive text search with status and severity filters, sort by table
  columns (using enum order for status and severity), reset to the input order,
  and page through matches in groups of 50. The UI MUST display the matching
  count and a clear no-matches state. Scan-wide summaries MUST remain unchanged
  by table filters.
- **REQ-0012-06**: All finding-derived text and attributes MUST be HTML-escaped.
  Only HTTP(S) reference URLs MAY become links; other URLs MUST remain inert
  text. JavaScript MUST NOT interpret finding content as HTML or code.
  Evidence MUST use the core model's existing redaction.
- **REQ-0012-07**: Without JavaScript, all findings and native detail expanders
  MUST remain readable. Interactive controls MUST have accessible labels,
  sorting headers MUST expose their state, the results count MUST announce
  updates, and the layout MUST support narrow viewports and printing.

## Design

Add `HtmlReporter` following the existing `Reporter` protocol and register it
alongside the current formats. Use the Python standard library for escaping,
JSON evidence formatting and counts. Render findings as static HTML, preserving
`ScanResult` order and working without scripting. Inline JavaScript progressively
enhances the table, using text content and fixed attributes rather than embedded
finding JSON or `innerHTML`. A restrictive content security policy permits the
bundled script by hash and blocks external assets.

Summary cards show all outcomes explicitly. A severity breakdown counts only
`FAIL` findings and is labeled accordingly; it is not a compliance score.
All table rows are included in print output regardless of filtering/pagination.
No provider API, permissions, core model or container dependencies change.

## Acceptance criteria

- [x] All `MUST` requirements have tests referencing their IDs.
- [x] Reporter and scan CLI regression tests pass.
- [x] Offline browser interactions, responsive layout and printing are verified.
- [x] Lint, formatting, type checks and tests pass.
- [x] README and reporter architecture documentation include HTML.

## Test plan

Unit tests parse rendered HTML and verify summaries, completeness, redaction,
escaping, URL policy, deterministic output, static fallback and empty scans.
CLI tests use fake APIs and exercise each provider and destination, including
the `.html` default extension and finding-driven exit code. Browser checks use
synthetic findings to verify search/filter combinations, sorting/reset,
pagination, empty states, native details and responsive/print behavior.
Existing suites verify that other formats and scan semantics are unchanged.

## Open questions

- None.
