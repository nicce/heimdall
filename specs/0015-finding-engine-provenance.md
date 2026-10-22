# 0015 - Finding engine provenance and HTML engine filters

- **Status**: Implemented
- **Created**: 2026-10-22
- **Related**: [0001](0001-core-scaffold.md), [0010](0010-prowler-integration.md),
  [0012](0012-html-reports.md), [0013](0013-assessment-policies.md),
  [0014](0014-cross-engine-finding-groups.md)

## Context

Keep independent engine findings rather than maintaining semantic merge
mappings. Reviewers need explicit engine attribution in every format and an
HTML filter that can select multiple engines without a special All choice.
This is an alternative to implementing draft 0014, not finding deduplication.

## Goals

- Reliable per-finding engine provenance, independent of check ID prefixes.
- Engine visibility in JSON, CSV, Markdown, SARIF and HTML.
- Multi-select engine checkboxes that compose with existing HTML filters.

## Non-goals

- Merging, correlating, suppressing or reclassifying findings.
- Changing CLI engine selection, report filenames, policy or exit semantics.
- New dependencies or provider API calls.

## Requirements

- **REQ-0015-01**: `Finding` MUST expose a string `engine` field, defaulting to
  `native` for direct construction. The runner MUST attribute every finding to
  the executing check's metadata engine, including directly constructed dynamic
  findings, contract violations, ERROR and SKIPPED outcomes. Check helpers MUST
  set metadata engine, and the standalone Prowler parser MUST set `prowler`.
  Engine attribution MUST NOT be inferred from check IDs or evidence.
- **REQ-0015-02**: JSON findings MUST serialize `engine`; CSV and Markdown MUST
  include an engine column; SARIF MUST include engine in each emitted result's
  properties; HTML MUST include a visible, searchable, sortable engine column.
  Existing SARIF outcome inclusion rules MUST remain unchanged.
- **REQ-0015-03**: HTML MUST offer one labeled checkbox per distinct engine
  present in findings, in deterministic order and initially checked. There
  MUST NOT be a synthetic All engine choice. Checking all shows every engine;
  checking none shows no findings with the normal no-matches message.
- **REQ-0015-04**: Engine selections MUST combine with text, status and severity
  filters. Engine changes MUST reset pagination to page one. Reset MUST restore
  every engine checkbox and the original finding order. Scan-wide summaries
  MUST remain unchanged by filters.
- **REQ-0015-05**: Engine labels, row attributes and filter values MUST be
  escaped safely, including custom engine strings. Empty and single-engine
  reports MUST work. Without JavaScript all findings MUST remain visible;
  print MUST include all rows regardless of engine filters or pagination.
- **REQ-0015-06**: Policy assessment MUST retain engine attribution. Adding
  engine fields and filtering MUST NOT change finding counts, status/severity,
  ordering, policy decisions, filenames, or exit-code evaluation.

## Design

Append the defaulted engine field to `Finding` to preserve positional callers.
The runner stamps the metadata engine on accepted findings using immutable
dataclass replacement and supplies it on synthetic outcomes. Check helpers and
standalone Prowler parsing populate it directly for reusable non-runner usage.

JSON adds a finding key, CSV/Markdown append an engine column before optional
assessment columns, SARIF adds `properties.engine`, and HTML appends engine
before the message column. No report is reduced to one row per issue.

An HTML fieldset with an Engines legend contains checked inputs derived from
actual finding engines. JavaScript compares checkbox values against escaped
row data attributes using plain string equality, not generated selectors or
HTML interpretation. Existing controls remain progressively enhanced.

## Acceptance criteria

- [x] Every requirement has tests referencing its ID.
- [x] Full lint, format, type and test gates pass.
- [x] Browser validates all/subset/none selection, combinations, reset,
  pagination, custom labels, mobile layout and printing.
- [x] README and core architecture documentation explain provenance.

## Test plan

Core tests cover helper/direct/dynamic/contract/error/skip attribution and policy
preservation with misleading check IDs or evidence. Reporter tests verify the
engine field/column for all formats, including policy-enabled output. CLI tests
cover mixed-engine reports. HTML unit and browser checks cover deterministic
checkboxes, escaping, empty/single-engine reports, filter combinations,
pagination/reset and static/print behavior.

## Open questions

- None.
