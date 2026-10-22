# 0016 - Export findings to Security Command Center

- **Status**: Draft
- **Created**: 2026-10-22
- **Related**: [0001](0001-core-scaffold.md), [0010](0010-prowler-integration.md),
  [0013](0013-assessment-policies.md), [0015](0015-finding-engine-provenance.md)

## Context

Organizations using Security Command Center (SCC) already review native GCP
findings there. This tool covers more (GKE workloads, GitHub, Actions, manual
gaps). To give a single place to look, normalized findings can be published
to SCC as findings of a custom source. SCC v2 supports this through
`organizations.sources.create` and `organizations.sources.findings`
(`create`, `patch`, `setState`, `list`).

## Goals

- Opt-in export of `FAIL`/`WARN` findings to one custom SCC source.
- Re-runs update existing findings rather than duplicating them.
- Findings that no longer fail are marked `INACTIVE`.
- Works on the normalized `Finding`, so native and Prowler results map once.

## Non-goals

- Writing to any target resource; the scan stays read-only.
- Importing SCC native findings into this tool.
- Creating the SCC source (done once by an admin; the ID is passed in).
- BigQuery/Pub/Sub sinks, case management, suppression of SCC native findings.
- Exporting `PASS`, `SKIPPED`, `MANUAL` or `ERROR` findings.

## Requirements

- **REQ-0016-01**: Export MUST be opt-in via `--export scc` together with
  `--scc-source organizations/<org>/sources/<id>`; without both, no SCC call is
  made. A missing source MUST be a usage error.
- **REQ-0016-02**: Only findings with status `FAIL` or `WARN` MUST be created
  or updated as `ACTIVE`.
- **REQ-0016-03**: The SCC finding ID MUST be deterministic: a lowercase
  alphanumeric string of at most 32 characters derived from a hash of
  `engine`, `check_id` and `resource`.
- **REQ-0016-04**: Field mapping MUST be: `category` = `check_id`;
  `resourceName` = `resource`; `severity` = CRITICAL/HIGH/MEDIUM/LOW
  (INFO findings MUST map to `LOW`); `findingClass` = `MISCONFIGURATION`;
  `eventTime` = scan time; `externalUri` = first reference URL if any;
  `sourceProperties` = engine, references, remediation and sanitized evidence.
- **REQ-0016-05**: Re-exporting an existing finding MUST update it
  (create, falling back to patch on `ALREADY_EXISTS`) and MUST NOT duplicate.
- **REQ-0016-06**: After export, ACTIVE findings of the source whose
  `(engine, check_id)` was executed in this run but that are absent from the
  current `FAIL`/`WARN` set MUST be set to `INACTIVE`. Findings of checks or
  engines not run MUST NOT be touched.
- **REQ-0016-07**: Resources that are not GCP full resource names (for
  example GitHub URLs) MUST be sent in `sourceProperties.resource` and use the
  configured fallback `--scc-fallback-resource` as `resourceName`; if none
  is configured they MUST be skipped with a warning counted in the summary.
- **REQ-0016-08**: API failures MUST NOT abort the scan or other reports;
  per-finding failures are counted and reported, and the CLI exit code
  reflects export failure distinctly from findings policy.
- **REQ-0016-09**: `--dry-run` MUST print the findings that would be created
  and deactivated without any SCC call.
- **REQ-0016-10**: The SCC client MUST be imported lazily from an optional
  extra (`scc`), use Application Default Credentials, and tests MUST NOT call
  live APIs. Secrets in evidence MUST remain redacted.
- **REQ-0016-11**: `docs/permissions.md` MUST document that export needs a
  separate identity with `roles/securitycenter.findingsEditor` on the source
  (and `findingsViewer` for the deactivate diff), distinct from scan roles.

## Design

- New package `secassess/exporters/scc/` (not a reporter: it has side effects
  and a different lifecycle). `mapping.py` is pure (Finding -> SCC dict, ID
  hash); `client.py` wraps the SCC SDK behind a small Protocol with a fake in
  tests; `sync.py` computes create/update/deactivate sets.
- Scope for REQ-0016-06: the set of `(engine, check_id)` pairs executed in
  this run. The sync lists ACTIVE source findings filtered by category and
  `sourceProperties.engine`, and compares IDs.
- CLI: `--export scc`, `--scc-source`, `--scc-fallback-resource`,
  `--dry-run`. Runs after the scan and local reports.
- Container: ensure the `scc` extra is installed (spec 0011).

## Acceptance criteria

- [ ] All `MUST` requirements have at least one test referencing their ID.
- [ ] Quality gate passes (lint, format, type check, tests).
- [ ] `docs/permissions.md`, README and AGENTS.md updated.

## Test plan

Unit tests for mapping and ID stability (REQ-03/04), status filtering (02),
sync diff with a fake client including out-of-scope findings (05/06),
non-GCP resource handling (07), error handling and exit code (08), dry run
(09) and lazy import (10).

## Decisions

- The org is assumed to have an SCC tier that allows custom-source findings.
- Prowler findings are exported like native ones; overlap with SCC native
  findings and between engines is accepted for now. No engine filter.
- The scope of a run is whatever the scan executed: every `(engine, check_id)`
  pair run is in scope, and all `FAIL`/`WARN` findings it reported are exported.

## Open questions

- Fallback resource for non-GCP (GitHub) findings: CI project, org, or other.
  Deferred; `--scc-fallback-resource` stays an explicit option until decided.
