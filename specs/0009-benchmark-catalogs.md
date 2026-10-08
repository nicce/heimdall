# 0009 - Versioned benchmark control catalogs

- **Status**: Draft
- **Created**: 2026-10-08
- **Related**: specs [0003](0003-gcp-foundation-checks.md),
  [0004](0004-gcp-resource-checks.md), [0005](0005-gke-api-security-baseline.md),
  [0006](0006-github-security-baseline.md), [0008](0008-project-quality-and-cli-polish.md);
  [coverage matrix](../docs/controls.md)

## Context

Benchmark knowledge is currently spread across the code base:

- Versions are hard-coded per provider (`CIS_GCP_VERSION = "5.0.0"`,
  `CIS_GKE_VERSION = "1.6.0"`, a literal `"1.0"` for the CIS Software Supply
  Chain Security Guide).
- The full list of CIS GCP v5.0.0 recommendation IDs exists only inside
  `tests/docs/test_controls_doc.py`; the manual mapping is a hand-written
  table in `docs/controls.md`.
- GKE and GitHub have no list of the benchmark's recommendations at all, so
  uncovered controls are invisible.

Updating to a new benchmark version therefore means hunting through code,
tests and docs, with no tool to show what changed between versions or which
controls are not covered.

CIS benchmark documents are licensed for non-commercial use, are distributed
after registration, and have no stable unauthenticated URL. The repository
MUST NOT contain them, and the CLI cannot download them. What the tool needs
is the *index* of recommendations (IDs and short titles) and our mapping
decisions, which is our own data.

## Goals

- One machine-readable catalog per benchmark version, committed to the repo,
  listing every recommendation and its coverage decision.
- A single source of truth for benchmark name, version and URL used in check
  references.
- Tests that fail when a check cites an unknown control, when a control has no
  coverage decision, or when generated coverage docs drift.
- CLI commands to list catalogs, show coverage, and diff two versions.
- A documented, repeatable procedure for adopting a new benchmark version.
- Make coverage gaps explicit, especially for GKE and GitHub.

## Non-goals

- Storing, downloading, parsing or redistributing CIS benchmark documents.
- Automatic PDF import. Maintainers transcribe the recommendation index; the
  diff command and tests make this safe.
- Running scans against a non-active (older) benchmark version.
- Automated detection of new benchmark releases (possible future CI job).
- Catalogs for non-CIS guidance (OpenSSF Scorecard, GKE hardening guide,
  Google security foundations blueprint). Those references stay free-form.
- Changing check logic or severities.

## Requirements

### Catalog data

- **REQ-0009-01**: Catalogs MUST be TOML files at
  `src/secassess/benchmarks/<key>/v<version>.toml`, loaded with the standard
  library `tomllib` and shipped in the wheel. No new dependency is added.
- **REQ-0009-02**: A catalog MUST declare `key`, `framework` (the
  `Reference.framework` string, e.g. `CIS GCP`), `name`, `version`, `url`,
  `status` (`active` | `archived`) and `complete` (bool). It MAY declare
  `published` and `source_sha256` (SHA-256 of the document the maintainer
  transcribed from).
- **REQ-0009-03**: Each `[[controls]]` entry MUST have a unique `id` and MAY
  have a short `title` and `level`. It MAY have `manual` (list of
  `manual.*` IDs), `not_applicable` (reason) and `gap` (reason).
- **REQ-0009-04**: Exactly one catalog per key MUST have `status = "active"`.
- **REQ-0009-05**: Initial catalogs MUST be `cis_gcp` v5.0.0, `cis_gke` v1.6.0
  and `cis_ssc` v1.0, all `active`.

### Coverage model

- **REQ-0009-10**: A control's coverage MUST be derived, not duplicated:
  `automated` when any registered check references it; otherwise `manual`,
  `not_applicable` or `gap` from the catalog entry. A control can be both
  automated and manual (partial automation).
- **REQ-0009-11**: In a `complete` catalog every control MUST have a coverage
  decision (a referencing check, `manual`, `not_applicable` or `gap`).
- **REQ-0009-12**: An incomplete catalog MUST be labelled as incomplete in
  every coverage output, so missing recommendations are never mistaken for full
  coverage.

### Check references

- **REQ-0009-20**: Provider helpers (`cis(...)`) MUST build `Reference`
  objects using framework, version and URL from the active catalog for that
  key; hard-coded benchmark versions MUST be removed.
- **REQ-0009-21**: Every reference of a check whose framework belongs to a
  catalog MUST resolve to a control ID in that catalog's active version.
- **REQ-0009-22**: Every `manual.*` ID in a catalog MUST exist as a heading in
  `docs/manual-checks/`, and that entry's **References** MUST cite the control
  ID.

### CLI

- **REQ-0009-30**: `secassess benchmarks list` MUST print each catalog's key,
  version, status, completeness and control count.
- **REQ-0009-31**: `secassess benchmarks coverage [--benchmark KEY]
  [--format text|json|markdown]` MUST print, per active catalog, each control
  with its derived coverage and the check or manual IDs, plus totals per
  coverage state. Output MUST be deterministic.
- **REQ-0009-32**: `secassess benchmarks diff KEY OLD NEW` MUST report
  controls added, removed and with changed titles between two catalog versions,
  and for removed controls list the checks and manual entries that cite them.
- **REQ-0009-33**: The `benchmarks` commands MUST work without optional
  extras installed and without credentials.

### Documentation

- **REQ-0009-40**: `docs/coverage.md` MUST be generated by
  `secassess benchmarks coverage --format markdown`, and a test MUST fail when
  it differs from the generated output.
- **REQ-0009-41**: The hand-written "Manual CIS GCP controls" table in
  `docs/controls.md` MUST be replaced by a link to `docs/coverage.md`.
- **REQ-0009-42**: `docs/benchmark-maintenance.md` MUST describe the procedure
  for adopting a new benchmark version (see Design) and state that benchmark
  documents must not be committed.
- **REQ-0009-43**: `.gitignore` MUST ignore a local `.benchmarks/` folder for
  maintainers' downloaded documents. AGENTS.md MUST reference the catalogs and
  maintenance doc.

## Design

```text
src/secassess/benchmarks/
├── __init__.py          # Catalog, Control dataclasses; load_catalog, active_catalog, all_catalogs
├── coverage.py          # derive coverage from catalog + registry; text/json/markdown render; diff
├── cis_gcp/v5.0.0.toml
├── cis_gke/v1.6.0.toml
└── cis_ssc/v1.0.toml
```

Example catalog:

```toml
key = "cis_gcp"
framework = "CIS GCP"
name = "CIS Google Cloud Platform Foundation Benchmark"
version = "5.0.0"
url = "https://www.cisecurity.org/benchmark/google_cloud_computing_platform"
status = "active"
complete = true

[[controls]]
id = "3.6"                                   # automated: gcp.network.no_ssh_from_internet cites it

[[controls]]
id = "3.8"
manual = ["manual.gcp.foundation.vpc_service_controls"]

[[controls]]
id = "4.3.1"
gap = "Needs Kubernetes API access"
```

Provider helpers become thin wrappers, e.g.
`cis = partial(catalog_reference, "cis_gcp")`. `CIS_GCP_VERSION` and
`CIS_GKE_VERSION` remain as names but are read from the active catalog.

### Adopting a new benchmark version

1. Download the new document into `.benchmarks/` (git-ignored).
2. Copy the active catalog to `v<new>.toml`, set `status = "archived"` on the
   old one and `active` on the new one, update `version`, `url`,
   `source_sha256`, and transcribe added/renumbered/removed recommendations.
3. Run `secassess benchmarks diff KEY OLD NEW` and `pytest`. Tests flag checks
   citing removed IDs and controls without a decision.
4. Write a spec for new or changed checks; implement; regenerate
   `docs/coverage.md` and `docs/controls.md` rows.

### Backfill

- `cis_gcp` v5.0.0: complete. IDs from the existing verified list in
  `test_controls_doc.py`; manual mappings from `docs/controls.md`.
- `cis_ssc` v1.0: complete. Recommendation index transcribed from the public
  guide; unmapped controls get `manual` (if a checklist entry cites them) or
  `gap`.
- `cis_gke` v1.6.0: incomplete. Contains the IDs already cited by checks and
  manual entries until the recommendation index is transcribed from the
  licensed document.

## Acceptance criteria

- [ ] All `MUST` requirements have at least one test referencing their ID.
- [ ] No hard-coded benchmark versions remain in provider code.
- [ ] `docs/coverage.md` is generated and test-backed.
- [ ] Quality gate passes (lint, format, type check, tests).

## Test plan

- Catalog loader: schema validation, duplicate IDs, one active per key,
  invalid fields (fixtures in `tmp_path`).
- Registry consistency: every catalog-framework reference resolves; complete
  catalogs have a decision for every control; manual IDs exist and cite the
  control.
- Coverage derivation and rendering: automated/manual/gap/not_applicable,
  incomplete labelling, deterministic output; golden comparison with
  `docs/coverage.md`.
- Diff: added, removed, retitled, and impacted checks, using fixture catalogs.
- CLI: `benchmarks list|coverage|diff` happy paths and unknown key/version
  usage errors.

## Open questions

- Can a maintainer with CIS access provide the CIS GKE v1.6.0 recommendation
  index (IDs and titles) so the GKE catalog can be marked complete?
- Should catalogs include CIS recommendation titles verbatim, or only IDs plus
  our own short paraphrase? This spec allows short titles; verbatim text from
  the licensed documents should be limited to titles.
