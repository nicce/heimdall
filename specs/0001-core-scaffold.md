# 0001 – Core scaffold: package, tooling, core models and reporters

- **Status**: Implemented
- **Created**: 2026-10-07
- **Related**: AGENTS.md roadmap step 2

## Context

Before any provider checks (GCP, GKE, GitHub) can be written, the repository needs a Python package, a quality gate, and a provider-agnostic core: how a check is described, how it reports results, how checks are discovered and executed, and how results are rendered. Everything later builds on these contracts, so they must be small, stable and well tested.

## Goals

- Installable Python package `secassess` (src layout) managed with `uv`.
- Quality gate tooling: `ruff` (lint + format), `mypy --strict`, `pytest`.
- Core domain model: `Severity`, `Status`, `Reference`, `Finding`, `CheckMetadata`, `Check`, `ScanContext`, `ScanResult`.
- `Registry` for registering and selecting checks.
- `Runner` that executes checks safely and produces a `ScanResult`.
- Reporters: JSON, Markdown, CSV, SARIF 2.1.0.
- Minimal CLI entry point to validate packaging and list registered checks.

## Non-goals

- Any provider-specific code, clients, authentication or checks (GCP, GKE, GitHub).
- `scan` CLI command (needs providers; covered by later specs).
- Parallel execution, caching, configuration files.
- CI workflow for this repository (roadmap step 7).

## Requirements

### Packaging & tooling

- **REQ-0001-01**: The project MUST be a `pyproject.toml`-based package named `secassess` in `src/secassess`, requiring Python ≥ 3.11, with no unconditional runtime dependencies beyond the standard library (provider SDKs are optional extras, see REQ-0003-01).
- **REQ-0001-02**: `uv run ruff check .`, `uv run ruff format --check .`, `uv run mypy` (strict) and `uv run pytest` MUST all pass.
- **REQ-0001-03**: The package MUST expose a `secassess` console script.

### Domain model

- **REQ-0001-10**: `Severity` MUST define `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO` and be orderable (`CRITICAL` > … > `INFO`).
- **REQ-0001-11**: `Status` MUST define `PASS`, `FAIL`, `WARN`, `ERROR`, `SKIPPED`, `MANUAL`.
- **REQ-0001-12**: `Reference` MUST capture `framework` (e.g. `CIS GCP`), `control_id`, optional `version` and optional `url`.
- **REQ-0001-13**: `Finding` MUST be immutable and contain `check_id`, `status`, `severity`, `resource`, `message`, `evidence` (mapping), `references`, and `remediation`.
- **REQ-0001-14**: Evidence MUST be sanitized on `Finding` creation: values of keys whose name matches secret-like patterns (`password`, `secret`, `token`, `private_key`, `credential`, `api_key`, `authorization`; case-insensitive, recursive into nested mappings and lists) MUST be replaced with `"***REDACTED***"`.
- **REQ-0001-15**: `CheckMetadata` MUST contain `id`, `title`, `description`, `provider`, `scope`, `severity`, `references`, `remediation`. The `id` MUST match `^[a-z0-9_]+(\.[a-z0-9_]+)+$` (namespaced, e.g. `gcp.iam.no_primitive_roles`); invalid IDs MUST raise `ValueError`.
- **REQ-0001-16**: `Check` MUST be an abstract base class with a class attribute `metadata: CheckMetadata` and an abstract `run(context: ScanContext) -> Iterable[Finding]`. It MUST provide helpers (`passed`, `failed`, `warn`, `manual`) that build findings pre-filled with the check's id, severity, references and remediation.
- **REQ-0001-17**: `ScanContext` MUST carry `targets` (mapping of target identifiers, e.g. `{"org_id": "123"}`) and `clients` (mapping of named API clients). `ScanContext.client(name)` MUST raise `MissingClientError` when the client is absent.

### Registry

- **REQ-0001-20**: `Registry.register` MUST be usable as a class decorator and MUST reject registering a second check with an existing id (`DuplicateCheckError`).
- **REQ-0001-21**: `Registry.register` MUST reject classes that are not concrete `Check` subclasses (`TypeError`).
- **REQ-0001-22**: `Registry.select` MUST filter by `providers`, `scopes`, `include` ids, `exclude` ids and `min_severity`, and return checks sorted by id. Unknown ids in `include` MUST raise `UnknownCheckError`.
- **REQ-0001-23**: A module-level default registry and `register` decorator MUST be provided for convenience; `Registry` instances MUST be independent so tests can use isolated registries.

### Runner

- **REQ-0001-30**: `Runner.run(checks, context)` MUST execute each check and return a `ScanResult` with all findings, `started_at`/`finished_at` (UTC, timezone-aware) and the ids of the checks executed.
- **REQ-0001-31**: An unhandled exception in a check MUST NOT abort the scan; it MUST produce one `ERROR` finding for that check whose message includes the exception type and message (no traceback in the finding).
- **REQ-0001-32**: A check raising `SkipCheck(reason)` MUST produce one `SKIPPED` finding with that reason. `MissingClientError` MUST be treated the same way.
- **REQ-0001-33**: A check yielding no findings MUST produce one `SKIPPED` finding stating no resources were evaluated.
- **REQ-0001-34**: Findings whose `check_id` differs from the producing check's id MUST be replaced by an `ERROR` finding (contract violation).
- **REQ-0001-35**: `ScanResult.findings` MUST be in deterministic, triage-friendly order: by status (`FAIL`, `WARN`, `ERROR`, `MANUAL`, `SKIPPED`, `PASS`), then severity from highest to lowest, then check id, then resource. *Amended 2026-10-07, see Amendments.*
- **REQ-0001-36**: `ScanResult` MUST provide `summary()` (count per `Status`) and `has_failures(min_severity=Severity.INFO)` (true if any `FAIL` finding at or above the severity).

### Reporters

- **REQ-0001-40**: A `Reporter` protocol MUST define `name`, `file_extension` and `render(result: ScanResult) -> str`. Reporters MUST be obtainable by name via `get_reporter(name)`; unknown names MUST raise `ValueError` listing available reporters.
- **REQ-0001-41**: The JSON reporter MUST output a stable, sorted-keys document with `started_at`, `finished_at`, `checks`, `summary` and `findings` (enums as their string values), which round-trips through `json.loads`.
- **REQ-0001-42**: The Markdown reporter MUST output a summary table of status
  counts and a findings table with columns for check ID, status, severity,
  resource, message, references, and remediation, escaping `|` and newlines in
  cell content.
- **REQ-0001-43**: The CSV reporter MUST output a header row and one row per finding with columns `check_id,status,severity,resource,message,references,remediation`.
- **REQ-0001-44**: The SARIF reporter MUST emit SARIF 2.1.0 with one `rule` per check id and one `result` per `FAIL`/`WARN`/`ERROR` finding, mapping severity to SARIF `level` (`CRITICAL`/`HIGH` → `error`, `MEDIUM` → `warning`, `LOW`/`INFO` → `note`).

### CLI

- **REQ-0001-50**: `secassess --version` MUST print the package version.
- **REQ-0001-51**: `secassess checks [--provider P]` MUST list registered checks (id, severity, title), one per line, sorted by id, exiting 0.

## Design

```
src/secassess/
├── __init__.py          # __version__
├── core/
│   ├── __init__.py      # public re-exports
│   ├── models.py        # Severity, Status, Reference, Finding, sanitize_evidence
│   ├── check.py         # CheckMetadata, Check, ScanContext, SkipCheck, MissingClientError
│   ├── registry.py      # Registry, default registry, register, errors
│   └── runner.py        # Runner, ScanResult
├── reporters/
│   ├── __init__.py      # Reporter protocol, get_reporter, available_reporters
│   ├── json_reporter.py
│   ├── markdown.py
│   ├── csv_reporter.py
│   └── sarif.py
└── cli.py               # argparse-based
```

Decisions:

- **Standard-library dataclasses** (frozen, slotted) instead of Pydantic – no runtime dependency, sufficient for internal models. Revisit if config-file validation is added.
- **argparse** instead of Click/Typer – no runtime dependency; CLI surface is small.
- **uv + hatchling** for environment and build.
- `Severity` is an `Enum` with an explicit rank for ordering; `Status` is a `StrEnum`.
- Checks are classes (not functions) so metadata is introspectable without running them.

## Amendments

- **2026-10-07 – Finding order.** REQ-0001-35 originally ordered findings by check id, resource and status. Reports are read top-down during triage, so findings are now ordered by status (failures first) and then by severity (highest first). Check id and resource remain tie-breakers to keep output deterministic. All reporters inherit this order from `ScanResult`.

## Acceptance criteria

- [x] All `MUST` requirements have at least one test referencing their ID.
- [x] Quality gate passes (lint, format, type check, tests).
- [x] README and AGENTS.md updated with setup and quality-gate commands.

## Test plan

Unit tests under `tests/` mirroring `src/`: dummy checks registered in isolated `Registry` instances; runner tests with checks that pass, fail, raise, skip, yield nothing, or yield wrong ids; reporter tests parse JSON/CSV/SARIF output and assert Markdown structure; CLI tests call `main(argv)` and capture stdout. Packaging tests inspect installed distribution metadata. REQ-0001-02 is verified by running the quality gate itself rather than by a unit test.

## Open questions

- None.
