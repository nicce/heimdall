# 0017 - Multi-provider assessments with shared CLI scope

- **Status**: Draft - awaiting user approval; implementation is not authorized
- **Created**: 2026-10-23
- **Related**: [0001](0001-core-scaffold.md), [0003](0003-gcp-foundation-checks.md),
  [0005](0005-gke-api-security-baseline.md), [0006](0006-github-security-baseline.md),
  [0008](0008-project-quality-and-cli-polish.md), [0010](0010-prowler-integration.md),
  [0012](0012-html-reports.md), [0013](0013-assessment-policies.md),
  [0015](0015-finding-engine-provenance.md)

## Context

Heimdall currently runs GCP, GKE, and GitHub through separate scan commands.
Reviewers need one invocation and one report covering the cloud foundation,
clusters, and source repositories in an assessment.

The providers already produce normalized findings. The missing capability is
orchestration: shared target resolution, isolated provider execution, explicit
coverage information, and rendering the results as one assessment.

The agreed interface is CLI-first. Options with identical meaning are supplied
once and shared by the relevant providers. In particular, GCP and GKE use the
same project scope, including projects discovered beneath an organization or
folder and the same project exclusions. Providers without supplied targets are
not selected, rather than considered failed or incomplete.

No `.planning/STATE.md` exists at drafting time. This document uses the existing
repository spec workflow and does not initialize a GSD project.

## Goals

- Run all targeted providers with `heimdall scan all`.
- Share flags and resolved scope wherever their meaning is identical.
- Produce one assessment in any existing report format.
- Distinguish unselected providers, empty scopes, and execution failures.
- Preserve existing checks, engine defaults, and single-provider commands.

## Non-goals

- Concurrent provider execution in the initial implementation.
- A scan configuration file or stored assessment profiles.
- New security checks, benchmark mappings, permissions, or dependencies.
- Automatically selecting targets from credentials or kubeconfig alone.
- Per-provider engine overrides or different GCP/GKE project lists in one run.
- Finding deduplication, cross-provider correlation, or a compliance score.
- Merging previously saved reports or exporting to SCC (draft spec 0016).
- Implementing this feature before the user approves this spec.

## Requirements

### CLI and targeting

- **REQ-0017-01**: The CLI MUST expose `heimdall scan all` and retain the existing
  `scan gcp`, `scan gke`, and `scan github` commands with their current targeting,
  defaults, report behavior, and exit semantics.
- **REQ-0017-02**: `scan all` MUST accept one shared set of repeatable
  `--project`, `--folder`, and `--exclude-project` flags, plus `--gcp-org`.
  Google Cloud scope MUST select both GCP and GKE. It MUST accept `--github-org`
  and repeatable `--repo` as GitHub scope. Bare `--org` MUST be rejected as
  ambiguous; single-provider commands MUST retain their existing `--org`.
- **REQ-0017-03**: Project resolution MUST reuse the existing GCP scope semantics:
  explicit projects take precedence over folders, which take precedence over
  organization-wide discovery. The resolved active-project list MUST be
  deduplicated, sorted, filtered by project exclusions, and shared with GKE.
  Discovery MUST be cached for the assessment rather than repeated independently
  for GKE. Organization/folder context MUST remain available to GCP checks.
- **REQ-0017-04**: A provider without scope MUST be recorded as `not_selected`,
  MUST NOT initialize credentials, clients, or external tools, and MUST NOT make
  API calls. At least one provider scope MUST be required. An empty resolved
  project list MUST NOT fall back to broader project or kubeconfig discovery.
- **REQ-0017-05**: Shared Google options `--quota-project`, `--prowler-path`, and
  `--prowler-timeout` MUST apply to every relevant execution. GCP-specific
  `--allowed-domain` and `--monitoring-project`, GKE-specific `--cluster`,
  `--kube-context`, and `--no-in-cluster`, and GitHub-specific `--exclude-repo`,
  `--include-archived`, `--include-forks`, and `--min-approvals` MUST retain their
  existing meanings. Provider-specific options MUST NOT select a provider or
  substitute for its required scope; options for an unselected provider MUST
  yield an explicit usage error rather than be silently ignored.
- **REQ-0017-06**: Credentials MUST continue to come from existing sources:
  ADC for Google APIs, environment tokens for GitHub, and existing kubeconfig
  handling for in-cluster scans. The command MUST NOT accept or store new
  credential values in assessment metadata or reports.

### Check selection and execution

- **REQ-0017-07**: `--engine`, `--check`, `--exclude-check`, and `--min-severity`
  MUST apply across selected providers. Engine defaults and explicit-check engine
  resolution MUST match the existing CLI. `scan all` MUST NOT imply
  `--engine all`. Check IDs MUST be validated once against the registry and then
  partitioned by check metadata, so mixed-provider check lists are valid.
  Explicitly included checks owned by unselected providers and unknown included
  or excluded check IDs MUST be usage errors. Known exclusions for unselected
  providers MUST be allowed.
- **REQ-0017-08**: Syntactic argument validation, check selection, and policy-file
  validation MUST occur before provider execution. Invalid input MUST return
  exit code 2 with a useful diagnostic and MUST NOT initiate scans.
- **REQ-0017-09**: Selected providers MUST execute sequentially in the order
  GCP, GKE, GitHub, using their existing checks and provider contexts.
  Authentication, target-resolution, or execution failure in one provider MUST
  NOT prevent independent providers from running or discard collected results.
  The implementation MUST retain per-check and per-resource failure isolation.
- **REQ-0017-10**: If shared project resolution fails, the assessment MUST record
  the failure for GCP and GKE, MUST NOT substitute an empty successful scope or
  scan a broader scope, and MUST still run a selected GitHub provider. If project
  resolution succeeds but GCP checks fail, GKE MUST still use the resolved scope.
- **REQ-0017-11**: A selected provider with no checks after filtering MUST be
  recorded as `empty` with a reason, without initializing its scanning clients
  or tools solely to run zero checks. GCP scope discovery MAY still run when
  needed by selected GKE checks. Successfully resolved scope with no applicable
  resources MUST be distinguished from discovery failure and MUST NOT be
  described as a security pass.
- **REQ-0017-12**: Progress and diagnostics MUST identify the provider and remain
  on stderr. `--no-progress` and existing non-TTY behavior MUST be preserved.
  `--inline` stdout MUST contain only the single requested report.

### Assessment data and reporting

- **REQ-0017-13**: A combined assessment MUST retain overall start/end times and
  one provider-run record for each supported provider. Each record MUST contain
  provider identity, execution state, requested and resolved scope where
  available, executed check IDs, findings/status counts, timing when executed,
  and sanitized failure or empty-scope reasons where applicable.
- **REQ-0017-14**: Combined findings MUST carry explicit provider identity from
  the executing check's metadata, not inferred from check IDs, resource names,
  or evidence. Existing engine provenance MUST be preserved. Aggregation MUST
  preserve every finding, reference, remediation, sanitized evidence, and
  assessment decision without automatic deduplication.
- **REQ-0017-15**: Assessment completeness MUST be `partial` when any selected
  provider has an initialization, discovery, or execution failure, including
  check-level `ERROR` findings. Otherwise it MUST be `complete`. Unselected
  providers, security `FAIL` findings, and expected `SKIPPED` or `MANUAL` findings
  MUST NOT alone make an assessment partial. Complete execution MUST NOT be
  labeled as all checks passing or full security coverage.
- **REQ-0017-16**: The existing `--policy` MUST be applied once to the aggregated,
  normalized findings before final summaries, rendering, and finding-threshold
  evaluation. Provider summaries MUST use the effective findings while retaining
  original statuses and reasons. Policy filtering MUST NOT erase execution
  failures or turn a partial assessment into a complete one.
- **REQ-0017-17**: Every existing report format (HTML, JSON, Markdown, CSV, SARIF)
  MUST support one combined report. Each format MUST expose finding provider
  provenance and assessment/provider execution metadata, including failed or
  empty providers that produced no findings. Output MUST be deterministic for
  the same assessment data and retain existing escaping/redaction protections.
- **REQ-0017-18**: The HTML report MUST show overall completeness, scan timing,
  existing aggregate counts, and a provider summary with scope, execution state,
  counts, and errors. Its unified findings table MUST add a provider column and
  provider filtering composable with existing engine, status, severity, and text
  filters. Unselected providers MUST be visible as not selected, not as errors.
  Existing offline, no-JavaScript, accessibility, and print behavior MUST remain.
- **REQ-0017-19**: `scan all` MUST retain the existing default Markdown format,
  `--format`, `--output`, and `--inline` behavior, writing exactly one report.
  Default files MUST follow
  `.reports/<engine>-all-<timestamp>.<extension>`, using the existing engine-label
  rules. Selected-provider failures MUST NOT prevent writing the partial report.
  Output failures MUST be reported explicitly and return a nonzero exit code.
- **REQ-0017-20**: Combined findings MUST use the existing triage ordering
  (status, descending severity, check ID, resource), with explicit provider and
  engine tie-breakers. Aggregate check counts MUST count executed checks only,
  not checks merely planned for providers that failed initialization.

### Exit behavior and compatibility

- **REQ-0017-21**: `scan all` MUST return 0 for complete execution without a
  configured finding-threshold breach, 1 for complete execution breaching
  `--fail-on`, 2 for invalid input, and 3 for partial execution or report-writing
  failure. Execution/output failure MUST take precedence over finding-threshold
  breaches. `--fail-on never` MUST NOT suppress execution/output failures.
- **REQ-0017-22**: Shared report/model extensions MUST preserve existing
  single-provider semantics and legacy report shapes when combined-assessment
  metadata is absent. No new SDK or external-tool dependency MUST be required
  for an unselected provider. Scanning MUST remain read-only.

## Design

### CLI examples

These commands are proposed interfaces, not implemented commands.

Explicit projects select GCP and GKE:

```bash
heimdall scan all \
  --project production \
  --project staging \
  --format html
```

Organization discovery selects both Google providers; GitHub is also selected:

```bash
heimdall scan all \
  --gcp-org 123456789012 \
  --exclude-project 'sandbox-*' \
  --github-org example-org \
  --format html \
  --output assessment.html
```

GitHub-only assessment, with the Google providers shown as not selected:

```bash
heimdall scan all --github-org example-org --format json --inline
```

### Flag ownership

| Options | Consumer |
|---------|----------|
| `--gcp-org`, `--folder`, `--project`, `--exclude-project` | Shared GCP/GKE scope resolution |
| `--quota-project` | GCP and GKE API clients and relevant external scans |
| `--allowed-domain`, `--monitoring-project` | GCP checks only |
| `--cluster`, `--kube-context`, `--no-in-cluster` | GKE only |
| `--github-org`, `--repo` | GitHub scope selection |
| `--exclude-repo`, `--include-archived`, `--include-forks`, `--min-approvals` | GitHub only |
| `--engine`, `--check`, `--exclude-check`, `--min-severity` | Shared check selection |
| `--prowler-path`, `--prowler-timeout` | Every selected Prowler execution |
| `--policy`, `--fail-on`, `--format`, `--output`, `--inline`, `--no-progress` | Assessment-wide behavior |

Provider scope is selected before check filtering. An explicit GitHub-only
check list with Google scope alone is therefore invalid; it does not implicitly
select GitHub. Scope never expands to the credentials' default project.

### Orchestration

Separate provider preparation/execution from final rendering. Reuse the existing
provider environment and runner paths rather than invoking CLI subcommands or
rendering temporary per-provider reports.

Resolve shared projects through the existing `GcpEnvironment` discovery helper.
Reuse its cached resolution for GCP and pass the resulting project IDs to GKE
and its external engine targets. Apply exclusions before either provider scans
projects. Explicit Kubernetes contexts remain governed by existing GKE target
validation and cannot broaden the resolved project/cluster scope.

Keep Google and GitHub client contexts separate, including Prowler environment
overrides. Share Google credentials/quota configuration without leaking GitHub
tokens into another provider's subprocess environment.

### Data model

Extend `ScanResult` with optional combined-assessment metadata backed by frozen
dataclasses. Existing construction without that metadata continues to work.
Provider run states are:

| State | Meaning |
|-------|---------|
| `not_selected` | No scope supplied; no provider execution attempted |
| `empty` | No checks selected or successfully resolved scope has no resources |
| `completed` | Execution finished without operational errors; security findings may fail |
| `error` | Initialization/discovery failed or execution produced operational errors |

An error-state provider retains any findings already collected. GCP can still
execute organization-level checks when no projects are found; GKE is empty in
that case. A missing explicit target is a resolution error, not an empty scope.

Add optional provider provenance to `Finding`, populated by the combined
execution path from check metadata. Serialize it only when present to preserve
legacy single-provider output. Use provider-run records for startup failures
rather than inventing security check IDs or presenting synthetic security passes.

### Format representation

- **JSON:** retain existing scan fields; add assessment metadata containing
  completeness and provider-run records, plus provider identity on findings.
- **HTML / Markdown:** add assessment and provider summary sections, followed by
  the unified findings table. HTML adds the interactive provider filter.
- **CSV:** for combined reports, use a fixed superset header and a `record_type`
  column. Emit one `assessment` row, three `provider` rows, then `finding` rows.
  Include explicit completeness, provider state, scope, timing, and error columns;
  encode structured scope/check lists as JSON cells. Irrelevant cells are empty.
  Existing single-provider CSV headers/rows remain unchanged.
- **SARIF:** retain valid SARIF 2.1.0 with one combined run; expose assessment and
  provider-run metadata in run properties and provider identity in result
  properties. Preserve rule IDs and existing result mappings.

Assessment/provider counts are computed after policy application; completeness
and operational errors are captured before policy filtering. An empty finding
table does not hide a failed provider or imply a successful assessment.

## Acceptance criteria

- [ ] User explicitly approves this draft before implementation begins.
- [ ] All `MUST` requirements have tests referencing their requirement IDs.
- [ ] Shared explicit/discovered projects and exclusions reach both providers.
- [ ] Missing scope, empty results, and partial execution are visibly distinct.
- [ ] Mixed-provider checks and existing engine defaults behave as specified.
- [ ] All five formats preserve findings and show provider execution metadata.
- [ ] HTML provider filtering and existing interactions work together offline.
- [ ] Exit-code precedence is verified, including `--fail-on never`.
- [ ] Existing single-provider regression tests remain green.
- [ ] README, CLI help, and directly related architecture/usage docs are updated.
- [ ] Full repository lint, formatting, type checking, and tests pass.

## Test plan

- Parser/selection tests for shared and provider-specific flags, ambiguous
  `--org`, absent scope, misplaced options, mixed-provider check lists, unknown
  check IDs, engine defaults, and invalid policy/input before any scan
  (REQ-01/02/04/05/07/08).
- Fake Google hierarchy tests for project/folder/org precedence, duplicate and
  inactive projects, exclusions, cached discovery, explicit missing targets,
  empty scopes, cluster/context restrictions, and identical native/external GKE
  scope (REQ-03/04/10/11).
- Orchestration tests with injected clients and clocks for provider order,
  credential isolation, startup/discovery/check errors, retained partial results,
  continuation, zero-check providers, and skipped client initialization
  (REQ-06/09/10/11/13/15/22).
- Policy tests spanning providers, including ERROR findings excluded by policy,
  confirming effective counts and original decision data without hiding
  operational incompleteness (REQ-14/15/16).
- Reporter tests for every format with complete, partial, empty, and unselected
  provider records; provenance, deterministic ordering, metadata-only failures,
  redaction, escaping, JSON shape, CSV record types, and SARIF structure
  (REQ-13/14/17/19/20/22).
- HTML/browser tests for provider summaries and combined filters, no matches,
  no-JavaScript rendering, narrow viewports, printing, and existing engine
  filtering (REQ-18).
- CLI integration tests with fake APIs for file/inline output, default paths,
  stderr-only progress, policy application, all exit codes, precedence when
  findings and execution both fail, and unwritable output (REQ-12/16/19/21).
- Existing single-provider and core/reporting regression suites plus the full
  repository quality gate. Tests make no live cloud or GitHub calls.

## Open questions

No unresolved scope questions. The following proposed defaults need approval
as part of this draft:

- Sequential execution with continuation after provider failures.
- Exit code 3 for partial assessments and output failures on `scan all` only.
- Treating check-level ERROR findings as partial execution even with
  `--fail-on never`; unselected/empty providers do not alone make a run partial.
- Mixed-record CSV for combined assessments so failures without findings remain
  machine-readable.
- Rejecting options for providers without scope rather than ignoring them.

Approval accepts these decisions and moves the spec to Accepted. Until then,
only this draft is deliverable; no implementation is to start.
