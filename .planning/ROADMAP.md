# Roadmap: Heimdall

## Phases

- [ ] **Phase 1: Operator Workflow, Plan, and Preflight** - Make every scan understandable and safely validated before provider calls.
- [ ] **Phase 2: Finding Lifecycle and Common Reports** - Make findings stable, comparable, lossless, and useful for triage across report formats.
- [ ] **Phase 3: GKE/Kubernetes Workload Coverage and Catalog Integrity** - Close the highest-value workload-control gaps while making check and benchmark coverage auditable.
- [ ] **Phase 4: Reliability, Performance, Packaging, and Contributor Contracts** - Harden execution and delivery without weakening read-only or fail-soft guarantees.

## Phase Details

### Phase 1: Operator Workflow, Plan, and Preflight
**Goal**: Operators can resolve, validate, preview, and repeat a scan with clear scope, capability, permission, and failure expectations before execution.
**Depends on**: Nothing (first phase)
**Requirements**: CLI-01, CLI-02, CLI-03, CLI-04
**Success Criteria** (what must be TRUE):
  1. An operator can run a side-effect-free preflight that catches invalid scope, incompatible options, unavailable extras/analyzers, and invalid policy/report settings before provider API calls, with a corrective diagnostic and no secret leakage.
  2. An operator can preview the resolved targets, checks, engines, expected permissions, exclusions, likely skips, policy, and output destination, and the preview matches the plan used for execution.
  3. A running scan reports safe, consistent progress and records provider/target/check-specific partial failures with an explicit next troubleshooting action rather than silently passing or aborting unrelated work.
  4. An operator can store recurring scope, check, engine, policy, and report settings in a documented versioned TOML profile, with explicit CLI overrides taking precedence and existing CLI behavior preserved.
**Suggested plan topics**:
  - Introduce an immutable scan-plan/config-resolution boundary and CLI/profile precedence model.
  - Implement strict TOML profile parsing, capability checks, preflight diagnostics, and a stable preview representation.
  - Extend runner outcomes and progress events for localized errors, skips, permissions, and troubleshooting context.
  - Add CLI, profile, preview, no-provider-call, compatibility, and redaction tests.
**Plans**: TBD
**UI hint**: yes

### Phase 2: Finding Lifecycle and Common Reports
**Goal**: Security engineers can compare and triage findings across engines and repeated scans without losing the original observation or report meaning.
**Depends on**: Phase 1
**Requirements**: FND-01, FND-02, FND-03, FND-04
**Success Criteria** (what must be TRUE):
  1. A finding retains its original status, assessment, evidence, references, remediation, resource, check/control identity, and engine provenance even when related observations are grouped across engines.
  2. Equivalent scans produce deterministic finding identities, ordering, and summary counts, and a comparison with historical input labels new, persistent, resolved, changed, and non-comparable findings without treating skipped or incomplete coverage as resolution.
  3. JSON, SARIF, CSV, Markdown, and offline HTML expose the documented common schema and consistent status, assessment, severity, resource, references, remediation, provenance, and execution-gap semantics.
  4. Terminal and HTML reports provide usable triage by status, severity, provider/scope, engine, control, and resource, with explicit empty, partial, error, and no-match states.
**Suggested plan topics**:
  - Define versioned canonical finding identity, resource normalization, deterministic ordering, and pure historical comparison.
  - Add conservative additive cross-engine correlation that preserves every source observation and disagreement.
  - Publish the common report schema and align all reporters, including SARIF fingerprints and lifecycle mappings.
  - Build deterministic, fixed-clock, permutation, count-conservation, comparison, schema, and redaction golden fixtures.
**Plans**: TBD
**UI hint**: yes

### Phase 3: GKE/Kubernetes Workload Coverage and Catalog Integrity
**Goal**: Operators receive meaningful, auditable GKE/Kubernetes workload assessments whose controls and benchmark coverage can be trusted.
**Depends on**: Phase 2
**Requirements**: COV-01, COV-02, COV-03
**Success Criteria** (what must be TRUE):
  1. Native workload checks cover the highest-value deferred controls across RBAC, pod/workload security, network policy, image provenance/content, and node-runtime hardening, with applicability and missing context represented explicitly.
  2. Each new or changed check exposes stable metadata, benchmark/version references, required permissions, remediation/context, and manual-check mapping where automation is not sufficient.
  3. Every new or changed check has passing, failing, permission/error, and relevant partial-context tests using fixtures rather than live cluster calls.
  4. Catalog and coverage reports identify missing controls, overlaps, stale references, and native-versus-external engine differences in a form an operator or contributor can act on.
**Suggested plan topics**:
  - Model workload/resource discovery and applicability boundaries without weakening provider isolation or read-only behavior.
  - Implement prioritized RBAC, workload security, network policy, image, and node-runtime checks with stable metadata.
  - Reconcile benchmark catalogs, permissions, manual mappings, overlap aliases, and coverage reporting.
  - Add fixture-driven Kubernetes API/RBAC denial, selector, inheritance, and incomplete-context tests.
**Plans**: TBD
**UI hint**: yes

### Phase 4: Reliability, Performance, Packaging, and Contributor Contracts
**Goal**: Large and imperfect scans remain bounded and diagnosable, while users can install supported variants and contributors can extend Heimdall safely.
**Depends on**: Phase 3
**Requirements**: REL-01, REL-02, REL-03, REL-04
**Success Criteria** (what must be TRUE):
  1. Provider timeouts, transient failures, rate limits, and unavailable services yield bounded retries or explicit ERROR/SKIPPED outcomes with useful diagnostics, never a false PASS or unbounded wait.
  2. Large scans use bounded memory and execution time and may use safe provider-specific concurrency or caching while preserving deterministic output, cleanup, and read-only behavior.
  3. Minimal installs, optional extras, clean wheel installs, container targets, and CI checks are exercised as users would use them, with missing optional capability failures remaining actionable.
  4. A contributor can add a provider, check, or reporter using documented versioned contracts, reusable fixtures, and duplicate/incompatible plugin diagnostics without live cloud or GitHub calls.
**Suggested plan topics**:
  - Add typed provider error classification, timeout/retry budgets, rate-limit handling, and bounded subprocess/resource limits.
  - Measure scan memory/time behavior and introduce conservative concurrency/caching with deterministic reduction.
  - Test packaging matrices, optional extras, wheel/container smoke paths, pinned analyzer fixtures, and CI quality gates.
  - Formalize Protocol/entry-point or built-in extension contracts, contract fixtures, and contributor documentation.
**Plans**: TBD

## Progress

| Phase | Plans Complete | Status | Completed |
|-------|----------------|--------|-----------|
| 1. Operator Workflow, Plan, and Preflight | 0/TBD | Not started | - |
| 2. Finding Lifecycle and Common Reports | 0/TBD | Not started | - |
| 3. GKE/Kubernetes Workload Coverage and Catalog Integrity | 0/TBD | Not started | - |
| 4. Reliability, Performance, Packaging, and Contributor Contracts | 0/TBD | Not started | - |

## Deferred Backlog

- SCC or ticket/SIEM export until finding identity and lifecycle semantics are stable.
- Hosted service or multi-tenant dashboard.
- Auto-remediation or mutating operations.
- Broad provider expansion (AWS, Azure, GitLab).
- Scheduled persistent history/trend storage, organization-specific policy packs, and signed reproducible release provenance.
