# Requirements: Heimdall Improvement Roadmap

**Defined:** 2026-10-22  
**Core Value:** A security engineer can run a trustworthy, read-only assessment and quickly understand which risks are real, in scope, and actionable.

## v1 Requirements

### Operator workflow

- [ ] **CLI-01**: An operator can validate scan configuration and credentials before making provider API calls, with actionable errors for missing scope, incompatible options, missing extras, and invalid policy/report settings.
- [ ] **CLI-02**: An operator can preview the checks, engines, target scope, permissions expectations, and output destination that a scan will use before execution.
- [ ] **CLI-03**: A scan reports progress and partial failures consistently, including enough context to identify the provider, target, check, and next troubleshooting step without leaking secrets.
- [ ] **CLI-04**: An operator can reuse a documented configuration/profile for recurring scans while preserving explicit CLI overrides and backwards compatibility.

### Findings and reports

- [ ] **FND-01**: Findings from native and external engines can be correlated or grouped without losing engine provenance, original status, evidence, references, or remediation.
- [ ] **FND-02**: Finding identity and ordering are deterministic across repeated scans, and report consumers can distinguish new, persistent, resolved, and changed findings when historical input is provided.
- [ ] **FND-03**: JSON, SARIF, CSV, Markdown, and HTML outputs expose a documented common schema for status, assessment, severity, references, remediation, resource, and provenance.
- [ ] **FND-04**: HTML and terminal/report summaries provide useful triage views by status, severity, provider/scope, engine, control, and resource, including accessible empty/error states.

### Security coverage

- [ ] **COV-01**: Native GKE/Kubernetes checks cover the highest-value workload controls that are currently deferred, including RBAC, pod/workload security, network policy, image provenance/content, and node-runtime hardening.
- [ ] **COV-02**: Every new or changed check has stable metadata, benchmark/version references, permissions documentation, manual-check mapping where needed, and PASS/FAIL/error-path tests.
- [ ] **COV-03**: Benchmark catalogs and coverage reporting identify gaps, overlaps, stale references, and differences between native and external-engine coverage.

### Reliability and maintainability

- [ ] **REL-01**: Provider API failures, timeouts, rate limits, and unavailable services are handled per resource/check with bounded retries or explicit skip/error outcomes and useful diagnostics.
- [ ] **REL-02**: Large scans have bounded memory/time behavior and can use safe concurrency or caching where provider semantics permit, while retaining deterministic output and read-only guarantees.
- [ ] **REL-03**: Packaging, optional extras, container targets, and CI checks are tested as users install and run them, including minimal and full environments.
- [ ] **REL-04**: Contributor-facing contracts and fixtures make it straightforward to add a provider/check/reporter without duplicating boilerplate or relying on live cloud/GitHub calls.

## v2 Requirements

### Integrations and lifecycle

- **INT-01**: Findings can be exported to SCC or another ticket/SIEM destination using stable lifecycle semantics and least-privilege credentials.
- **INT-02**: Scheduled scans can persist historical results and produce trend/regression summaries.
- **INT-03**: Additional providers can be added through the provider-neutral core contracts without changing runner or reporter behavior.

### Advanced assessment

- **ADV-01**: Users can define organization-specific controls, exceptions, and policy packs without modifying Python code.
- **ADV-02**: A signed, reproducible release includes provenance for the tool, bundled analyzers, and benchmark catalogs.

## Out of Scope

| Feature | Reason |
|---------|--------|
| SCC export in the near-term roadmap | Deferred until finding identity and lifecycle behavior are stable |
| Auto-remediation | Conflicts with read-only safety and requires a separate authorization model |
| Hosted dashboard/service | Offline CLI and report artifacts are the current deployment model |
| AWS/Azure/GitLab providers | Provider-neutral extension work is deferred until the core contracts mature |

## Traceability

| Requirement | Phase | Status |
|-------------|-------|--------|
| CLI-01 | Phase 1 | Pending |
| CLI-02 | Phase 1 | Pending |
| CLI-03 | Phase 1 | Pending |
| CLI-04 | Phase 1 | Pending |
| FND-01 | Phase 2 | Pending |
| FND-02 | Phase 2 | Pending |
| FND-03 | Phase 2 | Pending |
| FND-04 | Phase 2 | Pending |
| COV-01 | Phase 3 | Pending |
| COV-02 | Phase 3 | Pending |
| COV-03 | Phase 3 | Pending |
| REL-01 | Phase 4 | Pending |
| REL-02 | Phase 4 | Pending |
| REL-03 | Phase 4 | Pending |
| REL-04 | Phase 4 | Pending |

**Coverage:**
- v1 requirements: 15 total
- Mapped to phases: 15
- Unmapped: 0
- Mapping validated for the four-phase near-term roadmap; all v1 requirements remain Pending.

---
*Requirements defined: 2026-10-22*
*Last updated: 2026-10-22 after roadmap creation*
