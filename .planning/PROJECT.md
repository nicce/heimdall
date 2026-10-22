# Heimdall

## What This Is

Heimdall is a reusable, read-only Python security assessment tool for GCP foundations,
GKE workloads, and GitHub/GitHub Actions. It normalizes native and external-engine
checks into deterministic findings and renders them as machine-readable or human-friendly
reports for security engineers and platform teams.

This planning cycle is a brownfield improvement roadmap: the existing scanner is useful
and broadly tested, but its next gains should come from a clearer operator experience,
stronger finding/report semantics, more meaningful workload coverage, and production
reliability.

## Core Value

A security engineer can run a trustworthy, read-only assessment and quickly understand
which risks are real, in scope, and actionable.

## Requirements

### Validated

- ✓ Core check, finding, registry, runner, policy, provider, reporter, and CLI scaffolding
  exists and is covered by the current test suite.
- ✓ Native GCP, GKE API, GitHub, workflow analyzer, and Prowler scan paths are implemented.
- ✓ Findings are normalized with status, severity, references, remediation, evidence, and
  engine provenance.
- ✓ Reports are available as JSON, Markdown, CSV, SARIF, and offline HTML.

### Active

- [ ] Make common scan workflows easier to configure, preview, run, and troubleshoot.
- [ ] Make findings comparable, deduplicated, auditable, and useful across engines and runs.
- [ ] Close the highest-value gap between GKE configuration checks and workload/runtime
  security assessment.
- [ ] Improve reliability, performance, packaging, and contributor workflows without
  weakening the read-only and fail-soft guarantees.

### Out of Scope

- SCC export (spec 0016) — explicitly deferred until the normalized finding lifecycle and
  export contract are stable.
- Mutating remediation or auto-fix operations — the product remains read-only by default.
- A web service or hosted multi-tenant control plane — offline/CLI operation is the current
  deployment model.
- Broad provider expansion in this roadmap — AWS, Azure, and GitLab remain future work
  after the provider-neutral core has stronger extension contracts.

## Context

- The repository is a mature brownfield Python 3.11 project with 68 source modules and
  53 test files, managed with `uv`, Ruff, mypy, and pytest.
- Existing specs cover the core framework, manual checks, GCP/GKE/GitHub checks, Prowler,
  policies, reports, containers, benchmark catalogs, and finding provenance.
- The current implementation deliberately avoids unconditional runtime dependencies and
  keeps provider SDKs as optional extras.
- The current quality baseline is strong enough to support incremental changes: the working
  tree is clean, and no TODO/FIXME markers were found in the scanned source/docs.
- The most important product risk is not only missing checks; it is operator uncertainty:
  scope, engine overlap, policy outcomes, permissions, partial failures, and remediation
  priorities must be obvious in the command output and reports.

## Constraints

- **Read-only safety**: scanners must never modify target resources; any future side-effecting
  integration must be opt-in and separately permissioned.
- **Compatibility**: preserve Python 3.11 support, optional provider extras, current CLI
  commands, report formats, and stable check IDs unless a migration is specified.
- **Traceability**: every automated check and roadmap feature must retain benchmark/version
  references and have tests that prove its behavior.
- **Data minimization**: evidence and logs must remain sanitized; scan reports may contain
  sensitive resource identifiers and must not expose credentials.
- **Quality gate**: changes must pass Ruff, formatting, mypy, pytest, and relevant container/
  packaging checks.

## Key Decisions

| Decision | Rationale | Outcome |
|----------|-----------|---------|
| Prioritize a balanced, near-term roadmap | The project needs both user-visible polish and technical hardening | — Pending |
| Keep the roadmap to 3–5 phases | A focused sequence is more actionable than a large backlog | — Pending |
| Defer SCC export | Export depends on stable finding identity and lifecycle semantics | — Pending |
| Prefer incremental contracts over rewrites | Existing providers, reporters, and specs are valuable compatibility anchors | — Pending |

## Evolution

This document evolves at phase transitions and milestone boundaries.

**After each phase transition**:
1. Move validated requirements to Validated and record the phase.
2. Move invalidated requirements to Out of Scope with a reason.
3. Add newly discovered requirements to Active.
4. Record consequential implementation decisions.
5. Confirm that this description and the core value remain accurate.

**After each milestone**:
1. Review all sections and the roadmap against actual usage.
2. Reassess the core value and deferred scope.
3. Update context with user feedback, metrics, and known risks.

---
*Last updated: 2026-10-22 after project initialization*
