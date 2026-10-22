# Project Research Summary

**Project:** Heimdall  
**Domain:** Offline, read-only, multi-provider cloud and GitHub security assessment CLI  
**Researched:** 2026-10-22  
**Confidence:** HIGH for the near-term sequence; MEDIUM for future correlation and lifecycle semantics

## Executive Summary

Heimdall already has the core scanner surface: native GCP/GKE/GitHub checks, external engines, policy assessment, normalized findings, and JSON, Markdown, CSV, SARIF, and offline HTML reports. The improvement opportunity is not a rewrite or a hosted product. It is to make the existing read-only assessment trustworthy before execution and useful after execution: resolve and preview scope, expose permissions and skipped work, preserve partial failures, retain lossless evidence/provenance, and provide deterministic triage and comparison.

The recommended approach is an incremental pipeline around an immutable `ScanPlan`: validate configuration and capabilities, preview the exact run, execute isolated checks through provider environments and engine adapters, normalize findings, apply policy without erasing observations, then render one versioned report document into all formats. Preserve Python 3.11, the zero-runtime-dependency core, optional provider extras, current CLI/report contracts, stable check IDs, and read-only subprocess safeguards. Do not add broad provider expansion, auto-remediation, hosted storage, or SCC export in this roadmap.

The main risks are false assurance from incomplete access, unstable finding identity, unsafe cross-engine deduplication, and secret leakage in evidence or diagnostics. Mitigate them with explicit `ERROR`/`SKIPPED`/`MANUAL` outcomes, canonical versioned identities and deterministic ordering, additive and auditable correlation groups, recursive bounded sanitization, and compatibility fixtures across every reporter and installation mode.

## Key Findings

### Recommended Stack

Keep the existing stack; its small dependency footprint and compatibility seams are strategic.

**Core technologies:**
- Python 3.11, frozen stdlib dataclasses, `Protocol`, `tomllib`, `argparse` — preserve the dependency-free core and explicit interfaces.
- `uv`, Ruff, strict mypy, and pytest — retain the current development and quality gates.
- Strict hand-written TOML profile parser — support schema versioning, reject unknown keys, and resolve precedence as CLI > profile > default without putting credentials in profiles.
- Existing synchronous provider SDKs with provider-specific bounded retries/timeouts — retry only transient/idempotent operations; do not rewrite around asyncio or add a retry framework.
- JSON as canonical report interchange, with SARIF 2.1.0, CSV, Markdown, and self-contained escaped HTML as projections — one lossless model, deterministic ordering, additive schema evolution.
- Optional provider SDKs and pinned external analyzers — lazy imports, actionable missing-extra diagnostics, and preserved Prowler subprocess isolation.

### Expected Features

Heimdall’s table stakes are an operator trust gate and a durable finding contract:

**Must have (table stakes):**
- Strict preflight and reusable TOML profiles with explicit CLI overrides.
- Scope/execution preview showing resolved targets, checks, engines, permissions expectations, skipped reasons, policy, and output destination without target API calls.
- Consistent progress plus localized partial-failure diagnostics; never convert inaccessible or incomplete work to PASS.
- Lossless common report fields for original status, effective assessment, severity, resource, evidence, references, remediation, and provenance.
- Deterministic identity/order and local comparison states (`new`, `persistent`, `resolved`, `changed`, `unknown`/`not comparable`).
- Triage views by status, severity, provider/scope, engine, control, check, and resource, with explicit empty, partial, and error states.

**Should have (competitive):**
- Explainable JSON scope plans and coverage/overlap reporting.
- Conservative cross-engine concern groups that retain every source observation and disagreement.
- Evidence lineage and provider-specific remediation playbooks without execution.
- CI-friendly diff and threshold modes after lifecycle semantics stabilize.

**Defer (v2+ or out of scope):**
- SCC, ticket, or SIEM export; scheduled persistent history/trends; organization-wide exception packs; signed reports; ownership automation; and additional cloud providers.
- Auto-remediation and hosted dashboards remain explicitly out of scope.
- Fuzzy or LLM-based deduplication is an anti-feature, not a roadmap item.

### Architecture Approach

Keep the current offline pipeline and strengthen its boundaries rather than replacing it:

```text
CLI/config -> validation + immutable ScanPlan -> provider/engine execution
           -> normalized observations + diagnostics -> identity/correlation
           -> policy/assessment -> common report document -> all reporters
```

**Major components:**
1. **CLI/config and planner** — parse profiles and flags, validate side-effect-free inputs, resolve scope/checks/engines, permissions, capabilities, and output into the plan that preview and execution both consume.
2. **Registry, provider environments, and engine adapters** — retain deterministic check metadata and lazy optional dependencies; providers own API semantics and read-only discovery; external engines stay bounded subprocess boundaries.
3. **Execution coordinator** — run isolated checks, emit safe progress, localize errors/timeouts/skips, and preserve compatibility of `ScanResult`.
4. **Finding normalizer, identity, correlation, and policy** — sanitize and validate observations, assign versioned identities, correlate only through explicit mappings and canonical resources, then apply policy without changing original evidence/status.
5. **Common report document and reporters** — make JSON the canonical lossless representation; render terminal/HTML/CSV/Markdown/SARIF without reinterpreting security meaning.
6. **Catalog and extension contracts** — version benchmark metadata, permissions, capabilities, and correlation aliases; add entry-point plugins only after contracts and trust/version handling are proven.

### Critical Pitfalls

1. **Incomplete access becomes PASS or aborts everything.** Classify permission, disabled service, not-found, timeout, and throttling separately; emit actionable per-resource/check outcomes and preserve incomplete coverage in summaries and exit behavior.
2. **Finding identity and resource canonicalization are unstable.** Use a versioned SHA-256 over canonical schema/engine/check/resource inputs, excluding timestamps, messages, evidence, and status; add permutation, rename, duplicate, and history golden tests.
3. **Cross-engine deduplication destroys meaning.** Correlation must be explicit, conservative, additive, and count-conserving; retain raw observations, provenance, scope, evidence, and disagreement rather than merging findings destructively.
4. **Evidence and diagnostics leak secrets.** Use allow-listed bounded evidence, recursive redaction before serialization/logging, sanitized exception and subprocess output, and canary tests across JSON, SARIF, CSV, Markdown, HTML, logs, and progress.
5. **Reliability and workload checks produce misleading results.** Bound retries/concurrency/output, honor provider reset headers, preserve deterministic reduction, and make GKE checks account for selectors, policy enforcement, inheritance, applicability, and missing context instead of treating object presence as effective security.

## Implications for Roadmap

Based on the combined research and the requirements mapping, use four phases. This order is dependency-driven and should not be collapsed into “features first”: later phases depend on contracts established earlier.

### Phase 1: Operator Workflow, Plan, and Preflight

**Rationale:** Scope and execution are currently distributed through CLI/provider paths. Finding history, progress, and reliable diagnostics cannot be trusted until the actual run is explicit and validated before provider calls.

**Delivers:** An immutable internal `ScanPlan`; strict TOML profiles with CLI > profile > default precedence; preflight for scope, incompatible options, policy/report settings, credentials and optional extras; side-effect-free preview; safe progress events; consistent partial/error/skip diagnostics and redaction. Preserve existing flags, commands, defaults, and exit semantics.

**Addresses:** CLI-01 through CLI-04, the configuration/profile, scope-plan, progress, sensitive-report, and operator UX table stakes.

**Avoids:** False PASS from missing access, misleading preview claims, secret leakage, eager optional imports, and provider-specific CLI branching. Do not introduce concurrency here.

### Phase 2: Finding Lifecycle and Common Reports

**Rationale:** Stable identity and a lossless schema are prerequisites for correlation, historical comparison, useful triage, and any future SCC/export work. This is the highest-risk contract phase and must precede irreversible integrations.

**Delivers:** Versioned observation identity and canonical resource normalization; deterministic ordering; explicit non-destructive cross-engine groups; pure report-to-report comparison with `new`/`persistent`/`resolved`/`changed`/`not comparable`; common versioned report document; parity updates for JSON, SARIF, CSV, Markdown, HTML, and terminal summaries; status/assessment separation and useful triage filters.

**Addresses:** FND-01 through FND-04, evidence lineage, remediation metadata, SARIF fingerprints, and offline baseline comparison.

**Avoids:** Message/severity fuzzy matching, destructive deduplication, treating absence as resolution when scope was skipped, flattening policy decisions into observations, and making HTML or CSV the domain model.

### Phase 3: GKE/Kubernetes Workload Coverage and Catalog Integrity

**Rationale:** New workload checks depend on the plan, provider capability metadata, finding/report contracts, and explicit partial/unknown outcomes. Implementing them earlier would multiply false-positive and compatibility risk.

**Delivers:** Highest-value read-only workload coverage in a deliberate order—RBAC, pod/workload security, network policy, image provenance/content, then node/runtime hardening—plus permissions documentation, stable metadata, benchmark/version mappings, PASS/FAIL/error/skip/manual fixtures, catalog validation, and native-versus-external coverage/overlap reporting.

**Addresses:** COV-01 through COV-03, remediation references, permission-aware preview, and contributor check contracts.

**Avoids:** Object-presence-only checks, unsupported-context false positives, stale or duplicated benchmark references, unpinned analyzer semantics, and claims of coverage where checks were not actually executed. Kubernetes selector/enforcement semantics need explicit fixtures.

### Phase 4: Reliability, Performance, Packaging, and Contributor Contracts

**Rationale:** Retry, concurrency, packaging, and extension changes cross every boundary and can alter API load and deterministic output. Stabilize the plan, lifecycle, and workload contracts first, then harden execution against real provider behavior.

**Delivers:** Typed provider error classification; bounded Google/GitHub retry budgets, timeouts, rate-limit handling, and diagnostics; bounded provider-specific concurrency/caching only where safe; memory/output/cancellation bounds; minimal/full/container packaging matrices; pinned external-engine compatibility fixtures; reusable provider/check/reporter contract fixtures. Consider entry points only after the trust and version model is agreed.

**Addresses:** REL-01 through REL-04 and the remaining packaging, performance, and contributor differentiators.

**Avoids:** Retry storms, unsafe shared clients, nondeterministic completion-order reports, leaked subprocesses, undeclared dependencies, and accidental changes to stable IDs, CLI flags, report fields, or read-only behavior.

### Phase Ordering Rationale

- Phase 1 makes scope, capabilities, and execution coverage explicit; without it, “resolved” findings and progress are unreliable.
- Phase 2 turns observations into a durable compatibility contract; Phase 3 can then add many checks without inventing inconsistent metadata or lifecycle behavior.
- Phase 3 is deliberately after report semantics because GKE workload checks have the highest semantic false-positive risk.
- Phase 4 is last because performance and concurrency must optimize a deterministic reducer, not define one.
- Every phase should add compatibility, redaction, deterministic-order, and read-only tests; packaging validation must not wait until the end even though the full matrix belongs in Phase 4.

### Research Flags

Phases likely needing deeper research during planning:
- **Phase 1:** Resolve the exact current CLI compatibility surface, provider discovery without API calls, credential-presence boundaries, and profile schema/precedence. This is mostly repository-specific design work.
- **Phase 2:** Required research. Canonical GCP/GKE/Kubernetes/GitHub resource identities, plan hash scope, correlation authority, SARIF fingerprint/property mapping, policy precedence, and schema migration need decisions and fixtures before implementation.
- **Phase 3:** Required research. Kubernetes API/RBAC access, Pod Security and NetworkPolicy semantics, image provenance signals, node-runtime data availability, benchmark revisions, and manual versus automated coverage need provider-specific validation.
- **Phase 4:** Required research before concurrency/retry implementation. Confirm SDK thread-safety, provider quota semantics, GitHub reset/secondary limits, timeout ownership, analyzer packaging, and container behavior.

Phases with standard patterns (skip research-phase for the well-understood portions):
- **Phase 1:** TOML parsing, dataclass validation, CLI precedence, and progress-event plumbing are established patterns once current command compatibility is mapped.
- **Phase 2:** Canonical JSON hashing, deterministic sorting, additive report projection, and SARIF 2.1.0 output are well documented; the project-specific identity/correlation decisions still require research.
- **Phase 4:** Packaging smoke tests, fixture-based contract tests, bounded subprocess execution, and standard retry classification are established patterns; provider-specific limits remain a flag.

## Confidence Assessment

| Area | Confidence | Notes |
|------|------------|-------|
| Stack | HIGH | Existing repository constraints and official Google/SARIF/PyPA documentation strongly support incremental preservation. Exact third-party versions were intentionally not assumed. |
| Features | HIGH | Requirements, README, existing specs, and official AWS/GitHub behavior align on lifecycle, provenance, preview, and report-consumption needs; market generalizations are less certain. |
| Architecture | HIGH for current boundaries; MEDIUM for future lifecycle | Current registry/runner/provider/reporter seams are directly grounded in code; identity, correlation, and extension loading remain design decisions. |
| Pitfalls | HIGH for current risks; MEDIUM for scale/concurrency risks | Current-code analysis and official provider/Kubernetes/SARIF behavior support the critical risks; large-scan behavior requires validation. |

**Overall confidence:** HIGH for the four-phase roadmap and its ordering; MEDIUM for the exact identity, correlation, and concurrency contracts.

### Gaps to Address

- **Canonical resource identity:** Define provider-specific URI/casing/alias rules and synthetic finding behavior before enabling historical comparison.
- **Correlation authority:** Decide whether explicit aliases live in check metadata, a versioned catalog, or a separate registry; require review/versioning for mappings.
- **Comparison semantics:** Define plan/scope/check-version compatibility and when a finding is `resolved` versus `unknown` or `not comparable`.
- **Error granularity:** Prefer resource-level errors when targets are known plus one discovery diagnostic, but validate this against current `ScanResult` and reporter consumers.
- **Policy precedence:** Specify behavior for multiple references, future exceptions, and correlated observations without allowing incomplete execution to become PASS.
- **Concurrency scope:** Choose per-provider operation, resource, or check only after SDK ownership and quota behavior are tested.
- **Benchmark and analyzer drift:** Pin catalog and external-engine versions; verify current references and parser behavior during Phase 3/4 planning.
- **Runtime state:** `.planning/STATE.md` was not present, so no additional state-specific scope constraints could be verified beyond PROJECT.md and REQUIREMENTS.md.

## Sources

### Primary (HIGH confidence)
- `.planning/PROJECT.md` and `.planning/REQUIREMENTS.md` — product constraints, active requirements, traceability, and explicit deferred/out-of-scope items.
- `.planning/research/STACK.md` — existing stack decisions, dependency policy, report/identity recommendations, and official source links.
- `.planning/research/FEATURES.md` — table stakes, differentiators, anti-features, dependencies, and MVP ordering.
- `.planning/research/ARCHITECTURE.md` — current code seams, proposed pipeline, invariants, and open design decisions.
- `.planning/research/PITFALLS.md` — current-code risks, provider/Kubernetes semantics, phase warnings, and mitigations.
- Repository sources cited by the research: `src/heimdall/core/{check,models,policy,registry,runner}.py`, `src/heimdall/cli.py`, provider environments, Prowler runner/parser, reporters, README, AGENTS.md, and specs 0006, 0010, 0012, 0014, 0015.

### Official external references
- GitHub SARIF support and upload/code-scanning documentation.
- OASIS SARIF 2.1.0 schema.
- Google API retry documentation and Google Cloud retry strategy guidance.
- PyPA entry-points specification.
- GitHub REST API rate-limit and usage guidance.
- Kubernetes Pod Security Standards and NetworkPolicy documentation.
- AWS Security Hub findings documentation as a lifecycle model reference, not a requirement to copy its hosted architecture.

### Research limitations
- Web search was unavailable without the configured Brave API key; conclusions were anchored in the repository and directly fetched official documentation.
- Third-party version claims were intentionally excluded as planning assumptions; verify exact versions during phase planning.

---
*Research completed: 2026-10-22*  
*Ready for roadmap: yes*
