# Architecture Patterns

**Domain:** Read-only, multi-provider security assessment framework  
**Project:** Heimdall  
**Researched:** 2026-10-22  
**Confidence:** HIGH for the current implementation and incremental boundaries; MEDIUM for
future lifecycle/correlation semantics

## Architectural Recommendation

Keep Heimdall as an offline, CLI-oriented pipeline with explicit stages:

```text
CLI/config
   │
   ▼
Validation + immutable ScanPlan ──► preview/catalog
   │
   ▼
Provider environments + engine adapters
   │                         │
   └──── planned checks ─────┘
                 │
                 ▼
        isolated check execution
                 │
                 ▼
  normalized findings + execution diagnostics
                 │
                 ▼
 correlation/identity + optional historical comparison
                 │
                 ▼
        policy/assessment evaluation
                 │
                 ▼
       common report document/model
                 │
                 ▼
      terminal, JSON, CSV, SARIF, HTML
```

This is an incremental strengthening of the existing design, not a rewrite. `Registry`,
`CheckMetadata`, `ScanContext`, `Runner`, `Finding`, `ScanResult`, `apply_policy`, and the
`Reporter` protocol are already useful seams. The roadmap should make the boundaries
explicit and add data around them, rather than move provider logic into a new framework.

The important invariant is that discovery, selection, execution, normalization, policy
assessment, and rendering remain separable. A provider or external engine must not need to
know how a report is rendered, and a reporter must not infer security meaning from a
provider-specific payload.

## Component Boundaries

| Component | Responsibility | Current home | Communicates with |
|---|---|---|---|
| CLI/config adapter | Parse commands, profiles, overrides, output/policy options; produce validated inputs | `cli.py` | Registry, provider factories, planner |
| Scan planner | Resolve provider, scope, engine, include/exclude, severity and permissions expectations into an immutable plan | Currently spread across `_scan_*`, `Registry.select`, `resolve_engines` | Registry, provider descriptors, preview/progress |
| Registry/catalog | Own check classes and stable metadata; deterministic selection and catalog output | `core/registry.py`, `core/check.py` | Planner, runner, `checks` command |
| Provider environment | Resolve target scope and expose read-only domain operations, with caching and normalized resource identities | `providers/*/environment.py` | Checks, engine adapters |
| Engine adapter | Execute or parse a native/external engine while enforcing subprocess, timeout, environment, and output limits | `engines/prowler/*` | Provider environment, runner, normalizer |
| Check contract | Evaluate one concern and yield normalized `Finding` objects | `core/check.py`, provider check packages | Environment, runner |
| Execution coordinator | Run a planned set, isolate failures, emit progress and execution diagnostics | `core/runner.py` | Checks, progress, result model |
| Finding normalizer/identity | Validate, sanitize, assign stable identity, preserve provenance, and correlate equivalent observations | Partly `Finding`, Prowler parser | Runner, history comparator, reports |
| Policy evaluator | Apply reference scope and explicit manual decisions without destroying scanner outcome | `core/policy.py` | Normalized findings, result |
| Report document/reporters | Render one documented result schema into formats; never re-evaluate findings | `reporters/*` | CLI/output destinations |
| Extension contract | Register checks/engines/providers/reporters and declare optional dependencies/capabilities | Registry, engine/reporter maps | Planner, packaging, contributor fixtures |

### Boundary rules

1. **The plan is the source of truth for a run.** Execution and reporting consume the same
   plan metadata; neither reconstructs scope from raw CLI arguments.
2. **Provider environments own API semantics.** Checks may ask for domain operations, but
   should not instantiate SDK clients, construct credentials, or mutate resources.
3. **Engines produce observations, not policy decisions.** Prowler OCSF records are
   normalized into `Finding` objects before policy or reporting.
4. **Policy changes effective assessment, not original evidence.** The current
   `Assessment(original_status, source, reason)` pattern is the right compatibility seam.
5. **Reporters consume a stable result/document contract.** Format-specific mappings belong
   in reporters; exporters must not reach into provider clients.
6. **Optional dependencies fail before API calls when possible.** A missing GCP extra or
   Prowler executable should be represented during validation/plan preview, not discovered
   after unrelated checks have started.

## Data Flow

### 1. Planning and validation

The existing CLI validates some scope and target syntax in `_scan_gcp`, `_scan_gke`, and
`_scan_github`, then calls `Registry.select` and constructs an environment. This should
become a `ScanPlan` (name may change) containing:

```text
provider
scope/targets and exclusions
selected check IDs in deterministic order
selected engines and engine versions/capabilities
policy/report/output configuration
expected permissions (descriptive, not credentials)
warnings and preflight diagnostics
```

Validation must be side-effect free. It may inspect local executable availability,
configuration files, token presence, and target syntax, but should not call a provider API
unless the command explicitly requests target resolution. Preview should be possible with
no cloud mutation and should clearly distinguish “validated locally” from “confirmed by
provider”.

Preserve current behavior during migration:

- `--check` without `--engine` searches all engines.
- Default engine selection remains Prowler plus analyzers where currently configured.
- `Registry.select` returns checks sorted by stable ID.
- Existing commands and options remain accepted; profiles supply defaults, not hidden
  overrides.

### 2. Provider discovery and execution

The plan is passed to a provider environment and engine clients through `ScanContext`.
`GcpEnvironment` and `GkeEnvironment` already cache discovery and return sorted resources;
that behavior is essential for bounded API traffic and repeatable output. Preserve these
properties when adding workload-level GKE coverage.

The runner should continue to isolate one check failure from the whole scan. Extend the
current `ScanResult` rather than replace it, for example by adding optional plan metadata,
execution events/diagnostics, tool versions, and run identity. Existing callers using
`checks`, `findings`, `summary()`, and `has_failures()` must continue to work.

Recommended execution shape:

```text
for planned check in stable order:
    emit planned/started event
    run check with read-only context
    validate ownership and finding contract
    normalize/sanitize each finding
    convert skip, missing client, timeout, rate limit, and exception to
      explicit bounded outcomes
    emit completed/failed event
sort findings by canonical key
```

Safe concurrency may be added later at the provider-operation or check level, but only
behind an explicit scheduler that retains canonical output ordering and per-resource error
boundaries. Do not parallelize arbitrary checks first: shared environment caches and API
quotas make that a reliability risk.

External engines remain subprocess boundaries. Preserve the current Prowler safeguards:
`shell=False`, `stdin=DEVNULL`, an allow-listed environment, bounded timeout, bounded output,
temporary output directory, accepted finding exit code, and normalized OCSF parsing. A future
engine contract should expose these guarantees as required capabilities rather than making
each integration reimplement them.

### 3. Finding identity and correlation

Current `Finding` has `check_id`, `resource`, `status`, severity, evidence, references,
remediation, assessment, and engine. That is enough for compatibility, but not enough for
historical lifecycle or cross-engine correlation if the tuple is treated as identity.

Add identity as a derived, versioned concept rather than changing `check_id`:

- **Observation identity:** engine + check/rule ID + canonical resource identity.
- **Control identity:** normalized benchmark/control references, when present.
- **Correlation key:** explicit alias/group metadata declaring that observations may describe
  the same control/resource risk.
- **Occurrence key:** stable hash of identity inputs, never of message text, timestamps, or
  volatile evidence.

Do not automatically merge native and Prowler findings merely because their messages or
references look similar. Correlation must be conservative and auditable: retain every
original observation, engine, status, evidence, reference, and remediation, and attach a
group/relationship record explaining why observations were grouped. Unknown or ambiguous
matches remain separate.

Canonicalization must be documented and tested for:

- provider/resource URI aliases and location casing;
- check IDs and external rule IDs;
- reference framework/version/control normalization;
- absent resources on synthetic execution findings;
- duplicate observations from retries or paginated API responses.

Historical comparison should consume canonical occurrence keys and produce a separate
state (`new`, `persistent`, `resolved`, `changed`) without overwriting scanner status.
This separation is necessary for the deferred SCC export and scheduled scans.

### 4. Policy evaluation

Run policy after normalization and correlation, but before rendering. Keep policy as a
pure transformation over findings plus a policy document:

```text
original scanner status
       │
       ├── execution errors/skips remain execution outcomes
       ├── matching reference → assess in scope
       ├── unmatched reference → MANUAL
       └── explicit decision → PASS/FAIL only for eligible MANUAL findings
```

The current `core/policy.py` correctly preserves `original_status` and records `source`
and `reason`; retain this behavior. Policy must not turn an API error into PASS, hide
out-of-scope evidence, or silently override a finding based on message text. Any future
policy-pack or exception feature should use typed selectors and explicit precedence, with
strict unknown-key validation like the current TOML loader.

### 5. Reporting

Define a common report document around `ScanResult`, with stable fields for:

- run timestamps and plan/config summary;
- selected checks and engine/provider provenance;
- finding observation identity and optional correlation/history state;
- original status, effective assessment, severity, resource, evidence, references, and
  remediation;
- execution diagnostics and partial-failure counts.

Keep the existing `Finding.to_dict()` fields and add new fields additively. JSON is the
canonical interchange representation; Markdown/terminal and HTML are triage views, CSV is
flat export, and SARIF is an interoperability projection. SARIF should continue mapping
rule ID to check ID but must not discard engine or assessment properties.

Ordering is a contract: sort findings by status triage order, severity rank, canonical
check/observation identity, and canonical resource. Avoid timestamps, dictionary iteration,
provider response order, or process completion order in report ordering. Summary counts must
be computed from the effective status while retaining original status for audit.

## Extension Contracts

### Check/provider contract

Keep `Check` and `CheckMetadata` as the primary contributor API. Strengthen metadata
incrementally with optional fields for permissions, benchmark mappings, capability
requirements, and correlation aliases. Do not require new metadata fields from existing
third-party checks without defaults.

A valid check must:

- have a stable namespaced ID and declared provider/scope/engine;
- use only the supplied `ScanContext` and read-only environment methods;
- return `Finding` instances it owns, or raise typed skip/missing-client exceptions;
- produce sanitized, bounded evidence and stable resource identifiers;
- include references, remediation, and tests for PASS, FAIL, and error/skip paths.

Provider descriptors should declare how to construct an environment, required optional
extra, credential source, supported scopes, read-only permission expectations, and target
validation. This lets the planner and `checks`/preview commands explain capability gaps
without importing every provider SDK.

### Engine contract

An engine should declare an ID, version/provenance strategy, supported providers/scopes,
availability/preflight check, bounded execution method, and normalization adapter. Native
checks use the existing `Check` contract; external engines should return raw records only
inside the engine boundary and normalized findings at its output.

### Reporter contract

Retain the small `Reporter` protocol (`name`, `file_extension`, `render`). Add a schema
version and capability declaration through optional protocol methods or a companion
descriptor, not by breaking existing reporter classes. A reporter must be deterministic,
not perform network calls, and render explicit empty/error/partial-scan states.

### Registration and packaging

The current import-time registration works for the built-in package. For future provider
extensions, prefer explicit provider/engine loading or Python entry points only after the
contract is stable. Registration must be deterministic and reject duplicate IDs. Optional
extras remain optional: importing the base package must not import cloud SDKs, and a
missing extra should produce an actionable preflight diagnostic.

## Read-Only and Determinism Invariants

These are architecture-level acceptance criteria, not implementation details:

1. No check or environment method performs create/update/delete/patch operations.
2. External commands use an allow-listed environment and no shell; credentials are never
   placed in findings, logs, or report metadata.
3. Preview and validation do not mutate targets or require broader permissions than scan.
4. Repeating a scan over the same provider responses yields the same check order, finding
   identities, finding order, summaries, and report content except for timestamps explicitly
   marked as volatile.
5. Retries, pagination, concurrency, and engine output order cannot change the canonical
   result.
6. Partial failures are explicit and localized; they never become silent PASS outcomes.
7. Stable existing check IDs, CLI commands, reporter names, JSON fields, and optional-extra
   behavior remain compatible, with schema/versioned migration only when unavoidable.

## Anti-Patterns to Avoid

### Rebuilding the runner around provider-specific branches

Adding another `_scan_*` branch for every engine/provider will repeat validation, credential,
progress, and output bugs. Introduce plan/provider descriptors while retaining thin
compatibility wrappers around the current CLI functions.

### Correlating by message or severity

Messages and severities change between engine versions. This creates false merges and breaks
historical state. Use explicit aliases plus canonical resource/control identities and retain
unmatched observations.

### Using report format as the domain model

CSV and SARIF cannot represent all evidence, policy provenance, or multiple correlated
observations. Normalize once, then project to formats.

### Parallel execution without a deterministic reducer

Completion order, rate limits, shared caches, and duplicate API reads can make results
non-repeatable. Introduce concurrency only with bounded scheduling, per-operation retry
policy, and a stable reducer.

### Eager optional imports or credential probing

Importing all SDKs at CLI startup undermines minimal installations and makes `checks`
unusable offline. Keep lazy imports and report missing extras in preflight.

## Suggested Build Order

The existing requirements already imply a low-risk dependency order:

### Phase 1 — Plan and preflight seam (CLI-01–CLI-04)

Introduce an internal immutable plan/diagnostic model and route the existing provider scan
functions through it. Add config/profile loading with explicit CLI precedence, validation,
and a preview representation. Preserve the current commands and exit codes. Add progress
events that distinguish planned, started, completed, skipped, and failed without secrets.

**Why first:** selection and scope are currently distributed through `cli.py`; identity,
history, and concurrency cannot be trusted until the run being compared is explicit.

### Phase 2 — Finding lifecycle and report document (FND-01–FND-04)

Add canonical identity, conservative correlation groups, optional historical comparison,
and a versioned common report document. Keep `Finding` fields and reporter names backward
compatible. Update all five reporters and terminal summaries from the common model.

**Why second:** SCC and trend features are explicitly deferred until lifecycle semantics
are stable; this phase supplies the contract they will later consume.

### Phase 3 — Workload coverage and catalog integrity (COV-01–COV-03)

Extend GKE/Kubernetes coverage behind provider/environment capabilities, starting with
read-only discovery and permission documentation, then RBAC/pod security/network policy,
image provenance/content, and node-runtime checks. Add benchmark/catalog validation,
overlap reports, and fixtures for each check.

**Why third:** workload checks depend on the plan, provider capability, finding identity,
and report schema; implementing them earlier would multiply compatibility risk.

### Phase 4 — Reliability, performance, and contributor contracts (REL-01–REL-04)

Add typed retry/timeout/rate-limit outcomes, bounded scheduling/caching, packaging matrix
tests, and reusable provider/check/reporter fixtures. Only then enable safe concurrency
where provider semantics permit and introduce explicit engine/provider descriptors.

**Why last:** these changes cross every boundary and can alter output ordering or API load.
They should be validated against the stabilized plan and lifecycle contracts.

## Open Design Decisions for Phase Discussion

1. **Plan identity:** Should a plan hash include policy/report settings and tool/engine
   versions, or only scope and selected checks? The answer affects reproducibility and
   historical comparison.
2. **Correlation authority:** Should aliases be check metadata, a catalog file, or a separate
   versioned correlation registry? A separate registry best avoids coupling native checks to
   external engine versions, but adds packaging and review overhead.
3. **Resource identity:** Which canonical URI rules apply to GCP, GKE, Kubernetes, GitHub
   repositories, workflow files, and synthetic findings? This needs fixtures before history
   is enabled.
4. **Error granularity:** Should a provider API error produce one check-level finding, one
   resource-level finding per known target, or both? Prefer resource-level where the target
   list is known, with one explicit scan diagnostic for discovery failure.
5. **Policy precedence:** How should multiple matching references, future exceptions, and
   correlated observations combine? Current first-match selectors are deterministic but may
   need explicit priority before organization policy packs.
6. **Concurrency scope:** Is concurrency per provider operation, per resource, or per
   independent check? Decide against API quota behavior and cache ownership, not benchmark
   throughput alone.
7. **Extension loading:** When should built-in imports become entry-point plugins? Delay
   until descriptors, duplicate handling, version compatibility, and optional extras have
   contributor tests.
8. **Schema/versioning:** Which additive JSON fields are safe for existing consumers, and
   what migration/version marker is required before adding lifecycle states?

## Sources

- Current `src/heimdall/core/check.py`: check and metadata contract, read-only declaration,
  context/client boundary.
- Current `src/heimdall/core/registry.py`: deterministic registration and selection.
- Current `src/heimdall/core/runner.py`: failure isolation, progress callback, sorting,
  synthetic outcomes, and `ScanResult` compatibility surface.
- Current `src/heimdall/core/models.py`: finding schema, assessment provenance, evidence
  sanitization, severity/status values.
- Current `src/heimdall/core/policy.py`: reference-scoped policy and manual decision semantics.
- Current `src/heimdall/engines/prowler/runner.py` and `parser.py`: subprocess safety,
  bounded execution, provenance, and external normalization.
- Current `src/heimdall/providers/gcp/environment.py` and
  `src/heimdall/providers/gke/environment.py`: cached, sorted, read-only scope discovery.
- Current `src/heimdall/reporters/__init__.py` and reporter implementations: rendering
  protocol and existing JSON/SARIF projections.
- Current `src/heimdall/cli.py`: provider-specific orchestration, compatibility options,
  policy application, output handling, and exit behavior.
- `.planning/PROJECT.md` and `.planning/REQUIREMENTS.md`: active roadmap constraints,
  requirement-to-phase mapping, and explicit SCC/remediation scope boundaries.

