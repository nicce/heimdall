# Domain Pitfalls

**Domain:** Read-only, multi-provider cloud/GitHub security assessment CLI  
**Project:** Heimdall  
**Researched:** 2026-10-22  
**Overall confidence:** HIGH for current-code risks; MEDIUM for future-scale risks

This document is specific to Heimdall's brownfield improvement roadmap. It treats
`PASS`, `FAIL`, `WARN`, `ERROR`, `SKIPPED`, and `MANUAL` as distinct assessment
outcomes, and assumes the product remains offline, read-only, provider-optional,
and compatible with Python 3.11 and existing report consumers.

## Critical Pitfalls

### 1. Treating incomplete access as a clean pass or a globally fatal scan

**What goes wrong:** A missing IAM permission, disabled GCP API, inaccessible
GitHub repository, unavailable GitHub feature, or cluster RBAC denial is
interpreted as `PASS`, or instead aborts the whole scan. The report then gives
false assurance or hides findings from resources the operator could inspect.
GitHub 404s are especially dangerous because a private repository may be
invisible to a token and look identical to a genuinely missing repository.

**Why it happens:** Provider APIs expose different error shapes and endpoint
requirements. Checks are often written around the happy path, while the runner
only sees an exception after several resources have already been evaluated.
Broad exception handling also loses whether the issue was permission, API
availability, not-found, timeout, or throttling.

**Consequences:** Inaccurate compliance claims, misleading exit codes, wasted
troubleshooting, and possible attempts to grant excessive credentials merely to
make the scan green.

**Prevention:**

- Keep typed provider errors and map them per resource/check: permission or
  ambiguous access becomes an explicit `ERROR` or `SKIPPED` with provider,
  target, check, and required permission context; never `PASS`.
- Preserve the distinction between “not applicable”, “not found”, “not
  authorized”, “API disabled”, and “scan failed” in the normalized model.
- Add configuration preflight and a preview that lists expected permissions
  without making mutating calls.
- Require every provider check test to cover success, denial, unavailable
  service, and partial-resource failure paths. Assert that one denied resource
  does not suppress sibling resources.
- Make summaries and exit behavior count incomplete coverage explicitly rather
  than silently treating it as a compliant result.

**Detection:** A scan has zero failures despite known inaccessible projects;
the same private GitHub repository alternates between “not found” and “pass”;
reports lack a provider/check/resource on errors; or a single 403 stops all
other targets.

**Roadmap phase:** **Phase 1 — operator workflow and preflight**, with the
error-contract hardening completed alongside **Phase 4 — reliability**.

### 2. Unstable finding identity and resource canonicalization

**What goes wrong:** The same issue receives a different identity between runs,
engines, or report formats because one path uses a display name, another a
provider UID, and another a generated list index. A renamed resource, changing
API ordering, Prowler output variation, or changed message text then appears as
new/resolved findings or duplicates.

**Why it happens:** `Finding` currently has check ID, engine, resource, and
message, but no explicit lifecycle identity. Provider resource identifiers have
different canonical forms, and opaque external-engine UIDs cannot always be
reconciled safely. Empty synthetic resources are also easy to collapse
accidentally.

**Consequences:** Historical comparison, deduplication, SARIF ingestion,
ticketing, and future SCC export become untrustworthy. Operators cannot tell
whether a risk is persistent or merely moved.

**Prevention:**

- Define a versioned, deterministic identity contract based on provider,
  resource type/scope, canonical resource ID, control/check identity, and
  engine observation where provenance matters. Exclude volatile messages,
  timestamps, ordering, and evidence.
- Normalize native IDs and external UIDs through provider-specific adapters;
  retain raw identity separately for auditability.
- Never group project-level, unknown, or empty-resource findings merely because
  their strings match. Leave unresolved external observations ungrouped with an
  explicit reason.
- Sort planned checks, resources, findings, and report fields deterministically.
- Add golden tests that run equivalent findings in every input permutation and
  compare IDs and serialized output. Add rename, missing-UID, cross-engine, and
  historical new/persistent/resolved/changed cases.

**Detection:** Repeated scans produce noisy diffs; changing API response order
changes report order; native and Prowler results cannot be correlated; or two
unrelated project-level errors merge into one row.

**Roadmap phase:** **Phase 2 — finding lifecycle and report semantics**.

### 3. Over-eager cross-engine deduplication and false equivalence

**What goes wrong:** Native GCP/GKE/GitHub checks and Prowler observations are
merged into one “finding” solely because their titles, check prefixes, or
resources look similar. Alternatively, every engine result is shown as a
separate urgent issue, inflating counts.

**Why it happens:** Engines use different control taxonomies, resource
granularity, evidence quality, and evaluation semantics. A native check may
evaluate a project or policy while Prowler evaluates a concrete resource. A
matching control reference does not prove that the two observations cover the
same scope.

**Consequences:** Lost engine provenance, double-counted risk, incorrect
remediation, and false claims that engines disagree. Suppressing one result can
also hide the only evidence of a real issue.

**Prevention:**

- Preserve immutable source observations and engine provenance; make
  correlation/grouping a derived view, not destructive merging.
- Require explicit concern/control mappings and verified canonical resource
  identity before grouping. Show multiple observations inside a group.
- Keep a separate “unresolved identity” state rather than guessing.
- Define count-conservation tests: grouped output must account for every input
  observation exactly once, and grouping must not mutate findings.
- Compare status, scope, evidence, and benchmark version before labeling
  results as agreement or disagreement.

**Detection:** Totals change when an engine is enabled; a group contains only
one engine after a merge; identical control labels merge different projects;
or suppressing a Prowler result removes the native result too.

**Roadmap phase:** **Phase 2**; defer irreversible external export until these
semantics are stable, consistent with SCC being out of scope for v1.

### 4. Secret leakage through evidence, exceptions, subprocesses, or reports

**What goes wrong:** API payloads, Kubernetes Secret values, GitHub token
material, workflow environment values, authorization headers, or Prowler
records appear in evidence, exception text, debug logs, temporary files, CSV,
HTML, or SARIF. Partial key-name redaction misses secrets nested in lists,
values under unusual keys, or credentials embedded in URLs.

**Why it happens:** Security checks need detailed evidence, provider SDK
exceptions can include request metadata, and external engines produce rich
records. A sanitizer that only recognizes common key names cannot prove that
arbitrary strings are safe. Reports are often copied to tickets or uploaded
without the same controls as runtime logs.

**Consequences:** Credential compromise, disclosure of sensitive resource
topology, violation of data-minimization requirements, and unsafe sharing of
otherwise useful scan artifacts.

**Prevention:**

- Define an allow-list evidence schema per check: identifiers, booleans,
  counts, selected enum values, and bounded metadata only. Do not pass raw
  provider payloads to `Finding`.
- Sanitize recursively and before serialization, including exception messages,
  URLs, headers, environment-derived values, subprocess stderr, and temp-file
  paths. Treat sanitizer tests as security tests, not convenience tests.
- Keep the Prowler subprocess environment allow-listed and never include raw
  OCSF resource payloads in findings. Enforce output size and timeout bounds.
- Add canary tests containing tokens in keys, values, nested structures, URLs,
  and exception text; assert they are absent from JSON, SARIF, CSV, Markdown,
  HTML, logs, and progress callbacks.
- Document that reports contain sensitive resource identifiers even when
  credentials are removed, and provide safe file-permission guidance.

**Detection:** A report contains `authorization`, `token`, `private_key`, or
  secret-like values; logs include full request URLs or response bodies; or a
  newly added check stores an entire API object as evidence.

**Roadmap phase:** **Phase 1** for operator/log/report redaction and
**Phase 4** for subprocess, packaging, and regression hardening.

## Moderate Pitfalls

### 5. False positives from weak scope, semantic defaults, or missing context

**What goes wrong:** A check reports an actionable failure when the control is
not applicable, the resource is intentionally public, a compensating control
exists, a namespace selector does not target the workload, or a provider
default is misread as an explicit insecure setting. GKE network-policy checks
are especially prone to this: a `NetworkPolicy` object has no effect unless
the cluster network plugin enforces it, and ingress and egress isolation are
independent and additive.

**Why it happens:** Static API snapshots lack workload intent and runtime
context. Kubernetes selectors, inherited IAM, organization policies, GitHub
rulesets, benchmark exceptions, and provider version behavior are easy to
flatten into a boolean. “No object found” is not equivalent to “control
fails” for every control.

**Prevention:**

- Give each check an explicit scope predicate and an `SKIPPED`/`MANUAL` path
  when required context cannot be proven.
- Evaluate effective behavior, not only object presence: selector coverage,
  policy direction, inheritance, enforcement capability, and target scope.
- Keep evidence sufficient to explain why the resource matched and which
  assumptions were made, while excluding sensitive payloads.
- Maintain fixture matrices for empty, partial, inherited, exempted, and
  unsupported cases. Require both positive and negative examples for every
  new check.
- Provide policy/exception input outside check code and preserve original
  status plus the reason for any policy decision.

**Detection:** Operators routinely mark findings as false positives; a check
fails every namespace with no workload selector analysis; policy changes alter
results without resource changes; or a benchmark control is emitted for an
unsupported provider feature.

**Roadmap phase:** **Phase 3 — workload coverage and check quality**, with
policy and triage UX in **Phase 2**.

### 6. Benchmark and provider semantic drift

**What goes wrong:** A check continues to cite an outdated CIS control/version,
uses a renamed control number, assumes a deprecated API field, or labels
vendor guidance as a benchmark requirement. Coverage reports claim complete
coverage while native and external engines evaluate different revisions.

**Why it happens:** Benchmarks and cloud APIs evolve independently of code
release cadence. References are copied into modules, catalog data, tests, and
reports without one authoritative version. “Latest” is not reproducible.

**Consequences:** Audit disputes, misleading remediation, unstable report
comparisons, and expensive rework when a catalog update changes semantics.

**Prevention:**

- Keep benchmark catalogs versioned as data with control IDs, title,
  applicability, status, source URL, and retrieval/review metadata.
- Require every check to reference a catalog entry and fail CI for unknown,
  duplicate, stale, or malformed references.
- Record benchmark/catalog version in findings and reports; do not silently
  update it during a scan.
- Add drift review fixtures for renamed, withdrawn, and superseded controls,
  and distinguish automated, manual, and unavailable coverage.
- Pin external-engine versions and parse contracts; test minimal and full
  installation environments.

**Detection:** `docs/controls.md` and code disagree; a reference cannot be
opened or has no version; an engine upgrade changes check IDs unexpectedly; or
coverage percentages rise because controls were duplicated.

**Roadmap phase:** **Phase 3** for catalog and coverage contracts; **Phase 4**
for packaging and pinned external-engine compatibility.

### 7. Provider throttling, retry storms, and non-actionable rate-limit errors

**What goes wrong:** A large organization scan exhausts GCP quotas or GitHub
primary/secondary limits, retries every 403/429 immediately, or launches
parallel requests that amplify the outage. A scan then either takes
unbounded time or reports only a generic failure with no reset time or scope.

**Why it happens:** Rate limits differ by provider and endpoint. A permission
403 must not be retried like a quota 429; GitHub can return rate-limit headers
and secondary abuse limits; and SDK retry behavior may already be active.
External Prowler processes add another concurrency and timeout boundary.

**Consequences:** Provider access is temporarily blocked, scans become
non-reproducible, and operators increase credentials or concurrency in unsafe
ways.

**Prevention:**

- Classify transient, quota, permission, not-found, and permanent errors
  before retrying. Honor `Retry-After` and provider reset headers where
  available.
- Use bounded exponential backoff with jitter, a total retry/time budget, and
  a circuit breaker or fail-fast behavior after exhaustion. Never retry
  permission errors or an exhausted GitHub limit in a loop.
- Bound concurrency per provider and endpoint; use caching/batching only where
  semantics permit and preserve read-only behavior.
- Surface provider, target, attempt count, retry-after/reset time, and next
  action without exposing credentials.
- Test fake providers that return sequences of 429/403/5xx responses and
  assert request counts, elapsed-budget behavior, and partial findings.

**Detection:** repeated identical requests in logs, scans hang near a rate
limit, all resources fail after one quota event, or the operator cannot tell
when to retry.

**Roadmap phase:** **Phase 4 — reliability and performance**, with actionable
diagnostics exposed in **Phase 1**.

### 8. Unsafe concurrency and nondeterministic aggregation

**What goes wrong:** Parallel checks share a non-thread-safe SDK client,
mutable scan context, temporary directory, cache, or rate-limit budget. Results
arrive in completion order, races duplicate API calls, and one cancellation
leaks a subprocess or causes the CLI to exit while worker tasks continue.

**Why it happens:** Concurrency is added to reduce wall-clock time before
provider client ownership, cancellation, and output ordering are specified.
Different providers have different thread-safety and quota semantics.

**Consequences:** intermittent crashes, resource leaks, inconsistent findings,
rate-limit spikes, and violations of the promise that equivalent scans produce
equivalent reports.

**Prevention:**

- Start with bounded provider-specific workers and immutable input context;
  do not share clients unless the SDK contract proves it safe.
- Define ownership and cleanup for clients, temp files, subprocesses, and
  cancellation. Make timeouts apply to the whole scan and each unit of work.
- Collect results by stable work key, then sort using the existing deterministic
  finding order rather than completion order.
- Bound queues, memory, subprocess output, and outstanding API calls.
- Add stress tests with delayed/failing fake clients, repeated runs, forced
  cancellation, and checks that assert no work remains after return.

**Detection:** flaky tests, output order changes run to run, open files or
  child processes remain after failure, or concurrency makes provider 429s much
  more frequent.

**Roadmap phase:** **Phase 4**. Do not introduce broad parallelism as part of
  Phase 1 or Phase 2 semantics work.

### 9. Poor operator UX hides scope, overlap, and partial failure

**What goes wrong:** The CLI prints a long list of findings without saying
which checks and engines ran, what was skipped, which credentials were
expected, whether output was truncated, or what an operator should do next.
HTML/terminal filters can hide failures while scan-wide summaries remain
ambiguous. A machine-readable report may be valid but operationally useless.

**Why it happens:** Reporters are treated as formatting layers after the data
model is designed. Progress callbacks expose only check index and ID, while
provider, target, permission expectation, retry state, and partial-failure
context are missing.

**Consequences:** Operators misread unknown coverage as compliance, rerun
expensive scans unnecessarily, cannot reproduce a result, and lose trust in
the tool.

**Prevention:**

- Make plan/preview output explicit: providers, targets, checks, engines,
  benchmark versions, expected permissions, policy, report format, output
  path, and concurrency/timeouts.
- Use consistent progress and summary events with provider, target, check,
  status, elapsed time, and safe remediation/troubleshooting hints.
- Separate assessment outcomes from execution health and show counts for
  `ERROR`, `SKIPPED`, and `MANUAL` prominently.
- Ensure every format exposes the common schema and supports empty, partial,
  filtered, and error states. Filters must not alter scan-wide totals.
- Test CLI snapshots and report fixtures for no findings, all skipped,
  mixed-engine duplicates, permission failures, malformed external records,
  and terminal/non-TTY output.

**Detection:** Users ask “did it actually scan my project?”, report totals
change when a filter is applied, errors have no next step, or a successful
exit code accompanies incomplete provider coverage.

**Roadmap phase:** **Phase 1** for plan/progress/troubleshooting and
**Phase 2** for triage/report semantics.

### 10. Compatibility breakage in stable IDs, optional extras, and formats

**What goes wrong:** A new check renames an existing ID, a provider SDK becomes
an unconditional dependency, SARIF/CSV fields change position or meaning, a
container no longer includes Prowler, or an old CLI invocation changes default
engine behavior. Downstream CI and historical comparisons break silently.

**Why it happens:** Internal refactors are mistaken for private changes even
though check IDs, report schemas, CLI commands, extras, and container targets
are public contracts. Optional dependencies are often tested only in the
developer's full environment.

**Consequences:** Broken automation, unavailable provider paths, invalid
historical diffs, and emergency rollbacks that discourage future coverage.

**Prevention:**

- Treat check IDs, CLI flags/defaults, report fields, status meanings, and
  optional extras as versioned contracts. Add migrations or aliases before
  removal.
- Use schema and golden compatibility tests for JSON, SARIF, CSV, Markdown,
  and HTML; validate SARIF against its 2.1.0 schema.
- Test minimal, provider-specific, full, and container installs in CI,
  including executable discovery and pinned external-engine versions.
- Keep read-only defaults and sanitized subprocess environment allow-lists;
  never make a new integration implicitly mutating.
- Document breaking changes and include a compatibility fixture from a prior
  release in every report/CLI change.

**Detection:** `uv sync` minimal install cannot import the CLI; users see
unknown check IDs; report consumers fail parsing; or container smoke tests
pass only when the host has undeclared tools installed.

**Roadmap phase:** **Phase 4**, with every earlier phase required to add
contract tests rather than deferring compatibility validation.

## Minor Pitfalls

### 11. Unbounded evidence, messages, and external output

**What goes wrong:** A single malformed or unusually large cloud/GitHub/Prowler
record creates multi-megabyte findings, huge HTML pages, memory spikes, or
log flooding.

**Prevention:** Define field and collection size limits, truncate with an
explicit marker, bound subprocess output and temp-file lifetime, and test
oversized records. Keep evidence structured and minimal rather than storing
raw JSON.

**Roadmap phase:** **Phase 4**.

### 12. Confusing policy decisions with scanner observations

**What goes wrong:** A local exception turns an original `ERROR`, `SKIPPED`, or
unsupported result into `PASS`, or a report shows only the effective policy
status and loses why the engine observed a failure.

**Prevention:** Apply policy after normalization; preserve original status,
policy source, and reason; prohibit overrides for incomplete execution
outcomes; test exit codes and all reporters with and without policy.

**Roadmap phase:** **Phase 2**.

## Phase-Specific Warnings

| Roadmap phase | Likely pitfall | Mitigation |
|---|---|---|
| Phase 1 — operator workflow | Preview and progress claim more coverage than actually ran, or leak credential/scope details | Build a plan object from the same selected checks used for execution; redact event payloads; test dry-run and partial-access snapshots |
| Phase 2 — finding lifecycle and reports | Deduplication destroys provenance or unstable IDs make historical diffs noisy | Implement immutable observations plus derived groups; canonical identity fixtures; permutation and count-conservation tests |
| Phase 3 — workload coverage and benchmarks | Kubernetes semantics and benchmark versions are reduced to simplistic object-presence checks | Add scope/effective-behavior fixtures, manual mappings, catalog validation, and explicit unsupported/unknown outcomes |
| Phase 4 — reliability and packaging | Concurrency and retries amplify quotas, while optional extras/container behavior diverge | Provider-specific bounded budgets, fake throttling tests, cancellation tests, minimal/full/container CI, and pinned engine contracts |

## Current vs Future Risk

**Current risks visible in the repository:** no explicit finding lifecycle ID;
correlation is intentionally not implemented; the runner is sequential; provider
errors are typed but retry policy is not centralized; evidence sanitization is
key-based; the Prowler boundary is bounded and allow-listed but external
records still require strict normalization; and the SARIF result currently
represents a finding primarily by rule/resource/message rather than a stable
cross-run result identity.

**Future risks introduced by the roadmap:** correlation and historical state
can create destructive “deduplication”; concurrency can invalidate deterministic
output and quota assumptions; deeper GKE workload checks can create high false
positive rates without workload/selector context; benchmark refreshes can drift
from pinned releases; and new providers can weaken the optional-dependency,
least-privilege, and read-only contracts.

## Sources

Confidence is based first on Heimdall's project requirements, AGENTS.md,
implemented core/provider/reporting code, and specs 0006, 0010, 0012, 0014,
and 0015 (HIGH). External behavior was cross-checked against:

- Google Cloud Storage retry strategy guidance, including bounded exponential
  backoff and retry classification:
  https://cloud.google.com/storage/docs/retry-strategy (HIGH)
- GitHub REST API rate limits and reset behavior:
  https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api
  (HIGH)
- GitHub REST API usage guidance on avoiding inefficient polling and handling
  limits:
  https://docs.github.com/en/rest/using-the-rest-api/best-practices-for-using-the-rest-api
  (HIGH)
- Kubernetes Pod Security Standards, including cumulative Privileged,
  Baseline, and Restricted profiles:
  https://kubernetes.io/docs/concepts/security/pod-security-standards/ (HIGH)
- Kubernetes NetworkPolicy semantics, enforcement-plugin prerequisite,
  independent ingress/egress isolation, and additive rules:
  https://kubernetes.io/docs/concepts/services-networking/network-policies/ (HIGH)
- OASIS SARIF 2.1.0 schema:
  https://docs.oasis-open.org/sarif/sarif/v2.1.0/cs01/schemas/sarif-schema-2.1.0.json
  (HIGH)

