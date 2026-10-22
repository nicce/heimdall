# Feature Landscape

**Domain:** Offline/cloud security assessment CLI and report consumer
**Project:** Heimdall
**Researched:** 2026-10-22
**Research focus:** Scan configuration, scope preview, triage, historical comparison, evidence, remediation, and report consumption

## Product Position

Heimdall is not missing the basic scanner surface: it already has read-only GCP,
GKE, GitHub, native, Prowler, and analyzer paths; deterministic normalized
findings; policy assessment; and JSON, Markdown, CSV, SARIF, and self-contained
HTML output. The highest-value feature work is therefore **making the existing
assessment trustworthy before execution and useful after execution**, without
turning it into a hosted dashboard or mutating remediation platform.

Modern assessment products converge on a lifecycle rather than a bare
pass/fail list: define scope and prerequisites, show what will run, execute
with explicit partial/error outcomes, retain evidence and provenance, triage
with stable identities, compare against prior state, and hand remediation to
the right owner or workflow. AWS Security Hub is a useful established
reference: it normalizes findings from multiple sources, separates provider
updates from customer workflow status, supports filtering/grouping/history, and
exports durable records. GitHub's SARIF integration similarly expects
third-party results to have stable rule/tool/result information so alerts can be
displayed and tracked across uploads.

For Heimdall, these patterns should be implemented as **local, deterministic
report contracts and CLI affordances**. A self-contained HTML report can be a
strong consumer experience, but it should remain a view over the same lossless
JSON model rather than a second database or a hidden workflow state.

## Table Stakes

Features users expect from a credible assessment tool. Missing these makes a
scan difficult to trust or difficult to operate, even if the checks themselves
are good.

| Feature | Expected behavior for Heimdall | Complexity | Dependencies | Requirement |
|---|---|---:|---|---|
| Strict preflight validation | Validate provider scope, mutually incompatible options, policy/report settings, installed extras/analyzers, credential presence and output destination before provider API calls. Errors identify the invalid option and a safe corrective action; secrets are never echoed. | Medium | CLI command model; provider environment setup; policy parser | **CLI-01**, REL-03 |
| Scope and execution preview | `scan ... --dry-run` or `scan ... plan` shows provider, exact included/excluded targets, selected checks, engines, benchmark/policy selectors, permissions expectations, in-cluster versus API-only behavior, output path/format, and likely skipped checks. It must not call target APIs. | Medium | Check registry; provider discovery/config contracts; permission metadata | **CLI-02**, CLI-01 |
| Reusable profiles with explicit overrides | A documented TOML profile captures recurring scope, checks, engines, policy and report defaults. CLI flags override profile values visibly and deterministically; invalid profiles fail before scanning. | Medium | Preflight model; strict config schema; backwards-compatible CLI parsing | **CLI-04**, CLI-01 |
| Progress and bounded failure reporting | Show provider/target/check progress on stderr, retain machine-readable status in reports, and distinguish PASS, FAIL, WARN, MANUAL, ERROR and SKIPPED. Each failure includes provider, target/check context and the next troubleshooting action. | Medium | Runner outcome model; reporter common schema; REL-01 retry/timeout policy | **CLI-03**, REL-01 |
| Useful triage dimensions | Terminal and HTML views filter/sort by effective status, severity, provider/scope, engine, control/reference, check and resource. Counts distinguish failures from errors, skips and pending manual review. | Medium | Stable finding fields; current HTML filter model; deterministic ordering | **FND-04**, FND-03 |
| Lossless evidence and provenance | Every finding retains sanitized evidence, message, resource, check ID, engine, references/benchmark version, remediation and assessment audit fields. Evidence is expandable in HTML and available in JSON; redaction is recursive and conservative. | Medium | Finding model; sanitizer; report schema; data-minimization tests | **FND-01**, FND-03, COV-02 |
| Actionable remediation | A finding explains why it failed, what secure state is expected, a concrete remediation direction, relevant permission/context caveats, and references. It must not silently claim that an automated fix was performed. | Low–Medium | Check metadata; remediation fields; benchmark mappings; manual-check docs | **FND-03**, COV-02 |
| Stable machine-readable report contract | JSON has a documented schema; CSV/Markdown/HTML expose the same essential status, severity, resource, assessment, references, remediation and provenance. SARIF remains interoperable for downstream code/security tooling. | Medium | Reporter interfaces; schema/version documentation; deterministic serialization | **FND-03**, REL-04 |
| Reproducible ordering and exit semantics | Equivalent inputs produce stable finding order, IDs and summary counts. `--fail-on` evaluates assessed source findings, not a lossy display group; invalid setup has a distinct exit code from policy failure or threshold failure. | Medium | Finding identity design; runner; policy application; reporter tests | **FND-02**, CLI-01 |
| Sensitive report handling | Explain that reports may contain resource identifiers and assessment details; sanitize secret-like evidence, avoid credentials in diagnostics, and make output paths/inline behavior explicit. | Low–Medium | Existing evidence sanitizer; CLI diagnostics; documentation | **FND-03**, REL-01 |

### Table-stakes interpretation for the requested feature areas

**Scan configuration and scope preview** are the near-term trust gate. A
`--dry-run` that merely lists check names is insufficient: operators need the
resolved target set and the reasons a check will run, skip, or require a
permission/context. In Heimdall's GKE model, API-only cluster checks and
in-cluster kubeconfig checks must be visibly separate.

**Triage** must be based on effective assessed status while retaining raw
scanner status. A policy decision can make a finding MANUAL or reviewed PASS,
but it cannot erase the original FAIL, evidence, or engine provenance.

**Historical comparison** is table stakes only when the tool claims recurring
assessment or regression tracking. For the current offline model, the minimum
is a deterministic identity and an explicit `--compare REPORT` operation that
labels new, persistent, resolved, and changed findings. Do not imply that
absence from a new scan is resolution when the target was not in scope or the
check was SKIPPED.

**Evidence and remediation** should be useful without becoming a ticketing
system. A local report should answer “what resource, what observed state, what
control, why it matters, and what should an engineer inspect or change?” while
remaining read-only.

**Report consumption** needs both a human path (terminal summary and offline
HTML) and integration paths (JSON and SARIF). The HTML report should be
printable, usable without JavaScript, searchable, and explicit about empty,
partial, error and no-match states.

## Differentiators

These features make Heimdall notably better for platform/security engineers
without requiring a hosted service. They should be sequenced after the
table-stakes contracts.

| Feature | Value proposition | Complexity | Dependencies | Requirement / horizon |
|---|---|---:|---|---|
| Explainable scope plan | Preview not only “what runs” but why: scope selectors, exclusions, resolved projects/repos/clusters, check-to-resource coverage, required permissions, engine availability, and expected report destination. Provide a stable JSON plan for CI logs and review. | Medium–High | CLI-02; provider discovery; permission/check metadata | **CLI-02**, near-term |
| Cross-engine related-concern groups | Present one review group for an explicitly mapped native/Prowler concern while retaining every source observation, disagreement, evidence, scope caveat and engine. Never fuzzy-deduplicate or treat shared references as equivalence. | High | Stable resource identity; explicit mappings; lossless reporter model; draft spec 0014 | **FND-01**, FND-02, near-term after finding contract |
| Offline baseline comparison | Compare two local JSON reports (or a report plus a baseline manifest), yielding new/persistent/resolved/changed/unknown-scope states and severity/status deltas. Include comparison warnings for changed engine/check versions, scope, skipped checks and incomplete scans. | High | Deterministic identity; common schema; provenance; immutable report metadata | **FND-02**, near-term/late v1 |
| Triage queue and ownership hints | Provide a deterministic “start here” order combining effective status, severity, exploitability/impact metadata when available, scope, and resource criticality. Include owner hints from resource labels/repository metadata only when explicitly configured; do not invent ownership. | Medium–High | Triage fields; policy semantics; optional configuration | **FND-04**, **ADV-01**, late v1 / v2 |
| Evidence lineage | Show evidence provenance: API/analyzer source, retrieval time, check version, normalized fields, redaction note, and whether evidence is observation versus inference. This makes disagreements and stale evidence diagnosable. | Medium | Finding provenance; report metadata; sanitizer | **FND-01**, COV-02, near-term |
| Remediation playbooks without auto-fix | Allow a check to link to versioned provider-specific runbooks, verification commands, relevant permissions and manual follow-up. Render copyable guidance but never execute it. | Medium | Remediation metadata; reference URLs; documentation conventions | **FND-03**, **COV-02**, near-term |
| Coverage and overlap view | Report selected controls/checks, automated versus manual coverage, benchmark version, engine overlap, stale references and unassessed scope. This prevents a large finding count from being mistaken for broad coverage. | Medium–High | Catalog metadata; benchmark references; explicit engine mappings | **COV-03**, late v1 |
| CI-friendly diff and threshold modes | Emit a concise text/JSON diff, allow thresholds for new or changed findings separately from persistent findings, and preserve ordinary exit semantics. This supports pull-request or scheduled offline use without a service. | Medium | Comparison model; deterministic exit policy; JSON schema | **FND-02**, **CLI-03**, v2-adjacent |
| Signed/reproducible report provenance | Include tool, engine/analyzer, benchmark catalog and configuration fingerprints; optionally sign a report or manifest so a later reviewer can verify what produced it. | High | Release provenance; stable schema; signing/key-management decision | **ADV-02**, v2 |
| Local evidence retention/index | Maintain an optional local, append-only report index for trends and historical views, with explicit retention and redaction controls. Keep raw reports portable and usable without the index. | High | Comparison contract; storage/retention policy; data sensitivity model | **INT-02**, v2 |

### Recommended differentiator order

1. **Explainable scope plan** immediately after preflight: it directly reduces
   operator uncertainty and is cheap compared with broad new check coverage.
2. **Finding identity plus comparison** before any trend dashboard or SCC
   export: lifecycle semantics are the foundation for “new/resolved” claims.
3. **Explicit cross-engine groups** after identity: grouping should consolidate
   review, not hide disagreement or reduce source observations.
4. **Coverage/overlap and remediation playbooks** once metadata contracts are
   stable.
5. **Persistent local history, signing and integrations** only in v2.

## Anti-Features

Features to explicitly avoid in this roadmap because they conflict with
Heimdall's deployment model, safety guarantees, or trust requirements.

| Anti-feature | Why avoid it | Do instead |
|---|---|---|
| Auto-remediation or “fix all” commands | Violates read-only safety, needs authorization/rollback/audit design, and can turn an assessment credential into a mutation credential. | Provide remediation guidance, verification steps and links; keep any future side-effecting tool separate and opt-in. |
| Hosted dashboard/control plane | Out of scope, adds tenancy/auth/storage/availability burden, and weakens the portable offline artifact model. | Improve self-contained HTML, JSON/SARIF, local comparison and CI consumption. |
| Fuzzy/LLM-based deduplication | Similar wording or references do not prove same resource or semantic equivalence; false merges hide risk and damage auditability. | Use explicit check mappings and verified canonical resource identity; preserve ungrouped observations. |
| Treating absent findings as resolved | A target may be out of scope, unavailable, permission-denied, skipped, or renamed. | Emit `RESOLVED` only with comparable scope and executed coverage; otherwise use `UNKNOWN`/`NOT_COMPARABLE`. |
| Flattening policy decisions into scanner status | Loses the distinction between observed state and assessment applicability/review, undermining audit trails. | Keep raw status and assessed status/reason as separate fields. |
| Calling more APIs only to improve display | Violates least-privilege expectations and can make a report non-reproducible or unexpectedly expensive. | Derive views from captured normalized findings; make extra discovery explicit in the preview. |
| Making HTML the canonical data model | Browser-specific state, pagination and filters can accidentally hide findings or diverge from integrations. | Make versioned JSON/source findings canonical; derive HTML, Markdown and CSV. |
| “Green” reports that hide ERROR/SKIPPED/MANUAL | Partial execution is not a pass and creates dangerous false assurance. | Summaries and exit behavior must expose non-pass execution states distinctly. |
| Unbounded evidence capture | Cloud/API payloads may contain secrets, personal data or huge objects; reports become unsafe and unusable. | Capture minimal structured evidence, recursively redact, cap size, and document sensitivity. |
| Provider expansion before core contracts | More providers multiply scope, permissions and lifecycle inconsistencies before finding identity/report contracts are mature. | Strengthen provider-neutral contracts first; defer AWS/Azure/GitLab as planned. |

## Feature Dependencies

```text
strict config schema
  -> preflight validation
  -> resolved scope/execution preview
  -> reusable profiles

stable finding identity + execution metadata
  -> deterministic ordering
  -> cross-engine grouping
  -> offline historical comparison
  -> CI diff/threshold modes
  -> SCC/ticket/SIEM export

lossless common report schema
  -> terminal triage
  -> offline HTML
  -> JSON/SARIF/CSV/Markdown parity
  -> evidence lineage and remediation playbooks

explicit scope + executed coverage
  -> trustworthy resolved/new/persistent labels
  -> coverage/overlap reporting
  -> trend summaries

benchmark/check metadata
  -> remediation references
  -> permission-aware preview
  -> coverage gap reporting
  -> contributor contracts and regression tests
```

## MVP Recommendation

For the next improvement milestone, prioritize:

1. **Preflight validation and reusable profiles**: implement CLI-01 and CLI-04
   before provider calls, preserving current commands and optional extras.
2. **A real scope/execution preview**: implement CLI-02 with resolved targets,
   engines, checks, permissions expectations, skipped reasons and output plan.
3. **Consistent progress/partial-failure semantics**: implement CLI-03 and
   REL-01-facing diagnostics without leaking credentials.
4. **A stable, lossless finding identity and report contract**: implement the
   foundation of FND-01 through FND-03 before historical comparison or export.
5. **Triage and offline baseline comparison**: implement FND-02/FND-04 with
   explicit unknown/not-comparable states, then add cross-engine groups.

Defer persistent local trend storage, SCC/ticket/SIEM export, configurable
organization-wide exception packs, signed reports, ownership automation and
additional cloud providers. They depend on lifecycle semantics that are not yet
stable and are explicitly v2 or out of scope.

## Sources

### Authoritative / established behavior

- [AWS Security Hub CSPM — Creating and updating findings](https://docs.aws.amazon.com/securityhub/latest/userguide/securityhub-findings.html) — **HIGH for the documented AWS model; medium for generalization**. Describes normalized multi-source findings, separate provider/customer updates, lifecycle/history, filtering/grouping links and durable export patterns.
- [GitHub — Uploading a SARIF file](https://docs.github.com/en/code-security/how-tos/find-and-fix-code-vulnerabilities/integrate-with-existing-tools/upload-sarif-file) — **HIGH for GitHub behavior**. Establishes third-party SARIF ingestion and alert presentation as an important consumer path.
- [GitHub — Code scanning alerts](https://docs.github.com/en/code-security/concepts/code-scanning/code-scanning-alerts) — **HIGH for GitHub behavior**. Documents alert detail and triage concepts expected when consuming third-party security results.
- [GitHub — SARIF support](https://docs.github.com/en/code-security/reference/code-scanning/sarif-files/sarif-support) — **HIGH for GitHub's supported SARIF contract**. Supports preserving stable rule/result/tool metadata for interoperability.
- [NIST SP 800-61 Rev. 2](https://csrc.nist.gov/pubs/sp/800/61/r2/final) — **HIGH for incident-analysis guidance**. Supports retaining sufficient context to analyze data and determine response; it is not a direct product feature specification.

### Project-specific primary sources

- [`PROJECT.md`](../PROJECT.md) and [`REQUIREMENTS.md`](../REQUIREMENTS.md) — **HIGH** for Heimdall's constraints, v1 requirement mapping, read-only/offline model and explicit out-of-scope items.
- [`README.md`](../../README.md) — **HIGH** for current CLI commands, policy semantics, report formats, HTML behavior, engine model, GKE scope distinctions and evidence sensitivity.
- [`specs/0013-assessment-policies.md`](../../specs/0013-assessment-policies.md) — **HIGH** for preserving scanner status separately from assessment decisions.
- [`specs/0014-cross-engine-finding-groups.md`](../../specs/0014-cross-engine-finding-groups.md) — **HIGH** for the explicit, lossless, non-fuzzy grouping direction.

Web search via the configured Brave provider was unavailable because no API key
was configured. Recommendations are therefore anchored in the repository's
existing contracts and directly fetched official documentation; generalized
market claims are intentionally presented as design guidance rather than
benchmarked adoption data.
