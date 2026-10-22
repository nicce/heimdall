# Technology Stack: Heimdall improvement roadmap

**Mode:** Ecosystem, brownfield. **Researched:** 2026-10-22.

## Method and confidence

Recommendations are grounded in the existing repository, its dependency policy, and
authoritative documentation for SARIF and Google API retries. Third-party version claims
were not used as planning assumptions; verify them during phase research before pinning.

## Existing decisions to preserve

- Keep the zero-runtime-dependency core and Python 3.11 floor.
- Keep provider SDKs and external analyzers in optional extras.
- Continue using frozen stdlib dataclasses, `Protocol` seams, `tomllib`, `argparse`,
  `uv`, Ruff, strict mypy, and pytest.
- Keep native registry discovery and the current reporter protocol.
- Keep read-only subprocess execution for Prowler and pinned analyzer versions.

## Recommendations

### Configuration profiles and preflight

Use TOML with a strict hand-written dataclass parser, reusing the validation style in
`core/policy.py`. Add `schema_version = 1`, reject unknown keys and unsupported versions,
and define precedence as explicit CLI flag > profile > built-in default. Profiles may name
environment variables but must not contain credentials.

Preserve all existing flags. Use `None` argparse defaults where needed so the resolver can
distinguish an explicit CLI value from a profile value. Record the source of resolved values
so a preview can show whether each value came from the CLI, profile, or default.

Avoid pydantic, dynaconf, Hydra, YAML profiles, and runtime JSON Schema validation: they
would add dependencies or complexity to a small dependency-free core. A published schema
for editor support is acceptable.

**Confidence:** High. **Migration risk:** Low and additive.

### Resilient API clients and bounded execution

Retain Google API `num_retries` randomized exponential backoff, but make retry budgets
configurable and add explicit transport timeouts. Retry quota/transient failures, not
permission denied or disabled-service responses.

For GitHub, handle `Retry-After` and rate-limit reset headers with jittered backoff and a
hard total wait cap. Retry only idempotent GET requests, which is consistent with the
read-only design. Keep error classification visible as ERROR/SKIPPED rather than turning
failures into passes.

If safe concurrency is introduced, use a small provider-specific `ThreadPoolExecutor`,
one client/service cache per thread, deterministic result collection, and cancellation
cleanup. Do not use an asyncio rewrite, replace the synchronous SDK stack, or add
`tenacity`/`backoff` for a small amount of transport logic.

**Confidence:** High for Google retry behavior; medium for thread-safety details.
**Migration risk:** Medium.

### Finding identity, correlation, and diffing

Create a versioned finding identity using SHA-256 over canonical JSON with sorted keys and
stable separators. Exclude timestamps, evidence text, message wording, and status from the
identity. Include schema version, engine, check ID, normalized resource, and any external
rule ID needed to distinguish dynamic findings.

Keep a separate correlation key for conservative cross-engine grouping. Correlation must
be additive: retain every raw observation, provenance value, evidence, reference, and
remediation. Never match by message text, severity, or inferred engine.

Implement comparison as a pure function over two report documents. Classify new,
persistent, resolved, changed, and non-comparable findings; absence must not imply
resolution when the relevant check was skipped or the scan was incomplete.

Use canonical ordering independent of completion order, and version the identity algorithm
once it becomes part of SARIF or report contracts. Never use Python `hash()`, UUID4, or
completion-order output.

**Confidence:** High. **Migration risk:** High because identity becomes a public contract.

### Common report schema and SARIF

Publish a JSON Schema document for a common report envelope containing schema version,
tool/version metadata, run metadata, checks, findings, assessment, provenance, and
execution gaps. Prefer additive changes within a major schema version.

Keep SARIF 2.1.0. Add stable `partialFingerprints` so consumers such as GitHub can
deduplicate logically identical results, and keep rule metadata stable and sorted.
Document how PASS, SKIPPED, MANUAL, ERROR, WARN, and FAIL map to SARIF results.
Sort by severity before any consumer limit and emit truncation metadata where relevant.

Use SARIF as interchange for cloud findings, but do not promise that GCP resource findings
are directly suitable for GitHub code-scanning upload without file locations. Keep HTML
self-contained and stdlib-escaped; do not add Jinja2.

Use fixed-clock golden fixtures and dev-only schema validation tests. Do not add a runtime
SARIF library or Pydantic model layer.

**Confidence:** High for SARIF fingerprints and GitHub limits; medium for some optional
rule-property mappings.

### Extension contracts

For future providers/checks/reporters, use opt-in Python entry points with explicit plugin
origin/version in previews. Define `Protocol` contracts and a contract version in
`heimdall.core`; reject incompatible plugins and preserve duplicate-ID protection.
Broken plugins should produce explicit diagnostics rather than aborting built-in scans.

Do not execute arbitrary file paths, scan imports, or add pluggy/stevedore until the
trust model is agreed. Built-ins should continue using the current decorator registry.

### Packaging and CI

Add CI coverage for the minimal install and each optional extra, a built-wheel install in a
clean environment, and container smoke tests. Reconcile the documented test dependencies
with `pyproject.toml`, and add recorded fixtures for pinned Prowler/zizmor/actionlint
parser compatibility. Consider dev-only SARIF/schema validation and dependency auditing.

## Suggested sequence

1. Preflight, profile resolution, scope preview, and diagnostics.
2. Finding identity, correlation/lifecycle semantics, and common report schema.
3. GKE/Kubernetes workload coverage and benchmark/catalog integrity.
4. Bounded resilience, performance, packaging, and extension conformance.

## Sources

- GitHub SARIF support: https://docs.github.com/en/code-security/reference/code-scanning/sarif-files/sarif-support
- Google API client `HttpRequest` retry behavior:
  https://googleapis.github.io/google-api-python-client/docs/epy/googleapiclient.http.HttpRequest-class.html
- PyPA entry points: https://packaging.python.org/en/latest/specifications/entry-points/
- Existing repository files: `pyproject.toml`, `AGENTS.md`, `core/policy.py`,
  `core/registry.py`, `providers/gcp/discovery.py`, `providers/github/rest.py`,
  and `reporters/sarif.py`.
