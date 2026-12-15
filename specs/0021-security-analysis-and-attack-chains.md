# 0021 - Cross-cutting security analysis and attack chains

- **Status**: Implemented
- **Created**: 2026-12-14
- **Related**: [0001](0001-core-scaffold.md),
  [0013](0013-assessment-policies.md),
  [0014](0014-cross-engine-finding-groups.md),
  [0015](0015-finding-engine-provenance.md),
  [0017](0017-multi-provider-assessments.md),
  [0019](0019-native-check-retirement.md),
  [ROADMAP.md](../ROADMAP.md#1-make-assessment-coverage-trustworthy)

## Context

This feature is an opt-in analysis layer added after Heimdall's existing scan
core. It supplements the core's findings; it does not replace or redefine
them. Without the explicit opt-in, scans continue to work exactly as before.

Heimdall reports normalized findings from independent checks and scanners.
Those findings describe their own observations; they do not by themselves
establish how separate conditions combine into a broader exposure or an
attacker's path. Cross-engine differences, unselected providers, skipped checks
and execution failures also mean that an absent finding is not evidence that a
condition is safe.

The existing per-finding `Assessment` records policy decisions, while the
scan-level `Assessment` records provider execution coverage. Neither represents
a higher-level security interpretation. Any new analysis must keep these
concepts distinct and preserve the original findings as the audit source.

## Goals

- Derive reviewable, higher-level security assessments from source findings.
- Propose reviewable, versioned MITRE ATT&CK technique hypotheses through a
  small set of intermediate security conditions.
- Represent potential attack chains, their supporting evidence, uncertainty
  and relevant assessment-coverage gaps.
- Make the difference between a supported concern and a confirmed attack path
  explicit to report readers.
- Use model-assisted analysis while keeping its input and output reviewable.
- Provide informational context for both CI scans and broader organizational
  assessments without turning derived analysis into a blocking gate.

## Non-goals

- Replacing or requiring changes to the existing scan core and its findings.
- Replacing, merging, suppressing or changing scanner findings.
- Claiming that an ATT&CK mapping proves a vulnerability, exploitability,
  compromise or observed attacker activity.
- Treating missing findings or incomplete scans as security passes.
- Adding provider API calls, credentials, or writes to target systems.
- Sending findings or evidence to a remote model or other third party.
- Treating model-generated conclusions as facts without a reviewable design
  and evaluation plan.
- Generating exploit instructions, commands, payloads or operational attacker
  runbooks.
- Using derived analysis or analysis errors to block a scan or change its exit
  behavior.

## Requirements

These requirements define the implemented behavior.

- **REQ-0021-01**: Security analysis MUST be explicitly enabled. Without it,
  existing scan behavior, findings, report shapes and exit semantics MUST
  remain unchanged. The opt-in MUST be available to every existing report
  format.
- **REQ-0021-02**: Analysis MUST use the completed scan's normalized findings
  and available execution-coverage records. It MUST NOT trigger additional
  scans, provider API calls or external lookups. Model-assisted analysis MUST
  run locally; finding data and evidence MUST NOT be sent to remote APIs or
  third parties.
- **REQ-0021-03**: Analysis MUST produce separate derived records and MUST NOT
  mutate, remove, deduplicate, reclassify or rewrite source findings, their
  evidence, policy assessments, references or remediation.
- **REQ-0021-04**: Every derived claim and chain step MUST link to its exact
  supporting source finding(s) and include a concise rationale. A claim
  without adequate source support MUST be omitted or explicitly marked
  uncertain; it MUST NOT be presented as an observed fact. Model-produced
  source references MUST be validated against the input findings; invalid
  references MUST NOT be accepted.
- **REQ-0021-05**: ATT&CK technique mappings MUST identify the technique and
  the ATT&CK version used, and MUST be distinguishable from benchmark
  references. A mapping MUST describe a relationship to observed configuration
  evidence, not proof that the technique was used or succeeded.
- **REQ-0021-06**: Every potential attack chain MUST be labeled as a hypothesis
  throughout machine-readable and human-readable output. Output MUST NOT call
  a chain confirmed, observed or exploitable unless separate evidence and an
  approved verification process establish that status.
- **REQ-0021-07**: Derived records MUST expose a qualitative uncertainty level
  (`supported`, `tentative` or `insufficient evidence`) and its reason.
  Numeric likelihood or risk probabilities MUST NOT be emitted unless a
  validated calibration method is specified and approved.
- **REQ-0021-08**: Coverage notes MUST distinguish unselected scope, incomplete
  provider execution, check-level `ERROR`/`SKIPPED` outcomes and unavailable
  evidence where those affect an analysis rule. Missing findings MUST NOT be
  converted into `PASS`, nor may complete execution be described as complete
  security coverage.
- **REQ-0021-09**: Derived claims MUST NOT change source finding status,
  policy assessment, summary counts, `--fail-on` evaluation or exit codes.
  Only existing source-finding behavior may determine whether a scan blocks a
  pipeline.
- **REQ-0021-10**: Reports containing analysis MUST preserve links from every
  derived record to its source findings and clearly distinguish derived
  assessments from scanner output, and MUST identify derived records as
  unreviewed. Existing evidence sanitization and report escaping protections
  MUST apply. Model-generated text is not guaranteed to be free of sensitive
  information and needs review before sharing. Heimdall MUST NOT persist
  review decisions in the initial scope.
- **REQ-0021-11**: Generated analysis MUST identify the local model, prompt or
  instruction set, analyzer and ATT&CK mapping versions so results can be
  interpreted and evaluated.
- **REQ-0021-12**: Tests MUST use synthetic or sanitized fixtures and MUST
  verify model interpretations are labeled as unreviewed hypotheses, source
  findings remain unchanged, and incomplete coverage is not represented as a pass.
- **REQ-0021-13**: Model or analysis validation failures MUST be reported
  in the generated report and MUST NOT produce a success-shaped empty
  analysis. The source scan results and their existing exit behavior MUST
  remain unchanged when analysis is unavailable or fails.
- **REQ-0021-14**: When analysis is enabled, terminal progress MUST indicate
  that local security analysis is running after scanning. It MUST NOT appear
  without opt-in, MUST respect `--no-progress`, and MUST NOT be written to
  report output.
- **REQ-0021-15**: HTML links from analysis records to source findings MUST
  reveal the linked finding on its current sorted page. If active filters hide
  it, the report MUST clear those filters and indicate that they were cleared.
- **REQ-0021-16**: Analysis input and supporting references MUST exclude
  findings whose effective status is `PASS`, while retaining their original
  positions when assigning scan-local references. Non-PASS findings and
  execution-coverage records remain available. `ERROR` and `SKIPPED` outcomes
  MUST NOT be treated as proof of a security risk. If there are no eligible
  findings, the model MUST NOT be called and the report MUST explain why.
- **REQ-0021-17**: The model MUST propose security conditions supported by
  one or more eligible source references. Each condition MAY include an
  ATT&CK technique hypothesis selected from the versioned ATT&CK catalog,
  with an explicit unverified prerequisite. Category-specific examples are
  guidance, not a restriction. Chain steps MUST identify their ATT&CK technique,
  one or more eligible source findings, and assumptions; the same finding MAY
  support several steps. Unknown technique IDs MUST NOT be published. If a
  model proposes an unknown ID, the affected condition or chain MUST be
  omitted and the report MUST visibly identify the analysis as partial; if
  nothing valid remains, analysis MUST report an error. Reports MUST
  identify model text and mappings as unreviewed hypotheses, not facts or
  observed attacks. The candidate list and reference validation do not prove
  semantic correctness. Every proposed chain relation MUST be labeled as an
  assumption. `ERROR` and `SKIPPED` findings may describe coverage but MUST
  NOT support claims or chain steps. If no eligible findings remain, the
  model MUST NOT be called.

## Design

Proposed data flow:

```text
scan execution
  -> normalized source findings + execution coverage
  -> optional security analysis
  -> report with source findings and separately labeled derived records
```

The analysis result should be a separate immutable value (for example,
`SecurityAnalysisResult`) containing claims and potential-chain hypotheses.
Each condition hypothesis carries source-finding references, an explanation,
qualitative uncertainty, and optionally an ATT&CK technique and prerequisite.

The initial implementation uses a user-managed, OpenAI-compatible local
service bound to loopback to propose conditions and potential chains. It does
not pin one model; the report records the requested model ID and the model name
returned by the service, which may be an alias rather than an immutable version.
The analyzer has its own version, independent of the prompt version. Evaluation
uses a versioned set of synthetic or sanitized cases with manually reviewed
expected results, not customer scan data. Evaluation results are informational
and do not decide whether a scan blocks. Preserve disagreement between
scanners rather than reconciling it into one verdict. Constrain model input to
the minimum sanitized fields needed for analysis; validate structured output
and every source reference before reporting. Invalid or unavailable
analysis is represented explicitly in the report while the source scan
continues with its existing exit behavior. No model call may send data to a
remote service.

The model selects from a small, versioned set of security conditions, linking
each to one or more source findings. It may choose any technique from the
bundled ATT&CK catalog; category-specific examples are only guidance. The model
provides an assumption for each mapping and chain step. Conditions,
explanations and mappings are unreviewed model hypotheses and can be wrong;
candidate validation is not a semantic verification. A condition need not map
to a technique. Chain relationships remain assumptions. Findings with effective
`FAIL`, `WARN`, or `MANUAL` status can be selected; `ERROR` and `SKIPPED`
remain coverage information, not supporting evidence. The model receives only
a generic incomplete-coverage indicator, not gap-specific finding details;
the report retains detailed coverage notes.

Analysis is opt-in through a proposed `--security-analysis` flag and is
represented in every existing report format. Report-specific serialization
must preserve source findings as-is and keep derived records separate: JSON
adds a top-level `security_analysis` object; HTML and Markdown add a separate
analysis section; CSV adds a `record_type` column and distinct analysis rows;
SARIF adds analysis metadata to `run.properties`, not synthetic scanner
results.

Human review is report-only in the initial scope. Heimdall does not persist
approval or rejection decisions for derived claims. Pin ATT&CK Enterprise
v20.1, the [current release on 2026-12-14](https://attack.mitre.org/resources/versions/),
and record it in each analysis result. Versioned mapping data is maintained in
the repository; mapping updates require review, and older versions remain
available to interpret existing reports.

An attack-chain hypothesis is an ordered sequence of proposed techniques. Each
step links to source findings and states an assumption. Each link between steps is labeled as an
assumption; the chain as a whole remains a hypothesis. Derived analysis and analysis errors are
informational only; source findings alone retain their existing blocking
behavior in CI.

`Finding` currently has no dedicated stable identifier. Analysis should assign
scan-local source references without changing the `Finding` model. References
must remain unique when one check emits multiple findings for the same
resource, and must resolve to the original finding in every report format.
They need not remain stable across separate scans.

## Acceptance criteria

- [x] Open questions are resolved and this spec is accepted before
  implementation.
- [x] Every `MUST` requirement has at least one test referencing its ID.
- [x] Reports preserve source findings and identify every derived claim's
  evidence and uncertainty.
- [x] Partial or unselected coverage cannot yield a security pass or a
  confirmed attack-chain claim.
- [x] No-analysis behavior and existing policy/exit semantics remain unchanged.
- [x] Related user documentation explains ATT&CK mappings, hypotheses,
  uncertainty and coverage limitations.

## Test plan

### Requirement-to-test traceability

The table identifies tests that exercise each requirement. A referenced test
may cover only part of a requirement; it does not establish semantic accuracy
of model output.

| Requirement | Referenced tests |
|---|---|
| REQ-0021-01 | [`test_security_analysis_progress_is_opt_in`](../tests/test_cli_scan.py), [`test_analysis_options_require_opt_in`](../tests/test_cli_scan.py) |
| REQ-0021-02 | [`test_analyze_result_uses_local_model_and_validates_references`](../tests/test_security_analysis.py), [`test_non_loopback_or_invalid_endpoint_is_rejected`](../tests/test_security_analysis.py) |
| REQ-0021-03 | [`test_security_analysis_is_linked_and_separate_in_every_report`](../tests/reporters/test_reporters.py), [`test_sarif_analysis_preserves_manual_finding_evidence`](../tests/reporters/test_reporters.py) |
| REQ-0021-04 | [`test_source_reference_schema_is_isolated_per_scan`](../tests/test_security_analysis.py), [`test_invalid_source_reference_is_reported_without_claims`](../tests/test_security_analysis.py) |
| REQ-0021-05 | [`test_security_analysis_is_linked_and_separate_in_every_report`](../tests/reporters/test_reporters.py), [`test_chain_techniques_and_assumptions_are_reported`](../tests/reporters/test_reporters.py) |
| REQ-0021-06 | [`test_security_analysis_is_linked_and_separate_in_every_report`](../tests/reporters/test_reporters.py) |
| REQ-0021-07 | [`test_analyze_result_uses_local_model_and_validates_references`](../tests/test_security_analysis.py), [`test_security_analysis_is_linked_and_separate_in_every_report`](../tests/reporters/test_reporters.py) |
| REQ-0021-08 | [`test_coverage_notes_distinguish_unselected_and_incomplete_execution`](../tests/test_security_analysis.py), [`test_complete_execution_is_not_described_as_complete_security_coverage`](../tests/test_security_analysis.py) |
| REQ-0021-09 | [`test_analysis_failure_is_reported_without_changing_finding_exit_status`](../tests/test_cli_scan.py) |
| REQ-0021-10 | [`test_security_analysis_is_linked_and_separate_in_every_report`](../tests/reporters/test_reporters.py), [`test_model_text_and_version_cannot_inject_markdown_or_html`](../tests/reporters/test_reporters.py) |
| REQ-0021-11 | [`test_analyze_result_uses_local_model_and_validates_references`](../tests/test_security_analysis.py) |
| REQ-0021-12 | [`test_coverage_notes_distinguish_unselected_and_incomplete_execution`](../tests/test_security_analysis.py), [`test_analyze_result_uses_local_model_and_validates_references`](../tests/test_security_analysis.py) |
| REQ-0021-13 | [`test_invalid_mapping_preserves_other_hypotheses_as_partial`](../tests/test_security_analysis.py), [`test_analysis_failure_is_reported_without_changing_finding_exit_status`](../tests/test_cli_scan.py) |
| REQ-0021-14 | [`test_security_analysis_progress_is_opt_in`](../tests/test_cli_scan.py) |
| REQ-0021-15 | [`test_html_analysis_links_have_targets_beyond_first_page`](../tests/reporters/test_html.py); see browser verification below |
| REQ-0021-16 | [`test_pass_findings_are_excluded_without_renumbering_sources`](../tests/test_security_analysis.py), [`test_coverage_gap_cannot_support_a_derived_record`](../tests/test_security_analysis.py) |
| REQ-0021-17 | [`test_chain_steps_can_reference_multiple_findings_and_multiple_chains`](../tests/test_security_analysis.py), [`test_unknown_chain_technique_keeps_valid_conditions_with_partial_status`](../tests/test_security_analysis.py) |

On 2026-12-15, a browser check with 101 synthetic findings verified that a
source link to a filtered-out finding on the second sorted page reveals it,
clears the filters and displays the clearing notice. The automated HTML test
above checks link targets, not the browser interaction.

### Additional verification

- Verify analysis is absent and existing serialized output and exit behavior
  are unchanged when it is not enabled.
- Use synthetic findings to evaluate condition hypotheses, ATT&CK
  mappings, prerequisites, source links, chains and unsupported inferences.
- Test unselected providers, provider failures, check errors/skips, empty
  results and missing rule inputs; none may imply a pass.
- Verify findings and policy decisions are unchanged after analysis and that
  derived claims and analysis errors do not affect summaries, `--fail-on` or
  the scan exit status.
- Verify local-only model execution, invalid source-reference rejection,
  explicit model/prompt/mapping versions, sanitized evidence and report
  escaping.
- Evaluate representative cases against a reviewed reference set. All source
  references must resolve; human reviewers assess semantic support, mappings,
  prerequisites, and coverage gaps. Model output is not proof of any conclusion.
  The user reports having evaluated the feature; the cases and results of that
  evaluation are not recorded here. Each generated analysis remains unreviewed
  until a human verifies it.
  The synthetic inputs and review criteria are versioned in
  `tests/fixtures/security-analysis-reference-v1.json`. Earlier assistant
  reviews are recorded in `tests/fixtures/security-analysis-evaluation-2026-12-14.json`
  and `tests/fixtures/security-analysis-evaluation-v2-2026-12-14.json`. The
  first identified unsupported mappings and evidence-backed relations; the
  conservative implementation passed these cases. Neither review satisfies
  independent human review. A subsequent condition-mapping run is recorded in
  `tests/fixtures/security-analysis-evaluation-v3-2026-12-14.json`; it is also
  an assistant review, not independent human validation. Generate output for review with:

  ```bash
  uv run python tests/evaluate_security_analysis.py \
    --endpoint http://127.0.0.1:11434/v1/chat/completions --model MODEL
  ```

## Open questions

- None.
