# 0013 - Reference-scoped assessment policies and manual decisions

- **Status**: Implemented
- **Created**: 2026-10-21
- **Related**: [0001](0001-core-scaffold.md), [0010](0010-prowler-integration.md),
  [0012](0012-html-reports.md)

## Context

Scanner outcomes do not by themselves determine whether a finding is an issue
for a particular assessment. Users select relevant frameworks or controls and
manually review other findings without losing the scanner's original result.
The user approved TOML configuration, friendly aliases, MANUAL for all unmatched
PASS/FAIL/WARN outcomes, and PASS/FAIL decisions for pending manual reviews only.

## Goals

- Apply one provider-independent policy across engines and report formats.
- Keep every finding and its original outcome for audit.
- Separate reference applicability from factual scanner outcomes.

## Non-goals

- Inferring ISO/CIS equivalence, adding control catalogs, or changing checks.
- Editing decisions in HTML, modifying cloud resources, or hiding findings.
- Persisting decisions automatically or overriding execution errors.

## Requirements

- **REQ-0013-01**: All scan commands MUST accept optional `--policy PATH`.
  Without it, existing scan behavior and output shapes MUST remain unchanged.
  Policy loading MUST use standard-library TOML, reject invalid schema/unknown
  keys/empty selectors/invalid decisions/duplicate decision targets explicitly,
  and fail with exit 2 before invoking provider APIs.
- **REQ-0013-02**: Each `[[references]]` selector MUST contain a framework and
  MAY constrain version and a nonempty list of exact control IDs. Matching any
  selector/reference pair MUST suffice. Framework matching MUST be
  case-insensitive; control IDs MUST be exact. Missing references or versions
  MUST NOT match constraints requiring them.
- **REQ-0013-03**: Aliases `iso27001`, `cis-gcp`, `cis-gke`, `cis-kubernetes`
  and `cis-github` MUST recognize known native names and Prowler's emitted
  framework/version names, with provider disambiguation for Prowler CIS.
  `cis-gke` MUST NOT imply generic Kubernetes CIS compliance. Numeric versions
  differing only by trailing zero components MUST compare equally (5.0/5.0.0);
  ISO editions MUST remain distinct. Arbitrary explicit framework names MUST
  still work. No cross-framework control mapping is inferred.
- **REQ-0013-04**: Matching findings MUST keep their scanner status.
  Unmatched PASS/FAIL/WARN findings MUST become MANUAL. Native MANUAL outcomes
  MUST remain pending review, even with a matching reference. ERROR/SKIPPED MUST
  retain their execution status and MUST NOT be reviewed into PASS/FAIL.
- **REQ-0013-05**: `[[decisions]]` MUST select an exact check ID and optional
  exact resource, specify PASS or FAIL and a nonblank reason. Resource-specific
  decisions MUST take precedence over check-wide decisions independent of file
  order. Decisions MUST only apply to findings pending manual review; a decision
  targeting a non-reviewable outcome MUST raise an explicit policy error (exit 2
  in CLI, no success-shaped report). Rules for absent resources/checks are
  allowed so a policy can be reused across targets.
- **REQ-0013-06**: Policy application MUST preserve original status, original
  evidence, references, severity, resource, message and remediation. Each finding
  MUST carry a structured assessment with original status, assessment source and
  reason, including configured review reasons. Applying a new policy to an
  assessed result MUST use its original scanner statuses rather than compound
  previous decisions. The input result MUST remain unchanged.
- **REQ-0013-07**: Summaries, triage ordering, HTML filters and `--fail-on` MUST
  use assessed statuses. JSON, HTML, Markdown, CSV and SARIF MUST expose original
  status and assessment reasons when a policy is applied. SARIF MUST include
  assessed MANUAL/PASS/SKIPPED results with appropriate non-failing kinds/levels,
  so manual findings remain available without becoming failures.
- **REQ-0013-08**: Prowler normalization MUST preserve all emitted compliance
  references rather than silently truncate them, so selectors cannot miss
  references beyond the former 50-reference cap.
- **REQ-0013-09**: Usage documentation MUST explain aliases, benchmark versions,
  OR selection, manual decisions, precedence, exit behavior, evidence sensitivity
  and how to discover actual references using existing JSON reports/catalogs.

## Design

Add frozen `ReferenceSelector`, `ReviewDecision`, `AssessmentPolicy` and
`Assessment` dataclasses and a standalone `apply_policy(result, policy)` API.
Finding status is the effective outcome; an optional assessment carries its
original status/source/reason. Additive assessment fields appear in serialization
only when a policy is applied. Reporter audit columns/details are conditional,
preserving no-policy output contracts. Policy decisions do not alter severity.

Load policy before scan setup; assess the completed normalized `ScanResult`
before rendering and exit-code evaluation. Invalid files or runtime decision
conflicts yield explicit stderr diagnostics and exit 2. Policy rules use exact
resource matching, not globs, and require no new dependencies or permissions.

```toml
[[references]]
framework = "iso27001"
version = "2022"

[[references]]
framework = "cis-gcp"
version = "5.0.0"
controls = ["1.4", "5.1"]

[[decisions]]
check_id = "prowler.gcp.example"
resource = "example-resource"
status = "PASS"
reason = "Reviewed against the application threat model; accepted configuration."
```

## Acceptance criteria

- [x] All requirements have tests or documentation verification.
- [x] Existing behavior is unchanged without `--policy`.
- [x] Every provider/engine and format uses the same assessment mechanism.
- [x] Full quality gate and HTML audit-details browser validation pass.

## Test plan

Unit tests cover strict schema, alias/provider/version matching, controls, missing
references, every outcome, decision precedence/conflicts, audit preservation,
reassessment, immutable inputs, and >50 Prowler references. Integration tests
cover every report format and provider, early invalid-policy rejection,
runtime conflicts, effective exit thresholds and unchanged no-policy behavior.
Browser validation checks MANUAL filtering and escaped original/review details.

## Open questions

- None.
