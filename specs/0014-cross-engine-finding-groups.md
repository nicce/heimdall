# 0014 - Lossless cross-engine finding groups

- **Status**: Draft
- **Created**: 2026-10-22
- **Related**: [0001](0001-core-scaffold.md),
  [0010](0010-prowler-integration.md),
  [0012](0012-html-reports.md),
  [0013](0013-assessment-policies.md)

## Context

Multiple engines can report the same concern under different check IDs. For
example:

- `gcp.network.no_rdp_from_internet`
- `prowler.gcp.compute_firewall_rdp_access_from_the_internet_allowed`

Comparing check IDs cannot identify this relationship. Matching messages or
shared benchmark references is also insufficient: wording varies, and a single
control can cover distinct resource types or security conditions.

Inspection of the native implementation and installed Prowler 5.44.0 shows
important differences:

| Aspect | Native RDP check | Installed Prowler RDP check |
|--------|------------------|----------------------------|
| Internet sources | IPv4 `0.0.0.0/0` and IPv6 `::/0` | IPv4 `0.0.0.0/0` |
| Disabled rules | Excluded | Disabled flag is not retained in the firewall model |
| TCP protocols | `tcp`, numeric `6`, and `all` | `tcp` and `all` |
| FAIL granularity | One finding per offending firewall | One finding per firewall |
| PASS granularity | Project-level PASS if no offending rule is found | Per-firewall PASS |
| Native resource key | `projects/P/global/firewalls/NAME` for failures | Resource UID in OCSF, plus a separate resource name |

The current Prowler parser prefers the resource UID and does not preserve the
separate name. Its project evidence is available when supplied by OCSF.
Resource reconciliation therefore needs an explicit adapter; equal-looking
names alone cannot establish identity.

These checks express a related concern, not interchangeable evaluations.
Grouping should consolidate review without suppressing disagreements or losing
evidence. This specification adds no benchmark claims or check coverage.

## Goals

- Show one review group for related observations of the same resource.
- Preserve every original finding and each engine's independent assessment.
- Make scope differences, disagreements and incomplete execution visible.
- Start with an explicit RDP mapping, not automatic semantic deduplication.

## Non-goals

- Implementing this draft before design approval.
- Fuzzy/LLM similarity, message matching or reference-only deduplication.
- Declaring native and Prowler checks equivalent.
- Inferring per-firewall PASS results from a native project-level PASS.
- Changing scanner logic, benchmark mappings, policy decisions or exit codes.
- Scanning again or calling extra APIs merely to reconcile resource identities.
- Mapping the whole native/Prowler catalog in the initial pilot.

## Requirements

The following requirements describe the proposed implementation contract. Open
design choices below must be resolved before moving this draft to Accepted.

- **REQ-0014-01**: Grouping MUST be opt-in. Without it, existing report shapes,
  finding counts and behavior MUST remain unchanged.
- **REQ-0014-02**: Membership MUST require an explicit check-to-concern mapping,
  a verified canonical resource identity and the same resource scope. Unknown
  mappings or ambiguous identities MUST leave findings ungrouped, with a
  diagnostic reason available in grouped output. Shared references or similar
  text alone MUST NOT establish membership.
- **REQ-0014-03**: The pilot MUST map the two RDP check IDs above to the internal
  concern `gcp.network.internet_rdp`. This identifier MUST NOT replace either
  original check ID or claim benchmark equivalence. The mapping MUST record the
  inspected engine version and known semantic differences.
- **REQ-0014-04**: RDP resource identity MUST include provider, project, resource
  type and firewall name. Native relative paths and recognized Compute API URLs
  MAY normalize to the same identity. Prowler observations MUST have an
  unambiguous project and firewall name from structured data, not parsed message
  text. Numeric/opaque UIDs MUST NOT be treated as names or guessed.
- **REQ-0014-05**: Observations from different projects, different firewalls,
  project-level outcomes or unknown resources MUST NOT collapse into one
  resource group. A project-level native PASS MUST NOT be synthesized into
  per-firewall observations.
- **REQ-0014-06**: Grouping MUST retain every source observation, including its
  check ID, engine, raw resource identity, status, severity, message, evidence,
  references, remediation and assessment audit fields. Same-engine observations
  MUST NOT be silently deduplicated. Missing execution coverage MUST NOT be
  interpreted as a PASS.
- **REQ-0014-07**: Assessment policies MUST apply independently to source
  observations before grouping. A union of references MUST NOT promote another
  observation into assessment scope. Existing exact check/resource review
  decisions MUST retain their current meaning.
- **REQ-0014-08**: Groups MUST distinguish raw scanner disagreements from
  different effective policy outcomes. Raw PASS versus FAIL MUST remain visible
  even when a policy turns both observations into MANUAL. An assessed FAIL MUST
  never be hidden by PASS, MANUAL, ERROR or SKIPPED observations.
- **REQ-0014-09**: ERROR/SKIPPED outcomes MUST remain visible with engine and
  scope attribution, including scan/project-level execution outcomes that
  cannot be assigned to a firewall. Grouping MUST preserve existing
  `--fail-on` behavior by evaluating assessed source observations, not a lossy
  group-level display status.
- **REQ-0014-10**: Grouped output MUST clearly distinguish source observation
  counts, grouped concern/resource counts and ungrouped observations. All
  sources MUST remain accessible in JSON and HTML details, including
  per-observation references and review reasons. Other reporters MUST have a
  documented lossless representation before implementation is accepted.
- **REQ-0014-11**: Group IDs, member ordering and displayed counts MUST be
  deterministic for equivalent input sets. Grouping MUST NOT mutate its input
  findings or depend on engine execution order.

## Design

### Preserve observations; derive groups

Do not replace two findings with a single flattened `Finding`. Keep normalized
source observations as the authoritative scan data and derive a separate group
view:

```text
engine results
  -> normalized source findings, preserving engine/resource identity
  -> independent policy assessment
  -> explicit concern mapping + resource identity adapter
  -> derived groups and ungrouped observations
  -> reporter views
```

`ScanResult.has_failures()` continues to operate on assessed source findings.
A policy reason such as "outside selected scope" does not erase the original
scanner result or resolve a scanner disagreement.

Proposed group structure:

```text
FindingGroup
  id                  deterministic concern/resource identifier
  concern_id          gcp.network.internet_rdp
  canonical_resource  projects/example/global/firewalls/example-rule
  observations        all original source observations
  raw_disagreement    distinguishes actual PASS/FAIL differences
  assessment_mixed    effective outcomes differ after policy evaluation
  coverage_notes      known differences between participating checks
```

The implementation should reuse existing immutable core patterns. Structured
engine/resource provenance must not be inferred from arbitrary check prefixes
alone; dynamic Prowler observations need engine attribution from their
executing check. The exact provenance model is an open decision.

### Explicit mapping and identity adapter

The pilot has one mapping with two member check IDs. The mapping records
"related concern" rather than "equivalent checks", resource granularity,
identity extraction rules and semantic caveats.

For Prowler, retain only the minimal additional structured identity needed
(resource name, type and project), not entire resource payloads. If a UID and
structured name/project disagree, refuse grouping and report the ambiguity.
Do not introduce provider API calls or mutate installed Prowler.

### RDP worked examples

| Inputs | Proposed result |
|--------|-----------------|
| Both engines FAIL for the same identified firewall | One group, two observations; one concern/resource, two failures observed |
| Both engines FAIL for firewalls with the same name in different projects | Separate groups/observations |
| Native project PASS, Prowler per-firewall PASS | Separate scopes; no fabricated one-to-one match |
| Native firewall FAIL for IPv6, Prowler firewall PASS | One related-concern group with raw disagreement and IPv6 caveat |
| Native project PASS, Prowler FAIL for a disabled firewall | Separate scopes; expose semantic caveat, do not pretend direct resource agreement |
| Prowler has only an opaque UID, with no reliable resource name | Leave ungrouped with unresolved-identity reason |
| One engine ERROR/SKIPPED at project/scan scope | Preserve execution outcome separately; do not attach it to every firewall |

These examples are based on implementation inspection, not a live scan and not
a claim that one engine's verdict is always correct.

### Assessment policy example

Suppose one source observation cites ISO 27001 and the other only CIS:

```text
ISO-only assessment:
  source A: FAIL, original FAIL, matching ISO reference
  source B: MANUAL, original FAIL, no matching ISO reference
  group: retain both assessments; assessed failure still triggers --fail-on
```

References may be presented as a union for navigation only if their originating
observations remain explicit. That union is never input to policy evaluation.
Group-level review decisions are outside the initial pilot.

### Proposed report presentation

HTML could show one expandable concern/resource row containing engine badges,
raw disagreement and coverage indicators, followed by each source's full
details. Summary labels must make it impossible to mistake fewer displayed
rows for fewer scanner findings or fewer execution errors.

JSON should keep the existing findings list and add a groups view only when
requested. CSV/Markdown/SARIF representation and any single group display
status require explicit approval; they are not implicitly specified by this
draft.

## Acceptance criteria

- [ ] Open decisions are resolved and the spec is Accepted before coding.
- [ ] RDP fixtures prove semantic differences and identity normalization.
- [ ] No source findings, evidence, references or assessments are lost.
- [ ] Policy evaluation and exit thresholds remain source-based.
- [ ] Grouped counts and disagreement/coverage indicators are unambiguous.
- [ ] Every MUST requirement has a test referencing its ID.
- [ ] Existing no-grouping regression suite and full quality gate pass.
- [ ] README and controls documentation explain opt-in grouping and limits.

## Test plan

Use synthetic data and mocked APIs only; no live scans or imported Prowler
execution. Cover:

- Matching native/Prowler RDP FAILs with different raw resource formats.
- Different projects, names, types and granularity; opaque/missing identities.
- Disabled rules, IPv6 and numeric TCP protocol differences as explicit fixtures.
- Project PASS versus per-firewall PASS/FAIL without inferred observations.
- PASS/FAIL disagreement, raw disagreement after MANUAL routing, and mixed
  assessed outcomes.
- Execution ERROR/SKIPPED, missing engines and same-engine repeated observations.
- ISO-only policies, scoped/unscoped sources, exact manual decisions and
  unchanged `--fail-on` outcomes.
- All input permutations, stable IDs, immutable inputs and count conservation.
- Lossless JSON/HTML details and approved CSV/Markdown/SARIF representations.
- No-policy/no-grouping backward compatibility.

## Open questions

1. **Activation and scope:** propose `--group-findings`, initially RDP-only,
   remaining opt-in until mappings have broader validation.
2. **Group display status:** use a single conservative status plus separate
   disagreement/coverage badges, or show only an outcome distribution? A
   single FAIL/PASS field must not hide execution errors or manual reviews.
3. **Other reporters:** propose source rows plus group IDs for CSV/Markdown and
   original SARIF results with group metadata, not combined SARIF alerts.
4. **Provenance model:** add explicit immutable engine/resource identity fields
   to observations, or a wrapper around `Finding`? Prefer a small typed design
   rather than more untyped evidence conventions.
5. **Mapping version checks:** when the Prowler pin changes, should an unreviewed
   mapping be disabled with a diagnostic until its semantics are revalidated?
