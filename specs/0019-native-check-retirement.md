# 0019 - Retire overlapping native checks

- **Status**: Accepted (initial GitHub batch)
- **Created**: 2026-12-11
- **Related**: [0003](0003-gcp-foundation-checks.md),
  [0004](0004-gcp-resource-checks.md), [0005](0005-gke-api-security-baseline.md),
  [0006](0006-github-security-baseline.md), [0010](0010-prowler-integration.md),
  [0013](0013-assessment-policies.md), [0018](0018-trivy-integration.md)

## Context

Heimdall maintains native security checks alongside external scanners. This
duplicates evaluation logic and the ongoing work of tracking changes to
platforms and standards. The external scanners are already the default engines.

The assessment compares each native check with the pinned external scanners.
When an external check covers the same security concern, its native counterpart
can be retired even if behavior differs; those differences must be recorded.
Checks without an identified external counterpart remain native. A matching
name or benchmark reference alone is not evidence of coverage.

## Goals

- Reduce duplicate native check maintenance.
- Record the replacement and known coverage differences for each retirement.
- Preserve native checks for concerns not covered by the integrated scanners.

## Non-goals

- Claim that different scanners are semantically equivalent.
- Replace manual review, or add new external scanners.
- Silently map old check IDs or policy decisions to new findings.

## Requirements

- **REQ-0019-01**: Each retired check MUST have a documented external
  counterpart, including the inspected scanner version and known differences.
- **REQ-0019-02**: Checks without a verified external counterpart MUST remain
  registered. Evaluation and retirement MAY proceed in batches.
- **REQ-0019-03**: Retired check IDs MUST no longer be registered or executed
  by the native engine. The external checks MUST remain available through their
  existing engines.
- **REQ-0019-04**: User documentation MUST identify the removed IDs, their
  replacements, and the implications for native-only scans, explicit check
  filters, and policies referring to old check IDs or resource identities.
- **REQ-0019-05**: The controls matrix, provider counts, and affected specs
  MUST describe the resulting coverage without claiming equivalent behavior.
- **REQ-0019-06**: Tests MUST verify the retired IDs are absent, retained
  native checks still register, and the external scanner invocation is retained.

## Design

Compare implementation and scan scope against the pinned version, rather than
only metadata. Record each batch below before removing its checks.

### Initial GitHub batch

Prowler 5.44.0's GitHub provider evaluates these settings:

| Native ID | Prowler check ID |
|---|---|
| `github.org.two_factor_required` | `organization_members_mfa_required` |
| `github.org.base_permission_restricted` | `organization_default_repository_permission_strict` |
| `github.org.actions_default_token_read_only` | `organization_default_workflow_permissions_read_only` |
| `github.org.actions_cannot_approve_prs` | `organization_actions_pull_request_approval_disabled` |
| `github.repo.actions_default_token_read_only` | `repository_default_workflow_permissions_read_only` |

These comparisons concern the same settings, not identical scan contracts.
Prowler's checks emit no finding when their setting is unavailable; the native
checks report a `SKIPPED` or `ERROR` result. Prowler and native scans can also
differ in permissions, scope, severity, references, resource identity and
finding IDs. Native-only scans will no longer assess the retired settings.
Policies and filters targeting the old IDs do not automatically apply to the
Prowler findings.

### Remaining checks

The remaining native checks have not yet been individually assessed for
retirement. In particular, Prowler 5.44.0's GCP inventory has one `gke` service
check, `gke_cluster_no_default_service_account`; its implementation examines
only the first node pool. This is a material coverage difference from the native
node-pool check, not evidence that the remaining GKE settings are covered.
In-cluster Kubernetes checks and Trivy content checks must be evaluated against
their actual scope, not assumed to replace GKE API configuration checks.

## Acceptance criteria

- [ ] Each retirement batch has an implementation-backed mapping and known gaps.
- [ ] Every `MUST` requirement has focused tests referencing its ID.
- [ ] Affected documentation and specs describe the changed behavior.
- [ ] The repository quality gate passes.

## Test plan

Use the local registry and mocked scanner invocations; do not make live cloud or
GitHub calls. Verify removed and retained IDs, default and native-only engine
selection, external invocation, and documentation/registry consistency.

## Open questions

- The remaining checks require individual comparison before their disposition
  can be added to this spec.
