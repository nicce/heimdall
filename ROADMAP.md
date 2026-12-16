# Roadmap

This is the backlog of work collected from the repository's existing roadmap,
specifications, README and changelog. The ordering below is a proposed
sequence, not a commitment, release schedule or assignment. Draft specs need
review and acceptance before implementation; unplanned ideas need a spec and
design decision first. Update this document as decisions and work land.

The [coverage matrix](docs/controls.md) and
[manual checklists](docs/manual-checks/README.md) describe current coverage;
this roadmap must not be read as a claim that a control is fully assessed.

## 1. Make assessment coverage trustworthy

- [x] **Cross-cutting security analysis and attack chains.** Implemented in
  spec [0021](specs/0021-security-analysis-and-attack-chains.md) and evaluated
  by the user. Each AI-generated analysis remains unreviewed and requires
  human verification.
- [x] **Triage scanner replacement gaps.** Recheck priority false-PASS and
  missing-result risks against pinned Prowler 5.55.0 and record decisions in
  [spec 0019](specs/0019-native-check-retirement.md#follow-up-triage-against-pinned-prowler-5550).
  This completes triage, not remediation; prioritized coverage and
  error-visibility work are tracked below.
- [x] **Restore prioritized GCP/GKE coverage.** Specify and implement targeted
  read-only checks for firewall protocol 6, Cloud SQL IPv6-wide authorized
  networks, GKE cluster and all-node-pool settings, audit-policy requirements, and
  project-scoped DNS-policy matching. Add regression tests before relying on
  an upstream scanner fix. Source: [spec 0019](specs/0019-native-check-retirement.md);
  implementation requirements: [spec 0022](specs/0022-prioritized-gcp-gke-coverage.md).
- [x] **Surface incomplete external scans.** Successful Prowler invocations
  that write error-level diagnostics now produce invocation-scoped `ERROR`
  findings and partial provider coverage in combined assessments, while
  preserving parsed findings. For explicit GitHub organization scopes, an
  unavailable Prowler MFA result is probed through GitHub's read-only org API
  and surfaced as org-scoped `SKIPPED`/`ERROR`. Parsed results are retained and
  missing results are never interpreted as `PASS`; the known, detectable
  failure signals are surfaced and documented for manual follow-up. Source:
  [spec 0019](specs/0019-native-check-retirement.md).
- [ ] **Assess the GitHub code-scanning configuration gap.** The native check
  was retired without a replacement; decide whether and how to assess that
  setting, rather than treating repository CI scanners as equivalent.
  Source: [spec 0020](specs/0020-repository-security-gate.md).
- [ ] **Design native Kubernetes assessment.** Decide whether native RBAC,
  pod/workload, image and node-runtime checks should supplement existing
  Prowler in-cluster checks and Trivy content scanning, and specify only the
  remaining gaps. This is an open item, not an assertion that those areas are
  currently unassessed. Sources: [AGENTS.md](AGENTS.md#roadmap),
  [GKE scanning](README.md#scanning-gke),
  [Trivy integration](specs/0018-trivy-integration.md).
- [ ] **Reconcile acceptance checklists.** Specs
  [0006](specs/0006-github-security-baseline.md) and
  [0018](specs/0018-trivy-integration.md) say Implemented but retain unchecked
  acceptance criteria. Verify the actual tests and documentation, then update
  the checklists or record specific gaps; unchecked boxes alone are not proof
  of missing implementation.

## 2. Make coverage and findings easier to interpret

- [ ] **Track per-resource external-scanner coverage (lower priority).** Revisit
  when Prowler or another external scanner provides reliable structured
  collection outcomes, or when Heimdall can independently verify a specific
  omitted result. Until then, undiagnosed missing results remain unknown and
  require manual review; do not infer `PASS` from their absence. Source:
  [spec 0019](specs/0019-native-check-retirement.md).
- [ ] **Versioned benchmark catalogs** — draft
  [spec 0009](specs/0009-benchmark-catalogs.md). Review and accept a current
  design for machine-readable benchmark versions, derived control coverage,
  reference validation, generated coverage documentation, and list/coverage/diff
  commands. Resolve access to the GKE recommendation index and the treatment
  of titles. Reconcile the draft's proposed native-registry coverage model with
  dynamic external-scanner findings and the retirements in
  [spec 0019](specs/0019-native-check-retirement.md); do not claim complete
  coverage from a partial catalog.
- [ ] **Lossless cross-engine groups** — draft
  [spec 0014](specs/0014-cross-engine-finding-groups.md). Refresh and accept
  the design for opt-in grouping, identity reconciliation, reporting and
  mapping-version validation. Its original native RDP pilot was retired in
  [spec 0019](specs/0019-native-check-retirement.md), and engine provenance
  now exists under [spec 0015](specs/0015-finding-engine-provenance.md); choose
  a viable pilot and update the draft before implementation. Preserve source
  findings, policy decisions, errors and exit semantics.

## 3. Extend targets and distribution

- [ ] **Artifact Registry image discovery.** Specify read-only enumeration,
  scope, permissions and selection limits for images in Artifact Registry;
  feed selected images into existing Trivy scanning. Today images are explicit
  or discovered from running workloads. Source:
  [spec 0018](specs/0018-trivy-integration.md).
- [ ] **Publish signed, versioned container images.** Specify and implement
  release builds, registry publication and signing; document verification and
  test the release process. The existing full and slim Docker builds are not
  published signed images. Sources: [spec 0011](specs/0011-container-image.md),
  [changelog](CHANGELOG.md#known-limitations).
- [ ] **Publish Python packages.** Specify publication of `heimdall-sec` and
  the bundled `heimdall-trivy` wheel to a package index, including supported
  platforms, version pinning and installation verification. Installs from a
  checkout already work. Source: [spec 0018](specs/0018-trivy-integration.md).

## 4. Optional integrations and further ideas

- [ ] **Security Command Center export** — draft
  [spec 0016](specs/0016-scc-export.md). Decide whether to proceed with an
  explicitly opt-in write to a custom SCC source; scans themselves remain
  read-only. Before acceptance, resolve fallback resources, safe deactivation
  for partial or differently scoped scans, the no-API dry-run versus
  deactivation preview, and the draft's optional-extra proposal versus the
  current no-extras installation model.
- [ ] **OpenSSF Scorecard integration.** Evaluate a repository-level
  supply-chain enhancement, including overlap and scanner permissions, before
  choosing scope or writing a spec. Source:
  [spec 0007](specs/0007-github-actions-workflow-checks.md).
- [ ] **Manual checklist integration.** Evaluate loading manual checklist
  entries into the runner as `MANUAL` findings while retaining human review.
  Source: [spec 0002](specs/0002-manual-check-docs.md).
- [ ] **Benchmark release detection.** Consider automated notification of new
  benchmark releases after catalog maintenance exists; this is explicitly
  outside the initial catalog draft. Source:
  [spec 0009](specs/0009-benchmark-catalogs.md).

## Delivered foundation

Core models, runners and reporters; manual checklists; GCP, GKE and GitHub
baselines; Prowler, workflow analyzers and Trivy integration; assessment
policies; multi-provider reports; container builds; and the repository quality
and security gates are already implemented. See the [README status](README.md#status)
and individual [specs](specs/) for details and limitations. The historical
numbered milestones remain in [AGENTS.md](AGENTS.md#roadmap).
