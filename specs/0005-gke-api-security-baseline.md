# 0005 - GKE API security baseline

- **Status**: Implemented
- **Amended**: [0019](0019-native-check-retirement.md) retires overlapping checks;
  [0022](0022-prioritized-gcp-gke-coverage.md) adds narrow checks for prioritized
  GKE coverage gaps under new IDs.
- **Created**: 2026-10-08
- **Related**: roadmap step 5; specs [0001](0001-core-scaffold.md),
  [0003](0003-gcp-foundation-checks.md), [0004](0004-gcp-resource-checks.md);
  [CIS GKE Benchmark](https://www.cisecurity.org/benchmark/kubernetes);
  [GKE CIS benchmark guidance](https://cloud.google.com/kubernetes-engine/docs/concepts/cis-benchmarks);
  [GKE hardening guide](https://cloud.google.com/kubernetes-engine/docs/how-to/hardening-your-cluster)

## Context

Roadmap step 5 adds security assessment for workloads running on Google
Kubernetes Engine. The complete CIS GKE Benchmark spans Google-managed control
plane configuration, customer-visible cluster and node-pool configuration,
worker-node host state, Kubernetes RBAC and policy, and deployed workloads.

Google recommends kube-bench for worker-node evaluation, but kube-bench needs
host-level access and cannot inspect the managed GKE control plane. Running it
inside a Standard cluster requires a privileged workload with host PID and
filesystem access, and it is generally unsuitable for Autopilot. Trivy provides
valuable image and workload scanning, but its live `trivy k8s` interface is
currently documented as experimental.

This phase therefore implements the lowest-privilege baseline: read-only Google
Cloud APIs only. It automates every CIS GKE v1.6.0 control whose required state
is available through those APIs, plus selected GKE hardening recommendations.
It does not claim to assess Kubernetes RBAC, pod or workload security, image
contents, or node-local configuration. Those gaps remain explicit in the
coverage and manual-review documentation and can be addressed by a future
Kubernetes API or external-scanner specification.

## Goals

- Add a `heimdall scan gke` command that discovers and evaluates GKE clusters
  using Application Default Credentials and read-only Google APIs.
- Cover the CIS GKE v1.6.0 controls whose state is available through the GKE,
  Compute, Service Usage and related Google Cloud APIs.
- Add selected Google GKE hardening checks for legacy ABAC, Binary
  Authorization and the built-in security posture feature.
- Support Standard and Autopilot clusters without assuming that omitted,
  Google-managed node settings are passing.
- Preserve deterministic structured output, per-resource error isolation,
  optional provider dependencies and the existing report formats.
- Document the unassessed Kubernetes RBAC, pod, workload, image and node-runtime
  surfaces prominently.

## Non-goals

- Connecting to the Kubernetes API or accepting kubeconfig credentials.
- Assessing Roles, ClusterRoles, bindings, service accounts, namespaces,
  NetworkPolicy resources, Pod Security Standards, workload security contexts,
  Kubernetes Secrets, Services, Ingresses or deployed image references.
- Inspecting worker-node files, processes, kubelet arguments or operating-system
  state.
- Running or deploying kube-bench, Trivy, Trivy Operator, privileged Jobs,
  DaemonSets or any other workload in a target cluster.
- Scanning container images, SBOMs, packages, vulnerabilities, licenses or
  secrets.
- Ingesting findings from GKE Security Posture, Security Command Center,
  Artifact Analysis, kube-bench or Trivy.
- Modifying clusters, enabling APIs or security features, or remediating
  findings.

## Requirements

### Packaging and API boundary

- **REQ-0005-01**: GKE checks MUST use the existing optional `gcp` extra and
  MUST NOT introduce an unconditional runtime dependency.
- **REQ-0005-02**: `GcpApi` MUST expose read-only operations to list GKE
  clusters across all locations in a project and list node pools for a cluster.
  `DiscoveryGcpApi` MUST implement those operations through Container API v1
  `list` methods only.
- **REQ-0005-03**: Check modules MUST consume `GcpApi` through a GKE
  environment abstraction and MUST NOT import `googleapiclient` or invoke
  `gcloud`, `kubectl`, kube-bench or Trivy.
- **REQ-0005-04**: Cluster discovery MUST support Standard and Autopilot
  clusters and MUST retain the canonical resource identity
  `projects/PROJECT/locations/LOCATION/clusters/CLUSTER`.

### CLI and targeting

- **REQ-0005-10**: `heimdall scan gke` MUST require at least one repeatable
  `--project PROJECT` and MUST scan every GKE cluster in those projects by
  default.
- **REQ-0005-11**: `--cluster LOCATION/NAME` (or a bare cluster `NAME`, which matches every cluster of that name in scope) MUST be repeatable and, when
  present, MUST limit the scan to those exact clusters. A requested cluster
  that is not discovered MUST be a usage error rather than silently ignored.
- **REQ-0005-12**: `scan gke` MUST support the common selection and reporting
  arguments `--check`, `--exclude-check`, `--min-severity`, `--format`,
  `--output`, `--inline`, `--fail-on` and `--quota-project`, with the same
  semantics and default `.reports/report-gke-YYMMDD-HHMMSS.<extension>` path
  as `scan gcp` (using the respective provider name).
- **REQ-0005-13**: Credentials MUST come from Application Default Credentials.
  The command MUST NOT accept Kubernetes credentials, kubeconfig paths or
  credential material.

### Execution and failure isolation

- **REQ-0005-20**: A disabled Container API or project-level discovery
  permission failure MUST produce a project-scoped `SKIPPED` or `ERROR`
  finding, respectively, without aborting other projects.
- **REQ-0005-21**: A cluster or node-pool API failure MUST produce an `ERROR`
  finding scoped to that resource without aborting checks for other clusters.
- **REQ-0005-22**: An absent field MUST NOT be treated as secure unless the
  Container API contract explicitly defines the omitted value as the secure
  default. Otherwise the check MUST return `SKIPPED` with the missing field in
  sanitized evidence.
- **REQ-0005-23**: When an Autopilot cluster does not expose a node-level
  setting that Google manages, the affected node check MUST return `SKIPPED`
  with `mode=AUTOPILOT`; it MUST NOT infer `PASS`.
- **REQ-0005-24**: Every finding MUST include the cluster mode, location and
  relevant minimal configuration values in sanitized evidence. Node-pool
  findings MUST also include the node-pool name.

### CIS GKE v1.6.0 checks

All checks have `provider="gke"` and `scope="cluster"`. A cluster-level check
produces one finding per cluster. A node-pool check produces one finding per
node pool, except that an Autopilot cluster with no exposed node pools produces
one cluster-scoped `SKIPPED` finding.

| Check ID | CIS GKE v1.6.0 | Severity | Required evaluation |
|----------|----------------|----------|---------------------|
| `gke.auth.client_certificates_disabled` | 2.1.1 | HIGH | PASS only when issuing legacy client certificates is disabled. |
| `gke.nodes.insecure_kubelet_readonly_port_disabled` | 3.2.4 | HIGH | PASS only when each exposed node-pool configuration disables the insecure kubelet read-only port. |
| `gke.network.network_policy_enabled` | 4.3.1 | MEDIUM | PASS when Kubernetes Network Policy is enabled or Dataplane V2 provides policy enforcement. This does not assert that namespace policies exist. |
| `gke.registry.vulnerability_scanning_enabled` | 5.1.1 | HIGH | Retired; see [0019](0019-native-check-retirement.md). |
| `gke.identity.no_default_node_service_account` | 5.2.1 | HIGH | Retired in 0019; every-pool replacement `gke.identity.node_pool_service_account_not_default` is specified in 0022. |
| `gke.identity.workload_identity_enabled` | 5.2.2 | HIGH | PASS when the cluster workload pool is `PROJECT_ID.svc.id.goog`. This does not assess workload service-account mappings or IAM privilege. |
| `gke.secrets.application_layer_encryption` | 5.3.1 | HIGH | PASS when application-layer secrets encryption is active and names a Cloud KMS key. |
| `gke.identity.metadata_server_enabled` | 5.4.1 | HIGH | PASS when every exposed node pool uses `GKE_METADATA`. |
| `gke.nodes.cos_containerd` | 5.5.1 | MEDIUM | PASS when every exposed node pool uses `COS_CONTAINERD`. |
| `gke.nodes.auto_repair_enabled` | 5.5.2 | MEDIUM | PASS when auto-repair is enabled for every exposed node pool. |
| `gke.nodes.auto_upgrade_enabled` | 5.5.3 | MEDIUM | PASS when auto-upgrade is enabled for every exposed node pool. |
| `gke.cluster.release_channel_enabled` | 5.5.4 | MEDIUM | PASS when the cluster is enrolled in a named release channel rather than `UNSPECIFIED`. |
| `gke.nodes.shielded_nodes_enabled` | 5.5.5 | MEDIUM | Retired in 0019; cluster-level replacement `gke.cluster.shielded_nodes_enabled` is specified in 0022. |
| `gke.nodes.integrity_monitoring_enabled` | 5.5.6 | MEDIUM | Retired in 0019; replacement `gke.nodes.integrity_monitoring_configured` is specified in 0022. |
| `gke.nodes.secure_boot_enabled` | 5.5.7 | MEDIUM | PASS when Secure Boot is enabled for every exposed node pool. |
| `gke.network.flow_logs_and_intranode_visibility` | 5.6.1 | MEDIUM | PASS when intranode visibility is enabled and the cluster subnetwork has VPC Flow Logs enabled. |
| `gke.network.vpc_native` | 5.6.2 | MEDIUM | PASS when alias IPs/VPC-native networking are enabled. |
| `gke.network.authorized_networks_enabled` | 5.6.3 | HIGH | PASS when control-plane authorized networks are enabled. |
| `gke.network.private_endpoint_enabled` | 5.6.4 | HIGH | PASS when the private control-plane endpoint is enabled and the public IP endpoint is explicitly disabled, handling both legacy and current Container API response fields. |
| `gke.network.private_nodes_enabled` | 5.6.5 | HIGH | Retired in 0019; replacement `gke.network.private_nodes_configured` is specified in 0022. |
| `gke.observability.logging_monitoring_enabled` | 5.7.1 | MEDIUM | PASS when Cloud Logging and Cloud Monitoring are enabled for required system components; disabled services or explicitly omitted system components FAIL. |

### Google GKE hardening checks

| Check ID | Reference | Severity | Required evaluation |
|----------|-----------|----------|---------------------|
| `gke.auth.legacy_abac_disabled` | GKE hardening guide | HIGH | PASS when legacy ABAC is disabled. |
| `gke.supply_chain.binary_authorization_enabled` | GKE hardening guide | HIGH | PASS when Binary Authorization evaluation is enabled for the cluster. This does not inspect policy quality or attestations. |
| `gke.security.posture_enabled` | GKE security posture | MEDIUM | PASS when the built-in security posture mode is enabled. This only assesses scanner configuration and does not ingest or evaluate its workload findings. |

### Explicit coverage gaps

- **REQ-0005-30**: The automated controls documentation MUST identify each
  phase-one check as Google API configuration coverage and MUST state that it
  does not constitute pod or workload assessment.
- **REQ-0005-31**: The GKE manual-check document MUST target CIS GKE v1.6.0 and
  MUST include an "Automated coverage and limitations" section that lists these
  unassessed surfaces:
  - Kubernetes RBAC and service-account authorization;
  - Pod Security Standards, security contexts and seccomp;
  - namespace isolation and per-namespace NetworkPolicy resources;
  - secret use inside workloads and external secret-store integration;
  - deployed image provenance, contents and vulnerabilities;
  - Services, Ingresses and workload exposure;
  - node-local files, processes, kubelet flags and operating-system state.
- **REQ-0005-32**: Reports MUST NOT represent an enabled GKE security posture
  feature, enabled image scanning API, enabled Network Policy capability or
  enabled Binary Authorization as proof that workload findings are absent or
  that workload policy is effective.
- **REQ-0005-33**: CIS GKE controls not covered by the checks in this spec MUST
  remain mapped to manual review or explicitly marked not assessable through
  Google APIs; no uncovered control may be reported as `PASS`.

### Documentation and permissions

- **REQ-0005-40**: `docs/controls.md` MUST list every registered GKE check with
  its severity and references, and documentation consistency tests MUST cover
  both `gcp` and `gke` providers.
- **REQ-0005-41**: `docs/permissions.md` MUST document the least-privilege
  Google roles and APIs for `scan gke`, including `roles/container.clusterViewer`
  and only the additional read permissions needed by checks in this spec.
- **REQ-0005-42**: The README MUST document `scan gke`, its GCP API-only scope,
  default report behavior and the absence of pod/workload inspection.
- **REQ-0005-43**: The roadmap MUST mark point 5 as partially complete and name
  Kubernetes workload and external-scanner coverage as future work; it MUST NOT
  mark the whole point complete.

## Design

### Modules

```text
src/heimdall/providers/gke/
├── __init__.py
├── environment.py       # project/cluster discovery and canonical identities
└── checks/
    ├── __init__.py
    ├── base.py          # GkeCheck and per-cluster/per-node-pool isolation
    ├── auth.py
    ├── identity.py
    ├── network.py
    ├── nodes.py
    ├── observability.py
    ├── secrets.py
    ├── security.py
    └── supply_chain.py
```

`GkeEnvironment` uses the existing `GcpApi`; there is no Kubernetes client.
Cluster and node-pool values remain raw Google REST representations behind
small typed accessors. New API calls are added to `GcpApi`,
`DiscoveryGcpApi` and the fake API together.

### Discovery

`list_gke_clusters(project_id)` calls
`projects.locations.clusters.list(parent="projects/PROJECT/locations/-")`.
Node pools are obtained with an explicit read-only list call using the
cluster's canonical parent. Discovery de-duplicates clusters by canonical name
and applies exact `LOCATION/NAME` selection after listing.

### Error handling

The GKE base check follows the existing GCP per-resource pattern:

- disabled API becomes project-scoped `SKIPPED`;
- permission or transport errors become resource-scoped `ERROR`;
- one cluster or node pool never prevents evaluation of another;
- absent or unrecognized API values produce `SKIPPED`, not success-shaped
  defaults;
- evidence contains selected booleans/enums and canonical names, never complete
  cluster payloads.

### Cluster modes

Cluster mode is determined from `autopilot.enabled`. Cluster-level settings are
evaluated in both modes. Node-pool settings are evaluated only when the API
returns the relevant configuration. Google-managed or unavailable Autopilot
node state is explicitly `SKIPPED`.

### Benchmark boundary

CIS GKE v1.6.0 is the phase-one benchmark version because it is the current GKE
configuration shipped by kube-bench and linked from its supported-platform
table. The implementation uses Google API responses, not kube-bench
configuration or executable code. Every CIS reference is also linked to the
benchmark landing page in check metadata.

## Acceptance criteria

- [x] All `MUST` requirements have at least one test referencing their ID.
- [x] All 24 checks cover PASS, FAIL and API error/disabled or unavailable-field
      paths without live cloud calls.
- [x] Standard and Autopilot behavior is covered by fixtures.
- [x] No source module imports a Kubernetes client, kube-bench or Trivy.
- [x] `heimdall checks --provider gke` works without the `gcp` extra installed.
- [x] The full quality gate passes.
- [x] Related docs and roadmap status are updated without claiming workload
      coverage.

## Test plan

- Extend `tests/providers/gcp/fake.py` with cluster and node-pool responses and
  injected API errors.
- Unit-test Container API discovery calls, canonical identity construction,
  pagination and exact target filtering.
- Unit-test every check with Standard PASS/FAIL fixtures and per-resource API
  failures.
- Unit-test Autopilot clusters with exposed and omitted node settings to ensure
  omitted state is never inferred as passing.
- Test current and legacy private-control-plane response shapes.
- Test CLI project and cluster selection, timestamped output, inline output,
  failure thresholds, missing extras and unknown cluster targets.
- Extend documentation consistency tests for GKE rows and benchmark references.
- Use no live GCP or Kubernetes calls in the default test suite.

## Open questions

- None. Kubernetes API and external-scanner assessment are intentionally
  deferred to a future specification.
