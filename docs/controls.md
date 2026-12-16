# Automated controls

This matrix lists every automated check registered in `heimdall` and the benchmark controls it covers. The test `tests/docs/test_controls_doc.py` fails if a registered check is missing here, if a row is stale, or if its severity or references differ from the code.

For controls that cannot be automated, see the [manual review checklists](manual-checks/README.md).

**Benchmark versions**: CIS Google Cloud Platform Foundation Benchmark v5.0.0;
CIS Google Kubernetes Engine Benchmark v1.6.0; CIS Software Supply Chain
Security Guide v1.0; OpenSSF Scorecard v5.

## Prowler engine (`engine = prowler`)

Prowler is the default engine for `heimdall scan gcp`, `heimdall scan gke` and `heimdall scan github`.
These results come from a third-party tool, pinned to 5.55.x, so its checks, severities and
compliance mappings are Prowler's, not `heimdall`'s. Native and Prowler findings are not merged; see [spec 0019](../specs/0019-native-check-retirement.md)
for retired checks and their coverage differences.

Four checks run Prowler; each yields one finding per Prowler result, with the Prowler check ID and
every compliance requirement ID it reports as references.

If Prowler writes error-level diagnostics during a successful invocation, Heimdall reports an
invocation-scoped `ERROR` and marks that provider run errored in a combined assessment while
retaining parsed findings. Diagnostic text is withheld. Prowler does not expose structured
per-resource collection status. For explicit GitHub organization scopes, Heimdall checks the
read-only org endpoint when Prowler omits its MFA result and reports an org-scoped `SKIPPED` or
`ERROR` if unavailable; it does not synthesize `PASS`/`FAIL`. Other unavailable settings may
produce no diagnostic or finding; treat missing results as unknown and verify them manually
rather than inferring `PASS`.

- `prowler.gcp.scan` (`scan gcp`): all Prowler Google Cloud checks for the projects in scope.
  Findings: `prowler.gcp.<prowler_check_id>`.
- `prowler.gke.cluster_scan` (`scan gke`): Prowler's `gke` service checks. Findings:
  `prowler.gcp.<prowler_check_id>`.
- `prowler.gke.in_cluster_scan` (`scan gke`, auto-detected kubeconfig contexts or `--kube-context`): Prowler's Kubernetes provider for
  RBAC and pod security. Findings: `prowler.kubernetes.<prowler_check_id>`.
- `prowler.github.scan` (`scan github`): Prowler's GitHub provider for the organisation and
  repositories in scope, settings and branch protection (Prowler's own workflow check is disabled). Findings:
  `prowler.github.<prowler_check_id>`. The zizmor and actionlint analysers (`github.actions.*`)
  run in the separate `analyzers` engine (part of the default set); Prowler's own
  workflow integration is disabled with `--no-github-actions`.

## Trivy engine (`engine = trivy`)

Trivy is a default engine for `scan gke` and `scan github`. It reports third-party content
findings (vulnerabilities, secrets, misconfiguration, licenses) rather than benchmark controls, so
its references carry the Trivy rule id and Trivy's version, not a benchmark version. Three dynamic
checks, each yielding one finding per Trivy result (`trivy.<scanner>.<id>`):

- `trivy.image.scan` (`scan gke`, `--image` and running workload images): `vuln` and `secret`.
- `trivy.repo.scan` (`scan github`, `--repo` or `--scan-all-repos`): `vuln`, `secret`, `misconfig`
  (and `license` with `--scan-licenses`).
- `trivy.workload.config_scan` (`scan gke`, kubeconfig contexts): `misconfig` on exported workload manifests.

Overlap with native/Prowler checks is not merged (see spec 0014).

## Google Cloud (`provider = gcp`)

Run these native checks with `heimdall scan gcp --engine native`. The IAM roles and APIs required are listed in [permissions.md](permissions.md).

**Automated checks: 9**

| Check ID | Severity | References | Title |
|----------|----------|------------|-------|
| `gcp.apikeys.application_restrictions` | MEDIUM | CIS GCP v5.0.0 1.14 | API keys are restricted to specific hosts and apps |
| `gcp.iam.no_consumer_accounts` | HIGH | CIS GCP v5.0.0 1.2 | Only corporate identities are granted IAM roles |
| `gcp.logging.required_audit_logs` | MEDIUM | CIS GCP v5.0.0 2.1 | Data Access audit logs are enabled for all services |
| `gcp.network.dns_logging_project_scoped` | LOW | CIS GCP v5.0.0 2.13 | VPC networks use project-matched DNS policies with logging |
| `gcp.network.no_numeric_tcp_ssh_rdp_from_internet` | HIGH | CIS GCP v5.0.0 3.6; CIS GCP v5.0.0 3.7 | Numeric TCP firewall rules do not expose SSH or RDP to the internet |
| `gcp.network.ssl_policy_strong` | MEDIUM | CIS GCP v5.0.0 3.11 | HTTPS and SSL proxy load balancers do not use weak cipher suites |
| `gcp.orgpolicy.baseline` | MEDIUM | Google Cloud security foundations blueprint Organization policy constraints | Baseline organisation policy constraints are enforced |
| `gcp.sql.deletion_protection` | LOW | CIS GCP v5.0.0 6.9 | Cloud SQL instances have deletion protection enabled |
| `gcp.sql.no_ipv6_wide_authorized_networks` | HIGH | CIS GCP v5.0.0 6.5 | Cloud SQL instances do not allow IPv6 access from anywhere |

## Google Kubernetes Engine (`provider = gke`)

Run with `heimdall scan gke --engine native`. These native checks read cluster and node-pool
configuration through Google Cloud APIs only. They do **not** connect to the
Kubernetes API or assess RBAC, pods, workloads, image contents, namespace
policies, Kubernetes Secrets, Services or Ingresses. The default Prowler engine adds an
in-cluster scan (see above) for part of that surface; see the
[GKE manual checklist](manual-checks/gcp-workloads-gke.md) for what remains manual.

**Automated checks: 22**

| Check ID | Severity | References | Title |
|----------|----------|------------|-------|
| `gke.auth.client_certificates_disabled` | HIGH | CIS GKE v1.6.0 2.1.1 | Legacy client certificate issuance is disabled |
| `gke.auth.legacy_abac_disabled` | HIGH | Google GKE hardening guide Legacy ABAC | Legacy ABAC is disabled |
| `gke.cluster.release_channel_enabled` | MEDIUM | CIS GKE v1.6.0 5.5.4 | Cluster is enrolled in a release channel |
| `gke.cluster.shielded_nodes_enabled` | MEDIUM | CIS GKE v1.6.0 5.5.5 | Shielded Nodes are enabled on the cluster |
| `gke.identity.metadata_server_enabled` | HIGH | CIS GKE v1.6.0 5.4.1 | GKE metadata server is enabled |
| `gke.identity.node_pool_service_account_not_default` | HIGH | CIS GKE v1.6.0 5.2.1 | Node pools do not use the Compute Engine default service account |
| `gke.identity.workload_identity_enabled` | HIGH | CIS GKE v1.6.0 5.2.2 | Workload Identity Federation for GKE is enabled |
| `gke.network.authorized_networks_enabled` | HIGH | CIS GKE v1.6.0 5.6.3 | Control-plane authorized networks are enabled |
| `gke.network.flow_logs_and_intranode_visibility` | MEDIUM | CIS GKE v1.6.0 5.6.1 | VPC Flow Logs and intranode visibility are enabled |
| `gke.network.network_policy_enabled` | MEDIUM | CIS GKE v1.6.0 4.3.1 | Network Policy enforcement is enabled |
| `gke.network.private_endpoint_enabled` | HIGH | CIS GKE v1.6.0 5.6.4 | Private control-plane endpoint is enabled |
| `gke.network.private_nodes_configured` | HIGH | CIS GKE v1.6.0 5.6.5 | GKE nodes use private IP addresses |
| `gke.network.vpc_native` | MEDIUM | CIS GKE v1.6.0 5.6.2 | VPC-native networking is enabled |
| `gke.nodes.auto_repair_enabled` | MEDIUM | CIS GKE v1.6.0 5.5.2 | Node auto-repair is enabled |
| `gke.nodes.auto_upgrade_enabled` | MEDIUM | CIS GKE v1.6.0 5.5.3 | Node auto-upgrade is enabled |
| `gke.nodes.cos_containerd` | MEDIUM | CIS GKE v1.6.0 5.5.1 | Node pools use COS_CONTAINERD |
| `gke.nodes.integrity_monitoring_configured` | MEDIUM | CIS GKE v1.6.0 5.5.6 | Node-pool integrity monitoring is enabled |
| `gke.nodes.secure_boot_enabled` | MEDIUM | CIS GKE v1.6.0 5.5.7 | Shielded node Secure Boot is enabled |
| `gke.observability.logging_monitoring_enabled` | MEDIUM | CIS GKE v1.6.0 5.7.1 | Cloud Logging and Monitoring are enabled |
| `gke.secrets.application_layer_encryption` | HIGH | CIS GKE v1.6.0 5.3.1 | Kubernetes Secrets use application-layer encryption |
| `gke.security.posture_enabled` | MEDIUM | Google GKE security posture mode | GKE security posture scanning is enabled |
| `gke.supply_chain.binary_authorization_enabled` | HIGH | Google GKE hardening guide Binary Authorization | Binary Authorization is enabled |

## GitHub (`provider = github`)

Run the settings checks with `heimdall scan github --engine native`, and the
workflow checks with `--engine analyzers` (included by default). These checks read organisation and
repository configuration through the GitHub REST API only. They do not clone
repositories, read secret values or execute workflows. Workflow files are
optionally passed to locally installed `zizmor` and `actionlint` analyzers;
their findings are reported separately below. zizmor findings carry zizmor's
own severity (the table shows the default for unknown values) and are `WARN`
when zizmor's confidence is low.
Settings previously checked natively now rely on Prowler or zizmor; their mappings
and known coverage differences are documented in
[spec 0019](../specs/0019-native-check-retirement.md).

**Automated checks: 9**

| Check ID | Severity | References | Title |
|----------|----------|------------|-------|
| `github.org.actions_allowed_actions_restricted` | HIGH | CIS SSC v1.0 3.2.1; GitHub Actions hardening security | Organisation Actions policy is restricted |
| `github.org.owner_count` | MEDIUM | CIS SSC v1.0 1.3.3 | Organisation owner count is reviewed |
| `github.org.team_creation_restricted` | LOW | CIS SSC v1.0 1.3.2 | Members cannot create teams |
| `github.repo.branch_up_to_date_required` | LOW | CIS SSC v1.0 1.1.10 | Branches must be up to date before merging |
| `github.repo.dependency_updates_configured` | LOW | CIS SSC v1.0 3.2.2; OpenSSF Scorecard v5 Dependency-Update-Tool | Dependency update automation is configured |
| `github.repo.push_protection_enabled` | HIGH | CIS SSC v1.0 1.5.1; GitHub Actions hardening security | Secret scanning push protection is enabled |
| `github.repo.visibility_reviewed` | MEDIUM | CIS SSC v1.0 1.2.6 | Repository visibility is explicit |
| `github.actions.actionlint` | MEDIUM | GitHub Actions hardening security | Workflow passes actionlint validation |
| `github.actions.zizmor` | HIGH | GitHub Actions hardening security | Workflow passes zizmor security analysis |

### Manual CIS GCP controls

These CIS GCP v5.0.0 recommendations need human judgement or access that the APIs don't give, so they are covered by the [GCP foundation checklist](manual-checks/gcp-foundation.md). Other controls have native checks or Prowler mappings; a mapping does not imply equivalent coverage. `tests/docs/test_controls_doc.py` checks the mapped IDs.
Prowler's Cloud SQL public-IP check lacks the expected CIS 6.7 reference.

| CIS GCP v5.0.0 | Manual check |
|----------------|--------------|
| 1.1.1, 1.1.2 | `manual.gcp.foundation.super_admin_accounts` |
| 1.1.3 | `manual.gcp.foundation.resource_hierarchy` |
| 1.1.4 | `manual.gcp.foundation.org_policy_baseline` |
| 1.3, 1.4 | `manual.gcp.foundation.mfa_enforcement` |
| 1.18 | `manual.gcp.foundation.secrets_management` |
| 2.2 | `manual.gcp.foundation.workspace_data_sharing` |
| 2.15, 2.16 | `manual.gcp.foundation.access_transparency` |
| 3.8 | `manual.gcp.foundation.vpc_service_controls` |
| 3.9 | `manual.gcp.foundation.private_google_api_access` |
| 3.12 | `manual.gcp.foundation.iap_ingress` |
| 4.7 | `manual.gcp.foundation.csek_critical_vms` |
| 4.10 | `manual.gcp.foundation.app_engine_https` |
| 4.12 | `manual.gcp.foundation.vm_patch_management` |
| 6.1.1, 6.6 | `manual.gcp.foundation.cloud_sql_database_access` |
| 7.4 | `manual.gcp.foundation.bigquery_data_classification` |
