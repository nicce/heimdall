# Automated controls

This matrix lists every automated check registered in `heimdall` and the benchmark controls it covers. The test `tests/docs/test_controls_doc.py` fails if a registered check is missing here, if a row is stale, or if its severity or references differ from the code.

For controls that cannot be automated, see the [manual review checklists](manual-checks/README.md).

**Benchmark versions**: CIS Google Cloud Platform Foundation Benchmark v5.0.0;
CIS Google Kubernetes Engine Benchmark v1.6.0; CIS Software Supply Chain
Security Guide v1.0; OpenSSF Scorecard v5.

## Prowler engine (`engine = prowler`)

Prowler is the default engine for `heimdall scan gcp`, `heimdall scan gke` and `heimdall scan github`.
These results come from a third-party tool, pinned to 5.44.x, so its checks, severities and
compliance mappings are Prowler's, not `heimdall`'s. Native and Prowler coverage overlaps and is
not mapped or merged yet; run `--engine all` to see both.

Four checks run Prowler; each yields one finding per Prowler result, with the Prowler check ID and
every compliance requirement ID it reports as references.

- `prowler.gcp.scan` (`scan gcp`): all Prowler Google Cloud checks for the projects in scope.
  Findings: `prowler.gcp.<prowler_check_id>`.
- `prowler.gke.cluster_scan` (`scan gke`): Prowler's `gke` service checks. Findings:
  `prowler.gcp.<prowler_check_id>`.
- `prowler.gke.in_cluster_scan` (`scan gke`, auto-detected kubeconfig contexts or `--kube-context`): Prowler's Kubernetes provider for
  RBAC and pod security. Findings: `prowler.kubernetes.<prowler_check_id>`.
- `prowler.github.scan` (`scan github`): Prowler's GitHub provider for the organisation and
  repositories in scope, settings and branch protection (Prowler's own workflow check is disabled). Findings:
  `prowler.github.<prowler_check_id>`. The zizmor and actionlint analysers (`github.actions.*`)
  run in the separate `analyzers` engine (part of the default set), because Prowler's own
  workflow check is disabled (`--no-github-actions`): Prowler 5.44 cannot parse the pinned
  zizmor's output and would report a false PASS.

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

Run with `heimdall scan gcp`. The IAM roles and APIs required are listed in [permissions.md](permissions.md).

**Automated checks: 74**

| Check ID | Severity | References | Title |
|----------|----------|------------|-------|
| `gcp.apikeys.api_restrictions` | MEDIUM | CIS GCP v5.0.0 1.15 | API keys are restricted to the APIs they need |
| `gcp.apikeys.application_restrictions` | MEDIUM | CIS GCP v5.0.0 1.14 | API keys are restricted to specific hosts and apps |
| `gcp.apikeys.no_api_keys` | LOW | CIS GCP v5.0.0 1.13 | API keys only exist where they are required |
| `gcp.apikeys.rotation` | LOW | CIS GCP v5.0.0 1.16 | API keys are rotated every 90 days |
| `gcp.bigquery.dataset_default_cmek` | LOW | CIS GCP v5.0.0 7.3 | BigQuery datasets have a default customer-managed key |
| `gcp.bigquery.no_public_datasets` | HIGH | CIS GCP v5.0.0 7.1 | BigQuery datasets are not publicly accessible |
| `gcp.bigquery.table_cmek` | LOW | CIS GCP v5.0.0 7.2 | BigQuery tables are encrypted with customer-managed keys |
| `gcp.compute.block_project_ssh_keys` | MEDIUM | CIS GCP v5.0.0 4.3 | Instances block project-wide SSH keys |
| `gcp.compute.confidential_computing` | LOW | CIS GCP v5.0.0 4.11 | Confidential Computing is enabled on N2D instances |
| `gcp.compute.no_default_sa` | MEDIUM | CIS GCP v5.0.0 4.1 | Instances do not use the default Compute Engine service account |
| `gcp.compute.no_default_sa_full_access` | HIGH | CIS GCP v5.0.0 4.2 | Instances do not use the default service account with full API access |
| `gcp.compute.no_ip_forwarding` | MEDIUM | CIS GCP v5.0.0 4.6 | IP forwarding is not enabled on instances |
| `gcp.compute.no_public_ip` | MEDIUM | CIS GCP v5.0.0 4.9 | Instances do not have public IP addresses |
| `gcp.compute.os_login_enabled` | MEDIUM | CIS GCP v5.0.0 4.4 | OS Login is enabled for the project |
| `gcp.compute.serial_port_disabled` | MEDIUM | CIS GCP v5.0.0 4.5 | Interactive serial port access is disabled |
| `gcp.compute.shielded_vm` | LOW | CIS GCP v5.0.0 4.8 | Instances are launched with Shielded VM enabled |
| `gcp.dataproc.cmek` | LOW | CIS GCP v5.0.0 8.1 | Dataproc clusters are encrypted with customer-managed keys |
| `gcp.dns.dnssec_enabled` | MEDIUM | CIS GCP v5.0.0 3.3 | DNSSEC is enabled for public Cloud DNS zones |
| `gcp.dns.dnssec_no_rsasha1` | MEDIUM | CIS GCP v5.0.0 3.4; CIS GCP v5.0.0 3.5 | DNSSEC does not use RSASHA1 |
| `gcp.iam.no_consumer_accounts` | HIGH | CIS GCP v5.0.0 1.2 | Only corporate identities are granted IAM roles |
| `gcp.iam.no_project_level_sa_impersonation` | HIGH | CIS GCP v5.0.0 1.7 | Service account impersonation roles are not granted at project level |
| `gcp.iam.no_user_managed_sa_keys` | HIGH | CIS GCP v5.0.0 1.5 | Service accounts have no user-managed keys |
| `gcp.iam.sa_key_rotation` | MEDIUM | CIS GCP v5.0.0 1.8 | User-managed service account keys are rotated every 90 days |
| `gcp.iam.sa_no_admin_roles` | HIGH | CIS GCP v5.0.0 1.6 | Service accounts have no admin privileges |
| `gcp.iam.sa_separation_of_duties` | MEDIUM | CIS GCP v5.0.0 1.9 | Separation of duties for service account administration |
| `gcp.kms.key_rotation` | MEDIUM | CIS GCP v5.0.0 1.11 | Cloud KMS symmetric keys rotate at least every 90 days |
| `gcp.kms.no_public_keys` | HIGH | CIS GCP v5.0.0 1.10 | Cloud KMS keys are not publicly accessible |
| `gcp.kms.separation_of_duties` | MEDIUM | CIS GCP v5.0.0 1.12 | Separation of duties for Cloud KMS |
| `gcp.logging.asset_inventory_enabled` | LOW | CIS GCP v5.0.0 2.14 | Cloud Asset Inventory is enabled |
| `gcp.logging.audit_logs_all_services` | MEDIUM | CIS GCP v5.0.0 2.1 | Data Access audit logs are enabled for all services |
| `gcp.logging.sink_all_logs` | HIGH | CIS GCP v5.0.0 2.3 | A log sink exports all log entries |
| `gcp.logging.sink_retention_locked` | MEDIUM | CIS GCP v5.0.0 2.4 | Log sink destinations have locked retention |
| `gcp.monitoring.alert_audit_config_changes` | MEDIUM | CIS GCP v5.0.0 2.6 | A log metric filter and alert exist for audit configuration changes |
| `gcp.monitoring.alert_bucket_iam_changes` | LOW | CIS GCP v5.0.0 2.11 | A log metric filter and alert exist for Cloud Storage IAM permission changes |
| `gcp.monitoring.alert_custom_role_changes` | LOW | CIS GCP v5.0.0 2.7 | A log metric filter and alert exist for custom role changes |
| `gcp.monitoring.alert_firewall_changes` | LOW | CIS GCP v5.0.0 2.8 | A log metric filter and alert exist for VPC firewall rule changes |
| `gcp.monitoring.alert_network_changes` | LOW | CIS GCP v5.0.0 2.10 | A log metric filter and alert exist for VPC network changes |
| `gcp.monitoring.alert_project_ownership_changes` | MEDIUM | CIS GCP v5.0.0 2.5 | A log metric filter and alert exist for project ownership assignments and changes |
| `gcp.monitoring.alert_route_changes` | LOW | CIS GCP v5.0.0 2.9 | A log metric filter and alert exist for VPC route changes |
| `gcp.monitoring.alert_sql_config_changes` | LOW | CIS GCP v5.0.0 2.12 | A log metric filter and alert exist for SQL instance configuration changes |
| `gcp.network.dns_logging` | LOW | CIS GCP v5.0.0 2.13 | Cloud DNS logging is enabled for all VPC networks |
| `gcp.network.lb_logging_enabled` | LOW | CIS GCP v5.0.0 2.17 | Logging is enabled for HTTP(S) load balancers |
| `gcp.network.no_default_network` | MEDIUM | CIS GCP v5.0.0 3.1 | The default network does not exist |
| `gcp.network.no_legacy_networks` | MEDIUM | CIS GCP v5.0.0 3.2 | Legacy networks do not exist |
| `gcp.network.no_rdp_from_internet` | HIGH | CIS GCP v5.0.0 3.7 | RDP is not allowed from the internet |
| `gcp.network.no_ssh_from_internet` | HIGH | CIS GCP v5.0.0 3.6 | SSH is not allowed from the internet |
| `gcp.network.ssl_policy_strong` | MEDIUM | CIS GCP v5.0.0 3.11 | HTTPS and SSL proxy load balancers do not use weak cipher suites |
| `gcp.network.subnet_flow_logs` | MEDIUM | CIS GCP v5.0.0 3.10 | VPC flow logs are enabled on every subnet |
| `gcp.org.essential_contacts` | MEDIUM | CIS GCP v5.0.0 1.17 | Essential contacts are configured for the organisation |
| `gcp.orgpolicy.baseline` | MEDIUM | Google Cloud security foundations blueprint Organization policy constraints | Baseline organisation policy constraints are enforced |
| `gcp.sql.automated_backups` | MEDIUM | CIS GCP v5.0.0 6.8 | Cloud SQL instances have automated backups enabled |
| `gcp.sql.deletion_protection` | LOW | CIS GCP v5.0.0 6.9 | Cloud SQL instances have deletion protection enabled |
| `gcp.sql.mysql_local_infile_off` | MEDIUM | CIS GCP v5.0.0 6.1.3 | Cloud SQL MySQL database flag 'local_infile' is off |
| `gcp.sql.mysql_skip_show_database` | LOW | CIS GCP v5.0.0 6.1.2 | Cloud SQL MySQL database flag 'skip_show_database' is on |
| `gcp.sql.no_public_authorized_networks` | HIGH | CIS GCP v5.0.0 6.5 | Cloud SQL instances do not allow connections from the whole internet |
| `gcp.sql.no_public_ip` | MEDIUM | CIS GCP v5.0.0 6.7 | Cloud SQL instances do not have public IP addresses |
| `gcp.sql.postgres_log_connections` | LOW | CIS GCP v5.0.0 6.2.2 | Cloud SQL PostgreSQL database flag 'log_connections' is on |
| `gcp.sql.postgres_log_disconnections` | LOW | CIS GCP v5.0.0 6.2.3 | Cloud SQL PostgreSQL database flag 'log_disconnections' is on |
| `gcp.sql.postgres_log_error_verbosity` | LOW | CIS GCP v5.0.0 6.2.1 | Cloud SQL PostgreSQL database flag 'log_error_verbosity' is default or terse |
| `gcp.sql.postgres_log_min_duration_statement` | LOW | CIS GCP v5.0.0 6.2.7 | Cloud SQL PostgreSQL database flag 'log_min_duration_statement' is -1 |
| `gcp.sql.postgres_log_min_error_statement` | LOW | CIS GCP v5.0.0 6.2.6 | Cloud SQL PostgreSQL database flag 'log_min_error_statement' is error or stricter |
| `gcp.sql.postgres_log_min_messages` | LOW | CIS GCP v5.0.0 6.2.5 | Cloud SQL PostgreSQL database flag 'log_min_messages' is warning or stricter |
| `gcp.sql.postgres_log_statement` | LOW | CIS GCP v5.0.0 6.2.4 | Cloud SQL PostgreSQL database flag 'log_statement' is ddl |
| `gcp.sql.postgres_pgaudit` | LOW | CIS GCP v5.0.0 6.2.8 | Cloud SQL PostgreSQL database flag 'cloudsql.enable_pgaudit' is on |
| `gcp.sql.sqlserver_contained_db_auth_off` | LOW | CIS GCP v5.0.0 6.3.7 | Cloud SQL SQL Server database flag 'contained database authentication' is off |
| `gcp.sql.sqlserver_cross_db_ownership_chaining_off` | LOW | CIS GCP v5.0.0 6.3.2 | Cloud SQL SQL Server database flag 'cross db ownership chaining' is off |
| `gcp.sql.sqlserver_external_scripts_off` | LOW | CIS GCP v5.0.0 6.3.1 | Cloud SQL SQL Server database flag 'external scripts enabled' is off |
| `gcp.sql.sqlserver_remote_access_off` | LOW | CIS GCP v5.0.0 6.3.5 | Cloud SQL SQL Server database flag 'remote access' is off |
| `gcp.sql.sqlserver_trace_flag_3625` | LOW | CIS GCP v5.0.0 6.3.6 | Cloud SQL SQL Server database flag '3625' is on |
| `gcp.sql.sqlserver_user_connections` | LOW | CIS GCP v5.0.0 6.3.3 | Cloud SQL SQL Server database flag 'user connections' is 0 |
| `gcp.sql.sqlserver_user_options` | LOW | CIS GCP v5.0.0 6.3.4 | Cloud SQL SQL Server database flag 'user options' is not configured |
| `gcp.sql.ssl_required` | MEDIUM | CIS GCP v5.0.0 6.4 | Cloud SQL instances require SSL for incoming connections |
| `gcp.storage.no_public_buckets` | HIGH | CIS GCP v5.0.0 5.1 | Cloud Storage buckets are not publicly accessible |
| `gcp.storage.uniform_bucket_level_access` | MEDIUM | CIS GCP v5.0.0 5.2 | Cloud Storage buckets have uniform bucket-level access enabled |

## Google Kubernetes Engine (`provider = gke`)

Run with `heimdall scan gke --engine native`. These native checks read cluster and node-pool
configuration through Google Cloud APIs only. They do **not** connect to the
Kubernetes API or assess RBAC, pods, workloads, image contents, namespace
policies, Kubernetes Secrets, Services or Ingresses. The default Prowler engine adds an
in-cluster scan (see above) for part of that surface; see the
[GKE manual checklist](manual-checks/gcp-workloads-gke.md) for what remains manual.

**Automated checks: 24**

| Check ID | Severity | References | Title |
|----------|----------|------------|-------|
| `gke.auth.client_certificates_disabled` | HIGH | CIS GKE v1.6.0 2.1.1 | Legacy client certificate issuance is disabled |
| `gke.auth.legacy_abac_disabled` | HIGH | Google GKE hardening guide Legacy ABAC | Legacy ABAC is disabled |
| `gke.cluster.release_channel_enabled` | MEDIUM | CIS GKE v1.6.0 5.5.4 | Cluster is enrolled in a release channel |
| `gke.identity.metadata_server_enabled` | HIGH | CIS GKE v1.6.0 5.4.1 | GKE metadata server is enabled |
| `gke.identity.no_default_node_service_account` | HIGH | CIS GKE v1.6.0 5.2.1 | Node pools use dedicated service accounts |
| `gke.identity.workload_identity_enabled` | HIGH | CIS GKE v1.6.0 5.2.2 | Workload Identity Federation for GKE is enabled |
| `gke.network.authorized_networks_enabled` | HIGH | CIS GKE v1.6.0 5.6.3 | Control-plane authorized networks are enabled |
| `gke.network.flow_logs_and_intranode_visibility` | MEDIUM | CIS GKE v1.6.0 5.6.1 | VPC Flow Logs and intranode visibility are enabled |
| `gke.network.network_policy_enabled` | MEDIUM | CIS GKE v1.6.0 4.3.1 | Network Policy enforcement is enabled |
| `gke.network.private_endpoint_enabled` | HIGH | CIS GKE v1.6.0 5.6.4 | Private control-plane endpoint is enabled |
| `gke.network.private_nodes_enabled` | HIGH | CIS GKE v1.6.0 5.6.5 | Private nodes are enabled |
| `gke.network.vpc_native` | MEDIUM | CIS GKE v1.6.0 5.6.2 | VPC-native networking is enabled |
| `gke.nodes.auto_repair_enabled` | MEDIUM | CIS GKE v1.6.0 5.5.2 | Node auto-repair is enabled |
| `gke.nodes.auto_upgrade_enabled` | MEDIUM | CIS GKE v1.6.0 5.5.3 | Node auto-upgrade is enabled |
| `gke.nodes.cos_containerd` | MEDIUM | CIS GKE v1.6.0 5.5.1 | Node pools use COS_CONTAINERD |
| `gke.nodes.insecure_kubelet_readonly_port_disabled` | HIGH | CIS GKE v1.6.0 3.2.4 | Insecure kubelet read-only port is disabled |
| `gke.nodes.integrity_monitoring_enabled` | MEDIUM | CIS GKE v1.6.0 5.5.6 | Shielded node integrity monitoring is enabled |
| `gke.nodes.secure_boot_enabled` | MEDIUM | CIS GKE v1.6.0 5.5.7 | Shielded node Secure Boot is enabled |
| `gke.nodes.shielded_nodes_enabled` | MEDIUM | CIS GKE v1.6.0 5.5.5 | Shielded GKE Nodes are enabled |
| `gke.observability.logging_monitoring_enabled` | MEDIUM | CIS GKE v1.6.0 5.7.1 | Cloud Logging and Monitoring are enabled |
| `gke.registry.vulnerability_scanning_enabled` | HIGH | CIS GKE v1.6.0 5.1.1 | Container image vulnerability scanning is enabled |
| `gke.secrets.application_layer_encryption` | HIGH | CIS GKE v1.6.0 5.3.1 | Kubernetes Secrets use application-layer encryption |
| `gke.security.posture_enabled` | MEDIUM | Google GKE security posture mode | GKE security posture scanning is enabled |
| `gke.supply_chain.binary_authorization_enabled` | HIGH | Google GKE hardening guide Binary Authorization | Binary Authorization is enabled |

## GitHub (`provider = github`)

Run with `heimdall scan github`. These checks read organisation and
repository configuration through the GitHub REST API only. They do not clone
repositories, read secret values or execute workflows. Workflow files are
optionally passed to locally installed `zizmor` and `actionlint` analyzers;
their findings are reported separately below. zizmor findings carry zizmor's
own severity (the table shows the default for unknown values) and are `WARN`
when zizmor's confidence is low.

**Automated checks: 32**

| Check ID | Severity | References | Title |
|----------|----------|------------|-------|
| `github.org.actions_allowed_actions_restricted` | HIGH | CIS SSC v1.0 3.2.1; GitHub Actions hardening security | Organisation Actions policy is restricted |
| `github.org.actions_cannot_approve_prs` | HIGH | CIS SSC v1.0 1.1.3; GitHub Actions hardening security | Actions cannot approve pull requests |
| `github.org.actions_default_token_read_only` | HIGH | CIS SSC v1.0 2.3.5; OpenSSF Scorecard v5 Token-Permissions | Organisation default Actions token is read-only |
| `github.org.actions_sha_pinning_required` | MEDIUM | CIS SSC v1.0 2.4.2; CIS SSC v1.0 3.1.7 | Organisation requires Actions to be pinned by SHA |
| `github.org.base_permission_restricted` | HIGH | CIS SSC v1.0 1.3.8 | Organisation base repository permission is restricted |
| `github.org.owner_count` | MEDIUM | CIS SSC v1.0 1.3.3 | Organisation owner count is reviewed |
| `github.org.repo_creation_restricted` | LOW | CIS SSC v1.0 1.2.2 | Members cannot create public repositories |
| `github.org.team_creation_restricted` | LOW | CIS SSC v1.0 1.3.2 | Members cannot create teams |
| `github.org.two_factor_required` | CRITICAL | CIS SSC v1.0 1.3.5 | Organisation requires two-factor authentication |
| `github.repo.actions_default_token_read_only` | HIGH | CIS SSC v1.0 2.3.5; OpenSSF Scorecard v5 Token-Permissions | Repository default Actions token is read-only |
| `github.repo.branch_admins_not_exempt` | HIGH | CIS SSC v1.0 1.1.14 | Administrators cannot bypass branch protection |
| `github.repo.branch_deletion_denied` | MEDIUM | CIS SSC v1.0 1.1.17 | Branch deletion is denied |
| `github.repo.branch_up_to_date_required` | LOW | CIS SSC v1.0 1.1.10 | Branches must be up to date before merging |
| `github.repo.code_scanning_enabled` | MEDIUM | CIS SSC v1.0 1.5.4 | Code scanning is enabled |
| `github.repo.codeowners_present` | MEDIUM | CIS SSC v1.0 1.1.6 | CODEOWNERS is present |
| `github.repo.conversation_resolution_required` | LOW | CIS SSC v1.0 1.1.11 | Conversations must be resolved |
| `github.repo.default_branch_protected` | HIGH | CIS SSC v1.0 1.1.16; OpenSSF Scorecard v5 Branch-Protection | Default branch is protected |
| `github.repo.dependabot_alerts_enabled` | HIGH | CIS SSC v1.0 1.5.5; CIS SSC v1.0 3.2.2; OpenSSF Scorecard v5 Vulnerabilities | Dependabot vulnerability alerts are enabled |
| `github.repo.dependency_updates_configured` | LOW | CIS SSC v1.0 3.2.2; OpenSSF Scorecard v5 Dependency-Update-Tool | Dependency update automation is configured |
| `github.repo.force_push_denied` | HIGH | CIS SSC v1.0 1.1.16 | Force pushes are denied |
| `github.repo.inactive_not_archived` | LOW | CIS SSC v1.0 1.2.7 | Repository activity and archival state are reviewable |
| `github.repo.linear_history_required` | LOW | CIS SSC v1.0 1.1.13 | Linear history is required |
| `github.repo.pr_approvals_required` | HIGH | CIS SSC v1.0 1.1.3; OpenSSF Scorecard v5 Code-Review | Pull requests require two approvals |
| `github.repo.push_protection_enabled` | HIGH | CIS SSC v1.0 1.5.1; GitHub Actions hardening security | Secret scanning push protection is enabled |
| `github.repo.secret_scanning_enabled` | HIGH | CIS SSC v1.0 1.5.1 | Secret scanning is enabled |
| `github.repo.security_policy_present` | LOW | CIS SSC v1.0 1.2.1; OpenSSF Scorecard v5 Security-Policy | Security policy is present |
| `github.repo.signed_commits_required` | LOW | CIS SSC v1.0 1.1.12 | Signed commits are required |
| `github.repo.stale_reviews_dismissed` | MEDIUM | CIS SSC v1.0 1.1.4 | Stale reviews are dismissed |
| `github.repo.status_checks_required` | MEDIUM | CIS SSC v1.0 1.1.9 | Required status checks are configured |
| `github.repo.visibility_reviewed` | MEDIUM | CIS SSC v1.0 1.2.6 | Repository visibility is explicit |
| `github.actions.actionlint` | MEDIUM | GitHub Actions hardening security | Workflow passes actionlint validation |
| `github.actions.zizmor` | HIGH | GitHub Actions hardening security | Workflow passes zizmor security analysis |

### Manual CIS GCP controls

These CIS GCP v5.0.0 recommendations need human judgement or access that the APIs don't give, so they are covered by the [GCP foundation checklist](manual-checks/gcp-foundation.md). Together with the table above, every v5.0.0 recommendation is covered. `tests/docs/test_controls_doc.py` checks this.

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
