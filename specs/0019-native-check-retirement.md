# 0019 - Retire overlapping native checks

- **Status**: Implemented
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

### Additional GitHub batch

The following Prowler 5.44.0 checks assess the same settings or concern:

| Native ID | Prowler check ID |
|---|---|
| `github.org.repo_creation_restricted` | `organization_repository_creation_limited` |
| `github.repo.branch_admins_not_exempt` | `repository_default_branch_protection_applies_to_admins` |
| `github.repo.branch_deletion_denied` | `repository_default_branch_deletion_disabled` |
| `github.repo.codeowners_present` | `repository_has_codeowners_file` |
| `github.repo.conversation_resolution_required` | `repository_default_branch_requires_conversation_resolution` |
| `github.repo.default_branch_protected` | `repository_default_branch_protection_enabled` |
| `github.repo.dependabot_alerts_enabled` | `repository_dependency_scanning_enabled` |
| `github.repo.force_push_denied` | `repository_default_branch_disallows_force_push` |
| `github.repo.inactive_not_archived` | `repository_inactive_not_archived` |
| `github.repo.linear_history_required` | `repository_default_branch_requires_linear_history` |
| `github.repo.pr_approvals_required` | `repository_default_branch_requires_multiple_approvals` |
| `github.repo.secret_scanning_enabled` | `repository_secret_scanning_enabled` |
| `github.repo.security_policy_present` | `repository_public_has_securitymd_file` |
| `github.repo.signed_commits_required` | `repository_default_branch_requires_signed_commits` |
| `github.repo.stale_reviews_dismissed` | `repository_default_branch_dismisses_stale_reviews` |
| `github.repo.status_checks_required` | `repository_default_branch_status_checks_required` |

Prowler may omit unavailable values. It includes repository and parent branch
rulesets and evaluates active rulesets; its ruleset and bypass interpretation
differs from the native effective-rules API. Its approval threshold is two.
Its repository-creation check also fails for private/internal repository
creation, even when public creation is disabled. The inactivity check assesses
age rather than merely the availability of archival state. CODEOWNERS and
security-policy discovery use different paths, and Prowler excludes archived
repositories from its CODEOWNERS check.

### API-key and GKE batch

| Native ID | External check ID |
|---|---|
| `gcp.apikeys.no_api_keys` | `prowler.gcp.apikeys_key_exists` |
| `gcp.apikeys.api_restrictions` | `prowler.gcp.apikeys_api_restrictions_configured` |
| `gcp.apikeys.rotation` | `prowler.gcp.apikeys_key_rotated_in_90_days` |
| `gke.identity.no_default_node_service_account` | `prowler.gcp.gke_cluster_no_default_service_account` |
| `gke.nodes.insecure_kubelet_readonly_port_disabled` | `prowler.kubernetes.kubelet_disable_read_only_port` |

Prowler 5.44.0 aggregates key existence by project, only checks whether the
restrictions object is empty (so application-only restrictions can yield a
false PASS), and rounds key age down to whole days. The native rotation check
warned about missing creation times and emitted a project PASS for no keys.
Prowler's GKE service-account check examines only the first node pool and
matches only the literal `default`, so it can produce false PASS results. Its
kubelet check requires in-cluster access and an observable kubelet ConfigMap;
it does not read the GKE node-pool configuration.

### Cloud SQL batch

The following are Prowler 5.44.0 GCP check IDs:

| Native ID | Prowler check ID |
|---|---|
| `gcp.sql.mysql_skip_show_database` | `cloudsql_instance_mysql_skip_show_database_flag` |
| `gcp.sql.mysql_local_infile_off` | `cloudsql_instance_mysql_local_infile_flag` |
| `gcp.sql.postgres_log_error_verbosity` | `cloudsql_instance_postgres_log_error_verbosity_flag` |
| `gcp.sql.postgres_log_connections` | `cloudsql_instance_postgres_log_connections_flag` |
| `gcp.sql.postgres_log_disconnections` | `cloudsql_instance_postgres_log_disconnections_flag` |
| `gcp.sql.postgres_log_statement` | `cloudsql_instance_postgres_log_statement_flag` |
| `gcp.sql.postgres_log_min_messages` | `cloudsql_instance_postgres_log_min_messages_flag` |
| `gcp.sql.postgres_log_min_error_statement` | `cloudsql_instance_postgres_log_min_error_statement_flag` |
| `gcp.sql.postgres_log_min_duration_statement` | `cloudsql_instance_postgres_log_min_duration_statement_flag` |
| `gcp.sql.postgres_pgaudit` | `cloudsql_instance_postgres_enable_pgaudit_flag` |
| `gcp.sql.sqlserver_external_scripts_off` | `cloudsql_instance_sqlserver_external_scripts_enabled_flag` |
| `gcp.sql.sqlserver_cross_db_ownership_chaining_off` | `cloudsql_instance_sqlserver_cross_db_ownership_chaining_flag` |
| `gcp.sql.sqlserver_user_connections` | `cloudsql_instance_sqlserver_user_connections_flag` |
| `gcp.sql.sqlserver_user_options` | `cloudsql_instance_sqlserver_user_options_flag` |
| `gcp.sql.sqlserver_remote_access_off` | `cloudsql_instance_sqlserver_remote_access_flag` |
| `gcp.sql.sqlserver_trace_flag_3625` | `cloudsql_instance_sqlserver_trace_flag` |
| `gcp.sql.sqlserver_contained_db_auth_off` | `cloudsql_instance_sqlserver_contained_database_authentication_flag` |
| `gcp.sql.ssl_required` | `cloudsql_instance_ssl_connections` |
| `gcp.sql.no_public_authorized_networks` | `cloudsql_instance_public_access` |
| `gcp.sql.no_public_ip` | `cloudsql_instance_public_ip` |
| `gcp.sql.automated_backups` | `cloudsql_instance_automated_backups` |

Prowler's flag defaults and accepted values differ from native, including
`log_min_messages` and `log_statement`. Its authorized-network check covers
IPv4 `0.0.0.0/0`, not IPv6 `::/0`. Prowler's backup check does not exclude
read replicas, and its SSL and public-IP interpretations differ. Prowler's CIS
5.0 catalog maps control 6.7 to its authorized-networks check rather than its
public-IP check, so the latter does not carry the expected 6.7 reference.

### BigQuery and Dataproc batch

| Native ID | Prowler 5.44.0 GCP check ID |
|---|---|
| `gcp.bigquery.no_public_datasets` | `bigquery_dataset_public_access` |
| `gcp.bigquery.table_cmek` | `bigquery_table_cmk_encryption` |
| `gcp.bigquery.dataset_default_cmek` | `bigquery_dataset_cmk_encryption` |
| `gcp.dataproc.cmek` | `dataproc_encrypted_with_cmks_disabled` |

Prowler's BigQuery collector searches stringified access entries and treats any
encryption configuration as CMEK; it does not exclude views and external
tables. Collection errors can result in missing findings rather than the
native per-resource errors. Unlike the native table check, individual Prowler
rules cannot be selected or excluded using Heimdall's check selector.

### Cloud Storage batch

| Native ID | Prowler 5.44.0 GCP check ID |
|---|---|
| `gcp.storage.no_public_buckets` | `cloudstorage_bucket_public_access` |
| `gcp.storage.uniform_bucket_level_access` | `cloudstorage_bucket_uniform_bucket_level_access` |

Prowler searches stringified IAM bindings for public members. Its collector
requires IAM policy access even for the uniform-access check, and an error
or missing field can prevent findings for subsequent buckets in the project.
The native checks reported per-resource errors and a PASS for empty projects.

### Compute and DNSSEC batch

The following counterparts are Prowler 5.44.0 GCP checks:

| Native ID | Prowler check ID |
|---|---|
| `gcp.compute.no_default_sa` | `compute_instance_default_service_account_in_use` |
| `gcp.compute.no_default_sa_full_access` | `compute_instance_default_service_account_in_use_with_full_api_access` |
| `gcp.compute.block_project_ssh_keys` | `compute_instance_block_project_wide_ssh_keys_disabled` |
| `gcp.compute.os_login_enabled` | `compute_project_os_login_enabled` |
| `gcp.compute.serial_port_disabled` | `compute_instance_serial_ports_in_use` |
| `gcp.compute.no_ip_forwarding` | `compute_instance_ip_forwarding_is_enabled` |
| `gcp.compute.shielded_vm` | `compute_instance_shielded_vm_enabled` |
| `gcp.compute.no_public_ip` | `compute_instance_public_ip` |
| `gcp.compute.confidential_computing` | `compute_instance_confidential_computing_enabled` |
| `gcp.dns.dnssec_enabled` | `dns_dnssec_disabled` |
| `gcp.dns.dnssec_no_rsasha1` | `dns_rsasha1_in_use_to_key_sign_in_dnssec`, `dns_rsasha1_in_use_to_zone_sign_in_dnssec` |

Prowler's OS Login check does not evaluate instance overrides, and its serial
port check ignores inherited project metadata. Its public-IP collector requires
`natIP`, whereas the native check treated any access configuration as public.
Prowler checks confidential computing on all instances rather than only N2D;
its GKE exclusions are inconsistent and use an instance-name prefix instead
of the node label. It checks all DNS zones, including private zones and zones
without DNSSEC, and compares algorithms case-sensitively. Collector errors may
omit results; empty projects do not get native-style PASS findings.

### Log metric alerts batch

The following counterparts are Prowler 5.44.0 GCP checks:

| Native ID | Prowler check ID |
|---|---|
| `gcp.monitoring.alert_project_ownership_changes` | `logging_log_metric_filter_and_alert_for_project_ownership_changes_enabled` |
| `gcp.monitoring.alert_audit_config_changes` | `logging_log_metric_filter_and_alert_for_audit_configuration_changes_enabled` |
| `gcp.monitoring.alert_custom_role_changes` | `logging_log_metric_filter_and_alert_for_custom_role_changes_enabled` |
| `gcp.monitoring.alert_firewall_changes` | `logging_log_metric_filter_and_alert_for_vpc_firewall_rule_changes_enabled` |
| `gcp.monitoring.alert_route_changes` | `logging_log_metric_filter_and_alert_for_vpc_network_route_changes_enabled` |
| `gcp.monitoring.alert_network_changes` | `logging_log_metric_filter_and_alert_for_vpc_network_changes_enabled` |
| `gcp.monitoring.alert_bucket_iam_changes` | `logging_log_metric_filter_and_alert_for_bucket_permission_changes_enabled` |
| `gcp.monitoring.alert_sql_config_changes` | `logging_log_metric_filter_and_alert_for_sql_instance_configuration_changes_enabled` |

Prowler matches exact filter strings and implements its own aggregated-sink
handling; unlike native checks it does not support a separately supplied central
monitoring project, disabled checks, all native alert condition types or
notification-channel warnings. The now-inapplicable `--monitoring-project`
option is removed from both scan commands and rejected if supplied.

### Network batch

| Native ID | Prowler 5.44.0 GCP check ID |
|---|---|
| `gcp.network.dns_logging` | `compute_network_dns_logging_enabled` |
| `gcp.network.no_default_network` | `compute_network_default_in_use` |
| `gcp.network.no_legacy_networks` | `compute_network_not_legacy` |
| `gcp.network.no_ssh_from_internet` | `compute_firewall_ssh_access_from_the_internet_allowed` |
| `gcp.network.no_rdp_from_internet` | `compute_firewall_rdp_access_from_the_internet_allowed` |
| `gcp.network.subnet_flow_logs` | `compute_subnet_flow_logs_enabled` |
| `gcp.network.lb_logging_enabled` | `compute_loadbalancer_logging_enabled` |

In the initial Prowler 5.44.0 comparison, DNS policies matched networks by name
alone, and firewall checks did not recognize IPv6 `::/0` or protocol `6` or
inspect the disabled flag. The CIS 2.13 catalog entry had no check mapping.
Its flow-log check did not evaluate sampling or metadata fidelity, and its
load-balancer check inspected default backends of URL maps rather than every
HTTP backend service. Network collection errors could omit results or result
in a false PASS for default-network absence.

### Identity, KMS and logging batch

| Native ID | Prowler 5.44.0 GCP check ID |
|---|---|
| `gcp.iam.no_user_managed_sa_keys` | `iam_sa_no_user_managed_keys` |
| `gcp.iam.sa_no_admin_roles` | `iam_sa_no_administrative_privileges` |
| `gcp.iam.no_project_level_sa_impersonation` | `iam_no_service_roles_at_project_level` |
| `gcp.iam.sa_key_rotation` | `iam_sa_user_managed_key_rotate_90_days` |
| `gcp.iam.sa_separation_of_duties` | `iam_role_sa_enforce_separation_of_duties` |
| `gcp.kms.no_public_keys` | `kms_key_not_publicly_accessible` |
| `gcp.kms.key_rotation` | `kms_key_rotation_max_90_days` |
| `gcp.kms.separation_of_duties` | `iam_role_kms_enforce_separation_of_duties` |
| `gcp.logging.audit_logs_all_services` | `iam_audit_logs_enabled` |
| `gcp.logging.sink_all_logs` | `logging_sink_created` |
| `gcp.logging.sink_retention_locked` | `cloudstorage_bucket_log_retention_policy_lock` |
| `gcp.logging.asset_inventory_enabled` | `iam_cloud_asset_inventory_enabled` |
| `gcp.org.essential_contacts` | `iam_organization_essential_contacts_configured` |

Prowler's service-account duties check fails on either role, even without a
conflict; its KMS duties result depends on binding order. A KMS IAM-read error
can result in a false public-access PASS. Rotation checks round durations and
Prowler evaluates additional key types. Its audit check passes for any
project audit configuration without checking required types, exemptions, or
inherited configuration. Sink retention covers Cloud Storage destinations
but not Cloud Logging buckets; Prowler's sink detection and aggregation
differ. The contact check only requires any contact, not all categories.
The Prowler CIS catalog maps 1.9 and 2.3 to unrelated checks rather than these
service-account duties and sink checks.

### GKE scanning and nodes

| Native ID | Prowler 5.44.0 GCP check ID |
|---|---|
| `gke.registry.vulnerability_scanning_enabled` | `gcr_container_scanning_enabled` |
| `gke.network.private_nodes_enabled` | `compute_instance_public_ip` |
| `gke.nodes.integrity_monitoring_enabled` | `compute_instance_shielded_vm_enabled` |
| `gke.nodes.shielded_nodes_enabled` | `compute_instance_shielded_vm_enabled` |

For container scanning, both tools assess `containerscanning.googleapis.com`,
but Prowler reports per project rather than per cluster. The replacement runs
in `prowler.gcp.scan`, not the
GKE-only Prowler scan; users must include the GCP provider. Prowler may report
FAIL after service collection errors where the native check reported ERROR.
The Compute checks examine existing VM instances rather than the GKE cluster
or node-pool configuration, including VMs unrelated to GKE. They do not prove
the cluster's Shielded Nodes setting is enabled or future nodes will be private
or have integrity monitoring, and may omit nodes when VM collection fails.
Public-IP detection requires `natIP`; the Shielded VM check requires both
vTPM and integrity monitoring. These checks likewise require the GCP provider.

### GitHub Actions pinning

| Native ID | External rule |
|---|---|
| `github.org.actions_sha_pinning_required` | zizmor 1.33.1 `unpinned-uses` via `github.actions.zizmor` |

The native check assessed organization-wide policy enforcement; zizmor checks
references in retrieved default-branch workflow files and cannot prove that
the organization requires pinning. Repositories outside the scan, local
composite action definitions, and future workflows are not covered by this
integration. No workflows or missing workflow access can prevent this
assessment. Native-only scans no longer assess the setting.

### Checks retained by this retirement

For the following checks, no counterpart was verified for their live setting
in the integrated Prowler 5.44.0, zizmor 1.33.1 or Trivy 0.77.0 scans.
Independent changes may retire checks for other reasons.
Trivy scans repository content or Kubernetes workload manifests, not live GCP
organization, project or cluster configuration.

| Native checks | Assessment |
|---|---|
| `gcp.apikeys.application_restrictions` | Prowler checks the restrictions object/API targets, not whether application restrictions exist or are specific. |
| `gcp.iam.no_consumer_accounts` | No Prowler check verifies IAM member domains against allowed domains. |
| `gcp.network.ssl_policy_strong` | No integrated live check evaluates the SSL policy attached to Google Cloud proxies. |
| `gcp.orgpolicy.baseline` | Resource checks do not verify the effective organization policy constraints. |
| `gcp.sql.deletion_protection` | Prowler's deletion-protection check is for Compute VMs, not Cloud SQL. |
| `gke.auth.client_certificates_disabled`, `gke.auth.legacy_abac_disabled` | Kubernetes API-server checks do not verify GKE certificate issuance or whether ABAC is disabled. |
| `gke.cluster.release_channel_enabled`, `gke.nodes.auto_upgrade_enabled` | No check verifies GKE release channel enrollment or node upgrades. |
| `gke.identity.workload_identity_enabled`, `gke.identity.metadata_server_enabled` | Prowler's workload-identity provider check assesses external issuer conditions, not GKE workload pools or metadata mode. |
| `gke.network.authorized_networks_enabled`, `gke.network.private_endpoint_enabled`, `gke.network.vpc_native` | No integrated live check verifies these GKE control-plane or VPC settings. |
| `gke.network.network_policy_enabled` | Workload-manifest checks do not verify cluster enforcement. |
| `gke.network.flow_logs_and_intranode_visibility` | Prowler checks subnet flow logs, but not GKE intranode visibility. |
| `gke.nodes.auto_repair_enabled` | Prowler checks Compute managed-instance-group health-check policies, not GKE node auto-repair. |
| `gke.nodes.cos_containerd`, `gke.nodes.secure_boot_enabled` | The Compute Shielded VM check assesses vTPM and integrity monitoring, not GKE image type or Secure Boot. |
| `gke.observability.logging_monitoring_enabled`, `gke.security.posture_enabled` | No integrated live check verifies GKE system-component exports or posture mode. |
| `gke.secrets.application_layer_encryption` | Prowler checks an API-server pod command flag, not GKE's KMS configuration; managed control-plane pods may not be visible. |
| `gke.supply_chain.binary_authorization_enabled` | Image scanning does not verify GKE admission enforcement. |
| `github.org.actions_allowed_actions_restricted` | Workflow scanning does not verify the organization's allowlist policy. |
| `github.org.owner_count`, `github.org.team_creation_restricted` | No Prowler GitHub check verifies these organization settings. |
| `github.repo.branch_up_to_date_required` | Prowler checks whether status checks are required, not the strict up-to-date setting. |
| `github.repo.dependency_updates_configured` | Dependency vulnerability scanning does not verify update automation. |
| `github.repo.code_scanning_enabled` | Content scanning does not verify GitHub's code-scanning configuration. This check was subsequently retired by [spec 0020](0020-repository-security-gate.md) without a replacement. |
| `github.repo.push_protection_enabled` | Prowler checks secret scanning, not push protection. |
| `github.repo.visibility_reviewed` | No Prowler check verifies the visibility field as this check does. |

### Follow-up triage against pinned Prowler 5.55.0

The mappings above record the initial comparison against Prowler 5.44.0. The
following high-priority cases were rechecked against the current 5.55.0 pin in
`pyproject.toml` and `uv.lock` by inspecting the shipped checks. This targeted
revalidation does not refresh every mapping in this spec.

| Gap | Prowler 5.55.0 behavior | Decision |
|---|---|---|
| Firewall rule protocol | SSH/RDP checks now recognize `::/0` and ignore disabled rules, but only match `IPProtocol` values `all` and `tcp`; numeric protocol `6` is not matched. | Add a targeted native read-only check for protocol `6`, with regression coverage for IPv6 and disabled rules. An upstream fix may replace it only after the fixed version is pinned and verified. |
| Cloud SQL authorized networks | `cloudsql_instance_public_access` detects `0.0.0.0/0`, but not `::/0`. | Add targeted native coverage for IPv6-wide authorized networks. |
| GKE node-pool settings | The default-service-account check stops after the first node pool and only matches the literal `default`, not Compute Engine default service-account email addresses. The mapped private-node and Shielded VM checks inspect existing Compute instances, not GKE cluster/node-pool configuration or future nodes. | Add native GKE API checks for cluster-level private-node configuration and `shieldedNodes.enabled`, plus every node pool's service account and integrity-monitoring configuration. Service-account checks must cover omitted/default values and Compute Engine default service-account email addresses. Retain Prowler results as supplementary evidence. |
| Audit logging | `iam_audit_logs_enabled` passes when any project `auditConfigs` exist; it does not validate required log types, exemptions, or inherited policy. | Add a native check for required audit configuration. If effective/inherited policy cannot be established, report an explicit unavailable result or require manual review, never PASS. |
| DNS logging identity | `compute_network_dns_logging_enabled` matches a DNS policy to a network by name, so same-named networks in different projects can produce a false PASS. | Correct the association using full project/network identity, preferably in a targeted native check; upstream behavior is acceptable only after version-pinned regression verification. |
| Collection errors and unavailable settings | Prowler collectors can log API failures and omit records; for example, a KMS IAM-policy read failure leaves the key's members empty and the public-access check passes. The GitHub MFA check also emits no finding when its setting is unavailable. Prowler's OCSF output has no structured per-resource collection status. | Heimdall emits an invocation-scoped `ERROR` for successful Prowler runs with error-level diagnostics, retaining parsed records but withholding raw diagnostic text. In combined assessments the provider run is errored, though affected checks/resources are not identified. For explicit GitHub organization scopes, if Prowler omits its MFA result, Heimdall queries the read-only org endpoint and emits an org-scoped `SKIPPED`/`ERROR` when unavailable; it does not synthesize `PASS`/`FAIL`. Other missing results remain unknown and require manual review; never infer PASS from absence. Add structured per-resource outcomes when the upstream scanner exposes a reliable signal. |
| GitHub code-scanning configuration | No equivalent Prowler, zizmor, actionlint, or Trivy check assesses whether GitHub code scanning is configured. | Keep the separate code-scanning roadmap item open; repository content/workflow scanning is not a replacement. |

## Acceptance criteria

- [x] Each retirement batch has an implementation-backed mapping and known gaps.
- [x] Every `MUST` requirement has focused tests referencing its ID.
- [x] Affected documentation and specs describe the changed behavior.
- [x] The repository quality gate passes.

## Test plan

Use the local registry and mocked scanner invocations; do not make live cloud or
GitHub calls. Verify removed and retained IDs, default and native-only engine
selection, external invocation, and documentation/registry consistency.

## Open questions

- The table above revalidates only the listed high-priority cases against
  Prowler 5.55.0. Other mappings remain comparisons against Prowler 5.44.0 and
  must be rechecked before claiming current coverage or changing the pin.
