# 0004 – GCP remaining CIS checks (CIS GCP §1–§8)

- **Status**: Implemented
- **Amended**: [0019](0019-native-check-retirement.md) retires overlapping checks;
  [0022](0022-prioritized-gcp-gke-coverage.md) adds a targeted IPv6 authorized-network check.
- **Created**: 2026-10-07
- **Related**: AGENTS.md roadmap step 4; specs [0002](0002-manual-check-docs.md), [0003](0003-gcp-foundation-checks.md); CIS Google Cloud Platform Foundation Benchmark v5.0.0

## Context

Spec 0003 added the GCP provider and 26 checks for the foundation-level controls in CIS GCP v5.0.0 §1–§3. This spec completes roadmap step 4. It adds the remaining automatable recommendations: log metric alerts and load balancer logging (§2), SSL policies (§3), and the resource-level sections §4 Virtual Machines, §5 Storage, §6 Cloud SQL, §7 BigQuery and §8 Dataproc. It also adds the API key existence control (1.13).

Recommendations that cannot be automated are mapped to manual checklist entries. After this spec, every v5.0.0 recommendation is either automated or covered by a manual entry, and a test enforces that.

Control numbers, audit procedures and default values below were taken from the v5.0.0 PDF.

## Goals

- 48 new checks (table below), using the existing `GcpCheck` patterns: per-resource findings, and per-project `SKIPPED`/`ERROR` on API errors.
- A `--monitoring-project` option so landing zones with central log metrics and alerts are assessed correctly.
- Full v5.0.0 coverage: automated in `docs/controls.md`, or manual in `docs/manual-checks/gcp-foundation.md`.

## Non-goals

- GKE-specific checks (CIS GKE benchmark), which are roadmap step 5. Compute instances that are GKE nodes are excluded from §4 checks.
- Automating 4.7 (CSEK for *critical* VMs). Criticality can't be inferred from the API, so it stays manual.
- Automating recommendations that need data-plane access or human judgement: 1.18, 2.2, 3.9, 3.12, 4.10, 4.12, 6.1.1, 6.6, 7.4.
- Cloud Asset Inventory–based collection and parallelism.

## Requirements

### Environment & CLI

- **REQ-0004-01**: `GcpEnvironment` MUST accept an optional `monitoring_project` (project id). It MAY be outside the scanned scope.
- **REQ-0004-02**: `heimdall scan gcp` MUST accept `--monitoring-project PROJECT` and pass it to the environment. *Extends REQ-0003-40.*
- **REQ-0004-03**: Checks on Compute Engine instances (§4) MUST ignore GKE nodes, meaning instances with a `goog-gke-node` label.

### API layer

- **REQ-0004-10**: `GcpApi` MUST add these read operations, implemented in the discovery wrapper with pagination, caching and error mapping (REQ-0003-11 to REQ-0003-14):
  - `list_log_metrics(project)` → `logging.projects.metrics.list`
  - `list_alert_policies(project)` → `monitoring.projects.alertPolicies.list`
  - `get_compute_project(project)` → `compute.projects.get`
  - `list_instances(project)` → `compute.instances.aggregatedList`
  - `list_backend_services(project)` → `compute.backendServices.aggregatedList`
  - `list_target_https_proxies(project)` → `compute.targetHttpsProxies.aggregatedList`
  - `list_target_ssl_proxies(project)` → `compute.targetSslProxies.list`
  - `list_ssl_policies(project)` → `compute.sslPolicies.aggregatedList`
  - `list_regions(project)` → `compute.regions.list`
  - `list_buckets(project)` → `storage.buckets.list`
  - `get_bucket_iam_policy(bucket)` → `storage.buckets.getIamPolicy` (policy version 3)
  - `list_sql_instances(project)` → `sqladmin.instances.list`
  - `list_datasets(project)` → `bigquery.datasets.list`
  - `get_dataset(project, dataset)` → `bigquery.datasets.get`
  - `list_tables(project, dataset)` → `bigquery.tables.list`
  - `get_table(project, dataset, table)` → `bigquery.tables.get`
  - `list_dataproc_clusters(project, region)` → `dataproc.projects.regions.clusters.list`

### Checks

All checks have `provider="gcp"` and `scope="foundation"` (the CIS GCP *Foundation* benchmark), and reference CIS GCP v5.0.0. "Per project PASS" means one PASS finding per project when there is nothing to evaluate or nothing is wrong.

#### §1–§3 additions

| # | Check ID | CIS | Severity | Logic summary |
|---|----------|-----|----------|---------------|
| 1 | `gcp.apikeys.no_api_keys` | 1.13 | LOW | Each API key in a project FAILs; per project PASS when there are none |
| 2 | `gcp.monitoring.alert_project_ownership_changes` | 2.5 | MEDIUM | See REQ-0004-20 |
| 3 | `gcp.monitoring.alert_audit_config_changes` | 2.6 | MEDIUM | See REQ-0004-20 |
| 4 | `gcp.monitoring.alert_custom_role_changes` | 2.7 | LOW | See REQ-0004-20 |
| 5 | `gcp.monitoring.alert_firewall_changes` | 2.8 | LOW | See REQ-0004-20 |
| 6 | `gcp.monitoring.alert_route_changes` | 2.9 | LOW | See REQ-0004-20 |
| 7 | `gcp.monitoring.alert_network_changes` | 2.10 | LOW | See REQ-0004-20 |
| 8 | `gcp.monitoring.alert_bucket_iam_changes` | 2.11 | LOW | See REQ-0004-20 |
| 9 | `gcp.monitoring.alert_sql_config_changes` | 2.12 | LOW | See REQ-0004-20 |
| 10 | `gcp.network.lb_logging_enabled` | 2.17 | LOW | Backend services with protocol `HTTP`, `HTTPS` or `HTTP2` FAIL unless `logConfig.enable` is true |
| 11 | `gcp.network.ssl_policy_strong` | 3.11 | MEDIUM | See REQ-0004-21 |

#### §4 Virtual Machines (GKE nodes excluded, REQ-0004-03)

These native checks were retired in [0019](0019-native-check-retirement.md);
the table records their original behavior.

| # | Check ID | CIS | Severity | Logic summary |
|---|----------|-----|----------|---------------|
| 12 | `gcp.compute.no_default_sa` | 4.1 | MEDIUM | Instances using `{project_number}-compute@developer.gserviceaccount.com` FAIL |
| 13 | `gcp.compute.no_default_sa_full_access` | 4.2 | HIGH | Instances using the default SA with scope `https://www.googleapis.com/auth/cloud-platform` FAIL |
| 14 | `gcp.compute.block_project_ssh_keys` | 4.3 | MEDIUM | Instances without metadata `block-project-ssh-keys=true` FAIL |
| 15 | `gcp.compute.os_login_enabled` | 4.4 | MEDIUM | Project FAILs unless common instance metadata has `enable-oslogin=true`. Instances overriding it with a false value FAIL |
| 16 | `gcp.compute.serial_port_disabled` | 4.5 | MEDIUM | Instances whose effective `serial-port-enable` is `true`/`1` FAIL (instance metadata overrides project metadata) |
| 17 | `gcp.compute.no_ip_forwarding` | 4.6 | MEDIUM | Instances with `canIpForward: true` FAIL |
| 18 | `gcp.compute.shielded_vm` | 4.8 | LOW | Instances without `shieldedInstanceConfig.enableVtpm` and `enableIntegrityMonitoring` both true FAIL |
| 19 | `gcp.compute.no_public_ip` | 4.9 | MEDIUM | Instances with any `networkInterfaces[].accessConfigs` FAIL |
| 20 | `gcp.compute.confidential_computing` | 4.11 | LOW | Instances with an `n2d-*` machine type FAIL unless `confidentialInstanceConfig.enableConfidentialCompute` is true. Other machine types are not evaluated |

Metadata values are compared case-insensitively. Each instance check yields a per project PASS when the project has no applicable instances.

#### §5 Storage

These native checks were retired in [0019](0019-native-check-retirement.md);
the table records their original behavior.

| # | Check ID | CIS | Severity | Logic summary |
|---|----------|-----|----------|---------------|
| 21 | `gcp.storage.no_public_buckets` | 5.1 | HIGH | Buckets whose IAM policy grants any role to `allUsers` or `allAuthenticatedUsers` FAIL |
| 22 | `gcp.storage.uniform_bucket_level_access` | 5.2 | MEDIUM | Buckets without `iamConfiguration.uniformBucketLevelAccess.enabled` FAIL |

#### §6 Cloud SQL

Database flag checks (REQ-0004-22) apply only to instances of the matching engine (by `databaseVersion` prefix `MYSQL_`, `POSTGRES_`, `SQLSERVER_`).

| # | Check ID | CIS | Severity | Flag | Compliant | Unset means |
|---|----------|-----|----------|------|-----------|-------------|
| 23 | `gcp.sql.mysql_skip_show_database` | 6.1.2 | LOW | `skip_show_database` | `on` | off → FAIL |
| 24 | `gcp.sql.mysql_local_infile_off` | 6.1.3 | MEDIUM | `local_infile` | `off` | on → FAIL |
| 25 | `gcp.sql.postgres_log_error_verbosity` | 6.2.1 | LOW | `log_error_verbosity` | `default`, `terse` | default → PASS |
| 26 | `gcp.sql.postgres_log_connections` | 6.2.2 | LOW | `log_connections` | `on` | off → FAIL |
| 27 | `gcp.sql.postgres_log_disconnections` | 6.2.3 | LOW | `log_disconnections` | `on` | off → FAIL |
| 28 | `gcp.sql.postgres_log_statement` | 6.2.4 | LOW | `log_statement` | `ddl` (`mod`, `all` → WARN) | none → FAIL |
| 29 | `gcp.sql.postgres_log_min_messages` | 6.2.5 | LOW | `log_min_messages` | `warning` or more severe | error → PASS |
| 30 | `gcp.sql.postgres_log_min_error_statement` | 6.2.6 | LOW | `log_min_error_statement` | `error` or more severe | error → PASS |
| 31 | `gcp.sql.postgres_log_min_duration_statement` | 6.2.7 | LOW | `log_min_duration_statement` | `-1` | -1 → PASS |
| 32 | `gcp.sql.postgres_pgaudit` | 6.2.8 | LOW | `cloudsql.enable_pgaudit` | `on` | off → FAIL |
| 33 | `gcp.sql.sqlserver_external_scripts_off` | 6.3.1 | LOW | `external scripts enabled` | `off` | off → PASS |
| 34 | `gcp.sql.sqlserver_cross_db_ownership_chaining_off` | 6.3.2 | LOW | `cross db ownership chaining` | `off` | off → PASS |
| 35 | `gcp.sql.sqlserver_user_connections` | 6.3.3 | LOW | `user connections` | `0` | 0 → PASS |
| 36 | `gcp.sql.sqlserver_user_options` | 6.3.4 | LOW | `user options` | not set | not set → PASS |
| 37 | `gcp.sql.sqlserver_remote_access_off` | 6.3.5 | LOW | `remote access` | `off` | on → FAIL |
| 38 | `gcp.sql.sqlserver_trace_flag_3625` | 6.3.6 | LOW | `3625` | `on` | off → FAIL |
| 39 | `gcp.sql.sqlserver_contained_db_auth_off` | 6.3.7 | LOW | `contained database authentication` | `off` | off → PASS |

| # | Check ID | CIS | Severity | Logic summary |
|---|----------|-----|----------|---------------|
| 40 | `gcp.sql.ssl_required` | 6.4 | MEDIUM | Instances FAIL unless `settings.ipConfiguration.sslMode` is `ENCRYPTED_ONLY` or `TRUSTED_CLIENT_CERTIFICATE_REQUIRED` |
| 41 | `gcp.sql.no_public_authorized_networks` | 6.5 | HIGH | Retired in 0019; targeted IPv6-wide coverage is provided by `gcp.sql.no_ipv6_wide_authorized_networks` in 0022 |
| 42 | `gcp.sql.no_public_ip` | 6.7 | MEDIUM | Instances with `ipConfiguration.ipv4Enabled: true` or an `ipAddresses` entry of type `PRIMARY` FAIL |
| 43 | `gcp.sql.automated_backups` | 6.8 | MEDIUM | Instances without `settings.backupConfiguration.enabled` FAIL. Read replicas (`instanceType: READ_REPLICA_INSTANCE`) are not evaluated |
| 44 | `gcp.sql.deletion_protection` | 6.9 | LOW | Instances without `settings.deletionProtectionEnabled` FAIL. Manual in CIS, but the field is in the API |

#### §7 BigQuery and §8 Dataproc

These native checks were retired in [0019](0019-native-check-retirement.md);
the table records their original behavior.

| # | Check ID | CIS | Severity | Logic summary |
|---|----------|-----|----------|---------------|
| 45 | `gcp.bigquery.no_public_datasets` | 7.1 | HIGH | Datasets with an access entry `specialGroup: allAuthenticatedUsers` or `iamMember` of `allUsers`/`allAuthenticatedUsers` FAIL |
| 46 | `gcp.bigquery.table_cmek` | 7.2 | LOW | Tables (excluding `VIEW` and `EXTERNAL`) without `encryptionConfiguration.kmsKeyName` FAIL. Needs one `tables.get` per table |
| 47 | `gcp.bigquery.dataset_default_cmek` | 7.3 | LOW | Datasets without `defaultEncryptionConfiguration.kmsKeyName` FAIL |
| 48 | `gcp.dataproc.cmek` | 8.1 | LOW | Clusters in any region without `config.encryptionConfig.gcePdKmsKeyName` FAIL |

- **REQ-0004-20**: Log metric alert checks (2.5–2.12) MUST evaluate each project as follows:
  - A *matching metric* is a log-based metric that isn't `disabled` and whose filter contains every required token for that control. Comparison is done after lowercasing and removing whitespace and quotes. Required tokens:
    - 2.5: `protopayload.servicename=cloudresourcemanager.googleapis.com`, `projectownership`, `projectownerinvitee`, `bindingdeltas.action=remove`, `bindingdeltas.action=add`, `bindingdeltas.role=roles/owner`
    - 2.6: `protopayload.methodname=setiampolicy`, `protopayload.servicedata.policydelta.auditconfigdeltas:*`
    - 2.7: `resource.type=iam_role`, `google.iam.admin.v1.createrole`, `google.iam.admin.v1.deleterole`, `google.iam.admin.v1.updaterole`, `google.iam.admin.v1.undeleterole`
    - 2.8: `resource.type=gce_firewall_rule`, `compute.firewalls.patch`, `compute.firewalls.insert`, `compute.firewalls.delete`
    - 2.9: `resource.type=gce_route`, `compute.routes.delete`, `compute.routes.insert`
    - 2.10: `resource.type=gce_network`, `compute.networks.insert`, `compute.networks.patch`, `compute.networks.delete`, `compute.networks.removepeering`, `compute.networks.addpeering`
    - 2.11: `resource.type=gcs_bucket`, `storage.setiampermissions`
    - 2.12: `protopayload.methodname=cloudsql.instances.update`
  - An *alert* for a metric is an alert policy in the same project. Its `enabled` is not false, and one of its conditions (threshold, absence, MQL or PromQL) references `logging.googleapis.com/user/<metric name>`.
  - A project PASSes if it, or the `monitoring_project`, has a matching metric with an alert. It WARNs if every such alert has no `notificationChannels`, and FAILs otherwise. Evidence MUST name the project where the metric was found.
- **REQ-0004-21**: The SSL policy check MUST evaluate every target HTTPS proxy and target SSL proxy:
  - A proxy without `sslPolicy` FAILs, because the GCP default policy allows TLS 1.0 and the COMPATIBLE profile.
  - An attached policy PASSes if its profile is `RESTRICTED`, or `MODERN` with `minTlsVersion` `TLS_1_2` or higher. A `CUSTOM` profile PASSes if `enabledFeatures` contains none of: `TLS_RSA_WITH_AES_128_GCM_SHA256`, `TLS_RSA_WITH_AES_256_GCM_SHA384`, `TLS_RSA_WITH_AES_128_CBC_SHA`, `TLS_RSA_WITH_AES_256_CBC_SHA`, `TLS_RSA_WITH_3DES_EDE_CBC_SHA`. Anything else FAILs.
  - A policy that can't be resolved in the project's policy list WARNs.
- **REQ-0004-22**: Database flag checks MUST use the flag value from `settings.databaseFlags`, compared case-insensitively. When the flag is unset, they MUST use the default value from the table. Instances of other engines MUST NOT produce findings. If a project has no applicable instances, the check yields a per project PASS.
- **REQ-0004-23**: Dataproc clusters MUST be listed across all regions returned by `list_regions`. A disabled Dataproc API yields `SKIPPED` for the project (REQ-0003-25).
- **REQ-0004-24**: Every new check MUST have unit tests covering PASS, FAIL and error/skip paths using `FakeGcpApi`. *Same as REQ-0003-34.*

### Docs & coverage

- **REQ-0004-30**: `docs/controls.md` MUST list all new checks (REQ-0003-50 sync test).
- **REQ-0004-31**: `docs/controls.md` MUST have a "Manual CIS GCP controls" table mapping every v5.0.0 recommendation that has no automated check to a `manual.gcp.*` entry. A test MUST fail unless the automated references plus this table cover every v5.0.0 recommendation ID, and every referenced manual entry exists.
- **REQ-0004-32**: `docs/manual-checks/gcp-foundation.md` MUST gain entries for manual recommendations not yet covered: 1.18, 2.2, 3.9, 3.12, 4.7, 4.10, 4.12, 6.1.1 with 6.6, and 7.4.
- **REQ-0004-33**: `docs/permissions.md` MUST list the additional roles and APIs, and document that `gcp.bigquery.table_cmek` makes one API call per table and can be excluded with `--exclude-check`.

## Design

```
src/heimdall/providers/gcp/
├── api.py, discovery.py   # + methods in REQ-0004-10
├── environment.py         # + monitoring_project
└── checks/
    ├── apikeys.py         # + NoApiKeys
    ├── monitoring.py      # LogMetricAlertCheck base + 8 subclasses (token table)
    ├── network.py         # + LbLogging, SslPolicyStrong
    ├── compute.py         # InstanceCheck base (GKE filter, per-instance iteration) + 9 checks
    ├── storage.py         # 2 checks
    ├── sql.py             # SqlFlagCheck base (engine, flag, evaluator, default) + 17 flag checks, 5 instance checks
    ├── bigquery.py        # 3 checks
    └── dataproc.py        # 1 check
```

- **Shared bases** keep each check to its metadata plus a small predicate. `SqlFlagCheck` subclasses are declared from the table above. The table drives both metadata and tests, so they can't drift.
- **Token matching** for log metric filters tolerates formatting differences and extra `OR` clauses. It can't detect an extra restrictive `AND` clause, which would narrow the filter. This limitation is documented in the check description.
- **Monitoring project** lookups go through the same cached API, so a central project is queried once per scan, however many projects are scanned.
- **GKE nodes** are identified by the `goog-gke-node` label rather than the `gke-` name prefix alone, because anyone can choose a name. GKE node hardening is covered in roadmap step 5.
- **Resource names** in findings use canonical forms: `projects/{p}/zones/{z}/instances/{name}`, `projects/_/buckets/{name}`, `projects/{p}/instances/{name}` (Cloud SQL), `projects/{p}/datasets/{d}[/tables/{t}]`, `projects/{p}/regions/{r}/clusters/{name}`, and the compute `selfLink` path for proxies and backend services.

### Permissions (additions)

| Role | Used by |
|------|---------|
| `roles/monitoring.viewer` | `gcp.monitoring.*` (alert policies) |
| `roles/logging.viewer` | `gcp.monitoring.*` (log metrics) |
| `roles/compute.viewer` | `gcp.compute.*`, `gcp.network.lb_logging_enabled`, `gcp.network.ssl_policy_strong`, regions for `gcp.dataproc.cmek` |
| `roles/storage.legacyBucketReader` (per bucket) or a custom role with `storage.buckets.list`, `storage.buckets.getIamPolicy` | `gcp.storage.*` |
| `roles/cloudsql.viewer` | `gcp.sql.*` |
| `roles/bigquery.metadataViewer` | `gcp.bigquery.*` |
| `roles/dataproc.viewer` | `gcp.dataproc.cmek` |

APIs: `monitoring.googleapis.com`, `storage.googleapis.com`, `sqladmin.googleapis.com`, `bigquery.googleapis.com`, `dataproc.googleapis.com`, plus the existing APIs. A disabled API yields `SKIPPED` for that project.

## Acceptance criteria

- [x] All `MUST` requirements have at least one test referencing their ID.
- [x] Quality gate passes (lint, format, type check, tests).
- [x] README, AGENTS.md (roadmap step 4 ✅), `docs/controls.md`, `docs/permissions.md` and `docs/manual-checks/gcp-foundation.md` updated.

## Test plan

- `FakeGcpApi` gains the new methods. Discovery tests cover the new call paths and parameters, using the existing fake service factory.
- One test module per new check module. Parametrized tables cover the SQL flags (set compliant, set non-compliant, unset) and SSL policy variants.
- Monitoring: tests cover a metric and alert in the project, in the monitoring project only, an alert without notification channels, a disabled metric or alert, and a filter missing a token.
- The cross-check test (`test_checks_common.py`) is extended to all 74 checks for metadata, error and skip handling.
- Docs: a v5.0.0 coverage test with the full recommendation ID list hard-coded from the benchmark, plus a check that every manual entry referenced in controls.md exists.
- CLI: `--monitoring-project` is passed through to the environment.

## Open questions

- None. Decisions taken with the user: central `--monitoring-project` for 2.5–2.12; 4.7 stays manual; 7.2 makes one call per table and can be excluded.
