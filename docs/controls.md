# Automated controls

This matrix lists every automated check registered in `secassess` and the benchmark controls it covers. The test `tests/docs/test_controls_doc.py` fails if a registered check is missing here, if a row is stale, or if its severity or references differ from the code.

For controls that cannot be automated, see the [manual review checklists](manual-checks/README.md).

**Benchmark versions**: CIS Google Cloud Platform Foundation Benchmark v3.0.0. Control numbers are recorded from the public benchmark structure. Confirm them against your licensed copy before quoting them in a report.

## Google Cloud (`provider = gcp`)

Run with `secassess scan gcp`. The IAM roles and APIs required are listed in [permissions.md](permissions.md).

| Check ID | Severity | References | Title |
|----------|----------|------------|-------|
| `gcp.apikeys.api_restrictions` | MEDIUM | CIS GCP v3.0.0 1.14 | API keys are restricted to the APIs they need |
| `gcp.apikeys.application_restrictions` | MEDIUM | CIS GCP v3.0.0 1.13 | API keys are restricted to specific hosts and apps |
| `gcp.apikeys.rotation` | LOW | CIS GCP v3.0.0 1.15 | API keys are rotated every 90 days |
| `gcp.dns.dnssec_enabled` | MEDIUM | CIS GCP v3.0.0 3.3 | DNSSEC is enabled for public Cloud DNS zones |
| `gcp.dns.dnssec_no_rsasha1` | MEDIUM | CIS GCP v3.0.0 3.4; CIS GCP v3.0.0 3.5 | DNSSEC does not use RSASHA1 |
| `gcp.iam.no_consumer_accounts` | HIGH | CIS GCP v3.0.0 1.1 | Only corporate identities are granted IAM roles |
| `gcp.iam.no_project_level_sa_impersonation` | HIGH | CIS GCP v3.0.0 1.6 | Service account impersonation roles are not granted at project level |
| `gcp.iam.no_user_managed_sa_keys` | HIGH | CIS GCP v3.0.0 1.4 | Service accounts have no user-managed keys |
| `gcp.iam.sa_key_rotation` | MEDIUM | CIS GCP v3.0.0 1.7 | User-managed service account keys are rotated every 90 days |
| `gcp.iam.sa_no_admin_roles` | HIGH | CIS GCP v3.0.0 1.5 | Service accounts have no admin privileges |
| `gcp.iam.sa_separation_of_duties` | MEDIUM | CIS GCP v3.0.0 1.8 | Separation of duties for service account administration |
| `gcp.kms.key_rotation` | MEDIUM | CIS GCP v3.0.0 1.10 | Cloud KMS symmetric keys rotate at least every 90 days |
| `gcp.kms.no_public_keys` | HIGH | CIS GCP v3.0.0 1.9 | Cloud KMS keys are not publicly accessible |
| `gcp.kms.separation_of_duties` | MEDIUM | CIS GCP v3.0.0 1.11 | Separation of duties for Cloud KMS |
| `gcp.logging.asset_inventory_enabled` | LOW | CIS GCP v3.0.0 2.13 | Cloud Asset Inventory is enabled |
| `gcp.logging.audit_logs_all_services` | MEDIUM | CIS GCP v3.0.0 2.1 | Data Access audit logs are enabled for all services |
| `gcp.logging.sink_all_logs` | HIGH | CIS GCP v3.0.0 2.2 | A log sink exports all log entries |
| `gcp.logging.sink_retention_locked` | MEDIUM | CIS GCP v3.0.0 2.3 | Log sink destinations have locked retention |
| `gcp.network.dns_logging` | LOW | CIS GCP v3.0.0 2.12 | Cloud DNS logging is enabled for all VPC networks |
| `gcp.network.no_default_network` | MEDIUM | CIS GCP v3.0.0 3.1 | The default network does not exist |
| `gcp.network.no_legacy_networks` | MEDIUM | CIS GCP v3.0.0 3.2 | Legacy networks do not exist |
| `gcp.network.no_rdp_from_internet` | HIGH | CIS GCP v3.0.0 3.7 | RDP is not allowed from the internet |
| `gcp.network.no_ssh_from_internet` | HIGH | CIS GCP v3.0.0 3.6 | SSH is not allowed from the internet |
| `gcp.network.subnet_flow_logs` | MEDIUM | CIS GCP v3.0.0 3.8 | VPC flow logs are enabled on every subnet |
| `gcp.org.essential_contacts` | MEDIUM | CIS GCP v3.0.0 1.16 | Essential contacts are configured for the organisation |
| `gcp.orgpolicy.baseline` | MEDIUM | Google Cloud security foundations blueprint Organization policy constraints | Baseline organisation policy constraints are enforced |

### Not yet automated

These CIS GCP v3.0.0 controls are planned for spec 0004: log-based metric alerts (§2.4–2.11), load balancer logging (§2.16), SSL policies (§3.9), §4 Compute Engine, §5 Cloud Storage, §6 Cloud SQL and §7 BigQuery. Controls that need human judgement (for example MFA enforcement, 1.2 and 1.3) are covered by the [GCP foundation checklist](manual-checks/gcp-foundation.md).
