# Permissions for `secassess scan gcp`

`secassess` only reads configuration. The API wrapper refuses any method other than `get`, `list`, `aggregatedList`, `getIamPolicy` and `getEffectivePolicy`. Grant the scanning identity read-only roles only.

## Credentials

Credentials come from [Application Default Credentials](https://cloud.google.com/docs/authentication/application-default-credentials) (ADC). No credentials are accepted on the command line.

- **Interactive**: `gcloud auth application-default login`.
- **CI or a VM**: an attached service account or workload identity federation. Avoid service account key files.
- **Impersonation (recommended)**: `gcloud auth application-default login --impersonate-service-account=scanner@PROJECT.iam.gserviceaccount.com`.

When using user credentials, some APIs (for example API Keys, Org Policy and Essential Contacts) need a quota project. Pass `--quota-project PROJECT`, or run `gcloud auth application-default set-quota-project PROJECT`. The caller needs `serviceusage.services.use` on that project (included in `roles/serviceusage.serviceUsageConsumer`).

## IAM roles

Grant these at the **organisation** for `--org` scans, or at the folder or project you scan. Some checks read ancestor IAM policies and sinks (audit config inheritance, aggregated sinks). In folder or project scope, missing access to ancestors shows up as `ERROR` findings rather than a failed scan.

### Least-privilege set

| Role | Used by |
|------|---------|
| `roles/iam.securityReviewer` | IAM policies on org, folders, projects and KMS keys; listing service accounts and their keys (`gcp.iam.*`, `gcp.kms.no_public_keys`, `gcp.logging.audit_logs_all_services`) |
| `roles/browser` | Folder and project discovery (`resourcemanager.folders.list`, `resourcemanager.projects.list`/`get`) |
| `roles/cloudkms.viewer` | `gcp.kms.*` (list locations, key rings and keys) |
| `roles/serviceusage.apiKeysViewer` | `gcp.apikeys.*` |
| `roles/serviceusage.serviceUsageViewer` | `gcp.logging.asset_inventory_enabled` |
| `roles/essentialcontacts.viewer` | `gcp.org.essential_contacts` |
| `roles/orgpolicy.policyViewer` | `gcp.orgpolicy.baseline` |
| `roles/logging.viewer` | `gcp.logging.sink_*` (sinks and log buckets) |
| `roles/storage.legacyBucketReader` or a custom role with `storage.buckets.get` | `gcp.logging.sink_retention_locked` (sink destination buckets) |
| `roles/compute.networkViewer` | `gcp.network.*` (networks, subnets, firewalls) |
| `roles/dns.reader` | `gcp.dns.*`, `gcp.network.dns_logging` |

### Simpler alternative

`roles/viewer` plus `roles/iam.securityReviewer` at the organisation covers all current checks. It is broader than needed but easy to reason about for a time-boxed assessment. Grant `roles/orgpolicy.policyViewer` and `roles/essentialcontacts.viewer` too if `roles/viewer` doesn't include them in your organisation.

## APIs that must be enabled

APIs are enabled on the **quota project** (or the project the credentials belong to) for the calls to be accepted:

| API | Service name |
|-----|--------------|
| Cloud Resource Manager | `cloudresourcemanager.googleapis.com` |
| Identity and Access Management | `iam.googleapis.com` |
| Cloud KMS | `cloudkms.googleapis.com` |
| API Keys | `apikeys.googleapis.com` |
| Essential Contacts | `essentialcontacts.googleapis.com` |
| Organization Policy | `orgpolicy.googleapis.com` |
| Cloud Logging | `logging.googleapis.com` |
| Cloud Storage | `storage.googleapis.com` |
| Service Usage | `serviceusage.googleapis.com` |
| Compute Engine | `compute.googleapis.com` |
| Cloud DNS | `dns.googleapis.com` |

Per-project resource APIs (Compute, DNS, KMS, API Keys) must also be enabled in each **scanned** project for that project's resources to exist. When an API is disabled in a scanned project, the affected checks report `SKIPPED` for that project with the reason "API disabled".
