# Provider scan permissions

`heimdall scan gcp` and `heimdall scan gke` only read configuration. The API
wrapper refuses any method other than `get`, `list`, `aggregatedList`,
`getIamPolicy` and `getEffectivePolicy`. Grant the scanning identity read-only
roles only.

## Credentials

Credentials come from [Application Default Credentials](https://cloud.google.com/docs/authentication/application-default-credentials) (ADC). No credentials are accepted on the command line.

- **Interactive**: `gcloud auth application-default login`.
- **CI or a VM**: an attached service account or workload identity federation. Avoid service account key files.
- **Impersonation (recommended)**: `gcloud auth application-default login --impersonate-service-account=scanner@PROJECT.iam.gserviceaccount.com`.

When using user credentials, some APIs (for example API Keys, Org Policy and Essential Contacts) need a quota project. Pass `--quota-project PROJECT`, or run `gcloud auth application-default set-quota-project PROJECT`. The caller needs `serviceusage.services.use` on that project (included in `roles/serviceusage.serviceUsageConsumer`).

## GitHub scans

`heimdall scan github` uses a read-only GitHub token from `GITHUB_TOKEN` or
`GH_TOKEN`. No write permission is required, and the token is never accepted
on the command line.

| API surface | Minimum permission | Notes |
|-------------|--------------------|-------|
| Organisation settings, members and Actions policy | Fine-grained Organization Administration: read; classic `admin:org` or `read:org` | Full organisation details require an organisation owner. |
| Repository metadata and contents (`CODEOWNERS`, `SECURITY.md`, dependency configuration and workflows) | Metadata: read and Contents: read | Contents are passed only to local analyzers and are not logged or included in findings. |
| Branch protection, rulesets and collaborators | Administration: read | Branch protection endpoints may return 403/404 without repository administration access. |
| Actions repository settings | Administration: read | Includes default workflow token permissions and allowed-actions policy. |
| Secret scanning and code scanning settings | Administration: read; Secret scanning or Code Security features where plan-gated | Private repositories may return `SKIPPED` when the feature is unavailable. |
| Dependabot vulnerability alerts | Dependabot alerts: read or Administration: read | The scan reads whether alerts are enabled, not alert contents. |

The client uses only HTTPS `GET` requests to the configured GitHub API host.
It does not clone repositories, execute workflows, or read secret values.
`zizmor` and `actionlint` run locally without GitHub credentials and need no
additional GitHub permission. Pinned versions are installed into the Python
environment with Heimdall. The third-party `actionlint-py` package
downloads the matching upstream binary during dependency installation, never
during a scan.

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
| `roles/logging.viewer` | `gcp.logging.sink_*` (sinks and log buckets), `gcp.monitoring.*` (log-based metrics) |
| `roles/monitoring.viewer` | `gcp.monitoring.*` (alert policies) |
| A custom role with `storage.buckets.list`, `storage.buckets.get` and `storage.buckets.getIamPolicy` | `gcp.storage.*`, `gcp.logging.sink_retention_locked` (sink destination buckets) |
| `roles/compute.networkViewer` | `gcp.network.*` (networks, subnets, firewalls) |
| `roles/compute.viewer` | `gcp.compute.*`, `gcp.network.lb_logging_enabled`, `gcp.network.ssl_policy_strong`, region list for `gcp.dataproc.cmek`. Includes everything in `roles/compute.networkViewer` |
| `roles/cloudsql.viewer` | `gcp.sql.*` |
| `roles/bigquery.metadataViewer` | `gcp.bigquery.*` (datasets, tables and their metadata; no table data) |
| `roles/dataproc.viewer` | `gcp.dataproc.*` |
| `roles/dns.reader` | `gcp.dns.*`, `gcp.network.dns_logging` |
| `roles/container.clusterViewer` | GKE cluster and node-pool configuration (`gke.*`) |

`roles/storage.legacyBucketReader` grants `storage.buckets.get` but is granted per bucket and can't list buckets, so a custom role is the simplest least-privilege option for Cloud Storage.

### Simpler alternative

`roles/viewer` plus `roles/iam.securityReviewer` at the organisation covers all current checks, including the resource checks for Compute Engine, Cloud Storage, Cloud SQL, BigQuery and Dataproc. It is broader than needed but easy to reason about for a time-boxed assessment. Grant `roles/orgpolicy.policyViewer` and `roles/essentialcontacts.viewer` too if `roles/viewer` doesn't include them in your organisation. `roles/iam.securityReviewer` provides the `getIamPolicy` permissions, including for buckets.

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
| Cloud Monitoring | `monitoring.googleapis.com` |
| Cloud SQL Admin | `sqladmin.googleapis.com` |
| BigQuery | `bigquery.googleapis.com` |
| Dataproc | `dataproc.googleapis.com` |
| Kubernetes Engine | `container.googleapis.com` |
| Container Scanning | `containerscanning.googleapis.com` |

Per-project resource APIs (Compute, DNS, KMS, API Keys, Cloud SQL Admin, BigQuery, Dataproc, Monitoring) must also be enabled in each **scanned** project for that project's resources to exist. When an API is disabled in a scanned project, the affected checks report `SKIPPED` for that project with the reason "API disabled".

## GKE scan permissions and scope

The minimal predefined roles for `heimdall scan gke` are:

| Role | Used by |
|------|---------|
| `roles/container.clusterViewer` | List cluster and node-pool configuration for all `gke.*` checks |
| `roles/serviceusage.serviceUsageViewer` | Check whether Container Scanning is enabled (`gke.registry.vulnerability_scanning_enabled`) |
| `roles/compute.networkViewer` | Read VPC Flow Logs state on the cluster subnetwork (`gke.network.flow_logs_and_intranode_visibility`) |

Grant the roles on each scanned project. The scanner needs
`container.googleapis.com`, `serviceusage.googleapis.com` and
`compute.googleapis.com`; `containerscanning.googleapis.com` is the service
whose enabled state is assessed. With `--engine native` the scan does not require Kubernetes RBAC,
kubeconfig credentials, access to Kubernetes Secrets, privileged workloads or
node access.

## Prowler engine permissions

The default `prowler` engine needs more than the least-privilege set above.
Prowler documents these requirements for Google Cloud:

| Requirement | Purpose |
|-------------|---------|
| `roles/viewer` on the scanned projects, folders or organisation | Read resources across services |
| `roles/serviceusage.serviceUsageConsumer` | Resource scanning |
| Custom role with `storage.buckets.getIamPolicy` | Not included in `roles/viewer` |
| `iam.googleapis.com` enabled in at least one project, and a quota project (`--quota-project` or `GOOGLE_CLOUD_QUOTA_PROJECT`) | Prowler API access |

These exceed `roles/iam.securityReviewer`; use `--engine native` to stay within
the narrower set. The in-cluster Kubernetes scan (auto-detected or `--kube-context`) uses your
kubeconfig and needs read access to cluster objects (RBAC, pods, namespaces,
nodes, and so on); it makes no changes. Prowler runs with an allow-listed
environment: `PATH`, `HOME`, Application Default Credentials variables,
`CLOUDSDK_CONFIG`, `KUBECONFIG`, certificate and proxy settings.

### Prowler GitHub scan

The token from `GITHUB_TOKEN` / `GH_TOKEN` is passed to Prowler only as
`GITHUB_PERSONAL_ACCESS_TOKEN`, never on the command line. Prowler needs
read access to repository settings and branch protection, and to organisation
settings for org checks. Prowler's own workflow (zizmor) check is disabled;
workflows are analysed by the `analyzers` engine through the contents API.

## Trivy engine permissions

Trivy runs as a read-only subprocess with an allow-listed environment (no `KUBECONFIG`; Trivy
never talks to the cluster).

- **Kubernetes** (workload export and image discovery, through the kube API): `list` on Pods,
  Deployments, StatefulSets, DaemonSets, Jobs and CronJobs in all namespaces. No access to
  Secrets or ConfigMaps and no write verbs are needed.
- **Registries**: read (pull) access to the scanned images, via `TRIVY_USERNAME` /
  `TRIVY_PASSWORD` or Application Default Credentials (e.g. `roles/artifactregistry.reader`).
- **GitHub**: the `GITHUB_TOKEN` / `GH_TOKEN` token is passed to Trivy only as `GITHUB_TOKEN` in its
  environment and needs read access to the repository contents.
- **Network**: the vulnerability database is downloaded on first use unless `--trivy-offline`.

## Monitoring project

The log metric alert checks (`gcp.monitoring.*`, CIS 2.5–2.12) look for metrics and alert policies in the scanned project first. If you centralise alerting in a scoping project, pass `--monitoring-project PROJECT`. The scanner then also looks there, and needs `roles/logging.viewer` and `roles/monitoring.viewer` on that project.

## Scan cost

Most checks make a few list calls per project. `gcp.bigquery.table_cmek` (CIS 7.2) makes one `tables.get` call per table, because the table list doesn't include encryption settings. For projects with many tables this is slow and uses BigQuery API quota. Skip it with `--exclude-check gcp.bigquery.table_cmek`; `gcp.bigquery.dataset_default_cmek` (7.3) still covers dataset defaults.
