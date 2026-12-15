# 0003 – GCP provider and foundation checks (CIS GCP §1–3)

- **Status**: Implemented
- **Amended**: [0019](0019-native-check-retirement.md) retires overlapping checks;
  [0022](0022-prioritized-gcp-gke-coverage.md) adds narrow checks for prioritized
  coverage gaps under new IDs.
- **Created**: 2026-10-07
- **Related**: AGENTS.md roadmap step 4; specs [0001](0001-core-scaffold.md), [0002](0002-manual-check-docs.md); `docs/manual-checks/gcp-foundation.md`

## Context

The core framework (0001) is in place, but nothing scans a real environment yet. This spec adds the GCP provider: authentication, a read-only API layer, resource hierarchy discovery, a `scan gcp` CLI command, and the first batch of automated foundation checks for identity & IAM, logging and networking (CIS GCP Foundation Benchmark v5.0.0 §1–§3).

CIS §1–§7 together contain about 80 controls. To keep this change reviewable, the work is split:

- **0003 (this spec)**: provider plumbing plus 26 checks covering the automatable, foundation-level controls in §1–§3, and an org policy baseline check.
- **0004 (next)**: the rest of §2–§3 (log-based metric alerts, SSL policies) and resource-level controls in §4 Compute, §5 Storage, §6 Cloud SQL and §7 BigQuery.

## Goals

- An optional `gcp` extra that adds GCP API dependencies. The core stays dependency-free.
- A typed, read-only, mockable GCP API facade with consistent error mapping.
- Discovery of the organisation → folders → projects hierarchy, scoped by org, folder or project.
- 26 checks (table below), each emitting per-resource findings and failing per project rather than aborting.
- `heimdall scan gcp` producing any report format, with optional non-zero exit on failures.
- `docs/controls.md` (coverage matrix) and `docs/permissions.md` (required roles), kept in sync by tests.

## Non-goals

- The checks listed for 0004.
- Controls already marked manual in 0002 (for example 1.2 MFA, 1.3 security keys, 1.12 API key necessity, 2.14 Access Transparency).
- Cloud Asset Inventory–based collection, parallelism, and result caching across runs.
- Emitting `MANUAL` findings from the checklists.

## Requirements

### Packaging

- **REQ-0003-01**: GCP dependencies (`google-api-python-client`, `google-auth`) MUST be declared as the optional extra `gcp`. The package MUST have no unconditional runtime dependencies. *Amends REQ-0001-01.*
- **REQ-0003-02**: Importing `heimdall.providers.gcp.checks` MUST NOT import `googleapiclient`, so checks can be listed without the extra installed.

### API layer

- **REQ-0003-10**: A `GcpApi` protocol MUST define every GCP read operation the checks use, returning plain JSON-like dicts or lists of dicts (raw API representations).
- **REQ-0003-11**: The discovery-based implementation MUST only invoke read methods (`get`, `list`, `aggregatedList`, `getIamPolicy`, `getEffectivePolicy`). Any other method MUST raise `ValueError` before a request is sent.
- **REQ-0003-12**: List operations MUST follow `nextPageToken` until exhausted. `aggregatedList` results MUST be flattened.
- **REQ-0003-13**: HTTP errors MUST map to `GcpApiError` subclasses: `ApiDisabledError` (403 whose body indicates the service is disabled or not used), `PermissionDeniedError` (other 403), `NotFoundError` (404), and `GcpApiError` for anything else. Messages MUST NOT include credentials or request headers.
- **REQ-0003-14**: Responses for identical calls MUST be cached for the lifetime of the API object, so checks that share data (for example IAM policies) don't repeat requests.

### Environment & hierarchy

- **REQ-0003-20**: `GcpEnvironment` MUST be the only client checks use (`context.client("gcp")`). It provides `api`, `org_id`, `now()`, `projects()` and `hierarchy()` (org and folder resources in scope).
- **REQ-0003-21**: With `org_id` and no folder or project targets, `projects()` MUST recursively discover all `ACTIVE` folders and projects under the organisation.
- **REQ-0003-22**: With folder targets, discovery MUST be limited to those folders' subtrees. With project targets, MUST be limited to those projects. In both cases each project's ancestor chain (folders, organisation) MUST be resolved so inherited settings can be evaluated.
- **REQ-0003-23**: Projects whose id matches any `exclude_projects` glob MUST be excluded.
- **REQ-0003-24**: Org-level checks MUST produce a `SKIPPED` result when no organisation is known.
- **REQ-0003-25**: Per-project failures MUST NOT abort a check: `ApiDisabledError` yields a `SKIPPED` finding and any other `GcpApiError` yields an `ERROR` finding for that project. Other projects continue.
- **REQ-0003-26**: `Check` MUST gain `error()` and `skipped()` helpers, matching the existing `passed/failed/warn/manual` helpers. *Extends REQ-0001-16.*

### Checks

All checks have `provider="gcp"` and `scope="foundation"`, and reference CIS GCP Foundation Benchmark v5.0.0 unless stated otherwise. "Per project PASS" means one PASS finding per project when nothing is wrong.

| # | Check ID | CIS v5.0.0 | Severity | Logic summary |
|---|----------|-----------|----------|---------------|
| 1 | `gcp.iam.no_consumer_accounts` | 1.2 | HIGH | Org, folder and project IAM members (`user:`, `group:`, `domain:`) on `gmail.com`/`googlemail.com`, or outside the `allowed_domains` target if set, FAIL |
| 2 | `gcp.iam.no_user_managed_sa_keys` | 1.5 | HIGH | Each user-managed service account key FAILs; per project PASS |
| 3 | `gcp.iam.sa_no_admin_roles` | 1.6 | HIGH | A user-managed SA bound at project level to `roles/owner`, `roles/editor` or any role containing `admin` FAILs |
| 4 | `gcp.iam.no_project_level_sa_impersonation` | 1.7 | HIGH | Project-level bindings of `roles/iam.serviceAccountUser` or `roles/iam.serviceAccountTokenCreator` FAIL |
| 5 | `gcp.iam.sa_key_rotation` | 1.8 | MEDIUM | User-managed keys older than 90 days FAIL, others PASS |
| 6 | `gcp.iam.sa_separation_of_duties` | 1.9 | MEDIUM | A member with both `serviceAccountAdmin` and `serviceAccountUser` on a project FAILs |
| 7 | `gcp.kms.no_public_keys` | 1.10 | HIGH | Crypto key IAM with `allUsers`/`allAuthenticatedUsers` FAILs |
| 8 | `gcp.kms.key_rotation` | 1.11 | MEDIUM | Enabled symmetric keys without `rotationPeriod` ≤ 90 days and `nextRotationTime` FAIL |
| 9 | `gcp.kms.separation_of_duties` | 1.12 | MEDIUM | A member with `cloudkms.admin` and any `cryptoKey{Encrypter,Decrypter,EncrypterDecrypter}` role on a project FAILs |
| 10 | `gcp.apikeys.application_restrictions` | 1.14 | MEDIUM | API keys without app restrictions, or with `*` referrers / `0.0.0.0/0` IPs, FAIL |
| 11 | `gcp.apikeys.api_restrictions` | 1.15 | MEDIUM | API keys without `apiTargets`, or targeting `cloudapis.googleapis.com`, FAIL |
| 12 | `gcp.apikeys.rotation` | 1.16 | LOW | API keys created more than 90 days ago FAIL |
| 13 | `gcp.org.essential_contacts` | 1.17 | MEDIUM | Org contacts must cover LEGAL, SECURITY, SUSPENSION and TECHNICAL (or ALL) |
| 14 | `gcp.orgpolicy.baseline` | GCP blueprint | MEDIUM | One finding per baseline constraint; the effective org policy must enforce or restrict it |
| 15 | `gcp.logging.audit_logs_all_services` | 2.1 | MEDIUM | Retired in 0019; targeted replacement `gcp.logging.required_audit_logs` is specified in 0022 |
| 16 | `gcp.logging.sink_all_logs` | 2.3 | HIGH | Per project: an enabled sink with an empty filter on the project, or on an ancestor with `includeChildren` |
| 17 | `gcp.logging.sink_retention_locked` | 2.4 | MEDIUM | User-created sinks to Cloud Storage need a locked retention policy; to log buckets need `locked: true` |
| 18 | `gcp.network.dns_logging` | 2.13 | LOW | Retired in 0019; project-scoped replacement `gcp.network.dns_logging_project_scoped` is specified in 0022 |
| 19 | `gcp.logging.asset_inventory_enabled` | 2.14 | LOW | `cloudasset.googleapis.com` must be enabled per project |
| 20 | `gcp.network.no_default_network` | 3.1 | MEDIUM | A network named `default` FAILs; per project PASS |
| 21 | `gcp.network.no_legacy_networks` | 3.2 | MEDIUM | Networks with `IPv4Range` (legacy) FAIL |
| 22 | `gcp.dns.dnssec_enabled` | 3.3 | MEDIUM | Public managed zones need `dnssecConfig.state == "on"` |
| 23 | `gcp.dns.dnssec_no_rsasha1` | 3.4, 3.5 | MEDIUM | DNSSEC-enabled zones with an RSASHA1 key- or zone-signing key FAIL |
| 24 | `gcp.network.no_ssh_from_internet` | 3.6 | HIGH | Retired in 0019; numeric-protocol gap for TCP 22 is covered by `gcp.network.no_numeric_tcp_ssh_rdp_from_internet` in 0022 |
| 25 | `gcp.network.no_rdp_from_internet` | 3.7 | HIGH | Retired in 0019; numeric-protocol gap for TCP 3389 is covered by `gcp.network.no_numeric_tcp_ssh_rdp_from_internet` in 0022 |
| 26 | `gcp.network.subnet_flow_logs` | 3.10 | MEDIUM | Subnets without flow logs FAIL; enabled but not 5 s / 100 % sampling / all metadata / no filter expression WARN; proxy-only and other non-private subnets are ignored |

- **REQ-0003-30**: Each check in the table not explicitly retired by spec 0019 MUST be registered in the default registry with the ID, severity and references shown, and MUST implement the logic summarised. Targeted coverage added after retirement is specified by spec 0022 and uses new check IDs.
- **REQ-0003-31**: A service account is *Google-managed* if its local part matches `service-<digits>`, or its domain is `cloudservices.gserviceaccount.com` or starts with `gcp-sa-`. Every other `*.gserviceaccount.com` account (including the Compute Engine and App Engine defaults) is user-managed.
- **REQ-0003-32**: Retired with the original SSH/RDP checks in spec 0019. The current targeted numeric-protocol firewall check follows REQ-0022-02; Prowler covers named `tcp` and `all` protocols.
- **REQ-0003-33**: The org policy baseline MUST evaluate these constraints:
  - Boolean (MUST be enforced unconditionally): `iam.disableServiceAccountKeyCreation`, `iam.disableServiceAccountKeyUpload`, `iam.automaticIamGrantsForDefaultServiceAccounts`, `compute.skipDefaultNetworkCreation`, `compute.requireOsLogin`, `compute.requireShieldedVm`, `compute.disableSerialPortAccess`, `storage.uniformBucketLevelAccess`, `storage.publicAccessPrevention`, `sql.restrictPublicIp`.
  - List (MUST be restricted, meaning `denyAll` or non-empty `allowedValues` with no `allowAll`): `iam.allowedPolicyMemberDomains`, `compute.vmExternalIpAccess`, `gcp.resourceLocations`.
- **REQ-0003-34**: Every check MUST have unit tests covering PASS, FAIL and error/skip paths using a fake `GcpApi`. No live calls.

### CLI

- **REQ-0003-40**: `heimdall scan gcp` MUST accept `--org`, `--folder` (repeatable), `--project` (repeatable), `--exclude-project` (repeatable glob), `--allowed-domain` (repeatable), `--check` / `--exclude-check` (repeatable), `--min-severity`, `--format {json,markdown,csv,sarif}` (default `markdown`), `--output PATH`, `--inline`, `--fail-on {never,INFO,LOW,MEDIUM,HIGH,CRITICAL}` (default `never`) and `--quota-project`. At least one of `--org`, `--folder` or `--project` is required. Unless `--output` or `--inline` is specified, the report MUST be written to `.reports/report-gcp-YYMMDD-HHMMSS.<extension>`, where the extension comes from the selected reporter. The output directory MUST be created when needed and the written path MUST be reported on stderr. `--inline` MUST write the report to stdout and MUST be mutually exclusive with `--output`.
- **REQ-0003-41**: Exit code MUST be 1 if `--fail-on` is a severity and `has_failures(that severity)` is true, 0 otherwise, and 2 for usage errors. A one-line summary of counts per status MUST be written to stderr.
- **REQ-0003-42**: If the `gcp` extra is missing, `scan gcp` MUST exit 2 with a message telling the user to install `heimdall-sec[gcp]`.
- **REQ-0003-43**: `heimdall checks` MUST list the GCP checks without the `gcp` extra installed.
- **REQ-0003-44**: Credentials MUST come from Application Default Credentials. No credential material is accepted on the command line.

### Docs

- **REQ-0003-50**: `docs/controls.md` MUST list every registered check with its ID, severity and control references. A test MUST fail if a registered check is missing or its references differ.
- **REQ-0003-51**: `docs/permissions.md` MUST list the read-only IAM roles needed by the GCP checks and the APIs that must be enabled.

## Design

```
src/heimdall/providers/
├── __init__.py
└── gcp/
    ├── __init__.py
    ├── errors.py        # GcpApiError hierarchy (no third-party imports)
    ├── api.py           # GcpApi Protocol (no third-party imports)
    ├── discovery.py     # DiscoveryGcpApi: googleapiclient implementation, read-only guard, pagination, caching, error mapping
    ├── environment.py   # GcpEnvironment, Project, hierarchy discovery
    ├── iam.py           # helpers: bindings, member classification, policy iteration
    └── checks/
        ├── __init__.py  # imports all check modules (registers them)
        ├── base.py      # GcpCheck: env(), per_project(), require_org()
        ├── iam.py  kms.py  apikeys.py  org.py  logging.py  network.py  dns.py
```

- **Discovery client over per-service libraries.** `google-api-python-client` covers every API used through one dependency, and its static discovery documents avoid network access to load them. The service factory is injectable, so the wrapper is tested with fakes.
- **Raw dicts from the API layer.** Checks read the documented REST representations directly, so fixtures copy real API responses with no extra mapping layer to maintain.
- **Read-only by construction.** Read access is enforced in the API wrapper (method allowlist) as well as through IAM (read-only roles). Credentials use ADC. An optional quota project is applied with `with_quota_project`.
- **Hierarchy via Resource Manager v3** (`folders.list`, `projects.list`, `get`). Cloud Asset Inventory isn't required, so scans also work where it is disabled. CIS 2.14 recommends enabling it, and that is checked.
- **Per-project findings.** Inherited settings (audit config, sinks) are evaluated per project against its ancestor chain, so a report shows exactly which projects aren't covered.
- **Exit code default `never`.** Assessments are usually run by people. CI users opt in with `--fail-on HIGH`.
- **CIS IDs** are recorded in each check's `references` with `version="5.0.0"` (the `CIS_GCP_VERSION` constant). Corrections are a metadata-only change, and the `docs/controls.md` sync test catches drift.

## Amendments

- **2026-10-07 – CIS GCP v5.0.0.** The spec originally referenced v3.0.0, chosen without checking the current release. All control IDs were remapped by title against the v5.0.0 PDF. v5.0.0 inserts 1.1.1–1.1.4 (manual), 1.4 (security keys) and 2.2 (Workspace data sharing), so most §1–§2 numbers shifted; flow logs moved from 3.8 to 3.10. Two logic changes follow the v5.0.0 audit procedures: `gcp.org.essential_contacts` no longer requires `TECHNICAL_INCIDENTS`, and `gcp.network.subnet_flow_logs` also WARNs when a `filterExpr` is set.

## Acceptance criteria

- [x] All `MUST` requirements have at least one test referencing their ID.
- [x] Quality gate passes (lint, format, type check, tests).
- [x] README, AGENTS.md, `docs/controls.md` and `docs/permissions.md` updated.

## Test plan

- `tests/providers/gcp/fake.py`: an in-memory `FakeGcpApi` built from fixture dicts. It can raise configured errors per call.
- Discovery wrapper: a fake service factory records calls. Tests cover the read-only guard, pagination, aggregatedList flattening, caching, and error mapping with real `HttpError` instances.
- Environment: hierarchy discovery for org, folder and project targets, plus exclusions and ancestor resolution.
- One test module per check group, with PASS, FAIL and error/skip paths for every check.
- CLI: `scan gcp` with an injected fake API covering formats, output file, exit codes and stderr summary. Missing extra is simulated by making the factory raise `ImportError`.
- Docs: controls.md sync, and permissions.md presence.

## Open questions

- None.
