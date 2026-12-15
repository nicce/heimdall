# Manual review: GCP foundation & landing zone

Covers the organisation-level foundation: resource hierarchy, identity, privileged access, networking, org policies, logging and detection, key management, incident response, billing, and how the landing zone itself is changed.

**Benchmark versions**: CIS Google Cloud Platform Foundation Benchmark v5.0.0; Google Cloud enterprise foundations blueprint (current version at review time). Confirm control IDs against the benchmark version you are assessing.

Placeholders: `ORG_ID`, `FOLDER_ID`, `PROJECT_ID`, `BILLING_ACCOUNT_ID`, `POLICY_ID`.

## Resource hierarchy & environments

### `manual.gcp.foundation.resource_hierarchy` – Resource hierarchy reflects trust boundaries

- **Severity**: HIGH
- **References**: CIS GCP v5.0.0 1.1.3 (folders structured by environment and sensitivity); Google Cloud enterprise foundations blueprint – resource hierarchy; Google Cloud Architecture Framework – security pillar
- **Why it matters**: Folders are where IAM, org policies and VPC Service Controls are inherited. A hierarchy that doesn't follow trust boundaries leads to over-broad inherited access and inconsistent guardrails.
- **How to verify**:
  - `gcloud resource-manager folders list --organization=ORG_ID` (repeat with `--folder=FOLDER_ID` for nested folders).
  - `gcloud projects list --filter="parent.id=FOLDER_ID"` for each folder.
  - Ask: what is the design rationale (environment, business unit, data sensitivity)? Who may create folders and projects? Are there projects directly under the org node?
- **Expected state**: A documented hierarchy, for example `bootstrap / common / production / non-production / development`, where folders group resources with the same trust level and policy needs. No workload projects sit directly under the organisation. Folder and project creation is limited to the IaC pipeline.
- **Evidence to collect**: Hierarchy export or diagram, design document, list of principals with `resourcemanager.folderCreator` / `projectCreator` at the org level.

### `manual.gcp.foundation.environment_separation` – Production is isolated from non-production

- **Severity**: HIGH
- **References**: Google Cloud enterprise foundations blueprint – environments and networking; CIS GCP v5.0.0 §1
- **Why it matters**: Shared projects, networks or identities between environments let a compromise of a less-protected environment spread into production.
- **How to verify**:
  - Map projects, Shared VPC host projects and service accounts to environments.
  - `gcloud compute shared-vpc associated-projects list HOST_PROJECT_ID` for each host project.
  - `gcloud asset search-all-iam-policies --scope=organizations/ORG_ID --query="memberTypes:serviceAccount"`, then look for non-prod service accounts that hold roles on prod resources.
  - Ask: can non-prod CI/CD deploy to prod? Do engineers have the same standing access in both?
- **Expected state**: Separate projects, VPCs or Shared VPC hosts, and deployment identities per environment. No non-prod principals have roles on prod resources. Network paths between environments are explicitly approved.
- **Evidence to collect**: Environment-to-project mapping, Shared VPC associations, any cross-environment IAM bindings with justification.

### `manual.gcp.foundation.iac_change_management` – Landing zone is managed as code with controlled changes

- **Severity**: HIGH
- **References**: Google Cloud enterprise foundations blueprint – deployment methodology; CIS Software Supply Chain Security Guide v1.0 §5
- **Why it matters**: Manual console changes bypass review, cause drift and leave no audit trail of intent. A compromised foundation pipeline identity means compromise of the whole organisation.
- **How to verify**:
  - Identify the IaC repositories (for example Terraform) and the pipeline that applies them.
  - Check the IAM roles held by the pipeline service account: `gcloud asset search-all-iam-policies --scope=organizations/ORG_ID --query="policy:SERVICE_ACCOUNT_EMAIL"`.
  - Review recent Admin Activity logs for changes made by human users rather than the pipeline: `gcloud logging read 'logName:"cloudaudit.googleapis.com%2Factivity" AND protoPayload.authenticationInfo.principalEmail:"@DOMAIN"' --organization=ORG_ID --freshness=30d --limit=50`.
  - Ask: how is drift detected? Who approves foundation changes?
- **Expected state**: All foundation resources are defined in version-controlled IaC. Changes go through pull requests with required review and are applied only by the pipeline identity, which authenticates with Workload Identity Federation (no keys). Drift is detected and reconciled. Human write access to foundation resources is break-glass only.
- **Evidence to collect**: Repository and pipeline links, branch protection settings, pipeline service account roles, a sample of recent audit log entries showing who made changes.

## Identity & access governance

### `manual.gcp.foundation.corporate_identities` – Only managed corporate identities are used

- **Severity**: HIGH
- **References**: CIS GCP v5.0.0 1.2 (corporate login credentials); org policy `iam.allowedPolicyMemberDomains`
- **Why it matters**: Personal Gmail or unmanaged accounts can't be governed (no MFA enforcement, no offboarding) and stay active after people leave.
- **How to verify**:
  - `gcloud asset search-all-iam-policies --scope=organizations/ORG_ID --query="policy:gmail.com"`.
  - `gcloud org-policies describe iam.allowedPolicyMemberDomains --organization=ORG_ID`.
  - Cloud Identity / Workspace admin console: check whether users are provisioned from the corporate IdP (SAML/SCIM).
- **Expected state**: All human principals are corporate Cloud Identity / Workspace accounts federated with the corporate IdP. Domain-restricted sharing is enforced, and any exceptions are documented.
- **Evidence to collect**: IAM search output, org policy configuration, IdP federation settings screenshot.

### `manual.gcp.foundation.mfa_enforcement` – MFA is enforced for all users and hardware keys for admins

- **Severity**: CRITICAL
- **References**: CIS GCP v5.0.0 1.3 (MFA for non-service accounts), 1.4 (security key enforcement for admin accounts); Google Cloud – best practices for super administrator accounts
- **Why it matters**: Stolen passwords are the most common way into cloud environments. Phishing-resistant MFA for privileged users removes most of that risk.
- **How to verify**:
  - Admin console → Security → Authentication → 2-step verification: enforcement per OU and group.
  - If federated, check the IdP's MFA policy and that the Cloud Identity SSO profile covers all users, including admins.
  - Admin console → Reporting → User reports → Security: users without 2SV.
- **Expected state**: 2SV / MFA is enforced for every user. Super admins and organisation-level admins must use security keys (FIDO2). Enforcement exceptions are time-limited and documented.
- **Evidence to collect**: Policy screenshots, user report export (counts only), list of exceptions with expiry.

### `manual.gcp.foundation.super_admin_accounts` – Super admin accounts are minimal and protected

- **Severity**: CRITICAL
- **References**: CIS GCP v5.0.0 1.1.1 (super admin email not tied to a single user), 1.1.2 (super admin not used for Google Cloud administration); Google Cloud – best practices for super administrator accounts; Google Cloud enterprise foundations blueprint – identity
- **Why it matters**: Cloud Identity super admins can take over the whole organisation, including granting themselves any IAM role.
- **How to verify**:
  - Admin console → Account → Admin roles → Super Admin → assigned users.
  - Ask: are these dedicated accounts, separate from daily-use accounts? Are they excluded from IdP SSO so that an IdP outage doesn't cause lockout? How are their credentials stored? Are their logins alerted on?
- **Expected state**: Two to four dedicated super admin accounts, not used for daily work or GCP resource administration, protected with security keys, with credentials in a secure vault and logins monitored. `roles/resourcemanager.organizationAdmin` is held by a small group, not by individuals.
- **Evidence to collect**: Count of super admins, account naming convention, alerting configuration.

### `manual.gcp.foundation.iam_role_design` – Access is granted to groups with least-privilege roles

- **Severity**: HIGH
- **References**: CIS GCP v5.0.0 §1; Google Cloud – IAM best practices (use groups, avoid basic roles)
- **Why it matters**: Bindings to individual users and broad roles grow unchecked, can't be reviewed, and are hard to revoke.
- **How to verify**:
  - `gcloud asset search-all-iam-policies --scope=organizations/ORG_ID --query="memberTypes:user"` to find bindings to individual users.
  - `gcloud asset search-all-iam-policies --scope=organizations/ORG_ID --query="policy:(roles/owner OR roles/editor)"`.
  - Review custom roles for wildcard-like permission sets: `gcloud iam roles list --organization=ORG_ID`.
  - Check IAM Recommender for excess permissions: `gcloud recommender recommendations list --recommender=google.iam.policy.Recommender --project=PROJECT_ID --location=global`.
- **Expected state**: Human access is granted through groups managed in the IdP. Basic roles (Owner, Editor, Viewer) aren't used. Custom roles are reviewed. IAM recommendations are acted on regularly.
- **Evidence to collect**: Count and list of direct user bindings and basic role bindings, custom role inventory, recommender summary.

### `manual.gcp.foundation.separation_of_duties` – Separation of duties for IAM, service accounts and KMS

- **Severity**: HIGH
- **References**: CIS GCP v5.0.0 1.9 (service account roles), 1.12 (KMS roles)
- **Why it matters**: A principal that can both administer and use a service account or key can escalate privileges or decrypt data without oversight.
- **How to verify**:
  - Find principals holding both `roles/iam.serviceAccountAdmin` and `roles/iam.serviceAccountUser`: `gcloud asset search-all-iam-policies --scope=organizations/ORG_ID --query="policy:(roles/iam.serviceAccountAdmin OR roles/iam.serviceAccountUser)"`.
  - Find principals holding both `roles/cloudkms.admin` and a `roles/cloudkms.cryptoKey*` role.
  - Ask: which duties are formally separated (for example security vs platform vs application teams)?
- **Expected state**: No principal holds both admin and usage roles for service accounts or KMS keys. The documented role model assigns conflicting duties to different groups.
- **Evidence to collect**: Search output for the conflicting role pairs, role model document.

### `manual.gcp.foundation.access_reviews` – Access is reviewed periodically and on role change

- **Severity**: MEDIUM
- **References**: Google Cloud Architecture Framework – security pillar (identity and access); CIS GCP v5.0.0 §1
- **Why it matters**: Access builds up over time. Without recertification, leavers and people who change roles keep privileged access.
- **How to verify**:
  - Ask for the access review procedure, its frequency and the last completed review.
  - Sample three recent leavers and three people who changed teams, and confirm their group memberships and bindings were removed.
- **Expected state**: Privileged and production access is reviewed at least quarterly. Joiner/mover/leaver changes come from the IdP (SCIM). Review results and revocations are recorded.
- **Evidence to collect**: Procedure document, the last review record, results of the leaver/mover sample.

### `manual.gcp.foundation.break_glass_access` – Break-glass and privileged access is just-in-time and audited

- **Severity**: HIGH
- **References**: Google Cloud – Privileged Access Manager; Google Cloud enterprise foundations blueprint – privileged access
- **Why it matters**: Standing admin access increases the impact of a compromised account. A broken or untested break-glass process causes lockouts during incidents.
- **How to verify**:
  - Ask how elevated access is obtained (Privileged Access Manager entitlements, IAM conditions with expiry, or a ticketed process).
  - `gcloud pam entitlements list --organization=ORG_ID --location=global` (if PAM is used).
  - Review the break-glass account procedure: storage, who can use it, alerting on use, last test date.
- **Expected state**: Privileged roles are granted just-in-time with approval and an expiry. Break-glass accounts exist, are vaulted, alert on use, and are tested at least yearly. Every use is reviewed afterwards.
- **Evidence to collect**: PAM entitlement list or process document, alerting rule, last break-glass test record.

### `manual.gcp.foundation.service_account_governance` – Service accounts have owners and no long-lived keys

- **Severity**: HIGH
- **References**: CIS GCP v5.0.0 1.5–1.8 (service account keys and privileges); org policy `iam.disableServiceAccountKeyCreation`; Google Cloud – best practices for using service accounts
- **Why it matters**: Service account keys are long-lived credentials that leak easily. Ownerless service accounts with broad roles are a common route for privilege escalation.
- **How to verify**:
  - `gcloud org-policies describe iam.disableServiceAccountKeyCreation --organization=ORG_ID`.
  - For each project: `gcloud iam service-accounts list --project=PROJECT_ID` and `gcloud iam service-accounts keys list --iam-account=SA_EMAIL --managed-by=user`.
  - Ask: how are external systems (CI/CD, on-prem, other clouds) authenticated? Is ownership recorded (labels, description, inventory)?
- **Expected state**: Key creation is blocked by org policy. External workloads use Workload Identity Federation. Each service account has a documented owner and purpose, holds only the roles it needs, and none has Owner, Editor or org-level admin roles. Default compute and App Engine service accounts aren't granted Editor.
- **Evidence to collect**: Org policy state, list of user-managed keys with exceptions, service account inventory with owners.

## Organisation policy guardrails

### `manual.gcp.foundation.org_policy_baseline` – Organisation policy baseline is defined and exceptions are controlled

- **Severity**: HIGH
- **References**: Google Cloud enterprise foundations blueprint – organisation policies; CIS GCP v5.0.0 1.1.4 (centralised organisation policy constraints), §1, §3, §4, §5, §6
- **Why it matters**: Org policies are preventive guardrails across every project. Without a baseline and an exception process, insecure configurations can be created again after they are fixed.
- **How to verify**:
  - `gcloud org-policies list --organization=ORG_ID` and for selected folders `gcloud org-policies list --folder=FOLDER_ID`.
  - Confirm the baseline includes at least: `iam.allowedPolicyMemberDomains`, `iam.disableServiceAccountKeyCreation`, `iam.automaticIamGrantsForDefaultServiceAccounts`, `compute.skipDefaultNetworkCreation`, `compute.vmExternalIpAccess`, `compute.requireOsLogin`, `compute.requireShieldedVm`, `storage.uniformBucketLevelAccess`, `storage.publicAccessPrevention`, `sql.restrictPublicIp`, `gcp.resourceLocations`.
  - Ask: how are exceptions requested, approved, time-limited and reviewed?
- **Expected state**: The baseline is enforced at the organisation node. Exceptions are applied at the narrowest scope (project), approved by security, recorded with an expiry, and managed in IaC.
- **Evidence to collect**: Org policy export, exception register.

## Network architecture

### `manual.gcp.foundation.network_topology` – Network topology and segmentation match intent

- **Severity**: HIGH
- **References**: CIS GCP v5.0.0 §3; Google Cloud enterprise foundations blueprint – networking
- **Why it matters**: Flat networks, unmanaged peering and uncontrolled egress let attackers move laterally and exfiltrate data. Automated rule checks can't tell whether a path is intended.
- **How to verify**:
  - Get the network diagram (Shared VPC hosts, hub-and-spoke, VPC peering, Cloud Interconnect/VPN, NAT).
  - `gcloud compute networks list --project=PROJECT_ID`, `gcloud compute networks peerings list --project=PROJECT_ID`, `gcloud compute routers list --project=PROJECT_ID`.
  - Review hierarchical firewall policies: `gcloud compute firewall-policies list --organization=ORG_ID`.
  - Ask: what is the egress strategy (Cloud NAT allowlist, Secure Web Proxy, NGFW)? How is on-prem connectivity restricted?
- **Expected state**: A documented topology, with environments and trust zones segmented. Hierarchical firewall policies enforce org-wide denies. Egress to the internet is controlled and logged. Hybrid connectivity only allows required ranges. Private Google Access / Private Service Connect is used for Google APIs.
- **Evidence to collect**: Network diagram, firewall policy export, peering and hybrid connectivity inventory.

### `manual.gcp.foundation.vpc_service_controls` – VPC Service Controls protect sensitive data services

- **Severity**: HIGH
- **References**: CIS GCP v5.0.0 3.8 (VPC Service Controls for supported services); Google Cloud – VPC Service Controls best practices; Google Cloud enterprise foundations blueprint – VPC Service Controls
- **Why it matters**: IAM alone doesn't stop data being exfiltrated with stolen credentials from outside the trusted network. Service perimeters add a context-based boundary around APIs such as Cloud Storage and BigQuery.
- **How to verify**:
  - `gcloud access-context-manager policies list --organization=ORG_ID`.
  - `gcloud access-context-manager perimeters list --policy=POLICY_ID` and `... perimeters describe PERIMETER --policy=POLICY_ID`.
  - Ask: which projects hold sensitive data, and are they inside a perimeter? Is dry-run mode used before enforcing? How are ingress/egress rules approved?
- **Expected state**: Projects with sensitive data are in enforced perimeters that restrict the relevant services. Ingress and egress rules are minimal and documented. Dry-run violations are monitored.
- **Evidence to collect**: Perimeter configuration export, list of protected projects and services, violation monitoring setup.

### `manual.gcp.foundation.private_google_api_access` – Google APIs are reached through Private Service Connect

- **Severity**: MEDIUM
- **References**: CIS GCP v5.0.0 3.9 (Private Service Connect for access to Google APIs); Google Cloud – Private Service Connect for Google APIs
- **Why it matters**: Workloads that reach Google APIs over public endpoints need internet egress, and that traffic is harder to keep inside VPC Service Controls perimeters. Private Service Connect gives Google APIs a private address inside the VPC.
- **How to verify**:
  - `gcloud compute forwarding-rules list --global --filter="target~'all-apis|vpc-sc'" --project=HOST_PROJECT_ID` for PSC endpoints.
  - `gcloud dns managed-zones list --project=HOST_PROJECT_ID` and look for private zones for `googleapis.com` that point at the endpoint.
  - `gcloud compute networks subnets list --format="table(name,region,privateIpGoogleAccess)"` as a fallback signal.
  - Ask: which workloads call Google APIs, and does any of that traffic leave through Cloud NAT or external IPs?
- **Expected state**: Each Shared VPC or workload VPC has a PSC endpoint for Google APIs (the `vpc-sc` bundle where perimeters are used), with private DNS zones routing `*.googleapis.com` to it. Workloads do not need internet egress to reach Google APIs.
- **Evidence to collect**: PSC forwarding rules, private DNS zone configuration, egress design.

### `manual.gcp.foundation.iap_ingress` – Administrative and app ingress goes through IAP

- **Severity**: MEDIUM
- **References**: CIS GCP v5.0.0 3.12 (IAP so only Google IP addresses are allowed); Google Cloud – Identity-Aware Proxy overview
- **Why it matters**: Firewall rules that allow broad source ranges let unauthenticated requests reach VMs and backends directly. IAP adds identity-based checks in front of SSH, RDP and web apps.
- **How to verify**:
  - `gcloud compute firewall-rules list --filter="direction=INGRESS AND disabled=false" --format="table(name,network,sourceRanges.list(),allowed[].map().firewall_rule().list(),targetTags.list())"`.
  - For apps behind IAP: `gcloud iap web get-iam-policy --resource-type=backend-services --service=SERVICE --project=PROJECT_ID`.
  - Ask: which apps and VMs are reachable from outside, and how is access authenticated?
- **Expected state**: Ingress to VMs and backends is only allowed from IAP (`35.235.240.0/20`) and Google health checks (`130.211.0.0/22`, `35.191.0.0/16`) on the required ports. The `default-allow-*` rules are deleted. IAP access is granted to groups, not individuals.
- **Evidence to collect**: Firewall rule export, IAP IAM policies, list of externally reachable services.

## Logging, detection & response

### `manual.gcp.foundation.logging_architecture` – Centralised, tamper-resistant audit logging

- **Severity**: HIGH
- **References**: CIS GCP v5.0.0 §2 (audit logging, log sinks, retention with bucket lock); Google Cloud enterprise foundations blueprint – logging
- **Why it matters**: Logs held only in the projects they describe can be deleted by whoever compromises the project. Without enough retention and coverage, investigations fail.
- **How to verify**:
  - `gcloud logging sinks list --organization=ORG_ID` and confirm an aggregated sink with `includeChildren: true`.
  - Inspect the destination: log bucket retention and lock (`gcloud logging buckets describe BUCKET --location=LOCATION --project=LOG_PROJECT`), or a GCS bucket with a retention policy and lock.
  - Inspect `auditConfigs` on the project and each ancestor (folder and organisation), for example with `gcloud projects get-iam-policy PROJECT_ID --format=json | jq '.auditConfigs'`.
  - Ask: who has access to the logging project? What is the retention requirement (legal or regulatory)?
- **Expected state**: An org-level aggregated sink sends all audit logs to a dedicated logging project that few people can access. Retention meets requirements (typically ≥ 1 year) and is locked. `DATA_READ` and `DATA_WRITE` audit logs are enabled for all services without exempted members. Logs are forwarded to a SIEM. Heimdall checks the audit-log configuration, but not log routing, retention or SIEM delivery.
- **Evidence to collect**: Sink configuration, retention and lock settings, audit config, logging project IAM.

### `manual.gcp.foundation.threat_detection` – Threat detection is enabled and findings are triaged

- **Severity**: HIGH
- **References**: Google Cloud – Security Command Center; CIS GCP v5.0.0 2.5–2.12 (log metric filters and alerts); Google Cloud Architecture Framework – security operations
- **Why it matters**: Detection only helps if findings reach someone who acts on them. Unowned findings and alerts give a false sense of security.
- **How to verify**:
  - Console → Security Command Center → Settings: tier (Standard/Premium/Enterprise) and services enabled at org level (Security Health Analytics, Event Threat Detection, Container Threat Detection).
  - `gcloud scc notifications list --organization=ORG_ID` for finding export.
  - Ask: who triages findings, and within what SLAs? Is there integration with a SIEM/SOAR? How are high-severity findings escalated?
- **Expected state**: SCC Premium or Enterprise is active at the organisation level. Findings are exported to the SOC. Triage owners and SLAs per severity are defined, and mutes or exceptions are justified and reviewed.
- **Evidence to collect**: SCC settings screenshot, notification config, triage SLA document, current open findings by severity (counts).

### `manual.gcp.foundation.incident_response` – Cloud incident response is prepared and exercised

- **Severity**: HIGH
- **References**: CIS GCP v5.0.0 1.17 (Essential Contacts); Google Cloud – data incident response process; Google Cloud Architecture Framework – security operations
- **Why it matters**: Cloud incidents need specific playbooks (for example compromised service accounts, leaked keys, crypto-mining) and pre-arranged access for forensics. Without them, response is slow and destructive.
- **How to verify**:
  - `gcloud essential-contacts list --organization=ORG_ID` covering security, technical and legal categories.
  - Ask for incident response playbooks covering GCP scenarios, the forensic access procedure (snapshots, log export) and the date of the last tabletop exercise.
- **Expected state**: Essential Contacts route to monitored team mailboxes. GCP-specific playbooks exist and are tested at least yearly. Responders have pre-approved, just-in-time forensic access.
- **Evidence to collect**: Essential Contacts output, playbook index, last exercise report.

### `manual.gcp.foundation.access_transparency` – Provider access is visible and, where required, approved

- **Severity**: MEDIUM
- **References**: CIS GCP v5.0.0 2.15 (Access Transparency), 2.16 (Access Approval); Google Cloud – Access Transparency
- **Why it matters**: Regulated workloads may need visibility into, and approval of, Google personnel accessing customer content.
- **How to verify**:
  - Console → IAM & Admin → Settings → Access Transparency (organisation level).
  - `gcloud access-approval settings get --organization=ORG_ID`.
  - Ask: do regulatory or contractual obligations require Access Approval or Assured Workloads?
- **Expected state**: Access Transparency is enabled and its logs are sent to the central log sink. Access Approval and Assured Workloads are used where requirements call for them.
- **Evidence to collect**: Settings screenshots, Access Approval configuration, requirement mapping.

### `manual.gcp.foundation.workspace_data_sharing` – Workspace or Cloud Identity admin audit logs are shared with Google Cloud

- **Severity**: MEDIUM
- **References**: CIS GCP v5.0.0 2.2 (Google Workspace/Cloud Identity data sharing for admin audit logging); Google Cloud – share data with Google Cloud services
- **Why it matters**: Identity changes such as new super admins, 2-Step Verification changes and password resets happen in Workspace or Cloud Identity. Without data sharing, those events never reach Cloud Logging, the SIEM or log-based alerts.
- **How to verify**:
  - Google Admin console → Account → Account settings → Legal and compliance → Sharing options: confirm sharing with Google Cloud services is enabled.
  - `gcloud logging read 'logName:"cloudaudit.googleapis.com" AND protoPayload.serviceName="admin.googleapis.com"' --organization=ORG_ID --limit=5` should return entries.
- **Expected state**: Data sharing is enabled, and Workspace or Cloud Identity admin audit logs flow to the organisation's log sink and SIEM.
- **Evidence to collect**: Admin console screenshot, sample log entries in Cloud Logging.

## Data protection & key management

### `manual.gcp.foundation.key_management` – Encryption key strategy is defined

- **Severity**: MEDIUM
- **References**: CIS GCP v5.0.0 1.10–1.12 (KMS access, rotation, separation of duties); Google Cloud – Cloud KMS best practices
- **Why it matters**: CMEK helps only if key location, access and lifecycle are controlled separately from the data. Poorly structured keys can't be rotated or revoked safely.
- **How to verify**:
  - Ask which data classifications require CMEK, Cloud HSM or Cloud EKM.
  - `gcloud kms keyrings list --location=LOCATION --project=KMS_PROJECT` and `gcloud kms keys list --keyring=KEYRING --location=LOCATION --project=KMS_PROJECT`.
  - Check for org policies `gcp.restrictNonCmekServices` and `gcp.restrictCmekCryptoKeyProjects`.
- **Expected state**: Keys live in dedicated KMS projects per environment, are rotated automatically (≤ 90 days for symmetric keys), and are administered by a different team than the data owners. CMEK use is required by policy where classification demands it.
- **Evidence to collect**: Key strategy document, keyring and key inventory with rotation periods, related org policies.

### `manual.gcp.foundation.secrets_management` – Secrets are kept in Secret Manager, not in configuration

- **Severity**: HIGH
- **References**: CIS GCP v5.0.0 1.18 (secrets not stored in Cloud Functions environment variables); Google Cloud – Secret Manager best practices
- **Why it matters**: Environment variables can be read by anyone with viewer access to the function or service and end up in deployment logs and IaC state. A leaked credential there is hard to detect and rotate.
- **How to verify**:
  - `gcloud functions list --format="table(name,environment)"` and `gcloud functions describe FUNCTION --region=REGION --format="yaml(serviceConfig.environmentVariables,serviceConfig.secretEnvironmentVariables)"`.
  - Repeat for Cloud Run: `gcloud run services describe SERVICE --region=REGION --format="yaml(spec.template.spec.containers[].env)"`.
  - Look for names or values that look like passwords, tokens or keys. Ask how secrets are rotated.
- **Expected state**: Secrets are stored in Secret Manager and referenced by secret environment variables or volumes. Plain environment variables hold no credentials. Access to secrets is granted per secret to the runtime service account.
- **Evidence to collect**: Function and service configuration export (values redacted), Secret Manager inventory, rotation procedure.

## Workload resources

Resource-level recommendations in CIS §4–§7 that can't be automated, because they depend on business context or need data-plane access.

### `manual.gcp.foundation.csek_critical_vms` – Disks of critical VMs use customer-supplied keys where required

- **Severity**: LOW
- **References**: CIS GCP v5.0.0 4.7 (CSEK for critical VMs); Google Cloud – customer-supplied encryption keys
- **Why it matters**: CIS asks for CSEK on business-critical VMs so that Google cannot decrypt the disks without the key. Which VMs are critical can't be inferred from the API, so `heimdall` doesn't automate this.
- **How to verify**:
  - Ask for the list of critical VMs and the data classification that requires CSEK or CMEK.
  - `gcloud compute disks list --format="table(name,zone,diskEncryptionKey.sha256,diskEncryptionKey.kmsKeyName)"` for those VMs.
- **Expected state**: Critical VMs use CSEK, or CMEK where the risk assessment accepts it, as defined in the key strategy. Key custody and recovery are documented.
- **Evidence to collect**: Critical VM list, disk encryption settings, key custody procedure.

### `manual.gcp.foundation.app_engine_https` – App Engine applications enforce HTTPS

- **Severity**: MEDIUM
- **References**: CIS GCP v5.0.0 4.10 (App Engine applications enforce HTTPS); Google Cloud – App Engine `app.yaml` reference
- **Why it matters**: Without `secure: always`, App Engine also serves plain HTTP, so credentials and session cookies can be intercepted.
- **How to verify**:
  - `gcloud app services list --project=PROJECT_ID` to find App Engine apps.
  - Review each service's `app.yaml` and check that every `handlers` entry sets `secure: always`.
- **Expected state**: Every handler sets `secure: always`, or App Engine is not in use.
- **Evidence to collect**: `app.yaml` files per service.

### `manual.gcp.foundation.vm_patch_management` – VMs receive operating system updates

- **Severity**: HIGH
- **References**: CIS GCP v5.0.0 4.12 (latest OS updates installed on VMs); Google Cloud – VM Manager OS patch management
- **Why it matters**: Unpatched VMs are a common initial access path. Without inventory and patch reporting, missing updates go unnoticed.
- **How to verify**:
  - `gcloud compute os-config patch-deployments list --project=PROJECT_ID`.
  - `gcloud compute os-config vulnerability-reports list --location=ZONE --project=PROJECT_ID` or the VM Manager console for compliance per VM.
  - Ask: how are images rebuilt, and how quickly are critical updates applied?
- **Expected state**: VM Manager (OS Config) is enabled. A patch deployment, or an image rebuild pipeline, applies updates on a defined schedule. Critical vulnerabilities are patched within an agreed SLA.
- **Evidence to collect**: Patch deployment configuration, patch compliance report, patching SLA.

### `manual.gcp.foundation.cloud_sql_database_access` – Cloud SQL database users are least-privilege and use IAM authentication

- **Severity**: HIGH
- **References**: CIS GCP v5.0.0 6.1.1 (no one can connect to MySQL with administrative privileges), 6.6 (IAM database authentication); Google Cloud – Cloud SQL IAM database authentication
- **Why it matters**: Built-in database users with passwords, especially admin users without a password or with `%` host access, bypass IAM, MFA and audit trails.
- **How to verify**:
  - `gcloud sql users list --instance=INSTANCE --project=PROJECT_ID` and check users of type `BUILT_IN`, especially `root`.
  - `gcloud sql instances describe INSTANCE --format=json | jq '.settings.databaseFlags'` and check `cloudsql.iam_authentication` (PostgreSQL) or `cloudsql_iam_authentication` (MySQL) is `on`.
  - On MySQL, connect and run `SELECT user, host FROM mysql.user;` to review admin users and host patterns.
- **Expected state**: IAM database authentication is enabled and used for people and workloads. Built-in admin users have strong passwords that are kept in Secret Manager, are restricted to specific hosts, and are used only for break-glass.
- **Evidence to collect**: User list per instance, database flags, password storage and rotation procedure.

### `manual.gcp.foundation.bigquery_data_classification` – BigQuery data is classified

- **Severity**: MEDIUM
- **References**: CIS GCP v5.0.0 7.4 (all BigQuery data classified); Google Cloud – Sensitive Data Protection
- **Why it matters**: Controls such as CMEK, VPC Service Controls and access reviews can only be targeted when you know which datasets hold sensitive data.
- **How to verify**:
  - Console → Sensitive Data Protection → discovery scan configurations for BigQuery at the organisation or project level.
  - Check that Data Catalog or Dataplex tags or policy tags exist for datasets with sensitive data.
  - Ask: who owns the classification, and how are new datasets covered?
- **Expected state**: Sensitive Data Protection discovery profiles all BigQuery data. Results feed classification tags, and sensitive columns have policy tags with restricted access.
- **Evidence to collect**: Discovery configuration, profile summary by sensitivity, policy tag taxonomy.

## Cost & abuse controls

### `manual.gcp.foundation.billing_controls` – Billing is restricted and anomalies are alerted on

- **Severity**: LOW
- **References**: Google Cloud – billing access control best practices; Google Cloud Architecture Framework – cost optimisation
- **Why it matters**: Unexpected spend is often the first sign of abuse such as crypto-mining. Billing admins can also link projects to accounts outside your control.
- **How to verify**:
  - `gcloud billing accounts get-iam-policy BILLING_ACCOUNT_ID`.
  - `gcloud billing budgets list --billing-account=BILLING_ACCOUNT_ID`.
  - Ask: is billing data exported to BigQuery? Who receives budget and anomaly alerts?
- **Expected state**: Few principals hold billing admin, through groups. Budgets and alerts exist per environment or project. Billing export is enabled, and alerts reach both finance and the platform team.
- **Evidence to collect**: Billing account IAM, budget list, alert recipients.
