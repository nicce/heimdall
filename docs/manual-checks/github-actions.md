# Manual review: GitHub & GitHub Actions

Covers the GitHub organisation, repositories and CI/CD with GitHub Actions, including how pipelines authenticate to and deploy into GCP.

**Benchmark versions**: CIS Software Supply Chain Security Guide v1.0 (June 2022); GitHub Docs – security hardening for GitHub Actions; OpenSSF Scorecard v5; SLSA v1.0. Confirm control IDs against the benchmark version you are assessing.

Placeholders: `ORG`, `OWNER/REPO`, `POOL`, `PROVIDER`, `PROJECT_NUMBER`. `gh api` commands need a token with read access to organisation administration. Run them as an organisation owner or with a fine-grained token that has read-only administration permissions.

## Organisation governance & identity

### `manual.github.actions.org_owners` – Organisation owners are few, named and protected

- **Severity**: HIGH
- **References**: CIS Software Supply Chain Security Guide v1.0 §1.3 (contribution access); GitHub Docs – roles in an organisation
- **Why it matters**: Org owners can change every security setting, add members, read every repository and delete audit evidence through settings changes.
- **How to verify**:
  - `gh api "orgs/ORG/members?role=admin" --paginate --jq '.[].login'`.
  - Ask: are owner accounts personal accounts of named employees? Are there shared or bot accounts with owner rights? How are owner changes approved?
- **Expected state**: Two to five named owners, with no shared accounts. Day-to-day administration uses less privileged roles (security manager, custom organisation roles). Owner changes are approved and alerted on.
- **Evidence to collect**: Owner list with justification, owner change alert configuration.

### `manual.github.actions.sso_and_mfa` – SSO and 2FA are enforced and offboarding is automated

- **Severity**: CRITICAL
- **References**: CIS Software Supply Chain Security Guide v1.0 §1.3 (contribution access – MFA, SSO); GitHub Docs – SAML SSO and Enterprise Managed Users
- **Why it matters**: Developer accounts that outlive employment or lack MFA are a direct route to source code, secrets and deployment pipelines.
- **How to verify**:
  - `gh api orgs/ORG --jq '{two_factor_requirement_enabled}'`. Heimdall reports an org-scoped `SKIPPED` or `ERROR` when this setting is unavailable; an absent Prowler result alone is not evidence that MFA is enabled.
  - Org settings → Authentication security: SAML SSO enabled and required. For Enterprise Managed Users, check the IdP configuration and SCIM provisioning.
  - Sample three recent leavers and confirm they were removed from the org.
- **Expected state**: 2FA is required (ideally passkeys or security keys). SAML SSO is enforced, or Enterprise Managed Users are provisioned via SCIM from the corporate IdP. Leavers lose access automatically.
- **Evidence to collect**: Org authentication settings, SCIM configuration, leaver sample results.

### `manual.github.actions.base_permissions` – Base permissions and team access follow least privilege

- **Severity**: HIGH
- **References**: CIS Software Supply Chain Security Guide v1.0 §1.3 (contribution access); GitHub Docs – setting base permissions for an organisation
- **Why it matters**: A permissive base permission gives every member write access to every repository, including the IaC and deployment repositories.
- **How to verify**:
  - `gh api orgs/ORG --jq '{default_repository_permission, members_can_create_public_repositories, members_can_fork_private_repositories}'`.
  - `gh api orgs/ORG/outside_collaborators --paginate --jq '.[].login'`.
  - For sensitive repositories: `gh api repos/OWNER/REPO/teams` and `gh api "repos/OWNER/REPO/collaborators?affiliation=direct"`.
- **Expected state**: Base permission is `read` or `none`. Access is granted through teams. Members can't create public repositories or fork private ones. Outside collaborators are reviewed periodically and have an expiry or justification.
- **Evidence to collect**: Org settings output, outside collaborator list with justification, team access for critical repositories.

### `manual.github.actions.repository_ownership` – Repositories have owners and correct visibility

- **Severity**: MEDIUM
- **References**: CIS Software Supply Chain Security Guide v1.0 §1.2 (repository management)
- **Why it matters**: Abandoned repositories with stale workflows and secrets, or repositories made public by mistake, leak code and credentials.
- **How to verify**:
  - `gh repo list ORG --limit 1000 --json name,visibility,isArchived,pushedAt`.
  - Check for a `CODEOWNERS` file in critical repositories.
  - Ask: who approves making a repository public? How are inactive repositories archived?
- **Expected state**: Every active repository has an owning team and a CODEOWNERS file. Public repositories are intentional and approved. Repositories inactive for more than 12 months are archived, and their secrets and environments are removed.
- **Evidence to collect**: Repository inventory with visibility and last push date, public repository approvals.

## Source protection

### `manual.github.actions.branch_protection` – Default and release branches are protected by rulesets

- **Severity**: HIGH
- **References**: CIS Software Supply Chain Security Guide v1.0 §1.1 (code changes); OpenSSF Scorecard – Branch-Protection, Code-Review
- **Why it matters**: Without enforced review and status checks, one compromised account can push malicious code straight to a branch that deploys to production.
- **How to verify**:
  - `gh api orgs/ORG/rulesets` and `gh api repos/OWNER/REPO/rulesets` (plus legacy `gh api repos/OWNER/REPO/branches/main/protection`).
  - `gh api repos/OWNER/REPO/rules/branches/main` for the effective rules.
  - Check bypass actors and whether admins can bypass.
- **Expected state**: Org-level rulesets protect default and release branches across all repositories: pull requests required, ≥ 1 approval (≥ 2 for IaC and deployment repositories), stale approvals dismissed on push, CODEOWNERS review required, required status checks, no force pushes or deletions, and bypass limited to a break-glass role with alerting. Tags used for releases are also protected.
- **Evidence to collect**: Ruleset export, bypass actor list, sample of the effective rules for critical repositories.

### `manual.github.actions.review_practice` – Code review is meaningful and bypasses are audited

- **Severity**: MEDIUM
- **References**: CIS Software Supply Chain Security Guide v1.0 §1.1 (code changes); OpenSSF Scorecard – Code-Review
- **Why it matters**: Required reviews can be undermined by rubber-stamping, self-approval through a second account, or routine use of bypass.
- **How to verify**:
  - Sample ten recently merged PRs in critical repositories: who reviewed, review depth, time to approve.
  - Audit log search for ruleset bypasses: org settings → Audit log → `action:protected_branch.policy_override` and `action:repository_ruleset`.
  - Ask: are bots or automation accounts allowed to approve PRs?
- **Expected state**: Reviews come from someone other than the author with relevant expertise. Bypasses are rare, justified and reviewed. Automation accounts can't approve their own changes.
- **Evidence to collect**: PR sample notes, bypass audit log extract.

## GitHub Actions security

### `manual.github.actions.workflow_permissions` – GITHUB_TOKEN is read-only by default and scoped per job

- **Severity**: HIGH
- **References**: CIS Software Supply Chain Security Guide v1.0 §2.3 (pipeline instructions); GitHub Docs – security hardening for GitHub Actions; OpenSSF Scorecard – Token-Permissions
- **Why it matters**: A write-scoped `GITHUB_TOKEN` in a compromised step can push code, create releases or approve pull requests.
- **How to verify**:
  - `gh api orgs/ORG/actions/permissions/workflow` (`default_workflow_permissions`, `can_approve_pull_request_reviews`).
  - In each repository: `grep -rn "permissions:" .github/workflows/` and look for workflows without a top-level `permissions:` block or with `write-all`.
- **Expected state**: The org default is `read`. Actions can't approve pull requests. Every workflow declares minimal `permissions:` at the top level (often `contents: read`) and raises them only on the jobs that need it.
- **Evidence to collect**: Org workflow permission settings, list of workflows missing `permissions:` or using broad scopes.

### `manual.github.actions.untrusted_input` – Workflows don't run untrusted code or input with privileges

- **Severity**: CRITICAL
- **References**: GitHub Docs – security hardening for GitHub Actions (script injection, `pull_request_target`); OpenSSF Scorecard – Dangerous-Workflow; CIS Software Supply Chain Security Guide v1.0 §2.3
- **Why it matters**: `pull_request_target` and `workflow_run` run with secrets and a write token. If they check out and run fork code, or put attacker-controlled values like `${{ github.event.pull_request.title }}` into `run:`, an external contributor can steal secrets or push code.
- **How to verify**:
  - `grep -rnE "pull_request_target|workflow_run|issue_comment" .github/workflows/`.
  - For those workflows, check for `actions/checkout` with `ref: ${{ github.event.pull_request.head.sha }}` or similar.
  - `grep -rnE '\$\{\{\s*github\.event\.(issue|pull_request|comment|review|head_commit|commits)' .github/workflows/` and check whether matches appear inside `run:` blocks.
  - Org settings → Actions → fork pull request workflows: approval required for outside contributors.
- **Expected state**: Privileged triggers never check out or run PR head code. Untrusted event fields are passed through `env:` and quoted, never interpolated directly into scripts. Fork PR workflows from outside contributors need approval, and fork workflows don't get secrets.
- **Evidence to collect**: List of privileged-trigger workflows with analysis, grep results with dispositions, fork PR settings.

### `manual.github.actions.third_party_actions` – Third-party actions are allowlisted and pinned

- **Severity**: HIGH
- **References**: CIS Software Supply Chain Security Guide v1.0 §3 (dependencies); GitHub Docs – using third-party actions; OpenSSF Scorecard – Pinned-Dependencies
- **Why it matters**: Actions run with the job's token and secrets. A compromised or retagged action (as in the `tj-actions/changed-files` incident) runs attacker code in every pipeline that uses it.
- **How to verify**:
  - `gh api orgs/ORG/actions/permissions` and `gh api orgs/ORG/actions/permissions/selected-actions`.
  - `grep -rhoE "uses: [^ ]+" .github/workflows/ | sort | uniq -c`, flagging references not pinned to a 40-character commit SHA.
  - Ask: how are new actions vetted? Is Dependabot configured for the `github-actions` ecosystem?
- **Expected state**: Allowed actions are limited to GitHub-owned, verified creators and an explicit allowlist. All third-party actions are pinned to a full commit SHA (with a version comment) and updated by Dependabot. New actions go through a lightweight review.
- **Evidence to collect**: Actions policy settings, inventory of used actions with pinning status, Dependabot configuration.

### `manual.github.actions.self_hosted_runners` – Self-hosted runners are isolated and ephemeral

- **Severity**: HIGH
- **References**: CIS Software Supply Chain Security Guide v1.0 §2.2 (build worker); GitHub Docs – security hardening for self-hosted runners
- **Why it matters**: Persistent runners keep state between jobs, so one malicious job can backdoor later builds or steal credentials from the runner host and its cloud identity.
- **How to verify**:
  - `gh api orgs/ORG/actions/runners --paginate` and `gh api orgs/ORG/actions/runner-groups`.
  - Check runner group repository access and whether public repositories can use them.
  - Ask: are runners ephemeral (Actions Runner Controller, just-in-time runners)? What network access and cloud identity does the runner host have?
- **Expected state**: GitHub-hosted runners are preferred. Self-hosted runners are ephemeral (one job per runner) and in groups limited to specific repositories, never available to public repositories. They are network-isolated and use a least-privilege workload identity with no static credentials.
- **Evidence to collect**: Runner and runner group inventory, runner architecture description, runner identity permissions.

### `manual.github.actions.secrets_and_environments` – Secrets are scoped and production deploys need approval

- **Severity**: HIGH
- **References**: CIS Software Supply Chain Security Guide v1.0 §2.4 (pipeline integrity), §5 (deployment); GitHub Docs – using environments for deployment
- **Why it matters**: Org-wide or repository-wide secrets can be read by any workflow on any branch. Without environment protection, anyone who can push a branch can deploy to production.
- **How to verify**:
  - `gh api orgs/ORG/actions/secrets --jq '.secrets[] | {name, visibility}'`.
  - `gh api repos/OWNER/REPO/environments --jq '.environments[] | {name, protection_rules, deployment_branch_policy}'`.
  - `gh api repos/OWNER/REPO/actions/secrets` and `gh api repos/OWNER/REPO/environments/ENV/secrets`.
  - Ask: are any GCP service account keys stored as secrets? How are secrets rotated?
- **Expected state**: Production credentials and configuration are environment secrets. Production environments require reviewers (not the PR author) and only deploy from protected branches or tags. Org secrets are limited to selected repositories. No GCP service account keys are stored; OIDC is used instead.
- **Evidence to collect**: Secret inventory (names and scope only, **never values**), environment protection configuration.

### `manual.github.actions.oidc_to_gcp` – GitHub OIDC federation to GCP is tightly scoped

- **Severity**: CRITICAL
- **References**: Google Cloud – best practices for Workload Identity Federation (deployment pipelines); GitHub Docs – configuring OpenID Connect in Google Cloud Platform; CIS GCP v5.0.0 §1
- **Why it matters**: A workload identity provider that trusts all of `token.actions.githubusercontent.com` without attribute conditions lets **any** GitHub repository, including an attacker's, impersonate your deployment service accounts.
- **How to verify**:
  - `gcloud iam workload-identity-pools providers describe PROVIDER --workload-identity-pool=POOL --location=global --project=PROJECT_ID --format="yaml(attributeMapping,attributeCondition)"`.
  - `gcloud iam service-accounts get-iam-policy SA_EMAIL --format=json` and check the `principalSet://` members bound to `roles/iam.workloadIdentityUser`.
  - Ask: are separate service accounts used per repository and environment? Do production service accounts require an `environment` claim?
- **Expected state**: Every provider has an `attributeCondition` that restricts at least `repository_owner_id` (immutable IDs, not names) and preferably `repository_id`. Production impersonation is limited to protected refs or environments (for example `assertion.environment == 'production'`). Each pipeline has its own least-privilege service account. Pool and provider configuration is managed in IaC.
- **Evidence to collect**: Provider configuration, service account IAM policies, mapping of repository and environment to service account.

### `manual.github.actions.third_party_apps_and_tokens` – GitHub Apps, OAuth apps and tokens are governed

- **Severity**: HIGH
- **References**: CIS Software Supply Chain Security Guide v1.0 §1.4 (third-party); GitHub Docs – managing fine-grained personal access tokens policy
- **Why it matters**: Integrations and personal access tokens often hold broad, long-lived access to every repository and bypass SSO and review controls.
- **How to verify**:
  - `gh api orgs/ORG/installations --jq '.installations[] | {app_slug, repository_selection, permissions}'`.
  - Org settings → Third-party access → OAuth app policy (access restrictions enabled).
  - Org settings → Personal access tokens: classic token access, fine-grained token approval and maximum lifetime.
  - `gh api "orgs/ORG/personal-access-tokens" --paginate` (fine-grained tokens with access).
  - Inventory deploy keys on critical repositories: `gh api repos/OWNER/REPO/keys`.
- **Expected state**: Installed apps are reviewed, have an owner and use minimal permissions and repository selection. OAuth app access restrictions are on. Classic PATs are blocked or restricted. Fine-grained PATs need approval and have a maximum lifetime. Deploy keys are read-only unless justified.
- **Evidence to collect**: App installation inventory, PAT and OAuth policy screenshots, deploy key list.

## Code & artifact integrity

### `manual.github.actions.code_security_features` – Code security features are enabled and findings are triaged

- **Severity**: HIGH
- **References**: CIS Software Supply Chain Security Guide v1.0 §1.5 (code risks), §3 (dependencies); GitHub Docs – GitHub Advanced Security
- **Why it matters**: Secret scanning, push protection, dependency alerts and code scanning only help if they are enabled everywhere and someone acts on the alerts.
- **How to verify**:
  - `gh api orgs/ORG/code-security/configurations` and check which configuration is attached to which repositories.
  - `gh api "orgs/ORG/secret-scanning/alerts?state=open" --paginate --jq 'length'`, plus the same for `dependabot/alerts` and `code-scanning/alerts`.
  - Ask: who triages alerts, and within what SLAs? How are push protection bypasses reviewed?
- **Expected state**: Secret scanning with push protection, Dependabot alerts and security updates, and code scanning are enabled on all active repositories through an enforced security configuration. Alerts have owners and SLAs, and push protection bypasses are reviewed.
- **Evidence to collect**: Security configuration assignments, open alert counts by type and age, triage SLA document.

### `manual.github.actions.artifact_provenance` – Build artifacts carry verifiable provenance

- **Severity**: MEDIUM
- **References**: CIS Software Supply Chain Security Guide v1.0 §4 (artifacts); SLSA v1.0 build track; GitHub Docs – using artifact attestations; Google Cloud – Binary Authorization
- **Why it matters**: Without provenance, nobody can confirm that a production image was built from reviewed source by the trusted pipeline rather than pushed directly by an attacker.
- **How to verify**:
  - Check build workflows for `actions/attest-build-provenance` or Sigstore/cosign signing.
  - `gh attestation verify oci://IMAGE_REF --owner ORG` for a production image.
  - Ask: is provenance verified at deploy time (Binary Authorization, policy controller)? What SLSA build level is targeted?
- **Expected state**: Release artifacts and images are built only by CI on GitHub-hosted or hardened ephemeral runners, with signed provenance attestations. Deployment to production verifies the attestation, which meets at least SLSA Build L2.
- **Evidence to collect**: Workflow excerpts, attestation verification output, deploy-time verification policy.

### `manual.github.actions.deployment_process` – Deployments are separated from untrusted CI

- **Severity**: HIGH
- **References**: CIS Software Supply Chain Security Guide v1.0 §5 (deployment); GitHub Docs – security hardening for GitHub Actions
- **Why it matters**: If the workflows that build untrusted pull requests also hold deployment credentials, any contributor can deploy. Manual or out-of-band deployments skip every control in the pipeline.
- **How to verify**:
  - Map each workflow to its trigger, the environment it uses and the credentials it can reach.
  - Ask: can production be changed outside the pipeline (for example `kubectl apply` by engineers, or console changes)? How are rollbacks done? Who approves a production release?
  - Cross-check GKE and GCP audit logs for production changes made by human principals.
- **Expected state**: CI workflows for pull requests have no deployment credentials. Deployment workflows run only from protected branches or tags, through protected environments with approval. Human write access to production is break-glass only. Rollback is documented and tested.
- **Evidence to collect**: Workflow-to-credential map, release approval records, audit log sample of production changes.

### `manual.github.actions.audit_log_monitoring` – GitHub audit logs are retained and monitored

- **Severity**: MEDIUM
- **References**: CIS Software Supply Chain Security Guide v1.0 §1.3 (contribution access); GitHub Docs – streaming the audit log for your enterprise
- **Why it matters**: Changes to rulesets, owners, apps or Actions policy are high-value attacker actions. Without streaming and alerting, they can't be detected or investigated after the built-in retention period.
- **How to verify**:
  - Enterprise settings → Audit log → Log streaming: destination configured and healthy.
  - Ask: which events are alerted on? Is Git events logging enabled? How long are logs kept?
- **Expected state**: The audit log is streamed to the SIEM and kept according to policy. Alerts exist for owner and role changes, ruleset and branch protection changes, Actions policy changes, new app installations, repository visibility changes and push protection bypasses.
- **Evidence to collect**: Streaming configuration, list of alert rules, retention setting.
