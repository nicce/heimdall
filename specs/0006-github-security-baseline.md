# 0006 - GitHub organisation and repository security baseline

- **Status**: Implemented
- **Amended**: [0019](0019-native-check-retirement.md) retires several checks
  listed below in favor of Prowler or zizmor, with documented behavior differences.
- **Amended**: [0020](0020-repository-security-gate.md) retires the
  CodeQL-specific `github.repo.code_scanning_enabled` check without replacement.
- **Created**: 2026-10-08
- **Related**: roadmap step 6; specs [0001](0001-core-scaffold.md), [0007](0007-github-actions-workflow-checks.md),
  [0003](0003-gcp-foundation-checks.md), [0005](0005-gke-api-security-baseline.md);
  [manual checklist](../docs/manual-checks/github-actions.md);
  [CIS Software Supply Chain Security Guide v1.0](https://github.com/aquasecurity/chain-bench/blob/main/docs/CIS-Software-Supply-Chain-Security-Guide-v1.0.pdf);
  [GitHub Actions security hardening](https://docs.github.com/en/actions/security-for-github-actions/security-guides/security-hardening-for-github-actions);
  [OpenSSF Scorecard](https://github.com/ossf/scorecard/blob/main/docs/checks.md);
  [GitHub REST API](https://docs.github.com/en/rest)

## Context

Roadmap step 6 assesses the GitHub organisation, its repositories and the
GitHub Actions pipelines that build and deploy to GCP. It is delivered in two
specs: this one adds the GitHub provider, REST client and the organisation and
repository settings checks; [0007](0007-github-actions-workflow-checks.md)
adds static analysis of workflow files.

This spec uses read-only REST evidence only, with no cloning and no workflow
execution:

1. **Organisation settings**: two-factor requirement, base permissions, Actions
   policy, default `GITHUB_TOKEN` permissions.
2. **Repository settings**: branch protection and rulesets, secret scanning,
   Dependabot, code scanning, `CODEOWNERS`, `SECURITY.md`.

Everything else in the manual checklist (reviewer culture, third-party app
vetting, environment approver choice, provenance) stays manual.

Benchmark naming: the only CIS source verified for this spec is the **CIS
Software Supply Chain Security Guide v1.0 (June 2022)**. A separate "CIS GitHub
Benchmark" could not be located. This spec uses the Supply Chain Guide control
IDs, and the existing `CIS GitHub Benchmark v1.0.0` citations in the manual
checklists are corrected to match (REQ-0006-64).

## Goals

- Add `heimdall scan github` that evaluates one organisation and/or named
  repositories using a read-only token.
- Cover the CIS Software Supply Chain Security Guide v1.0 controls in sections
  1, 2 and 3 that are observable through organisation and repository REST
  settings.
- Evaluate branch protection **and** repository rulesets together, so that
  organisations using either mechanism are assessed correctly.
- Keep the core platform-agnostic: reuse `Check`, `Finding`, `Runner` and the
  reporters unchanged.
- Preserve fail-soft behaviour: a missing permission or a plan-gated feature
  yields `SKIPPED`/`ERROR` for that resource only.

## Non-goals

- Cloning repositories, executing workflows, or running `gh`, `git`, zizmor,
  actionlint, Scorecard or CodeQL. External scanner ingestion is future work.
- Parsing workflow files; see [0007](0007-github-actions-workflow-checks.md).
- GitHub Enterprise Server, enterprise-account-level settings, audit-log
  streaming and anything requiring GitHub Enterprise Cloud.
- OAuth app, GitHub App and personal-access-token governance (CIS 1.4.x).
- Inactive-user review (1.3.1), anomalous-behaviour tracking (1.3.13), IP allow
  lists (1.3.12), SSH certificates (1.3.11), approved-email invitation (1.3.6).
- Build environment and worker controls (2.1.x, 2.2.x); artifact signing, SBOM
  and provenance (2.4.1, 2.4.5, 2.4.6) — these require judgement and stay in
  the manual checklist.
- Modifying any GitHub setting, opening issues or PRs, or rotating secrets.
- Reading secret values. Only feature enablement is inspected.

## Requirements

### Packaging and API boundary

- **REQ-0006-01**: The GitHub provider MUST NOT add any runtime dependency or
  optional extra. The HTTP client MUST use the standard library only.
- **REQ-0006-02**: A `GithubApi` Protocol MUST define the read operations used
  by checks. `RestGithubApi` MUST implement it with `GET` requests only and MUST
  refuse any other HTTP method.
- **REQ-0006-03**: Check modules MUST consume `GithubApi` through a
  `GithubEnvironment` and MUST NOT import `urllib` or `subprocess` or invoke
  `gh`/`git`.
- **REQ-0006-04**: `GithubApi` MUST map failures to typed errors:
  `PermissionDeniedError` (403 without rate-limit headers), `NotFoundError`
  (404), `RateLimitedError` (403/429 with rate-limit exhaustion),
  `FeatureUnavailableError` (feature disabled or plan-gated), and a base
  `GithubApiError` for transport/5xx failures. Pagination via `Link` headers
  MUST be followed with a bounded page count.
- **REQ-0006-05**: The client MUST send the token only to the configured API
  host over HTTPS and MUST NOT forward the `Authorization` header on any
  redirect to a different host. Tokens MUST NOT appear in logs, findings,
  evidence or exception messages.

### Credentials and CLI

- **REQ-0006-10**: Credentials MUST come from the `GITHUB_TOKEN` or `GH_TOKEN`
  environment variable. The command MUST NOT accept a token on the command
  line. A missing token MUST exit 2 with a message naming the variables.
- **REQ-0006-11**: `heimdall scan github` MUST accept `--org ORG`,
  `--repo OWNER/REPO` (repeatable), `--exclude-repo GLOB` (repeatable),
  `--include-archived`, `--include-forks`, `--check`/`--exclude-check`,
  `--min-severity`, `--format`, `--output`, `--inline`, `--fail-on`, and
  `--min-approvals N` (default 2, following CIS 1.1.3). At least one of `--org` or `--repo` is
  required.
- **REQ-0006-12**: With `--org`, all repositories in the organisation MUST be
  scanned except archived repositories and forks unless the matching flag is
  set. `--repo` MUST add or, when `--org` is absent, select repositories. A
  requested repository that cannot be read MUST be a usage error rather than
  silently ignored.
- **REQ-0006-13**: Default output MUST follow the common rules: file
  `.reports/report-github-YYMMDD-HHMMSS.<extension>` unless `--inline` or
  `--output` is given.
- **REQ-0006-14**: `scan github` and `heimdall checks --provider github` MUST
  work with no optional extra installed.

### Execution and failure isolation

- **REQ-0006-20**: Organisation checks MUST run once per organisation and
  repository checks once per repository. A failure for one resource MUST NOT
  abort others.
- **REQ-0006-21**: `PermissionDeniedError` or an ambiguous `NotFoundError` on
  an admin-only endpoint MUST produce `ERROR` for that resource with a message
  naming the missing token permission. It MUST NOT be reported as `PASS` or
  `FAIL`.
- **REQ-0006-22**: `FeatureUnavailableError` (for example code scanning on a
  private repository without GitHub Code Security) MUST produce `SKIPPED`.
- **REQ-0006-23**: `RateLimitedError` MUST produce `ERROR` including the reset
  time. The runner SHOULD stop issuing requests for the remainder of the
  scan once the primary limit is exhausted rather than retrying in a loop.
- **REQ-0006-24**: An absent or null field MUST NOT be treated as secure
  unless the GitHub API contract defines the omitted value as the secure
  default; otherwise the check MUST return `SKIPPED` with the missing field in
  sanitized evidence.
- **REQ-0006-25**: Findings MUST include the canonical resource
  (`orgs/ORG` or `repos/OWNER/REPO`) and minimal sanitized evidence, never full API payloads or file contents.

### Branch protection and rulesets

- **REQ-0006-30**: Branch checks MUST evaluate the repository default branch.
  A requirement is satisfied when it is enforced by classic branch protection
  **or** by an active ruleset targeting that branch (effective rules from
  `GET /repos/{owner}/{repo}/rules/branches/{branch}`). Rulesets in
  `evaluate` (dry-run) or `disabled` mode MUST NOT count as enforcement.
- **REQ-0006-31**: Bypass actors defined on an active ruleset, and a classic
  protection with `enforce_admins` disabled, MUST be treated as administrators
  being exempt for `github.repo.branch_admins_not_exempt`.
- **REQ-0006-32**: A repository with an empty default branch or no protection
  and no rulesets MUST `FAIL` the protection checks with evidence naming the
  branch, not `ERROR`.

### Coverage and honesty

- **REQ-0006-50**: Documentation MUST state that these checks assess
  configuration, not code quality, and that enabled scanners do not prove that
  findings are absent or triaged.
- **REQ-0006-51**: Controls in CIS Software Supply Chain Security Guide v1.0
  not covered by a check MUST remain mapped to the manual checklist or be
  marked not assessable through the GitHub API; no uncovered control may be
  reported as `PASS`.

### Documentation and permissions

- **REQ-0006-60**: `docs/controls.md` MUST list every registered GitHub check
  with severity and references; documentation consistency tests MUST cover the
  `github` provider.
- **REQ-0006-61**: `docs/permissions.md` MUST document the minimum read-only
  fine-grained token permissions per endpoint group, which endpoints need
  organisation-owner or repository-admin rights, and which features need a paid
  plan. It MUST state that no write permission is required.
- **REQ-0006-62**: The README MUST document `scan github`, token handling and
  the configuration-only scope.
- **REQ-0006-63**: The roadmap MUST mark point 6 as partially complete until
  [0007](0007-github-actions-workflow-checks.md) is also implemented.
- **REQ-0006-64**: Every `CIS GitHub Benchmark v1.0.0` citation in
  `docs/manual-checks/*.md` MUST be replaced with the corresponding
  `CIS Software Supply Chain Security Guide v1.0` section, and the benchmark
  version line MUST name that guide. Section numbers MUST be re-verified
  against the guide's table of contents.

## Check catalog

All checks use `provider="github"`. `Ref` uses the CIS Software Supply Chain
Security Guide v1.0 numbering (`CIS SSC`), OpenSSF Scorecard check names
(`SC`) and GitHub hardening guidance (`GH`). Workflow checks are in
[0007](0007-github-actions-workflow-checks.md).

### Organisation (`scope="org"`)

| Check ID | Ref | Severity | Required evaluation |
|----------|-----|----------|---------------------|
| `github.org.two_factor_required` | CIS SSC 1.3.5 | CRITICAL | PASS when `two_factor_requirement_enabled` is true. |
| `github.org.base_permission_restricted` | CIS SSC 1.3.8 | HIGH | PASS when `default_repository_permission` is `read` or `none`. |
| `github.org.owner_count` | CIS SSC 1.3.3 | MEDIUM | PASS for 2–5 owners; WARN for 1 or more than 5. |
| `github.org.repo_creation_restricted` | CIS SSC 1.2.2 | LOW | PASS when members cannot create public repositories. |
| `github.org.team_creation_restricted` | CIS SSC 1.3.2 | LOW | PASS when `members_can_create_teams` is false. |
| `github.org.actions_allowed_actions_restricted` | CIS SSC 3.2.1; GH | HIGH | FAIL when `allowed_actions` is `all`; PASS for `selected` or `local_only`. |
| `github.org.actions_sha_pinning_required` | CIS SSC 2.4.2, 3.1.7 | MEDIUM | Retired; see [0019](0019-native-check-retirement.md). |
| `github.org.actions_default_token_read_only` | CIS SSC 2.3.5; SC Token-Permissions | HIGH | PASS when `default_workflow_permissions` is `read`. |
| `github.org.actions_cannot_approve_prs` | CIS SSC 1.1.3; GH | HIGH | PASS when `can_approve_pull_request_reviews` is false. |

### Repository (`scope="repo"`)

| Check ID | Ref | Severity | Required evaluation |
|----------|-----|----------|---------------------|
| `github.repo.default_branch_protected` | CIS SSC 1.1.x; SC Branch-Protection | HIGH | PASS when the default branch has classic protection or an active ruleset. |
| `github.repo.pr_approvals_required` | CIS SSC 1.1.3; SC Code-Review | HIGH | PASS when approvals ≥ `--min-approvals`; FAIL when no PR is required; WARN when below the minimum. |
| `github.repo.stale_reviews_dismissed` | CIS SSC 1.1.4 | MEDIUM | PASS when new commits dismiss stale approvals. |
| `github.repo.codeowners_present` | CIS SSC 1.1.6 | MEDIUM | PASS when `CODEOWNERS` exists at `.github/`, root or `docs/`. |
| `github.repo.code_owner_review_required` | CIS SSC 1.1.7 | MEDIUM | PASS when code-owner review is required. |
| `github.repo.status_checks_required` | CIS SSC 1.1.9 | MEDIUM | PASS when at least one required status check is configured. |
| `github.repo.branch_up_to_date_required` | CIS SSC 1.1.10 | LOW | PASS when strict status checks are required. |
| `github.repo.conversation_resolution_required` | CIS SSC 1.1.11 | LOW | PASS when resolution of open conversations is required. |
| `github.repo.signed_commits_required` | CIS SSC 1.1.12 | LOW | PASS when signed commits are required. |
| `github.repo.linear_history_required` | CIS SSC 1.1.13 | LOW | PASS when linear history is required. |
| `github.repo.branch_admins_not_exempt` | CIS SSC 1.1.14 | HIGH | PASS when admins and bypass actors cannot skip the rules (REQ-0006-31). |
| `github.repo.force_push_denied` | CIS SSC 1.1.16 | HIGH | PASS when force pushes are denied on the default branch. |
| `github.repo.branch_deletion_denied` | CIS SSC 1.1.17 | MEDIUM | PASS when deleting the default branch is denied. |
| `github.repo.security_policy_present` | CIS SSC 1.2.1; SC Security-Policy | LOW | Public repositories only: PASS when `SECURITY.md` exists; private repositories are `SKIPPED`. |
| `github.repo.inactive_not_archived` | CIS SSC 1.2.7 | LOW | WARN when the repository is active (not archived) and last pushed more than 12 months ago. |
| `github.repo.secret_scanning_enabled` | CIS SSC 1.5.1 | HIGH | PASS when secret scanning is enabled; `SKIPPED` when plan-gated. |
| `github.repo.push_protection_enabled` | CIS SSC 1.5.1; GH | HIGH | PASS when secret-scanning push protection is enabled. |
| `github.repo.code_scanning_enabled` | CIS SSC 1.5.4 | MEDIUM | PASS when code scanning default setup is configured; `SKIPPED` when plan-gated. Advanced-setup workflows are not detected here (see 0007). |
| `github.repo.dependabot_alerts_enabled` | CIS SSC 1.5.5, 3.2.2; SC Vulnerabilities | HIGH | PASS when vulnerability alerts are enabled. |
| `github.repo.dependency_updates_configured` | CIS SSC 3.2.2; SC Dependency-Update-Tool | LOW | PASS when `.github/dependabot.yml` (or Renovate config) exists. |
| `github.repo.actions_default_token_read_only` | CIS SSC 2.3.5; SC Token-Permissions | HIGH | PASS when the repository default `GITHUB_TOKEN` permission is `read`. |

## Design

### Modules

```text
src/heimdall/providers/github/
├── __init__.py
├── errors.py          # typed errors (no third-party imports)
├── api.py             # GithubApi Protocol
├── rest.py            # RestGithubApi (urllib, GET only, redirect-safe)
├── environment.py     # org/repo discovery and canonical IDs
├── rules.py           # unify branch protection + rulesets into one model
└── checks/
    ├── __init__.py
    ├── base.py        # GithubCheck: per_org / per_repo
    ├── org.py
    ├── repo.py
    └── branch.py
```

`tests/providers/github/fake.py` mirrors `tests/providers/gcp/fake.py` and
serves recorded, sanitized fixtures.

### Unified branch rules

`rules.py` converts classic protection and ruleset effective rules into one
immutable `BranchRules` (approvals, dismiss-stale, code-owner review, required
checks, strict, signed commits, linear history, force-push denied, deletion
denied, admin-exempt). Each branch check reads that model, which keeps check
code independent of which mechanism the organisation uses. Field mappings are
confirmed against the REST docs when implemented and covered by fixtures.

### Authentication and transport

`RestGithubApi` builds `https://api.github.com` URLs only, sets
`Authorization: Bearer`, `Accept: application/vnd.github+json` and
`X-GitHub-Api-Version`, and installs a redirect handler that drops
`Authorization` when the host changes. Rate-limit headers drive
`RateLimitedError`.

### Error handling

Reuses the GCP pattern (`per_org`, `per_repo` wrappers):
typed API errors become `SKIPPED` or `ERROR` for that resource only. GitHub
returns 404 for some admin-only endpoints when the token lacks rights; the
wrapper reports this as a permission `ERROR` unless the response body states
the feature or branch protection is simply absent.

### Severity and false-positive stance

Heuristic checks (`inactive_not_archived`, `owner_count`) use `WARN`, not `FAIL`, where the API cannot prove a violation.

## Acceptance criteria

- [ ] All `MUST` requirements have at least one test referencing their ID.
- [ ] Every check has PASS, FAIL, permission-denied and unavailable-feature
      tests using fixtures, with no live GitHub calls.
- [ ] Branch rules are covered for classic protection only, rulesets only, both,
      and neither; including dry-run rulesets and bypass actors.
- [ ] Redirect handling is tested to prove the token is never forwarded to
      another host.
- [ ] `heimdall checks --provider github` and `scan github` work with no extra.
- [ ] Manual-check docs cite the Supply Chain Guide with re-verified sections.
- [ ] The full quality gate passes and related docs are updated.

## Test plan

- Fake `GithubApi` with canned responses and injectable typed errors.
- Unit tests for `RestGithubApi` against a stub opener: GET-only, pagination,
  error mapping, rate limiting, redirect host stripping, token redaction.
- Table-driven check tests with secure and insecure fixtures.
- CLI tests: token from env only, `--repo` usage errors, default
  `.reports/report-github-…` path, inline output, missing token.
- Documentation consistency tests extended to the `github` provider, plus a
  test that no `CIS GitHub Benchmark` citation remains.

## Open questions

- None. Decisions recorded 2026-10-08: cite the CIS Software Supply Chain
  Security Guide v1.0 and fix the manual docs; split workflow analysis into
  0007; use standard-library `urllib`; default `--min-approvals` is 2; target
  organisations may be on mixed plans, so plan-gated checks return `SKIPPED`
  and the report summary makes the count visible.
