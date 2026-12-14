# 0020 - Repository security gate

- **Status**: Implemented
- **Created**: 2026-12-11
- **Related**: [0008](0008-project-quality-and-cli-polish.md),
  [0006](0006-github-security-baseline.md), [0007](0007-github-actions-workflow-checks.md)

## Context

The repository's CodeQL default setup and polling gate are replaced with
explicit, credential-free pull-request scanning. Prowler's IaC severity flag
does not filter the resulting findings in the currently pinned version.

## Goals

- Make security analysis an independently required GitHub Actions status.
- Run workflow, Python and local infrastructure static analysis on PRs.
- Retire the native check that only identifies CodeQL configuration.

## Non-goals

- Live cloud or GitHub posture scans, or claiming equivalence to CodeQL.
- Uploading findings to GitHub code scanning.

## Requirements

- **REQ-0020-01**: PRs and pushes to main MUST run a `security` job with
  read-only contents permission, a finite timeout, and pinned dependencies.
- **REQ-0020-02**: The job MUST run zizmor offline on workflow files and Bandit
  on production Python source, blocking Bandit findings of medium or higher
  severity and confidence; qualifying findings or tool errors MUST fail the job.
- **REQ-0020-03**: The job MUST run Prowler's local IaC misconfiguration scan
  without credentials and MUST block high and critical failures. Lower-severity
  failures MUST be visible but not block. Invalid reports and scanner errors
  MUST fail closed.
- **REQ-0020-04**: `github.repo.code_scanning_enabled` and its CodeQL-specific
  API integration MUST be retired. Other GitHub checks MUST remain available.
- **REQ-0020-05**: The repository ruleset MUST require the `security` job
  instead of CodeQL, while preserving other rules and required checks.

## Design

The security job uses the locked project environment. A small runner invokes
Prowler and validates its OCSF output before applying the severity threshold;
it never interprets a scanner error as success. The CodeQL polling script and
its tests are removed. Documentation identifies the retired check and the
scanner coverage boundaries.

## Acceptance criteria

- [x] Security job runs on PRs including dependency updates.
- [x] Focused tests cover report errors and both sides of the IaC threshold.
- [x] The retired check is absent from the registry and catalog.
- [x] Live ruleset requires the new check and default setup is disabled.

## Test plan

- Run focused workflow, scanner runner and GitHub provider tests.
- Run each scanner locally and the repository quality gate.
- Verify the live ruleset and CodeQL default setup after configuration changes.

## Open questions

- None.
