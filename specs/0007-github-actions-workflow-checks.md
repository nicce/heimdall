# 0007 - GitHub Actions workflow static checks

- **Status**: Accepted
- **Created**: 2026-10-08
- **Related**: roadmap step 6; specs [0001](0001-core-scaffold.md),
  [0006](0006-github-security-baseline.md) (provider, REST client, rules);
  [manual checklist](../docs/manual-checks/github-actions.md);
  [GitHub Actions security hardening](https://docs.github.com/en/actions/security-for-github-actions/security-guides/security-hardening-for-github-actions);
  [OpenSSF Scorecard](https://github.com/ossf/scorecard/blob/main/docs/checks.md);
  [zizmor](https://github.com/zizmorcore/zizmor);
  [actionlint](https://github.com/rhysd/actionlint);
  [CIS Software Supply Chain Security Guide v1.0](https://github.com/aquasecurity/chain-bench/blob/main/docs/CIS-Software-Supply-Chain-Security-Guide-v1.0.pdf)

## Context

Workflow files define what runs with repository secrets, a `GITHUB_TOKEN` and,
for GCP deployments, federated cloud credentials. Misconfigured workflows are
a common route from a pull request or issue comment to production. Spec 0006
covers organisation and repository settings; this spec statically analyses the
workflow files themselves using the same read-only client.

## Goals

- Read `.github/workflows/*.yml` through the REST contents API and evaluate
  each file without cloning or executing anything.
- Integrate `zizmor` for security-focused workflow analysis and `actionlint`
  for workflow and expression validation.
- Normalize tool findings into the existing deterministic finding and report
  model without reimplementing their analyzers.
- Extend `github.repo.code_scanning_enabled` (0006) to recognise advanced-setup
  CodeQL workflows.

## Non-goals

- Full expression evaluation, data-flow analysis or taint tracking.
- Reusable workflows from other repositories (only the `uses:` reference is
  assessed), composite action contents, and workflow run history.
- Artifact signing, SBOM and provenance detection (manual checklist).
- Scorecard integration, which remains an optional future repository-level
  supply-chain enhancement.
- Modifying workflows.

## Requirements

### Packaging

- **REQ-0007-01**: Workflow analysis MUST invoke pinned, externally managed
  `zizmor` and `actionlint` executables. The tools MUST NOT be downloaded or
  installed during a scan.
- **REQ-0007-02**: Workflow checks MUST use `GithubApi` from 0006 and add only
  read (`GET`) operations for listing and fetching workflow files.
- **REQ-0007-03**: `scan github` MUST still run the 0006 checks when either
  external executable is unavailable. The affected workflow checks MUST
  produce `SKIPPED` findings with an installation hint, not a false `PASS`.
- **REQ-0007-04**: The integration MUST record the executable name and exact
  version in scan metadata or finding evidence.
- **REQ-0007-05**: The integration MUST execute tools without repository
  credentials or GitHub tokens in their environment.
- **REQ-0007-06**: Each tool invocation MUST use a finite timeout and bounded
  stdout/stderr capture. Timeout, non-zero exit and invalid machine-readable
  output MUST produce explicit `ERROR` findings.

### Loading and parsing

- **REQ-0007-10**: Workflows MUST be listed from `.github/workflows` on the
  default branch and provided to both tools without cloning or executing
  repository code. Only `.yml` and `.yaml` files are considered.
- **REQ-0007-11**: The integration MUST use each tool's supported machine
  readable output and MUST preserve the native rule or diagnostic identifier.
- **REQ-0007-12**: Files larger than 1 MiB, tool parse failures or unsupported
  workflow syntax MUST yield an `ERROR` finding for that file without
  aborting analysis of other files.
- **REQ-0007-13**: Repositories with no `.github/workflows` directory MUST yield
  `SKIPPED` for workflow checks, never `PASS`.
- **REQ-0007-14**: Workflow content MUST NOT be executed, rendered or logged.
  Evidence MUST contain only the tool, native rule or diagnostic identifier,
  offending key, job name and the literal `uses:` string or expression,
  truncated to 200 characters.
- **REQ-0007-15**: Findings MUST use the resource
  `repos/OWNER/REPO/.github/workflows/FILE`.

### Classification

- **REQ-0007-20**: `uses:` references MUST be classified as `local` (`./…`),
  `docker` (`docker://…`) or `remote` (`owner/repo[/path]@ref`). Only `remote`
  references need SHA pinning; `docker` references MUST be pinned by
  `@sha256:` digest.
- **REQ-0007-21**: A remote reference is pinned only when the ref is a 40-hex
  commit SHA. Tags and branches (including `v4`, `main`) MUST NOT count as
  pinned.
- **REQ-0007-22**: Untrusted contexts MUST be an explicit allow-list that at
  minimum includes `github.event.issue.title/body`,
  `github.event.pull_request.title/body/head.ref/head.label`,
  `github.event.comment.body`, `github.event.review.body`,
  `github.event.head_commit.message/author.email/author.name` and
  `github.head_ref`.
- **REQ-0007-23**: Script-injection analysis MUST inspect only `run:` steps and
  `actions/github-script` `script:` inputs, and MUST NOT flag interpolation
  into `env:` values.

### Coverage and honesty

- **REQ-0007-30**: Documentation MUST state that these are static, heuristic
  checks. A passing result MUST NOT be presented as proof that a workflow is
  safe.
- **REQ-0007-31**: Heuristics that cannot prove a violation MUST return `WARN`,
  not `FAIL`.

### Documentation

- **REQ-0007-40**: `docs/controls.md` MUST list every workflow check with
  severity and references; `docs/permissions.md` MUST list `Contents: read`.
- **REQ-0007-41**: The roadmap MUST mark point 6 complete only when this spec
  and 0006 are both implemented.

## Check catalog

All checks use `provider="github"` and `scope="actions"`.

| Check ID | Ref | Severity | Required evaluation |
|----------|-----|----------|---------------------|
| `github.actions.permissions_declared` | CIS SSC 2.3.5; SC Token-Permissions | MEDIUM | FAIL when neither the workflow nor every job declares `permissions:`; FAIL on `write-all`. |
| `github.actions.actions_pinned_by_sha` | CIS SSC 2.4.2, 3.1.7; SC Pinned-Dependencies | HIGH | FAIL for each unpinned remote `uses:` and each docker image without a digest. |
| `github.actions.no_dangerous_triggers` | GH; SC Dangerous-Workflow | CRITICAL | FAIL when `pull_request_target` or `workflow_run` checks out or runs code from the PR head. |
| `github.actions.no_script_injection` | GH; SC Dangerous-Workflow | HIGH | FAIL when an untrusted context is interpolated into a `run:` step or github-script (REQ-0007-22/23). |
| `github.actions.self_hosted_runner_risk` | CIS SSC 2.2.1; GH | HIGH | FAIL when a public repository uses `self-hosted`; WARN for private repositories (ephemerality is not visible in YAML). |
| `github.actions.gcp_no_service_account_key` | GH; CIS GCP 1.4 | HIGH | FAIL when `google-github-actions/auth` uses `credentials_json`; PASS when it uses `workload_identity_provider` with `id-token: write`. |

## Design

```text
src/secassess/providers/github/
├── workflow.py              # workflow retrieval and tool-result normalization
└── checks/actions.py        # per_workflow wrapper + normalized findings
```

`GithubEnvironment` gains cached `workflows(repo)` loading. `GithubCheck` gains
`per_workflow`, following the `per_repo` isolation pattern. YAML is imported
inside `workflow.py` only. Each workflow is placed in an isolated temporary
workspace and passed to `zizmor` and `actionlint` using their machine-readable
output modes. `secassess` parses diagnostics, preserves native identifiers, and
maps them to `Finding`; it does not duplicate the tools' analyzers. Tool
execution receives a sanitized environment without GitHub credentials, uses
bounded output and a timeout, and is never allowed to execute workflow
commands. The `0006` code-scanning check is extended to treat a workflow using
`github/codeql-action` as advanced setup.

## Acceptance criteria

- [ ] All `MUST` requirements have at least one test referencing their ID.
- [ ] Each check has PASS, FAIL and unavailable/ERROR tests with fixtures.
- [ ] Fixtures cover tool JSON/SARIF output, malformed and oversized files,
      unavailable executables, timeout/non-zero exit, and missing
      `.github/workflows`.
- [ ] Missing executables yield `SKIPPED` with an install hint while 0006
      checks still run.
- [ ] Quality gate passes and related docs are updated.

## Test plan

- Tool-output fixtures for each relevant dangerous pattern, with a safe
  counterpart that
  must not be flagged (for example interpolation into `env:`).
- Unit tests for `workflow.py` retrieval, invocation and normalization.
- CLI tests with either executable unavailable and with tool failures.
- Documentation consistency tests extended to the new checks.

## Open questions

- None. A workflow using `pull_request_target` without an identifiable
  pull-request-head checkout or execution returns `WARN`, because the trigger
  is security-sensitive and requires review. When static analysis identifies
  pull-request code being checked out or executed, the finding is `FAIL`.
