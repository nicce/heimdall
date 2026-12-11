# 0007 - GitHub Actions workflow static checks

- **Status**: Implemented
- **Amended**: [0020](0020-repository-security-gate.md) retires the
  CodeQL-specific repository check described below.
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

- **REQ-0007-01**: The optional `github` extra MUST install pinned `zizmor` and
  `actionlint-py` packages that expose the `zizmor` and `actionlint`
  executables in the Python environment. The tools MUST NOT be downloaded or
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
  stdout/stderr capture. Timeout, failure exit codes and invalid
  machine-readable output MUST produce explicit `ERROR` findings. Exit codes
  that signal completed analysis are not failures and their diagnostics MUST be
  normalized as findings: zizmor `0` and `10`-`14` (findings present, the code
  encoding the highest finding severity) and actionlint `0` and `1`. Every other
  non-zero exit code is a failure, even when stdout contains diagnostics.
- **REQ-0007-07**: Failure exit errors MUST explain the cause: known zizmor
  exit codes (1 audit error, 2 argument error) MUST be named, and diagnostic
  output from stdout or stderr MUST be included, preferring substantive lines
  over routine log/completion banners, stripped of ANSI/log prefixes, with
  temporary paths replaced by the repository workflow path and bounded to 300
  characters.
- **REQ-0007-08**: zizmor exit code 3 ("no inputs collected") with no output
  means zizmor declined to audit a file it cannot validate as a workflow. It
  MUST yield `SKIPPED` (not `ERROR`) for `github.actions.zizmor` on that file,
  with the sanitized stderr reason from REQ-0007-07. Syntax problems in such a
  file remain visible through `github.actions.actionlint`. Other tools' exit
  code 3 and zizmor's other non-zero codes remain `ERROR`.

### Loading and parsing

- **REQ-0007-10**: Workflows MUST be listed from `.github/workflows` on the
  default branch and provided to both tools without cloning or executing
  repository code. Only `.yml` and `.yaml` files are considered.
- **REQ-0007-11**: The integration MUST use each tool's supported machine
  readable output and MUST preserve the native rule or diagnostic identifier.
- **REQ-0007-12**: Files larger than 1 MiB, tool parse failures or unsupported
  workflow syntax MUST yield an `ERROR` finding for that file (except the
  zizmor no-inputs case in REQ-0007-08) without
  aborting analysis of other files.
- **REQ-0007-13**: Repositories with no `.github/workflows` directory MUST yield
  `SKIPPED` for workflow checks, never `PASS`.
- **REQ-0007-14**: Workflow content MUST NOT be executed, rendered or logged.
  Evidence MUST contain only the tool, native rule or diagnostic identifier,
  offending key, job name and the literal `uses:` string or expression,
  truncated to 200 characters.
- **REQ-0007-15**: Findings MUST use the resource
  `repos/OWNER/REPO/.github/workflows/FILE`.

### Analyzer boundary

- **REQ-0007-20**: Workflow security and syntax semantics MUST be delegated to
  the pinned external analyzers. `heimdall` MUST preserve their native
  identifiers and MUST NOT claim coverage that the selected tool versions do
  not provide.

### Coverage and honesty

- **REQ-0007-30**: Documentation MUST state that these are static, heuristic
  checks. A passing result MUST NOT be presented as proof that a workflow is
  safe.
- **REQ-0007-31**: Heuristics that cannot prove a violation MUST return `WARN`,
  not `FAIL`. zizmor findings with `low` confidence MUST be `WARN`; other
  confidences MUST be `FAIL`.
- **REQ-0007-32**: Each zizmor finding MUST carry zizmor's own severity
  (`informational`→`INFO`, `low`→`LOW`, `medium`→`MEDIUM`, `high`→`HIGH`)
  instead of the check's default severity; unknown values fall back to the
  check severity. actionlint reports no severity, so its findings keep the
  check severity.

### Documentation

- **REQ-0007-40**: `docs/controls.md` MUST list every workflow check with
  severity and references; `docs/permissions.md` MUST list `Contents: read`.
- **REQ-0007-41**: The roadmap MUST mark point 6 complete only when this spec
  and 0006 are both implemented.

## Check catalog

All checks use `provider="github"` and `scope="actions"`.

| Check ID | Ref | Severity | Required evaluation |
|----------|-----|----------|---------------------|
| `github.actions.zizmor` | GitHub Actions hardening | HIGH | Normalize zizmor security diagnostics; clean workflows PASS and unavailable tools SKIP. |
| `github.actions.actionlint` | GitHub Actions hardening | MEDIUM | Normalize actionlint workflow diagnostics; clean workflows PASS and unavailable tools SKIP. |

## Design

```text
src/heimdall/providers/github/
├── workflow.py              # workflow retrieval and tool-result normalization
└── checks/actions.py        # per_workflow wrapper + normalized findings
```

`GithubEnvironment` gains cached `workflows(repo)` loading. `GithubCheck` gains
`per_workflow`, following the `per_repo` isolation pattern. Each workflow is
placed in an isolated temporary workspace and passed to `zizmor` and
`actionlint` using their machine-readable output modes. `heimdall` parses
diagnostics, preserves native identifiers, and maps them to `Finding`; it does
not duplicate the tools' analyzers. Tool execution receives a sanitized
environment without GitHub credentials, uses bounded output and a timeout, and
is never allowed to execute workflow commands. The `0006` code-scanning check
also treats a workflow using `github/codeql-action` as advanced setup.

## Acceptance criteria

- [x] All `MUST` requirements have test coverage.
- [x] Each check has PASS, FAIL and unavailable/ERROR tests with fixtures.
- [x] Fixtures cover tool JSON output, malformed and oversized files,
      unavailable executables, timeout/non-zero exit, and missing
      `.github/workflows`.
- [x] Missing executables yield `SKIPPED` with an install hint while 0006
      checks still run.
- [x] Quality gate passes and related docs are updated.

## Test plan

- Tool-output fixtures for each relevant dangerous pattern, with a safe
  counterpart that
  must not be flagged (for example interpolation into `env:`).
- Unit tests for `workflow.py` retrieval, invocation and normalization.
- CLI tests with either executable unavailable and with tool failures.
- Documentation consistency tests extended to the new checks.

## Open questions

- None. The exact rule coverage is defined by the pinned zizmor and actionlint
  versions supplied by the deployment environment and is reported through
  their native identifiers.
