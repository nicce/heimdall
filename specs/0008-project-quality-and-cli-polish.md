# 0008 - Project quality automation and CLI polish

- **Status**: Implemented
- **Created**: 2026-10-08
- **Related**: roadmap step 7; specs [0001](0001-core-scaffold.md),
  [0003](0003-gcp-foundation-checks.md), [0005](0005-gke-api-security-baseline.md),
  [0006](0006-github-security-baseline.md), and
  [0007](0007-github-actions-workflow-checks.md);
  [coverage matrix](../docs/controls.md);
  [permissions guide](../docs/permissions.md)

## Context

The three provider baselines are implemented, but the repository has no CI
workflow enforcing its documented quality gate. The coverage matrix and
permissions guide are substantial and partly test-backed, while the `checks`
command only emits tab-separated text and silently accepts unknown provider
names. Roadmap step 7 closes these project-quality and CLI usability gaps.

## Goals

- Enforce the complete local quality gate on every pull request and push to
  the default branch.
- Keep CI least-privilege, deterministic, pinned, and free of cloud
  credentials.
- Make the check catalog consumable by humans and automation.
- Strengthen tests that keep coverage and permissions documentation aligned
  with all implemented providers.

## Non-goals

- Publishing packages, releases, containers, reports, or coverage artifacts.
- Running live GCP, GKE, or GitHub scans in CI.
- Supporting Python versions other than the repository's pinned Python 3.11.
- Adding a hosted coverage service or release automation.
- Automatically merging major dependency updates or approving pull requests.
- Redesigning scan arguments or report formats.

## Requirements

### Continuous integration

- **REQ-0008-01**: A GitHub Actions workflow MUST run for pull requests and
  pushes to the default branch.
- **REQ-0008-02**: CI MUST use Python 3.11 and `uv sync --locked --all-extras`,
  then run `ruff check .`, `ruff format --check .`, `mypy`, and `pytest`.
- **REQ-0008-03**: Every third-party action MUST be pinned to a full commit SHA
  with a nearby release-version comment.
- **REQ-0008-04**: The workflow MUST declare `permissions: contents: read`,
  use a finite job timeout, cancel superseded runs on the same ref, and MUST
  NOT require repository or cloud secrets.
- **REQ-0008-05**: CI MUST cache dependencies only through the pinned `uv`
  setup action and MUST use the committed `uv.lock`.

### CodeQL pull request gate

- **REQ-0008-09**: On pull requests, the required `quality` job MUST wait for
  GitHub's CodeQL results check and both default-setup language analyses
  (`actions` and `python`) for the PR head commit. A failed CodeQL results
  check (by default, new High/Critical security alerts or error-level
  non-security alerts), failed analysis, API error, malformed response, or
  missing/pending results after ten minutes MUST fail the job. Successful
  results MUST be observed before the ten-minute deadline, and no new poll
  may start at or after it. Only completed, successful checks from the expected
  GitHub applications count. Existing alerts outside the PR diff MUST NOT
  independently fail this gate. Pushes to `main` MUST NOT wait for PR checks.

### Dependabot auto-merge

- **REQ-0008-06**: A separate `pull_request_target` workflow MUST enable native
  squash auto-merge only for same-repository, non-draft Dependabot pull requests
  targeting `main` whose metadata identifies a patch or minor update. Major
  updates and other authors MUST remain manual. The pull request MUST contain
  exactly one commit, and that commit MUST match the event's head SHA, so the
  metadata action classifies the entire head. API failures or mismatches MUST
  prevent the merge request. On each relevant Dependabot PR event the workflow
  MUST revoke any existing auto-merge request before re-evaluating eligibility,
  even when the metadata action fails or eligibility changes. The required
  `quality` job MUST fail for multi-commit Dependabot PRs whose event still
  reports an active auto-merge request.
- **REQ-0008-07**: Before enabling auto-merge, the workflow MUST verify that
  classic branch protection requires both `quality` and `container` checks,
  using the branch endpoint readable with the built-in token.
  Missing protection, missing checks, or API failures MUST fail the job without
  requesting a merge. Native GitHub auto-merge MUST wait for required checks
  and reviews; the workflow MUST NOT approve or bypass branch protection.
- **REQ-0008-08**: The auto-merge workflow MUST NOT check out or execute PR
  code. It MUST use a SHA-pinned metadata action, a finite timeout, job-scoped
  `contents: write` and `pull-requests: write` permissions, and only the built-in
  token. PR values passed to shell commands MUST use environment variables.

### CLI check catalog

- **REQ-0008-10**: `heimdall checks` MUST retain the existing stable
  tab-separated output by default.
- **REQ-0008-11**: `heimdall checks --format json` MUST emit a deterministic
  JSON array containing each selected check's `id`, `provider`, `scope`,
  `severity`, `title`, `description`, `references`, and `remediation`.
- **REQ-0008-12**: `checks --provider` MUST reject unknown provider names via
  argparse and accept only `gcp`, `gke`, and `github`.
- **REQ-0008-13**: The check catalog MUST remain sorted by check ID in both
  output formats and provider filters MUST remain repeatable.

### Coverage and permissions documentation

- **REQ-0008-20**: `docs/controls.md` MUST list every registered check exactly
  once with matching severity and references.
- **REQ-0008-21**: `docs/controls.md` MUST identify the automated check count
  for each provider, and a test MUST compare those counts with the registry.
- **REQ-0008-22**: `docs/permissions.md` MUST describe credentials, minimum
  read-only permissions, and non-automated access boundaries for GCP, GKE, and
  GitHub.
- **REQ-0008-23**: The README MUST document the CI quality gate and both check
  catalog output formats.

## Design

```text
.github/workflows/quality.yml       # pinned, read-only quality gate
src/heimdall/cli.py                # checks --format and provider validation
tests/test_cli.py                   # deterministic TSV/JSON behavior
tests/docs/test_controls_doc.py     # registry counts and permissions surfaces
```

The JSON catalog is rendered directly from immutable `CheckMetadata` and
`Reference` values. It does not instantiate checks or require credentials.
The existing text output remains unchanged for backward compatibility.

CI uses a single Python 3.11 job because the project intentionally targets one
runtime version. It installs all optional provider extras so import and
packaging regressions are caught without contacting live provider APIs.

Dependabot auto-merge is independent of the read-only Quality workflow.
`dependabot/fetch-metadata` classifies updates across the configured uv, Docker,
and GitHub Actions ecosystems. Eligible PRs request `gh pr merge --auto --squash`;
GitHub remains responsible for enforcing checks and reviews. The workflow
revalidates required-check protection before requesting auto-merge, since
`--auto` can otherwise merge immediately on an unprotected branch. It also
checks that the PR has exactly one commit matching the event head: the
pinned metadata action verifies and classifies only its first commit. The merge
command checks the head again to prevent a race with later pushes. Each
Dependabot PR event first revokes any active auto-merge request, before
metadata or eligibility checks. The required quality check separately rejects
multi-commit Dependabot PR events that still report active auto-merge, so the
new head cannot pass while revocation is pending. After revocation, close and
reopen such PRs to refresh the check for manual review. The branch API exposes
classic protection and required status contexts to the built-in token. Setup
requires a GitHub plan supporting private-repository branch protection,
repository auto-merge enabled, squash merging enabled, and classic protection
on `main` requiring the two Quality jobs. This change does not modify repository
settings or make the repository public.

The final PR-only step in `quality` invokes the dependency-free
`scripts/codeql_gate.py` helper. It reads paginated check runs on the explicit
PR head SHA using `gh api`, with job-scoped `checks: read` permission. It waits
for the `Analyze (actions)` and `Analyze (python)` checks from `github-actions`
as well as `CodeQL` from `github-advanced-security`. Waiting for both language
analyses prevents an early successful results check from hiding a later
language's findings. It relies on GitHub's PR-diff and severity evaluation
rather than listing all open repository alerts or reimplementing SARIF
deduplication. The default failure threshold is new High/Critical security
findings and error-level non-security findings. Keep that threshold configured
in GitHub and update the helper's expected language checks when changing
default setup. This gate does not change repository settings, auto-merge
behavior, or administrator bypasses.

## Acceptance criteria

- [x] Every `MUST` requirement has at least one test or workflow assertion
      referencing its requirement ID.
- [x] CI runs the same locked full quality gate documented for contributors.
- [x] Existing `checks` output remains backward compatible.
- [x] JSON check output is deterministic and complete.
- [x] Coverage counts and provider permission surfaces are test-backed.
- [x] Pull requests wait for successful CodeQL results and both language analyses.
- [x] The full local quality gate passes.
- [x] Roadmap point 7 is marked complete.

## Test plan

- CLI tests for default TSV output, JSON schema/order, repeated provider
  filtering, and rejection of unknown providers.
- Documentation tests comparing provider counts against the registry and
  checking that all provider credential/permission boundaries are present.
- Static workflow tests validating triggers, permissions, timeout, locked
  synchronization, action SHA pins, and all quality-gate commands.
- CodeQL gate tests cover successful results, blocking findings, unsuccessful
  analyses, pending languages, wrong commit/application, pagination, timeout,
  and API/response errors.
- Auto-merge workflow assertions for author/origin/base/draft guards, patch/minor
  metadata filtering, pinned actions, least privilege and no PR checkout.
- Execute the merge step with a mocked `gh` to verify protected and unprotected
  branches, incomplete required checks, and API failures without live merges.
- Full repository quality gate with all extras installed from `uv.lock`.

## Open questions

- None. CI targets the repository's pinned Python 3.11 runtime and intentionally
  excludes live-provider scans and release automation.
