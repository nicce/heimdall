# AGENTS.md

Context and working agreements for AI coding agents (and humans) contributing to this repository. Read this file before making any change.

## Mission

Build **reusable Python modules** for performing **security reviews** of cloud platforms and services, plus **documentation for the manual checks** that cannot (or should not) be automated.

The initial use case is an organization running:

1. **GCP foundation & Landing Zone** – organization, folders, projects, IAM, networking, logging/monitoring, org policies, KMS, billing, security services.
2. **Running workloads in GCP** – primarily applications deployed on **Google Kubernetes Engine (GKE)**, plus the supporting services they use (Artifact Registry, Cloud SQL, GCS, Secret Manager, Load Balancers/Cloud Armor, Pub/Sub, etc.).
3. **GitHub & GitHub Actions** – organization/repository settings, access control, branch protection/rulesets, secrets, and CI/CD pipelines that build and deploy to GCP.

The design must stay **platform-agnostic at the core**, so new providers (e.g. AWS, Azure, GitLab) can be added later without restructuring.

## Goals

1. **Automated scanning** – Python modules that check the three scopes against:
   - **CIS Benchmarks**: CIS Google Cloud Platform Foundation Benchmark, CIS GKE Benchmark (and CIS Kubernetes Benchmark where applicable), CIS GitHub Benchmark / CIS Software Supply Chain Security Guide.
   - **Google Cloud security best practices**: Google Cloud security foundations blueprint / Enterprise foundations blueprint, GKE hardening guide, Security Command Center findings categories, Google Cloud Architecture Framework (security pillar).
   - **GitHub / supply-chain best practices**: GitHub security hardening for Actions, OpenSSF Scorecard checks, SLSA.
2. **Manual review documentation** – for each scope, a checklist of items that require human judgement (architecture, process, data classification, exceptions), with rationale, how to verify, and the benchmark reference.

## Scope summary

| Scope | Automated (examples) | Manual (examples) |
|-------|----------------------|-------------------|
| GCP Foundation & Landing Zone | Org policies, IAM bindings (primitive roles, SA keys, external members), audit log config, log sinks, VPC/firewall rules, KMS rotation, default networks, SCC enabled | Resource hierarchy design, separation of duties, break-glass process, network topology/segmentation intent, incident response readiness |
| GCP workloads / GKE | Private cluster, Workload Identity, Shielded/COS nodes, auto-upgrade, Binary Authorization, network policy, RBAC, legacy ABAC off, logging/monitoring, pod security, Artifact Registry vulnerability scanning, Cloud SQL/GCS public exposure | Threat model per app, secret handling in code, data flow and classification, tenant isolation, runtime alert triage |
| GitHub & GitHub Actions | Org 2FA/SSO, base permissions, branch protection/rulesets, required reviews, secret scanning & push protection, Dependabot, workflow `permissions:`, pinned actions by SHA, `pull_request_target` misuse, self-hosted runners, OIDC (Workload Identity Federation) to GCP instead of SA keys | Repo ownership model, review culture, release process, third-party app/action vetting, environment protection approvers |

## Guiding principles

- **Read-only by default.** Scanners must never modify target resources. Use only `get`/`list`/`describe` APIs. Document the minimal IAM roles / GitHub token scopes required (e.g. `roles/iam.securityReviewer`, `roles/cloudasset.viewer`, `roles/container.clusterViewer`; fine-grained GitHub token with read-only permissions).
- **Every check is traceable.** Each check maps to one or more control references (e.g. `CIS GCP 1.4`, `CIS GKE 5.2.1`, `GCP-BP:<id>`, `CIS-GH 1.1.3`) and states benchmark version.
- **Deterministic, structured output.** Findings are data first (JSON/SARIF-friendly), rendered to Markdown/HTML/CSV second.
- **Composable and reusable.** A check is a small, independently testable unit. Providers, checks, and reporters are pluggable.
- **No secrets in the repo.** Credentials come from Application Default Credentials, environment variables, or workload identity. Never log tokens or full resource payloads containing secrets.
- **Fail soft.** A missing permission or disabled API yields an `ERROR`/`SKIPPED` result for that check with a clear reason, not a crash of the whole scan.
- **Prefer official SDKs/APIs** (`google-cloud-*` client libraries, Cloud Asset Inventory, `kubernetes` client, GitHub REST/GraphQL) over shelling out to CLIs.

## Target architecture (proposed – update as it materializes)

```
.
├── AGENTS.md
├── Dockerfile           # Container image: `full` (default, with gcloud) and `slim` targets (spec 0011)
├── docker/entrypoint.sh # Container entrypoint wrapper
├── README.md
├── pyproject.toml
├── src/heimdall/
│   ├── core/            # Check base class, Finding/Result models, registry, runner, severity, control mapping
│   ├── providers/
│   │   ├── gcp/         # errors, api (GcpApi Protocol), discovery (googleapiclient impl), environment (hierarchy), iam helpers
│   │   │   └── checks/  # base.GcpCheck + one module per area: iam, apikeys, org, network, sql
│   │   ├── kubernetes/  # In-cluster checks via kube API (RBAC, pod security, network policies)
│   │   └── github/      # Org, repo, and Actions workflow checks
│   ├── engines/         # External scanners run as subprocesses; engines/prowler: runner, OCSF parser, checks (spec 0010)
│   ├── benchmarks/      # Control catalogs (CIS GCP, CIS GKE, CIS GitHub, GCP best practices) as data (YAML)
│   ├── reporters/       # json, sarif, markdown, csv, html (offline dashboard; spec 0012)
│   └── cli.py           # Entry point, e.g. `heimdall scan gcp --org <id>`
├── specs/               # Spec-driven development: NNNN-slug.md specs + TEMPLATE.md
├── docs/
│   ├── manual-checks/
│   │   ├── gcp-foundation.md
│   │   ├── gcp-workloads-gke.md
│   │   └── github-actions.md
│   ├── permissions.md   # Required read-only roles/scopes per provider
│   └── controls.md      # Coverage matrix: control → automated/manual → module
└── tests/               # Mirrors src/ layout; uses fixtures/mocks, no live cloud calls
```

### Core concepts

- **Check**: has `id`, `title`, `description`, `provider`, `scope`, `severity`, `references` (control IDs + URLs), `remediation`, and a `run(context) -> list[Finding]` method.
- **Finding**: `check_id`, `status` (`PASS` | `FAIL` | `WARN` | `ERROR` | `SKIPPED` | `MANUAL`), `resource` (canonical ID/URL), `message`, `evidence` (minimal, sanitized), `severity`, `references`.
- **Finding engine** (spec [0015](specs/0015-finding-engine-provenance.md)): `Finding.engine` defaults to `native`; the runner stamps the executing check's metadata engine on all outcomes. Every report exposes it; HTML provides multi-select engine checkboxes. Do not infer provenance from IDs or evidence.
- **Multi-provider assessments** (spec [0017](specs/0017-multi-provider-assessments.md)): `scan all` shares Google project scope, runs independent providers in parallel with isolated API clients, and aggregates before policy/reporting. `Finding.provider` is stamped from check metadata in all scans and exposed in every format; HTML provider checkboxes mirror engines. `ScanResult.assessment` retains provider execution coverage separately from finding policy. Never infer provider from check IDs or treat unselected providers as errors.
- **Assessment policy** (spec [0013](specs/0013-assessment-policies.md)): optional `--policy` TOML selects reference scope and reasoned manual PASS/FAIL decisions. Apply `core.policy.apply_policy` to normalized results, not inside checks. Effective statuses drive summaries/exits; `Finding.assessment` preserves original status and reason. ERROR/SKIPPED cannot be overridden.
- **Context**: authenticated clients, target identifiers (org/folder/project IDs, cluster names, GitHub org/repos), and configuration (include/exclude checks, severity threshold).
- **Registry**: checks register themselves (decorator or entry points) so new checks need no runner changes.

## Conventions

- **Python** ≥ 3.13 (dev env pinned to 3.13 via `.python-version`), packaged with `pyproject.toml` and managed with **uv** ≥ 0.13.15 (`uv add` / `uv add --dev` for dependencies; commit `uv.lock`). Type hints everywhere; frozen standard-library dataclasses for data structures. Everything a scan needs (Google API clients, Prowler, zizmor, actionlint and the bundled Trivy wheel in `packages/heimdall-trivy`) is installed by `uv sync` / `uv tool install .` on Python 3.13 (spec [0018](specs/0018-trivy-integration.md); there are no extras). The uv project excludes Prowler's unused Huawei SDK packages; other installers may still install them. Prowler checks are skipped on Python 3.14 and newer because Prowler does not support them. SDKs are still imported lazily so `heimdall checks` stays cheap.
- **Core API** (`heimdall.core`, spec [0001](specs/0001-core-scaffold.md)): subclass `Check`, set `metadata = CheckMetadata(...)`, implement `run(context)` yielding findings via `self.passed/failed/warn/manual(...)`, and decorate with `@register`. Get API clients with `context.client("name")`; raise `SkipCheck("reason")` when not applicable. Don't catch broad exceptions inside checks just to report errors – the `Runner` converts them to `ERROR` findings.
- **GCP provider** (spec [0003](specs/0003-gcp-foundation-checks.md)): subclass `GcpCheck` (`heimdall.providers.gcp.checks.base`), get the environment with `self.env(context)` (`.api`, `.projects()`, `.hierarchy()`, `.org_resource`, `.now()`), and wrap per-resource work in `self.per_project(...)` / `self.per_resource(...)` so `ApiDisabledError` → `SKIPPED` and other `GcpApiError` → `ERROR` for that resource only. Add any new API call to the `GcpApi` Protocol, `DiscoveryGcpApi` (read methods only) and `tests/providers/gcp/fake.py`. Import new check modules in `checks/__init__.py`, and never import `googleapiclient` from check modules.
- **Engines** (specs [0010](specs/0010-prowler-integration.md), [0018](specs/0018-trivy-integration.md)): every check has an `engine` (`native` by default; `prowler` and `trivy` for checks that run those external executables). `scan gcp` / `scan gke` default to `--engine prowler`, and `trivy` is a default engine for `scan gke` / `scan github` / `scan all`; select `native` or `all` explicitly. Prowler and Trivy are installed with the project (Trivy as the `packages/heimdall-trivy` wheel, whose pin must equal `heimdall.engines.trivy.runner.TESTED_VERSION`), run only as subprocesses with an allow-listed environment, never imported. Trivy never uses `trivy k8s` or experimental flags. Dynamic checks declare `finding_prefix` so they can emit one finding per external rule.
- **Container** (spec [0011](specs/0011-container-image.md)): when adding a dependency, extra or external tool, make sure the `Dockerfile` still installs it (it uses `uv sync --locked --no-dev`) and that the `container` CI job smoke-tests any new executable. Keep base images pinned by digest; bump `GCLOUD_CLI_VERSION` deliberately. The image never contains credentials.- **Tooling**: `ruff` (lint + format), `mypy` (strict where practical), `pytest` (+ `pytest-mock`/`responses`). All must pass before committing – see [Development workflow](#development-workflow).
- **Tests**: every check has unit tests covering PASS, FAIL, and ERROR/permission-denied paths using recorded/mocked API responses. Tests must not call live cloud or GitHub APIs.
- **Benchmark versions**: target the latest published version of each benchmark (currently CIS GCP Foundation v5.0.0, `CIS_GCP_VERSION`). Confirm the version and control numbers against the benchmark document when writing a spec; never rely on memory.
- **Naming**: check IDs are stable and namespaced, e.g. `gcp.iam.no_primitive_roles`, `gke.workload_identity_enabled`, `github.actions.actions_pinned_by_sha`.
- **Docs**: when adding or changing a check, update `docs/controls.md` (coverage matrix) and, if the control has a manual component, the relevant `docs/manual-checks/*.md` file.
- **Manual check entries** live in `docs/manual-checks/` (spec [0002](specs/0002-manual-check-docs.md)). Each is a heading ``### `manual.<provider>.<scope>.<slug>` – Title`` followed by these fields, in order:
  - **Severity** (`CRITICAL`/`HIGH`/`MEDIUM`/`LOW`/`INFO`)
  - **References** (CIS section/control IDs with benchmark version, vendor guidance)
  - **Why it matters**
  - **How to verify** (console path, read-only command, or questions to ask)
  - **Expected state**
  - **Evidence to collect**
- Keep changes small and focused; do not introduce new dependencies without a clear need.

## Development workflow

Every change follows this loop. A change is **not done** until all steps pass.

1. **Understand** – read this file, the relevant spec in `specs/`, and the related code/docs before editing. Keep the change small and focused on one logical concern.
2. **Specify** – write or update the spec *before* writing code (see [Spec-driven development](#spec-driven-development)). Commit the spec on its own (`docs(specs): ...`) when it introduces new behaviour.
3. **Implement** – implement against the spec's requirements. Include tests for new/changed behaviour and update related docs (`docs/controls.md`, `docs/manual-checks/*.md`, `README.md`, this file) in the same change. If implementation reveals the spec is wrong, update the spec first, then the code.
4. **Verify** – run the full quality gate locally. **All must pass with zero errors**:

   ```bash
   uv sync                       # ensure env is up to date
   uv run ruff check .           # lint
   uv run ruff format --check .  # formatting
   uv run mypy                   # strict type checking (src + tests)
   uv run pytest                 # tests
   ```

   - Never commit with failing tests, lint, format, or type errors.
   - Do not "fix" failures by deleting/skipping tests, adding blanket `# noqa` / `# type: ignore`, or loosening tool config. Targeted suppressions require an inline justification comment.
   - If a check cannot be run (e.g. tooling not yet scaffolded), state that explicitly in the commit body and your summary.
5. **Commit and submit** – work on a non-`main` branch; every change MUST be
   submitted in a pull request, and agents MUST NOT commit directly to `main`.
   Each completed change ends with a git commit following
   [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/).
6. **Follow up** – after submitting a pull request, check its workflow jobs and
   review comments; investigate and address failures and applicable feedback.
   Continue until the checks and review feedback are addressed or a blocker
   requires user input. Respect explicit instructions not to wait or poll.
7. **Clean up session worktrees** – when the user ends a session whose work is
   merged, remove that session's dedicated worktree and local branch. Do not
   treat an idle agent, a pause, or an open pull request as a completed session.
   - Check `git status --porcelain=v1 --untracked-files=all` in the worktree and
     verify `git merge-base --is-ancestor <branch> main` from the primary
     checkout. If changes remain or the branch is not an ancestor of `main`,
     keep both and report why. Squash/rebase merges require separate
     verification and user approval before deleting the unmerged branch.
   - Run `git worktree remove <exact-session-worktree-path>` from outside that
     worktree, then `git branch -d -- <branch>`. Never use `--force`, `-D`, or
     recursive directory deletion to bypass safety checks.
   - Remove only the worktree owned by the ending session, never the primary
     checkout or another session's worktree. Report any cleanup failure and
     verify the result with `git worktree list` and `git branch --list`.
   - Prefer the session tool's archive action for tool-managed isolated
     worktrees after the same safety checks; check the result rather than
     assuming that archiving removed a manually created worktree.

### Spec-driven development

Specs are the source of truth for *what* the system does; code and tests are the proof that it does it.

- **When a spec is required**: new modules, new checks or groups of checks, new reporters/CLI commands, and any change to public behaviour or data models. Trivial fixes, refactors without behaviour change, and typo-level docs edits don't need a new spec (but must not contradict an existing one).
- **Location & naming**: `specs/NNNN-short-slug.md`, numbered sequentially (`0001-core-scaffold.md`). Start from [`specs/TEMPLATE.md`](specs/TEMPLATE.md).
- **Structure**: Status, Context, Goals, Non-goals, Requirements, Design, Acceptance criteria, Test plan, Open questions.
- **Requirements** are numbered, atomic and testable, using RFC 2119 keywords: `REQ-<spec>-<n>` (e.g. `REQ-0001-03: The runner MUST convert unhandled check exceptions into an ERROR finding`).
- **Traceability**: tests reference the requirement they verify, in the test docstring or name (e.g. `"""REQ-0001-03"""`). Every `MUST` requirement has at least one test. For security checks, the spec also lists the benchmark control IDs covered.
- **Status lifecycle**: `Draft` → `Accepted` (ready to implement) → `Implemented` (all requirements tested and merged) → `Superseded by NNNN` (never delete specs).
- **Changing behaviour**: update the existing spec (or write a superseding one) in the same or a preceding commit — never let code drift from its spec.
- Agents should ask the user to review a new spec when it contains open questions or significant design decisions before implementing it.

### Commit messages

Format:

```
<type>(<optional scope>): <short imperative summary, lowercase, no trailing period>

<optional body: what and why, wrapped at ~72 chars>

<optional footer(s): BREAKING CHANGE: ..., Refs: #123>
```

- **Types**: `feat`, `fix`, `docs`, `test`, `refactor`, `perf`, `build`, `ci`, `chore`, `style`, `revert`.
- **Scopes** (suggested): `core`, `gcp`, `gke`, `k8s`, `github`, `reporters`, `cli`, `benchmarks`, `docs`, `specs`, `deps`.
- Subject line ≤ 72 characters, imperative mood ("add", not "added").
- Breaking changes: append `!` after type/scope (e.g. `feat(core)!: ...`) and add a `BREAKING CHANGE:` footer.
- One logical change per commit; don't mix unrelated refactors with features.
- Never commit secrets, credentials, real scan output, or customer resource identifiers.

Examples:

```
feat(gcp): add check for service account user-managed keys
fix(github): handle 404 when branch protection is not configured
docs(manual-checks): add break-glass access review for gcp foundation
test(gke): cover permission-denied path for workload identity check
build(deps): add google-cloud-asset client
```

## Reference material

- CIS Google Cloud Platform Foundation Benchmark – https://www.cisecurity.org/benchmark/google_cloud_computing_platform
- CIS Google Kubernetes Engine (GKE) Benchmark – https://www.cisecurity.org/benchmark/kubernetes
- CIS GitHub Benchmark / Software Supply Chain Security Guide – https://www.cisecurity.org/benchmark/software-supply-chain-security
- Google Cloud enterprise foundations blueprint – https://cloud.google.com/architecture/security-foundations
- GKE hardening guide – https://cloud.google.com/kubernetes-engine/docs/how-to/hardening-your-cluster
- Google Cloud Architecture Framework: Security – https://cloud.google.com/architecture/framework/security
- GitHub Actions security hardening – https://docs.github.com/en/actions/security-for-github-actions/security-guides/security-hardening-for-github-actions
- OpenSSF Scorecard – https://github.com/ossf/scorecard
- SLSA – https://slsa.dev

## Roadmap

The consolidated outstanding backlog and proposed sequence are in
[ROADMAP.md](ROADMAP.md). The numbered milestones below are historical context.

1. ✅ Define project context (`AGENTS.md`).
2. ✅ Scaffold package, tooling, core models (Check, Finding, Registry, Runner), and reporters.
3. ✅ Manual-check documentation for all three scopes.
4. ✅ GCP Foundation checks (CIS GCP v5.0.0 sections 1–8).
   - ✅ Provider, `scan gcp` CLI, 26 checks for CIS §1–3 + org policy baseline, `docs/controls.md`, `docs/permissions.md` (spec 0003).
   - ✅ Log metric alerts, LB logging, SSL policies and CIS resource checks; five native checks remain (specs 0004 and 0019).
5. 🚧 GKE / workload checks (CIS GKE + hardening guide).
   - ✅ Read-only Google API baseline: 18 native cluster/node-pool checks remain (specs 0005 and 0019).
   - ✅ Prowler as default engine for `scan gcp` / `scan gke`, including its in-cluster Kubernetes provider (spec 0010). Retired-check mappings and gaps are documented in spec 0019.
   - ⬜ Native Kubernetes RBAC, pod/workload, image and node-runtime assessment.
   - ✅ Trivy image, workload manifest and repository content scanning (spec 0018).
6. ✅ GitHub org/repo and GitHub Actions workflow checks.
   - ✅ Read-only organisation, repository and branch/ruleset baseline (spec 0006).
   - ✅ Workflow security and syntax analysis through pinned zizmor and actionlint
     integrations (spec 0007).
7. ✅ Coverage matrix, permissions doc, CLI polish, CI for this repo (spec 0008).
8. ✅ Container image for CI/CD use, `full` and `slim` targets (spec 0011). ⬜ Publish signed images to a registry.
9. ✅ Trivy as a default engine for image, repository and workload content scanning,
   with a one-step install (no extras) and a bundled Trivy wheel (spec 0018).
