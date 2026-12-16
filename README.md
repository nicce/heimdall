# Heimdall

[![Latest release](https://img.shields.io/github/v/release/nicce/heimdall)](https://github.com/nicce/heimdall/releases/latest)
[![Quality](https://github.com/nicce/heimdall/actions/workflows/quality.yml/badge.svg?branch=main)](https://github.com/nicce/heimdall/actions/workflows/quality.yml)

Reusable Python modules for security assessments of **GCP foundation & Landing Zone**, **workloads on GKE**, and **GitHub & GitHub Actions**, checked against CIS Benchmarks and Google Cloud / GitHub security best practices.

See [AGENTS.md](AGENTS.md) for the project mission, architecture, conventions and development workflow, [ROADMAP.md](ROADMAP.md) for outstanding work, and [specs/](specs/) for the specifications.

## Status

- Core framework (spec [0001](specs/0001-core-scaffold.md)): models, check registry, runner, reporters (JSON, Markdown, CSV, SARIF, and [HTML](specs/0012-html-reports.md)) and a minimal CLI.
- Manual review checklists (spec [0002](specs/0002-manual-check-docs.md)) in [docs/manual-checks/](docs/manual-checks/README.md) for [GCP foundation](docs/manual-checks/gcp-foundation.md), [GCP workloads & GKE](docs/manual-checks/gcp-workloads-gke.md) and [GitHub & GitHub Actions](docs/manual-checks/github-actions.md).
- GCP provider (spec [0003](specs/0003-gcp-foundation-checks.md)): `heimdall scan gcp --engine native` runs nine native checks covering CIS GCP Foundation v5.0.0 and an organisation policy baseline. See the [coverage matrix](docs/controls.md) and [required permissions](docs/permissions.md).
- GKE API baseline (spec [0005](specs/0005-gke-api-security-baseline.md)): `heimdall scan gke --engine native` runs 22 native read-only cluster and node-pool configuration checks. Some retired checks are assessed by Prowler's GCP scan, not its GKE-only scan; narrow supplementary checks use new IDs as specified in [0022](specs/0022-prioritized-gcp-gke-coverage.md).
- Prowler engine (spec [0010](specs/0010-prowler-integration.md)): `scan gcp`, `scan gke` and `scan github` run [Prowler](https://github.com/prowler-cloud/prowler) as the default engine, as a read-only subprocess, and normalise its results. The native checks remain available with `--engine native`.
- GitHub provider (specs [0006](specs/0006-github-security-baseline.md) and [0007](specs/0007-github-actions-workflow-checks.md)): `heimdall scan github` with read-only organisation, repository, branch/ruleset and GitHub Actions workflow assessment using pinned zizmor and actionlint analyzers.
- Container image (spec [0011](specs/0011-container-image.md)): a `Dockerfile` with every tool bundled, for CI/CD pipelines; see [Running in a container](#running-in-a-container).
- Combined assessments (spec [0017](specs/0017-multi-provider-assessments.md)):
  `scan all` runs targeted providers in parallel with shared Google project scope,
  coordinated CLI progress, and one provider-aware report.
- Cross-cutting security analysis (spec [0021](specs/0021-security-analysis-and-attack-chains.md)):
  opt-in, local-only synthesis of findings into traceable, unreviewed claims and
  attack-chain hypotheses in every report format.

## Getting started

Requires Python ≥ 3.13 and [uv](https://docs.astral.sh/uv/) ≥ 0.13.15. Python 3.13 is
recommended: Prowler does not support Python 3.14 or newer and its checks are
skipped on those versions.

```bash
uv sync                     # create .venv with every scanner and SDK
uv run heimdall --version
uv run heimdall checks     # list registered checks
uv run heimdall checks --format json
```

To install it as a tool from a git checkout:

```bash
uv tool install .           # puts heimdall (and its bundled trivy) on your PATH
```

One install brings the Google API clients, Prowler, zizmor, actionlint and a bundled,
checksum-verified Trivy (spec [0018](specs/0018-trivy-integration.md)). There are no
extras. Add `uv sync --group dev` tooling only when developing.

The repository's uv configuration excludes Prowler's Huawei Cloud SDK dependencies,
which Heimdall does not use. These exclusions apply to the uv project and container
builds, not to package metadata: `uv tool install .`, `pip install` and other
consumers still install Prowler's Huawei dependencies and their pinned transitive
packages. In the uv project environment, `uv pip check` reports these deliberately
excluded dependencies as missing from Prowler's declared requirements.

The `checks` command writes a stable tab-separated catalog by default. Use
`--format json` for a deterministic machine-readable catalog, and repeat
`--provider {gcp,gke,github}` to select one or more providers.

## Optional security analysis

Add a local, informational analysis of findings to any scan report:

```bash
uv run heimdall scan gcp --project my-project --security-analysis \
    --analysis-endpoint http://127.0.0.1:1234/v1/chat/completions \
    --analysis-model local-model --format html --output report.html
```

The endpoint must be an HTTP service on loopback (`localhost` or a loopback IP)
that implements the OpenAI chat-completions API. The analysis is opt-in and
never sends findings to a remote service. Set `HEIMDALL_ANALYSIS_ENDPOINT` and
`HEIMDALL_ANALYSIS_MODEL` instead of the corresponding CLI options to configure
it through the environment. If either value is missing or the local service
fails, the report records that analysis is unavailable or failed and the scan
continues with its existing findings and exit behavior. The local service has a
10-minute response timeout; large scans and slower models may take several minutes.
On a terminal, an elapsed-time indicator shows when local security analysis is
running after the checks. `--no-progress` disables this indicator.

The model groups findings into a small set of security conditions and may
propose ATT&CK techniques, explanations and prerequisites for human review.
These are unreviewed hypotheses and may be inaccurate: valid source and
technique IDs do not prove that the interpretation or mapping is correct.
Findings with effective status `PASS` are excluded from model input. Errors and
skipped checks indicate coverage gaps and cannot support claims or chain steps.
Every proposed link between chain steps is an assumption.
The initial conditions cover public exposure, privileged identities, weak
authentication, credential exposure and software supply chains, plus an
"other" category. Example techniques are guidance rather than a fixed mapping;
the model can propose any technique from the bundled ATT&CK catalog or no
mapping. Each chain step identifies a technique, source findings and assumptions.
Unknown technique IDs cause the affected hypothesis to be omitted and the
analysis to be marked partial, or an error if no valid analysis remains.
The report records the analyzer, prompt and ATT&CK versions. The model name
returned by the local service may be an alias rather than an immutable version.
The original report still includes all findings. Model-generated text is not
guaranteed to be free of sensitive information; review it before sharing.
Potential attack chains are hypotheses, never confirmed attack paths. Coverage
notes identify unselected scope, incomplete execution,
check errors or skips, and unavailable execution coverage; completed execution
does not imply complete security coverage.
In HTML reports, selecting a source finding opens the appropriate findings
page; filters are cleared if they would otherwise hide the linked finding.

## Combined provider assessments

Run targeted providers in parallel and write one report:

```bash
uv run heimdall scan all \
    --gcp-org 123456789012 \
    --exclude-project 'sandbox-*' \
    --github-org example-org \
    --format html --output assessment.html
```

`--project` (repeatable) supplies the same projects to GCP and GKE. Without
explicit projects, both use active projects discovered under `--folder` or
`--gcp-org`, with the same exclusions. Scope precedence is explicit projects,
then folders, then organization-wide discovery. `--quota-project` applies to
both Google providers. Use `--gcp-org` and `--github-org` to distinguish the two
organization types; the existing single-provider commands still use `--org`.
Providers without targets are shown as **not selected** and require no
credentials or optional SDKs. At least one target scope is required.

```bash
# GCP and GKE in two projects; GitHub is not selected.
uv run heimdall scan all --project production --project staging --format html

# GitHub only; Google providers are not selected.
uv run heimdall scan all --github-org example-org --format json --inline
```

Provider-specific options retain their existing meaning: `--cluster`,
`--kube-context` and `--no-in-cluster` affect GKE; `--allowed-domain` affects
GCP; repository exclusions and approval settings
affect GitHub. Explicit kube contexts must use the standard
`gke_<project>_<location>_<cluster>` names and belong to the resolved Google scope.
An option for a provider without scope is an error, not an implicit selection.
Use single-provider commands if GCP and GKE require different project lists.

The retired `--monitoring-project` option is no longer accepted. Prowler
handles aggregated logging differently; see [spec 0019](specs/0019-native-check-retirement.md).

`--engine`, `--check`, `--exclude-check`, `--min-severity`, `--policy` and
`--fail-on` are assessment-wide. `scan all` does **not** mean `--engine all`:
existing engine defaults still apply. Explicit check IDs can span selected
providers. Policy is applied once to the combined results.

The terminal shows a stable row per selected provider: discovery/running phase,
completed/total Heimdall checks, active check, and elapsed time. Long external
scans show liveness, not an invented percentage of Prowler's internal rules.
Diagnostics and durable provider summaries use stderr. Non-terminal output and
`--no-progress` suppress animation and per-check updates; `--inline` stdout
contains only the report.

All existing formats support combined assessments. HTML adds provider
checkboxes with the same multi-select/reset behavior as engine checkboxes.
Provider identity is also present in single-provider reports: JSON `provider`,
HTML/Markdown Provider column, CSV `provider` column, SARIF
`properties.provider`. **CSV schema change:** single-provider consumers must
accept the new column; combined CSV adds `record_type` with `assessment`,
`provider`, and `finding` rows so startup errors remain visible without findings.
Combined JSON and SARIF run properties include assessment/provider metadata;
HTML and Markdown include provider coverage summaries.

Independent providers continue when a selected provider fails. The report
retains collected findings and marks execution **partial**, including check-level
ERRORs. Unselected providers and expected SKIPPED/MANUAL outcomes do not alone
make execution partial; complete execution is not a security pass.

Exit codes for `scan all`:

| Code | Meaning |
|------|---------|
| 0 | Complete execution, no configured finding threshold breached |
| 1 | Complete execution with a `--fail-on` threshold breach |
| 2 | Invalid arguments, selectors, or assessment policy |
| 3 | Partial execution or report-writing failure |

Execution failures take precedence over finding thresholds, even with
`--fail-on never`. Existing single-provider exit semantics are unchanged.
Default report paths are `.reports/<engine>-all-<timestamp>.<extension>`;
Markdown remains the default format.

## Assessment policies

Use `--policy assessment.toml` with any scan provider or report format to
determine which findings are in scope for your application. Without a policy,
scan behavior and report formats are unchanged.

```toml
# assessment.toml - matching ANY selector is sufficient
[[references]]
framework = "iso27001"
version = "2022"

[[references]]
framework = "cis-gcp"
version = "5.0.0"
# Optional: restrict to exact control IDs. Omit to select the whole benchmark.
controls = ["1.4", "5.1"]

# Optional: record a decision after manually reviewing an out-of-scope finding.
# Use the actual check ID and resource from your scan.
[[decisions]]
check_id = "prowler.gcp.example"
resource = "example-resource"
status = "PASS"
reason = "Reviewed against the application threat model; accepted configuration."
```

```bash
uv run heimdall scan gcp --project my-project \
    --policy assessment.toml --format html --output assessed.html
```

Framework aliases recognize actual native/Prowler references:

| Alias | Recognized references |
|-------|-----------------------|
| `iso27001` | `ISO27001` and Prowler `ISO27001-<edition>` |
| `cis-gcp` | Native `CIS GCP`; Prowler `CIS-<version>` from GCP checks |
| `cis-gke` | Native `CIS GKE` only; not generic Kubernetes CIS |
| `cis-kubernetes` | `CIS Kubernetes`; Prowler `CIS-<version>` from Kubernetes checks |
| `cis-github` | `CIS GitHub`; Prowler `CIS-<version>` from GitHub checks |

Arbitrary exact framework names also work, case-insensitively (for example,
`framework = "CIS-5.0"`). For exact Prowler names, use an alias instead when
you need provider disambiguation. Versions are optional; `5.0` and `5.0.0`
compare equally, but different versions/ISO editions do not. Control IDs are
exact strings. No ISO/CIS equivalence or missing mappings are inferred.
Native checks may have no ISO mapping even if a similar Prowler check has one.

To discover usable names, versions, controls and decision targets, inspect
`references`, `check_id` and `resource` in a `--format json` scan. Use
`heimdall checks --format json` for native check metadata; dynamic Prowler
references are available in completed scans, not the static catalog.
Prowler's engine version (the `Prowler` reference) is not a benchmark version.

Policy outcomes:

- A matching reference retains the scanner's PASS/FAIL/WARN outcome.
- All unmatched PASS/FAIL/WARN findings become **MANUAL**, including findings
  with no references. They remain visible and do not trigger `--fail-on`.
- Scanner MANUAL findings remain pending review, even if their references match.
- ERROR and SKIPPED retain their execution status; they are not passes.
- Decisions may turn only pending MANUAL findings into PASS or FAIL, with a
  required reason. Omit `resource` for a check-wide decision; an exact
  resource-specific decision takes precedence. Decisions never change severity.
- Decisions targeting an in-scope PASS/FAIL/WARN, ERROR or SKIPPED produce an
  explicit policy error (exit 2, no report), rather than override a scanner
  result. Unused decisions are allowed for reuse across scan targets.
- `--fail-on` and all summaries, filtering and triage ordering use the assessed
  status. A reviewed FAIL can trigger exit 1; an unmatched raw FAIL cannot.

Reports retain the original scanner status, assessment source and reason.
HTML shows them in **Finding details**; Markdown/CSV add audit columns; JSON
adds an `assessment` object. With policies, SARIF includes MANUAL/PASS/SKIPPED
as non-failing `review`/`pass`/`notApplicable` results; without policies it
retains the existing FAIL/WARN/ERROR-only output.

Policies are strict: unknown keys, empty selector lists, invalid decisions,
duplicate decision targets and malformed/unreadable files fail with exit 2.
Invalid files are rejected before provider API calls. Treat policy files and
review reasons as sensitive: resource identifiers and reasons appear verbatim in
reports. Never include credentials, tokens or other secrets in review reasons.

## HTML reports

Use `--format html` with any scan provider or engine for a Prowler-style
assessment dashboard:

```bash
uv run heimdall scan gcp --project my-project --format html --output report.html
uv run heimdall scan gke --project my-project --format html
uv run heimdall scan github --org my-org --format html --inline > github.html
```

Open the resulting `.html` file in a browser. It is self-contained and works
offline, without a server, CDN, or extra packages. Without `--output` or
`--inline`, it is saved to `.reports/<engine>-<provider>-YYMMDD-HHMMSS.html`.
Markdown remains the default format.

The dashboard includes scan-wide status cards, failed findings by severity, and
a searchable table with combined status/severity filters, sortable columns and
50 findings per page. Engine checkboxes let you show any combination of engines:
all boxes start checked; uncheck individual engines to hide their findings.
There is no separate All option; selecting every engine shows all engines,
and selecting none shows no matches. Reset rechecks every engine. Engine
selection combines with search, status and severity, resets pagination, and
does not change scan-wide summaries or exit codes.

Every finding includes its engine in all formats: JSON `engine`, CSV/Markdown
an engine column, SARIF result `properties.engine`, and HTML a sortable engine
column. Attribution comes from the executing check, not its ID prefix.
Findings from different engines remain independent; nothing is merged or hidden
from the underlying report by these display filters.

Expand **Finding details** for remediation, versioned
references and sanitized evidence. **Reset filters & sorting** restores the
scan's original triage order. Filters do not change the scan-wide summaries;
errors, skipped checks and manual reviews are not counted as passes.

Without JavaScript, all findings and expandable details remain available.
Printing includes all finding rows, not just the current page or filter.
Treat reports as sensitive: evidence redaction removes secret-like keys, but
resource identifiers and other assessment details are still included.

## Scanning GCP

Scans are read-only and use [Application Default Credentials](https://cloud.google.com/docs/authentication/application-default-credentials). Grant the roles in [docs/permissions.md](docs/permissions.md).

```bash
gcloud auth application-default login
uv run heimdall scan gcp --org 123456789012 --allowed-domain example.com \
    --format markdown
uv run heimdall scan gcp --folder 456 --exclude-project 'sandbox-*' \
    --format sarif
uv run heimdall scan gcp --project my-project --check gcp.network.ssl_policy_strong --fail-on HIGH
```

GCP-specific options:

| Option | Purpose |
|--------|---------|
| `--org`, `--folder`, `--project` | Scope (at least one; folder and project are repeatable) |
| `--exclude-project GLOB` | Skip matching project IDs |
| `--allowed-domain` | Corporate domains for `gcp.iam.no_consumer_accounts` |
| `--check`, `--exclude-check`, `--min-severity` | Select checks |
| `--no-progress` | Disable the stderr progress spinner (shown only on a terminal; never written to reports or stdout) |
| `--format {json,markdown,csv,sarif,html}` | Report format (default `markdown`) |
| `--output PATH`, `--inline` | Explicit destination, or write the report to stdout |
| `--fail-on SEVERITY` | Exit 1 if a `FAIL` finding meets the threshold (default `never`) |
| `--quota-project` | Project billed for API quota |

A one-line status summary is written to stderr. Exit codes: `0` ok, `1`
failures at `--fail-on`, `2` usage or setup error.

## Scanning GitHub

GitHub scans are read-only and use a token from `GITHUB_TOKEN` or `GH_TOKEN`.
Use a fine-grained token limited to the repositories being assessed, with the
read-only permissions described in [docs/permissions.md](docs/permissions.md).
At minimum, repository metadata and contents read access are needed for
workflow analysis; organization and branch-protection checks may require
additional read-only administration or organization permissions.

Scan an entire organization:

```bash
GITHUB_TOKEN=... uv run heimdall scan github --org my-org
```

Scan one or more repositories:

```bash
GITHUB_TOKEN=... uv run heimdall scan github --repo my-org/my-repo
GITHUB_TOKEN=... uv run heimdall scan github \
    --repo my-org/app --repo my-org/platform \
    --exclude-repo 'my-org/sandbox-*'
```

The scan supports organization-level checks, repository settings, default
branch protection, rulesets, and GitHub Actions workflow analysis. It does not
clone repositories, read secret values, execute workflows, or modify GitHub.
Workflow files are retrieved through the Contents API and analyzed locally by
`zizmor` and `actionlint`. Both are installed with Heimdall at pinned versions in the
Python environment; they require no additional GitHub permissions:

```bash
uv sync
uv run zizmor --version
uv run actionlint -version
GITHUB_TOKEN=... uv run heimdall scan github --org my-org
```

`zizmor` is installed from its official PyPI package. `actionlint-py` is a
third-party Python wrapper that downloads the pinned upstream actionlint binary
during dependency installation; no tool is downloaded during a scan.

If either analyzer is unavailable, the API-based checks still run and the
affected workflow checks are reported as `SKIPPED`. Analyzer failures and
invalid output are reported as `ERROR`; a clean analyzer result is not proof
that a workflow is completely secure.

Reports are written to `.reports/<engine>-<provider>-YYMMDD-HHMMSS.<extension>` by
default. Use `--inline` to write a report to stdout, or `--output PATH` to
choose a specific destination.

The prefix is the engine of the selected checks (for example, `prowler-gcp-…`
or `native-gke-…`). When multiple engines have selected checks, the prefix is
`all` (for example, `all-github-…`); if no checks are selected, it is `none`.
Check filters determine the actual engines, not just the `--engine` argument.
Explicit output filenames are used unchanged.

GitHub-specific options:

| Option | Purpose |
|--------|---------|
| `--org ORG` | Scan repositories in an organization |
| `--repo OWNER/REPO` | Scan one or more specific repositories |
| `--exclude-repo GLOB` | Skip repositories matching a glob pattern |
| `--include-archived` | Include archived repositories |
| `--include-forks` | Include forked repositories |
| `--check CHECK_ID`, `--exclude-check CHECK_ID` | Select or exclude checks |
| `--min-severity SEVERITY` | Only run checks at or above a severity |
| `--format {json,markdown,csv,sarif,html}` | Report format (default `markdown`) |
| `--output PATH`, `--inline` | Explicit destination, or write the report to stdout |
| `--fail-on SEVERITY` | Exit 1 if a `FAIL` finding meets the threshold (default `never`) |

The common exit codes are `0` for a successful scan, `1` when `--fail-on`
matches a finding, and `2` for invalid arguments, missing credentials, or
initialization errors. See the [GitHub manual checklist](docs/manual-checks/github-actions.md)
for controls that require human review, such as repository ownership,
third-party action approval, release processes, and environment protection.

## Engines

Each check belongs to an engine. `scan gcp`, `scan gke` and `scan github` accept `--engine` (repeatable):

| Value | Runs |
|-------|------|
| `prowler` (default) | Prowler 5.55.x as an external read-only subprocess; one finding per Prowler result, ID `prowler.<provider>.<prowler_check_id>`, with Prowler's compliance IDs as references |
| `native` | The built-in checks (`gcp.*`, `gke.*`, `github.*` settings checks) |
| `analyzers` (default, alongside `prowler`) | Workflow analysis for `scan github`: pinned zizmor and actionlint (`github.actions.zizmor`, `github.actions.actionlint`). Prowler's own workflow integration is disabled; Heimdall's analyzers provide this coverage instead |
| `all` | Every engine. Findings are not merged yet, so overlapping controls appear once per engine |
| `trivy` (default) | Content scanning with the bundled Trivy 0.77.0: container images (`--image` plus images running in the scanned GKE clusters), GitHub repositories (`--repo`, or all with `--scan-all-repos`) and GKE workload manifests. IDs `trivy.<vuln\|secret\|misconfig\|license>.<id>`. See [Content scanning](#content-scanning-trivy) |

Naming `--check` ids without `--engine` searches all engines. If Prowler is not
installed its checks report `SKIPPED` with an installation hint; the scan never
falls back to the native checks silently. Prowler options: `--prowler-path`
(otherwise `HEIMDALL_PROWLER_PATH`, the virtualenv, then `PATH`) and
`--prowler-timeout`. Prowler gets only the credential variables it needs (ADC,
`CLOUDSDK_CONFIG`, `KUBECONFIG`); for `scan github` the token is passed as
`GITHUB_PERSONAL_ACCESS_TOKEN`. Its permissions exceed the
native scan; see [docs/permissions.md](docs/permissions.md). `heimdall checks
--engine {native,prowler,analyzers,trivy}` lists each engine's checks.

Several native checks have been retired in favor of Prowler or zizmor; see
[spec 0019](specs/0019-native-check-retirement.md) for the old and replacement
IDs and known differences. Native-only scans no longer assess those settings.
Update explicit check filters and policy decisions: old IDs and resource
identities are not automatically translated. Prowler can omit a finding when
it cannot read a setting, where the native checks reported `SKIPPED` or `ERROR`.
The Prowler finding IDs are dynamic: select the whole GitHub scan with
`--check prowler.github.scan`, not an individual Prowler finding ID.
zizmor checks retrieved workflow references, not whether the organization
enforces SHA pinning.

## Content scanning (Trivy)

`scan gke`, `scan github` and `scan all` also run [Trivy](https://github.com/aquasecurity/trivy),
which is installed with Heimdall (a bundled wheel; no extra step). You choose what to scan, not the tool:

```bash
uv run heimdall scan gke --project my-project --image europe-docker.pkg.dev/p/r/app:1.2
uv run heimdall scan github --org my-org --repo my-org/app --scan-licenses
uv run heimdall scan github --org my-org --scan-all-repos
```

- **Images**: the references you pass plus images of running workloads in the GKE
  clusters in scope (read through the Kubernetes API; digests are used when the node reports them).
  Images are pulled from the registry, never into a Docker daemon. Registry credentials
  come from `TRIVY_USERNAME` / `TRIVY_PASSWORD` or Application Default Credentials.
- **Repositories**: `trivy repo` for vulnerabilities, secrets and misconfiguration. Only the
  `--repo` targets run by default; the whole organisation needs `--scan-all-repos`.
- **Workloads**: Pod, Deployment, StatefulSet, DaemonSet, Job and CronJob manifests are exported
  (never Secrets or ConfigMaps; literal env values are removed) and scanned with `trivy config`.
  `--no-in-cluster` skips this and the workload image discovery. `trivy k8s` is deliberately not used.
- `--min-vuln-severity` (default `HIGH`) and `--ignore-unfixed` are passed to Trivy for image
  and repository scans; `--severity` applies to every Trivy scanner in those runs.
- Offline: `--trivy-offline` / `HEIMDALL_TRIVY_OFFLINE=1` skips the database update; combine with
  `--trivy-cache-dir`. Use `--trivy-path` / `HEIMDALL_TRIVY_PATH` for another executable
  (a version other than the tested one gives a `WARN`). Secret values are never written to reports.

## Scanning GKE

The GKE scan uses the same Application Default Credentials and report options.
It has several parts, depending on the engine:

- **Cluster configuration** (Prowler's `gke` service checks and the native
  `gke.*` checks): reads Google Cloud cluster and node-pool configuration
  through Google Cloud APIs only. It does not connect to the Kubernetes API.
- **In-cluster** (Prowler only, `prowler.gke.in_cluster_scan`): connects to the
  Kubernetes API through your kubeconfig to assess RBAC, pods and other
  workload settings. Read-only; it never reads image contents.
- **Content scanning** (Trivy): scans selected or discovered images and exported
  workload manifests; see [Content scanning](#content-scanning-trivy).

```bash
uv run heimdall scan gke --project my-project
uv run heimdall scan gke --project my-project \
    --cluster europe-north1/production --format sarif
uv run heimdall scan gke --project my-project --inline --format json
```

The in-cluster part uses your existing kubeconfig contexts named
`gke_<project>_<location>_<cluster>` (what
`gcloud container clusters get-credentials` creates) for the clusters in scope,
or the contexts you give with `--kube-context` (repeatable). Nothing is fetched
or modified. If no context matches, that check reports `SKIPPED` with the exact
`get-credentials` command to run. `--no-in-cluster` skips it. With
`--engine native` the scan is API-only: no kubeconfig and no Kubernetes API
access.

Grant the read-only roles listed in [docs/permissions.md](docs/permissions.md).
Use the [GKE manual checklist](docs/manual-checks/gcp-workloads-gke.md) for
workload and Kubernetes API surfaces not covered by this command.

## Running in a container

The [`Dockerfile`](Dockerfile) (spec [0011](specs/0011-container-image.md))
packages the CLI with every dependency and external tool it uses, installed from
`uv.lock`: Prowler, zizmor and actionlint. The image entrypoint is `heimdall`,
so arguments, reports, stderr messages and exit codes are the same as a local
install. The image runs as the non-root user `heimdall` in `/work`.

| Target | Contents | Use |
|--------|----------|-----|
| `full` (default) | CLI + Google Cloud CLI + `gke-gcloud-auth-plugin` | Everything, including the GKE in-cluster scan with `gcloud`-generated kubeconfigs |
| `slim` | CLI only (~600 MB smaller) | `scan gcp`, `scan github`, and `scan gke` without the in-cluster part (or with kubeconfigs that don't use the auth plugin) |

```bash
docker build -t heimdall .
docker build --target slim -t heimdall:slim .
docker run --rm heimdall checks
```

The image holds no credentials. Pass them at run time, read-only:

| Scan | Pass to `docker run` |
|------|----------------------|
| `scan gcp`, `scan gke` | `-v "$HOME/.config/gcloud:/home/heimdall/.config/gcloud:ro"` (your ADC), or a credential file with `-v /path/creds.json:/creds.json:ro -e GOOGLE_APPLICATION_CREDENTIALS=/creds.json` |
| `scan gke` in-cluster | In addition `-v "$HOME/.kube/config:/home/heimdall/.kube/config:ro"` (`full` image) |
| `scan github` | `-e GITHUB_TOKEN` (or `-e GH_TOKEN`) |

Mount a directory at `/work` to keep reports; the default `.reports/` path is
relative to it. Use `--inline` to stream the report to stdout instead.

```bash
docker run --rm -v "$HOME/.config/gcloud:/home/heimdall/.config/gcloud:ro" \
    -v "$PWD:/work" heimdall scan gcp --project my-project --format sarif

docker run --rm -v "$HOME/.config/gcloud:/home/heimdall/.config/gcloud:ro" \
    -v "$HOME/.kube/config:/home/heimdall/.kube/config:ro" \
    -v "$PWD:/work" heimdall scan gke --project my-project

GITHUB_TOKEN=... docker run --rm -e GITHUB_TOKEN heimdall:slim \
    scan github --org my-org --inline --format json > github.json
```

Notes:

- `gcloud` (used by `gke-gcloud-auth-plugin`) needs a writable config
  directory. When the mounted gcloud config is read-only, the entrypoint uses a
  private copy (without logs) in the container's temporary directory for that
  run; your host files are never modified.
- On Linux, add `--user "$(id -u):$(id -g)"` so the container can read your
  `0600` credential files and write reports into the bind-mounted directory.
  Docker Desktop and colima on macOS map file ownership, so it is optional
  there. Only directories shared with the Docker VM can be mounted.
- Report file names use the container's time zone (UTC); set `-e TZ=Europe/Stockholm`
  to match your local clock.

### GitHub Actions

Build the image (or pull it from your registry), authenticate to Google Cloud
with Workload Identity Federation, and mount the workspace, where
`google-github-actions/auth` writes its short-lived credential file:

```yaml
jobs:
  assess:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      id-token: write # Workload Identity Federation
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
        with:
          persist-credentials: false
      - run: docker build --tag heimdall .
      - uses: google-github-actions/auth@7c6bc770dae815cd3e89ee6cdf493a5fab2cc093 # v3.0.0
        with:
          workload_identity_provider: projects/123456789/locations/global/workloadIdentityPools/ci/providers/github
          service_account: heimdall-reader@my-project.iam.gserviceaccount.com
      - name: Scan GCP
        run: |
          docker run --rm --user "$(id -u):$(id -g)" -v "$GITHUB_WORKSPACE:/work" \
            -e GOOGLE_APPLICATION_CREDENTIALS="/work/$(basename "$GOOGLE_APPLICATION_CREDENTIALS")" \
            heimdall scan gcp --project my-project --format sarif \
            --output /work/gcp.sarif --fail-on HIGH
      - name: Scan GitHub
        env:
          GITHUB_TOKEN: ${{ secrets.HEIMDALL_GITHUB_TOKEN }} # read-only fine-grained token
        run: |
          docker run --rm --user "$(id -u):$(id -g)" -v "$GITHUB_WORKSPACE:/work" \
            -e GITHUB_TOKEN heimdall scan github --org my-org \
            --format sarif --output /work/github.sarif
```

For the GKE in-cluster scan in CI, run
`google-github-actions/get-gke-credentials` after `auth`. By default it writes
a kubeconfig with a short-lived token (no auth plugin needed, so `slim` works)
into the workspace, with the context names `heimdall` looks for. Pass it with
`-e KUBECONFIG="/work/$(basename "$KUBECONFIG")"` alongside
`GOOGLE_APPLICATION_CREDENTIALS`.

## Quality gate

The pinned, read-only GitHub Actions
[quality workflow](.github/workflows/quality.yml) runs the same gate for pull
requests and pushes to `main`. All commands must also pass locally before a
change is committed:

```bash
uv sync
uv run ruff check .
uv run ruff format --check .
uv run mypy
uv run pytest
```

The required `security` job also runs on pull requests and pushes to `main`.
It scans workflows offline with zizmor, Python source with Bandit (medium or
higher severity and confidence), and local IaC with Prowler (high or critical
misconfigurations block). Prowler also reports lower-severity findings. These
are complementary static checks, not equivalent to CodeQL; Prowler does not
run a live cloud or GitHub posture scan in CI.

The native `github.repo.code_scanning_enabled` check has been retired without a
replacement: native-only GitHub scans no longer assess that setting, and
filters or policies targeting the old ID need updating. See
[spec 0020](specs/0020-repository-security-gate.md).

## Writing a check

```python
from collections.abc import Iterable

from heimdall.core import Check, CheckMetadata, Finding, Reference, ScanContext, Severity, register


@register
class ExampleCustomCheck(Check):
    metadata = CheckMetadata(
        id="gcp.iam.example_custom_check",
        title="Primitive roles are not used",
        description="Owner/Editor/Viewer grant overly broad access.",
        provider="gcp",
        scope="foundation",
        severity=Severity.HIGH,
        references=(Reference("CIS GCP", "1.x"),),
        remediation="Replace primitive roles with predefined or custom roles.",
    )

    def run(self, context: ScanContext) -> Iterable[Finding]:
        policy = context.client("resourcemanager").get_iam_policy(context.targets["project"])
        ...
        yield self.passed(resource="projects/my-project", message="No primitive roles bound")
```

The runner turns exceptions into `ERROR` findings, `SkipCheck` / missing clients into `SKIPPED`, and redacts secret-like evidence keys automatically.
