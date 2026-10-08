# secassess

Reusable Python modules for security assessments of **GCP foundation & Landing Zone**, **workloads on GKE**, and **GitHub & GitHub Actions**, checked against CIS Benchmarks and Google Cloud / GitHub security best practices.

See [AGENTS.md](AGENTS.md) for the project mission, architecture, conventions and development workflow, and [specs/](specs/) for the specifications.

## Status

- Core framework (spec [0001](specs/0001-core-scaffold.md)): models, check registry, runner, reporters (JSON, Markdown, CSV, SARIF) and a minimal CLI.
- Manual review checklists (spec [0002](specs/0002-manual-check-docs.md)) in [docs/manual-checks/](docs/manual-checks/README.md) for [GCP foundation](docs/manual-checks/gcp-foundation.md), [GCP workloads & GKE](docs/manual-checks/gcp-workloads-gke.md) and [GitHub & GitHub Actions](docs/manual-checks/github-actions.md).
- GCP provider (spec [0003](specs/0003-gcp-foundation-checks.md)): `secassess scan gcp` with 74 automated checks (specs 0003 and [0004](specs/0004-gcp-resource-checks.md)) for CIS GCP Foundation v5.0.0 §1–8 and an organisation policy baseline. Recommendations that can't be automated map to the manual checklist. See the [coverage matrix](docs/controls.md) and [required permissions](docs/permissions.md).
- GKE API baseline (spec [0005](specs/0005-gke-api-security-baseline.md)): `secassess scan gke` with 24 read-only cluster and node-pool configuration checks, including 21 CIS GKE v1.6.0 controls. Pod, workload, Kubernetes RBAC, image-content and node-runtime assessment remain manual or future work.

## Getting started

Requires Python ≥ 3.11 and [uv](https://docs.astral.sh/uv/).

```bash
uv sync --all-extras        # create .venv with dev tools and provider SDKs
uv run secassess --version
uv run secassess checks     # list registered checks
```

To use it outside the repo: `pip install 'secassess[gcp]'` (the `gcp` extra adds the Google API client).

## Scanning GCP

Scans are read-only and use [Application Default Credentials](https://cloud.google.com/docs/authentication/application-default-credentials). Grant the roles in [docs/permissions.md](docs/permissions.md).

```bash
gcloud auth application-default login
uv run secassess scan gcp --org 123456789012 --allowed-domain example.com \
    --format markdown
uv run secassess scan gcp --folder 456 --exclude-project 'sandbox-*' \
    --format sarif
uv run secassess scan gcp --project my-project --check gcp.network.no_ssh_from_internet --fail-on HIGH
```

GitHub organisation and repository configuration can be scanned with a
read-only token from `GITHUB_TOKEN` or `GH_TOKEN`:

```bash
GITHUB_TOKEN=... uv run secassess scan github --org my-org
GITHUB_TOKEN=... uv run secassess scan github --repo my-org/my-repo --inline
```

The GitHub baseline does not clone repositories, execute workflows, or read
secret values. Workflow files can additionally be analyzed locally with
`zizmor` and `actionlint`; those tools require no extra GitHub permissions.
They must be installed and pinned by the deployment environment. Missing tools
produce skipped workflow findings while the API-based checks still run.
for the next phase.

Reports are written to `.reports/report-<provider>-YYMMDD-HHMMSS.<extension>` by
default. Use `--inline` to write a report to stdout, or `--output PATH` to
choose a specific destination.

| Option | Purpose |
|--------|---------|
| `--org`, `--folder`, `--project` | Scope (at least one; folder and project are repeatable) |
| `--exclude-project GLOB` | Skip matching project ids |
| `--allowed-domain` | Corporate domains for `gcp.iam.no_consumer_accounts` |
| `--check`, `--exclude-check`, `--min-severity` | Select checks |
| `--format {json,markdown,csv,sarif}` | Report format (default markdown) |
| `--output PATH`, `--inline` | Explicit destination, or write the report to stdout |
| `--fail-on SEVERITY` | Exit 1 if any `FAIL` at or above this severity (default `never`) |
| `--quota-project` | Project billed for API quota (needed with user credentials for some APIs) |
| `--monitoring-project` | Central Cloud Monitoring scoping project, also searched for CIS 2.5–2.12 log metric alerts |

A one-line status summary is written to stderr. Exit codes: `0` ok, `1` failures at `--fail-on`, `2` usage or setup error.

## Scanning GKE

The GKE scan uses the same Application Default Credentials and report options.
It reads Google Cloud cluster and node-pool configuration only; it does not
connect to the Kubernetes API, use a kubeconfig, or inspect Kubernetes RBAC,
pods, workloads or image contents.

```bash
uv run secassess scan gke --project my-project
uv run secassess scan gke --project my-project \
    --cluster europe-north1/production --format sarif
uv run secassess scan gke --project my-project --inline --format json
```

Grant the read-only roles listed in [docs/permissions.md](docs/permissions.md).
Use the [GKE manual checklist](docs/manual-checks/gcp-workloads-gke.md) for
workload and Kubernetes API surfaces not covered by this command.

## Quality gate

All must pass before a change is committed:

```bash
uv sync --all-extras
uv run ruff check .
uv run ruff format --check .
uv run mypy
uv run pytest
```

## Writing a check

```python
from collections.abc import Iterable

from secassess.core import Check, CheckMetadata, Finding, Reference, ScanContext, Severity, register


@register
class NoPrimitiveRoles(Check):
    metadata = CheckMetadata(
        id="gcp.iam.no_primitive_roles",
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
