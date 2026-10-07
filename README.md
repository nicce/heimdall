# secassess

Reusable Python modules for security assessments of **GCP foundation & Landing Zone**, **workloads on GKE**, and **GitHub & GitHub Actions**, checked against CIS Benchmarks and Google Cloud / GitHub security best practices.

See [AGENTS.md](AGENTS.md) for the project mission, architecture, conventions and development workflow, and [specs/](specs/) for the specifications.

## Status

- Core framework (spec [0001](specs/0001-core-scaffold.md)): models, check registry, runner, reporters (JSON, Markdown, CSV, SARIF) and a minimal CLI.
- Manual review checklists (spec [0002](specs/0002-manual-check-docs.md)) in [docs/manual-checks/](docs/manual-checks/README.md) for [GCP foundation](docs/manual-checks/gcp-foundation.md), [GCP workloads & GKE](docs/manual-checks/gcp-workloads-gke.md) and [GitHub & GitHub Actions](docs/manual-checks/github-actions.md).

Automated provider checks are coming next.

## Getting started

Requires Python ≥ 3.11 and [uv](https://docs.astral.sh/uv/).

```bash
uv sync                     # create .venv with dev tools
uv run secassess --version
uv run secassess checks     # list registered checks
```

## Quality gate

All must pass before a change is committed:

```bash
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
