"""Scan engines. A check belongs to exactly one engine (``CheckMetadata.engine``)."""

from __future__ import annotations

NATIVE = "native"
PROWLER = "prowler"
# Workflow/code analysers (zizmor, actionlint) that run on every scan: Prowler 5.44's own
# zizmor integration cannot read the pinned zizmor's JSON, so it is disabled for GitHub scans.
ANALYZERS = "analyzers"
# Image, repository and workload content scanning (vulnerabilities, secrets, misconfiguration).
TRIVY = "trivy"
ALL = "all"

# Every engine selectable with ``--engine``; ``all`` expands to these.
ENGINES = (NATIVE, PROWLER, ANALYZERS, TRIVY)
DEFAULT_ENGINE = PROWLER
DEFAULT_ENGINES = (PROWLER, ANALYZERS, TRIVY)


def resolve_engines(
    requested: list[str] | None, *, explicit_checks: bool = False
) -> list[str] | None:
    """Expand ``--engine`` values. ``None`` means every engine (no filtering).

    Explicit ``--check`` ids without ``--engine`` search all engines, since the id may belong
    to any of them.
    """
    if not requested:
        return None if explicit_checks else list(DEFAULT_ENGINES)
    if ALL in requested:
        return None
    return list(dict.fromkeys(requested))
