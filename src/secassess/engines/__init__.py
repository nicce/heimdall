"""Scan engines. A check belongs to exactly one engine (``CheckMetadata.engine``)."""

from __future__ import annotations

NATIVE = "native"
PROWLER = "prowler"
ALL = "all"

# Every engine selectable with ``--engine``; ``all`` expands to these.
ENGINES = (NATIVE, PROWLER)
DEFAULT_ENGINE = PROWLER


def resolve_engines(
    requested: list[str] | None, *, explicit_checks: bool = False
) -> list[str] | None:
    """Expand ``--engine`` values. ``None`` means every engine (no filtering).

    Explicit ``--check`` ids without ``--engine`` search all engines, since the id may belong
    to any of them.
    """
    if not requested:
        return None if explicit_checks else [DEFAULT_ENGINE]
    if ALL in requested:
        return None
    return list(dict.fromkeys(requested))
