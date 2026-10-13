"""Registration and selection of checks."""

from __future__ import annotations

import inspect
from collections.abc import Iterable
from typing import TypeVar

from secassess.core.check import Check
from secassess.core.models import Severity

C = TypeVar("C", bound=type[Check])


class DuplicateCheckError(ValueError):
    """Raised when registering a check id that already exists."""


class UnknownCheckError(KeyError):
    """Raised when selecting a check id that is not registered."""


class Registry:
    """A collection of check classes keyed by check id."""

    def __init__(self) -> None:
        self._checks: dict[str, type[Check]] = {}

    def register(self, check_cls: C) -> C:
        """Register a check class. Usable as a class decorator."""
        if not (
            inspect.isclass(check_cls)
            and issubclass(check_cls, Check)
            and not inspect.isabstract(check_cls)
        ):
            raise TypeError(f"{check_cls!r} is not a concrete Check subclass")
        if not hasattr(check_cls, "metadata"):
            raise TypeError(f"{check_cls.__name__} has no 'metadata' attribute")
        check_id = check_cls.metadata.id
        if check_id in self._checks:
            raise DuplicateCheckError(f"Check id {check_id!r} is already registered")
        self._checks[check_id] = check_cls
        return check_cls

    def get(self, check_id: str) -> type[Check]:
        try:
            return self._checks[check_id]
        except KeyError:
            raise UnknownCheckError(check_id) from None

    def all(self) -> list[type[Check]]:
        return [self._checks[check_id] for check_id in sorted(self._checks)]

    def __len__(self) -> int:
        return len(self._checks)

    def __contains__(self, check_id: object) -> bool:
        return check_id in self._checks

    def select(  # noqa: PLR0913 - independent keyword-only filters
        self,
        *,
        providers: Iterable[str] | None = None,
        scopes: Iterable[str] | None = None,
        engines: Iterable[str] | None = None,
        include: Iterable[str] | None = None,
        exclude: Iterable[str] | None = None,
        min_severity: Severity = Severity.INFO,
    ) -> list[type[Check]]:
        """Return registered checks matching all given filters, sorted by id."""
        include_set = set(include) if include is not None else None
        if include_set is not None:
            unknown = include_set - self._checks.keys()
            if unknown:
                raise UnknownCheckError(", ".join(sorted(unknown)))
        provider_set = set(providers) if providers is not None else None
        scope_set = set(scopes) if scopes is not None else None
        engine_set = set(engines) if engines is not None else None
        exclude_set = set(exclude or ())

        selected = []
        for check_cls in self.all():
            meta = check_cls.metadata
            if include_set is not None and meta.id not in include_set:
                continue
            if meta.id in exclude_set:
                continue
            if provider_set is not None and meta.provider not in provider_set:
                continue
            if scope_set is not None and meta.scope not in scope_set:
                continue
            if engine_set is not None and meta.engine not in engine_set:
                continue
            # Dynamic checks (finding_prefix) apply the threshold to each finding themselves.
            if not meta.finding_prefix and meta.severity < min_severity:
                continue
            selected.append(check_cls)
        return selected


default_registry = Registry()
register = default_registry.register
