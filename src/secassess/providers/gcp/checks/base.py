"""Shared base class and helpers for GCP checks."""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Iterator
from datetime import UTC, datetime
from functools import partial

from secassess.core import Check, Finding, Reference, ScanContext, SkipCheck
from secassess.providers.gcp.environment import GcpEnvironment, Project
from secassess.providers.gcp.errors import ApiDisabledError, GcpApiError

CIS_GCP_URL = "https://www.cisecurity.org/benchmark/google_cloud_computing_platform"
CIS_GCP_VERSION = "3.0.0"
PROVIDER = "gcp"
SCOPE = "foundation"
NINETY_DAYS_SECONDS = 90 * 24 * 3600
_FRACTION = re.compile(r"\.\d+")


def cis(*control_ids: str) -> tuple[Reference, ...]:
    return tuple(
        Reference("CIS GCP", control_id, version=CIS_GCP_VERSION, url=CIS_GCP_URL)
        for control_id in control_ids
    )


def parse_time(value: str) -> datetime:
    """Parse an RFC 3339 timestamp as returned by Google APIs (``Z`` suffix, optional nanos)."""
    text = value.strip().replace("Z", "+00:00")
    text = _FRACTION.sub(lambda m: m.group(0)[:7], text)
    parsed = datetime.fromisoformat(text)
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def parse_duration_seconds(value: str) -> float:
    """Parse a protobuf JSON duration such as ``"7776000s"``."""
    return float(value.strip().removesuffix("s"))


class GcpCheck(Check):
    """Base class for GCP checks: environment access and per-resource error isolation."""

    def env(self, context: ScanContext) -> GcpEnvironment:
        env: GcpEnvironment = context.client("gcp")
        return env

    def require_org(self, context: ScanContext) -> str:
        org = self.env(context).org_resource
        if org is None:
            raise SkipCheck("No organisation in scope (use --org)")
        return org

    def guarded(self, resource: str, evaluate: Callable[[], Iterable[Finding]]) -> list[Finding]:
        """Evaluate one resource; map API errors to a SKIPPED/ERROR finding for it."""
        try:
            return list(evaluate())
        except ApiDisabledError as exc:
            return [self.skipped(resource, f"API disabled: {exc}")]
        except GcpApiError as exc:
            return [self.error(resource, f"{type(exc).__name__}: {exc}")]

    def per_project(
        self, context: ScanContext, evaluate: Callable[[Project], Iterable[Finding]]
    ) -> Iterator[Finding]:
        for project in self.env(context).projects():
            yield from self.guarded(project.resource, partial(evaluate, project))

    def per_resource(
        self, resources: Iterable[str], evaluate: Callable[[str], Iterable[Finding]]
    ) -> Iterator[Finding]:
        for resource in resources:
            yield from self.guarded(resource, partial(evaluate, resource))
