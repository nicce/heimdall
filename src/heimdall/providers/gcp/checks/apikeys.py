"""API key checks (CIS GCP §1.13-1.16)."""

from __future__ import annotations

import re
from collections.abc import Iterator

from heimdall.core import CheckMetadata, Finding, ScanContext, Severity, register
from heimdall.providers.gcp.api import Json
from heimdall.providers.gcp.checks.base import (
    PROVIDER,
    SCOPE,
    GcpCheck,
    cis,
)
from heimdall.providers.gcp.environment import Project

APP_RESTRICTION_KEYS = (
    "browserKeyRestrictions",
    "serverKeyRestrictions",
    "androidKeyRestrictions",
    "iosKeyRestrictions",
)
OPEN_IPS = frozenset(
    {"0.0.0.0", "0.0.0.0/0", "::/0", "::"}  # noqa: S104 - values to detect  # nosec B104
)
_WILDCARD_REFERRER = re.compile(r"^(?:[a-z]+://)?\*(?:\.[^./*]+)?(?:/\*?)?$")


def _key_name(key: Json) -> str:
    return str(key.get("name", "unknown"))


def _evidence(key: Json) -> dict[str, object]:
    return {"display_name": key.get("displayName", "")}


def app_restriction_problem(key: Json) -> str | None:
    """Return why a key's application restrictions are insufficient, or ``None``."""
    restrictions = key.get("restrictions") or {}
    present = [k for k in APP_RESTRICTION_KEYS if restrictions.get(k)]
    if not present:
        return "API key has no application restrictions"
    referrers = (restrictions.get("browserKeyRestrictions") or {}).get("allowedReferrers", [])
    wildcard = [r for r in referrers if _WILDCARD_REFERRER.match(str(r).strip().lower())]
    if wildcard:
        return f"API key allows wildcard referrers: {', '.join(wildcard)}"
    ips = (restrictions.get("serverKeyRestrictions") or {}).get("allowedIps", [])
    open_ips = [ip for ip in ips if str(ip).strip() in OPEN_IPS]
    if open_ips:
        return f"API key allows any IP address: {', '.join(open_ips)}"
    return None


@register
class ApiKeyApplicationRestrictions(GcpCheck):
    metadata = CheckMetadata(
        id="gcp.apikeys.application_restrictions",
        title="API keys are restricted to specific hosts and apps",
        description=(
            "API keys must have application restrictions (HTTP referrers, IP addresses, "
            "Android or iOS apps) that are not wildcards."
        ),
        provider=PROVIDER,
        scope=SCOPE,
        severity=Severity.MEDIUM,
        references=cis("1.14"),
        remediation="Add specific application restrictions to the key.",
    )

    def run(self, context: ScanContext) -> Iterator[Finding]:
        env = self.env(context)

        def evaluate(project: Project) -> Iterator[Finding]:
            keys = env.api.list_api_keys(project.id)
            for key in keys:
                problem = app_restriction_problem(key)
                if problem:
                    yield self.failed(_key_name(key), problem, _evidence(key))
                else:
                    yield self.passed(
                        _key_name(key), "Application restrictions set", _evidence(key)
                    )
            if not keys:
                yield self.passed(project.resource, "No API keys")

        yield from self.per_project(context, evaluate)
