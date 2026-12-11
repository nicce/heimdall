"""API key checks (CIS GCP §1.13-1.16)."""

from __future__ import annotations

import re
from collections.abc import Iterator

from heimdall.core import CheckMetadata, Finding, ScanContext, Severity, register
from heimdall.providers.gcp.api import Json
from heimdall.providers.gcp.checks.base import (
    NINETY_DAYS_SECONDS,
    PROVIDER,
    SCOPE,
    GcpCheck,
    cis,
    parse_time,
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
class NoApiKeys(GcpCheck):
    metadata = CheckMetadata(
        id="gcp.apikeys.no_api_keys",
        title="API keys only exist where they are required",
        description=(
            "Projects should not use API keys; prefer service accounts or OAuth. "
            "Every remaining key must be justified."
        ),
        provider=PROVIDER,
        scope=SCOPE,
        severity=Severity.LOW,
        references=cis("1.13"),
        remediation="Delete API keys that are not required and use standard authentication flows.",
    )

    def run(self, context: ScanContext) -> Iterator[Finding]:
        env = self.env(context)

        def evaluate(project: Project) -> Iterator[Finding]:
            keys = env.api.list_api_keys(project.id)
            for key in keys:
                yield self.failed(_key_name(key), "API key exists", _evidence(key))
            if not keys:
                yield self.passed(project.resource, "No API keys")

        yield from self.per_project(context, evaluate)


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


@register
class ApiKeyApiRestrictions(GcpCheck):
    metadata = CheckMetadata(
        id="gcp.apikeys.api_restrictions",
        title="API keys are restricted to the APIs they need",
        description="API keys must list specific API targets and must not target all Cloud APIs.",
        provider=PROVIDER,
        scope=SCOPE,
        severity=Severity.MEDIUM,
        references=cis("1.15"),
        remediation="Restrict the key to only the APIs the application calls.",
    )

    def run(self, context: ScanContext) -> Iterator[Finding]:
        env = self.env(context)

        def evaluate(project: Project) -> Iterator[Finding]:
            keys = env.api.list_api_keys(project.id)
            for key in keys:
                targets = (key.get("restrictions") or {}).get("apiTargets") or []
                services = sorted(str(t.get("service", "")) for t in targets)
                evidence = {**_evidence(key), "services": services}
                if not services:
                    yield self.failed(_key_name(key), "API key has no API restrictions", evidence)
                elif "cloudapis.googleapis.com" in services:
                    yield self.failed(_key_name(key), "API key targets all Cloud APIs", evidence)
                else:
                    yield self.passed(_key_name(key), "API restrictions set", evidence)
            if not keys:
                yield self.passed(project.resource, "No API keys")

        yield from self.per_project(context, evaluate)


@register
class ApiKeyRotation(GcpCheck):
    metadata = CheckMetadata(
        id="gcp.apikeys.rotation",
        title="API keys are rotated every 90 days",
        description="API keys created more than 90 days ago must be rotated.",
        provider=PROVIDER,
        scope=SCOPE,
        severity=Severity.LOW,
        references=cis("1.16"),
        remediation="Create a replacement key, update clients, then delete the old key.",
    )

    def run(self, context: ScanContext) -> Iterator[Finding]:
        env = self.env(context)

        def evaluate(project: Project) -> Iterator[Finding]:
            keys = env.api.list_api_keys(project.id)
            for key in keys:
                created = key.get("createTime")
                if not created:
                    yield self.warn(_key_name(key), "Key creation time is unknown", _evidence(key))
                    continue
                age = (env.now() - parse_time(str(created))).total_seconds()
                evidence = {**_evidence(key), "age_days": int(age // 86400)}
                message = f"Key is {int(age // 86400)} days old"
                if age > NINETY_DAYS_SECONDS:
                    yield self.failed(_key_name(key), message, evidence)
                else:
                    yield self.passed(_key_name(key), message, evidence)
            if not keys:
                yield self.passed(project.resource, "No API keys")

        yield from self.per_project(context, evaluate)
