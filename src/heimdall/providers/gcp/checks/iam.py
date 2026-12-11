"""Identity and IAM checks (CIS GCP §1.2)."""

from __future__ import annotations

from collections.abc import Iterator

from heimdall.core import CheckMetadata, Finding, ScanContext, Severity, register
from heimdall.providers.gcp.checks.base import PROVIDER, SCOPE, GcpCheck, cis
from heimdall.providers.gcp.iam import CONSUMER_DOMAINS, bindings, parse_member


@register
class NoConsumerAccounts(GcpCheck):
    metadata = CheckMetadata(
        id="gcp.iam.no_consumer_accounts",
        title="Only corporate identities are granted IAM roles",
        description=(
            "IAM members on the organisation, folders and projects must not be consumer "
            "(gmail.com) accounts or identities outside the allowed domains."
        ),
        provider=PROVIDER,
        scope=SCOPE,
        severity=Severity.HIGH,
        references=cis("1.2"),
        remediation=(
            "Remove the binding and grant access to a managed identity. Enforce the "
            "iam.allowedPolicyMemberDomains organisation policy."
        ),
    )

    def run(self, context: ScanContext) -> Iterator[Finding]:
        env = self.env(context)
        resources = [*env.hierarchy(), *(p.resource for p in env.projects())]

        def evaluate(resource: str) -> Iterator[Finding]:
            offenders: dict[str, set[str]] = {}
            for role, members in bindings(env.api.get_iam_policy(resource)):
                for raw in members:
                    member = parse_member(raw)
                    if member.kind not in {"user", "group", "domain"} or member.domain is None:
                        continue
                    outside = bool(env.allowed_domains) and member.domain not in env.allowed_domains
                    if member.domain in CONSUMER_DOMAINS or outside:
                        offenders.setdefault(raw, set()).add(role)
            for raw, roles in sorted(offenders.items()):
                yield self.failed(
                    resource,
                    f"{raw} is not a corporate identity",
                    {"member": raw, "roles": sorted(roles)},
                )
            if not offenders:
                yield self.passed(resource, "All user, group and domain members are corporate")

        yield from self.per_resource(resources, evaluate)
