"""Organisation policy baseline checks."""

from __future__ import annotations

from collections.abc import Iterator
from functools import partial

from heimdall.core import CheckMetadata, Finding, Reference, ScanContext, Severity, register
from heimdall.providers.gcp.api import Json
from heimdall.providers.gcp.checks.base import PROVIDER, SCOPE, GcpCheck

BOOLEAN_CONSTRAINTS = (
    "iam.disableServiceAccountKeyCreation",
    "iam.disableServiceAccountKeyUpload",
    "iam.automaticIamGrantsForDefaultServiceAccounts",
    "compute.skipDefaultNetworkCreation",
    "compute.requireOsLogin",
    "compute.requireShieldedVm",
    "compute.disableSerialPortAccess",
    "storage.uniformBucketLevelAccess",
    "storage.publicAccessPrevention",
    "sql.restrictPublicIp",
)
ENFORCED = "enforced"
RESTRICTED = "restricted"

LIST_CONSTRAINTS = (
    "iam.allowedPolicyMemberDomains",
    "compute.vmExternalIpAccess",
    "gcp.resourceLocations",
)

ORG_POLICY_REFERENCE = Reference(
    "Google Cloud security foundations blueprint",
    "Organization policy constraints",
    url="https://cloud.google.com/architecture/security-foundations/preventative-controls",
)


def _rules(policy: Json) -> list[Json]:
    return list((policy.get("spec") or {}).get("rules") or [])


def boolean_enforced(policy: Json) -> bool:
    """True if a boolean constraint is enforced unconditionally."""
    rules = _rules(policy)
    unconditional = any(r.get("enforce") is True and not r.get("condition") for r in rules)
    return unconditional and not any(r.get("enforce") is False for r in rules)


def list_restricted(policy: Json) -> bool:
    """True if a list constraint denies all values or allows only an explicit list."""
    rules = _rules(policy)
    if any(r.get("denyAll") for r in rules):
        return True
    if any(r.get("allowAll") for r in rules):
        return False
    return any((r.get("values") or {}).get("allowedValues") for r in rules)


@register
class OrgPolicyBaseline(GcpCheck):
    metadata = CheckMetadata(
        id="gcp.orgpolicy.baseline",
        title="Baseline organisation policy constraints are enforced",
        description=(
            "Security-relevant organisation policy constraints from the Google Cloud "
            "security foundations blueprint must be enforced or restricted at the organisation."
        ),
        provider=PROVIDER,
        scope=SCOPE,
        severity=Severity.MEDIUM,
        references=(ORG_POLICY_REFERENCE,),
        remediation="Set the organisation policy at the organisation node.",
    )

    def run(self, context: ScanContext) -> Iterator[Finding]:
        org = self.require_org(context)
        api = self.env(context).api

        def evaluate(constraint: str, expectation: str) -> list[Finding]:
            policy = api.get_effective_org_policy(org, constraint)
            ok = boolean_enforced(policy) if expectation == ENFORCED else list_restricted(policy)
            resource = f"{org}/policies/{constraint}"
            if ok:
                return [self.passed(resource, f"{constraint} is {expectation}")]
            return [self.failed(resource, f"{constraint} is not {expectation}")]

        expectations = [(c, ENFORCED) for c in BOOLEAN_CONSTRAINTS]
        expectations += [(c, RESTRICTED) for c in LIST_CONSTRAINTS]
        for constraint, expectation in expectations:
            yield from self.guarded(
                f"{org}/policies/{constraint}", partial(evaluate, constraint, expectation)
            )
