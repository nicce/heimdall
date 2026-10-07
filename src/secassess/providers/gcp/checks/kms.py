"""Cloud KMS checks (CIS GCP §1.9-1.11)."""

from __future__ import annotations

from collections.abc import Iterator

from secassess.core import CheckMetadata, Finding, ScanContext, Severity, register
from secassess.providers.gcp.checks.base import (
    NINETY_DAYS_SECONDS,
    PROVIDER,
    SCOPE,
    GcpCheck,
    cis,
    parse_duration_seconds,
)
from secassess.providers.gcp.environment import Project
from secassess.providers.gcp.iam import PUBLIC_MEMBERS, bindings, roles_by_member

KMS_ADMIN = "roles/cloudkms.admin"
KMS_CRYPTO_ROLES = frozenset(
    {
        "roles/cloudkms.cryptoKeyEncrypterDecrypter",
        "roles/cloudkms.cryptoKeyEncrypter",
        "roles/cloudkms.cryptoKeyDecrypter",
    }
)


@register
class KmsNoPublicKeys(GcpCheck):
    metadata = CheckMetadata(
        id="gcp.kms.no_public_keys",
        title="Cloud KMS keys are not publicly accessible",
        description="Crypto key IAM policies must not grant allUsers or allAuthenticatedUsers.",
        provider=PROVIDER,
        scope=SCOPE,
        severity=Severity.HIGH,
        references=cis("1.10"),
        remediation="Remove allUsers and allAuthenticatedUsers from the key's IAM policy.",
    )

    def run(self, context: ScanContext) -> Iterator[Finding]:
        env = self.env(context)

        def evaluate(project: Project) -> Iterator[Finding]:
            keys = env.api.list_crypto_keys(project.id)
            for key in keys:
                name = str(key["name"])
                public = sorted(
                    {
                        f"{member} ({role})"
                        for role, members in bindings(env.api.get_crypto_key_iam_policy(name))
                        for member in members
                        if member in PUBLIC_MEMBERS
                    }
                )
                if public:
                    yield self.failed(name, "Key is publicly accessible", {"grants": public})
                else:
                    yield self.passed(name, "Key is not publicly accessible")
            if not keys:
                yield self.passed(project.resource, "No Cloud KMS keys")

        yield from self.per_project(context, evaluate)


@register
class KmsKeyRotation(GcpCheck):
    metadata = CheckMetadata(
        id="gcp.kms.key_rotation",
        title="Cloud KMS symmetric keys rotate at least every 90 days",
        description=(
            "Enabled symmetric encryption keys must have a rotation period of 90 days or less "
            "and a scheduled next rotation."
        ),
        provider=PROVIDER,
        scope=SCOPE,
        severity=Severity.MEDIUM,
        references=cis("1.11"),
        remediation="Set a rotation period of 90 days or less and a next rotation time.",
    )

    def run(self, context: ScanContext) -> Iterator[Finding]:
        env = self.env(context)

        def evaluate(project: Project) -> Iterator[Finding]:
            applicable = 0
            for key in env.api.list_crypto_keys(project.id):
                if key.get("purpose") != "ENCRYPT_DECRYPT" or key.get("importOnly"):
                    continue
                if (key.get("primary") or {}).get("state") != "ENABLED":
                    continue
                applicable += 1
                name = str(key["name"])
                period = key.get("rotationPeriod")
                evidence = {
                    "rotation_period": period,
                    "next_rotation_time": key.get("nextRotationTime"),
                }
                if not period or not key.get("nextRotationTime"):
                    yield self.failed(name, "Automatic rotation is not configured", evidence)
                elif parse_duration_seconds(str(period)) > NINETY_DAYS_SECONDS:
                    yield self.failed(name, f"Rotation period {period} exceeds 90 days", evidence)
                else:
                    yield self.passed(name, f"Rotates every {period}", evidence)
            if not applicable:
                yield self.passed(project.resource, "No enabled symmetric Cloud KMS keys")

        yield from self.per_project(context, evaluate)


@register
class KmsSeparationOfDuties(GcpCheck):
    metadata = CheckMetadata(
        id="gcp.kms.separation_of_duties",
        title="Separation of duties for Cloud KMS",
        description=(
            "No member may hold Cloud KMS Admin together with an encrypt/decrypt role on a project."
        ),
        provider=PROVIDER,
        scope=SCOPE,
        severity=Severity.MEDIUM,
        references=cis("1.12"),
        remediation="Split key administration and key usage between different principals.",
    )

    def run(self, context: ScanContext) -> Iterator[Finding]:
        env = self.env(context)

        def evaluate(project: Project) -> Iterator[Finding]:
            found = False
            policy = env.api.get_iam_policy(project.resource)
            for member, roles in sorted(roles_by_member(policy).items()):
                usage = roles & KMS_CRYPTO_ROLES
                if KMS_ADMIN in roles and usage:
                    found = True
                    yield self.failed(
                        project.resource,
                        f"{member} holds Cloud KMS Admin and {', '.join(sorted(usage))}",
                        {"member": member, "roles": sorted({KMS_ADMIN, *usage})},
                    )
            if not found:
                yield self.passed(project.resource, "Cloud KMS duties are separated")

        yield from self.per_project(context, evaluate)
