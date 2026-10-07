"""Identity and IAM checks (CIS GCP §1.1, §1.4-1.8)."""

from __future__ import annotations

from collections.abc import Iterator

from secassess.core import CheckMetadata, Finding, ScanContext, Severity, register
from secassess.providers.gcp.api import Json
from secassess.providers.gcp.checks.base import (
    NINETY_DAYS_SECONDS,
    PROVIDER,
    SCOPE,
    GcpCheck,
    cis,
    parse_time,
)
from secassess.providers.gcp.environment import GcpEnvironment, Project
from secassess.providers.gcp.iam import (
    CONSUMER_DOMAINS,
    bindings,
    is_user_managed_sa,
    parse_member,
    roles_by_member,
)

IMPERSONATION_ROLES = frozenset(
    {"roles/iam.serviceAccountUser", "roles/iam.serviceAccountTokenCreator"}
)


def _user_managed_keys(env: GcpEnvironment, project: Project) -> list[tuple[str, Json]]:
    keys: list[tuple[str, Json]] = []
    for account in env.api.list_service_accounts(project.id):
        email = str(account.get("email", ""))
        if not is_user_managed_sa(email):
            continue
        keys.extend((email, key) for key in env.api.list_user_managed_keys(email))
    return keys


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


@register
class NoUserManagedSaKeys(GcpCheck):
    metadata = CheckMetadata(
        id="gcp.iam.no_user_managed_sa_keys",
        title="Service accounts have no user-managed keys",
        description="User-managed service account keys are long-lived credentials.",
        provider=PROVIDER,
        scope=SCOPE,
        severity=Severity.HIGH,
        references=cis("1.5"),
        remediation=(
            "Delete the key and use workload identity federation, attached service "
            "accounts or impersonation instead."
        ),
    )

    def run(self, context: ScanContext) -> Iterator[Finding]:
        env = self.env(context)

        def evaluate(project: Project) -> Iterator[Finding]:
            keys = _user_managed_keys(env, project)
            for email, key in keys:
                yield self.failed(
                    str(key.get("name", email)),
                    f"Service account {email} has a user-managed key",
                    {"service_account": email, "disabled": bool(key.get("disabled", False))},
                )
            if not keys:
                yield self.passed(project.resource, "No user-managed service account keys")

        yield from self.per_project(context, evaluate)


@register
class SaNoAdminRoles(GcpCheck):
    metadata = CheckMetadata(
        id="gcp.iam.sa_no_admin_roles",
        title="Service accounts have no admin privileges",
        description=(
            "User-managed service accounts must not hold Owner, Editor or *Admin roles "
            "at project level."
        ),
        provider=PROVIDER,
        scope=SCOPE,
        severity=Severity.HIGH,
        references=cis("1.6"),
        remediation="Replace the binding with narrowly scoped predefined or custom roles.",
    )

    def run(self, context: ScanContext) -> Iterator[Finding]:
        env = self.env(context)

        def evaluate(project: Project) -> Iterator[Finding]:
            found = False
            for role, members in bindings(env.api.get_iam_policy(project.resource)):
                if role not in {"roles/owner", "roles/editor"} and "admin" not in role.lower():
                    continue
                for raw in members:
                    member = parse_member(raw)
                    if member.kind == "serviceAccount" and is_user_managed_sa(member.value):
                        found = True
                        yield self.failed(
                            project.resource,
                            f"{member.value} holds {role}",
                            {"member": raw, "role": role},
                        )
            if not found:
                yield self.passed(project.resource, "No service account holds admin roles")

        yield from self.per_project(context, evaluate)


@register
class NoProjectLevelSaImpersonation(GcpCheck):
    metadata = CheckMetadata(
        id="gcp.iam.no_project_level_sa_impersonation",
        title="Service account impersonation roles are not granted at project level",
        description=(
            "Service Account User and Token Creator granted on a project allow "
            "impersonating every service account in it."
        ),
        provider=PROVIDER,
        scope=SCOPE,
        severity=Severity.HIGH,
        references=cis("1.7"),
        remediation="Grant these roles on individual service accounts instead.",
    )

    def run(self, context: ScanContext) -> Iterator[Finding]:
        env = self.env(context)

        def evaluate(project: Project) -> Iterator[Finding]:
            found = False
            for role, members in bindings(env.api.get_iam_policy(project.resource)):
                if role in IMPERSONATION_ROLES and members:
                    found = True
                    yield self.failed(
                        project.resource,
                        f"{role} granted at project level to {len(members)} member(s)",
                        {"role": role, "members": sorted(members)},
                    )
            if not found:
                yield self.passed(project.resource, "No project-level impersonation grants")

        yield from self.per_project(context, evaluate)


@register
class SaKeyRotation(GcpCheck):
    metadata = CheckMetadata(
        id="gcp.iam.sa_key_rotation",
        title="User-managed service account keys are rotated every 90 days",
        description="User-managed keys older than 90 days must be rotated.",
        provider=PROVIDER,
        scope=SCOPE,
        severity=Severity.MEDIUM,
        references=cis("1.8"),
        remediation="Create a new key, roll it out, then delete the old key.",
    )

    def run(self, context: ScanContext) -> Iterator[Finding]:
        env = self.env(context)

        def evaluate(project: Project) -> Iterator[Finding]:
            keys = _user_managed_keys(env, project)
            for email, key in keys:
                resource = str(key.get("name", email))
                created = key.get("validAfterTime")
                if not created:
                    yield self.warn(resource, "Key creation time is unknown")
                    continue
                age_days = (env.now() - parse_time(str(created))).total_seconds() / 86400
                evidence = {"service_account": email, "age_days": int(age_days)}
                if age_days * 86400 > NINETY_DAYS_SECONDS:
                    yield self.failed(resource, f"Key is {int(age_days)} days old", evidence)
                else:
                    yield self.passed(resource, f"Key is {int(age_days)} days old", evidence)
            if not keys:
                yield self.passed(project.resource, "No user-managed service account keys")

        yield from self.per_project(context, evaluate)


@register
class SaSeparationOfDuties(GcpCheck):
    metadata = CheckMetadata(
        id="gcp.iam.sa_separation_of_duties",
        title="Separation of duties for service account administration",
        description=(
            "No member may hold both Service Account Admin and Service Account User on a project."
        ),
        provider=PROVIDER,
        scope=SCOPE,
        severity=Severity.MEDIUM,
        references=cis("1.9"),
        remediation="Split the two roles between different principals.",
    )

    def run(self, context: ScanContext) -> Iterator[Finding]:
        env = self.env(context)
        conflicting = {"roles/iam.serviceAccountAdmin", "roles/iam.serviceAccountUser"}

        def evaluate(project: Project) -> Iterator[Finding]:
            found = False
            for member, roles in sorted(
                roles_by_member(env.api.get_iam_policy(project.resource)).items()
            ):
                if conflicting <= roles:
                    found = True
                    yield self.failed(
                        project.resource,
                        f"{member} holds both Service Account Admin and User",
                        {"member": member},
                    )
            if not found:
                yield self.passed(project.resource, "Service account duties are separated")

        yield from self.per_project(context, evaluate)
