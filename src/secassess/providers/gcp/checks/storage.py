"""Cloud Storage checks (CIS GCP §5)."""

from __future__ import annotations

from collections.abc import Iterator
from functools import partial

from secassess.core import CheckMetadata, Finding, ScanContext, Severity, register
from secassess.providers.gcp.api import GcpApi, Json
from secassess.providers.gcp.checks.base import PROVIDER, SCOPE, GcpCheck, cis
from secassess.providers.gcp.environment import Project

PUBLIC_MEMBERS = frozenset({"allUsers", "allAuthenticatedUsers"})


def bucket_resource(bucket: Json) -> str:
    return f"projects/_/buckets/{bucket.get('name')}"


def public_roles(policy: Json) -> list[str]:
    """Roles granted to ``allUsers`` or ``allAuthenticatedUsers``."""
    return sorted(
        {
            f"{binding.get('role')} -> {member}"
            for binding in policy.get("bindings") or []
            for member in binding.get("members") or []
            if member in PUBLIC_MEMBERS
        }
    )


@register
class NoPublicBuckets(GcpCheck):
    metadata = CheckMetadata(
        id="gcp.storage.no_public_buckets",
        title="Cloud Storage buckets are not publicly accessible",
        description="Bucket IAM policies must not grant allUsers or allAuthenticatedUsers.",
        provider=PROVIDER,
        scope=SCOPE,
        severity=Severity.HIGH,
        references=cis("5.1"),
        remediation=(
            "Remove allUsers and allAuthenticatedUsers from the bucket IAM policy and enforce "
            "the storage.publicAccessPrevention organisation policy."
        ),
    )

    def _bucket(self, api: GcpApi, bucket: Json, resource: str) -> Iterator[Finding]:
        granted = public_roles(api.get_bucket_iam_policy(str(bucket.get("name"))))
        if granted:
            yield self.failed(resource, "Bucket is publicly accessible", {"bindings": granted})
        else:
            yield self.passed(resource, "Bucket is not publicly accessible")

    def run(self, context: ScanContext) -> Iterator[Finding]:
        api = self.env(context).api

        def evaluate(project: Project) -> Iterator[Finding]:
            buckets = api.list_buckets(project.id)
            for bucket in buckets:
                resource = bucket_resource(bucket)
                yield from self.guarded(resource, partial(self._bucket, api, bucket, resource))
            if not buckets:
                yield self.passed(project.resource, "No buckets")

        yield from self.per_project(context, evaluate)


@register
class UniformBucketLevelAccess(GcpCheck):
    metadata = CheckMetadata(
        id="gcp.storage.uniform_bucket_level_access",
        title="Cloud Storage buckets have uniform bucket-level access enabled",
        description="Buckets must use IAM only (uniform bucket-level access), not object ACLs.",
        provider=PROVIDER,
        scope=SCOPE,
        severity=Severity.MEDIUM,
        references=cis("5.2"),
        remediation=(
            "Enable uniform bucket-level access and enforce the "
            "storage.uniformBucketLevelAccess organisation policy."
        ),
    )

    def run(self, context: ScanContext) -> Iterator[Finding]:
        api = self.env(context).api

        def evaluate(project: Project) -> Iterator[Finding]:
            buckets = api.list_buckets(project.id)
            for bucket in buckets:
                config = (bucket.get("iamConfiguration") or {}).get("uniformBucketLevelAccess")
                if (config or {}).get("enabled"):
                    yield self.passed(bucket_resource(bucket), "Uniform access is enabled")
                else:
                    yield self.failed(bucket_resource(bucket), "Uniform access is disabled")
            if not buckets:
                yield self.passed(project.resource, "No buckets")

        yield from self.per_project(context, evaluate)
