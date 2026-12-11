"""Tests for Cloud Storage (CIS GCP §5) and Cloud SQL (CIS GCP §6) checks."""

from __future__ import annotations

from typing import Any

from heimdall.core import Check, Status, default_registry
from heimdall.providers.gcp.api import Json
from heimdall.providers.gcp.checks.sql import DeletionProtection
from heimdall.providers.gcp.checks.storage import NoPublicBuckets, UniformBucketLevelAccess
from heimdall.providers.gcp.errors import PermissionDeniedError
from tests.providers.gcp.fake import FakeGcpApi, api_with_projects, make_env, policy, run_check

# --- Storage -----------------------------------------------------------------


def _buckets(*buckets: Json) -> FakeGcpApi:
    return api_with_projects("p1").set("list_buckets", "p1", value=list(buckets))


def _results(check: type[Check], api: FakeGcpApi) -> dict[str, Status]:
    return {f.resource.rsplit("/", 1)[-1]: f.status for f in run_check(check, make_env(api))}


def test_public_buckets() -> None:
    """REQ-0004-24"""
    api = _buckets({"name": "public"}, {"name": "auth"}, {"name": "private"}, {"name": "broken"})
    api.set(
        "get_bucket_iam_policy",
        "public",
        value=policy(("roles/storage.objectViewer", ["allUsers"])),
    )
    api.set(
        "get_bucket_iam_policy",
        "auth",
        value=policy(("roles/storage.legacyBucketReader", ["allAuthenticatedUsers"])),
    )
    api.set(
        "get_bucket_iam_policy", "private", value=policy(("roles/storage.admin", ["group:a@x.com"]))
    )
    api.fail("get_bucket_iam_policy", "broken", error=PermissionDeniedError("denied"))
    findings = {f.resource: f for f in run_check(NoPublicBuckets, make_env(api))}
    assert {r: f.status for r, f in findings.items()} == {
        "projects/_/buckets/public": Status.FAIL,
        "projects/_/buckets/auth": Status.FAIL,
        "projects/_/buckets/private": Status.PASS,
        "projects/_/buckets/broken": Status.ERROR,
    }
    assert findings["projects/_/buckets/public"].evidence["bindings"] == [
        "roles/storage.objectViewer -> allUsers"
    ]
    assert _results(NoPublicBuckets, _buckets()) == {"p1": Status.PASS}


def test_uniform_bucket_level_access() -> None:
    """REQ-0004-24"""
    api = _buckets(
        {"name": "ubla", "iamConfiguration": {"uniformBucketLevelAccess": {"enabled": True}}},
        {"name": "acl", "iamConfiguration": {"uniformBucketLevelAccess": {"enabled": False}}},
        {"name": "unset"},
    )
    assert _results(UniformBucketLevelAccess, api) == {
        "ubla": Status.PASS,
        "acl": Status.FAIL,
        "unset": Status.FAIL,
    }
    assert _results(UniformBucketLevelAccess, _buckets()) == {"p1": Status.PASS}


# --- Cloud SQL -----------------------------------------------------------------


def _sql(name: str = "db", version: str = "POSTGRES_15", **settings: Any) -> Json:
    extra = settings.pop("instance", {})
    return {"name": name, "databaseVersion": version, "settings": settings, **extra}


def _instances(*instances: Json) -> FakeGcpApi:
    return api_with_projects("p1").set("list_sql_instances", "p1", value=list(instances))


def test_sql_retirement_leaves_deletion_protection() -> None:
    """REQ-0019-02/03: native SQL deletion protection has no Prowler counterpart."""
    ids = {check.metadata.id for check in default_registry.select(providers=["gcp"])}
    assert {check_id for check_id in ids if check_id.startswith("gcp.sql.")} == {
        "gcp.sql.deletion_protection"
    }


def test_deletion_protection() -> None:
    """REQ-0004-24"""
    api = _instances(_sql("on", deletionProtectionEnabled=True), _sql("off"))
    assert _results(DeletionProtection, api) == {"on": Status.PASS, "off": Status.FAIL}
    assert _results(DeletionProtection, _instances()) == {"p1": Status.PASS}
