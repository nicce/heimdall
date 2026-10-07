"""Tests for Cloud Storage (CIS GCP §5) and Cloud SQL (CIS GCP §6) checks."""

from __future__ import annotations

from typing import Any

import pytest

from secassess.core import Check, Status
from secassess.providers.gcp.api import Json
from secassess.providers.gcp.checks.sql import (
    FLAG_CHECKS,
    FLAG_SPECS,
    MYSQL,
    POSTGRES,
    SQLSERVER,
    UNSET,
    AutomatedBackups,
    DeletionProtection,
    FlagSpec,
    NoPublicAuthorizedNetworks,
    SqlNoPublicIp,
    SslRequired,
)
from secassess.providers.gcp.checks.storage import NoPublicBuckets, UniformBucketLevelAccess
from secassess.providers.gcp.errors import PermissionDeniedError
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

VERSIONS = {MYSQL: "MYSQL_8_0", POSTGRES: "POSTGRES_15", SQLSERVER: "SQLSERVER_2019_STANDARD"}


def _sql(name: str = "db", version: str = "POSTGRES_15", **settings: Any) -> Json:
    extra = settings.pop("instance", {})
    return {"name": name, "databaseVersion": version, "settings": settings, **extra}


def _instances(*instances: Json) -> FakeGcpApi:
    return api_with_projects("p1").set("list_sql_instances", "p1", value=list(instances))


def _flag_instance(spec: FlagSpec, value: str | None) -> Json:
    flags = [] if value is None else [{"name": spec.flag.upper(), "value": value.upper()}]
    return _sql("db", VERSIONS[spec.engine], databaseFlags=flags)


def _noncompliant(spec: FlagSpec) -> str:
    candidates = ("on", "off", "none", "debug1", "notice", "100", "verbose", "1")
    return next(v for v in candidates if v not in spec.compliant and v not in spec.warn)


def test_flag_table_matches_spec() -> None:
    """REQ-0004-22"""
    assert len(FLAG_SPECS) == 17
    assert set(FLAG_CHECKS) == {s.check_id for s in FLAG_SPECS}
    unset_pass = {s.cis_id for s in FLAG_SPECS if UNSET in s.compliant or s.default in s.compliant}
    assert unset_pass == {
        "6.2.1",
        "6.2.5",
        "6.2.6",
        "6.2.7",
        "6.3.1",
        "6.3.2",
        "6.3.3",
        "6.3.4",
        "6.3.7",
    }


@pytest.mark.parametrize("spec", FLAG_SPECS, ids=lambda s: s.cis_id)
def test_flag_set_to_compliant_value_passes(spec: FlagSpec) -> None:
    """REQ-0004-22, REQ-0004-24"""
    value = None if spec.compliant == {UNSET} else sorted(spec.compliant)[0]
    findings = run_check(
        FLAG_CHECKS[spec.check_id], make_env(_instances(_flag_instance(spec, value)))
    )
    assert [(f.resource, f.status) for f in findings] == [("projects/p1/instances/db", Status.PASS)]


@pytest.mark.parametrize("spec", FLAG_SPECS, ids=lambda s: s.cis_id)
def test_flag_set_to_noncompliant_value_fails(spec: FlagSpec) -> None:
    """REQ-0004-22, REQ-0004-24"""
    instance = _flag_instance(spec, _noncompliant(spec))
    findings = run_check(FLAG_CHECKS[spec.check_id], make_env(_instances(instance)))
    assert [f.status for f in findings] == [Status.FAIL]
    assert spec.expected in findings[0].message


@pytest.mark.parametrize("spec", FLAG_SPECS, ids=lambda s: s.cis_id)
def test_unset_flag_uses_default(spec: FlagSpec) -> None:
    """REQ-0004-22"""
    findings = run_check(
        FLAG_CHECKS[spec.check_id], make_env(_instances(_flag_instance(spec, None)))
    )
    effective = spec.default if spec.default is not None else UNSET
    expected = Status.PASS if effective in spec.compliant else Status.FAIL
    assert [f.status for f in findings] == [expected]
    assert findings[0].evidence["set"] is False


@pytest.mark.parametrize("spec", FLAG_SPECS, ids=lambda s: s.cis_id)
def test_other_engines_are_ignored(spec: FlagSpec) -> None:
    """REQ-0004-22"""
    others = [_sql(f"db{i}", v) for i, (e, v) in enumerate(VERSIONS.items()) if e != spec.engine]
    findings = run_check(FLAG_CHECKS[spec.check_id], make_env(_instances(*others)))
    assert [(f.resource, f.status) for f in findings] == [("projects/p1", Status.PASS)]


@pytest.mark.parametrize("value", ["mod", "all"])
def test_log_statement_mod_and_all_warn(value: str) -> None:
    """REQ-0004-22"""
    spec = next(s for s in FLAG_SPECS if s.cis_id == "6.2.4")
    findings = run_check(
        FLAG_CHECKS[spec.check_id], make_env(_instances(_flag_instance(spec, value)))
    )
    assert [f.status for f in findings] == [Status.WARN]


def test_ssl_required() -> None:
    """REQ-0004-24"""
    api = _instances(
        _sql("enc", ipConfiguration={"sslMode": "ENCRYPTED_ONLY"}),
        _sql("mtls", ipConfiguration={"sslMode": "TRUSTED_CLIENT_CERTIFICATE_REQUIRED"}),
        _sql("allow", ipConfiguration={"sslMode": "ALLOW_UNENCRYPTED_AND_ENCRYPTED"}),
        _sql("unset"),
    )
    assert _results(SslRequired, api) == {
        "enc": Status.PASS,
        "mtls": Status.PASS,
        "allow": Status.FAIL,
        "unset": Status.FAIL,
    }


def test_public_authorized_networks() -> None:
    """REQ-0004-24"""
    api = _instances(
        _sql("open4", ipConfiguration={"authorizedNetworks": [{"value": "0.0.0.0/0"}]}),
        _sql("open6", ipConfiguration={"authorizedNetworks": [{"value": "::/0"}]}),
        _sql("office", ipConfiguration={"authorizedNetworks": [{"value": "198.51.100.0/24"}]}),
        _sql("none"),
    )
    assert _results(NoPublicAuthorizedNetworks, api) == {
        "open4": Status.FAIL,
        "open6": Status.FAIL,
        "office": Status.PASS,
        "none": Status.PASS,
    }


def test_sql_public_ip() -> None:
    """REQ-0004-24"""
    api = _instances(
        _sql("ipv4", ipConfiguration={"ipv4Enabled": True}),
        _sql(
            "primary", instance={"ipAddresses": [{"type": "PRIMARY", "ipAddress": "203.0.113.9"}]}
        ),
        _sql(
            "private",
            ipConfiguration={"ipv4Enabled": False},
            instance={"ipAddresses": [{"type": "PRIVATE"}]},
        ),
    )
    assert _results(SqlNoPublicIp, api) == {
        "ipv4": Status.FAIL,
        "primary": Status.FAIL,
        "private": Status.PASS,
    }


def test_automated_backups_skip_read_replicas() -> None:
    """REQ-0004-24"""
    api = _instances(
        _sql("on", backupConfiguration={"enabled": True}),
        _sql("off", backupConfiguration={"enabled": False}),
        _sql("replica", instance={"instanceType": "READ_REPLICA_INSTANCE"}),
    )
    assert _results(AutomatedBackups, api) == {"on": Status.PASS, "off": Status.FAIL}
    replica_only = _instances(_sql("replica", instance={"instanceType": "READ_REPLICA_INSTANCE"}))
    assert _results(AutomatedBackups, replica_only) == {"p1": Status.PASS}


def test_deletion_protection() -> None:
    """REQ-0004-24"""
    api = _instances(_sql("on", deletionProtectionEnabled=True), _sql("off"))
    assert _results(DeletionProtection, api) == {"on": Status.PASS, "off": Status.FAIL}
    assert _results(DeletionProtection, _instances()) == {"p1": Status.PASS}
