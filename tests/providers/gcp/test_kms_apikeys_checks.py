"""PASS/FAIL tests for Cloud KMS and API key checks."""

from __future__ import annotations

from heimdall.core import Status
from heimdall.engines.prowler.parser import parse_records
from heimdall.providers.gcp.api import Json
from heimdall.providers.gcp.checks.apikeys import (
    ApiKeyApplicationRestrictions,
    app_restriction_problem,
)
from heimdall.providers.gcp.checks.kms import (
    KmsKeyRotation,
    KmsNoPublicKeys,
    KmsSeparationOfDuties,
)
from tests.engines.test_prowler_parser import record
from tests.providers.gcp.fake import (
    FakeGcpApi,
    api_with_projects,
    make_env,
    policy,
    run_check,
    statuses,
)

RING = "projects/p1/locations/global/keyRings/r"


def _kms_api(*keys: Json) -> FakeGcpApi:
    return api_with_projects("p1").set("list_crypto_keys", "p1", value=list(keys))


def test_kms_public_keys() -> None:
    """REQ-0003-30"""
    api = _kms_api({"name": f"{RING}/cryptoKeys/public"}, {"name": f"{RING}/cryptoKeys/private"})
    api.set(
        "get_crypto_key_iam_policy",
        f"{RING}/cryptoKeys/public",
        value=policy(("roles/cloudkms.cryptoKeyDecrypter", ["allUsers", "user:a@example.com"])),
    )
    api.set(
        "get_crypto_key_iam_policy",
        f"{RING}/cryptoKeys/private",
        value=policy(("roles/cloudkms.cryptoKeyDecrypter", ["user:a@example.com"])),
    )
    by_key = {
        f.resource.rsplit("/", 1)[1]: f.status for f in run_check(KmsNoPublicKeys, make_env(api))
    }
    assert by_key == {"public": Status.FAIL, "private": Status.PASS}
    assert statuses(run_check(KmsNoPublicKeys, make_env(_kms_api()))) == [Status.PASS]


def _sym_key(name: str, **extra: object) -> Json:
    return {
        "name": f"{RING}/cryptoKeys/{name}",
        "purpose": "ENCRYPT_DECRYPT",
        "primary": {"state": "ENABLED"},
        **extra,
    }


def test_kms_key_rotation() -> None:
    """REQ-0003-30"""
    api = _kms_api(
        _sym_key("ok", rotationPeriod="7776000s", nextRotationTime="2026-02-01T00:00:00Z"),
        _sym_key("long", rotationPeriod="31536000s", nextRotationTime="2026-02-01T00:00:00Z"),
        _sym_key("none"),
        _sym_key("no-next", rotationPeriod="86400s"),
        _sym_key("imported", importOnly=True),
        _sym_key("destroyed", primary={"state": "DESTROYED"}),
        {"name": f"{RING}/cryptoKeys/asym", "purpose": "ASYMMETRIC_SIGN"},
    )
    by_key = {
        f.resource.rsplit("/", 1)[1]: f.status for f in run_check(KmsKeyRotation, make_env(api))
    }
    assert by_key == {
        "ok": Status.PASS,
        "long": Status.FAIL,
        "none": Status.FAIL,
        "no-next": Status.FAIL,
    }
    findings = run_check(KmsKeyRotation, make_env(_kms_api(_sym_key("x", importOnly=True))))
    assert [(f.status, f.resource) for f in findings] == [(Status.PASS, "projects/p1")]


def test_kms_separation_of_duties() -> None:
    """REQ-0003-30"""
    api = api_with_projects("p1").set(
        "get_iam_policy",
        "projects/p1",
        value=policy(
            ("roles/cloudkms.admin", ["user:a@example.com", "user:b@example.com"]),
            ("roles/cloudkms.cryptoKeyEncrypter", ["user:a@example.com"]),
            ("roles/cloudkms.viewer", ["user:b@example.com"]),
        ),
    )
    findings = run_check(KmsSeparationOfDuties, make_env(api))
    assert [(f.status, f.evidence["member"]) for f in findings] == [
        (Status.FAIL, "user:a@example.com")
    ]
    clean = api_with_projects("p1").set("get_iam_policy", "projects/p1", value=policy())
    assert statuses(run_check(KmsSeparationOfDuties, make_env(clean))) == [Status.PASS]


def _key(name: str, **restrictions: object) -> Json:
    return {"name": f"projects/1/locations/global/keys/{name}", "restrictions": restrictions}


def test_api_key_application_restriction_rules() -> None:
    """REQ-0003-30"""
    assert app_restriction_problem({"name": "k"}) == "API key has no application restrictions"
    for referrer in ("*", "*.com", "https://*.com/*", "*/"):
        problem = app_restriction_problem(
            _key("k", browserKeyRestrictions={"allowedReferrers": [referrer]})
        )
        assert problem is not None, referrer
        assert "wildcard" in problem
    for referrer in ("https://app.example.com/*", "*.example.com/*"):
        assert (
            app_restriction_problem(
                _key("k", browserKeyRestrictions={"allowedReferrers": [referrer]})
            )
            is None
        ), referrer
    for ip in ("0.0.0.0/0", "::/0"):
        problem = app_restriction_problem(_key("k", serverKeyRestrictions={"allowedIps": [ip]}))
        assert problem is not None
        assert "any IP" in problem
    assert (
        app_restriction_problem(_key("k", serverKeyRestrictions={"allowedIps": ["10.0.0.1"]}))
        is None
    )
    assert (
        app_restriction_problem(_key("k", androidKeyRestrictions={"allowedApplications": [{}]}))
        is None
    )


def _keys_api(*keys: Json) -> FakeGcpApi:
    return api_with_projects("p1").set("list_api_keys", "p1", value=list(keys))


def test_api_key_application_restrictions_check() -> None:
    """REQ-0003-30"""
    api = _keys_api(
        _key("open"),
        _key("ok", iosKeyRestrictions={"allowedBundleIds": ["com.example"]}),
    )
    by_key = {
        f.resource.rsplit("/", 1)[1]: f.status
        for f in run_check(ApiKeyApplicationRestrictions, make_env(api))
    }
    assert by_key == {"open": Status.FAIL, "ok": Status.PASS}
    assert statuses(run_check(ApiKeyApplicationRestrictions, make_env(_keys_api()))) == [
        Status.PASS
    ]


def test_api_key_api_restrictions_check() -> None:
    """REQ-0019-03/06: retain Prowler's API restriction finding and status."""
    (finding,) = parse_records(
        [record(metadata={"event_code": "apikeys_api_restrictions_configured"})],
        version="5.44.0",
        fallback_check_id="prowler.gcp.scan",
    )
    assert (finding.check_id, finding.status) == (
        "prowler.gcp.apikeys_api_restrictions_configured",
        Status.FAIL,
    )


def test_api_key_rotation_check() -> None:
    """REQ-0019-03/06: retain Prowler's API key rotation finding."""
    (finding,) = parse_records(
        [record(metadata={"event_code": "apikeys_key_rotated_in_90_days"}, status_code="PASS")],
        version="5.44.0",
        fallback_check_id="prowler.gcp.scan",
    )
    assert (finding.check_id, finding.status) == (
        "prowler.gcp.apikeys_key_rotated_in_90_days",
        Status.PASS,
    )


def test_no_api_keys() -> None:
    """REQ-0019-03/06: retain Prowler's project-level API key finding."""
    (finding,) = parse_records(
        [record(metadata={"event_code": "apikeys_key_exists"}, resources=[{"uid": "projects/p1"}])],
        version="5.44.0",
        fallback_check_id="prowler.gcp.scan",
    )
    assert (finding.check_id, finding.resource, finding.status) == (
        "prowler.gcp.apikeys_key_exists",
        "projects/p1",
        Status.FAIL,
    )
