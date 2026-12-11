"""PASS/FAIL tests for Cloud KMS and API key checks."""

from __future__ import annotations

from heimdall.core import Status
from heimdall.engines.prowler.parser import parse_records
from heimdall.providers.gcp.api import Json
from heimdall.providers.gcp.checks.apikeys import (
    ApiKeyApplicationRestrictions,
    app_restriction_problem,
)
from tests.engines.test_prowler_parser import record
from tests.providers.gcp.fake import (
    FakeGcpApi,
    api_with_projects,
    make_env,
    run_check,
    statuses,
)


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
