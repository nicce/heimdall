"""PASS/FAIL tests for IAM checks."""

from __future__ import annotations

from secassess.core import Status
from secassess.providers.gcp.checks.iam import (
    NoConsumerAccounts,
    NoProjectLevelSaImpersonation,
    NoUserManagedSaKeys,
    SaKeyRotation,
    SaNoAdminRoles,
    SaSeparationOfDuties,
)
from secassess.providers.gcp.iam import is_google_managed_sa, is_user_managed_sa, parse_member
from tests.providers.gcp.fake import (
    FakeGcpApi,
    api_with_projects,
    days_ago,
    make_env,
    policy,
    run_check,
    statuses,
)

USER_SA = "app@p1.iam.gserviceaccount.com"
DEFAULT_COMPUTE_SA = "123-compute@developer.gserviceaccount.com"


def test_service_account_classification() -> None:
    """REQ-0003-31"""
    for email in (
        "service-123@compute-system.iam.gserviceaccount.com",
        "123@cloudservices.gserviceaccount.com",
        "service-1@gcp-sa-logging.iam.gserviceaccount.com",
        "anything@gcp-sa-pubsub.iam.gserviceaccount.com",
    ):
        assert is_google_managed_sa(email), email
        assert not is_user_managed_sa(email), email
    for email in (USER_SA, DEFAULT_COMPUTE_SA, "p1@appspot.gserviceaccount.com"):
        assert is_user_managed_sa(email), email
        assert not is_google_managed_sa(email), email
    assert not is_user_managed_sa("alice@example.com")
    assert not is_google_managed_sa("service-1@example.com")


def test_member_parsing() -> None:
    assert parse_member("user:a@Example.com").domain == "example.com"
    assert parse_member("domain:Example.com").domain == "example.com"
    assert parse_member("deleted:user:a@x.com?uid=1").kind == "deleted"
    assert parse_member("allUsers").domain is None


def _consumer_api() -> FakeGcpApi:
    api = api_with_projects("p1")
    api.set(
        "get_iam_policy",
        "organizations/9",
        value=policy(("roles/viewer", ["user:alice@example.com", "domain:example.com"])),
    )
    api.set(
        "get_iam_policy",
        "projects/p1",
        value=policy(
            ("roles/owner", ["user:bob@gmail.com", "serviceAccount:x@gmail.com"]),
            ("roles/viewer", ["group:team@partner.org", "allUsers"]),
        ),
    )
    return api


def test_consumer_accounts_fail_and_corporate_pass() -> None:
    """REQ-0003-30"""
    findings = run_check(NoConsumerAccounts, make_env(_consumer_api()))
    assert [(f.resource, f.status) for f in findings] == [
        ("projects/p1", Status.FAIL),
        ("organizations/9", Status.PASS),
    ]
    assert findings[0].evidence["member"] == "user:bob@gmail.com"


def test_consumer_accounts_respect_allowed_domains() -> None:
    """REQ-0003-30"""
    env = make_env(_consumer_api(), allowed_domains=["example.com"])
    failed = [
        f.evidence["member"] for f in run_check(NoConsumerAccounts, env) if f.status is Status.FAIL
    ]
    assert failed == ["group:team@partner.org", "user:bob@gmail.com"]


def _keys_api(*keys: dict[str, object]) -> FakeGcpApi:
    api = api_with_projects("p1")
    api.set(
        "list_service_accounts",
        "p1",
        value=[
            {"email": USER_SA},
            {"email": "service-1@gcp-sa-logging.iam.gserviceaccount.com"},
        ],
    )
    api.set("list_user_managed_keys", USER_SA, value=list(keys))
    api.fail(
        "list_user_managed_keys",
        "service-1@gcp-sa-logging.iam.gserviceaccount.com",
        error=AssertionError("Google-managed accounts must not be queried"),
    )
    return api


def test_user_managed_keys() -> None:
    """REQ-0003-30"""
    assert statuses(run_check(NoUserManagedSaKeys, make_env(_keys_api()))) == [Status.PASS]
    findings = run_check(NoUserManagedSaKeys, make_env(_keys_api({"name": "k1"}, {"name": "k2"})))
    assert statuses(findings) == [Status.FAIL, Status.FAIL]
    assert findings[0].evidence["service_account"] == USER_SA


def test_key_rotation() -> None:
    """REQ-0003-30"""
    env = make_env(
        _keys_api(
            {"name": "old", "validAfterTime": days_ago(91)},
            {"name": "new", "validAfterTime": days_ago(30)},
            {"name": "unknown"},
        )
    )
    by_name = {f.resource: f.status for f in run_check(SaKeyRotation, env)}
    assert by_name == {"old": Status.FAIL, "new": Status.PASS, "unknown": Status.WARN}
    assert statuses(run_check(SaKeyRotation, make_env(_keys_api()))) == [Status.PASS]


def _project_policy(*bindings: tuple[str, list[str]]) -> FakeGcpApi:
    return api_with_projects("p1").set("get_iam_policy", "projects/p1", value=policy(*bindings))


def test_sa_admin_roles() -> None:
    """REQ-0003-30, REQ-0003-31"""
    api = _project_policy(
        ("roles/editor", [f"serviceAccount:{DEFAULT_COMPUTE_SA}"]),
        ("roles/compute.admin", [f"serviceAccount:{USER_SA}", "user:a@example.com"]),
        ("roles/owner", ["serviceAccount:service-1@gcp-sa-x.iam.gserviceaccount.com"]),
        ("roles/viewer", [f"serviceAccount:{USER_SA}"]),
    )
    findings = run_check(SaNoAdminRoles, make_env(api))
    assert sorted(f.evidence["role"] for f in findings) == ["roles/compute.admin", "roles/editor"]
    assert set(statuses(findings)) == {Status.FAIL}
    clean = _project_policy(("roles/viewer", [f"serviceAccount:{USER_SA}"]))
    assert statuses(run_check(SaNoAdminRoles, make_env(clean))) == [Status.PASS]


def test_project_level_impersonation() -> None:
    """REQ-0003-30"""
    api = _project_policy(
        ("roles/iam.serviceAccountUser", ["user:a@example.com"]),
        ("roles/iam.serviceAccountTokenCreator", ["group:g@example.com"]),
    )
    assert statuses(run_check(NoProjectLevelSaImpersonation, make_env(api))) == [
        Status.FAIL,
        Status.FAIL,
    ]
    clean = _project_policy(("roles/viewer", ["user:a@example.com"]))
    assert statuses(run_check(NoProjectLevelSaImpersonation, make_env(clean))) == [Status.PASS]


def test_sa_separation_of_duties() -> None:
    """REQ-0003-30"""
    api = _project_policy(
        ("roles/iam.serviceAccountAdmin", ["user:a@example.com", "user:b@example.com"]),
        ("roles/iam.serviceAccountUser", ["user:a@example.com"]),
    )
    findings = run_check(SaSeparationOfDuties, make_env(api))
    assert [(f.status, f.evidence["member"]) for f in findings] == [
        (Status.FAIL, "user:a@example.com")
    ]
    clean = _project_policy(("roles/iam.serviceAccountAdmin", ["user:a@example.com"]))
    assert statuses(run_check(SaSeparationOfDuties, make_env(clean))) == [Status.PASS]
