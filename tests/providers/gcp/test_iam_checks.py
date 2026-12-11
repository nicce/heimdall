"""PASS/FAIL tests for IAM checks."""

from __future__ import annotations

from heimdall.core import Status
from heimdall.providers.gcp.checks.iam import (
    NoConsumerAccounts,
)
from heimdall.providers.gcp.iam import is_google_managed_sa, is_user_managed_sa, parse_member
from tests.providers.gcp.fake import (
    FakeGcpApi,
    api_with_projects,
    make_env,
    policy,
    run_check,
)

USER_SA = "app@p1.iam.gserviceaccount.com"
DEFAULT_COMPUTE_SA = "123-compute@developer.gserviceaccount.com"


def test_service_account_classification() -> None:
    """REQ-0003-31"""
    for email in (
        "service-1@gserviceaccount.com",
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
    assert not is_google_managed_sa("service-1@evilgserviceaccount.com")
    assert not is_google_managed_sa("anything@gcp-sa-evilgserviceaccount.com")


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
