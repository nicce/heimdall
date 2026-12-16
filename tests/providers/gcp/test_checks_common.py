"""Cross-check tests: registered metadata and error/skip handling for every GCP check."""

from __future__ import annotations

import pytest

import heimdall.providers.gcp.checks  # noqa: F401 - registers checks
from heimdall.core import Check, Severity, Status, default_registry
from heimdall.providers.gcp.errors import ApiDisabledError, NotFoundError, PermissionDeniedError
from tests.providers.gcp.fake import FakeGcpApi, api_with_projects, make_env, run_check

H, M, L = Severity.HIGH, Severity.MEDIUM, Severity.LOW

EXPECTED: dict[str, tuple[Severity, tuple[str, ...]]] = {
    "gcp.iam.no_consumer_accounts": (H, ("1.2",)),
    "gcp.apikeys.application_restrictions": (M, ("1.14",)),
    "gcp.orgpolicy.baseline": (M, ()),
    "gcp.logging.required_audit_logs": (M, ("2.1",)),
    "gcp.network.dns_logging_project_scoped": (L, ("2.13",)),
    "gcp.network.no_numeric_tcp_ssh_rdp_from_internet": (H, ("3.6", "3.7")),
    # spec 0004
    "gcp.network.ssl_policy_strong": (M, ("3.11",)),
    "gcp.sql.deletion_protection": (L, ("6.9",)),
    "gcp.sql.no_ipv6_wide_authorized_networks": (H, ("6.5",)),
}

GCP_CHECKS = default_registry.select(providers=["gcp"], engines=["native"])
API_METHODS = [
    name
    for name in vars(FakeGcpApi)
    if not name.startswith("_") and name not in {"set", "fail", "get_project", "get_folder"}
]


def test_registered_checks_match_spec_table() -> None:
    """REQ-0003-30, REQ-0004-20/21/22, REQ-0022-01/10"""
    assert len(EXPECTED) == 9
    registered = {c.metadata.id: c.metadata for c in GCP_CHECKS}
    assert set(registered) == set(EXPECTED)
    for check_id, (severity, cis_ids) in EXPECTED.items():
        meta = registered[check_id]
        assert (meta.provider, meta.scope, meta.severity) == ("gcp", "foundation", severity)
        cis_refs = tuple(r.control_id for r in meta.references if r.framework == "CIS GCP")
        assert cis_refs == cis_ids, check_id
        assert all(r.version == "5.0.0" for r in meta.references if r.framework == "CIS GCP")
        assert meta.references, check_id
        assert meta.remediation, check_id


def test_retired_api_key_checks_are_not_registered() -> None:
    """REQ-0019-02/03: keep application restrictions while retiring overlaps."""
    ids = {check.metadata.id for check in GCP_CHECKS}
    assert not ids.intersection(
        {
            "gcp.apikeys.no_api_keys",
            "gcp.apikeys.api_restrictions",
            "gcp.apikeys.rotation",
        }
    )
    assert "gcp.apikeys.application_restrictions" in ids


def test_prioritized_retired_ids_remain_unregistered() -> None:
    """REQ-0019-02/03, REQ-0022-01"""
    ids = {check.metadata.id for check in GCP_CHECKS}
    assert not ids.intersection(
        {
            "gcp.logging.audit_logs_all_services",
            "gcp.network.dns_logging",
            "gcp.network.no_ssh_from_internet",
            "gcp.network.no_rdp_from_internet",
            "gcp.sql.no_public_authorized_networks",
        }
    )


def _failing_api(error: Exception) -> FakeGcpApi:
    api = api_with_projects("p1")
    for method in API_METHODS:
        api.fail(method, error=error)
    return api


@pytest.mark.parametrize("check_cls", GCP_CHECKS, ids=lambda c: c.metadata.id)
@pytest.mark.parametrize(
    ("error", "expected"),
    [
        (PermissionDeniedError("HTTP 403: denied"), Status.ERROR),
        (NotFoundError("HTTP 404: gone"), Status.ERROR),
        (ApiDisabledError("HTTP 403: disabled"), Status.SKIPPED),
    ],
)
def test_api_errors_become_per_resource_findings(
    check_cls: type[Check], error: Exception, expected: Status
) -> None:
    """REQ-0003-25, REQ-0003-34, REQ-0004-23/24, REQ-0022-09"""
    findings = run_check(check_cls, make_env(_failing_api(error)))
    assert findings
    assert {f.status for f in findings} == {expected}
    assert all(f.check_id == check_cls.metadata.id for f in findings)


@pytest.mark.parametrize("check_cls", GCP_CHECKS, ids=lambda c: c.metadata.id)
def test_checks_without_projects_or_org_do_not_crash(check_cls: type[Check]) -> None:
    """REQ-0003-24/34, REQ-0004-24, REQ-0022-09"""
    findings = run_check(check_cls, make_env(FakeGcpApi(), projects=(), org_id=None))
    assert [f.status for f in findings] == [Status.SKIPPED]
