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
    "gcp.iam.no_user_managed_sa_keys": (H, ("1.5",)),
    "gcp.iam.sa_no_admin_roles": (H, ("1.6",)),
    "gcp.iam.no_project_level_sa_impersonation": (H, ("1.7",)),
    "gcp.iam.sa_key_rotation": (M, ("1.8",)),
    "gcp.iam.sa_separation_of_duties": (M, ("1.9",)),
    "gcp.kms.no_public_keys": (H, ("1.10",)),
    "gcp.kms.key_rotation": (M, ("1.11",)),
    "gcp.kms.separation_of_duties": (M, ("1.12",)),
    "gcp.apikeys.application_restrictions": (M, ("1.14",)),
    "gcp.org.essential_contacts": (M, ("1.17",)),
    "gcp.orgpolicy.baseline": (M, ()),
    "gcp.logging.audit_logs_all_services": (M, ("2.1",)),
    "gcp.logging.sink_all_logs": (H, ("2.3",)),
    "gcp.logging.sink_retention_locked": (M, ("2.4",)),
    "gcp.network.dns_logging": (L, ("2.13",)),
    "gcp.logging.asset_inventory_enabled": (L, ("2.14",)),
    "gcp.network.no_default_network": (M, ("3.1",)),
    "gcp.network.no_legacy_networks": (M, ("3.2",)),
    "gcp.dns.dnssec_enabled": (M, ("3.3",)),
    "gcp.dns.dnssec_no_rsasha1": (M, ("3.4", "3.5")),
    "gcp.network.no_ssh_from_internet": (H, ("3.6",)),
    "gcp.network.no_rdp_from_internet": (H, ("3.7",)),
    "gcp.network.subnet_flow_logs": (M, ("3.10",)),
    # spec 0004
    "gcp.monitoring.alert_project_ownership_changes": (M, ("2.5",)),
    "gcp.monitoring.alert_audit_config_changes": (M, ("2.6",)),
    "gcp.monitoring.alert_custom_role_changes": (L, ("2.7",)),
    "gcp.monitoring.alert_firewall_changes": (L, ("2.8",)),
    "gcp.monitoring.alert_route_changes": (L, ("2.9",)),
    "gcp.monitoring.alert_network_changes": (L, ("2.10",)),
    "gcp.monitoring.alert_bucket_iam_changes": (L, ("2.11",)),
    "gcp.monitoring.alert_sql_config_changes": (L, ("2.12",)),
    "gcp.network.lb_logging_enabled": (L, ("2.17",)),
    "gcp.network.ssl_policy_strong": (M, ("3.11",)),
    "gcp.compute.no_default_sa": (M, ("4.1",)),
    "gcp.compute.no_default_sa_full_access": (H, ("4.2",)),
    "gcp.compute.block_project_ssh_keys": (M, ("4.3",)),
    "gcp.compute.os_login_enabled": (M, ("4.4",)),
    "gcp.compute.serial_port_disabled": (M, ("4.5",)),
    "gcp.compute.no_ip_forwarding": (M, ("4.6",)),
    "gcp.compute.shielded_vm": (L, ("4.8",)),
    "gcp.compute.no_public_ip": (M, ("4.9",)),
    "gcp.compute.confidential_computing": (L, ("4.11",)),
    "gcp.storage.no_public_buckets": (H, ("5.1",)),
    "gcp.storage.uniform_bucket_level_access": (M, ("5.2",)),
    "gcp.sql.mysql_skip_show_database": (L, ("6.1.2",)),
    "gcp.sql.mysql_local_infile_off": (M, ("6.1.3",)),
    "gcp.sql.postgres_log_error_verbosity": (L, ("6.2.1",)),
    "gcp.sql.postgres_log_connections": (L, ("6.2.2",)),
    "gcp.sql.postgres_log_disconnections": (L, ("6.2.3",)),
    "gcp.sql.postgres_log_statement": (L, ("6.2.4",)),
    "gcp.sql.postgres_log_min_messages": (L, ("6.2.5",)),
    "gcp.sql.postgres_log_min_error_statement": (L, ("6.2.6",)),
    "gcp.sql.postgres_log_min_duration_statement": (L, ("6.2.7",)),
    "gcp.sql.postgres_pgaudit": (L, ("6.2.8",)),
    "gcp.sql.sqlserver_external_scripts_off": (L, ("6.3.1",)),
    "gcp.sql.sqlserver_cross_db_ownership_chaining_off": (L, ("6.3.2",)),
    "gcp.sql.sqlserver_user_connections": (L, ("6.3.3",)),
    "gcp.sql.sqlserver_user_options": (L, ("6.3.4",)),
    "gcp.sql.sqlserver_remote_access_off": (L, ("6.3.5",)),
    "gcp.sql.sqlserver_trace_flag_3625": (L, ("6.3.6",)),
    "gcp.sql.sqlserver_contained_db_auth_off": (L, ("6.3.7",)),
    "gcp.sql.ssl_required": (M, ("6.4",)),
    "gcp.sql.no_public_authorized_networks": (H, ("6.5",)),
    "gcp.sql.no_public_ip": (M, ("6.7",)),
    "gcp.sql.automated_backups": (M, ("6.8",)),
    "gcp.sql.deletion_protection": (L, ("6.9",)),
    "gcp.bigquery.no_public_datasets": (H, ("7.1",)),
    "gcp.bigquery.table_cmek": (L, ("7.2",)),
    "gcp.bigquery.dataset_default_cmek": (L, ("7.3",)),
    "gcp.dataproc.cmek": (L, ("8.1",)),
}

GCP_CHECKS = default_registry.select(providers=["gcp"], engines=["native"])
API_METHODS = [
    name
    for name in vars(FakeGcpApi)
    if not name.startswith("_") and name not in {"set", "fail", "get_project", "get_folder"}
]


def test_registered_checks_match_spec_table() -> None:
    """REQ-0003-30, REQ-0004-20, REQ-0004-21, REQ-0004-22"""
    assert len(EXPECTED) == 71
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
    """REQ-0003-25, REQ-0003-34, REQ-0004-23, REQ-0004-24"""
    findings = run_check(check_cls, make_env(_failing_api(error)))
    assert findings
    assert {f.status for f in findings} == {expected}
    assert all(f.check_id == check_cls.metadata.id for f in findings)


@pytest.mark.parametrize("check_cls", GCP_CHECKS, ids=lambda c: c.metadata.id)
def test_checks_without_projects_or_org_do_not_crash(check_cls: type[Check]) -> None:
    """REQ-0003-24, REQ-0003-34, REQ-0004-24"""
    findings = run_check(check_cls, make_env(FakeGcpApi(), projects=(), org_id=None))
    assert [f.status for f in findings] == [Status.SKIPPED]
