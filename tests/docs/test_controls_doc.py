"""Keep docs/controls.md and docs/permissions.md in sync with the registry."""

from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path

import heimdall.providers.gcp.checks  # registers GCP checks
import heimdall.providers.github.checks
import heimdall.providers.gke.checks  # noqa: F401 - registers GKE checks
from heimdall.core import default_registry

DOCS = Path(__file__).resolve().parents[2] / "docs"
PROWLER_METADATA = Path(__file__).with_name("prowler-5.55.0-gcp-metadata.json")
ROW = re.compile(r"^\| `(?P<id>[a-z0-9_.]+)` \| (?P<severity>[A-Z]+) \| (?P<refs>[^|]+) \|")


def _rows() -> dict[str, tuple[str, str]]:
    rows: dict[str, tuple[str, str]] = {}
    for line in (DOCS / "controls.md").read_text(encoding="utf-8").splitlines():
        match = ROW.match(line)
        if match:
            assert match["id"] not in rows, f"duplicate row for {match['id']}"
            rows[match["id"]] = (match["severity"], match["refs"].strip())
    return rows


def test_controls_doc_lists_every_registered_check() -> None:
    """REQ-0003-50, REQ-0004-30, REQ-0005-40, REQ-0007-40, REQ-0022-10."""
    rows = _rows()
    registered = {
        c.metadata.id: c.metadata for c in default_registry.select(engines=["native", "analyzers"])
    }
    assert set(rows) == set(registered), "docs/controls.md is out of sync with the registry"
    for check_id, meta in registered.items():
        expected_refs = "; ".join(str(r) for r in meta.references)
        assert rows[check_id] == (meta.severity.value, expected_refs), check_id


def test_native_retirement_migration_guidance_is_documented() -> None:
    """REQ-0019-04."""
    readme = (DOCS.parent / "README.md").read_text(encoding="utf-8")
    guidance = " ".join(readme.split("Several native checks have been retired", 1)[1].split())
    assert "[spec 0019]" in guidance
    assert "old and replacement IDs and known differences" in guidance
    assert "Native-only scans no longer assess those settings." in guidance
    assert "Update explicit check filters and policy decisions" in guidance
    assert "old IDs and resource identities are not automatically translated." in guidance


def test_controls_doc_provider_counts_match_registry() -> None:
    """REQ-0008-21."""
    text = (DOCS / "controls.md").read_text(encoding="utf-8")
    labels = {"gcp": "Google Cloud", "gke": "Google Kubernetes Engine", "github": "GitHub"}
    for provider, label in labels.items():
        section = text.split(f"## {label} (`provider = {provider}`)", 1)[1].split("\n## ", 1)[0]
        documented = re.search(r"\*\*Automated checks: (?P<count>\d+)\*\*", section)
        assert documented, provider
        actual = len(default_registry.select(providers=[provider], engines=["native", "analyzers"]))
        assert int(documented["count"]) == actual, provider


def test_permissions_doc_covers_roles_and_apis() -> None:
    """REQ-0003-51, REQ-0004-33, REQ-0005-41, REQ-0022-10"""
    text = (DOCS / "permissions.md").read_text(encoding="utf-8")
    for role in (
        "roles/iam.securityReviewer",
        "roles/browser",
        "roles/cloudkms.viewer",
        "roles/serviceusage.apiKeysViewer",
        "roles/essentialcontacts.viewer",
        "roles/orgpolicy.policyViewer",
        "roles/logging.viewer",
        "roles/compute.networkViewer",
        "roles/dns.reader",
        "roles/monitoring.viewer",
        "roles/compute.viewer",
        "roles/cloudsql.viewer",
        "roles/bigquery.metadataViewer",
        "roles/dataproc.viewer",
        "roles/container.clusterViewer",
        "storage.buckets.getIamPolicy",
    ):
        assert role in text, role
    for api in (
        "cloudresourcemanager",
        "iam",
        "cloudkms",
        "apikeys",
        "essentialcontacts",
        "orgpolicy",
        "logging",
        "storage",
        "serviceusage",
        "compute",
        "dns",
        "monitoring",
        "sqladmin",
        "bigquery",
        "dataproc",
        "container",
        "containerscanning",
    ):
        assert f"`{api}.googleapis.com`" in text, api
    for prefix in {
        c.metadata.id.rsplit(".", 1)[0]
        for c in default_registry.select(providers=["gcp"], engines=["native", "analyzers"])
    }:
        assert f"`{prefix}." in text or f"`{prefix}.*`" in text, prefix
    assert "Prowler's BigQuery table check" in text


def test_gke_docs_state_api_only_workload_gap() -> None:
    """REQ-0005-30, REQ-0005-31, REQ-0005-33, REQ-0005-42, REQ-0005-43"""
    controls = (DOCS / "controls.md").read_text(encoding="utf-8")
    permissions = (DOCS / "permissions.md").read_text(encoding="utf-8")
    manual = (DOCS / "manual-checks" / "gcp-workloads-gke.md").read_text(encoding="utf-8")
    readme = (DOCS.parent / "README.md").read_text(encoding="utf-8")
    agents = (DOCS.parent / "AGENTS.md").read_text(encoding="utf-8")
    for text in (controls, manual, readme):
        assert "pod" in text.lower()
        assert "workload" in text.lower()
        assert "Kubernetes API" in text
    assert "kubeconfig" in permissions
    assert "🚧 GKE / workload checks" in agents


def test_github_workflow_docs_and_roadmap_are_complete() -> None:
    """REQ-0007-30, REQ-0007-40, REQ-0007-41."""
    permissions = (DOCS / "permissions.md").read_text(encoding="utf-8")
    readme = (DOCS.parent / "README.md").read_text(encoding="utf-8")
    agents = (DOCS.parent / "AGENTS.md").read_text(encoding="utf-8")
    spec = (DOCS.parent / "specs" / "0007-github-actions-workflow-checks.md").read_text(
        encoding="utf-8"
    )
    assert "Contents: read" in permissions
    assert "not proof" in readme
    assert "6. ✅ GitHub org/repo and GitHub Actions workflow checks." in agents
    assert "- **Status**: Implemented" in spec


def test_permissions_doc_covers_all_provider_boundaries() -> None:
    """REQ-0008-22."""
    text = (DOCS / "permissions.md").read_text(encoding="utf-8")
    for phrase in (
        "Application Default Credentials",
        "roles/iam.securityReviewer",
        "GKE scan permissions and scope",
        "roles/container.clusterViewer",
        "GITHUB_TOKEN",
        "Contents: read",
        "does not require Kubernetes RBAC",
        "does not clone repositories",
    ):
        assert phrase in text


def _cis_v5_ids() -> set[str]:
    def span(prefix: str, first: int, last: int) -> set[str]:
        return {f"{prefix}{n}" for n in range(first, last + 1)}

    return (
        span("1.1.", 1, 4)
        | span("1.", 2, 18)
        | span("2.", 1, 17)
        | span("3.", 1, 12)
        | span("4.", 1, 12)
        | span("5.", 1, 2)
        | span("6.1.", 1, 3)
        | span("6.2.", 1, 8)
        | span("6.3.", 1, 7)
        | span("6.", 4, 9)
        | span("7.", 1, 4)
        | {"8.1"}
    )


CIS_REF = re.compile(r"CIS GCP v5\.0\.0 (?P<id>\d+(?:\.\d+)+)")
MANUAL_ROW = re.compile(r"^\| (?P<ids>\d[\d., ]*) \| `(?P<entry>manual\.gcp\.[a-z0-9_.]+)` \|$")
MANUAL_HEADING = re.compile(r"^### `(?P<id>manual\.[a-z0-9_.]+)` ", re.MULTILINE)


def _manual_table() -> dict[str, str]:
    text = (DOCS / "controls.md").read_text(encoding="utf-8")
    section = text.split("### Manual CIS GCP controls", 1)[1]
    table: dict[str, str] = {}
    for line in section.splitlines():
        match = MANUAL_ROW.match(line)
        if match:
            for cis_id in match["ids"].split(","):
                table[cis_id.strip()] = match["entry"]
    return table


def test_cis_gcp_v5_controls_are_mapped() -> None:
    """REQ-0004-31, REQ-0019-01/05: distinguish Prowler mappings from native coverage."""
    automated = {
        m["id"]
        for c in default_registry.select(providers=["gcp"], engines=["native", "analyzers"])
        for ref in c.metadata.references
        if (m := CIS_REF.fullmatch(str(ref)))
    }
    manual = _manual_table()
    prowler_checks = {
        "1.5": "iam_sa_no_user_managed_keys",
        "1.6": "iam_sa_no_administrative_privileges",
        "1.7": "iam_no_service_roles_at_project_level",
        "1.8": "iam_sa_user_managed_key_rotate_90_days",
        "1.10": "kms_key_not_publicly_accessible",
        "1.11": "kms_key_rotation_max_90_days",
        "1.12": "iam_role_kms_enforce_separation_of_duties",
        "1.13": "apikeys_key_exists",
        "1.15": "apikeys_api_restrictions_configured",
        "1.16": "apikeys_key_rotated_in_90_days",
        "1.17": "iam_organization_essential_contacts_configured",
        "2.1": "iam_audit_logs_enabled",
        "2.4": "cloudstorage_bucket_log_retention_policy_lock",
        "2.5": "logging_log_metric_filter_and_alert_for_project_ownership_changes_enabled",
        "2.6": "logging_log_metric_filter_and_alert_for_audit_configuration_changes_enabled",
        "2.7": "logging_log_metric_filter_and_alert_for_custom_role_changes_enabled",
        "2.8": "logging_log_metric_filter_and_alert_for_vpc_firewall_rule_changes_enabled",
        "2.9": "logging_log_metric_filter_and_alert_for_vpc_network_route_changes_enabled",
        "2.10": "logging_log_metric_filter_and_alert_for_vpc_network_changes_enabled",
        "2.11": "logging_log_metric_filter_and_alert_for_bucket_permission_changes_enabled",
        "2.12": (
            "logging_log_metric_filter_and_alert_for_sql_instance_configuration_changes_enabled"
        ),
        "2.14": "iam_cloud_asset_inventory_enabled",
        "2.17": "compute_loadbalancer_logging_enabled",
        "3.1": "compute_network_default_in_use",
        "3.2": "compute_network_not_legacy",
        "3.3": "dns_dnssec_disabled",
        "3.4": "dns_rsasha1_in_use_to_key_sign_in_dnssec",
        "3.5": "dns_rsasha1_in_use_to_zone_sign_in_dnssec",
        "3.6": "compute_firewall_ssh_access_from_the_internet_allowed",
        "3.7": "compute_firewall_rdp_access_from_the_internet_allowed",
        "3.10": "compute_subnet_flow_logs_enabled",
        "4.1": "compute_instance_default_service_account_in_use",
        "4.2": "compute_instance_default_service_account_in_use_with_full_api_access",
        "4.3": "compute_instance_block_project_wide_ssh_keys_disabled",
        "4.4": "compute_project_os_login_enabled",
        "4.5": "compute_instance_serial_ports_in_use",
        "4.6": "compute_instance_ip_forwarding_is_enabled",
        "4.8": "compute_instance_shielded_vm_enabled",
        "4.9": "compute_instance_public_ip",
        "4.11": "compute_instance_confidential_computing_enabled",
        "5.1": "cloudstorage_bucket_public_access",
        "5.2": "cloudstorage_bucket_uniform_bucket_level_access",
        "6.1.2": "cloudsql_instance_mysql_skip_show_database_flag",
        "6.1.3": "cloudsql_instance_mysql_local_infile_flag",
        "6.2.1": "cloudsql_instance_postgres_log_error_verbosity_flag",
        "6.2.2": "cloudsql_instance_postgres_log_connections_flag",
        "6.2.3": "cloudsql_instance_postgres_log_disconnections_flag",
        "6.2.4": "cloudsql_instance_postgres_log_statement_flag",
        "6.2.5": "cloudsql_instance_postgres_log_min_messages_flag",
        "6.2.6": "cloudsql_instance_postgres_log_min_error_statement_flag",
        "6.2.7": "cloudsql_instance_postgres_log_min_duration_statement_flag",
        "6.2.8": "cloudsql_instance_postgres_enable_pgaudit_flag",
        "6.3.1": "cloudsql_instance_sqlserver_external_scripts_enabled_flag",
        "6.3.2": "cloudsql_instance_sqlserver_cross_db_ownership_chaining_flag",
        "6.3.3": "cloudsql_instance_sqlserver_user_connections_flag",
        "6.3.4": "cloudsql_instance_sqlserver_user_options_flag",
        "6.3.5": "cloudsql_instance_sqlserver_remote_access_flag",
        "6.3.6": "cloudsql_instance_sqlserver_trace_flag",
        "6.3.7": "cloudsql_instance_sqlserver_contained_database_authentication_flag",
        "6.4": "cloudsql_instance_ssl_connections",
        "6.5": "cloudsql_instance_public_access",
        "6.8": "cloudsql_instance_automated_backups",
        "7.1": "bigquery_dataset_public_access",
        "7.2": "bigquery_table_cmk_encryption",
        "7.3": "bigquery_dataset_cmk_encryption",
        "8.1": "dataproc_encrypted_with_cmks_disabled",
    }
    metadata = json.loads(PROWLER_METADATA.read_text(encoding="utf-8"))
    project = tomllib.loads((DOCS.parent / "pyproject.toml").read_text(encoding="utf-8"))
    dependencies = [
        dependency.split(";")[0].strip() for dependency in project["project"]["dependencies"]
    ]
    assert f"prowler=={metadata['version']}" in dependencies
    requirements = metadata["requirements"]
    for control, check in prowler_checks.items():
        assert check in requirements[control]
    for service, control, check in (
        ("iam", "1.9", "iam_role_sa_enforce_separation_of_duties"),
        ("logging", "2.3", "logging_sink_created"),
        ("compute", "2.13", "compute_network_dns_logging_enabled"),
    ):
        assert check not in requirements[control]
        assert metadata["check_ids"][f"{service}/{check}"] == check
    assert "cloudsql_instance_public_ip" not in requirements["6.7"]
    assert (
        metadata["check_ids"]["cloudsql/cloudsql_instance_public_ip"]
        == "cloudsql_instance_public_ip"
    )
    expected = _cis_v5_ids()
    assert len(expected) == 93
    assert "2.13" in automated
    assert not set(manual) - expected, "manual table lists unknown CIS ids"
    assert expected - automated - set(manual) - set(prowler_checks) == {"1.9", "2.3", "6.7"}


def test_gke_replacements_are_in_prowler_gcp_metadata() -> None:
    """REQ-0019-03/06: the pinned metadata identifies the GCP replacements."""
    metadata = json.loads(PROWLER_METADATA.read_text(encoding="utf-8"))
    for service, check in (
        ("gcr", "gcr_container_scanning_enabled"),
        ("compute", "compute_instance_public_ip"),
        ("compute", "compute_instance_shielded_vm_enabled"),
    ):
        assert metadata["check_ids"][f"{service}/{check}"] == check


def test_manual_table_entries_exist() -> None:
    """REQ-0004-31, REQ-0004-32"""
    checklist = (DOCS / "manual-checks" / "gcp-foundation.md").read_text(encoding="utf-8")
    existing = set(MANUAL_HEADING.findall(checklist))
    manual = _manual_table()
    assert manual
    assert set(manual.values()) <= existing
    sections = {
        m["id"]: m["body"]
        for m in re.finditer(
            r"^### `(?P<id>manual\.[a-z0-9_.]+)` (?P<body>.*?)(?=^##|\Z)",
            checklist,
            re.MULTILINE | re.DOTALL,
        )
    }
    for cis_id, entry in manual.items():
        refs = re.search(r"\*\*References\*\*:(.*)", sections[entry])
        assert refs, entry
        assert "CIS GCP v5.0.0" in refs[1], entry
        assert re.search(rf"(?<![\d.]){re.escape(cis_id)}(?![\d.])", refs[1]), (cis_id, entry)
    for cis_id in ("1.18", "2.2", "3.9", "3.12", "4.7", "4.10", "4.12", "6.1.1", "6.6", "7.4"):
        assert cis_id in manual, cis_id


def test_prowler_docs_cover_registered_engine_checks() -> None:
    """REQ-0010-50, REQ-0010-51, REQ-0010-52, REQ-0010-53."""
    controls = (DOCS / "controls.md").read_text(encoding="utf-8")
    permissions = (DOCS / "permissions.md").read_text(encoding="utf-8")
    readme = (DOCS.parent / "README.md").read_text(encoding="utf-8")
    agents = (DOCS.parent / "AGENTS.md").read_text(encoding="utf-8")
    for check in default_registry.select(engines=["prowler"]):
        assert f"`{check.metadata.id}`" in controls, check.metadata.id
    assert "third-party" in controls
    for phrase in (
        "roles/viewer",
        "roles/serviceusage.serviceUsageConsumer",
        "storage.buckets.getIamPolicy",
        "roles/iam.securityReviewer",
    ):
        assert phrase in permissions
    for phrase in ("uv sync", "--engine"):
        assert phrase in readme
    assert "Prowler as default engine" in agents
