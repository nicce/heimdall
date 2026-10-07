"""Keep docs/controls.md and docs/permissions.md in sync with the registry."""

from __future__ import annotations

import re
from pathlib import Path

import secassess.providers.gcp.checks  # noqa: F401 - registers GCP checks
from secassess.core import default_registry

DOCS = Path(__file__).resolve().parents[2] / "docs"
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
    """REQ-0003-50"""
    rows = _rows()
    registered = {c.metadata.id: c.metadata for c in default_registry.all()}
    assert set(rows) == set(registered), "docs/controls.md is out of sync with the registry"
    for check_id, meta in registered.items():
        expected_refs = "; ".join(str(r) for r in meta.references)
        assert rows[check_id] == (meta.severity.value, expected_refs), check_id


def test_permissions_doc_covers_roles_and_apis() -> None:
    """REQ-0003-51"""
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
    ):
        assert f"`{api}.googleapis.com`" in text, api
    for prefix in {
        c.metadata.id.rsplit(".", 1)[0] for c in default_registry.select(providers=["gcp"])
    }:
        assert f"`{prefix}." in text or f"`{prefix}.*`" in text, prefix
