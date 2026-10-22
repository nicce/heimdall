from __future__ import annotations

import re
from importlib import metadata

import heimdall


def test_package_metadata() -> None:
    """REQ-0001-01, REQ-0003-01, REQ-0007-01."""
    dist = metadata.distribution("heimdall-sec")
    assert dist.metadata["Name"] == "heimdall-sec"
    assert dist.metadata["Requires-Python"] == ">=3.11"
    assert dist.version == heimdall.__version__
    requires = dist.requires or []
    assert requires, "expected optional extras"
    extras_are_optional = all(
        re.search(r"extra\s*==\s*['\"](?:gcp|github|prowler)['\"]", req) for req in requires
    )
    assert extras_are_optional, requires
    assert any(req.startswith("google-api-python-client") for req in requires)
    assert any(req.startswith("google-auth") for req in requires)
    assert any(req.startswith("certifi") for req in requires)
    assert any(req.startswith("zizmor==") for req in requires)
    assert any(req.startswith("actionlint-py==") for req in requires)
    assert any(req.startswith("prowler==") for req in requires)
    assert "src/heimdall" in str(heimdall.__file__).replace("\\", "/")


def test_console_script_entry_point() -> None:
    """REQ-0001-03"""
    scripts = {ep.name: ep.value for ep in metadata.entry_points(group="console_scripts")}
    assert scripts.get("heimdall") == "heimdall.cli:main"
