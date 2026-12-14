from __future__ import annotations

import re
import sys
import tomllib
from importlib import metadata
from pathlib import Path

import heimdall
from heimdall.engines.prowler.runner import TESTED_VERSION_PREFIX


def test_package_metadata() -> None:
    """REQ-0001-01, REQ-0003-01, REQ-0007-01, REQ-0018-06."""
    dist = metadata.distribution("heimdall-sec")
    assert dist.metadata["Name"] == "heimdall-sec"
    assert dist.metadata["Requires-Python"] == ">=3.13"
    assert dist.version == heimdall.__version__
    requires = dist.requires or []
    assert not any(re.search(r"extra\s*==", req) for req in requires), requires
    assert not dist.metadata.get_all("Provides-Extra")
    assert any(req.startswith("google-api-python-client") for req in requires)
    assert any(req.startswith("google-auth") for req in requires)
    assert any(req.startswith("certifi") for req in requires)
    assert any(req.startswith("zizmor==") for req in requires)
    assert any(req.startswith("actionlint-py==") for req in requires)
    assert any(req.startswith("prowler==") for req in requires)
    assert any(req.startswith("heimdall-trivy") for req in requires)
    if sys.version_info < (3, 14):
        assert metadata.version("prowler").startswith(TESTED_VERSION_PREFIX)
    assert "src/heimdall" in str(heimdall.__file__).replace("\\", "/")


def test_console_script_entry_point() -> None:
    """REQ-0001-03"""
    scripts = {ep.name: ep.value for ep in metadata.entry_points(group="console_scripts")}
    assert scripts.get("heimdall") == "heimdall.cli:main"


def test_locked_dependencies_exclude_huawei_sdks() -> None:
    """REQ-0018-09."""
    lock = tomllib.loads((Path(__file__).resolve().parents[1] / "uv.lock").read_text())
    assert not [
        package["name"]
        for package in lock["package"]
        if package["name"].startswith("huaweicloudsdk")
    ]
