from __future__ import annotations

from importlib import metadata

import secassess


def test_package_metadata() -> None:
    """REQ-0001-01"""
    dist = metadata.distribution("secassess")
    assert dist.metadata["Name"] == "secassess"
    assert dist.metadata["Requires-Python"] == ">=3.11"
    assert dist.version == secassess.__version__
    assert not dist.requires
    assert "src/secassess" in str(secassess.__file__).replace("\\", "/")


def test_console_script_entry_point() -> None:
    """REQ-0001-03"""
    scripts = {ep.name: ep.value for ep in metadata.entry_points(group="console_scripts")}
    assert scripts.get("secassess") == "secassess.cli:main"
