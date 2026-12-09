"""Build hook: download the pinned Trivy release, verify its checksum and embed it."""

from __future__ import annotations

import hashlib
import importlib.util
import io
import os
import platform
import tarfile
import urllib.request
from pathlib import Path
from typing import Any

from hatchling.builders.hooks.plugin.interface import BuildHookInterface

ROOT = Path(__file__).resolve().parent


def _load_pin() -> Any:
    spec = importlib.util.spec_from_file_location(
        "trivy_pin", ROOT / "src" / "heimdall_trivy" / "trivy_pin.py"
    )
    if spec is None or spec.loader is None:
        raise RuntimeError("cannot load trivy_pin.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TrivyBuildHook(BuildHookInterface):  # type: ignore[type-arg]
    PLUGIN_NAME = "custom"

    def initialize(self, version: str, build_data: dict[str, Any]) -> None:
        if self.target_name != "wheel":
            return
        pin = _load_pin()
        key = (
            os.environ.get("HEIMDALL_TRIVY_BUILD_SYSTEM", platform.system()),
            os.environ.get("HEIMDALL_TRIVY_BUILD_MACHINE", platform.machine()),
        )
        if key not in pin.PLATFORMS:
            raise RuntimeError(f"unsupported platform for bundled trivy: {key}")
        asset, wheel_platform = pin.PLATFORMS[key]
        archive = self._fetch(pin, asset)
        out_dir = ROOT / "src" / "heimdall_trivy" / "bin"
        out_dir.mkdir(parents=True, exist_ok=True)
        target = out_dir / "trivy"
        with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tar:
            extracted = tar.extractfile(tar.getmember("trivy"))
            if extracted is None:
                raise RuntimeError("trivy archive member is not a regular file")
            target.write_bytes(extracted.read())
        target.chmod(0o755)
        build_data["pure_python"] = False
        build_data["tag"] = f"py3-none-{wheel_platform}"

    def _fetch(self, pin: Any, asset: str) -> bytes:
        url = pin.RELEASE_URL.format(version=pin.TRIVY_VERSION, asset=asset)
        if not url.startswith("https://github.com/aquasecurity/trivy/releases/download/"):
            raise RuntimeError(f"refusing unexpected download url: {url}")
        with urllib.request.urlopen(url, timeout=300) as response:  # noqa: S310
            data: bytes = response.read()
        digest = hashlib.sha256(data).hexdigest()
        if digest != pin.CHECKSUMS[asset]:
            raise RuntimeError(f"checksum mismatch for {asset}: got {digest}")
        return data
