"""Bundled Trivy executable. The binary is embedded at build time, never downloaded at run time."""

from __future__ import annotations

import os
import sys
from pathlib import Path

from heimdall_trivy.trivy_pin import TRIVY_VERSION

__all__ = ["TRIVY_VERSION", "binary_path", "main"]


def binary_path() -> Path:
    """Return the bundled Trivy executable path."""
    return Path(__file__).resolve().parent / "bin" / "trivy"


def main() -> None:
    """Replace the current process with the bundled Trivy."""
    binary = binary_path()
    if not binary.is_file():
        sys.stderr.write(f"bundled trivy binary missing: {binary}\n")
        raise SystemExit(127)
    os.execv(binary, [str(binary), *sys.argv[1:]])  # noqa: S606 - fixed bundled path, no shell
