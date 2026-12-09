"""Tests for the Trivy subprocess runner (spec 0018)."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

import pytest

from heimdall.engines.trivy.runner import (
    ENVIRONMENT_ALLOW_LIST,
    TESTED_VERSION,
    TrivyEngine,
    TrivyExecutionError,
    TrivyUnavailableError,
    offline_requested,
    sanitized_environment,
)


class FakeRun:
    def __init__(self, report: dict[str, Any] | None = None, returncode: int = 0) -> None:
        self.report = report if report is not None else {"Results": []}
        self.returncode = returncode
        self.calls: list[dict[str, Any]] = []

    def __call__(self, argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
        self.calls.append({"argv": argv, **kwargs})
        if "--version" in argv:
            return subprocess.CompletedProcess(argv, 0, b"Version: 0.77.0\n", b"")
        if "--output" in argv:
            Path(argv[argv.index("--output") + 1]).write_text(json.dumps(self.report))
        kwargs["stderr"].write(b"boom token-123 failure")
        return subprocess.CompletedProcess(argv, self.returncode, b"", b"")


def engine(tmp_path: Path, run: FakeRun, **kwargs: Any) -> TrivyEngine:
    exe = tmp_path / "trivy"
    exe.write_text("")
    return TrivyEngine(str(exe), run=run, environ={"PATH": "/bin", "SECRET": "x"}, **kwargs)


def test_pin_matches_bundled_wheel() -> None:
    """REQ-0018-08: the tested version equals the pinned wheel version."""
    from heimdall_trivy.trivy_pin import TRIVY_VERSION  # noqa: PLC0415 - workspace package

    assert TESTED_VERSION == TRIVY_VERSION


def test_scan_arguments_and_environment(tmp_path: Path) -> None:
    """REQ-0018-10/11: allow-listed env, no shell, no exit-code, offline flag, no experimental."""
    run = FakeRun()
    result = engine(
        tmp_path, run, offline=True, cache_dir="/c", extra_env={"GITHUB_TOKEN": "t"}
    ).scan("image", "alpine:3", ["--scanners", "vuln"])
    assert result.version == "0.77.0"
    call = run.calls[-1]
    argv = call["argv"]
    assert argv[1] == "image"
    assert argv[-1] == "alpine:3"
    assert "--skip-db-update" in argv
    assert "--cache-dir" in argv
    assert "--exit-code" not in argv
    assert "k8s" not in argv
    assert "--show-suppressed" not in argv
    assert call["shell"] is False
    assert call["timeout"] == 1800
    assert call["env"] == {"PATH": "/bin", "GITHUB_TOKEN": "t"}


def test_nonzero_exit_is_redacted_error(tmp_path: Path) -> None:
    """REQ-0018-12: failures become sanitized errors."""
    with pytest.raises(TrivyExecutionError) as info:
        engine(tmp_path, FakeRun(returncode=2), extra_env={"GITHUB_TOKEN": "token-123"}).scan(
            "repo", "https://github.com/o/r"
        )
    assert "token-123" not in str(info.value)
    assert "***" in str(info.value)


def test_timeout_and_invalid_json(tmp_path: Path) -> None:
    """REQ-0018-12"""

    def timeout(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
        if "--version" in argv:
            return subprocess.CompletedProcess(argv, 0, b"0.77.0", b"")
        raise subprocess.TimeoutExpired(argv, 1)

    exe = tmp_path / "trivy"
    exe.write_text("")
    with pytest.raises(TrivyExecutionError, match="timed out"):
        TrivyEngine(str(exe), run=timeout, environ={}).scan("image", "x")
    run = FakeRun()
    run.report = []  # type: ignore[assignment]
    with pytest.raises(TrivyExecutionError, match="JSON object"):
        engine(tmp_path, run).scan("image", "x")


def test_missing_executable_is_unavailable(tmp_path: Path) -> None:
    """REQ-0018-06"""
    with pytest.raises(TrivyUnavailableError):
        TrivyEngine(str(tmp_path / "missing"), environ={}).version()


def test_environment_helpers() -> None:
    """REQ-0018-07/10"""
    env = sanitized_environment({"PATH": "p", "KUBECONFIG": "k", "GITHUB_TOKEN": "t"})
    assert env == {"PATH": "p"}
    assert "KUBECONFIG" not in ENVIRONMENT_ALLOW_LIST
    assert offline_requested({"HEIMDALL_TRIVY_OFFLINE": "1"})
    assert not offline_requested({})
