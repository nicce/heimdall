"""REQ-0010-01..04, REQ-0010-10..14."""

from __future__ import annotations

import os
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from heimdall.engines.prowler.runner import (
    INSTALL_HINT,
    PATH_ENV,
    ProwlerEngine,
    ProwlerExecutionError,
    ProwlerUnavailableError,
    sanitized_environment,
)


def make_executable(tmp_path: Path, body: str) -> str:
    script = tmp_path / "prowler-stub"
    script.write_text(f"#!{sys.executable}\n{body}", encoding="utf-8")
    script.chmod(script.stat().st_mode | stat.S_IEXEC)
    return str(script)


STUB = """
import json, os, sys
args = sys.argv[1:]
if args == ["--version"]:
    print("Prowler 5.44.0 (You are running the latest version, yay!)")
    sys.exit(0)
out = args[args.index("--output-directory") + 1]
with open(os.path.join(out, "args.json"), "w") as f:
    json.dump({"args": args, "env": dict(os.environ)}, f)
mode = os.environ.get("STUB_MODE", "ok")
if mode == "fail":
    sys.stderr.write("boom " * 400)
if mode == "diagnostic":
    sys.stderr.write(
        "\\n2025-06-16 09:16:25,123 [File: collector.py:10] "
        "\\t[Module: collector]\\t ERROR: collector failed\\n"
    )
if mode == "diagnostic-json":
    sys.stderr.write(
        '{"timestamp": "2025-06-16 09:16:25,123", "filename": "collector.py:10", '
        '"level": "CRITICAL", "module": "collector", "message": "collector failed"}\\n'
    )
if mode == "warning":
    sys.stderr.write(
        "\\n2025-06-16 09:16:25,123 [File: collector.py:10] "
        "\\t[Module: collector]\\t WARNING: retrying request\\n"
    )
if mode == "fail":
    sys.exit(1)
if mode == "nofile":
    sys.exit(0)
if mode == "bad":
    open(os.path.join(out, "out.ocsf.json"), "w").write("{not json")
    sys.exit(0)
records = [{"metadata": {"event_code": "x"}}]
open(os.path.join(out, "out.ocsf.json"), "w").write(json.dumps(records))
sys.exit(3)
"""


def test_discovery_order_and_missing(tmp_path: Path) -> None:
    """REQ-0010-01, REQ-0010-03"""
    stub = make_executable(tmp_path, STUB)
    assert ProwlerEngine(stub, environ={}).locate() == stub
    assert ProwlerEngine(environ={PATH_ENV: stub}).locate() == stub
    with pytest.raises(ProwlerUnavailableError, match="not found"):
        ProwlerEngine(str(tmp_path / "missing"), environ={}).locate()
    engine = ProwlerEngine(environ={"PATH": str(tmp_path / "empty")})
    sibling = Path(sys.executable).with_name("prowler")
    if not sibling.is_file():
        with pytest.raises(ProwlerUnavailableError) as info:
            engine.locate()
        assert str(info.value) == INSTALL_HINT


def test_scan_arguments_environment_and_exit_code_3(tmp_path: Path) -> None:
    """REQ-0010-10, REQ-0010-11, REQ-0010-12, REQ-0010-13, REQ-0010-04"""
    seen: dict[str, Any] = {}

    def run(command: list[str], **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
        seen["kwargs"] = kwargs
        return subprocess.run(command, **kwargs)  # noqa: S603, PLW1510 - stub executable

    stub = make_executable(tmp_path, STUB)
    environ = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": str(tmp_path),
        "GITHUB_TOKEN": "ghp_secret",
        "AWS_SECRET_ACCESS_KEY": "nope",
        "GOOGLE_APPLICATION_CREDENTIALS": "/adc.json",
    }
    engine = ProwlerEngine(stub, environ=environ, quota_project="billing", run=run)
    result = engine.scan("gcp", ["--project-id", "p1"])
    assert engine.version() == "5.44.0"
    assert result.version == "5.44.0"
    assert result.records == [{"metadata": {"event_code": "x"}}]
    assert not result.has_error_diagnostics
    kwargs = seen["kwargs"]
    assert kwargs["shell"] is False
    assert kwargs["timeout"] == 1800
    assert kwargs["env"] == {
        "PATH": f"{Path(stub).parent}{os.pathsep}{environ['PATH']}",
        "HOME": str(tmp_path),
        "GOOGLE_APPLICATION_CREDENTIALS": "/adc.json",
        "GOOGLE_CLOUD_QUOTA_PROJECT": "billing",
    }


def test_command_line_is_read_only_and_json_ocsf(tmp_path: Path) -> None:
    """REQ-0010-10, REQ-0010-11, REQ-0010-14"""
    commands: list[list[str]] = []

    def run(command: list[str], **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
        commands.append(command)
        if command[-1] == "--version":
            return subprocess.CompletedProcess(command, 0, b"Prowler 5.44.0\n")
        out = Path(command[command.index("--output-directory") + 1])
        (out / "out.ocsf.json").write_text("[]", encoding="utf-8")
        seen_dir.append(out)
        return subprocess.CompletedProcess(command, 3, b"")

    seen_dir: list[Path] = []
    engine = ProwlerEngine("/bin/sh", environ={}, run=run)
    assert engine.scan("kubernetes", ["--context", "c1"]).records == []
    command = commands[-1]
    assert command[:4] == ["/bin/sh", "kubernetes", "--context", "c1"]
    assert command[command.index("--output-formats") + 1] == "json-ocsf"
    assert "--ignore-exit-code-3" in command
    assert not seen_dir[0].exists()


@pytest.mark.parametrize("mode", ["diagnostic", "diagnostic-json"])
def test_successful_scan_records_error_diagnostics_without_exposing_them(
    tmp_path: Path, mode: str
) -> None:
    stub = make_executable(
        tmp_path,
        f"MODE = {mode!r}\n{STUB}".replace(
            'mode = os.environ.get("STUB_MODE", "ok")', "mode = MODE"
        ),
    )
    result = ProwlerEngine(stub, environ={"PATH": os.environ.get("PATH", "")}).scan("gcp", [])
    assert result.records == [{"metadata": {"event_code": "x"}}]
    assert result.has_error_diagnostics


def test_successful_scan_ignores_warning_only_stderr(tmp_path: Path) -> None:
    stub = make_executable(
        tmp_path,
        f'MODE = "warning"\n{STUB}'.replace(
            'mode = os.environ.get("STUB_MODE", "ok")', "mode = MODE"
        ),
    )
    result = ProwlerEngine(stub, environ={"PATH": os.environ.get("PATH", "")}).scan("gcp", [])
    assert result.records == [{"metadata": {"event_code": "x"}}]
    assert not result.has_error_diagnostics


@pytest.mark.parametrize(
    ("mode", "message"),
    [("fail", "status 1"), ("nofile", "no OCSF"), ("bad", "not valid JSON")],
)
def test_failures_are_explicit_errors(tmp_path: Path, mode: str, message: str) -> None:
    """REQ-0010-13"""
    stub = make_executable(
        tmp_path, f"MODE = {mode!r}\n{STUB}".replace('os.environ.get("STUB_MODE", "ok")', "MODE")
    )
    engine = ProwlerEngine(stub, environ={"PATH": os.environ.get("PATH", "")})
    with pytest.raises(ProwlerExecutionError, match=message) as info:
        engine.scan("gcp", [])
    assert len(str(info.value)) < 600


def test_timeout_is_an_error(tmp_path: Path) -> None:
    """REQ-0010-10, REQ-0010-13"""
    stub = make_executable(
        tmp_path,
        'import sys, time\nif sys.argv[1:] == ["--version"]:\n'
        '    print("Prowler 5.44.0"); sys.exit(0)\ntime.sleep(30)\n',
    )
    engine = ProwlerEngine(stub, timeout=1, environ={"PATH": os.environ.get("PATH", "")})
    with pytest.raises(ProwlerExecutionError, match="timed out"):
        engine.scan("gcp", [])


def test_unparsable_version_is_an_error(tmp_path: Path) -> None:
    """REQ-0010-04"""
    stub = make_executable(tmp_path, 'print("hello")\n')
    with pytest.raises(ProwlerExecutionError, match="version"):
        ProwlerEngine(stub, environ={}).version()


def test_sanitized_environment_drops_other_secrets() -> None:
    """REQ-0010-12"""
    env = sanitized_environment({"GH_TOKEN": "t", "KUBECONFIG": "/k", "PATH": "/bin"})
    assert env == {"KUBECONFIG": "/k", "PATH": "/bin"}


def test_extra_env_reaches_prowler_only_when_given() -> None:
    """REQ-0010-60"""
    base = {"PATH": "/bin", "GITHUB_TOKEN": "ghp_secret"}
    assert "GITHUB_PERSONAL_ACCESS_TOKEN" not in sanitized_environment(base)
    env = sanitized_environment(base, extra={"GITHUB_PERSONAL_ACCESS_TOKEN": "t"})
    assert env["GITHUB_PERSONAL_ACCESS_TOKEN"] == "t"  # noqa: S105 - test value
    assert "GITHUB_TOKEN" not in env
