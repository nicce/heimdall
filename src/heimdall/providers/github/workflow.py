"""External GitHub Actions workflow analyzer integration."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from heimdall.providers.github.environment import GithubWorkflow

MAX_OUTPUT = 1_000_000
MAX_WORKFLOW_SIZE = 1_048_576
TIMEOUT_SECONDS = 30
INSTALL_HINT = "Install the GitHub extra with: pip install 'heimdall-sec[github]'"
MAX_REASON = 300
ZIZMOR_NO_INPUTS = 3
ZIZMOR_EXIT_MEANINGS = {
    1: "audit error",
    2: "argument error",
}
# Exit codes meaning "analysis completed". zizmor reports findings as 10-14 (the highest
# finding severity); actionlint exits 1 when it found problems.
SUCCESS_EXIT_CODES = {
    "zizmor": frozenset({0, 10, 11, 12, 13, 14}),
    "actionlint": frozenset({0, 1}),
}
_ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_LOG_PREFIX = re.compile(r"^\s*(?:TRACE|DEBUG|INFO|WARN|ERROR)\s+(?:[\w:]+:\s+)*")


@dataclass(frozen=True, slots=True)
class ToolDiagnostic:
    tool: str
    rule_id: str
    message: str
    level: str
    line: int | None = None
    column: int | None = None
    confidence: str | None = None


@dataclass(frozen=True, slots=True)
class ToolResult:
    tool: str
    version: str | None
    diagnostics: tuple[ToolDiagnostic, ...] = ()
    error: str | None = None
    unavailable: bool = False
    skipped: bool = False


def _safe_environment() -> dict[str, str]:
    allowed = {"PATH", "HOME", "LANG", "LC_ALL", "TMPDIR", "TEMP", "TMP"}
    return {key: value for key, value in os.environ.items() if key in allowed}


def _capture(stream: Any, chunks: list[bytes]) -> None:
    size = 0
    while data := stream.read(65_536):
        if size < MAX_OUTPUT:
            retained = data[: MAX_OUTPUT - size]
            chunks.append(retained)
            size += len(retained)


def _execute(command: list[str]) -> tuple[int, str, str]:
    process = subprocess.Popen(  # noqa: S603 - executable is resolved from PATH
        command,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=_safe_environment(),
    )
    stdout_chunks: list[bytes] = []
    stderr_chunks: list[bytes] = []
    if process.stdout is None or process.stderr is None:
        process.kill()
        raise RuntimeError("Analyzer output pipes were not created")
    readers = (
        threading.Thread(target=_capture, args=(process.stdout, stdout_chunks), daemon=True),
        threading.Thread(target=_capture, args=(process.stderr, stderr_chunks), daemon=True),
    )
    for reader in readers:
        reader.start()
    try:
        returncode = process.wait(timeout=TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()
        raise
    finally:
        for reader in readers:
            reader.join()
    return (
        returncode,
        b"".join(stdout_chunks).decode("utf-8", errors="replace"),
        b"".join(stderr_chunks).decode("utf-8", errors="replace"),
    )


def _version(executable: str) -> str | None:
    try:
        returncode, stdout, stderr = _execute([executable, "--version"])
    except (OSError, subprocess.TimeoutExpired):
        return None
    output = (stdout or stderr).strip()
    return output[:200] if returncode == 0 and output else None


def _diagnostics(tool: str, payload: str) -> tuple[ToolDiagnostic, ...] | None:
    try:
        value: Any = json.loads(payload)
    except json.JSONDecodeError:
        return None
    results: list[ToolDiagnostic] = []
    if isinstance(value, dict):
        records = value.get("runs", value.get("results", value.get("findings", [])))
        if isinstance(records, list) and value.get("runs"):
            records = [
                item for run in records if isinstance(run, dict) for item in run.get("results", [])
            ]
    else:
        records = value
    if not isinstance(records, list):
        return None
    for record in records:
        if not isinstance(record, dict):
            continue
        if tool == "zizmor":
            results.append(_zizmor_diagnostic(record))
            continue
        if tool == "actionlint":
            results.append(_actionlint_diagnostic(record))
            continue
        results.append(_sarif_diagnostic(tool, record))
    return tuple(results)


def _zizmor_diagnostic(record: dict[str, Any]) -> ToolDiagnostic:
    locations = record.get("locations", [])
    primary = next(
        (
            location
            for location in locations
            if isinstance(location, dict) and location.get("symbolic", {}).get("kind") == "Primary"
        ),
        locations[0] if locations else {},
    )
    concrete = primary.get("concrete", {}) if isinstance(primary, dict) else {}
    point = concrete.get("location", {}).get("start_point", {})
    determinations = record.get("determinations", {})
    return ToolDiagnostic(
        tool="zizmor",
        rule_id=str(record.get("ident") or "zizmor"),
        message=str(record.get("desc") or "zizmor security finding")[:200],
        level=str(determinations.get("severity") or "warning").lower(),
        line=point.get("row"),
        column=point.get("column"),
        confidence=str(determinations.get("confidence") or "").lower() or None,
    )


def _actionlint_diagnostic(record: dict[str, Any]) -> ToolDiagnostic:
    return ToolDiagnostic(
        tool="actionlint",
        rule_id=str(record.get("kind") or "actionlint"),
        message=str(record.get("message") or "actionlint diagnostic")[:200],
        level="error",
        line=record.get("line"),
        column=record.get("column"),
    )


def _sarif_diagnostic(tool: str, record: dict[str, Any]) -> ToolDiagnostic:
    rule = record.get("ruleId") or record.get("rule_id") or record.get("code") or tool
    message_value = record.get("message", "")
    message = message_value.get("text", "") if isinstance(message_value, dict) else message_value
    location = record.get("locations", [{}])[0] if record.get("locations") else {}
    physical = location.get("physicalLocation", {}) if isinstance(location, dict) else {}
    region = physical.get("region", {}) if isinstance(physical, dict) else {}
    return ToolDiagnostic(
        tool=tool,
        rule_id=str(rule),
        message=str(message)[:200],
        level=str(record.get("level") or record.get("severity") or "warning"),
        line=region.get("startLine") if isinstance(region, dict) else None,
        column=region.get("startColumn") if isinstance(region, dict) else None,
    )


def _stderr_reason(stderr: str, temp_path: str, display_path: str) -> str | None:
    """Return bounded, path-sanitized diagnostic output from an analyzer."""
    for candidate in dict.fromkeys((os.path.realpath(temp_path), temp_path)):
        stderr = stderr.replace(f"file://{candidate}", display_path).replace(
            candidate, display_path
        )
    lines = [_LOG_PREFIX.sub("", _ANSI.sub("", line)).strip() for line in stderr.splitlines()]
    lines = [line for line in lines if line]
    diagnostic_lines = [
        line
        for line in lines
        if "completed" not in line.casefold()
        and not line.casefold().startswith(("zizmor v", "zizmor:"))
    ]
    return "\n".join(diagnostic_lines or lines)[:MAX_REASON] or None


def _exit_error(
    tool: str,
    returncode: int,
    output: tuple[str, str],
    temp_path: str,
    display_path: str,
) -> str:
    message = f"{tool} exited with code {returncode}"
    if tool == "zizmor" and returncode in ZIZMOR_EXIT_MEANINGS:
        message += f" ({ZIZMOR_EXIT_MEANINGS[returncode]})"
    reason = next(
        (
            reason
            for stream in output
            if (reason := _stderr_reason(stream, temp_path, display_path)) is not None
        ),
        None,
    )
    return f"{message}: {reason}" if reason else message


def run_tool(tool: str, workflow: GithubWorkflow) -> ToolResult:  # noqa: PLR0911
    """Run one external analyzer against one workflow without executing it."""
    executable = shutil.which(tool)
    if executable is None:
        return ToolResult(
            tool,
            None,
            unavailable=True,
            error=f"{tool} is not installed. {INSTALL_HINT}",
        )
    version = _version(executable)
    if len(workflow.content.encode("utf-8")) > MAX_WORKFLOW_SIZE:
        return ToolResult(tool, version, error="Workflow file exceeds the 1 MiB limit")
    with tempfile.TemporaryDirectory(prefix="heimdall-workflow-") as directory:
        path = Path(directory) / Path(workflow.path).name
        path.write_text(workflow.content, encoding="utf-8")
        command = (
            [executable, "--format", "json", str(path)]
            if tool == "zizmor"
            else [executable, "-format", "{{json .}}", str(path)]
        )
        try:
            returncode, stdout, _stderr = _execute(command)
        except subprocess.TimeoutExpired:
            return ToolResult(tool, version, error=f"{tool} timed out")
        except OSError as exc:
            return ToolResult(tool, version, error=f"{tool} failed to start: {exc}")
        if tool == "zizmor" and returncode == ZIZMOR_NO_INPUTS and not stdout:
            reason = _stderr_reason(_stderr, str(path), workflow.path)
            message = "zizmor did not audit this file because it is not a workflow it can validate"
            return ToolResult(
                tool,
                version,
                skipped=True,
                error=f"{message}: {reason}" if reason else message,
            )
        diagnostics = _diagnostics(tool, stdout)
        if stdout and diagnostics is None:
            return ToolResult(
                tool,
                version,
                error=f"{tool} returned invalid machine-readable output",
            )
        if returncode not in SUCCESS_EXIT_CODES.get(tool, frozenset({0})):
            return ToolResult(
                tool,
                version,
                error=_exit_error(tool, returncode, (stdout, _stderr), str(path), workflow.path),
            )
        return ToolResult(tool, version, diagnostics=diagnostics or ())
