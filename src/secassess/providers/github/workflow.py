"""External GitHub Actions workflow analyzer integration."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from secassess.providers.github.environment import GithubWorkflow

MAX_OUTPUT = 1_000_000
TIMEOUT_SECONDS = 30


@dataclass(frozen=True, slots=True)
class ToolDiagnostic:
    tool: str
    rule_id: str
    message: str
    level: str
    line: int | None = None
    column: int | None = None


@dataclass(frozen=True, slots=True)
class ToolResult:
    tool: str
    version: str | None
    diagnostics: tuple[ToolDiagnostic, ...] = ()
    error: str | None = None
    unavailable: bool = False


def _safe_environment() -> dict[str, str]:
    allowed = {"PATH", "HOME", "LANG", "LC_ALL", "TMPDIR", "TEMP", "TMP"}
    return {key: value for key, value in os.environ.items() if key in allowed}


def _version(executable: str) -> str | None:
    try:
        completed = subprocess.run(  # noqa: S603 - executable is resolved from PATH
            [executable, "--version"],
            capture_output=True,
            text=True,
            timeout=TIMEOUT_SECONDS,
            check=False,
            env=_safe_environment(),
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    output = (completed.stdout or completed.stderr).strip()
    return output[:200] if completed.returncode == 0 and output else None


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


def run_tool(tool: str, workflow: GithubWorkflow) -> ToolResult:
    """Run one external analyzer against one workflow without executing it."""
    executable = shutil.which(tool)
    if executable is None:
        return ToolResult(tool, None, unavailable=True, error=f"{tool} is not installed")
    version = _version(executable)
    with tempfile.TemporaryDirectory(prefix="secassess-workflow-") as directory:
        path = Path(directory) / Path(workflow.path).name
        path.write_text(workflow.content, encoding="utf-8")
        command = (
            [executable, "--format", "json", str(path)]
            if tool == "zizmor"
            else [executable, "-format", "{{json .}}", str(path)]
        )
        try:
            completed = subprocess.run(  # noqa: S603 - executable is resolved from PATH
                command,
                capture_output=True,
                text=True,
                timeout=TIMEOUT_SECONDS,
                check=False,
                env=_safe_environment(),
            )
        except subprocess.TimeoutExpired:
            return ToolResult(tool, version, error=f"{tool} timed out")
        except OSError as exc:
            return ToolResult(tool, version, error=f"{tool} failed to start: {exc}")
        stdout = completed.stdout[:MAX_OUTPUT]
        if completed.returncode != 0 and not stdout:
            return ToolResult(
                tool, version, error=f"{tool} exited with code {completed.returncode}"
            )
        diagnostics = _diagnostics(tool, stdout)
        if stdout and diagnostics is None:
            return ToolResult(
                tool, version, error=f"{tool} returned invalid machine-readable output"
            )
        return ToolResult(tool, version, diagnostics=diagnostics or ())
