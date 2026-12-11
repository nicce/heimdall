from __future__ import annotations

import base64
import subprocess
import sys
from typing import Any

import pytest

from heimdall.core import ScanContext, Severity, Status, default_registry
from heimdall.providers.github.checks import actions
from heimdall.providers.github.environment import (
    GithubEnvironment,
    GithubRepository,
    GithubWorkflow,
)
from heimdall.providers.github.workflow import (
    INSTALL_HINT,
    MAX_OUTPUT,
    ToolDiagnostic,
    ToolResult,
    _diagnostics,
    _execute,
    _safe_environment,
    run_tool,
)
from tests.providers.github.test_provider import FakeGithubApi


def _workflow(content: str = "name: CI\n") -> GithubWorkflow:
    return GithubWorkflow(
        GithubRepository("acme", "app", {"default_branch": "main"}),
        ".github/workflows/ci.yml",
        content,
    )


def test_environment_decodes_workflow_files() -> None:
    """REQ-0007-02, REQ-0007-10, REQ-0007-15."""
    api = FakeGithubApi()
    api.workflow_entries = [{"path": ".github/workflows/ci.yml", "type": "file"}]
    api.workflow_content = base64.b64encode(b"name: CI\n").decode()
    env = GithubEnvironment(api, repositories=["acme/app"])
    workflows = env.workflows(env.repositories()[0])
    assert workflows[0].content == "name: CI\n"
    assert workflows[0].resource == "repos/acme/app/.github/workflows/ci.yml"


def test_action_check_maps_tool_diagnostic(monkeypatch: Any) -> None:
    """REQ-0007-11, REQ-0007-14: preserve sanitized native diagnostics."""
    result = ToolResult(
        "zizmor",
        "zizmor 1.0",
        (ToolDiagnostic("zizmor", "template-injection", "unsafe input", "error", 4, 2),),
    )
    api = FakeGithubApi()
    api.workflow_entries = [{"path": ".github/workflows/ci.yml", "type": "file"}]
    api.workflow_content = base64.b64encode(b"name: CI\n").decode()
    monkeypatch.setattr(actions, "run_tool", lambda tool, workflow: result)
    check = default_registry.get("github.actions.zizmor")()
    findings = list(
        check.run(
            ScanContext(clients={"github": GithubEnvironment(api, repositories=["acme/app"])})
        )
    )
    assert findings[0].status is Status.FAIL
    assert findings[0].evidence["rule_id"] == "template-injection"
    assert findings[0].evidence["version"] == "zizmor 1.0"
    assert "name: CI" not in str(findings[0].evidence)


def test_zizmor_detects_unpinned_action(monkeypatch: Any) -> None:
    """REQ-0019-01/03: the pinned analyzer detects unpinned workflow actions."""

    def offline_execute(command: list[str]) -> tuple[int, str, str]:
        if command[1:3] == ["--format", "json"]:
            command = [command[0], "--offline", *command[1:]]
        return _execute(command)

    monkeypatch.setattr("heimdall.providers.github.workflow._execute", offline_execute)
    workflow = _workflow(
        "name: Test\non: push\njobs:\n  test:\n    runs-on: ubuntu-latest\n"
        "    steps:\n      - uses: actions/checkout@v4\n"
    )
    result = run_tool("zizmor", workflow)
    assert result.error is None
    assert any(diagnostic.rule_id == "unpinned-uses" for diagnostic in result.diagnostics)


def test_action_check_skips_when_tool_is_unavailable(monkeypatch: Any) -> None:
    """REQ-0007-03: missing analyzers produce SKIPPED findings."""
    result = ToolResult(
        "actionlint",
        None,
        unavailable=True,
        error=f"actionlint is not installed. {INSTALL_HINT}",
    )
    api = FakeGithubApi()
    api.workflow_entries = [{"path": ".github/workflows/ci.yml", "type": "file"}]
    api.workflow_content = base64.b64encode(b"name: CI\n").decode()
    monkeypatch.setattr(actions, "run_tool", lambda tool, workflow: result)
    for check_id in ("github.actions.actionlint", "github.actions.zizmor"):
        check = default_registry.get(check_id)()
        findings = list(
            check.run(
                ScanContext(clients={"github": GithubEnvironment(api, repositories=["acme/app"])})
            )
        )
        assert findings[0].status is Status.SKIPPED
        assert INSTALL_HINT in (findings[0].message + " " + str(findings[0].evidence))


def test_zizmor_json_is_normalized() -> None:
    """REQ-0007-11: normalize the pinned zizmor JSON schema."""
    payload = """[
      {
        "ident": "unpinned-uses",
        "desc": "unpinned action reference",
        "determinations": {"severity": "High"},
        "locations": [{
          "symbolic": {"kind": "Primary"},
          "concrete": {"location": {"start_point": {"row": 7, "column": 14}}}
        }]
      }
    ]"""
    diagnostics = _diagnostics("zizmor", payload)
    assert diagnostics is not None
    assert diagnostics[0].rule_id == "unpinned-uses"
    assert diagnostics[0].level == "high"
    assert diagnostics[0].line == 7


def test_actionlint_json_is_normalized() -> None:
    """REQ-0007-11: normalize the pinned actionlint JSON schema."""
    payload = """[
      {
        "message": "undefined variable",
        "line": 5,
        "column": 18,
        "kind": "expression"
      }
    ]"""
    diagnostics = _diagnostics("actionlint", payload)
    assert diagnostics is not None
    assert diagnostics[0].rule_id == "expression"
    assert diagnostics[0].message == "undefined variable"
    assert diagnostics[0].column == 18


def test_safe_environment_removes_github_credentials(monkeypatch: Any) -> None:
    """REQ-0007-05: analyzers receive no GitHub credentials."""
    monkeypatch.setenv("GITHUB_TOKEN", "secret")
    monkeypatch.setenv("GH_TOKEN", "secret")
    monkeypatch.setenv("PATH", "/bin")
    environment = _safe_environment()
    assert environment["PATH"] == "/bin"
    assert "GITHUB_TOKEN" not in environment
    assert "GH_TOKEN" not in environment


def test_execute_bounds_stdout_and_stderr() -> None:
    """REQ-0007-06: analyzer output capture is bounded."""
    command = [
        sys.executable,
        "-c",
        f"import sys; print('x' * {MAX_OUTPUT + 100}); sys.stderr.write('y' * {MAX_OUTPUT + 100})",
    ]
    returncode, stdout, stderr = _execute(command)
    assert returncode == 0
    assert len(stdout.encode()) == MAX_OUTPUT
    assert len(stderr.encode()) == MAX_OUTPUT


def test_run_tool_rejects_oversized_workflow(monkeypatch: Any) -> None:
    """REQ-0007-12: files larger than 1 MiB produce an error."""
    monkeypatch.setattr("shutil.which", lambda tool: f"/bin/{tool}")
    monkeypatch.setattr("heimdall.providers.github.workflow._version", lambda executable: "1.0")
    result = run_tool("zizmor", _workflow("x" * 1_048_577))
    assert result.error == "Workflow file exceeds the 1 MiB limit"


def test_run_tool_reports_timeout(monkeypatch: Any) -> None:
    """REQ-0007-06: analyzer timeouts produce explicit errors."""
    monkeypatch.setattr("shutil.which", lambda tool: f"/bin/{tool}")
    monkeypatch.setattr("heimdall.providers.github.workflow._version", lambda executable: "1.0")
    monkeypatch.setattr(
        "heimdall.providers.github.workflow._execute",
        lambda command: (_ for _ in ()).throw(subprocess.TimeoutExpired(command, 30)),
    )
    assert run_tool("zizmor", _workflow()).error == "zizmor timed out"


def test_run_tool_reports_nonzero_exit(monkeypatch: Any) -> None:
    """REQ-0007-06: non-zero analyzer exits produce explicit errors."""
    monkeypatch.setattr("shutil.which", lambda tool: f"/bin/{tool}")
    monkeypatch.setattr("heimdall.providers.github.workflow._version", lambda executable: "1.0")
    monkeypatch.setattr(
        "heimdall.providers.github.workflow._execute", lambda command: (2, "", "failed")
    )
    assert run_tool("actionlint", _workflow()).error == "actionlint exited with code 2: failed"


@pytest.mark.parametrize(("tool", "code"), [("zizmor", 13), ("zizmor", 14), ("actionlint", 1)])
def test_findings_exit_codes_are_not_errors(monkeypatch: Any, tool: str, code: int) -> None:
    """REQ-0007-06: exit codes that signal findings keep their parsed diagnostics."""
    payload = (
        '[{"ident": "excessive-permissions", "kind": "expression", "message": "m", "line": 1}]'
    )
    monkeypatch.setattr("shutil.which", lambda name: f"/bin/{name}")
    monkeypatch.setattr("heimdall.providers.github.workflow._version", lambda executable: "1.0")
    monkeypatch.setattr(
        "heimdall.providers.github.workflow._execute", lambda command: (code, payload, "")
    )
    result = run_tool(tool, _workflow())
    assert result.error is None
    assert len(result.diagnostics) == 1


def test_run_tool_reports_nonzero_exit_with_diagnostics(monkeypatch: Any) -> None:
    """REQ-0007-06: failure exit codes remain errors when stdout contains diagnostics."""
    payload = """[
      {
        "ident": "unpinned-uses",
        "desc": "unpinned action reference",
        "determinations": {"severity": "High"}
      }
    ]"""
    monkeypatch.setattr("shutil.which", lambda tool: f"/bin/{tool}")
    monkeypatch.setattr("heimdall.providers.github.workflow._version", lambda executable: "1.0")
    monkeypatch.setattr(
        "heimdall.providers.github.workflow._execute",
        lambda command: (1, payload, "🌈 completed .github/workflows/ci.yml"),
    )
    result = run_tool("zizmor", _workflow())
    assert result.error is not None
    assert result.error.startswith("zizmor exited with code 1 (audit error): ")
    assert "unpinned-uses" in result.error
    assert "completed" not in result.error
    assert result.diagnostics == ()


def test_zizmor_no_inputs_exit_is_skipped_with_reason(monkeypatch: Any) -> None:
    """REQ-0007-07, REQ-0007-08: zizmor exit 3 is SKIPPED with a sanitized reason."""
    captured: dict[str, str] = {}

    def fake_execute(command: list[str]) -> tuple[int, str, str]:
        temp = command[-1]
        captured["temp"] = temp
        stderr = (
            "\x1b[32m INFO\x1b[0m zizmor: 🌈 zizmor v1.30.1\n"
            f" WARN collect_inputs: zizmor::registry::input: failed to validate file://{temp}"
            " as workflow: input does not match expected validation schema\n"
            "fatal: no audit was performed\n"
            "error: no inputs collected\n"
        )
        return 3, "", stderr

    monkeypatch.setattr("shutil.which", lambda tool: f"/bin/{tool}")
    monkeypatch.setattr("heimdall.providers.github.workflow._version", lambda executable: "1.0")
    monkeypatch.setattr("heimdall.providers.github.workflow._execute", fake_execute)
    workflow = _workflow()
    result = run_tool("zizmor", workflow)
    error = result.error or ""
    assert result.skipped
    assert error.startswith("zizmor did not audit this file because it is not a workflow")
    assert (
        f"failed to validate {workflow.path} as workflow: input does not match expected "
        "validation schema"
    ) in error
    assert captured["temp"] not in error
    assert "heimdall-workflow-" not in error


def test_actionlint_exit_3_is_still_error(monkeypatch: Any) -> None:
    """REQ-0007-08: only zizmor's documented no-inputs code is a skip."""
    monkeypatch.setattr("shutil.which", lambda tool: f"/bin/{tool}")
    monkeypatch.setattr("heimdall.providers.github.workflow._version", lambda executable: "1.0")
    monkeypatch.setattr(
        "heimdall.providers.github.workflow._execute", lambda command: (3, "", "boom")
    )
    result = run_tool("actionlint", _workflow())
    assert not result.skipped
    assert result.error == "actionlint exited with code 3: boom"


def test_unauditable_workflow_finding_is_skipped(monkeypatch: Any) -> None:
    """REQ-0007-08: a workflow zizmor cannot validate yields SKIPPED, not ERROR."""
    api = FakeGithubApi()
    api.workflow_entries = [{"path": ".github/workflows/ci.yml", "type": "file"}]
    api.workflow_content = base64.b64encode(b"name: CI\n").decode()
    monkeypatch.setattr(
        actions,
        "run_tool",
        lambda tool, workflow: ToolResult(tool, "1.2.3", error="not a workflow", skipped=True),
    )
    check = default_registry.get("github.actions.zizmor")()
    findings = list(
        check.run(
            ScanContext(clients={"github": GithubEnvironment(api, repositories=["acme/app"])})
        )
    )
    assert [finding.status for finding in findings] == [Status.SKIPPED]
    assert findings[0].message == "not a workflow"


def test_nonzero_exit_reason_is_bounded_and_falls_back(monkeypatch: Any) -> None:
    """REQ-0007-07: stderr reasons are bounded; empty stderr keeps the bare exit message."""
    monkeypatch.setattr("shutil.which", lambda tool: f"/bin/{tool}")
    monkeypatch.setattr("heimdall.providers.github.workflow._version", lambda executable: "1.0")
    monkeypatch.setattr(
        "heimdall.providers.github.workflow._execute", lambda command: (1, "", "x" * 5000)
    )
    error = run_tool("zizmor", _workflow()).error or ""
    assert error.startswith("zizmor exited with code 1 (audit error): ")
    assert len(error) < 400
    monkeypatch.setattr(
        "heimdall.providers.github.workflow._execute", lambda command: (7, "", "  \n")
    )
    assert run_tool("zizmor", _workflow()).error == "zizmor exited with code 7"


def test_run_tool_reports_start_failure(monkeypatch: Any) -> None:
    """REQ-0007-06: analyzer startup failures produce explicit errors."""
    monkeypatch.setattr("shutil.which", lambda tool: f"/bin/{tool}")
    monkeypatch.setattr("heimdall.providers.github.workflow._version", lambda executable: "1.0")
    monkeypatch.setattr(
        "heimdall.providers.github.workflow._execute",
        lambda command: (_ for _ in ()).throw(OSError("not executable")),
    )
    assert "failed to start" in (run_tool("zizmor", _workflow()).error or "")


def test_run_tool_reports_invalid_json(monkeypatch: Any) -> None:
    """REQ-0007-06, REQ-0007-12: invalid analyzer output produces an error."""
    monkeypatch.setattr("shutil.which", lambda tool: f"/bin/{tool}")
    monkeypatch.setattr("heimdall.providers.github.workflow._version", lambda executable: "1.0")
    monkeypatch.setattr(
        "heimdall.providers.github.workflow._execute", lambda command: (1, "not-json", "")
    )
    assert "invalid machine-readable output" in (run_tool("zizmor", _workflow()).error or "")


def test_no_workflows_is_skipped(monkeypatch: Any) -> None:
    """REQ-0007-13: repositories without workflows never pass."""
    monkeypatch.setattr(actions, "run_tool", lambda tool, workflow: ToolResult(tool, "1"))
    check = default_registry.get("github.actions.zizmor")()
    findings = list(
        check.run(
            ScanContext(
                clients={"github": GithubEnvironment(FakeGithubApi(), repositories=["acme/app"])}
            )
        )
    )
    assert findings[0].status is Status.SKIPPED


def test_clean_analyzer_result_passes(monkeypatch: Any) -> None:
    """REQ-0007-04, REQ-0007-20: clean native analyzer output produces PASS."""
    api = FakeGithubApi()
    api.workflow_entries = [{"path": ".github/workflows/ci.yml", "type": "file"}]
    api.workflow_content = base64.b64encode(b"name: CI\n").decode()
    monkeypatch.setattr(actions, "run_tool", lambda tool, workflow: ToolResult(tool, "1.2.3"))
    for check_id in ("github.actions.actionlint", "github.actions.zizmor"):
        check = default_registry.get(check_id)()
        findings = list(
            check.run(
                ScanContext(clients={"github": GithubEnvironment(api, repositories=["acme/app"])})
            )
        )
        assert findings[0].status is Status.PASS
        assert findings[0].evidence["version"] == "1.2.3"


def test_zizmor_severity_and_confidence_mapping(monkeypatch: Any) -> None:
    """REQ-0007-31, REQ-0007-32: zizmor severity is per finding; low confidence warns."""
    result = ToolResult(
        "zizmor",
        "zizmor 1.0",
        (
            ToolDiagnostic("zizmor", "artipacked", "a", "medium", confidence="low"),
            ToolDiagnostic("zizmor", "artipacked", "b", "high", confidence="high"),
            ToolDiagnostic("zizmor", "obfuscation", "c", "informational", confidence="high"),
            ToolDiagnostic("zizmor", "x", "d", "unknown", confidence="medium"),
        ),
    )
    api = FakeGithubApi()
    api.workflow_entries = [{"path": ".github/workflows/ci.yml", "type": "file"}]
    api.workflow_content = base64.b64encode(b"name: CI\n").decode()
    monkeypatch.setattr(actions, "run_tool", lambda tool, workflow: result)
    check = default_registry.get("github.actions.zizmor")()
    findings = list(
        check.run(
            ScanContext(clients={"github": GithubEnvironment(api, repositories=["acme/app"])})
        )
    )
    assert [(f.status, f.severity) for f in findings] == [
        (Status.WARN, Severity.MEDIUM),
        (Status.FAIL, Severity.HIGH),
        (Status.FAIL, Severity.INFO),
        (Status.FAIL, Severity.HIGH),
    ]


def test_actionlint_keeps_check_severity(monkeypatch: Any) -> None:
    """REQ-0007-32: actionlint has no native severity."""
    result = ToolResult(
        "actionlint",
        "1.0",
        (ToolDiagnostic("actionlint", "syntax-check", "bad", "error", 2, 7),),
    )
    api = FakeGithubApi()
    api.workflow_entries = [{"path": ".github/workflows/ci.yml", "type": "file"}]
    api.workflow_content = base64.b64encode(b"name: CI\n").decode()
    monkeypatch.setattr(actions, "run_tool", lambda tool, workflow: result)
    check = default_registry.get("github.actions.actionlint")()
    findings = list(
        check.run(
            ScanContext(clients={"github": GithubEnvironment(api, repositories=["acme/app"])})
        )
    )
    assert [(f.status, f.severity) for f in findings] == [(Status.FAIL, Severity.MEDIUM)]


def test_analyzer_error_isolated_to_workflow(monkeypatch: Any) -> None:
    """REQ-0007-06, REQ-0007-12: analyzer failure produces ERROR."""
    api = FakeGithubApi()
    api.workflow_entries = [{"path": ".github/workflows/ci.yml", "type": "file"}]
    api.workflow_content = base64.b64encode(b"name: CI\n").decode()
    monkeypatch.setattr(
        actions,
        "run_tool",
        lambda tool, workflow: ToolResult(tool, "1.2.3", error="invalid workflow syntax"),
    )
    for check_id in ("github.actions.actionlint", "github.actions.zizmor"):
        check = default_registry.get(check_id)()
        findings = list(
            check.run(
                ScanContext(clients={"github": GithubEnvironment(api, repositories=["acme/app"])})
            )
        )
        assert findings[0].status is Status.ERROR
        assert findings[0].resource.endswith("/.github/workflows/ci.yml")


def test_broken_workflow_does_not_abort_other_files(monkeypatch: Any) -> None:
    """REQ-0007-12: one broken workflow does not abort other files."""
    api = FakeGithubApi()
    api.workflow_entries = [
        {"path": ".github/workflows/broken.yml", "type": "file"},
        {"path": ".github/workflows/safe.yml", "type": "file"},
    ]
    encoded = base64.b64encode(b"name: CI\n").decode()
    api.workflow_contents = {
        ".github/workflows/broken.yml": encoded,
        ".github/workflows/safe.yml": encoded,
    }

    def result(tool: str, workflow: GithubWorkflow) -> ToolResult:
        if workflow.path.endswith("broken.yml"):
            return ToolResult(tool, "1.2.3", error="invalid workflow syntax")
        return ToolResult(tool, "1.2.3")

    monkeypatch.setattr(actions, "run_tool", result)
    check = default_registry.get("github.actions.actionlint")()
    findings = list(
        check.run(
            ScanContext(clients={"github": GithubEnvironment(api, repositories=["acme/app"])})
        )
    )
    assert [finding.status for finding in findings] == [Status.ERROR, Status.PASS]


def test_low_confidence_zizmor_finding_warns(monkeypatch: Any) -> None:
    """REQ-0007-31: unproven heuristic findings return WARN."""
    result = ToolResult(
        "zizmor",
        "1.0",
        (
            ToolDiagnostic(
                "zizmor", "artipacked", "possible credential persistence", "medium", 1, 1, "low"
            ),
        ),
    )
    api = FakeGithubApi()
    api.workflow_entries = [{"path": ".github/workflows/ci.yml", "type": "file"}]
    api.workflow_content = base64.b64encode(b"name: CI\n").decode()
    monkeypatch.setattr(actions, "run_tool", lambda tool, workflow: result)
    check = default_registry.get("github.actions.zizmor")()
    findings = list(
        check.run(
            ScanContext(clients={"github": GithubEnvironment(api, repositories=["acme/app"])})
        )
    )
    assert findings[0].status is Status.WARN
