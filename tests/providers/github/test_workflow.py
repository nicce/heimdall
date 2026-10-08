from __future__ import annotations

import base64
from typing import Any

from secassess.core import ScanContext, Status, default_registry
from secassess.providers.github.checks import actions
from secassess.providers.github.environment import GithubEnvironment
from secassess.providers.github.workflow import ToolDiagnostic, ToolResult, _diagnostics
from tests.providers.github.test_provider import FakeGithubApi


def test_environment_decodes_workflow_files() -> None:
    """REQ-0007-10: load YAML workflow files from the default branch."""
    api = FakeGithubApi()
    api.workflow_entries = [{"path": ".github/workflows/ci.yml", "type": "file"}]
    api.workflow_content = base64.b64encode(b"name: CI\n").decode()
    env = GithubEnvironment(api, repositories=["acme/app"])
    workflows = env.workflows(env.repositories()[0])
    assert workflows[0].content == "name: CI\n"


def test_action_check_maps_tool_diagnostic(monkeypatch: Any) -> None:
    """REQ-0007-11: preserve native analyzer rule identifiers."""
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


def test_action_check_skips_when_tool_is_unavailable(monkeypatch: Any) -> None:
    """REQ-0007-03: missing analyzers produce SKIPPED findings."""
    result = ToolResult("actionlint", None, unavailable=True, error="actionlint is not installed")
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
    assert findings[0].status is Status.SKIPPED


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
