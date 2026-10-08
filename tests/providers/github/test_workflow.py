from __future__ import annotations

import base64
from typing import Any

from secassess.core import ScanContext, Status, default_registry
from secassess.providers.github.checks import actions
from secassess.providers.github.environment import GithubEnvironment
from secassess.providers.github.workflow import ToolDiagnostic, ToolResult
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
