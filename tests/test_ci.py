from __future__ import annotations

import re
from pathlib import Path

WORKFLOW = Path(__file__).resolve().parents[1] / ".github" / "workflows" / "quality.yml"


def test_quality_workflow_is_pinned_and_least_privilege() -> None:
    """REQ-0008-01, REQ-0008-03, REQ-0008-04."""
    text = WORKFLOW.read_text(encoding="utf-8")
    assert "pull_request:" in text
    assert re.search(r"push:\n\s+branches:\n\s+- main", text)
    assert re.search(r"permissions:\n\s+contents: read", text)
    assert "timeout-minutes:" in text
    assert "cancel-in-progress: true" in text
    uses = re.findall(r"uses: ([^@\s]+)@([^\s]+)", text)
    assert uses
    assert all(re.fullmatch(r"[0-9a-f]{40}", revision) for _, revision in uses)
    assert "persist-credentials: false" in text


def test_quality_workflow_runs_locked_full_gate() -> None:
    """REQ-0008-02, REQ-0008-05."""
    text = WORKFLOW.read_text(encoding="utf-8")
    for command in (
        "uv python install 3.11",
        "uv sync --locked",
        "uv run ruff check .",
        "uv run ruff format --check .",
        "uv run mypy",
        "uv run pytest",
    ):
        assert command in text
    assert "enable-cache: true" in text
    assert "cache-dependency-glob: uv.lock" in text


def test_codeql_gate_runs_only_for_pull_requests() -> None:
    """REQ-0008-09: PRs wait for CodeQL; pushes to main do not."""
    text = WORKFLOW.read_text(encoding="utf-8")
    assert "checks: read" in text
    assert "if: github.event_name == 'pull_request'" in text
    assert "run: uv run python scripts/codeql_gate.py" in text
    assert "GH_TOKEN: ${{ github.token }}" in text
    assert "PR_HEAD_SHA: ${{ github.event.pull_request.head.sha }}" in text
