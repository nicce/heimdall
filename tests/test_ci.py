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
        "uv python install 3.13",
        "uv sync --locked",
        "uv run ruff check .",
        "uv run ruff format --check .",
        "uv run mypy",
        "uv run pytest",
    ):
        assert command in text
    assert text.count("uv python install 3.13") == 2
    assert "enable-cache: true" in text
    assert "cache-dependency-glob: uv.lock" in text


def test_quality_and_security_use_dockerfile_uv_version() -> None:
    """REQ-0011-02: both jobs use the shared Dockerfile-derived version."""
    text = WORKFLOW.read_text(encoding="utf-8")
    assert "version: ${{ steps.uv-version.outputs.version }}" in text
    for job in ("quality", "security"):
        section = re.search(rf"(?ms)^  {job}:\n(.*?)(?=^  [\w-]+:\n|\Z)", text)
        assert section
        assert "needs: uv-version" in section.group(1)
        assert "version: ${{ needs.uv-version.outputs.version }}" in section.group(1)


def test_security_job_scans_workflows_python_and_iac() -> None:
    """REQ-0020-01/02/03: all scanners run in the required security job."""
    text = WORKFLOW.read_text(encoding="utf-8")
    assert "  security:\n" in text
    assert "uv run zizmor --offline --no-progress .github/workflows" in text
    assert "uv run bandit -r src -ll -ii" in text
    assert "uv run python scripts/prowler_iac_gate.py" in text
