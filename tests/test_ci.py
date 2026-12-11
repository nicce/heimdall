from __future__ import annotations

import os
import re
import subprocess
import textwrap
from pathlib import Path

import pytest

WORKFLOW = Path(__file__).resolve().parents[1] / ".github" / "workflows" / "quality.yml"
AUTO_MERGE = WORKFLOW.with_name("dependabot-auto-merge.yml")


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


def test_dependabot_auto_merge_is_scoped_and_least_privilege() -> None:
    """REQ-0008-06, REQ-0008-08: only trusted patch/minor PRs may opt in."""
    text = AUTO_MERGE.read_text(encoding="utf-8")
    assert re.search(r"pull_request_target:[^\n]*\n\s+branches:\n\s+- main", text)
    assert "types: [opened, reopened, synchronize, ready_for_review]" in text
    for guard in (
        "github.event.pull_request.user.login == 'dependabot[bot]'",
        "github.event.pull_request.head.repo.full_name == github.repository",
        "github.event.pull_request.draft == false",
    ):
        assert guard in text
    update_types = re.findall(r"steps.metadata.outputs.update-type == '([^']+)'", text)
    assert set(update_types) == {"version-update:semver-patch", "version-update:semver-minor"}
    assert "permissions: {}" in text
    assert re.search(r"permissions:\n\s+contents: write\n\s+pull-requests: write", text)
    assert "timeout-minutes: 5" in text
    uses = re.findall(r"uses: ([^@\s]+)@([^\s]+)", text)
    assert len(uses) == 1
    assert uses[0][0] == "dependabot/fetch-metadata"
    assert re.fullmatch(r"[0-9a-f]{40}", uses[0][1])
    assert set(re.findall(r"secrets\.([A-Za-z_]+)", text)) == {"GITHUB_TOKEN"}
    assert "actions/checkout" not in text
    script = textwrap.dedent(text.split("run: |\n", 1)[1])
    assert "${{" not in script
    assert "gh pr review" not in text
    assert "--admin" not in text


@pytest.mark.parametrize(
    (
        "commit_shas",
        "commit_api_exit",
        "protected",
        "api_exit",
        "merge_exit",
        "should_merge",
        "should_succeed",
    ),
    [
        ("a" * 40, 0, "true", 0, 0, True, True),
        ("a" * 40 + "\n" + "b" * 40, 0, "true", 0, 0, False, False),
        ("b" * 40, 0, "true", 0, 0, False, False),
        ("", 0, "true", 0, 0, False, False),
        ("a" * 40, 1, "true", 0, 0, False, False),
        ("a" * 40, 0, "false", 0, 0, False, False),
        ("a" * 40, 0, "null", 0, 0, False, False),
        ("a" * 40, 0, "", 0, 0, False, False),
        ("a" * 40, 0, "true", 1, 0, False, False),
        ("a" * 40, 0, "true", 0, 1, True, False),
    ],
)
def test_dependabot_merge_step_fails_closed(
    tmp_path: Path,
    *,
    commit_shas: str,
    commit_api_exit: int,
    protected: str,
    api_exit: int,
    merge_exit: int,
    should_merge: bool,
    should_succeed: bool,
) -> None:
    """REQ-0008-07, REQ-0008-08: protection/API failures never request a merge."""
    workflow = AUTO_MERGE.read_text(encoding="utf-8")
    script = textwrap.dedent(workflow.split("run: |\n", 1)[1])
    assert "requiresStatusChecks" in script
    assert '["quality", "container"]' in script
    assert "requiredStatusCheckContexts" in script
    assert "commits?per_page=2" in script
    assert "--jq '.[] | .sha'" in script
    gh = tmp_path / "gh"
    gh.write_text(
        "#!/bin/bash\n"
        'if [[ "$1 $2" == "api graphql" ]]; then\n'
        '  printf "%s\\n" "$PROTECTED"\n'
        '  exit "$API_EXIT"\n'
        "fi\n"
        'if [[ "$1" == "api" ]]; then\n'
        '  printf "%s\\n" "$COMMIT_SHAS"\n'
        '  exit "$COMMIT_API_EXIT"\n'
        "fi\n"
        'printf "%s\\n" "$@" > "$MERGE_LOG"\n'
        'exit "$MERGE_EXIT"\n',
        encoding="utf-8",
    )
    gh.chmod(0o700)
    merge_log = tmp_path / "merge.log"
    result = subprocess.run(  # noqa: S603 - checked-in workflow script with a local gh stub
        ["/bin/bash", "-c", script],
        env={
            **os.environ,
            "PATH": f"{tmp_path}:{os.environ['PATH']}",
            "PROTECTED": protected,
            "API_EXIT": str(api_exit),
            "COMMIT_SHAS": commit_shas,
            "COMMIT_API_EXIT": str(commit_api_exit),
            "MERGE_EXIT": str(merge_exit),
            "MERGE_LOG": str(merge_log),
            "GH_REPO": "acme/example",
            "PR_NUMBER": "42",
            "PR_HEAD_SHA": "a" * 40,
        },
        capture_output=True,
        text=True,
        check=False,
    )
    assert (result.returncode == 0) == should_succeed, result.stderr
    assert merge_log.exists() == should_merge
    if should_merge:
        assert merge_log.read_text(encoding="utf-8").splitlines() == [
            "pr",
            "merge",
            "42",
            "--auto",
            "--squash",
            "--match-head-commit",
            "a" * 40,
        ]
    elif commit_shas != "a" * 40 and commit_api_exit == 0:
        assert "::error::Dependabot auto-merge requires exactly one commit" in result.stdout
    elif commit_shas == "a" * 40 and commit_api_exit == 0 and api_exit == 0:
        assert "::error::Protect main" in result.stdout
