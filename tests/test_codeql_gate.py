from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from scripts import codeql_gate

GATE = Path(__file__).resolve().parents[1] / "scripts" / "codeql_gate.py"
HEAD_SHA = "a" * 40
FAKE_GH = """#!/usr/bin/env python3
import json
import os
import sys

with open(os.environ["GH_LOG"], "w", encoding="utf-8") as log:
    log.write(json.dumps(sys.argv[1:]))
sys.stdout.write(os.environ["GH_STDOUT"])
sys.stderr.write(os.environ.get("GH_STDERR", ""))
raise SystemExit(int(os.environ.get("GH_EXIT", "0")))
"""


def check_run(
    name: str,
    app: str,
    *,
    sha: str = HEAD_SHA,
    status: str = "completed",
    conclusion: str | None = "success",
    check_id: int = 1,
) -> dict[str, object]:
    return {
        "id": check_id,
        "name": name,
        "app": {"slug": app},
        "head_sha": sha,
        "status": status,
        "conclusion": conclusion,
    }


def pages(*runs: dict[str, object]) -> list[dict[str, object]]:
    return [{"check_runs": list(runs)}]


def run_gate(
    tmp_path: Path,
    payload: object,
    *,
    exit_code: int = 0,
    stderr: str = "",
) -> subprocess.CompletedProcess[str]:
    fake_gh = tmp_path / "gh"
    fake_gh.write_text(FAKE_GH, encoding="utf-8")
    fake_gh.chmod(0o755)
    log_path = tmp_path / "gh-args.json"
    environment = {
        **os.environ,
        "GH_EXIT": str(exit_code),
        "GH_LOG": str(log_path),
        "GH_REPO": "acme/heimdall",
        "GH_STDERR": stderr,
        "GH_STDOUT": payload if isinstance(payload, str) else json.dumps(payload),
        "GH_TOKEN": "test-token",
        "PATH": f"{tmp_path}:{os.environ['PATH']}",
        "PR_HEAD_SHA": HEAD_SHA,
    }
    return subprocess.run(  # noqa: S603 - fixed interpreter and checked-in helper
        [sys.executable, str(GATE)],
        capture_output=True,
        check=False,
        env=environment,
        text=True,
    )


def test_codeql_gate_accepts_required_checks_across_pages(tmp_path: Path) -> None:
    """REQ-0008-09: expected checks on the PR head from the expected apps pass."""
    response = [
        {
            "check_runs": [
                check_run("CodeQL", "github-advanced-security", check_id=5),
            ]
        },
        {
            "check_runs": [
                check_run("Analyze (actions)", "github-actions", check_id=6),
                check_run("Analyze (python)", "github-actions", check_id=7),
            ]
        },
    ]

    result = run_gate(tmp_path, response)

    assert result.returncode == 0, result.stderr
    assert "CodeQL results and language analyses passed" in result.stdout
    assert json.loads((tmp_path / "gh-args.json").read_text(encoding="utf-8")) == [
        "api",
        "--paginate",
        "--slurp",
        f"repos/acme/heimdall/commits/{HEAD_SHA}/check-runs?per_page=100",
    ]


@pytest.mark.parametrize(
    ("name", "app", "conclusion"),
    [
        ("CodeQL", "github-advanced-security", "failure"),
        ("CodeQL", "github-advanced-security", "neutral"),
        ("Analyze (python)", "github-actions", "cancelled"),
    ],
)
def test_codeql_gate_fails_when_a_required_check_fails(
    tmp_path: Path, name: str, app: str, conclusion: str
) -> None:
    """REQ-0008-09: unsuccessful required checks fail the job."""
    runs = [
        check_run(
            check_name,
            check_app,
            conclusion=conclusion if check_name == name and check_app == app else "success",
        )
        for check_name, check_app in (
            ("CodeQL", "github-advanced-security"),
            ("Analyze (actions)", "github-actions"),
            ("Analyze (python)", "github-actions"),
        )
    ]

    result = run_gate(tmp_path, pages(*runs))

    assert result.returncode == 1
    assert f"completed with {conclusion!r}" in result.stderr


def test_codeql_gate_waits_for_language_analyses_before_failing_result(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """REQ-0008-09: wait for all language analyses before evaluating CodeQL."""
    responses = iter(
        [
            pages(
                check_run("CodeQL", "github-advanced-security", conclusion="neutral"),
                check_run("Analyze (actions)", "github-actions"),
                check_run("Analyze (python)", "github-actions", status="in_progress"),
            ),
            pages(
                check_run("CodeQL", "github-advanced-security", check_id=2),
                check_run("Analyze (actions)", "github-actions"),
                check_run("Analyze (python)", "github-actions", check_id=3),
            ),
        ]
    )
    now = [0.0]
    fetches: list[tuple[str, str]] = []

    def fetch(repository: str, head_sha: str) -> object:
        fetches.append((repository, head_sha))
        return next(responses)

    def sleep(seconds: float) -> None:
        now[0] += seconds

    monkeypatch.setattr(codeql_gate, "fetch_check_runs", fetch)
    monkeypatch.setattr(time, "monotonic", lambda: now[0])
    monkeypatch.setattr(time, "sleep", sleep)

    codeql_gate.wait_for_checks(
        "acme/heimdall",
        HEAD_SHA,
        timeout_seconds=30,
        poll_interval_seconds=15,
    )

    assert fetches == [("acme/heimdall", HEAD_SHA)] * 2


def test_codeql_gate_rejects_malformed_api_response(tmp_path: Path) -> None:
    """REQ-0008-09: malformed API responses fail explicitly."""
    result = run_gate(tmp_path, "{not-json")

    assert result.returncode == 1
    assert "malformed JSON" in result.stderr


def test_codeql_gate_rejects_unexpected_api_shape(tmp_path: Path) -> None:
    """REQ-0008-09: malformed API response shapes fail explicitly."""
    result = run_gate(tmp_path, {"check_runs": []})

    assert result.returncode == 1
    assert "paginated array" in result.stderr


def test_codeql_gate_fails_on_api_error(tmp_path: Path) -> None:
    """REQ-0008-09: API errors fail explicitly."""
    result = run_gate(tmp_path, {}, exit_code=1, stderr="Resource not accessible")

    assert result.returncode == 1
    assert "GitHub API request failed" in result.stderr
    assert "Resource not accessible" in result.stderr


@pytest.mark.parametrize(("duration", "succeeds"), [(29.9, True), (30.0, False), (31.0, False)])
def test_codeql_gate_rejects_success_at_or_after_deadline(
    monkeypatch: pytest.MonkeyPatch, duration: float, *, succeeds: bool
) -> None:
    """REQ-0008-09: successful results must arrive before the deadline."""
    now = [0.0]
    response = pages(
        check_run("CodeQL", "github-advanced-security"),
        check_run("Analyze (actions)", "github-actions"),
        check_run("Analyze (python)", "github-actions"),
    )

    def fetch(_repository: str, _sha: str) -> object:
        now[0] += duration
        return response

    monkeypatch.setattr(codeql_gate, "fetch_check_runs", fetch)
    monkeypatch.setattr(time, "monotonic", lambda: now[0])

    if succeeds:
        codeql_gate.wait_for_checks("acme/heimdall", HEAD_SHA, timeout_seconds=30)
    else:
        with pytest.raises(codeql_gate.GateError, match="Timed out waiting for CodeQL checks"):
            codeql_gate.wait_for_checks("acme/heimdall", HEAD_SHA, timeout_seconds=30)


def test_codeql_gate_does_not_poll_again_at_deadline(monkeypatch: pytest.MonkeyPatch) -> None:
    """REQ-0008-09: a final sleep cannot trigger a poll after timeout."""
    now = [0.0]
    fetches = 0

    def fetch(_repository: str, _sha: str) -> object:
        nonlocal fetches
        fetches += 1
        return pages()

    def sleep(seconds: float) -> None:
        now[0] += seconds

    monkeypatch.setattr(codeql_gate, "fetch_check_runs", fetch)
    monkeypatch.setattr(time, "monotonic", lambda: now[0])
    monkeypatch.setattr(time, "sleep", sleep)

    with pytest.raises(codeql_gate.GateError, match="Timed out waiting for"):
        codeql_gate.wait_for_checks(
            "acme/heimdall", HEAD_SHA, timeout_seconds=30, poll_interval_seconds=30
        )

    assert fetches == 1


@pytest.mark.parametrize("invalid", ["app", "sha", "pending"])
def test_codeql_gate_times_out_on_wrong_commit_app_or_pending_run(
    monkeypatch: pytest.MonkeyPatch,
    invalid: str,
) -> None:
    """REQ-0008-09: each wrong-app/SHA or pending run prevents success."""
    wrong_runs = pages(
        check_run("CodeQL", "github-advanced-security"),
        check_run(
            "Analyze (actions)",
            "untrusted-app" if invalid == "app" else "github-actions",
            sha="b" * 40 if invalid == "sha" else HEAD_SHA,
            status="in_progress" if invalid == "pending" else "completed",
        ),
        check_run("Analyze (python)", "github-actions"),
    )
    now = [0.0]

    def sleep(seconds: float) -> None:
        now[0] += seconds

    monkeypatch.setattr(codeql_gate, "fetch_check_runs", lambda _repository, _sha: wrong_runs)
    monkeypatch.setattr(time, "monotonic", lambda: now[0])
    monkeypatch.setattr(time, "sleep", sleep)

    with pytest.raises(codeql_gate.GateError, match="Timed out waiting for"):
        codeql_gate.wait_for_checks(
            "acme/heimdall",
            HEAD_SHA,
            timeout_seconds=30,
            poll_interval_seconds=15,
        )
