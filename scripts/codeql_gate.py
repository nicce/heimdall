from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import time

EXPECTED_CHECKS = {
    "CodeQL": ("github-advanced-security", "CodeQL results"),
    "Analyze (actions)": ("github-actions", "Actions analysis"),
    "Analyze (python)": ("github-actions", "Python analysis"),
}
POLL_INTERVAL_SECONDS = 15
TIMEOUT_SECONDS = 600


class GateError(Exception):
    pass


def fetch_check_runs(repository: str, head_sha: str) -> object:
    endpoint = f"repos/{repository}/commits/{head_sha}/check-runs?per_page=100"
    gh = shutil.which("gh")
    if gh is None:
        raise GateError("GitHub CLI 'gh' is not installed")
    try:
        result = subprocess.run(  # noqa: S603 - fixed args; no shell
            [gh, "api", "--paginate", "--slurp", endpoint],
            capture_output=True,
            check=False,
            text=True,
            timeout=30,
        )
    except FileNotFoundError as error:
        raise GateError("GitHub CLI 'gh' is not installed") from error
    except subprocess.TimeoutExpired as error:
        raise GateError("GitHub API request timed out") from error

    if result.returncode:
        detail = result.stderr.strip()
        message = f"GitHub API request failed with exit code {result.returncode}"
        if detail:
            message = f"{message}: {detail}"
        raise GateError(message)

    try:
        return json.loads(result.stdout)
    except json.JSONDecodeError as error:
        raise GateError("GitHub API returned malformed JSON") from error


def _check_runs(pages: object) -> list[dict[str, object]]:
    if not isinstance(pages, list):
        raise GateError("GitHub API response must be a paginated array")

    runs: list[dict[str, object]] = []
    for page in pages:
        if not isinstance(page, dict):
            raise GateError("GitHub API response contains a malformed page")
        page_runs = page.get("check_runs")
        if not isinstance(page_runs, list):
            raise GateError("GitHub API page is missing its check_runs array")
        for check_run in page_runs:
            if not isinstance(check_run, dict):
                raise GateError("GitHub API response contains a malformed check run")
            runs.append(check_run)
    return runs


def _candidate_check(check_run: dict[str, object], head_sha: str) -> tuple[str, int] | None:
    name = check_run.get("name")
    if not isinstance(name, str):
        raise GateError("GitHub API check run is missing its name")
    expected = EXPECTED_CHECKS.get(name)
    if expected is None:
        return None

    app = check_run.get("app")
    if not isinstance(app, dict) or not isinstance(app.get("slug"), str):
        raise GateError(f"GitHub API check run {name!r} has malformed app metadata")
    if app["slug"] != expected[0]:
        return None

    check_sha = check_run.get("head_sha")
    if not isinstance(check_sha, str):
        raise GateError(f"GitHub API check run {name!r} has malformed commit metadata")
    if check_sha != head_sha:
        return None

    check_id = check_run.get("id")
    status = check_run.get("status")
    if type(check_id) is not int or not isinstance(status, str):
        raise GateError(f"GitHub API check run {name!r} has malformed status data")
    if status not in {"queued", "in_progress", "completed"}:
        raise GateError(f"GitHub API check run {name!r} has unknown status {status!r}")
    return name, check_id


def pending_checks(pages: object, head_sha: str) -> list[str]:
    latest: dict[str, tuple[int, dict[str, object]]] = {}
    for check_run in _check_runs(pages):
        candidate = _candidate_check(check_run, head_sha)
        if candidate is None:
            continue
        name, check_id = candidate
        current = latest.get(name)
        if current is None or check_id > current[0]:
            latest[name] = (check_id, check_run)

    pending_analyses: list[str] = []
    for name in ("Analyze (actions)", "Analyze (python)"):
        label = EXPECTED_CHECKS[name][1]
        entry = latest.get(name)
        if entry is None:
            pending_analyses.append(label)
            continue
        check_run = entry[1]
        if check_run.get("status") != "completed":
            pending_analyses.append(label)
            continue

        conclusion = check_run.get("conclusion")
        if not isinstance(conclusion, str):
            raise GateError(f"Completed GitHub check {name!r} has no conclusion")
        if conclusion != "success":
            raise GateError(f"GitHub check {name!r} completed with {conclusion!r}")

    entry = latest.get("CodeQL")
    if entry is None or entry[1].get("status") != "completed":
        return ["CodeQL results", *pending_analyses]

    conclusion = entry[1].get("conclusion")
    if not isinstance(conclusion, str):
        raise GateError("Completed GitHub check 'CodeQL' has no conclusion")
    if conclusion != "success":
        if pending_analyses:
            return ["CodeQL results", *pending_analyses]
        raise GateError(f"GitHub check 'CodeQL' completed with {conclusion!r}")

    return pending_analyses


def wait_for_checks(
    repository: str,
    head_sha: str,
    *,
    timeout_seconds: int = TIMEOUT_SECONDS,
    poll_interval_seconds: int = POLL_INTERVAL_SECONDS,
) -> None:
    deadline = time.monotonic() + timeout_seconds
    pending = [label for _, label in EXPECTED_CHECKS.values()]
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise GateError(f"Timed out waiting for: {', '.join(pending)}")

        pending = pending_checks(fetch_check_runs(repository, head_sha), head_sha)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            if pending:
                raise GateError(f"Timed out waiting for: {', '.join(pending)}")
            raise GateError("Timed out waiting for CodeQL checks: results arrived after deadline")
        if not pending:
            return

        time.sleep(min(poll_interval_seconds, remaining))


def main() -> int:
    repository = os.environ.get("GH_REPO", "")
    head_sha = os.environ.get("PR_HEAD_SHA", "")
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repository):
        print("::error::GH_REPO must be in owner/repository format", file=sys.stderr)
        return 1
    if len(head_sha) != 40 or re.fullmatch(r"[0-9a-fA-F]{40}", head_sha) is None:
        print("::error::PR_HEAD_SHA must be a 40-character commit SHA", file=sys.stderr)
        return 1
    if not os.environ.get("GH_TOKEN"):
        print("::error::GH_TOKEN is required to read check runs", file=sys.stderr)
        return 1

    try:
        wait_for_checks(repository, head_sha)
    except GateError as error:
        print(f"::error::{error}", file=sys.stderr)
        return 1

    print("CodeQL results and language analyses passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
