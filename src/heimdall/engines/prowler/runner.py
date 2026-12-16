"""Locate and run the external ``prowler`` executable as a bounded, read-only subprocess."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

PATH_ENV = "HEIMDALL_PROWLER_PATH"
TESTED_VERSION_PREFIX = "5.55."
DEFAULT_TIMEOUT_SECONDS = 1800
INSTALL_HINT = (
    "Prowler is not installed. Reinstall Heimdall with: pip install heimdall-sec "
    f"(or pass --prowler-path / set {PATH_ENV})"
)
STDERR_TAIL_BYTES = 4096
STDERR_TAIL_CHARS = 500
MAX_OUTPUT_BYTES = 512 * 1024 * 1024
EXIT_FINDINGS = 3  # prowler exits 3 when checks fail unless --ignore-exit-code-3 is given

# Variables the subprocess may inherit. Tokens for other systems (GitHub, ...) are excluded.
ENVIRONMENT_ALLOW_LIST = (
    "PATH",
    "HOME",
    "LANG",
    "LC_ALL",
    "TMPDIR",
    "GOOGLE_APPLICATION_CREDENTIALS",
    "GOOGLE_CLOUD_QUOTA_PROJECT",
    "CLOUDSDK_CONFIG",
    "KUBECONFIG",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "REQUESTS_CA_BUNDLE",
    "HTTPS_PROXY",
    "HTTP_PROXY",
    "NO_PROXY",
)

_VERSION_PATTERN = re.compile(r"\d+\.\d+\.\d+\S*")
_PROWLER_STREAM_ERROR_PATTERN = re.compile(
    r"^\s*\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2},\d{3} "
    r"\[File: [^\]]+\]\s+\[Module: [^\]]+\]\s+(?:ERROR|CRITICAL):",
    re.IGNORECASE,
)
_PROWLER_JSON_ERROR_PATTERN = re.compile(
    r'^\s*\{\s*"timestamp"\s*:\s*"[^"]*"\s*,\s*"filename"\s*:\s*"[^"]*"\s*,'
    r'\s*"level"\s*:\s*"(?:ERROR|CRITICAL)"\s*,',
    re.IGNORECASE,
)

RunProcess = Callable[..., "subprocess.CompletedProcess[bytes]"]


class ProwlerUnavailableError(Exception):
    """The prowler executable could not be found."""


class ProwlerExecutionError(Exception):
    """Prowler timed out, failed or produced unusable output."""


@dataclass(frozen=True, slots=True)
class ProwlerResult:
    version: str
    records: Sequence[Mapping[str, Any]]
    has_error_diagnostics: bool = False


def sanitized_environment(
    source: Mapping[str, str],
    quota_project: str | None = None,
    extra: Mapping[str, str] | None = None,
    tool_dir: str | None = None,
) -> dict[str, str]:
    env = {key: source[key] for key in ENVIRONMENT_ALLOW_LIST if key in source}
    if quota_project:
        env["GOOGLE_CLOUD_QUOTA_PROJECT"] = quota_project
    if extra:
        env.update(extra)
    if tool_dir:
        # Prowler finds helper tools such as zizmor on PATH; they sit next to it in the venv.
        env["PATH"] = os.pathsep.join(part for part in (tool_dir, env.get("PATH")) if part)
    return env


class ProwlerEngine:
    """Runs prowler provider scans and returns their OCSF records."""

    def __init__(  # noqa: PLR0913 - keyword-only options
        self,
        path: str | None = None,
        *,
        timeout: int = DEFAULT_TIMEOUT_SECONDS,
        quota_project: str | None = None,
        extra_env: Mapping[str, str] | None = None,
        environ: Mapping[str, str] | None = None,
        run: RunProcess | None = None,
    ) -> None:
        self._path = path
        self._timeout = timeout
        self._quota_project = quota_project
        self._extra_env = dict(extra_env or {})
        self._environ = environ if environ is not None else os.environ
        self._run = run or subprocess.run
        self._version: str | None = None

    def locate(self) -> str:
        """Explicit path, then env var, then next to the interpreter, then PATH."""
        explicit = self._path or self._environ.get(PATH_ENV)
        if explicit:
            if not Path(explicit).is_file():
                raise ProwlerUnavailableError(f"Prowler executable not found at {explicit}")
            return explicit
        sibling = Path(sys.executable).with_name("prowler")
        if sibling.is_file():
            return str(sibling)
        found = shutil.which("prowler", path=self._environ.get("PATH"))
        if found:
            return found
        raise ProwlerUnavailableError(INSTALL_HINT)

    def version(self) -> str:
        if self._version is None:
            executable = self.locate()
            with tempfile.TemporaryDirectory(prefix="heimdall-prowler-version-") as tmp:
                completed = self._invoke([executable, "--version"], Path(tmp), 60, capture=True)
            match = _VERSION_PATTERN.search(completed.stdout.decode("utf-8", "replace"))
            if completed.returncode != 0 or not match:
                raise ProwlerExecutionError("could not determine the Prowler version")
            self._version = match.group(0)
        return self._version

    def scan(self, provider: str, arguments: Sequence[str]) -> ProwlerResult:
        executable = self.locate()
        version = self.version()
        with tempfile.TemporaryDirectory(prefix="heimdall-prowler-") as tmp:
            workdir = Path(tmp)
            command = [
                executable,
                provider,
                *arguments,
                "--output-formats",
                "json-ocsf",
                "--output-directory",
                str(workdir),
                "--output-filename",
                "out",
                "--no-banner",
                "--no-color",
                "--ignore-exit-code-3",
                "--log-level",
                "ERROR",
            ]
            completed = self._invoke(command, workdir, self._timeout)
            if completed.returncode not in (0, EXIT_FINDINGS):
                raise ProwlerExecutionError(
                    f"prowler exited with status {completed.returncode}: {_stderr_tail(workdir)}"
                )
            return ProwlerResult(
                version=version,
                records=_read_records(workdir),
                has_error_diagnostics=_has_error_diagnostics(workdir),
            )

    def _invoke(
        self, command: Sequence[str], workdir: Path, timeout: int, *, capture: bool = False
    ) -> subprocess.CompletedProcess[bytes]:
        stderr_path = workdir / "stderr.log"
        try:
            with stderr_path.open("wb") as stderr:
                return self._run(
                    list(command),
                    stdout=subprocess.PIPE if capture else subprocess.DEVNULL,
                    stderr=stderr,
                    stdin=subprocess.DEVNULL,
                    env=sanitized_environment(
                        self._environ,
                        self._quota_project,
                        self._extra_env,
                        str(Path(command[0]).parent) if Path(command[0]).is_absolute() else None,
                    ),
                    cwd=workdir,
                    timeout=timeout,
                    check=False,
                    shell=False,
                )
        except subprocess.TimeoutExpired as exc:
            raise ProwlerExecutionError(f"prowler timed out after {timeout}s") from exc
        except OSError as exc:
            raise ProwlerExecutionError(f"could not run prowler: {exc.strerror or exc}") from exc


def _stderr_tail(workdir: Path) -> str:
    try:
        with (workdir / "stderr.log").open("rb") as handle:
            handle.seek(0, os.SEEK_END)
            handle.seek(max(0, handle.tell() - STDERR_TAIL_BYTES))
            tail = handle.read().decode("utf-8", "replace")
    except OSError:
        return ""
    return tail.strip()[-STDERR_TAIL_CHARS:]


def _has_error_diagnostics(workdir: Path) -> bool:
    try:
        with (workdir / "stderr.log").open(encoding="utf-8", errors="replace") as handle:
            return any(
                _PROWLER_STREAM_ERROR_PATTERN.match(line) or _PROWLER_JSON_ERROR_PATTERN.match(line)
                for line in handle
            )
    except OSError as exc:
        raise ProwlerExecutionError("could not inspect Prowler diagnostics") from exc


def _read_records(workdir: Path) -> list[Mapping[str, Any]]:
    candidates = sorted(workdir.glob("*.ocsf.json"))
    if not candidates:
        raise ProwlerExecutionError("prowler produced no OCSF output file")
    path = candidates[0]
    if path.stat().st_size > MAX_OUTPUT_BYTES:
        raise ProwlerExecutionError("prowler output exceeds the size limit")
    try:
        data = json.loads(path.read_text(encoding="utf-8") or "[]")
    except (OSError, ValueError) as exc:
        raise ProwlerExecutionError("prowler output is not valid JSON") from exc
    if not isinstance(data, list):
        raise ProwlerExecutionError("prowler output is not a JSON array")
    return data
