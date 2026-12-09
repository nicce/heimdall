"""Locate and run the external ``trivy`` executable as a bounded, read-only subprocess."""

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

PATH_ENV = "HEIMDALL_TRIVY_PATH"
OFFLINE_ENV = "HEIMDALL_TRIVY_OFFLINE"
# Keep in sync with packages/heimdall-trivy (a test fails if they diverge, REQ-0018-08).
TESTED_VERSION = "0.77.0"
DEFAULT_TIMEOUT_SECONDS = 1800
INSTALL_HINT = (
    "Trivy is not installed. Reinstall Heimdall with: pip install heimdall-sec "
    f"(or pass --trivy-path / set {PATH_ENV})"
)
STDERR_TAIL_BYTES = 4096
STDERR_TAIL_CHARS = 500
MAX_OUTPUT_BYTES = 512 * 1024 * 1024

# Variables the subprocess may inherit. Tokens for other systems are excluded; repository
# credentials are passed explicitly by the caller (``extra_env``).
ENVIRONMENT_ALLOW_LIST = (
    "PATH",
    "HOME",
    "LANG",
    "LC_ALL",
    "TMPDIR",
    "GOOGLE_APPLICATION_CREDENTIALS",
    "GOOGLE_CLOUD_QUOTA_PROJECT",
    "CLOUDSDK_CONFIG",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "REQUESTS_CA_BUNDLE",
    "HTTPS_PROXY",
    "HTTP_PROXY",
    "NO_PROXY",
    "TRIVY_USERNAME",
    "TRIVY_PASSWORD",
)

_VERSION_PATTERN = re.compile(r"\d+\.\d+\.\d+\S*")
_TRUE = frozenset({"1", "true", "yes"})

RunProcess = Callable[..., "subprocess.CompletedProcess[bytes]"]


class TrivyUnavailableError(Exception):
    """The trivy executable could not be found."""


class TrivyExecutionError(Exception):
    """Trivy timed out, failed or produced unusable output."""


@dataclass(frozen=True, slots=True)
class TrivyResult:
    version: str
    report: Mapping[str, Any]


def sanitized_environment(
    source: Mapping[str, str],
    extra: Mapping[str, str] | None = None,
) -> dict[str, str]:
    env = {key: source[key] for key in ENVIRONMENT_ALLOW_LIST if key in source}
    if extra:
        env.update(extra)
    return env


def offline_requested(environ: Mapping[str, str]) -> bool:
    return environ.get(OFFLINE_ENV, "").strip().lower() in _TRUE


class TrivyEngine:
    """Runs ``trivy image|repo|config`` and returns the parsed JSON report."""

    def __init__(  # noqa: PLR0913 - keyword-only options
        self,
        path: str | None = None,
        *,
        timeout: int = DEFAULT_TIMEOUT_SECONDS,
        cache_dir: str | None = None,
        offline: bool = False,
        extra_env: Mapping[str, str] | None = None,
        environ: Mapping[str, str] | None = None,
        run: RunProcess | None = None,
    ) -> None:
        self._path = path
        self._timeout = timeout
        self._cache_dir = cache_dir
        self._environ = environ if environ is not None else os.environ
        self._offline = offline or offline_requested(self._environ)
        self._extra_env = dict(extra_env or {})
        self._run = run or subprocess.run
        self._version: str | None = None

    def locate(self) -> str:
        """Explicit path, then env var, then next to the interpreter, then PATH."""
        explicit = self._path or self._environ.get(PATH_ENV)
        if explicit:
            if not Path(explicit).is_file():
                raise TrivyUnavailableError(f"Trivy executable not found at {explicit}")
            return explicit
        sibling = Path(sys.executable).with_name("trivy")
        if sibling.is_file():
            return str(sibling)
        found = shutil.which("trivy", path=self._environ.get("PATH"))
        if found:
            return found
        raise TrivyUnavailableError(INSTALL_HINT)

    def version(self) -> str:
        if self._version is None:
            executable = self.locate()
            with tempfile.TemporaryDirectory(prefix="heimdall-trivy-version-") as tmp:
                completed = self._invoke([executable, "--version"], Path(tmp), 60, capture=True)
            match = _VERSION_PATTERN.search(completed.stdout.decode("utf-8", "replace"))
            if completed.returncode != 0 or not match:
                raise TrivyExecutionError("could not determine the Trivy version")
            self._version = match.group(0)
        return self._version

    def scan(self, command: str, target: str, arguments: Sequence[str] = ()) -> TrivyResult:
        """Run ``trivy <command> [arguments] <target>`` and read its JSON report."""
        executable = self.locate()
        version = self.version()
        with tempfile.TemporaryDirectory(prefix="heimdall-trivy-") as tmp:
            workdir = Path(tmp)
            output = workdir / "report.json"
            argv = [
                executable,
                command,
                "--format",
                "json",
                "--output",
                str(output),
                "--quiet",
                "--disable-telemetry",
                "--skip-version-check",
                "--timeout",
                f"{self._timeout}s",
            ]
            if self._cache_dir:
                argv += ["--cache-dir", self._cache_dir]
            if self._offline:
                argv.append("--skip-db-update")
            argv += [*arguments, target]
            completed = self._invoke(argv, workdir, self._timeout)
            if completed.returncode != 0:
                raise TrivyExecutionError(
                    f"trivy exited with status {completed.returncode}: "
                    f"{self._redact(_stderr_tail(workdir))}"
                )
            return TrivyResult(version=version, report=_read_report(output))

    def _redact(self, text: str) -> str:
        for value in self._extra_env.values():
            if value:
                text = text.replace(value, "***")
        return text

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
                    env=sanitized_environment(self._environ, self._extra_env),
                    cwd=workdir,
                    timeout=timeout,
                    check=False,
                    shell=False,
                )
        except subprocess.TimeoutExpired as exc:
            raise TrivyExecutionError(f"trivy timed out after {timeout}s") from exc
        except OSError as exc:
            raise TrivyExecutionError(f"could not run trivy: {exc.strerror or exc}") from exc


def _stderr_tail(workdir: Path) -> str:
    try:
        with (workdir / "stderr.log").open("rb") as handle:
            handle.seek(0, os.SEEK_END)
            handle.seek(max(0, handle.tell() - STDERR_TAIL_BYTES))
            tail = handle.read().decode("utf-8", "replace")
    except OSError:
        return ""
    return tail.strip()[-STDERR_TAIL_CHARS:]


def _read_report(path: Path) -> Mapping[str, Any]:
    if not path.is_file():
        raise TrivyExecutionError("trivy produced no JSON output file")
    if path.stat().st_size > MAX_OUTPUT_BYTES:
        raise TrivyExecutionError("trivy output exceeds the size limit")
    try:
        data = json.loads(path.read_text(encoding="utf-8") or "{}")
    except (OSError, ValueError) as exc:
        raise TrivyExecutionError("trivy output is not valid JSON") from exc
    if not isinstance(data, dict):
        raise TrivyExecutionError("trivy output is not a JSON object")
    return data
