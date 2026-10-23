"""Terminal progress indicator for long-running scans (stderr only)."""

from __future__ import annotations

import shutil
import sys
import threading
import time
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from types import TracebackType
from typing import Any, TextIO

_FRAMES = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"
_INTERVAL = 0.1


class Spinner:
    """Animated one-line status: spinner, check counter, current check and elapsed time."""

    def __init__(self, stream: TextIO) -> None:
        self._stream = stream
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._label = "starting"
        self._index = 0
        self._total = 0
        self._started = time.monotonic()
        self._width = 0

    def update(self, index: int, total: int, check_id: str) -> None:
        with self._lock:
            self._index, self._total, self._label = index, total, check_id

    def start(self) -> None:
        self._started = time.monotonic()
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join()
        self._stream.write("\r" + " " * self._width + "\r")
        self._stream.flush()

    def _loop(self) -> None:
        frame = 0
        while not self._stop.is_set():
            with self._lock:
                index, total, label = self._index, self._total, self._label
            elapsed = int(time.monotonic() - self._started)
            counter = f"[{index}/{total}] " if total else ""
            line = f"{_FRAMES[frame % len(_FRAMES)]} {counter}{label} ({elapsed}s)"
            self._width = max(self._width, len(line))
            self._stream.write("\r" + line.ljust(self._width))
            self._stream.flush()
            frame += 1
            self._stop.wait(_INTERVAL)


@contextmanager
def progress(stream: TextIO | None = None, enabled: bool | None = None) -> Iterator[Any]:
    """Yield a ``Runner`` progress callback, animating only when stderr is a terminal."""
    stream = stream if stream is not None else sys.stderr
    if enabled is None:
        enabled = stream.isatty()
    if not enabled:
        yield None
        return
    spinner = Spinner(stream)
    spinner.start()
    try:
        yield spinner.update
    finally:
        spinner.stop()


def progress_for(args: Any) -> Any:
    """Progress context for parsed CLI arguments."""
    return progress(enabled=False if getattr(args, "no_progress", False) else None)


@dataclass
class _Row:
    phase: str = "waiting"
    label: str = ""
    completed: int = 0
    total: int = 0
    active: str = ""
    started: float | None = None
    ended: float | None = None


class AssessmentProgress:
    """Coordinated multi-provider progress display (stderr only, single renderer).

    On a terminal one thread redraws a stable row per provider plus an overall
    line. Otherwise nothing animates and only ``finish`` and ``diagnostic``
    write plain lines. All stream writes happen under one lock.
    """

    def __init__(
        self,
        providers: Sequence[str],
        enabled: bool | None = None,
        stream: TextIO | None = None,
    ) -> None:
        self._stream = stream if stream is not None else sys.stderr
        self._enabled = self._stream.isatty() if enabled is None else enabled
        self._rows = {name: _Row() for name in dict.fromkeys(providers)}
        self._lock = threading.RLock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._started = time.monotonic()
        self._drawn = 0
        self._frame = 0

    def __enter__(self) -> AssessmentProgress:
        self._started = time.monotonic()
        if self._enabled:
            self._thread = threading.Thread(target=self._loop, daemon=True)
            self._thread.start()
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join()
            self._thread = None
        with self._lock:
            self._clear()

    def _row(self, provider: str) -> _Row:
        return self._rows.setdefault(provider, _Row())

    def phase(self, provider: str, phase: str, label: str = "") -> None:
        with self._lock:
            row = self._row(provider)
            if row.started is None and phase != "waiting":
                row.started = time.monotonic()
            row.phase, row.label, row.active = phase, label, ""

    def start_check(self, provider: str, index: int, total: int, check_id: str) -> None:
        with self._lock:
            row = self._row(provider)
            if row.started is None:
                row.started = time.monotonic()
            row.phase, row.total, row.active = "running", total, check_id

    def complete_check(self, provider: str, index: int, total: int, check_id: str) -> None:
        with self._lock:
            row = self._row(provider)
            row.total = total
            row.completed = max(row.completed, index)
            if row.active == check_id:
                row.active = ""

    def finish(self, provider: str, state: str, reason: str = "") -> None:
        with self._lock:
            row = self._row(provider)
            row.phase = state
            row.active = ""
            row.ended = time.monotonic()
            detail = f" ({reason})" if reason else ""
            counts = f" [{row.completed}/{row.total}]" if row.total else ""
            self._write_line(f"{provider}: {state}{counts}{detail}")

    def diagnostic(self, provider: str, message: str) -> None:
        with self._lock:
            self._write_line(f"{provider}: {message}")

    def _write_line(self, text: str) -> None:
        self._clear()
        self._stream.write(text + "\n")
        self._stream.flush()
        if self._thread is not None:
            self._draw()

    def _lines(self) -> list[str]:
        now = time.monotonic()
        spin = _FRAMES[self._frame % len(_FRAMES)]
        width = max((len(n) for n in self._rows), default=0)
        lines = []
        for name, row in self._rows.items():
            end = row.ended if row.ended is not None else now
            elapsed = f" {int(end - row.started)}s" if row.started is not None else ""
            counter = f" [{row.completed}/{row.total}]" if row.total else ""
            running = row.ended is None and row.phase != "waiting"
            mark = spin if running else ("-" if row.ended is None else "*")
            detail = row.active or row.label
            line = f"{mark} {name.ljust(width)} {row.phase}{counter}"
            lines.append(f"{line} {detail}{elapsed}" if detail else f"{line}{elapsed}")
        done = sum(1 for r in self._rows.values() if r.ended is not None)
        lines.append(
            f"  elapsed {int(now - self._started)}s, {done}/{len(self._rows)} providers done"
        )
        return lines

    def _draw(self) -> None:
        cols = max(shutil.get_terminal_size((80, 24)).columns - 1, 10)
        lines = [ln if len(ln) <= cols else ln[: cols - 1] + "…" for ln in self._lines()]
        out = self._rewind() + "\n".join("\x1b[2K" + ln for ln in lines)
        self._drawn = len(lines)
        self._stream.write(out)
        self._stream.flush()

    def _rewind(self) -> str:
        up = f"\x1b[{self._drawn - 1}A" if self._drawn > 1 else ""
        return "\r" + up if self._drawn else ""

    def _clear(self) -> None:
        if not self._drawn:
            return
        self._stream.write(self._rewind() + "\x1b[J")
        self._stream.flush()
        self._drawn = 0

    def _loop(self) -> None:
        while not self._stop.is_set():
            with self._lock:
                self._draw()
                self._frame += 1
            self._stop.wait(_INTERVAL)
