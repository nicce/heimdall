"""Terminal progress indicator for long-running scans (stderr only)."""

from __future__ import annotations

import sys
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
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
