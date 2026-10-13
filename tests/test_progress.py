from __future__ import annotations

import io
import time

from secassess.core import Check, Runner, ScanContext
from secassess.progress import progress


class _Tty(io.StringIO):
    def isatty(self) -> bool:
        return True


def test_disabled_when_not_a_terminal() -> None:
    stream = io.StringIO()
    with progress(stream) as callback:
        assert callback is None
    assert stream.getvalue() == ""


def test_disabled_flag_overrides_terminal() -> None:
    with progress(_Tty(), enabled=False) as callback:
        assert callback is None


def test_spinner_renders_and_clears_line() -> None:
    stream = _Tty()
    with progress(stream) as callback:
        assert callback is not None
        callback(2, 5, "gcp.some.check")
        time.sleep(0.25)
    out = stream.getvalue()
    assert "[2/5] gcp.some.check" in out
    assert out.endswith("\r")


def test_runner_reports_progress(check_factory) -> None:  # type: ignore[no-untyped-def]
    classes: list[type[Check]] = [check_factory("a.one"), check_factory("a.two")]
    seen: list[tuple[int, int, str]] = []
    Runner().run(classes, ScanContext(), on_progress=lambda i, n, c: seen.append((i, n, c)))
    assert seen == [(1, 2, "a.one"), (2, 2, "a.two")]
