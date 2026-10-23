from __future__ import annotations

import io
import os
import re
import threading
import time

from heimdall.core import Check, Runner, ScanContext
from heimdall.progress import AssessmentProgress, progress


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


class _Plain(io.StringIO):
    def isatty(self) -> bool:
        return False


def test_assessment_nontty_prints_only_summaries_and_diagnostics() -> None:
    stream = _Plain()
    with AssessmentProgress(["gcp", "github"], stream=stream) as ap:
        ap.phase("gcp", "discovery")
        ap.start_check("gcp", 1, 2, "gcp.a")
        ap.complete_check("gcp", 1, 2, "gcp.a")
        ap.diagnostic("gcp", "warning x")
        ap.finish("gcp", "completed")
        ap.finish("github", "failed", "no token")
    assert stream.getvalue().splitlines() == [
        "gcp: warning x",
        "gcp: completed [1/2]",
        "github: failed (no token)",
    ]


def test_assessment_disabled_overrides_tty() -> None:
    stream = _Tty()
    with AssessmentProgress(["gcp"], enabled=False, stream=stream) as ap:
        ap.start_check("gcp", 1, 1, "gcp.a")
    assert stream.getvalue() == ""


def test_assessment_tty_rows_counts_and_clear() -> None:
    stream = _Tty()
    with AssessmentProgress(["gcp", "gke"], stream=stream) as ap:
        ap.start_check("gcp", 2, 5, "gcp.some.check")
        time.sleep(0.25)
        out = stream.getvalue()
        assert "gke" in out
        assert "waiting" in out
        # started check does not advance the completed count
        assert "running [0/5] gcp.some.check" in out
        ap.complete_check("gcp", 2, 5, "gcp.some.check")
        ap.finish("gcp", "completed")
        time.sleep(0.25)
        assert "1/2 providers done" in stream.getvalue()
    assert stream.getvalue().endswith("\x1b[J")


def test_assessment_truncates_to_width(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setattr(
        "heimdall.progress.shutil.get_terminal_size", lambda fallback: os.terminal_size((30, 24))
    )
    stream = _Tty()
    with AssessmentProgress(["gcp"], stream=stream) as ap:
        ap.start_check("gcp", 1, 1, "gcp.a.very.long.check.identifier.name.here")
        time.sleep(0.25)
    plain = re.sub(r"\x1b\[\d*[AKJ]", "", stream.getvalue())
    assert all(len(seg) <= 30 for seg in plain.replace("\r", "\n").split("\n"))


def test_assessment_concurrent_updates_and_diagnostics() -> None:
    stream = _Tty()
    names = [f"p{i}" for i in range(4)]
    with AssessmentProgress(names, stream=stream) as ap:

        def work(name: str) -> None:
            for i in range(1, 51):
                ap.start_check(name, i, 50, f"{name}.c{i}")
                ap.complete_check(name, i, 50, f"{name}.c{i}")
                ap.diagnostic(name, f"message {i}")
            ap.finish(name, "completed")

        threads = [threading.Thread(target=work, args=(n,)) for n in names]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert all(r.completed == 50 for r in ap._rows.values())
    out = stream.getvalue()
    for name in names:
        assert out.count(f"{name}: message ") == 50
        assert f"{name}: completed [50/50]" in out
