"""Renderers turning a ScanResult into text formats."""

from __future__ import annotations

from typing import ClassVar, Protocol

from secassess.core.runner import ScanResult
from secassess.reporters.csv_reporter import CsvReporter
from secassess.reporters.html import HtmlReporter
from secassess.reporters.json_reporter import JsonReporter
from secassess.reporters.markdown import MarkdownReporter
from secassess.reporters.sarif import SarifReporter


class Reporter(Protocol):
    name: ClassVar[str]
    file_extension: ClassVar[str]

    def render(self, result: ScanResult) -> str: ...


_REPORTERS: dict[str, type[Reporter]] = {
    cls.name: cls
    for cls in (JsonReporter, MarkdownReporter, CsvReporter, SarifReporter, HtmlReporter)
}


def available_reporters() -> list[str]:
    return sorted(_REPORTERS)


def get_reporter(name: str) -> Reporter:
    try:
        return _REPORTERS[name]()
    except KeyError:
        raise ValueError(
            f"Unknown reporter {name!r}. Available: {', '.join(available_reporters())}"
        ) from None


__all__ = [
    "CsvReporter",
    "HtmlReporter",
    "JsonReporter",
    "MarkdownReporter",
    "Reporter",
    "SarifReporter",
    "available_reporters",
    "get_reporter",
]
