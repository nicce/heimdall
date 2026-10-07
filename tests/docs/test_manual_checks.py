"""Structural validation of the manual review checklists (spec 0002)."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

import pytest

from secassess.core import CHECK_ID_PATTERN, Severity

ROOT = Path(__file__).resolve().parents[2]
DOCS = ROOT / "docs" / "manual-checks"

CHECKLISTS = {
    "gcp-foundation.md": "manual.gcp.foundation.",
    "gcp-workloads-gke.md": "manual.gcp.gke.",
    "github-actions.md": "manual.github.actions.",
}

FIELDS = (
    "Severity",
    "References",
    "Why it matters",
    "How to verify",
    "Expected state",
    "Evidence to collect",
)

KNOWN_FRAMEWORKS = re.compile(r"\bCIS\b|Google Cloud|GKE|GitHub|OpenSSF|SLSA")

_ENTRY_HEADING = re.compile(r"^### `(?P<id>[^`]+)` \u2013 (?P<title>\S.*)$")
_FIELD_LINE = re.compile(r"^- \*\*(?P<label>[^*]+)\*\*:\s*(?P<value>.*)$")


@dataclass
class Entry:
    id: str
    title: str
    file: str
    fields: dict[str, str] = field(default_factory=dict)
    order: list[str] = field(default_factory=list)


def parse_entries(path: Path) -> list[Entry]:
    entries: list[Entry] = []
    current: Entry | None = None
    label: str | None = None
    in_fence = False
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip().startswith("```"):
            in_fence = not in_fence
        if not in_fence and line.startswith("#"):
            match = _ENTRY_HEADING.match(line)
            current = Entry(match["id"], match["title"], path.name) if match else None
            if current:
                entries.append(current)
            label = None
            continue
        if current is None:
            continue
        field_match = None if in_fence else _FIELD_LINE.match(line)
        if field_match:
            label = field_match["label"].strip()
            current.order.append(label)
            current.fields[label] = field_match["value"].strip()
        elif label is not None and line.strip():
            current.fields[label] = (current.fields[label] + "\n" + line.strip()).strip()
    return entries


def all_entries() -> list[Entry]:
    return [entry for name in CHECKLISTS for entry in parse_entries(DOCS / name)]


ENTRIES = all_entries()


def test_checklists_and_index_exist() -> None:
    """REQ-0002-01"""
    index = (DOCS / "README.md").read_text(encoding="utf-8")
    for name in CHECKLISTS:
        assert (DOCS / name).is_file(), name
        assert f"({name})" in index, f"index does not link to {name}"


@pytest.mark.parametrize("name", CHECKLISTS)
def test_each_checklist_has_entries(name: str) -> None:
    """REQ-0002-01"""
    assert parse_entries(DOCS / name), f"{name} has no entries"


@pytest.mark.parametrize("name", CHECKLISTS)
def test_every_level3_heading_is_a_valid_entry(name: str) -> None:
    """REQ-0002-02"""
    lines = (DOCS / name).read_text(encoding="utf-8").splitlines()
    malformed = [ln for ln in lines if ln.startswith("### ") and not _ENTRY_HEADING.match(ln)]
    assert not malformed


@pytest.mark.parametrize("entry", ENTRIES, ids=lambda e: e.id)
def test_entry_id_format_and_prefix(entry: Entry) -> None:
    """REQ-0002-02"""
    assert CHECK_ID_PATTERN.match(entry.id), entry.id
    assert entry.id.startswith(CHECKLISTS[entry.file]), (entry.id, entry.file)
    assert entry.title.strip()


def test_entry_ids_unique() -> None:
    """REQ-0002-03"""
    ids = [entry.id for entry in ENTRIES]
    duplicates = sorted({i for i in ids if ids.count(i) > 1})
    assert not duplicates


@pytest.mark.parametrize("entry", ENTRIES, ids=lambda e: e.id)
def test_entry_fields(entry: Entry) -> None:
    """REQ-0002-04"""
    assert tuple(entry.order) == FIELDS
    for label in FIELDS:
        assert entry.fields[label], f"{entry.id}: empty {label}"
    assert Severity(entry.fields["Severity"])


@pytest.mark.parametrize("entry", ENTRIES, ids=lambda e: e.id)
def test_entry_references_known_framework(entry: Entry) -> None:
    """REQ-0002-05"""
    assert KNOWN_FRAMEWORKS.search(entry.fields["References"]), entry.id


@pytest.mark.parametrize("name", CHECKLISTS)
def test_checklist_states_benchmark_versions(name: str) -> None:
    """REQ-0002-06"""
    text = (DOCS / name).read_text(encoding="utf-8")
    match = re.search(r"^\*\*Benchmark versions\*\*:(.+)$", text, re.MULTILINE)
    assert match, f"{name} lacks a '**Benchmark versions**:' line"
    assert re.search(r"v\d+\.\d+", match[1])


def test_agents_template_matches_fields() -> None:
    """REQ-0002-08"""
    text = (ROOT / "AGENTS.md").read_text(encoding="utf-8")
    section = text.split("**Manual check entries**", 1)[1].split("\n- ", 1)[0]
    labels = tuple(re.findall(r"^\s+- \*\*([^*]+)\*\*", section, re.MULTILINE))
    assert labels == FIELDS


def test_parser_handles_fences_and_continuations(tmp_path: Path) -> None:
    """REQ-0002-04"""
    sample = tmp_path / "sample.md"
    sample.write_text(
        "# Title\n\n## Area\n\n"
        "### `manual.x.y.z` \u2013 Sample\n\n"
        "- **Severity**: LOW\n"
        "- **How to verify**:\n"
        "  1. Step one\n"
        "  ```bash\n"
        "  # not a heading\n"
        "  - **Fake**: inside fence\n"
        "  ```\n"
        "## Next area\n"
        "- **Ignored**: outside entry\n",
        encoding="utf-8",
    )
    (entry,) = parse_entries(sample)
    assert entry.order == ["Severity", "How to verify"]
    assert "Step one" in entry.fields["How to verify"]
    assert "Fake" in entry.fields["How to verify"]
