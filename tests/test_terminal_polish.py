"""Synthetic, local-only checks for terminal layout and evidence presentation."""

import io
import sqlite3
from contextlib import closing
from dataclasses import replace

import overview_data
import pytest
from rich.console import Console

from zeroscope.cli import main
from zeroscope.overview.build import build
from zeroscope.storage.database import DATABASE
from zeroscope.ui import overview


def render(data, width, **options):
    stream = io.StringIO()
    console = Console(file=stream, width=width, force_terminal=False, color_system=None)
    overview.render(console, data, **options)
    return stream.getvalue()


@pytest.mark.parametrize("width", [24, 32, 40, 80])
def test_synthetic_overview_respects_width_and_explains_exam_limit(tmp_path, width):
    root = overview_data.populate(tmp_path / "work")
    query = "SELECT id, original, sha256 FROM imports ORDER BY id"
    with closing(sqlite3.connect(root / DATABASE)) as connection:
        before = connection.execute(query).fetchall()
    text = render(build(root), width)
    assert all(len(line) <= width for line in text.splitlines())
    assert "ZEROSCOPE" in text
    assert "OSCP+" in text and "exam" in text
    assert "\\x0aNot requested" not in text
    assert "\x1b" not in text
    with closing(sqlite3.connect(root / DATABASE)) as connection:
        assert connection.execute(query).fetchall() == before


def test_untrusted_control_characters_remain_visible_not_executed(tmp_path):
    root = overview_data.populate(tmp_path / "work")
    data = build(root)
    data.names = ("test\x1b[2J\u202e.example",)
    text = render(data, 80, show_all=True)
    assert "\\x1b[2J\\u202e.example" in text
    assert "\x1b" not in text and "\u202e" not in text


def test_evidence_section_counts_only_verified_imports_and_appears_once(tmp_path):
    root = overview_data.populate(tmp_path / "work")
    data = build(root)
    data.evidence = replace(data.evidence, verified=5)
    text = render(data, 120)
    assert text.count("5/11 imports verified by SHA-256") == 1


def test_audit_shows_references_without_duplicate_or_control_sequences(monkeypatch):
    stream = io.StringIO()
    console = Console(file=stream, width=60, force_terminal=False, color_system=None)
    monkeypatch.setattr(main, "console", console)
    reference = {
        "path": "/tmp/synthetic\x1b[2J.txt",
        "category": "external-generated",
        "status": "unverified",
        "event_id": "fictional",
        "sha256": "0" * 64,
    }
    issue = {"kind": "unverified-file-reference", **reference}
    main._show_audit_check(
        {"status": "discrepancies", "file_references": [reference], "issues": [issue]}
    )
    text = stream.getvalue()
    assert "Issues (1)" in text and "status: unverified" in text
    assert text.count("path:") == 1
    assert "\\x1b[2J" in text and "\x1b" not in text
    assert "cannot guarantee" in text
