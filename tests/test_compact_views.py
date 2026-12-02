import re
import sqlite3
from pathlib import Path

import pytest
from typer.testing import CliRunner

from zeroscope.cli.main import app
from zeroscope.core.workspace import init_workspace

runner = CliRunner()
DEMO = Path(__file__).parent.parent / "examples" / "demo"


def command(root, *args, env=None):
    return runner.invoke(app, [*args, "-w", str(root)], env=env)


@pytest.fixture
def workspace(tmp_path):
    init_workspace(tmp_path)
    entries = [
        ("nmap", "nmap-initial.xml", ()),
        ("nmap", "nmap-followup.xml", ()),
        ("gobuster", "gobuster.txt", ("--base-url", "http://192.0.2.10")),
        ("curl", "curl.http", ("--url", "http://192.0.2.10/admin")),
        ("curl", "second.http", ("--url", "http://192.0.2.20:8080")),
    ]
    for kind, name, options in entries:
        result = command(tmp_path, "import", kind, str(DEMO / name), *options)
        assert result.exit_code == 0, result.output
    result = command(tmp_path, "analyze")
    assert result.exit_code == 0, result.output
    return tmp_path


def database(root):
    return sqlite3.connect(root / ".zeroscope" / "zeroscope.sqlite3")


def test_target_groups_history_without_inferring_missing_ports(workspace):
    result = command(workspace, "target", "show", "192.0.2.10", env={"COLUMNS": "100"})
    assert result.exit_code == 0, result.output
    output = result.output
    assert "latest recorded; historical" in output
    assert re.search(r"tcp/22[^\n]*open[^\n]*#1", output)
    assert re.search(r"tcp/443[^\n]*closed[^\n]*#2", output)
    assert "1.0 -> 1.1" in output and "open -> closed" in output
    assert output.count("http://192.0.2.10/admin") == 2  # resource and grouped headers
    assert "301 (#3); 200 (#4)" in output
    assert "/admin/" in output
    assert "HTTP response variants" in output and "Request conditions unknown" in output
    assert "contradictory" not in output.lower()
    assert "SHA-256" not in output
    assert str(DEMO) not in output
    assert "nmap-initial.xml" in output and "#1" in output
    assert '"import_id"' not in output and "\\x0a" not in output
    assert len(output.splitlines()) < 65
    detail = command(workspace, "target", "show", "192.0.2.10", "--verbose")
    assert detail.exit_code == 0, detail.output
    assert "SHA-256" in detail.output and "nmap-initial.xml" in detail.output
    assert "version=1.0" in detail.output and "version=1.1" in detail.output


def test_findings_group_repeated_resource_and_difference_ids(workspace):
    result = command(workspace, "findings", env={"COLUMNS": "100"})
    assert result.exit_code == 0, result.output
    assert "Web resource observations" in result.output
    assert "Observed differences" in result.output
    assert "Different reported values" not in result.output
    assert "Values changed between imports" not in result.output
    assert '"import_id"' not in result.output and "\\x0a" not in result.output
    assert len(result.output.splitlines()) < 100
    with database(workspace) as conn:
        ids = {row[0][:12] for row in conn.execute("SELECT id FROM findings WHERE active = 1")}
    assert set(re.findall(r"ID: ([0-9a-f]{12})", result.output)) == ids
    verbose = command(workspace, "findings", "--verbose")
    assert verbose.exit_code == 0
    with database(workspace) as conn:
        expected = {row[0][:12] for row in conn.execute("SELECT id FROM findings WHERE active = 1")}
    assert set(re.findall(r"ID: ([0-9a-f]{12})", verbose.output)) == expected


def test_legacy_http_contradiction_retains_id_review_and_evidence(workspace):
    legacy_id = "a" * 64
    with database(workspace) as conn:
        original = conn.execute("SELECT id, original, sha256 FROM imports ORDER BY id").fetchall()
        http_change = conn.execute(
            "SELECT id FROM findings WHERE rule='changes' AND values_json LIKE '%web_resources%'"
        ).fetchone()[0]
        conn.execute(
            "INSERT INTO findings(id, rule, target, service, category, title, description, "
            "values_json, sources_json, created_at, review_state, active) "
            "SELECT ?, 'contradictions', target, service, 'contradictory', "
            "'Different reported values', description, values_json, sources_json, created_at, "
            "'reviewed', 1 FROM findings WHERE id = ?",
            (legacy_id, http_change),
        )
    before = command(workspace, "findings", "--category", "contradictory", "--verbose")
    assert legacy_id[:12] not in before.output
    assert command(workspace, "analyze").exit_code == 0
    with database(workspace) as conn:
        assert conn.execute(
            "SELECT active, review_state FROM findings WHERE id = ?", (legacy_id,)
        ).fetchone() == (0, "reviewed")
        assert (
            conn.execute("SELECT id, original, sha256 FROM imports ORDER BY id").fetchall()
            == original
        )
        assert (
            conn.execute(
                "SELECT COUNT(*) FROM findings WHERE active=1 AND rule='contradictions' "
                "AND values_json LIKE '%web_resources%'"
            ).fetchone()[0]
            == 0
        )
    shown = command(workspace, "findings", "show", legacy_id)
    assert shown.exit_code == 0, shown.output
    assert "inactive (retained)" in shown.output and "Review: reviewed" in shown.output
    assert "HTTP request conditions unknown" in shown.output
    assert "SHA-256" in shown.output and "gobuster.txt" in shown.output
    listed = command(workspace, "findings", "--include-inactive", "--verbose")
    assert legacy_id[:12] in listed.output and "inactive" in listed.output


@pytest.mark.parametrize("width", ["80", "120", "200"])
def test_bounded_plain_text_without_generated_control_escapes(workspace, width):
    env = {"COLUMNS": width, "NO_COLOR": "1", "TERM": "dumb"}
    for args in (("dashboard",), ("target", "show", "192.0.2.10"), ("findings",)):
        result = command(workspace, *args, env=env)
        assert result.exit_code == 0, result.output
        assert "\x1b" not in result.output and "\\x0a" not in result.output
        assert all(len(line) <= min(int(width), 100) for line in result.output.splitlines())


def test_untrusted_controls_stay_escaped_in_compact_and_detailed_views(tmp_path):
    init_workspace(tmp_path)
    source = tmp_path / "response"
    source.write_bytes(b"HTTP/1.1 200 OK\r\nX-Note: [red]\x1b[2J\x9b31m\r\n\r\nbody")
    assert (
        command(tmp_path, "import", "curl", str(source), "--url", "http://192.0.2.10").exit_code
        == 0
    )
    assert command(tmp_path, "analyze").exit_code == 0
    with database(tmp_path) as conn:
        identifier = conn.execute("SELECT id FROM findings WHERE rule='http_headers'").fetchone()[0]
    for args in (("target", "show", "192.0.2.10"), ("findings",), ("findings", "show", identifier)):
        result = command(tmp_path, *args)
        assert result.exit_code == 0, result.output
        assert "\x1b" not in result.output and "\x9b" not in result.output
        assert "\\x1b" in result.output and "[red]" in result.output


def test_invalid_finding_sources_are_reported(workspace):
    with database(workspace) as conn:
        conn.execute(
            "UPDATE findings SET sources_json = 'null' WHERE id = (SELECT id FROM findings LIMIT 1)"
        )
    result = command(workspace, "findings")
    assert result.exit_code != 0
    assert "Invalid finding source data in database" in result.output
