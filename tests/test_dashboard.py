import re
import sqlite3
from pathlib import Path

import pytest
from typer.testing import CliRunner

from zeroscope.cli.main import app
from zeroscope.core.workspace import init_workspace

runner = CliRunner()
DEMO = Path(__file__).parent.parent / "examples" / "demo"


def command(workspace, *args, env=None):
    return runner.invoke(app, [*args, "-w", str(workspace)], env=env)


def import_file(workspace, kind, file, *options):
    result = command(workspace, "import", kind, str(file), *options)
    assert result.exit_code == 0, result.output


@pytest.fixture
def demo(tmp_path):
    init_workspace(tmp_path)
    import_file(tmp_path, "nmap", DEMO / "nmap-initial.xml")
    import_file(tmp_path, "nmap", DEMO / "nmap-followup.xml")
    import_file(tmp_path, "gobuster", DEMO / "gobuster.txt", "--base-url", "http://192.0.2.10")
    import_file(tmp_path, "curl", DEMO / "curl.http", "--url", "http://192.0.2.10/admin")
    import_file(tmp_path, "curl", DEMO / "second.http", "--url", "http://192.0.2.20:8080")
    return tmp_path


def database(root):
    return sqlite3.connect(root / ".zeroscope" / "zeroscope.sqlite3")


def test_empty_dashboard_does_not_create_database(tmp_path):
    init_workspace(tmp_path)
    result = command(tmp_path, "dashboard")
    assert result.exit_code == 0, result.output
    assert tmp_path.name in result.output
    assert "No imports" in result.output
    assert "Targets" in result.output
    assert not (tmp_path / ".zeroscope" / "zeroscope.sqlite3").exists()
    result = command(tmp_path, "target", "show", "192.0.2.10")
    assert result.exit_code != 0
    assert "Target not found" in result.output


def test_dashboard_metrics_scope_and_freshness(demo, tmp_path):
    from zeroscope.storage.views import read_view, summary

    view = read_view(demo)
    assert view.freshness == "Not analyzed"
    assert summary(view) == {
        "Targets": 2,
        "Open ports": 3,
        "Identified services": 4,
        "Web resources": 4,
        "Observations": 0,
        "Pending review": 0,
        "Reviewed": 0,
    }
    assert command(demo, "analyze").exit_code == 0
    view = read_view(demo)
    counts = summary(view)
    assert view.freshness == "Up to date"
    assert counts["Observations"] > 0
    assert counts["Pending review"] == counts["Observations"]
    assert counts["Reviewed"] == 0
    assert summary(read_view(demo, "192.0.2.10"))["Open ports"] == 2
    assert summary(read_view(demo, "192.0.2.20"))["Open ports"] == 1
    result = command(demo, "dashboard", "--target", "192.0.2.10")
    assert result.exit_code == 0, result.output
    assert "192.0.2.10" in result.output and "Up to date" in result.output
    source = tmp_path / "later.http"
    source.write_bytes(b"HTTP/1.1 200 OK\r\nX-New: yes\r\n\r\nnew")
    import_file(demo, "curl", source, "--url", "http://192.0.2.20/next")
    result = command(demo, "dashboard", "--target", "192.0.2.10")
    assert "Outdated" in result.output
    assert command(demo, "analyze").exit_code == 0
    assert read_view(demo).freshness == "Up to date"


def test_target_details_do_not_merge_unrelated_targets(demo):
    assert command(demo, "analyze").exit_code == 0
    result = command(demo, "target", "show", "192.0.2.10")
    assert result.exit_code == 0, result.output
    for text in (
        "app.example.test",
        "443",
        "open",
        "closed",
        "Example Web",
        "/admin",
        "X-Demo",
        "Highlights",
        "Evidence and imports",
    ):
        assert text in result.output
    assert "SHA-256" not in result.output
    assert "FictionalServer" in result.output
    assert "Separate Nmap reports" in result.output
    assert "method unknown" in " ".join(result.output.split())
    assert "Example Web 1.1" in " ".join(result.output.split())
    assert "#2" in result.output
    assert "Example Web 2.0" not in " ".join(result.output.split())
    assert "SHA-256" in command(demo, "target", "show", "192.0.2.10", "--verbose").output
    assert "files.example.test" not in result.output
    assert "second-target" not in result.output
    result = command(demo, "target", "show", "192.0.2.20")
    assert result.exit_code == 0, result.output
    assert "files.example.test" in result.output
    assert "second-target" in result.output
    assert "app.example.test" not in result.output


def test_filters_pending_sort_and_original_sources(demo):
    assert command(demo, "analyze").exit_code == 0
    with database(demo) as conn:
        rows = conn.execute(
            "SELECT id, target FROM findings WHERE category='observed' ORDER BY target, id"
        ).fetchall()
    reviewed = rows[0][0]
    assert command(demo, "findings", "review", reviewed, "--state", "reviewed").exit_code == 0
    pending = command(demo, "findings", "--pending", "--sort", "target", "--source", "1")
    assert pending.exit_code == 0, pending.output
    assert reviewed[:12] not in pending.output
    assert "Target / category / observed values" in pending.output
    assert "Source #1:" in pending.output
    assert "nmap-initial.xml" in pending.output
    overview = command(demo, "dashboard")
    assert overview.exit_code == 0 and "Reviewed" in overview.output
    with database(demo) as conn:
        count = conn.execute(
            "SELECT COUNT(*) FROM findings WHERE review_state='reviewed'"
        ).fetchone()[0]
        assert count == 1
    filtered = command(demo, "findings", "--category", "contradictory", "--target", "192.0.2.10")
    assert "contradictory" in filtered.output
    assert command(demo, "findings", "show", reviewed).exit_code == 0


def test_findings_sort_and_reverse(demo):
    assert command(demo, "analyze").exit_code == 0
    with database(demo) as conn:
        rows = conn.execute("SELECT id, target FROM findings WHERE active = 1").fetchall()
    expected = [
        identifier[:12]
        for identifier, _ in sorted(rows, key=lambda row: ((row[1] or "").casefold(), row[0]))
    ]
    normal = command(demo, "findings", "--sort", "target", "--verbose")
    reverse = command(demo, "findings", "--sort", "target", "--reverse", "--verbose")
    assert normal.exit_code == reverse.exit_code == 0
    assert re.findall(r"ID: ([0-9a-f]{12})", normal.output) == expected
    assert re.findall(r"ID: ([0-9a-f]{12})", reverse.output) == list(reversed(expected))


def test_legacy_version_two_reports_unknown_then_migrates(demo):
    assert command(demo, "analyze").exit_code == 0
    with database(demo) as conn:
        identifier = conn.execute("SELECT id FROM findings LIMIT 1").fetchone()[0]
    assert command(demo, "findings", "review", identifier, "--state", "reviewed").exit_code == 0
    with database(demo) as conn:
        conn.execute("DROP TABLE analysis_state")
        conn.execute("PRAGMA user_version = 2")
    result = command(demo, "dashboard")
    assert result.exit_code == 0 and "Unknown" in result.output
    assert command(demo, "services").exit_code == 0
    assert command(demo, "findings", "show", identifier).exit_code == 0
    assert command(demo, "analyze").exit_code == 0
    with database(demo) as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 3
        assert (
            conn.execute(
                "SELECT review_state FROM findings WHERE id = ?", (identifier,)
            ).fetchone()[0]
            == "reviewed"
        )
    assert "Up to date" in command(demo, "dashboard").output


def test_failed_legacy_upgrade_is_rolled_back(demo):
    assert command(demo, "analyze").exit_code == 0
    with database(demo) as conn:
        conn.execute("DROP TABLE analysis_state")
        conn.execute("PRAGMA user_version = 2")
        conn.execute(
            "CREATE TRIGGER reject_refresh BEFORE UPDATE ON findings "
            "BEGIN SELECT RAISE(ABORT, 'blocked'); END"
        )
    result = command(demo, "analyze")
    assert result.exit_code != 0
    assert "Cannot analyze" in result.output
    with database(demo) as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 2
        assert (
            conn.execute("SELECT name FROM sqlite_master WHERE name='analysis_state'").fetchone()
            is None
        )
    assert "Unknown" in command(demo, "dashboard").output


def test_empty_analysis_has_a_fresh_checkpoint(tmp_path):
    init_workspace(tmp_path)
    source = tmp_path / "empty.xml"
    source.write_text(
        '<nmaprun><runstats><finished exit="success"/></runstats></nmaprun>', encoding="utf-8"
    )
    import_file(tmp_path, "nmap", source)
    result = command(tmp_path, "analyze")
    assert result.exit_code == 0 and "0 active observations" in result.output
    assert "Up to date" in command(tmp_path, "dashboard").output


def test_url_hostname_does_not_merge_with_nmap_hostname(demo):
    import_file(demo, "curl", DEMO / "curl.http", "--url", "http://app.example.test")
    result = command(demo, "target", "show", "app.example.test")
    assert result.exit_code == 0, result.output
    assert "X-Demo" in result.output
    assert "192.0.2.10" not in result.output
    assert "Example Web" not in result.output


@pytest.mark.parametrize("width", ["24", "35", "60", "100"])
def test_plain_output_fits_terminal_width_and_preserves_information(demo, width):
    assert command(demo, "analyze").exit_code == 0
    env = {"COLUMNS": width, "NO_COLOR": "1", "TERM": "dumb"}
    for args in (
        ("dashboard",),
        ("target", "show", "192.0.2.10"),
        ("findings", "--category", "incomplete"),
    ):
        result = command(demo, *args, env=env)
        assert result.exit_code == 0, result.output
        assert "\x1b" not in result.output
        assert all(len(line) <= int(width) for line in result.output.splitlines())
    assert "incomplete" in command(demo, "findings", "--category", "incomplete", env=env).output


def test_untrusted_control_characters_in_new_views(tmp_path):
    init_workspace(tmp_path)
    source = tmp_path / "response"
    source.write_bytes(b"HTTP/1.1 200 OK\r\nX-Note: \x1b[2J\x9b31m\r\n\r\nbody")
    import_file(tmp_path, "curl", source, "--url", "http://192.0.2.10/test")
    assert command(tmp_path, "analyze").exit_code == 0
    for args in (("dashboard",), ("target", "show", "192.0.2.10"), ("findings",)):
        result = command(tmp_path, *args)
        assert result.exit_code == 0, result.output
        assert "\x1b" not in result.output and "\x9b" not in result.output
    result = command(tmp_path, "target", "show", "192.0.2.10")
    assert "\\x1b[2J" in result.output and "\\x9b" in result.output


def test_malformed_database_is_reported(demo):
    assert command(demo, "analyze").exit_code == 0
    with database(demo) as conn:
        conn.execute("DELETE FROM analysis_state")
    result = command(demo, "dashboard")
    assert result.exit_code != 0
    assert "Analysis state is missing" in result.output
