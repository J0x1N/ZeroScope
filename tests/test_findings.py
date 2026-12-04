import hashlib
import json
import sqlite3
from pathlib import Path

import pytest
from typer.testing import CliRunner

from zeroscope.cli.main import app
from zeroscope.core.workspace import init_workspace
from zeroscope.findings import rules
from zeroscope.ui.terminal import safe

runner = CliRunner()
FIXTURES = Path(__file__).parent / "fixtures"


def port(**changes):
    row = {
        "id": 1,
        "import_id": 1,
        "table": "ports",
        "target": "192.0.2.1",
        "protocol": "tcp",
        "number": 80,
        "state": "open",
        "service": "http",
        "product": "Example",
        "version": "1",
    }
    return row | changes


def resource(**changes):
    row = {
        "id": 1,
        "import_id": 1,
        "table": "web_resources",
        "target": "example.test",
        "url": "https://example.test/a",
        "resource_key": "https://example.test/a",
        "path": "/a",
        "status": 301,
        "size": 0,
        "redirect": "/next",
        "content_type": "text/plain",
    }
    return row | changes


def data(**changes):
    return {
        "hosts": [],
        "ports": [],
        "hostnames": [],
        "resources": [],
        "headers": [],
        "scripts": [],
    } | changes


@pytest.mark.parametrize(
    ("rule", "snapshot", "expected"),
    [
        (rules.open_ports, data(ports=[port()]), "open_ports"),
        (rules.identified_services, data(ports=[port()]), "identified_services"),
        (rules.missing_versions, data(ports=[port(version=None)]), "missing_versions"),
        (
            rules.multiple_web,
            data(ports=[port(), port(id=2, number=443, service="https")]),
            "multiple_web",
        ),
        (
            rules.hostnames,
            data(
                hostnames=[
                    {
                        "id": 1,
                        "import_id": 1,
                        "table": "hostnames",
                        "target": "192.0.2.1",
                        "name": "example.test",
                    }
                ]
            ),
            "hostnames",
        ),
        (rules.web_domains, data(resources=[resource()]), "web_domains"),
        (rules.web_paths, data(resources=[resource()]), "web_paths"),
        (rules.http_status, data(resources=[resource()]), "http_status"),
        (rules.redirects, data(resources=[resource()]), "redirects"),
        (
            rules.http_headers,
            data(
                headers=[
                    {
                        "id": 1,
                        "import_id": 1,
                        "table": "http_headers",
                        "target": "example.test",
                        "resource_key": "https://example.test",
                        "url": "https://example.test",
                        "name": "X-Example",
                        "value": "value",
                    }
                ]
            ),
            "http_headers",
        ),
        (
            rules.nse_text,
            data(
                scripts=[
                    {
                        "id": 1,
                        "import_id": 1,
                        "table": "scripts",
                        "target": "192.0.2.1",
                        "protocol": "tcp",
                        "number": 80,
                        "service": "http",
                        "name": "example",
                        "output": "text",
                    }
                ]
            ),
            "nse_text",
        ),
        (rules.incomplete, data(ports=[port(service=None)]), "incomplete"),
        (rules.duplicates, data(ports=[port(), port(id=2, import_id=2)]), "duplicates"),
        (
            rules.contradictions,
            data(ports=[port(), port(id=2, import_id=2, state="closed")]),
            "contradictions",
        ),
        (
            rules.changes,
            data(ports=[port(), port(id=2, import_id=2, state="closed")]),
            "changes",
        ),
    ],
)
def test_each_rule(rule, snapshot, expected):
    findings = list(rule(snapshot))
    finding = next(item for item in findings if item.rule == expected)
    assert finding.values
    assert finding.category in {"observed", "incomplete", "duplicate", "contradictory", "changed"}
    assert all("import_id" in row and "id" in row and "table" in row for row in finding.values)


def test_multiple_web_requires_distinct_ports_in_same_import():
    assert not list(rules.multiple_web(data(ports=[port(), port(id=2, import_id=2, number=443)])))
    assert not list(rules.multiple_web(data(ports=[port(), port(id=2)])))


def test_missing_values_are_not_reported_as_changes_or_contradictions():
    rows = [port(version=None), port(id=2, import_id=2, version="1")]
    assert not list(rules.contradictions(data(ports=rows)))
    assert not list(rules.changes(data(ports=rows)))


def test_only_successive_present_observations_compared_and_no_missing_inference():
    rows = [port(), port(id=2, import_id=2, state="closed"), port(id=3, import_id=3, state="open")]
    findings = list(rules.changes(data(ports=rows))) + list(rules.contradictions(data(ports=rows)))
    changes = [f for f in findings if f.rule == "changes"]
    assert len(changes) == 2
    assert {tuple(sorted({r["import_id"] for r in f.values})) for f in changes} == {(1, 2), (2, 3)}
    assert len([f for f in findings if f.category == "contradictory"]) == 1


def test_host_and_http_changes_reference_both_imports():
    host = {"id": 1, "import_id": 1, "table": "hosts", "target": "192.0.2.1", "state": "up"}
    findings = list(
        rules.changes(
            data(
                hosts=[host, host | {"id": 2, "import_id": 2, "state": "down"}],
                resources=[resource(), resource(id=2, import_id=2, status=200)],
            )
        )
    )
    changes = [f for f in findings if f.rule == "changes"]
    assert len(changes) == 2
    assert all({r["import_id"] for r in f.values} == {1, 2} for f in changes)


def test_unknown_urls_are_not_compared_as_the_same_resource():
    rows = [
        resource(url=None, target=None, resource_key="unknown:1:1"),
        resource(id=2, import_id=2, url=None, target=None, resource_key="unknown:2:2", status=200),
    ]
    assert len(list(rules.incomplete(data(resources=rows)))) == 2
    assert not list(rules.contradictions(data(resources=rows)))
    assert not list(rules.changes(data(resources=rows)))
    assert len(list(rules.http_status(data(resources=rows)))) == 2


def test_header_categories_do_not_claim_unknown_names_are_standard():
    base = {
        "id": 1,
        "import_id": 1,
        "table": "http_headers",
        "target": "example.test",
        "resource_key": "a",
        "value": "x",
    }
    findings = list(
        rules.http_headers(
            data(headers=[base | {"name": "Content-Type"}, base | {"id": 2, "name": "X-Custom"}])
        )
    )
    assert any("common standard" in item.description for item in findings)
    assert any("other/custom" in item.description for item in findings)


def invoke_import(workspace, kind, path, *args):
    result = runner.invoke(app, ["import", kind, str(path), *args, "-w", str(workspace)])
    assert result.exit_code == 0, result.output


def db(workspace):
    return sqlite3.connect(workspace / ".zeroscope" / "zeroscope.sqlite3")


def command(workspace, *args):
    return runner.invoke(app, [*args, "-w", str(workspace)])


def test_analysis_migrates_idempotently_and_preserves_review_and_evidence(tmp_path):
    init_workspace(tmp_path)
    source = FIXTURES / "nmap.xml"
    invoke_import(tmp_path, "nmap", source)
    with db(tmp_path) as connection:
        original = connection.execute("SELECT original FROM imports").fetchone()[0]
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 1
    result = command(tmp_path, "analyze")
    assert result.exit_code == 0, result.output
    with db(tmp_path) as connection:
        before = connection.execute(
            "SELECT id, rule, created_at, values_json, sources_json FROM findings ORDER BY id"
        ).fetchall()
        identifier = next(row[0] for row in before if row[1] == "identified_services")
        refs = json.loads(next(row[4] for row in before if row[0] == identifier))
        assert refs == [[1, "ports", 1]]
    result = command(tmp_path, "findings", "show", identifier[:12])
    assert result.exit_code == 0, result.output
    assert "ports #1" in result.output
    assert hashlib.sha256(original).hexdigest() in result.output
    assert (
        command(tmp_path, "findings", "review", identifier[:12], "--state", "reviewed").exit_code
        == 0
    )
    assert command(tmp_path, "analyze").exit_code == 0
    with db(tmp_path) as connection:
        after = connection.execute(
            "SELECT id, rule, created_at, values_json, sources_json FROM findings ORDER BY id"
        ).fetchall()
        assert after == before
        assert (
            connection.execute(
                "SELECT review_state FROM findings WHERE id = ?", (identifier,)
            ).fetchone()[0]
            == "reviewed"
        )
        assert connection.execute("SELECT original FROM imports").fetchone()[0] == original
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 3
    assert command(tmp_path, "services").exit_code == 0
    assert command(tmp_path, "imports").exit_code == 0


def test_filters_review_reset_and_legacy_import_after_migration(tmp_path):
    init_workspace(tmp_path)
    invoke_import(tmp_path, "nmap", FIXTURES / "nmap.xml")
    assert command(tmp_path, "analyze").exit_code == 0
    with db(tmp_path) as connection:
        identifier = connection.execute(
            "SELECT id FROM findings WHERE rule = 'identified_services' AND target = '192.0.2.10'"
        ).fetchone()[0]
    assert command(tmp_path, "findings", "review", identifier, "--state", "reviewed").exit_code == 0
    modified = tmp_path / "next.xml"
    modified.write_bytes(
        (FIXTURES / "nmap.xml").read_bytes().replace(b"Fictional host note", b"new")
    )
    invoke_import(tmp_path, "nmap", modified)
    assert command(tmp_path, "analyze").exit_code == 0
    with db(tmp_path) as connection:
        state, source_data = connection.execute(
            "SELECT review_state, sources_json FROM findings WHERE id = ?", (identifier,)
        ).fetchone()
        assert state == "unreviewed"
        assert {ref[0] for ref in json.loads(source_data)} == {1, 2}
    filtered = command(
        tmp_path,
        "findings",
        "--target",
        "192.0.2.10",
        "--service",
        "https",
        "--category",
        "observed",
        "--source",
        "2",
    )
    assert filtered.exit_code == 0, filtered.output
    assert "Identified service" in filtered.output
    assert identifier[:12] in filtered.output
    assert (
        "No matching"
        in command(tmp_path, "findings", "--source", "source-that-does-not-exist").output
    )


def test_terminal_control_sequences_are_rendered_safely(tmp_path):
    init_workspace(tmp_path)
    source = tmp_path / "response"
    source.write_bytes(b"HTTP/1.1 200 OK\r\nX-Note: \x1b[2J\x9b31m\r\n\r\nbody")
    invoke_import(tmp_path, "curl", source, "--url", "https://example.test")
    assert command(tmp_path, "analyze").exit_code == 0
    with db(tmp_path) as connection:
        identifier = connection.execute(
            "SELECT id FROM findings WHERE rule = 'http_headers'"
        ).fetchone()[0]
    shown = command(tmp_path, "findings", "show", identifier)
    assert shown.exit_code == 0, shown.output
    assert "\x1b" not in shown.output and "\x9b" not in shown.output
    assert "\\x1b" in shown.output
    assert safe("\x1b\u202e\x9b") == "\\x1b\\u202e\\x9b"


def test_legacy_resource_listing_escapes_imported_control_sequences(tmp_path):
    init_workspace(tmp_path)
    source = tmp_path / "gobuster"
    source.write_bytes(b"/bad\x1b[2J (Status: 200) [Size: 1]\n")
    invoke_import(tmp_path, "gobuster", source, "--base-url", "https://example.test")
    result = command(tmp_path, "resources")
    assert result.exit_code == 0, result.output
    assert "\x1b" not in result.output
    assert "\\x1b" in result.output


def test_analysis_rollback_on_failure(tmp_path):
    init_workspace(tmp_path)
    invoke_import(tmp_path, "nmap", FIXTURES / "nmap.xml")
    assert command(tmp_path, "analyze").exit_code == 0
    with db(tmp_path) as connection:
        count = connection.execute("SELECT count(*) FROM findings WHERE active = 1").fetchone()[0]
        connection.execute(
            "CREATE TRIGGER reject_update BEFORE UPDATE ON findings "
            "BEGIN SELECT RAISE(ABORT, 'blocked'); END"
        )
    result = command(tmp_path, "analyze")
    assert result.exit_code != 0
    assert "Cannot analyze" in result.output
    with db(tmp_path) as connection:
        assert (
            connection.execute("SELECT count(*) FROM findings WHERE active = 1").fetchone()[0]
            == count
        )
