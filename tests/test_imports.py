import hashlib
import sqlite3
from pathlib import Path

import pytest
from typer.testing import CliRunner

from zeroscope.cli.main import app
from zeroscope.core.workspace import init_workspace

FIXTURES = Path(__file__).parent / "fixtures"
runner = CliRunner()


@pytest.fixture
def workspace(tmp_path):
    init_workspace(tmp_path)
    return tmp_path


def run_import(workspace, kind, source, *options):
    return runner.invoke(app, ["import", kind, str(source), *options, "-w", str(workspace)])


def database(workspace):
    return sqlite3.connect(workspace / ".zeroscope" / "zeroscope.sqlite3")


def test_nmap_persistence_and_listing(workspace):
    source = FIXTURES / "nmap.xml"
    result = run_import(workspace, "nmap", source)
    assert result.exit_code == 0, result.output
    with database(workspace) as db:
        original, sha, path = db.execute(
            "SELECT original, sha256, source_path FROM imports"
        ).fetchone()
        assert original == source.read_bytes()
        assert sha == hashlib.sha256(original).hexdigest()
        assert path == str(source.resolve())
        assert db.execute("SELECT kind, address, import_id FROM addresses").fetchall() == [
            ("ipv4", "192.0.2.10", 1),
            ("ipv6", "2001:db8::10", 1),
        ]
        assert db.execute("SELECT name, import_id FROM hostnames").fetchone() == ("example.test", 1)
        assert db.execute(
            "SELECT protocol, number, state, service, product, version, import_id FROM ports"
        ).fetchone() == ("tcp", 443, "open", "https", "ExampleServer", "1.2", 1)
        assert db.execute("SELECT name, output FROM scripts ORDER BY id").fetchall() == [
            ("host-note", "Fictional host note"),
            ("example-script", "Fictional script output"),
        ]
    for command, expected in (
        ("targets", "192.0.2.10"),
        ("services", "ExampleServer"),
        ("imports", "nmap"),
    ):
        listed = runner.invoke(app, [command, "-w", str(workspace)])
        assert listed.exit_code == 0, listed.output
        assert expected in listed.stdout


def test_gobuster_and_curl(workspace):
    gobuster = run_import(
        workspace, "gobuster", FIXTURES / "gobuster.txt", "--base-url", "https://example.test/base"
    )
    assert gobuster.exit_code == 0, gobuster.output
    curl = run_import(workspace, "curl", FIXTURES / "curl.http", "--url", "https://example.test")
    assert curl.exit_code == 0, curl.output
    with database(workspace) as db:
        resources = db.execute(
            "SELECT import_id, url, path, status, size, redirect, content_type, body"
            " FROM web_resources ORDER BY id"
        ).fetchall()
        assert resources[0][:6] == (
            1,
            "https://example.test/base/admin",
            "/admin",
            301,
            0,
            "/admin/",
        )
        assert resources[1][:5] == (
            1,
            "https://example.test/base/index.html",
            "/index.html",
            200,
            42,
        )
        assert resources[2][0] == 2
        assert resources[2][6] == "text/plain"
        assert (
            resources[2][7]
            == (FIXTURES / "curl.http").read_bytes().split(b"\n\n")[-1].split(b"\r\n\r\n")[-1]
        )
        assert db.execute("SELECT name, value, import_id FROM http_headers").fetchall() == [
            ("Content-Type", "text/plain", 2),
            ("X-Example", "fictional", 2),
        ]
    listed = runner.invoke(app, ["resources", "-w", str(workspace)])
    assert listed.exit_code == 0, listed.output
    assert "301" in listed.stdout


def test_duplicate_identity_and_different_context(workspace, tmp_path):
    source = FIXTURES / "gobuster.txt"
    copied = tmp_path / "copy.txt"
    copied.write_bytes(source.read_bytes())
    assert run_import(workspace, "gobuster", source, "--base-url", "https://a.test").exit_code == 0
    duplicate = run_import(workspace, "gobuster", copied, "--base-url", "https://a.test")
    assert duplicate.exit_code != 0
    assert "Duplicate import" in duplicate.output
    assert run_import(workspace, "gobuster", copied, "--base-url", "https://b.test").exit_code == 0
    with database(workspace) as db:
        assert db.execute("SELECT COUNT(*) FROM imports").fetchone()[0] == 2


def test_conflicting_observations_preserve_sources(workspace, tmp_path):
    source = FIXTURES / "nmap.xml"
    changed = tmp_path / "changed.xml"
    changed.write_bytes(source.read_bytes().replace(b'portid="443"', b'portid="80"'))
    assert run_import(workspace, "nmap", source).exit_code == 0
    assert run_import(workspace, "nmap", changed).exit_code == 0
    with database(workspace) as db:
        assert db.execute("SELECT number, import_id FROM ports ORDER BY id").fetchall() == [
            (443, 1),
            (80, 2),
        ]


@pytest.mark.parametrize(
    ("kind", "data", "options"),
    [
        ("nmap", b"", ()),
        ("nmap", b"<nmaprun>", ()),
        ("nmap", b"<nmaprun/>", ()),
        (
            "nmap",
            b'<!DOCTYPE nmaprun [<!ENTITY x SYSTEM "file:///etc/passwd">]><nmaprun>&x;</nmaprun>',
            (),
        ),
        ("gobuster", b"/path (Status: 200)", ("--base-url", "https://example.test")),
        ("gobuster", b"/path (Status: 200) [Size: 1]", ("--base-url", "file:///tmp")),
        ("curl", b"HTTP/1.1 200 OK\r\nContent-Type: text/plain", ()),
        ("curl", b"HTTP/1.1 200 OK\r\ninvalid header\r\n\r\nbody", ()),
        ("curl", b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\nshort", ()),
    ],
)
def test_invalid_input_is_not_stored(workspace, tmp_path, kind, data, options):
    path = tmp_path / "invalid"
    path.write_bytes(data)
    result = run_import(workspace, kind, path, *options)
    assert result.exit_code != 0
    assert "Error:" in result.output
    assert not (workspace / ".zeroscope" / "zeroscope.sqlite3").exists()


def test_curl_redirect_chain_and_binary_body(workspace, tmp_path):
    path = tmp_path / "response"
    path.write_bytes(
        b"HTTP/1.1 301 Moved\r\nLocation: /next\r\n\r\n"
        b"HTTP/2 200\r\nContent-Type: application/octet-stream\r\n\r\n\x00\xff"
    )
    result = run_import(workspace, "curl", path, "--url", "https://example.test/old?x=1")
    assert result.exit_code == 0, result.output
    with database(workspace) as db:
        assert db.execute(
            "SELECT status, redirect, body, url FROM web_resources ORDER BY id"
        ).fetchall() == [
            (301, "/next", b"", "https://example.test/old?x=1"),
            (200, None, b"\x00\xff", "https://example.test/next"),
        ]


def test_failed_storage_rolls_back_observations(workspace, tmp_path):
    source = FIXTURES / "nmap.xml"
    assert run_import(workspace, "nmap", source).exit_code == 0
    with database(workspace) as db:
        db.execute(
            "CREATE TRIGGER reject_port BEFORE INSERT ON ports "
            "BEGIN SELECT RAISE(ABORT, 'test failure'); END"
        )
    changed = tmp_path / "changed.xml"
    changed.write_bytes(source.read_bytes().replace(b'portid="443"', b'portid="80"'))
    result = run_import(workspace, "nmap", changed)
    assert result.exit_code != 0
    assert "Cannot store import" in result.output
    with database(workspace) as db:
        assert db.execute("SELECT COUNT(*) FROM imports").fetchone()[0] == 1
        assert db.execute("SELECT COUNT(*) FROM hosts").fetchone()[0] == 1


def test_restore_evidence_checks_hash_and_never_overwrites(workspace, tmp_path):
    source = FIXTURES / "nmap.xml"
    assert run_import(workspace, "nmap", source).exit_code == 0
    restored = tmp_path / "restored.xml"
    args = ["evidence", "1", "--output", str(restored), "-w", str(workspace)]
    result = runner.invoke(app, args)
    assert result.exit_code == 0, result.output
    assert restored.read_bytes() == source.read_bytes()
    assert runner.invoke(app, args).exit_code != 0
    assert restored.read_bytes() == source.read_bytes()
    with database(workspace) as db:
        db.execute("UPDATE imports SET original = ? WHERE id = 1", (b"tampered",))
    restored.unlink()
    result = runner.invoke(app, args)
    assert result.exit_code != 0
    assert "hash mismatch" in result.output
    assert not restored.exists()


def test_empty_lists_and_invalid_workspace(tmp_path):
    root = tmp_path / "workspace"
    init_workspace(root)
    for command in ("targets", "services", "imports"):
        result = runner.invoke(app, [command, "-w", str(root)])
        assert result.exit_code == 0
        assert f"No {command} recorded." in result.output
    assert not (root / ".zeroscope" / "zeroscope.sqlite3").exists()
    result = run_import(tmp_path / "missing", "nmap", FIXTURES / "nmap.xml")
    assert result.exit_code != 0
    assert "No workspace found" in result.output
