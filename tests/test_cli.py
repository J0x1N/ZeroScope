import json
import socket
from importlib.metadata import version

import pytest
from typer.testing import CliRunner

from zeroscope.cli.main import app

runner = CliRunner()


@pytest.fixture(autouse=True)
def forbid_network(monkeypatch):
    def blocked(*args, **kwargs):
        raise AssertionError("ZeroScope attempted a network operation")

    monkeypatch.setattr(socket, "create_connection", blocked)
    monkeypatch.setattr(socket, "getaddrinfo", blocked)
    monkeypatch.setattr(socket.socket, "connect", blocked)
    monkeypatch.setattr(socket.socket, "connect_ex", blocked)


def test_help_and_version():
    help_result = runner.invoke(app, ["--help"])
    assert help_result.exit_code == 0
    assert all(command in help_result.stdout for command in ("init", "status", "--version"))
    version_result = runner.invoke(app, ["--version"])
    assert version_result.exit_code == 0
    assert f"ZeroScope {version('zeroscope')}" in version_result.stdout


def test_init_and_status(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    result = runner.invoke(app, ["init"])
    assert result.exit_code == 0, result.output
    assert "ZEROSCOPE" in result.stdout
    assert "Discover. Enumerate. Understand." in result.stdout
    for name in ("results", "evidence", "reports"):
        assert (tmp_path / name).is_dir()
    metadata = json.loads((tmp_path / ".zeroscope" / "workspace.json").read_text())
    assert metadata["format_version"] == 1
    status_result = runner.invoke(app, ["status"])
    assert status_result.exit_code == 0, status_result.output
    assert "Ready" in status_result.stdout
    assert "".join(str(tmp_path).split()) in "".join(status_result.stdout.split())


def test_init_does_not_overwrite_existing_workspace(tmp_path):
    assert runner.invoke(app, ["init", str(tmp_path)]).exit_code == 0
    marker = tmp_path / ".zeroscope" / "workspace.json"
    original = marker.read_bytes()
    result = runner.invoke(app, ["init", str(tmp_path)])
    assert result.exit_code != 0
    assert "already exists" in result.output
    assert marker.read_bytes() == original


def test_existing_data_is_preserved(tmp_path):
    results = tmp_path / "results"
    results.mkdir()
    item = results / "existing.txt"
    item.write_text("keep", encoding="utf-8")
    result = runner.invoke(app, ["init", str(tmp_path)])
    assert result.exit_code == 0, result.output
    assert item.read_text(encoding="utf-8") == "keep"


def test_status_missing_workspace_does_not_create_files(tmp_path):
    result = runner.invoke(app, ["status", str(tmp_path)])
    assert result.exit_code != 0
    assert "No workspace found" in result.output
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize(
    "data",
    [
        "not json",
        '{"format_version": 2, "created_at": "bad"}',
        '{"created_at": "2026-01-01T00:00:00Z"}',
    ],
)
def test_status_rejects_invalid_metadata(tmp_path, data):
    marker = tmp_path / ".zeroscope"
    marker.mkdir()
    (marker / "workspace.json").write_text(data, encoding="utf-8")
    result = runner.invoke(app, ["status", str(tmp_path)])
    assert result.exit_code != 0
    assert "Cannot read workspace" in result.output


def test_status_reports_missing_directory(tmp_path):
    assert runner.invoke(app, ["init", str(tmp_path)]).exit_code == 0
    (tmp_path / "evidence").rmdir()
    result = runner.invoke(app, ["status", str(tmp_path)])
    assert result.exit_code != 0
    assert "Missing: evidence" in result.output
    assert not (tmp_path / "evidence").exists()


def test_init_reports_directory_conflict(tmp_path):
    (tmp_path / "results").write_text("do not overwrite", encoding="utf-8")
    result = runner.invoke(app, ["init", str(tmp_path)])
    assert result.exit_code != 0
    assert "Cannot initialize workspace" in result.output
    assert (tmp_path / "results").read_text(encoding="utf-8") == "do not overwrite"


def test_workspace_path_with_rich_markup_is_displayed_literally(tmp_path):
    root = tmp_path / "[red]"
    init_result = runner.invoke(app, ["init", str(root)])
    assert init_result.exit_code == 0, init_result.output
    assert "[red]" in init_result.stdout
    status_result = runner.invoke(app, ["status", str(root)])
    assert status_result.exit_code == 0, status_result.output
    assert "[red]" in status_result.stdout
