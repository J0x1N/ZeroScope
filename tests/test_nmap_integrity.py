"""Version detection and UDP run only with the reviewed Nmap files; anything else refuses first.

The installation is the fictional one of conftest; processes are doubles.
"""

import hashlib
from pathlib import Path

import pytest
from conftest import FICTIONAL_DATA
from test_identification import SAME, detect, scan_xml
from test_integrated import TARGET, fake_tools

from zeroscope.core.workspace import init_workspace
from zeroscope.execution import nmap as nmap_execution
from zeroscope.execution import nmapdata
from zeroscope.reporting.audit import read_events

LOG = b"NSE: Loaded 0 scripts for scanning.\n"
REAL_LAYOUT = nmapdata.layout  # taken at import, before conftest replaces it for each test


@pytest.fixture
def root(tmp_path):
    return init_workspace(tmp_path / "work")


def install() -> Path:
    """The fictional installation the current test verifies against."""
    return nmapdata.layout("nmap")[0]


def run(root, monkeypatch, operation="service-detection", version=b"Nmap version 7.99\n"):
    """Request an identification and return what was executed and why it was refused."""

    def behaviour(process, arguments):
        if "--version" in arguments:
            return version, b""
        if "--script-help" in arguments:
            process.returncode = 1
            return b"", b"'version' did not match a category"
        return None

    calls = fake_tools(monkeypatch, scan_xml(SAME), behaviour=behaviour)
    ports = ((4000, 4000),) if operation == nmap_execution.SERVICE_DETECTION else None
    with pytest.raises(nmapdata.IntegrityError) as refused:
        nmap_execution.run_operation(root, operation, target=TARGET, authorized=True, ports=ports)
    return [args[1:] for args, _ in calls], str(refused.value)


def assert_refused(root, executed, message, operation="service-detection"):
    assert f"Nmap was not started for {operation}" in message
    assert not [args for args in executed if TARGET in args]
    (event,) = [e for e in read_events(root) if e.get("executed") is False]
    assert event["status"] == "failed" and event["operation"] == operation
    assert event["error"] == message and event["target"] == TARGET


@pytest.mark.parametrize("operation", ["service-detection", "udp-common"])
@pytest.mark.parametrize(
    "name, change, reason",
    [
        ("nmap", b"patched", "is not a reviewed Nmap build (SHA-256 "),
        ("nmap-service-probes", b"match x m|x|\n", "modified file nmap-service-probes"),
        ("nmap-services", b"x\t1/tcp\n", "modified file nmap-services"),
        ("nselib/stdnse.lua", b"os.execute()\n", "modified file nselib/stdnse.lua"),
        ("nmap-payloads", b"udp 53\n", "unexpected file nmap-payloads"),
        ("nselib/extra.lua", b"--\n", "unexpected file nselib/extra.lua"),
        ("nse_main.lua", None, "missing file nse_main.lua"),
    ],
)
def test_a_changed_installation_is_refused_before_nmap_runs(
    root, monkeypatch, operation, name, change, reason
):
    path = install() / name
    if change is None:
        path.unlink()
    else:
        with path.open("ab") as stream:
            stream.write(change)
    executed, message = run(root, monkeypatch, operation)
    assert reason in message
    assert executed == []  # not even the version query
    assert_refused(root, executed, message, operation)


def test_a_wrong_hash_is_named_in_full(root, monkeypatch):
    path = install() / "nmap-protocols"
    path.write_bytes(b"changed\n")
    _, message = run(root, monkeypatch)
    for content in (FICTIONAL_DATA["nmap-protocols"].encode(), b"changed\n"):
        assert hashlib.sha256(content).hexdigest() in message


@pytest.mark.parametrize("version", [b"Nmap version 7.80\n", b"something else\n"])
def test_another_version_is_refused(root, monkeypatch, version):
    executed, message = run(root, monkeypatch, version=version)
    assert "Nmap reports" in message
    assert [list(args) for args in executed] == [["--version"]]
    assert_refused(root, executed, message)


@pytest.mark.parametrize(
    "tamper, reason",
    [
        (lambda d: (d / "nmap-service-probes").write_bytes(b"Probe TCP NULL q||\n"), "modified"),
        (lambda d: (d / "scripts" / "script.db").write_bytes(b"Entry {}\n"), "modified"),
        (lambda d: (d / "nmap-services").unlink(), "missing file nmap-services"),
        (lambda d: (d / "nmap-os-db").write_bytes(b"x"), "unexpected file nmap-os-db"),
    ],
)
def test_a_changed_data_directory_is_refused_and_not_repaired(root, monkeypatch, tamper, reason):
    directory = nmapdata.prepare(root, "nmap").path
    tamper(directory)
    before = {p: p.read_bytes() for p in directory.rglob("*") if p.is_file()}
    executed, message = run(root, monkeypatch)
    assert reason in message and "is not what was prepared" in message
    assert not [args for args in executed if "--datadir" in args]
    assert {p: p.read_bytes() for p in directory.rglob("*") if p.is_file()} == before


def test_a_data_directory_leading_elsewhere_is_refused(root, monkeypatch, tmp_path):
    directory = nmapdata.prepare(root, "nmap").path
    elsewhere = tmp_path / "elsewhere"
    directory.rename(elsewhere)
    try:
        directory.symlink_to(elsewhere, target_is_directory=True)
    except OSError:
        pytest.skip("this account cannot create symbolic links")
    executed, message = run(root, monkeypatch)
    assert "Unexpected Nmap data directory" in message
    assert not [args for args in executed if "--datadir" in args]


def test_the_private_directory_is_complete_and_recorded(root, monkeypatch):
    monkeypatch.setenv("LUA_PATH", "/elsewhere/?.lua")
    monkeypatch.setenv("NMAPDIR", "/elsewhere")
    detect(root, monkeypatch, LOG)
    (event,) = [e for e in read_events(root) if e.get("operation") == "service-detection"]
    data, directory = event["nmap_data"], Path(event["nmap_data"]["datadir"])
    assert event["arguments"][event["arguments"].index("--datadir") + 1] == str(directory)
    written = {p.relative_to(directory).as_posix() for p in directory.rglob("*") if p.is_file()}
    assert written == {*FICTIONAL_DATA, "scripts/script.db"}
    assert event["version"] == "Nmap version 7.99" and data["reviewed_version"] == "7.99"
    assert event["nmap_programs"] == data["programs"] and set(data["programs"]) == {"nmap"}
    for name, sha in data["files"].items():
        assert hashlib.sha256((directory / name).read_bytes()).hexdigest() == sha
    assert data["library_files"] == 1 and len(data["library_sha256"]) == 64
    assert event["environment_removed"] == ["LUA_PATH", "NMAPDIR"]


@pytest.mark.parametrize(
    "report",
    [
        "",
        "Read data files from: /usr/share/nmap\n",
        "Read from /usr/share/nmap: nmap-services.\nRead from {}: nmap-service-probes.\n",
        "Read data files from: {}\nRead data files from: /usr/share/nmap\n",
    ],
)
def test_detection_that_read_another_directory_is_rejected(root, monkeypatch, report):
    with pytest.raises(nmap_execution.ExecutionError, match="only from ZeroScope's data"):
        detect(root, monkeypatch, LOG, report=report or "\n")


def test_the_environment_given_to_nmap(monkeypatch):
    for name in ("LUA_CPATH_5_4", "LUA_PATH", "OPENSSL_CONF", "NMAPDIR"):
        monkeypatch.setenv(name, "x")
    assert not set(nmap_execution.environment()) & {
        "LUA_CPATH_5_4", "LUA_PATH", "OPENSSL_CONF", "NMAPDIR"
    }  # fmt: skip


def test_only_the_directory_of_the_executable_is_considered(tmp_path, monkeypatch):
    for name in ("usr/bin/nmap", "usr/lib/nmap/nmap", "usr/share/nmap/nmap-service-probes"):
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"x")
    monkeypatch.setenv("NMAPDIR", str(tmp_path / "elsewhere"))
    data_root, programs = REAL_LAYOUT(str(tmp_path / "usr/bin/nmap"))
    assert data_root == (tmp_path / "usr/share/nmap").resolve()
    assert list(programs) == ["nmap", "../lib/nmap/nmap"]


def test_the_recorded_releases_are_complete():
    from zeroscope.execution.nmapreleases import RELEASES

    for release in RELEASES:
        assert next(iter(release.programs)) in ("nmap", "nmap.exe")
        assert {*nmapdata.DATA_FILES, "nselib/stdnse.lua"} <= set(release.data)
        hashes = [*release.programs.values(), *release.data.values()]
        assert all(len(sha) == 64 and int(sha, 16) >= 0 for sha in hashes)
