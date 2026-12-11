import hashlib
import os
import socket
import subprocess
import tempfile
from pathlib import Path

import pytest

# The unpatched process creator, for the few tests that run a real child process.
REAL_POPEN = subprocess.Popen


def fake_binary(tool: str) -> str:
    """An absolute path that does not exist, as ``shutil.which`` would return for a tool."""
    name = tool + (".exe" if os.name == "nt" else "")
    return str(Path(tempfile.gettempdir()) / "zeroscope-fake-bin" / name)


# Stands in for the installed nmap-service-probes: one reviewed probe and two that are not.
FICTIONAL_PROBES = (
    "Exclude T:9100-9107\n"
    "Probe TCP NULL q||\n"
    "match ssh m|^SSH-| p/fictional/\n"
    "Probe TCP DistCCD q|compile|\n"
    "ports 3632\n"
    "Probe UDP SNMPv1public q|public|\n"
    "ports 161\n"
)


# Stands in for an installed Nmap; the versions are the ones the process doubles report.
FICTIONAL_VERSIONS = ("7.95", "7.99", "7.991")
FICTIONAL_DATA = {
    "nmap-service-probes": FICTIONAL_PROBES,
    "nmap-services": "ssh\t22/tcp\t0.5\n",
    "nmap-protocols": "tcp\t6\n",
    "nmap-rpc": "portmapper\t100000\tportmap\n",
    "nmap-mac-prefixes": "000000 Fictional\n",
    "nmap-os-db": "# fictional\n",
    "nmap.xsl": "<!-- fictional -->\n",
    "nse_main.lua": "-- fictional NSE bootstrap\n",
    "nselib/stdnse.lua": "-- fictional library\n",
}


@pytest.fixture
def real_processes(monkeypatch):
    monkeypatch.setattr(subprocess, "Popen", REAL_POPEN)


@pytest.fixture(autouse=True)
def forbid_network(monkeypatch):
    def blocked(*args, **kwargs):
        raise AssertionError("ZeroScope attempted a network operation")

    monkeypatch.setattr(socket, "create_connection", blocked)
    monkeypatch.setattr(socket, "getaddrinfo", blocked)
    monkeypatch.setattr(socket.socket, "connect", blocked)
    monkeypatch.setattr(socket.socket, "connect_ex", blocked)
    monkeypatch.setattr(subprocess, "Popen", blocked)


@pytest.fixture(autouse=True)
def isolate_from_this_machine(monkeypatch, tmp_path_factory):
    """No test depends on files installed here, writes outside tmp or waits for a pause."""
    from zeroscope.cli import enumeration
    from zeroscope.execution import health, lock, nmapdata

    install = tmp_path_factory.mktemp("nmap")
    (install / "nselib").mkdir()
    for name, content in {"nmap": "fictional program\n", **FICTIONAL_DATA}.items():
        (install / name).write_bytes(content.encode("latin-1"))
    sha = {
        name: hashlib.sha256((install / name).read_bytes()).hexdigest()
        for name in ("nmap", *FICTIONAL_DATA)
    }
    releases = tuple(
        nmapdata.Release(
            f"fictional Nmap {version}",
            version,
            {"nmap": sha["nmap"]},
            {name: sha[name] for name in FICTIONAL_DATA},
        )
        for version in FICTIONAL_VERSIONS
    )
    monkeypatch.setattr(nmapdata, "RELEASES", releases)
    monkeypatch.setattr(nmapdata, "layout", lambda binary: (install, {"nmap": install / "nmap"}))
    locks = tmp_path_factory.mktemp("locks")
    monkeypatch.setenv("ZEROSCOPE_WORDLIST", "none")
    monkeypatch.delenv("ZEROSCOPE_OBSIDIAN_VAULT", raising=False)
    monkeypatch.setattr(lock, "lock_directory", lambda: locks)
    monkeypatch.setattr(health, "COOLDOWN", 0)
    # Neither this machine's ~/.nmap nor its sudo and capabilities take part in any test.
    monkeypatch.setattr(nmapdata, "_user_data_dir", lambda: None)
    monkeypatch.setattr(enumeration, "UDP_BY_DEFAULT", False)


@pytest.fixture(autouse=True)
def detection_output(monkeypatch):
    """Process doubles do not write files: their standard output stands for the XML file."""
    from zeroscope.execution import nmap

    original = nmap._detection_output

    def collect(path, interactive):
        if path.exists() and path.stat().st_size:
            return original(path, interactive)
        path.unlink(missing_ok=True)
        (data,) = (path.parents[1] / ".zeroscope" / "nmap-data").iterdir()
        log = f"NSE: Loaded 0 scripts for scanning.\nRead data files from: {data}\n"
        return interactive, log.encode()

    monkeypatch.setattr(nmap, "_detection_output", collect)
    return original
