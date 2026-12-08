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
    from zeroscope.execution import health, lock, nmapdata

    probes = tmp_path_factory.mktemp("nmap") / "nmap-service-probes"
    probes.write_text(FICTIONAL_PROBES, encoding="latin-1")
    monkeypatch.setattr(nmapdata, "locate", lambda binary=None: probes)
    locks = tmp_path_factory.mktemp("locks")
    monkeypatch.setenv("ZEROSCOPE_WORDLIST", "none")
    monkeypatch.setattr(lock, "lock_directory", lambda: locks)
    monkeypatch.setattr(health, "COOLDOWN", 0)


@pytest.fixture(autouse=True)
def detection_output(monkeypatch):
    """Process doubles do not write files: their standard output stands for the XML file."""
    from zeroscope.execution import nmap

    original = nmap._detection_output

    def collect(path, interactive):
        if path.exists():
            return original(path, interactive)
        return interactive, b"NSE: Loaded 0 scripts for scanning.\n"

    monkeypatch.setattr(nmap, "_detection_output", collect)
    return original
