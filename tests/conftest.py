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
    """No test depends on a wordlist installed here, writes outside tmp or waits for a pause."""
    from zeroscope.execution import health, lock

    locks = tmp_path_factory.mktemp("locks")
    monkeypatch.setenv("ZEROSCOPE_WORDLIST", "none")
    monkeypatch.setattr(lock, "lock_directory", lambda: locks)
    monkeypatch.setattr(health, "COOLDOWN", 0)
