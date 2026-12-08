"""The lab scripts themselves: they have failed on a real Kali before."""

import errno
import importlib.util
import os
import re
import shutil
import socket
import subprocess
import sys
from pathlib import Path

import pytest
from conftest import REAL_POPEN

LAB = Path(__file__).parent.parent / "scripts" / "lab"
EPHEMERAL = range(32768, 61000)  # Linux's default source ports for outgoing connections


def services():
    spec = importlib.util.spec_from_file_location("lab_services", LAB / "services.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_no_lab_port_can_be_taken_by_an_outgoing_connection():
    module = services()
    ports = {
        value
        for name, value in vars(module).items()
        if name.endswith("_PORT") and isinstance(value, int)
    }
    assert len(ports) >= 15
    assert not sorted(port for port in ports if port in EPHEMERAL)


def test_a_busy_port_is_reported_and_nothing_is_stopped(monkeypatch):
    module = services()
    monkeypatch.setattr(module, "BIND_WAIT", 0)

    def busy(address, handler):
        raise OSError(errno.EADDRINUSE, "Address already in use")

    with pytest.raises(SystemExit) as stopped:
        module.listen(busy, 29001, None)
    assert "29001" in str(stopped.value) and "Nothing was stopped" in str(stopped.value)


def test_a_port_that_is_being_released_is_waited_for(monkeypatch):
    module = services()
    monkeypatch.setattr(module.time, "sleep", lambda seconds: None)
    attempts = []

    def releasing(address, handler):
        attempts.append(address)
        if len(attempts) < 3:
            raise OSError(errno.EADDRINUSE, "Address already in use")
        return "listening"

    assert module.listen(releasing, 29001, None) == "listening" and len(attempts) == 3


def test_the_runner_only_signals_processes_it_started():
    script = (LAB / "run-lab-test.sh").read_text(encoding="utf-8")
    assert not re.search(r"\b(pkill|killall|fuser)\b[^\n]*(-k|-9)", script)
    signals = [line.strip() for line in script.splitlines() if re.match(r"\s*kill\b", line)]
    assert signals
    assert all(re.search(r'"\$(pid|started)"', line) for line in signals), signals


def find_python(tmp_path, shebang):
    """Run the runner's find_python against a launcher that starts with ``shebang``."""
    script = (LAB / "run-lab-test.sh").read_text(encoding="utf-8")
    function = re.search(r"^find_python\(\) \{.*?^\}$", script, re.MULTILINE | re.DOTALL)
    launcher = tmp_path / "zeroscope"
    launcher.write_text(f"{shebang}\nimport sys\n", encoding="utf-8")
    launcher.chmod(0o755)
    command = function[0] + "\nfind_python && printf '%s\\n' \"${PYTHON[@]}\""
    # Bypass the process guard only for this exact local Bash invocation; the global
    # subprocess and socket guards remain installed throughout the test.
    with REAL_POPEN(
        [shutil.which("bash"), "-c", command],
        env={"PATH": f"{tmp_path}{os.pathsep}{os.environ['PATH']}"},
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    ) as process:
        try:
            stdout, stderr = process.communicate(timeout=60)
        except subprocess.TimeoutExpired:
            process.kill()
            process.communicate()
            raise
        return subprocess.CompletedProcess(process.args, process.returncode, stdout, stderr)


def test_process_and_network_guards_remain_installed():
    with pytest.raises(AssertionError, match="network operation"):
        subprocess.run(["unexpected-process"], check=False)
    with pytest.raises(AssertionError, match="network operation"):
        socket.create_connection(("192.0.2.1", 80))


@pytest.mark.skipif(os.name == "nt", reason="the runner is a Kali shell script")
@pytest.mark.parametrize("arguments", ["", " -E", " -sP"])
def test_python_and_its_arguments_are_separate_words(tmp_path, arguments):
    result = find_python(tmp_path, f"#!{sys.executable}{arguments}")
    assert result.returncode == 0, result.stderr
    assert result.stdout.splitlines() == [sys.executable, *arguments.split()]
