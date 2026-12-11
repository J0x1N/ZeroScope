"""Privileged code must fail before any external process or workspace access."""

import os
import stat
from types import SimpleNamespace

import pytest

from zeroscope.execution import nmap, privilege, runtime


def test_resolve_refuses_privileges_without_inspecting_machine(monkeypatch):
    def unexpected(*args, **kwargs):
        raise AssertionError("Privileged path must not inspect or launch tools")

    monkeypatch.setattr(privilege, "capability_problem", unexpected)
    monkeypatch.setattr(privilege.runtime, "locate", unexpected)
    elevation = privilege.resolve("/usr/bin/nmap")
    assert elevation.mode == privilege.NONE
    assert not elevation.usable


@pytest.mark.parametrize("mode", [privilege.SUDO, privilege.ROOT, privilege.CAPABILITIES])
def test_authorization_and_renewal_are_blocked(mode):
    elevation = privilege.Elevation(mode, sudo="/usr/bin/sudo")
    with pytest.raises(privilege.PrivilegeError, match="disabled"):
        elevation.authorize("/usr/bin/nmap", can_ask=True)
    with pytest.raises(privilege.PrivilegeError, match="disabled"):
        elevation.hold()
    elevation.release()


@pytest.mark.parametrize("operation", list(nmap.ELEVATED))
def test_privileged_nmap_operation_fails_before_access(tmp_path, operation):
    with pytest.raises(nmap.ExecutionError, match="disabled"):
        nmap.run_operation(tmp_path / "absent", operation, target="192.0.2.10", authorized=True)
    with pytest.raises(nmap.ExecutionError, match="disabled"):
        nmap.run_operation(
            tmp_path / "absent",
            operation,
            target="192.0.2.10",
            authorized=True,
            elevation=privilege.Elevation(privilege.SUDO, sudo="/usr/bin/sudo"),
        )


@pytest.mark.skipif(runtime.os.name != "posix", reason="POSIX identity and file modes")
def test_external_tools_refuse_root_and_setuid(tmp_path, monkeypatch):
    executable = tmp_path / "tool"
    executable.write_text("example", encoding="utf-8")
    monkeypatch.setattr(runtime.os, "geteuid", lambda: 0)
    with pytest.raises(runtime.ExecutionError, match="as root"):
        runtime.vet(str(executable), "tool")
    monkeypatch.setattr(runtime.os, "geteuid", lambda: 1000)
    actual_stat = os.stat

    def setuid_stat(path, *args, **kwargs):
        if str(path) == str(executable):
            return SimpleNamespace(st_mode=stat.S_IFREG | stat.S_ISUID | 0o755)
        return actual_stat(path, *args, **kwargs)

    with monkeypatch.context() as context:
        context.setattr(runtime.os, "stat", setuid_stat)
        with pytest.raises(runtime.ExecutionError, match="setuid"):
            runtime.vet(str(executable), "tool")


@pytest.mark.skipif(runtime.os.name != "posix", reason="POSIX file capabilities")
def test_external_tools_refuse_file_capabilities(tmp_path, monkeypatch):
    executable = tmp_path / "tool"
    executable.write_text("example", encoding="utf-8")
    monkeypatch.setattr(runtime.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(runtime.sys, "platform", "linux")
    monkeypatch.setattr(runtime.os, "getxattr", lambda *args: b"capability", raising=False)
    with pytest.raises(runtime.ExecutionError, match="file capabilities"):
        runtime.vet(str(executable), "tool")
