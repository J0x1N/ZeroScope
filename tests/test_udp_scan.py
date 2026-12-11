"""Offline checks for the disabled privileged UDP flow and retained helper functions.

External commands are simulated; no scan or privileged process is started.
"""

import struct
import subprocess
import types

import pytest
from test_exhaustive_scan import OPEN, SERVICES, invoke, lab, scanner, summary_event
from test_integrated import TARGET

from zeroscope.cli import discovery
from zeroscope.core.workspace import init_workspace
from zeroscope.execution import nmap as nmap_execution
from zeroscope.execution import nmapdata, privilege, runtime
from zeroscope.execution import ports as port_ranges
from zeroscope.execution.privilege import sudo_problem as real_sudo_problem
from zeroscope.overview.build import build
from zeroscope.storage.database import list_rows

STATES = {53: "open", 123: "closed", 161: "open|filtered", 500: "filtered", 520: "open|filtered"}
IDENTIFIED = {53: ("domain", "ISC BIND", "9.18.1"), 161: ("snmp", "net-snmp", "5.9")}
NEEDS_PASSWORD = (b"", b"sudo: a password is required\n")
NO_RAW_SOCKETS = b"You requested a scan type which requires root privileges.\nQUITTING!\n"


@pytest.fixture
def root(tmp_path):
    return init_workspace(tmp_path / "work")


@pytest.fixture
def user(monkeypatch):
    """An ordinary user without file capabilities, on a machine with a genuine sudo."""
    monkeypatch.setattr(privilege.os, "geteuid", lambda: 1000, raising=False)
    monkeypatch.setattr(privilege, "capability_problem", lambda binary: "test: no capabilities")
    monkeypatch.setattr(privilege, "sudo_problem", lambda path: None)
    monkeypatch.setattr(privilege, "interactive", lambda: False)
    monkeypatch.setattr(privilege, "RENEWAL_INTERVAL", 3600)


def spec_of(arguments) -> str:
    return arguments[arguments.index("-p") + 1] if "-p" in arguments else "1-1000"


def udp_xml(arguments, states=STATES, identified=IDENTIFIED) -> bytes:
    """What Nmap writes for these arguments: the scan, or the identification of some ports."""
    spec = spec_of(arguments)
    detecting = "-sV" in arguments
    asked = port_ranges.expand(port_ranges.parse_list(spec)) if "-p" in arguments else None
    listed = ""
    for number, state in states.items():
        if asked is not None and number not in asked:
            continue
        service = ""
        if detecting and number in identified and state != "closed":
            name, product, version = identified[number]
            service = (
                f'<service name="{name}" product="{product}" version="{version}" '
                'method="probed" conf="10"/>'
            )
        listed += f'<port protocol="udp" portid="{number}"><state state="{state}"/>{service}</port>'
    count = port_ranges.count(port_ranges.parse_list(spec))
    return (
        '<nmaprun scanner="nmap" start="1900000000">'
        f'<scaninfo type="udp" protocol="udp" numservices="{count}" services="{spec}"/>'
        f'<host><status state="up"/><address addr="{TARGET}" addrtype="ipv4"/>'
        f"<ports>{listed}</ports></host>"
        '<runstats><finished exit="success"/></runstats></nmaprun>'
    ).encode()


def udp_lab(
    monkeypatch,
    answer=None,
    *,
    listing=(0,),
    password=0,
    states=STATES,
    identified=IDENTIFIED,
):
    """TCP as in the other tests; UDP through ``sudo -n --``; sudo answers ``-l`` in turn."""
    scan = scanner(OPEN, SERVICES)
    codes = list(listing)

    def nmap_udp(process, arguments):
        if process.killed:
            return b"", b""
        if answer is not None:
            reply = answer(process, arguments)
            if reply is not None:
                return reply
        return udp_xml(arguments, states, identified), b""

    def behaviour(process, arguments):
        if process.tool == "sudo":
            if arguments[:3] == ["-n", "-l", "--"]:
                process.returncode = codes.pop(0) if len(codes) > 1 else codes[0]
                return b"", b""
            if arguments[:1] == ["-v"]:
                process.returncode = password
                return b"", b""
            if arguments in (["-n", "-v"], ["-k"]):
                return b"", b""
            assert arguments[:2] == ["-n", "--"] and "-sU" in arguments, arguments
            return nmap_udp(process, arguments[3:])
        if process.tool == "nmap" and "-sU" in arguments:
            return nmap_udp(process, arguments)
        return scan(process, arguments)

    return lab(monkeypatch, behaviour)


def sudo_calls(calls):
    return [args[1:] for args, _ in calls if args[0].endswith("sudo")]


def udp_runs(calls):
    return [args for args, _ in calls if "-sU" in args]


def step(root, name="nmap udp-common"):
    return next(item for item in summary_event(root)["steps"] if item["step"] == name)


def tcp_ports(root):
    return {row.number for row in build(root).ports if row.protocol == "tcp"}


def udp_imports(root, suffix="udp-common"):
    return [row for row in list_rows(root, "imports") if row[5].endswith(suffix)]


# --- Privileges: which mode, and nothing run to find out ----------------------------------------


def test_the_real_sudo_of_this_machine_passes_the_trust_check_if_there_is_one():
    import shutil

    path = shutil.which("sudo")
    if path is None:
        pytest.skip("no sudo here")
    assert real_sudo_problem(path) is None


def capability_blob(permitted, *, effective=True, revision=0x02000000):
    return struct.pack("<IIIII", revision | (1 if effective else 0), permitted, 0, 0, 0)


def test_file_capabilities_are_read_from_the_file_system(monkeypatch):
    blob = capability_blob(1 << privilege.CAP_NET_RAW)
    monkeypatch.setattr(privilege.os, "getxattr", lambda path, name: blob, raising=False)
    assert privilege.file_capabilities("/usr/bin/nmap") == 1 << privilege.CAP_NET_RAW
    only_permitted = capability_blob(1 << privilege.CAP_NET_RAW, effective=False)
    monkeypatch.setattr(privilege.os, "getxattr", lambda p, n: only_permitted, raising=False)
    assert privilege.file_capabilities("/usr/bin/nmap") is None  # Nmap raises none itself

    def absent(path, name):
        raise OSError("no such attribute")

    monkeypatch.setattr(privilege.os, "getxattr", absent, raising=False)
    assert privilege.file_capabilities("/usr/bin/nmap") is None


def test_capabilities_are_trusted_only_where_they_can_apply(monkeypatch):
    raw = 1 << privilege.CAP_NET_RAW
    monkeypatch.setattr(privilege.sys, "platform", "linux")
    monkeypatch.setattr(privilege.os, "getxattr", lambda p, n: b"", raising=False)
    monkeypatch.setattr(privilege, "file_capabilities", lambda path: raw)
    flags = {"f_flag": 0}
    monkeypatch.setattr(privilege.os, "statvfs", lambda path: types.SimpleNamespace(**flags))
    status = {"NoNewPrivs": "0", "CapBnd": "000001ffffffffff"}
    monkeypatch.setattr(privilege, "_process_status", lambda name: status.get(name))
    assert privilege.capability_problem("/usr/bin/nmap") is None
    status["CapBnd"] = "0000000000000000"
    assert "bounding set" in privilege.capability_problem("/usr/bin/nmap")
    status.update(CapBnd="000001ffffffffff", NoNewPrivs="1")
    assert "no_new_privs" in privilege.capability_problem("/usr/bin/nmap")
    status["NoNewPrivs"] = "0"
    flags["f_flag"] = privilege.os.ST_NOSUID
    assert "nosuid" in privilege.capability_problem("/usr/bin/nmap")
    monkeypatch.setattr(privilege, "file_capabilities", lambda path: None)
    assert "no effective CAP_NET_RAW" in privilege.capability_problem("/usr/bin/nmap")
    monkeypatch.setattr(privilege.sys, "platform", "darwin")
    assert "Linux only" in privilege.capability_problem("/usr/bin/nmap")


def test_credentials_that_were_already_valid_are_left_alone(root, monkeypatch, user):
    calls = udp_lab(monkeypatch)  # sudo -l answers 0: the operator ran sudo -v or has NOPASSWD
    assert invoke("scan", TARGET, "-w", str(root)).exit_code == 0
    assert ["-k"] not in sudo_calls(calls) and not any(a[:1] == ["-v"] for a in sudo_calls(calls))


@pytest.mark.parametrize(
    "arguments, message",
    [
        (["--no-udp", "--no-sudo"], "--no-sudo applies to the UDP scan"),
        (["--no-udp", "--udp-ports", "53"], "--udp-ports applies to the UDP scan"),
        (["--udp", "--udp-ports", "0"], "--udp-ports takes"),
        (["--udp", "--udp-ports", "53,x"], "--udp-ports takes"),
    ],
)
def test_udp_options_are_checked_before_anything(tmp_path, user, arguments, message):
    result = invoke("scan", TARGET, *arguments, "--dry-run", "-w", str(tmp_path / "w"))
    assert result.exit_code != 0 and message in " ".join(result.output.split())
    assert not (tmp_path / "w").exists()


# --- No privileges: UDP is skipped with the reason, TCP is kept ---------------------------------


def test_the_udp_command_exits_nonzero_when_it_could_not_scan(root, monkeypatch, user):
    udp_lab(monkeypatch, listing=(1,))
    result = invoke("udp", TARGET, "-w", str(root))
    assert result.exit_code == 1
    assert step(root)["status"] == "skipped"


# --- Integrity before execution -----------------------------------------------------------------


def test_restrict_reports_what_it_checked(root):
    data = nmapdata.prepare(root, "nmap")
    checked = nmapdata.restrict(data, inspect_user_dir=False)
    assert set(checked["required_files"]) == set(nmapdata.REQUIRED)
    assert checked["search_stops_at_datadir"] and checked["nmapdir_in_environment"] is False
    assert "not inspected" in checked["user_data_dir"]
    assert nmapdata.restrict(data, inspect_user_dir=True)["user_data_dir"].startswith("checked")


# --- Errors, time and cancellation --------------------------------------------------------------


def test_an_elevated_process_is_asked_to_stop_before_it_is_killed():
    class Child:
        returncode = None

        def __init__(self):
            self.signals = []

        def terminate(self):
            self.signals.append("TERM")
            self.returncode = -15

        def kill(self):
            self.signals.append("KILL")

        def communicate(self, timeout=None):
            return b"out", b"err"

    child = Child()
    assert runtime._stop(child, grace=5) == (b"out", b"err")
    assert child.signals == ["TERM"]
    plain = Child()
    runtime._stop(plain)
    assert plain.signals == ["KILL"]


def test_stopping_sudo_tolerates_a_signal_it_may_not_send():
    class Refusing:
        returncode = None

        def __init__(self):
            self.signals = []

        def terminate(self):
            self.signals.append("TERM")
            raise PermissionError("not permitted")

        def kill(self):
            self.signals.append("KILL")
            raise PermissionError("not permitted")

        def communicate(self, timeout=None):
            raise subprocess.TimeoutExpired("sudo", timeout, b"so far", b"")

    child = Refusing()
    assert runtime._stop(child, grace=5) == (b"so far", b"")
    assert child.signals == ["TERM", "KILL"]


def test_sudo_failures_are_told_apart_from_nmap_failures():
    result = nmap_execution.Result
    assert nmap_execution.sudo_refused(result(b"", NEEDS_PASSWORD[1], 1, "failed", "e", ()))
    refused = result(b"", NO_RAW_SOCKETS, 1, "failed", "e", ())
    assert not nmap_execution.sudo_refused(refused) and nmap_execution.needs_privileges(refused)
    assert not nmap_execution.needs_privileges(result(b"", b"", 0, "completed", "e", ()))


# --- Which ports are identified -----------------------------------------------------------------


def test_only_the_ports_that_answered_or_stayed_silent_are_identified():
    found = {53: "open", 161: "open|filtered", 9100: "open|filtered", 44818: "open"}
    asked, left = discovery.udp_candidates(found)
    assert asked == [53, 161] and left == [9100, 44818]  # printing and industrial ports


def test_a_long_list_is_cut_by_what_is_confirmed_then_by_the_usual_udp_services():
    found = {number: "open|filtered" for number in range(2000, 2300)}
    found.update({123: "open|filtered", 40000: "open"})
    asked, left = discovery.udp_candidates(found)
    assert len(asked) == nmap_execution.MAX_UDP_PROBED_PORTS and len(left) == 202
    assert 40000 in asked and 123 in asked and 2000 in asked and 2299 not in asked


# Privileged UDP execution is disabled. Imports of previously captured UDP evidence are covered
# independently in test_imported_udp.py; these cases verify the execution boundary itself.
@pytest.mark.parametrize("options", [[], ["--no-udp"]])
def test_tcp_scan_does_not_invoke_udp_or_sudo_by_default(root, monkeypatch, user, options):
    calls = udp_lab(monkeypatch)
    result = invoke("scan", TARGET, *options, "-w", str(root))
    assert result.exit_code == 0, (result.output, result.exception)
    assert not udp_runs(calls)
    assert not sudo_calls(calls)
    assert tcp_ports(root) == set(OPEN)
    assert not udp_imports(root)


@pytest.mark.parametrize("options", [["--udp"], ["--udp", "--udp-ports", "53,161"]])
def test_requested_udp_is_skipped_without_sudo_and_tcp_evidence_survives(
    root, monkeypatch, user, options
):
    calls = udp_lab(monkeypatch)
    result = invoke("scan", TARGET, *options, "-w", str(root))
    assert result.exit_code == 0, (result.output, result.exception)
    assert not udp_runs(calls)
    assert not sudo_calls(calls)
    assert not udp_imports(root)
    assert tcp_ports(root) == set(OPEN)
    event = summary_event(root)
    assert event["udp"]["status"] == "skipped"
    assert event["udp"]["import"] is None
    assert "disabled" in step(root)["detail"]


@pytest.mark.parametrize("options", [[], ["--ports", "53,161"], ["--no-sudo"]])
def test_explicit_udp_command_fails_without_executing_tools(root, monkeypatch, user, options):
    calls = udp_lab(monkeypatch)
    result = invoke("udp", TARGET, *options, "-w", str(root))
    assert result.exit_code != 0
    assert not udp_runs(calls)
    assert not sudo_calls(calls)
    assert not udp_imports(root)
    assert step(root)["status"] == "skipped"
    assert "disabled" in step(root)["detail"]


@pytest.mark.parametrize("interactive", [True, False])
@pytest.mark.parametrize("allow_sudo", [True, False])
def test_privilege_resolution_never_starts_sudo(monkeypatch, user, interactive, allow_sudo):
    calls = lab(monkeypatch, lambda process, arguments: pytest.fail("no process may run"))
    monkeypatch.setattr(privilege, "interactive", lambda: interactive)
    elevation = privilege.resolve("/usr/bin/nmap", allow_sudo=allow_sudo)
    assert elevation.mode == privilege.NONE
    assert not elevation.usable and elevation.prefix == ()
    assert "disabled" in elevation.note
    assert not calls
