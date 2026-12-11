"""Nmap UDP in ``scan`` and ``udp``: privileges, integrity, capture, time and the final report.

sudo and Nmap are process doubles: nothing is sent and no real sudo is run. Real Nmap on loopback
is exercised by scripts/lab/udp_loopback.sh.
"""

import struct
import subprocess
import threading
import time
import types

import pytest
from test_exhaustive_scan import OPEN, SERVICES, invoke, lab, scanner, summary_event
from test_integrated import TARGET

from zeroscope.cli import discovery, enumeration
from zeroscope.core.workspace import init_workspace
from zeroscope.execution import nmap as nmap_execution
from zeroscope.execution import nmapdata, privilege, runtime
from zeroscope.execution import ports as port_ranges
from zeroscope.execution.privilege import sudo_problem as real_sudo_problem
from zeroscope.overview.build import build
from zeroscope.reporting.audit import read_events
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
    monkeypatch.setattr(enumeration, "UDP_BY_DEFAULT", True)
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


def index_of(calls, test):
    return next(i for i, (args, _) in enumerate(calls) if test(args))


def first_tcp(calls):
    return index_of(calls, lambda args: "-sT" in args)


def step(root, name="nmap udp-common"):
    return next(item for item in summary_event(root)["steps"] if item["step"] == name)


def tcp_ports(root):
    return {row.number for row in build(root).ports if row.protocol == "tcp"}


def udp_imports(root, suffix="udp-common"):
    return [row for row in list_rows(root, "imports") if row[5].endswith(suffix)]


# --- Privileges: which mode, and nothing run to find out ----------------------------------------


def test_privileges_are_resolved_without_running_anything(monkeypatch, user):
    calls = lab(monkeypatch, lambda process, arguments: pytest.fail("nothing may run"))
    elevation = privilege.resolve("/usr/bin/nmap")
    assert elevation.mode == privilege.SUDO and elevation.prefix[1:] == ("-n", "--")
    assert elevation.arguments == () and elevation.usable
    for refused in (
        privilege.resolve("/usr/bin/nmap", allow_sudo=False),  # --no-sudo
        privilege.resolve(None, allow_sudo=False),
    ):
        assert refused.mode == privilege.NONE and not refused.usable and refused.prefix == ()
    monkeypatch.setattr(privilege, "capability_problem", lambda binary: None)
    caps = privilege.resolve("/usr/bin/nmap")
    assert caps.mode == privilege.CAPABILITIES and caps.arguments == ("--privileged",)
    assert caps.prefix == ()
    monkeypatch.setattr(privilege.os, "geteuid", lambda: 0)
    assert privilege.resolve("/usr/bin/nmap").mode == privilege.ROOT
    assert calls == []


def test_a_missing_sudo_means_no_privileges_not_an_error(monkeypatch, user):
    monkeypatch.setattr("shutil.which", lambda tool: None)
    missing = privilege.resolve("/usr/bin/nmap")
    assert missing.mode == privilege.NONE and "sudo" in missing.note


def test_a_sudo_that_root_did_not_install_never_receives_the_password(monkeypatch, user, tmp_path):
    fake = tmp_path / "sudo"
    fake.write_text("#!/bin/sh\n")
    fake.chmod(0o4755)  # setuid, but owned by the user who could have put it anywhere
    assert "root-owned setuid" in real_sudo_problem(str(fake))
    assert "cannot inspect" in real_sudo_problem(str(tmp_path / "absent"))
    monkeypatch.setattr(privilege, "sudo_problem", real_sudo_problem)
    monkeypatch.setattr("shutil.which", lambda tool: str(fake))
    elevation = privilege.resolve("/usr/bin/nmap")
    assert elevation.mode == privilege.NONE and "root-owned setuid" in elevation.note


def test_the_real_sudo_of_this_machine_passes_the_trust_check_if_there_is_one():
    import shutil

    path = shutil.which("sudo")
    if path is None:
        pytest.skip("no sudo here")
    assert real_sudo_problem(path) is None


def test_windows_is_never_elevated(monkeypatch, tmp_path):
    (tmp_path / "System32" / "Npcap").mkdir(parents=True)
    windows = types.SimpleNamespace(name="nt", environ={"SystemRoot": str(tmp_path)})
    monkeypatch.setattr(privilege, "os", windows)
    elevation = privilege.resolve("C:/Nmap/nmap.exe")
    assert elevation.mode == privilege.WINDOWS and elevation.prefix == () and elevation.usable
    assert "Npcap found" in elevation.note and not privilege.interactive()
    windows.environ["SystemRoot"] = str(tmp_path / "elsewhere")
    assert "Npcap not found" in privilege.resolve("C:/Nmap/nmap.exe").note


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


# --- The default scan ---------------------------------------------------------------------------


def test_scan_includes_udp_by_default_and_runs_only_nmap_through_sudo(root, monkeypatch, user):
    calls = udp_lab(monkeypatch)
    result = invoke("scan", TARGET, "-w", str(root))
    assert result.exit_code == 0, (result.output, result.exception)
    first, second = udp_runs(calls)
    # Phase 1: the 1,000 most common UDP ports, no version detection, no script.
    assert first[0].endswith("sudo") and first[1:3] == ["-n", "--"] and first[3].endswith("nmap")
    assert "-sU" in first and first[first.index("--top-ports") + 1] == "1000"
    for forbidden in ("-sV", "-sC", "--script", "-A", "-O", "-sT"):
        assert forbidden not in first
    assert "--datadir" in first and "-v" in first and "-Pn" in first and "-n" in first[4:]
    assert first[first.index("--host-timeout") + 1] == "3540s"
    assert first[first.index("--max-rate") + 1] == "100"
    # Phase 2: version detection, only on the ports that answered or stayed silent.
    assert second[0].endswith("sudo") and "-sU" in second and "-sV" in second
    assert second[second.index("-p") + 1] == "53,161,520"
    assert "--script" not in second and "-sC" not in second
    # Nothing else is elevated: no TCP scan, curl or probe goes through sudo.
    through_sudo = [a for a, _ in calls if a[0].endswith("sudo") and a[1:3] == ["-n", "--"]]
    assert through_sudo == udp_runs(calls)
    coverage = summary_event(root)["udp"]
    assert coverage["status"] == "completed" and coverage["privileges"] == "sudo"
    assert coverage["ports"] == "top-ports 1000" and coverage["open"] == [53]
    assert coverage["open_filtered"] == [161, 520]
    assert coverage["states"] == {"open": 1, "open|filtered": 2, "filtered": 1, "closed": 1}
    detection = coverage["detection"]
    assert detection["status"] == "completed" and detection["ports"] == "53,161,520"
    assert detection["identified"] == {"53": "domain ISC BIND 9.18.1", "161": "snmp net-snmp 5.9"}
    assert step(root)["status"] == "completed"
    assert step(root, "nmap udp-service-detection")["status"] == "completed"
    assert step(root, "nmap tcp-full")["status"] == "completed"


def test_the_udp_stage_runs_before_any_tcp_traffic(root, monkeypatch, user):
    calls = udp_lab(monkeypatch)
    assert invoke("scan", TARGET, "-w", str(root)).exit_code == 0
    assert index_of(calls, lambda a: "-sU" in a and "-sV" in a) < first_tcp(calls)
    assert index_of(calls, lambda a: "-sU" in a) < index_of(calls, lambda a: "-sV" in a)


def test_both_phases_are_imported_with_their_states_products_and_evidence(root, monkeypatch, user):
    udp_lab(monkeypatch)
    assert invoke("scan", TARGET, "-w", str(root)).exit_code == 0
    assert [r[5] for r in udp_imports(root)] == ["zeroscope:port-label:udp-common"]
    # TCP -sV and UDP -sV are both recorded as service detection.
    assert len(udp_imports(root, "service-detection")) == 2
    udp = {row.number: row for row in build(root).ports if row.protocol == "udp"}
    assert {number: row.state for number, row in udp.items()} == STATES
    assert udp[53].confirmed and udp[53].product == "ISC BIND" and udp[53].version == "9.18.1"
    # Silence is not an open port: a service that only "might" be there is never confirmed.
    assert not udp[520].confirmed and udp[520].state == "open|filtered"
    assert tcp_ports(root) == set(OPEN)
    # The evidence of each Nmap run: the XML, the log and the standard streams, with hashes.
    done = [
        e
        for e in read_events(root)
        if e.get("operation", "").startswith("udp-") and e.get("generated_files")
    ]
    assert len(done) == 2
    for event in done:
        assert {item["type"] for item in event["generated_files"]} == {"stdout", "stderr", "log"}
        assert all(len(item["sha256"]) == 64 for item in event["generated_files"])
        assert event["import_status"] == "imported" and event["import_sha256"]
    assert not list((root / "evidence").glob("nmap-*-result.xml"))  # kept once, as evidence


def test_the_report_tells_tcp_and_udp_apart_and_says_what_was_examined(root, monkeypatch, user):
    udp_lab(monkeypatch)
    assert invoke("scan", TARGET, "-w", str(root)).exit_code == 0
    report = (root / "reports" / f"run-{TARGET}-(1).md").read_text(encoding="utf-8")
    assert "| 53 | udp | abierto | domain | ISC BIND | 9\\.18\\.1 |" in report
    assert "| 161 | udp | open\\|filtered | snmp? \\(provisional\\) |" in report  # never "abierto"
    assert "| 2222 | tcp |" in report and "net\\-snmp" in report
    assert "| udp | 53,161,520 | 3 |" in report  # what the identification run examined
    data = build(root)
    # The TCP statistics are about TCP only, whatever UDP found.
    assert data.stats.open == len(OPEN) and data.stats.scanned == 65535
    assert "UDP not scanned" not in data.gaps.not_requested
    assert "UDP requested but not scanned" not in data.gaps.unfinished


def test_credentials_exist_only_for_the_udp_stage(root, monkeypatch, user):
    monkeypatch.setattr(privilege, "interactive", lambda: True)
    monkeypatch.setattr(privilege, "RENEWAL_INTERVAL", 0.01)
    holder = {}

    def slow(process, arguments):
        if "-sV" not in arguments:  # the first process outlives sudo's cache: it is renewed
            for _ in range(300):
                if any(args[1:] == ["-n", "-v"] for args, _ in list(holder["calls"])):
                    break
                time.sleep(0.01)
        return None

    holder["calls"] = calls = udp_lab(monkeypatch, slow, listing=(1, 0))
    assert invoke("scan", TARGET, "-w", str(root)).exit_code == 0
    named = [(i, args[1:]) for i, (args, _) in enumerate(calls) if args[0].endswith("sudo")]
    asked = [(i, args) for i, args in named if args[0] == "-v"]
    renewed = [i for i, args in named if args == ["-n", "-v"]]
    dropped = [i for i, args in named if args == ["-k"]]
    assert len(asked) == 1 and renewed and len(dropped) == 1
    # Asked once, before the first packet; renewed only while the first process runs; dropped as
    # soon as the last elevated process has started, long before the TCP scan.
    assert asked[0][0] < index_of(calls, lambda a: "-sU" in a)
    assert max(renewed) < dropped[0]
    assert index_of(calls, lambda a: "-sV" in a and "-sU" in a) < dropped[0] < first_tcp(calls)
    before = len(calls)
    time.sleep(0.05)
    assert len(calls) == before  # nothing renews in the background any more
    assert "ZeroScope" in asked[0][1][2] and "UDP scan only" in asked[0][1][2]


def test_credentials_that_were_already_valid_are_left_alone(root, monkeypatch, user):
    calls = udp_lab(monkeypatch)  # sudo -l answers 0: the operator ran sudo -v or has NOPASSWD
    assert invoke("scan", TARGET, "-w", str(root)).exit_code == 0
    assert ["-k"] not in sudo_calls(calls) and not any(a[:1] == ["-v"] for a in sudo_calls(calls))


def test_without_service_detection_nothing_is_renewed_and_credentials_go_at_once(
    root, monkeypatch, user
):
    monkeypatch.setattr(privilege, "interactive", lambda: True)
    calls = udp_lab(monkeypatch, listing=(1, 0))
    assert invoke("scan", TARGET, "--no-service-detection", "-w", str(root)).exit_code == 0
    assert len(udp_runs(calls)) == 1 and ["-n", "-v"] not in sudo_calls(calls)
    drop = index_of(calls, lambda a: a[1:2] == ["-k"])
    assert index_of(calls, lambda a: "-sU" in a) < drop < first_tcp(calls)
    assert summary_event(root)["udp"]["detection"]["status"] == "not run"


def test_ports_only_scans_udp_without_identifying_it(root, monkeypatch, user):
    calls = udp_lab(monkeypatch)
    assert invoke("scan", TARGET, "--ports-only", "-w", str(root)).exit_code == 0
    assert len(udp_runs(calls)) == 1 and "-sV" not in udp_runs(calls)[0]


def test_the_quick_profile_and_no_udp_leave_udp_out_and_say_so(root, monkeypatch, user):
    calls = udp_lab(monkeypatch)
    assert invoke("scan", TARGET, "--profile", "tcp-basic", "-w", str(root)).exit_code == 0
    assert udp_runs(calls) == [] and sudo_calls(calls) == []
    assert summary_event(root)["udp"] is None
    again = udp_lab(monkeypatch)
    assert invoke("scan", TARGET, "--no-udp", "-w", str(root)).exit_code == 0
    assert udp_runs(again) == [] and sudo_calls(again) == []
    assert "UDP not scanned" in build(root).gaps.not_requested
    forced = udp_lab(monkeypatch)
    assert invoke("scan", TARGET, "--profile", "tcp-basic", "--udp", "-w", str(root)).exit_code == 0
    assert udp_runs(forced)


def test_explicit_udp_ports_widen_the_scan(root, monkeypatch, user):
    calls = udp_lab(monkeypatch)
    result = invoke("scan", TARGET, "--udp-ports", "500,53,100-200", "-w", str(root))
    assert result.exit_code == 0, (result.output, result.exception)
    first = udp_runs(calls)[0]
    assert first[first.index("-p") + 1] == "53,100-200,500" and "--top-ports" not in first
    assert summary_event(root)["udp"]["ports"] == "53,100-200,500"
    # 123 and 161 lie inside 100-200; 520 was never asked for.
    assert {row.number for row in build(root).ports if row.protocol == "udp"} == {53, 123, 161, 500}


@pytest.mark.parametrize(
    "arguments, message",
    [
        (["--no-udp", "--no-sudo"], "--no-sudo applies to the UDP scan"),
        (["--no-udp", "--udp-ports", "53"], "--udp-ports applies to the UDP scan"),
        (["--udp-ports", "0"], "--udp-ports takes"),
        (["--udp-ports", "53,x"], "--udp-ports takes"),
    ],
)
def test_udp_options_are_checked_before_anything(tmp_path, user, arguments, message):
    result = invoke("scan", TARGET, *arguments, "--dry-run", "-w", str(tmp_path / "w"))
    assert result.exit_code != 0 and message in " ".join(result.output.split())
    assert not (tmp_path / "w").exists()


def test_the_dry_run_shows_both_exact_commands_and_runs_nothing(tmp_path, monkeypatch, user):
    calls = udp_lab(monkeypatch)
    result = invoke("scan", TARGET, "--dry-run", "-v", "-w", str(tmp_path / "w"))
    assert result.exit_code == 0, result.output
    flat = " ".join(result.output.split())
    assert "Planned command (UDP, first): " in flat and "sudo -n -- nmap" in flat
    assert "--top-ports 1000" in flat and "-sU" in flat and "--host-timeout 3540s" in flat
    assert "Planned command (UDP, if ports answer): " in flat and "-sU -sV" in flat
    assert "-p <UDP ports that answered>" in flat
    assert "First, Nmap UDP: Nmap's 1000 most common UDP ports" in flat
    assert "UDP privileges sudo" in flat
    assert calls == [] and not (tmp_path / "w").exists()
    refused = invoke("scan", TARGET, "--dry-run", "--no-sudo", "-w", str(tmp_path / "w"))
    assert "will be skipped, with the reason recorded" in " ".join(refused.output.split())


def test_capabilities_are_used_without_sudo_and_say_so(root, monkeypatch, user):
    monkeypatch.setattr(privilege, "capability_problem", lambda binary: None)
    calls = udp_lab(monkeypatch)
    assert invoke("scan", TARGET, "-w", str(root)).exit_code == 0
    runs = udp_runs(calls)
    assert runs and all(args[0].endswith("nmap") and "--privileged" in args for args in runs)
    assert sudo_calls(calls) == []
    assert summary_event(root)["udp"]["privileges"] == "capabilities"


def test_as_root_nmap_runs_directly_and_without_sudo(root, monkeypatch, user):
    monkeypatch.setattr(privilege.os, "geteuid", lambda: 0)
    calls = udp_lab(monkeypatch)
    assert invoke("scan", TARGET, "-w", str(root)).exit_code == 0
    assert sudo_calls(calls) == [] and udp_runs(calls)[0][0].endswith("nmap")
    assert "--privileged" not in udp_runs(calls)[0]
    assert summary_event(root)["udp"]["privileges"] == "root"


# --- No privileges: UDP is skipped with the reason, TCP is kept ---------------------------------


def assert_tcp_kept(root, *, skipped: str):
    event = summary_event(root)
    assert step(root)["status"] == "skipped" and skipped in step(root)["detail"]
    assert event["udp"]["status"] == "skipped" and event["udp"]["import"] is None
    assert step(root, "nmap tcp-full")["status"] == "completed"
    assert tcp_ports(root) == set(OPEN)
    data = build(root)
    assert "UDP requested but not scanned" in data.gaps.unfinished
    assert not any(row.protocol == "udp" for row in data.ports)


def test_without_a_terminal_a_needed_password_skips_udp_and_keeps_tcp(root, monkeypatch, user):
    calls = udp_lab(monkeypatch, listing=(1,))
    result = invoke("scan", TARGET, "-w", str(root))
    assert result.exit_code == 0, (result.output, result.exception)
    assert_tcp_kept(root, skipped="no terminal")
    assert udp_runs(calls) == [] and ["-k"] not in sudo_calls(calls)


def test_a_rejected_password_skips_udp_and_keeps_tcp(root, monkeypatch, user):
    monkeypatch.setattr(privilege, "interactive", lambda: True)
    calls = udp_lab(monkeypatch, listing=(1,), password=1)
    assert invoke("scan", TARGET, "-w", str(root)).exit_code == 0
    assert_tcp_kept(root, skipped="did not accept the credentials")
    assert udp_runs(calls) == []


def test_no_sudo_and_no_capabilities_never_start_nmap_for_udp(root, monkeypatch, user):
    calls = udp_lab(monkeypatch)
    assert invoke("scan", TARGET, "--no-sudo", "-w", str(root)).exit_code == 0
    assert_tcp_kept(root, skipped="--no-sudo")
    assert udp_runs(calls) == [] and sudo_calls(calls) == []
    assert summary_event(root)["udp"]["privileges"] == "none"


def test_sudo_refusing_during_the_run_keeps_the_tcp_results(root, monkeypatch, user):
    def refused(process, arguments):
        process.returncode = 1
        return NEEDS_PASSWORD

    udp_lab(monkeypatch, refused)
    assert invoke("scan", TARGET, "-w", str(root)).exit_code == 0
    assert_tcp_kept(root, skipped="sudo refused to start Nmap")
    assert f"zeroscope udp {TARGET}" in step(root)["detail"]


def test_nmap_refusing_for_lack_of_raw_sockets_is_skipped_not_imported(root, monkeypatch, user):
    def unprivileged(process, arguments):
        process.returncode = 1
        return b"", NO_RAW_SOCKETS

    monkeypatch.setattr(privilege.os, "geteuid", lambda: 0)  # root, yet Nmap says it cannot
    udp_lab(monkeypatch, unprivileged)
    assert invoke("scan", TARGET, "-w", str(root)).exit_code == 0
    assert_tcp_kept(root, skipped="no raw-socket privileges")


def test_a_failed_identification_keeps_the_scan_and_the_tcp_results(root, monkeypatch, user):
    def broken(process, arguments):
        if "-sV" in arguments:
            process.returncode = 1
            return b"", b"Nmap crashed\n"
        return None

    udp_lab(monkeypatch, broken)
    result = invoke("scan", TARGET, "-w", str(root))
    assert result.exit_code == 1
    assert step(root)["status"] == "completed"
    assert step(root, "nmap udp-service-detection")["status"] == "failed"
    assert "Nmap crashed" in step(root, "nmap udp-service-detection")["detail"]
    assert summary_event(root)["udp"]["import"] is not None
    assert {row.number for row in build(root).ports if row.protocol == "udp"} == set(STATES)
    assert tcp_ports(root) == set(OPEN)


def test_the_udp_command_exits_nonzero_when_it_could_not_scan(root, monkeypatch, user):
    udp_lab(monkeypatch, listing=(1,))
    result = invoke("udp", TARGET, "-w", str(root))
    assert result.exit_code == 1
    assert step(root)["status"] == "skipped"


def test_the_udp_command_scans_identifies_and_exits_zero(root, monkeypatch, user):
    calls = udp_lab(monkeypatch)
    result = invoke("udp", TARGET, "-w", str(root))
    assert result.exit_code == 0, (result.output, result.exception)
    assert len(udp_runs(calls)) == 2 and not [a for a, _ in calls if "-sT" in a]
    assert summary_event(root)["udp"]["status"] == "completed"
    dry = invoke("udp", TARGET, "--dry-run", "--ports", "53,161", "-w", str(root))
    assert dry.exit_code == 0 and "-p 53,161" in " ".join(dry.output.split())


# --- Integrity before execution -----------------------------------------------------------------


def test_an_unreviewed_nmap_refuses_udp_before_asking_for_anything(root, monkeypatch, user):
    monkeypatch.setattr(privilege, "interactive", lambda: True)
    monkeypatch.setattr(nmapdata, "RELEASES", ())
    calls = udp_lab(monkeypatch, listing=(1,))
    result = invoke("scan", TARGET, "-w", str(root))
    assert step(root)["status"] == "failed" and "not a reviewed Nmap build" in step(root)["detail"]
    assert udp_runs(calls) == []
    assert not any(args[:1] == ["-v"] for args in sudo_calls(calls))  # no password was asked
    assert result.exit_code == 1  # the run is partial, and says why


def test_a_data_directory_that_leaves_files_to_nmaps_search_path_is_refused(
    root, monkeypatch, user
):
    monkeypatch.setattr(nmapdata, "REQUIRED", (*nmapdata.REQUIRED, "nmap-extra-table"))
    calls = udp_lab(monkeypatch)
    assert invoke("scan", TARGET, "-w", str(root)).exit_code == 1
    assert "lacks nmap-extra-table" in step(root)["detail"] and udp_runs(calls) == []
    refusal = [e for e in read_events(root) if e.get("executed") is False]
    assert refusal and "nmap-extra-table" in refusal[-1]["error"]


def test_a_user_data_table_that_nmap_could_prefer_refuses_the_unprivileged_run(
    root, monkeypatch, user, tmp_path
):
    home = tmp_path / "dot-nmap"
    (home / "scripts").mkdir(parents=True)
    (home / "nmap-services").write_text("shadowed by the private directory\n")
    (home / "nmap-payloads").write_text("an old payload table\n")
    (home / "scripts" / "mine.nse").write_text("-- the operator's own, never listed in script.db\n")
    monkeypatch.setattr(nmapdata, "_user_data_dir", lambda: home)
    monkeypatch.setattr(privilege.os, "geteuid", lambda: 0)  # Nmap would run as this very user
    calls = udp_lab(monkeypatch)
    assert invoke("scan", TARGET, "-w", str(root)).exit_code == 1
    detail = step(root)["detail"]
    assert "~/.nmap holds data tables" in detail and "(nmap-payloads)" in detail
    assert udp_runs(calls) == []  # nmap-services is replaced and scripts/ is reached via script.db
    # Under sudo Nmap reads root's ~/.nmap, which this user can neither see nor write; the
    # unprivileged version detection of the TCP ports still refuses, as it runs as this user.
    monkeypatch.setattr(privilege.os, "geteuid", lambda: 1000)
    sudo = udp_lab(monkeypatch)
    assert invoke("scan", TARGET, "-w", str(root)).exit_code == 1
    assert udp_runs(sudo) and step(root)["status"] == "completed"
    assert step(root, "nmap service-detection")["status"] == "failed"


def test_restrict_reports_what_it_checked(root):
    data = nmapdata.prepare(root, "nmap")
    checked = nmapdata.restrict(data, inspect_user_dir=False)
    assert set(checked["required_files"]) == set(nmapdata.REQUIRED)
    assert checked["search_stops_at_datadir"] and checked["nmapdir_in_environment"] is False
    assert "not inspected" in checked["user_data_dir"]
    assert nmapdata.restrict(data, inspect_user_dir=True)["user_data_dir"].startswith("checked")


def test_the_environment_cannot_redirect_nmap_and_the_audit_says_what_was_checked(
    root, monkeypatch, user
):
    monkeypatch.setenv("NMAPDIR", "/tmp/evil")
    monkeypatch.setenv("LUA_PATH", "/tmp/evil/?.lua")
    calls = udp_lab(monkeypatch)
    assert invoke("scan", TARGET, "-w", str(root)).exit_code == 0
    for args, kwargs in calls:
        if "-sU" in args:
            assert not any(key.upper().startswith(("NMAPDIR", "LUA_")) for key in kwargs["env"])
    event = next(
        e for e in read_events(root) if e.get("operation") == "udp-common" and "arguments" in e
    )
    assert event["environment_removed"] == ["LUA_PATH", "NMAPDIR"]
    assert event["nmap_data_restriction"]["search_stops_at_datadir"] is True
    assert event["nmap_data"]["nse_scripts"] == "none" and event["elevation"]["mode"] == "sudo"
    datadir = event["arguments"][event["arguments"].index("--datadir") + 1]
    assert datadir == event["nmap_data"]["datadir"]
    assert event["elevation"]["command"][1:] == ["-n", "--"]
    assert not any(item.endswith("sudo") for item in event["arguments"])
    assert event["timeout_seconds"] == nmap_execution.UDP_TIMEOUT


def test_a_udp_result_whose_data_source_is_not_confirmed_is_not_imported(root, monkeypatch, user):
    udp_lab(monkeypatch)
    original = nmap_execution._detection_output

    def elsewhere(path, interactive):
        xml, _ = original(path, interactive)
        return xml or interactive, b"Read data files from: /usr/share/nmap\n"

    monkeypatch.setattr(nmap_execution, "_detection_output", elsewhere)
    result = invoke("scan", TARGET, "-w", str(root))
    assert step(root)["status"] == "failed"
    assert "only from ZeroScope's data directory" in step(root)["detail"]
    assert udp_imports(root) == []
    assert result.exit_code == 1 and tcp_ports(root) == set(OPEN)


def test_a_udp_xml_outside_the_requested_ports_is_rejected(root, monkeypatch, user):
    def extra(process, arguments):
        if "-sV" not in arguments:
            return udp_xml(arguments, {**STATES, 9999: "open"}), b""
        return None

    udp_lab(monkeypatch, extra)
    assert invoke("scan", TARGET, "-w", str(root)).exit_code == 1
    assert "outside the selected profile" in step(root)["detail"]
    assert udp_imports(root) == [] and tcp_ports(root) == set(OPEN)


def test_udp_scaninfo_that_is_not_the_requested_list_is_rejected(root, monkeypatch, user):
    def wrong(process, arguments):
        if "-sV" not in arguments:
            return udp_xml(arguments).replace(b'numservices="1000"', b'numservices="999"'), b""
        return None

    udp_lab(monkeypatch, wrong)
    assert invoke("scan", TARGET, "-w", str(root)).exit_code == 1
    assert "Invalid profile scaninfo" in step(root)["detail"] and udp_imports(root) == []


# --- Errors, time and cancellation --------------------------------------------------------------


def test_a_udp_timeout_stops_nmap_keeps_evidence_imports_nothing_and_tcp_goes_on(
    root, monkeypatch, user
):
    def hanging(process, arguments):
        if not process.killed:
            raise subprocess.TimeoutExpired("sudo", nmap_execution.UDP_TIMEOUT)
        return b"partial", b""

    udp_lab(monkeypatch, hanging)
    result = invoke("scan", TARGET, "-w", str(root))
    assert result.exit_code == 1
    assert step(root)["status"] == "failed"
    assert f"after {nmap_execution.UDP_TIMEOUT}s" in step(root)["detail"]
    event = next(
        e for e in read_events(root) if e.get("status") == "timeout" and e.get("generated_files")
    )
    assert {item["type"] for item in event["generated_files"]} == {"stdout", "stderr", "log"}
    assert summary_event(root)["udp"]["import"] is None and udp_imports(root) == []
    assert summary_event(root)["outcome"] == "partial" and tcp_ports(root) == set(OPEN)


def test_nmaps_own_host_timeout_means_no_results_and_is_not_imported(root, monkeypatch, user):
    def stopped(process, arguments):
        return udp_xml(arguments).replace(b"<host>", b'<host timedout="true">'), b""

    udp_lab(monkeypatch, stopped)
    assert invoke("scan", TARGET, "-w", str(root)).exit_code == 1
    detail = step(root)["detail"]
    assert "stopped the scan itself" in detail and "--host-timeout" in detail
    assert udp_imports(root) == []
    event = next(e for e in read_events(root) if e.get("status") == "timeout")
    assert event["generated_files"]


def test_cancelling_stops_nmap_drops_the_credentials_and_runs_nothing_else(root, monkeypatch, user):
    monkeypatch.setattr(privilege, "interactive", lambda: True)

    def interrupted(process, arguments):
        if not process.killed:
            raise KeyboardInterrupt
        return b"", b""

    calls = udp_lab(monkeypatch, interrupted, listing=(1, 0))
    result = invoke("scan", TARGET, "-w", str(root))
    assert result.exit_code == enumeration.INTERRUPTED_EXIT
    assert step(root)["status"] == "interrupted" and summary_event(root)["outcome"] == "interrupted"
    assert not [args for args, _ in calls if "-sT" in args]  # nothing was sent after Ctrl+C
    assert sudo_calls(calls)[-1] == ["-k"] and len(udp_runs(calls)) == 1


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


def test_a_process_that_cannot_be_stopped_is_reported_not_forgotten(root, monkeypatch, user):
    monkeypatch.setattr(runtime.Bounded, "draining", property(lambda self: True))

    def hanging(process, arguments):
        if not process.killed:
            raise subprocess.TimeoutExpired("sudo", 1)
        return b"", b""

    udp_lab(monkeypatch, hanging)
    assert invoke("scan", TARGET, "-w", str(root)).exit_code == 1
    detail = " ".join(step(root)["detail"].split())
    assert "may still be running as root" in detail and "--host-timeout" in detail
    assert "pgrep -a nmap" in detail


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


# --- Resume -------------------------------------------------------------------------------------


def test_resume_does_not_repeat_a_udp_scan_that_finished(root, monkeypatch, user):
    udp_lab(monkeypatch)
    assert invoke("scan", TARGET, "-w", str(root)).exit_code == 0
    again = udp_lab(monkeypatch)
    result = invoke("scan", TARGET, "--resume", "-w", str(root))
    assert result.exit_code == 0, (result.output, result.exception)
    assert udp_runs(again) == [] and sudo_calls(again) == []
    assert summary_event(root)["udp"]["status"] == "completed"


def test_resume_retries_a_udp_scan_that_was_skipped(root, monkeypatch, user):
    udp_lab(monkeypatch, listing=(1,))
    assert invoke("scan", TARGET, "-w", str(root)).exit_code == 0
    assert summary_event(root)["udp"]["status"] == "skipped"
    again = udp_lab(monkeypatch)
    assert invoke("scan", TARGET, "--resume", "-w", str(root)).exit_code == 0
    assert len(udp_runs(again)) == 2 and summary_event(root)["udp"]["status"] == "completed"


# --- Renewal thread hygiene ---------------------------------------------------------------------


def test_the_renewal_ends_with_the_stage_and_release_is_idempotent(monkeypatch):
    calls = lab(monkeypatch, lambda process, arguments: (b"", b""))
    monkeypatch.setattr(privilege, "RENEWAL_INTERVAL", 0.01)
    elevation = privilege.Elevation(privilege.SUDO, sudo="/usr/bin/sudo")
    elevation.authorized = True
    elevation.hold()
    for _ in range(300):
        if any(args[1:] == ["-n", "-v"] for args, _ in calls):
            break
        time.sleep(0.01)
    elevation.release()
    elevation.release()
    assert elevation._thread is None and not elevation.authorized
    assert not any(thread.name == "sudo-renewal" for thread in threading.enumerate())
    assert [args[1:] for args, _ in calls].count(["-k"]) == 1  # we renewed them: dropped once


def test_release_leaves_credentials_the_operator_made_alone(monkeypatch):
    calls = lab(monkeypatch, lambda process, arguments: (b"", b""))
    elevation = privilege.Elevation(privilege.SUDO, sudo="/usr/bin/sudo", authorized=True)
    elevation.release()
    assert calls == []
    privilege.Elevation(privilege.ROOT).hold()
    assert calls == []


def test_a_run_without_usable_privileges_never_starts_nmap(root, monkeypatch, user):
    calls = lab(monkeypatch, lambda process, arguments: pytest.fail("nothing may run"))
    none = privilege.Elevation(privilege.NONE, note="--no-sudo")
    with pytest.raises(privilege.PrivilegeError, match="No raw-socket privileges"):
        nmap_execution.run_operation(
            root,
            nmap_execution.UDP,
            target=TARGET,
            authorized=True,
            elevation=none,
        )
    with pytest.raises(nmap_execution.ExecutionError, match="Only the Nmap UDP scans"):
        nmap_execution.run_operation(
            root,
            "tcp-basic",
            target=TARGET,
            authorized=True,
            elevation=privilege.Elevation(privilege.ROOT),
        )
    assert calls == []


# --- The checker used by the real-Nmap validation -----------------------------------------------


def test_the_loopback_checker_accepts_a_simulated_scan_and_rejects_a_wrong_expectation(
    root, monkeypatch, user, capsys
):
    from pathlib import Path

    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "scripts" / "lab"))
    import udp_check

    udp_lab(monkeypatch)
    assert invoke("scan", TARGET, "-w", str(root)).exit_code == 0
    capsys.readouterr()
    assert udp_check.check(root, {53}) == 0, capsys.readouterr().out
    assert udp_check.check(root, {53, 161}) > 0  # 161 only stayed silent: open|filtered
    assert "FAIL  open UDP ports are exactly [53, 161]" in capsys.readouterr().out
