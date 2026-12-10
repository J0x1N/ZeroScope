"""Closed Nmap operations for one explicitly authorized IP address."""

import ipaddress
import json
import os
import re
import shutil
import subprocess
import threading
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from xml.etree.ElementTree import ParseError

from defusedxml import ElementTree
from defusedxml.common import DefusedXmlException

from zeroscope.core.observations import ImportDataError
from zeroscope.core.privacy import open_private
from zeroscope.core.workspace import WorkspaceError
from zeroscope.execution import nmapdata, runtime, sensitive
from zeroscope.execution import ports as port_ranges
from zeroscope.execution.runtime import ExecutionError, _bytes, _stop
from zeroscope.parsers import nmap
from zeroscope.reporting.audit import digest, record_event, source_snapshot
from zeroscope.storage.database import MAX_INPUT_SIZE, save_import, workspace_root

PORTS = "21,22,25,53,80,110,139,143,443,445,3306,3389,5432,5900,8080,8443"
PROFILE = "tcp-basic"  # what plan() builds when no profile is named
DEFAULT_PROFILE = "tcp-full"  # what `zeroscope scan TARGET` runs
TIMEOUT = 300
PROFILES = {
    PROFILE: (("-p", PORTS), TIMEOUT, "16 selected TCP ports"),
    "tcp-common": (("--top-ports", "1000"), 1800, "Nmap's 1,000 most common TCP ports"),
    "tcp-full": (("-p", "1-65535"), 7200, "all 65,535 TCP ports (1-65535)"),
}
PROGRESS_INTERVAL = 5.0
# A full scan runs as consecutive blocks, each with its own timeout (the profile limit above), so
# finished blocks survive an interruption and the ports of an unfinished one stay "not examined".
BLOCK_SIZE = 8192
# Ceilings only. Nmap's default timing stays adaptive: it still lowers its parallelism, waits
# longer and retransmits when the path needs it, and no minimum rate is ever imposed.
MAX_PARALLELISM = 32
MAX_RATE = 500
PARALLELISM_RANGE = (1, 256)
RATE_RANGE = (1, 5000)

# Version detection (-sV) uses a reduced data directory. Nmap UDP execution is disabled.
SERVICE_DETECTION = "service-detection"
SERVICE_TIMEOUT = 3600
MAX_PROBED_PORTS = 200
UNPROBED_PORTS = frozenset(sensitive.PORTS)
UDP = "udp-common"
UDP_PORTS = (
    53, 67, 69, 88, 111, 123, 135, 137, 138, 161, 162, 389, 445, 464, 500, 514, 520, 623, 1434,
    1900, 4500, 5353,
)  # fmt: skip
# ZeroScope's own conservative restriction. It is not an OffSec rule: whether the exam rules
# say anything about UDP is an open question that has been put to OffSec.
UDP_DISABLED = (
    "Nmap UDP scanning is disabled: this is ZeroScope's own conservative restriction "
    "(its effective payloads are not verified), not an OffSec rule."
)
UDP_TIMEOUT = 900
UDP_MAX_RATE = 100
CONTROLLED = (SERVICE_DETECTION, UDP)
SCRIPT_CHECK = "script-check"  # local: proves the data directory offers Nmap no version script
DATADIR = "<ZeroScope data directory>"  # shown in plans before the workspace exists
# Version detection writes its XML to a file, so that Nmap's own report of what it loaded stays on
# standard output: with ``-oX -`` Nmap prints nothing else.
XML_FILE = "<XML evidence file>"
SCRIPTS_LOADED = re.compile(rb"^NSE: Loaded (\d+) scripts for scanning\.", re.MULTILINE)
# Beyond runtime.HIJACK_VARIABLES: where Nmap's Lua and OpenSSL would load other code from.
NMAP_VARIABLES = ("NMAPDIR", "LUA_", "OPENSSL_CONF", "OPENSSL_MODULES", "OPENSSL_ENGINES")


@dataclass(frozen=True)
class Limits:
    """Load ceilings for one Nmap run."""

    max_rate: int = MAX_RATE
    max_parallelism: int = MAX_PARALLELISM

    def validate(self) -> "Limits":
        for value, (low, high), name in (
            (self.max_rate, RATE_RANGE, "--max-rate"),
            (self.max_parallelism, PARALLELISM_RANGE, "--max-parallelism"),
        ):
            if type(value) is not int or not low <= value <= high:
                raise ExecutionError(f"{name} must be between {low} and {high}.")
        return self


@dataclass(frozen=True)
class Plan:
    target: str
    profile: str
    arguments: tuple[str, ...]
    ports: port_ranges.Ranges | None = None  # the block or the open ports, when not the profile


@dataclass(frozen=True)
class Result:
    stdout: bytes
    stderr: bytes
    return_code: int | None
    status: str
    event_id: str
    files: tuple[dict, ...]


def plan(
    target: str,
    profile: str = PROFILE,
    *,
    ports: port_ranges.Ranges | None = None,
    limits: Limits | None = None,
    datadir: str | None = None,
) -> Plan:
    """Accept only one literal IP; no hostnames, networks, zones or option syntax."""
    if profile not in PROFILES and profile not in CONTROLLED:
        raise ExecutionError("Unsupported scan profile.")
    if not isinstance(target, str) or "%" in target:
        raise ExecutionError("Target must be one IPv4 or IPv6 address without a zone.")
    try:
        address = ipaddress.ip_address(target)
    except ValueError as exc:
        raise ExecutionError(
            "Target must be one IPv4 or IPv6 address, not a hostname or range."
        ) from exc
    if address.is_multicast or address.is_unspecified or str(address) == "255.255.255.255":
        raise ExecutionError(
            "Multicast, broadcast and unspecified addresses are not valid targets."
        )
    limits = (limits or Limits()).validate()
    if ports is not None:
        if profile not in ("tcp-full", SERVICE_DETECTION):
            raise ExecutionError("Only a full scan and service detection take a port list.")
        try:
            ports = port_ranges.check(ports)
        except (TypeError, ValueError) as exc:
            raise ExecutionError(f"Invalid port list: {exc}") from exc
        selection = ("-p", port_ranges.spell(ports))
    elif profile == SERVICE_DETECTION:
        raise ExecutionError("Service detection needs the open ports to query.")
    elif profile == UDP:
        selection = ("-p", ",".join(map(str, UDP_PORTS)))
    else:
        selection = PROFILES[profile][0]
    rate = min(limits.max_rate, UDP_MAX_RATE) if profile == UDP else limits.max_rate
    normalized = str(address)
    ipv6 = ("-6",) if address.version == 6 else ()
    return Plan(
        normalized,
        profile,
        (
            *ipv6,
            "-n",
            "-Pn",
            "--disable-arp-ping",
            "-sU" if profile == UDP else "-sT",
            *(("-sV", "-v") if profile == SERVICE_DETECTION else ()),
            *(("--datadir", datadir or DATADIR) if profile in CONTROLLED else ()),
            "--max-parallelism",
            str(limits.max_parallelism),
            "--max-rate",
            str(rate),
            *selection,
            "-oX",
            XML_FILE if profile == SERVICE_DETECTION else "-",
            normalized,
        ),
        ports,
    )


def timeout_for(profile: str) -> int:
    if profile == SERVICE_DETECTION:
        return SERVICE_TIMEOUT
    return UDP_TIMEOUT if profile == UDP else PROFILES[profile][1]


def executable() -> str | None:
    return shutil.which("nmap")


def environment() -> dict[str, str]:
    return {
        key: value
        for key, value in runtime.clean_environment().items()
        if not key.upper().startswith(NMAP_VARIABLES)
    }


def _guarded(
    root: Path,
    operation: str,
    binary: str,
    target: str | None,
    check: Callable,
):
    """Run one integrity check; a failure is recorded and nothing is executed for the operation."""
    try:
        return check()
    except ExecutionError as exc:
        reason = f"Nmap was not started for {operation}: {exc}"
        try:
            record_event(
                root,
                {
                    "event_id": uuid.uuid4().hex,
                    "status": "failed",
                    "executed": False,
                    "command": binary,
                    "tool": "nmap",
                    "operation": operation,
                    "target": target,
                    "workspace": str(root),
                    "started_at": datetime.now(UTC).isoformat(),
                    "error": reason,
                    "nmap_programs": nmapdata.program_hashes(binary),
                    **runtime.identify(binary),
                },
                source_snapshot(),
            )
        except Exception as audit_error:
            raise ExecutionError(
                f"{reason} The refusal could not be recorded: {audit_error}"
            ) from exc
        raise nmapdata.IntegrityError(reason) from exc


def _check_installation(root: Path, operation: str, binary: str, target: str) -> str:
    """Files first, without executing anything; then the version Nmap reports for itself."""
    installation = _guarded(root, operation, binary, target, lambda: nmapdata.verify(binary))
    line = detected_version(run_operation(root, "version"))
    _guarded(root, operation, binary, target, lambda: installation.check_version(line))
    return line


def run_operation(
    root: Path,
    operation: str,
    *,
    target: str | None = None,
    tool_version: str | None = None,
    authorized: bool = False,
    progress: Callable[[float], None] | None = None,
    ports: port_ranges.Ranges | None = None,
    limits: Limits | None = None,
) -> Result:
    """Execute only a predefined version, inventory or identification operation, audited."""
    if operation == UDP:
        raise ExecutionError(UDP_DISABLED)
    try:
        root = workspace_root(root)
    except WorkspaceError as exc:
        raise ExecutionError(f"Invalid workspace: {exc}") from exc
    binary = runtime.vet(executable(), "nmap")
    data = None
    if operation == "version" and target is None:
        arguments = ("--version",)
        timeout = 10
    elif operation == SCRIPT_CHECK and target is None:
        data = _guarded(
            root,
            operation,
            binary,
            None,
            lambda: nmapdata.prepare(root, binary, tool_version),
        )
        arguments = ("--datadir", str(data.path), "--script-help", "version")
        timeout = 30
    elif (
        (operation in PROFILES or operation in CONTROLLED)
        and target is not None
        and authorized is True
    ):
        # Validate the request before anything is prepared or started.
        plan(target, operation, ports=ports, limits=limits)
        if operation in CONTROLLED:
            tool_version = _check_installation(root, operation, binary, target)
            _check_no_scripts(root, tool_version)
            # Verified again: this is the last look before the process is created.
            data = _guarded(
                root,
                operation,
                binary,
                target,
                lambda: nmapdata.prepare(root, binary, tool_version),
            )
        arguments = plan(
            target,
            operation,
            ports=ports,
            limits=limits,
            datadir=str(data.path) if data else None,
        ).arguments
        timeout = timeout_for(operation)
    else:
        raise ExecutionError("Unsupported operation, target or missing explicit authorization.")
    local = operation in ("version", SCRIPT_CHECK)
    event_id = uuid.uuid4().hex
    detection = operation == SERVICE_DETECTION
    xml_path = root / "evidence" / f"nmap-{event_id}-result.xml"
    arguments = tuple(str(xml_path) if item == XML_FILE else item for item in arguments)
    command = [binary, *arguments]
    env = environment()
    removed = sorted(key for key in os.environ if key.upper().startswith(NMAP_VARIABLES))
    start = datetime.now(UTC).isoformat()
    try:
        record_event(
            root,
            {
                "event_id": event_id,
                "status": "started",
                "command": binary,
                "arguments": list(arguments),
                "tool": "nmap",
                "version": tool_version,
                "started_at": start,
                "target": target,
                "workspace": str(root),
                "operation": operation,
                "timeout_seconds": timeout,
                "authorization": None if local else "explicit-command",
                **({"nmap_data": data.summary()} if data else {}),
                **({"environment_removed": removed} if removed else {}),
                "nmap_programs": nmapdata.program_hashes(binary),
                **runtime.identify(binary),
            },
            source_snapshot(),
        )
    except Exception as exc:
        raise ExecutionError(f"Cannot initialize audit; Nmap was not started: {exc}") from exc

    stdout, stderr, code, status = b"", b"", None, "completed"
    started = time.monotonic()
    failure = None
    process = None
    stop_progress = threading.Event()
    progress_thread = None
    try:
        if detection:
            # Nmap writes XML itself; reserve it with private permissions before starting it.
            with open_private(xml_path):
                pass
        process = runtime.Bounded(
            subprocess.Popen(
                command,
                shell=False,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=env,
            )
        )
        if progress is not None:

            def notify_progress():
                while not stop_progress.wait(PROGRESS_INTERVAL):
                    try:
                        progress(time.monotonic() - started)
                    except Exception:
                        return

            progress_thread = threading.Thread(target=notify_progress, daemon=True)
            progress_thread.start()
        stdout, stderr = process.communicate(timeout=timeout)
        stdout, stderr, code = _bytes(stdout), _bytes(stderr), process.returncode
        if process.overflow:
            status = "failed"
            failure = (
                f"Nmap output exceeded {process.limit} bytes; the child was stopped "
                "and the truncated output was retained."
            )
        elif code != 0 and operation != SCRIPT_CHECK:
            # For the script check a failure is the wanted answer (_read_script_check).
            status = "failed"
    except subprocess.TimeoutExpired:
        assert process is not None
        stdout, stderr = _stop(process)
        code, status = process.returncode, "timeout"
        failure = "Nmap timed out; partial output was retained."
    except KeyboardInterrupt:
        if process is not None:
            stdout, stderr = _stop(process)
            code = process.returncode
        status, failure = "interrupted", "Nmap was interrupted."
    except OSError as exc:
        if process is not None:
            stdout, stderr = _stop(process)
            code = process.returncode
        status, failure = "failed", f"Cannot start Nmap: {exc}"
    finally:
        stop_progress.set()
        if progress_thread is not None:
            progress_thread.join()
    outputs = [("stderr", stderr)]
    if detection:
        stdout, log = _detection_output(xml_path, stdout)
        outputs.append(("log", log))
        if failure is None and status == "completed":
            if SCRIPTS_LOADED.findall(log) != [b"0"]:
                status = "failed"
                failure = (
                    "Nmap did not confirm that it loaded no NSE script, so this identification "
                    "was not accepted. Check the Nmap installation before using -sV again."
                )
            elif not nmapdata.read_only_from(log, data.path):
                status = "failed"
                failure = (
                    "Nmap did not confirm that it read its data files only from ZeroScope's data "
                    f"directory {data.path}, so this identification was not accepted."
                )
    interpretation = None
    if operation == SCRIPT_CHECK and failure is None:
        interpretation, failure = _read_script_check(code, stdout, stderr)
        if failure:
            status = "failed"
    outputs.insert(0, ("stdout", stdout))
    files = []
    try:
        for label, content in outputs:
            path = root / "evidence" / f"nmap-{event_id}-{label}.bin"
            with open_private(path) as stream:
                stream.write(content)
            files.append({"type": label, "path": str(path), "sha256": digest(content)})
        record_event(
            root,
            {
                "event_id": event_id,
                "status": status,
                "duration_seconds": round(time.monotonic() - started, 6),
                "return_code": code,
                "stdout": stdout.decode("utf-8", errors="replace"),
                "stderr": stderr.decode("utf-8", errors="replace"),
                "generated_files": files,
                "version": (
                    stdout.decode("utf-8", errors="replace").splitlines()[0]
                    if operation == "version" and code == 0 and stdout
                    else tool_version
                ),
                "error": failure,
                **({"interpretation": interpretation} if interpretation else {}),
            },
        )
    except Exception as exc:
        raise ExecutionError(f"Nmap finished, but audit/evidence recording failed: {exc}") from exc
    if failure:
        references = "; ".join(
            f"{item['type']}: {item['path']} SHA-256 {item['sha256']}" for item in files
        )
        error = ExecutionError(f"{failure} Evidence: {references}")
        error.status = status
        raise error
    return Result(stdout, stderr, code, status, event_id, tuple(files))


def _detection_output(path: Path, interactive: bytes) -> tuple[bytes, bytes]:
    """The XML Nmap wrote and its interactive report. The XML is kept once, as evidence."""
    try:
        with path.open("rb") as stream:
            xml = stream.read(MAX_INPUT_SIZE + 1)
        path.unlink()
    except OSError:
        xml = b""
    return xml, interactive


def _read_script_check(code: int, stdout: bytes, stderr: bytes) -> tuple[str | None, str | None]:
    """(what the result means, why it is not acceptable) for the local script check.

    The check passes when Nmap finds nothing, and Nmap reports that as an error: exit 1 and
    "'version' did not match a category, filename, or directory". Any other failure proves
    nothing about the scripts, so it is refused too.
    """
    if b"Categories:" in stdout:
        return None, (
            "Nmap still finds version scripts despite ZeroScope's data directory; version "
            "detection and UDP scanning were not started."
        )
    if code != 0 and b"did not match a category" not in stdout + stderr:
        return None, (
            f"The local script check failed for another reason (exit {code}), so it did not show "
            "that Nmap finds no version script; version detection and UDP scanning were not "
            "started."
        )
    return (
        f"Passed. Exit {code} is the expected answer: with ZeroScope's data directory Nmap finds "
        "no script in the 'version' category. Local check; nothing is sent to the target.",
        None,
    )


def _check_no_scripts(root: Path, tool_version: str | None) -> None:
    """Ask Nmap, without any traffic, which version scripts the data directory gives it."""
    run_operation(root, SCRIPT_CHECK, tool_version=tool_version)


def needs_privileges(result: Result) -> bool:
    """Nmap refused a raw-socket scan. ZeroScope never elevates itself."""
    return result.return_code != 0 and b"requires root privileges" in (
        result.stderr + result.stdout
    )


def privilege_note(binary: str) -> str:
    """What can be known about raw-socket rights without sending anything."""
    if os.name == "nt":
        return "needs Npcap and enough rights; confirmed only when the scan runs"
    if os.geteuid() == 0:
        return "running as root; raw sockets are available"
    try:
        with open(binary, "rb") as stream:
            launcher = b"--privileged" in stream.read(4096)
    except OSError:
        launcher = False
    if launcher:
        return (
            "not root; the nmap launcher asks for --privileged and relies on file capabilities; "
            "confirmed only when the scan runs"
        )
    return "not root; Nmap refuses -sU without file capabilities, and ZeroScope never uses sudo"


def detected_version(result: Result) -> str:
    if result.return_code != 0 or not result.stdout:
        raise ExecutionError("Unable to determine Nmap version; see audit evidence.")
    return result.stdout.decode("utf-8", errors="replace").splitlines()[0]


def _recorded_ports(
    xml: bytes, expected_count: int, protocol: str = "tcp", kind: str = "connect"
) -> set[int]:
    """Validate the scaninfo recorded by Nmap for the selected profile."""
    try:
        root = ElementTree.fromstring(xml, forbid_entities=True, forbid_external=True)
        rows = root.findall("scaninfo")
        if len(rows) != 1 or rows[0].get("protocol") != protocol or rows[0].get("type") != kind:
            raise ValueError(f"missing {protocol.upper()} {kind} scaninfo")
        if rows[0].get("numservices") != str(expected_count):
            raise ValueError(f"expected {expected_count} ports")
        ports: set[int] = set()
        items = (rows[0].get("services") or "").split(",")
        if len(items) > expected_count:
            raise ValueError("too many port ranges")
        for item in items:
            bounds = item.split("-")
            if len(bounds) not in (1, 2) or not all(
                part.isascii() and part.isdigit() for part in bounds
            ):
                raise ValueError("invalid port list")
            start, end = int(bounds[0]), int(bounds[-1])
            if not 1 <= start <= end <= 65535 or end - start + 1 > expected_count:
                raise ValueError("invalid port range")
            if any(port in ports for port in range(start, end + 1)):
                raise ValueError("overlapping port ranges")
            ports.update(range(start, end + 1))
            if len(ports) > expected_count:
                raise ValueError("too many ports")
        if len(ports) != expected_count:
            raise ValueError("incorrect port count")
        return ports
    except (ParseError, DefusedXmlException, ValueError) as exc:
        raise ExecutionError(f"Invalid profile scaninfo: {exc}") from exc


def import_result(root: Path, selected: Plan, result: Result) -> int:
    """Import exactly the original XML after validating the result remains in scope."""
    if result.return_code != 0:
        raise ExecutionError("Nmap failed; output was retained without importing it.")
    if not result.stdout or len(result.stdout) > MAX_INPUT_SIZE:
        raise ExecutionError("Nmap XML is empty or exceeds the import limit.")
    try:
        observations = nmap.parse(result.stdout)
        probed = selected.profile == SERVICE_DETECTION
        transport = "udp" if selected.profile == UDP else "tcp"
        if probed and selected.ports:
            allowed = port_ranges.expand(selected.ports)
        elif selected.profile == UDP:
            allowed = _recorded_ports(result.stdout, len(UDP_PORTS), "udp", "udp")
            if allowed != set(UDP_PORTS):
                raise ExecutionError("Invalid profile scaninfo: not the UDP ports requested.")
        elif selected.profile not in PROFILES:
            raise ExecutionError("Unsupported scan profile.")
        elif selected.profile == "tcp-basic":
            allowed = {int(port) for port in PORTS.split(",")}
        elif selected.ports is not None:
            allowed = port_ranges.expand(selected.ports)
            if _recorded_ports(result.stdout, len(allowed)) != allowed:
                raise ExecutionError(
                    "Invalid profile scaninfo: the ports Nmap recorded are not those requested."
                )
        elif selected.profile == "tcp-common":
            allowed = _recorded_ports(result.stdout, 1000)
        else:
            allowed = _recorded_ports(result.stdout, 65535)
        for host in observations.hosts:
            if any(address != selected.target for _, address in host.addresses):
                raise ExecutionError("Nmap XML contains an address outside the authorized target.")
            # Version scripts report on ports; they never produce host results.
            if host.scripts or (not probed and any(port.scripts for port in host.ports)):
                raise ExecutionError("Unexpected NSE script data in Nmap output.")
            if any(port.protocol != transport or port.number not in allowed for port in host.ports):
                raise ExecutionError("Nmap XML contains a port outside the selected profile.")
            if not probed and any(port.product or port.version for port in host.ports):
                raise ExecutionError("Unexpected product or version data in Nmap output.")
            if not probed and any(port.service_method == "probed" for port in host.ports):
                raise ExecutionError("Unexpected probe-derived service in Nmap output.")
        source = Path(next(item["path"] for item in result.files if item["type"] == "stdout"))
        import_id = save_import(
            root,
            "nmap",
            source,
            result.stdout,
            "zeroscope:service-detection" if probed else f"zeroscope:port-label:{selected.profile}",
            observations,
        )
        try:
            record_event(
                root,
                {
                    "event_id": result.event_id,
                    "import_status": "imported",
                    "import_id": import_id,
                    "import_sha256": digest(result.stdout),
                },
            )
        except OSError as exc:
            raise ExecutionError(
                f"Import #{import_id} was saved, but its audit record failed: {exc}"
            ) from exc
        return import_id
    except ExecutionError as exc:
        try:
            record_event(
                root,
                {
                    "event_id": result.event_id,
                    "import_status": "rejected",
                    "import_error": str(exc),
                },
            )
        except OSError as audit_error:
            raise ExecutionError(f"Import rejected and audit update failed: {audit_error}") from exc
        raise
    except (ImportDataError, OSError, StopIteration, json.JSONDecodeError) as exc:
        raise ExecutionError(f"Nmap output could not be imported: {exc}") from exc


def script_names(xml: bytes) -> list[str]:
    """Scripts that reported output, although ZeroScope gives Nmap none to run."""
    observations = nmap.parse(xml)
    return sorted(
        {name for host in observations.hosts for port in host.ports for name, _ in port.scripts}
    )


def gave_up(result: Result) -> bool:
    """Nmap says it stopped retransmitting: some ports of this run may be misreported."""
    return b"giving up on port" in result.stderr
