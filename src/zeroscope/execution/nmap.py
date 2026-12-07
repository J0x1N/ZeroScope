"""Closed Nmap operations for one explicitly authorized IP address."""

import ipaddress
import json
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
from zeroscope.core.workspace import WorkspaceError
from zeroscope.execution import ports as port_ranges
from zeroscope.execution import runtime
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

# Version detection (-sV) runs on ports already found open. It also runs the NSE scripts of the
# "version" category, which Nmap offers no way to switch off; see docs/OSCP_COMPLIANCE.md.
SERVICE_DETECTION = "service-detection"
SERVICE_TIMEOUT = 3600
MAX_PROBED_PORTS = 200
# Left unprobed: 102 (the one version script marked intrusive), 1883/8883 (the version script
# subscribes to the broker and reads messages), 9100-9107 (printers print what they receive).
UNPROBED_PORTS = frozenset({102, 1883, 8883, *range(9100, 9108)})
VERSION_SCRIPTS = frozenset(
    """allseeingeye-info amqp-info bacnet-info cccam-version db2-das-info docker-version drda-info
    enip-info fingerprint-strings fox-info freelancer-info hnap-info http-server-header
    http-trane-info https-redirect iax2-version iec61850-mms ike-version jdwp-version maxdb-info
    mcafee-epo-agent mikrotik-routeros-version mqtt-subscribe murmur-version ndmp-version
    netbus-version omron-info openlookup-info oracle-tns-version ovs-agent-version pptp-version
    quake1-info quake3-info rfc868-time rpc-grind rpcinfo s7-info skypev2-version snmp-info
    stun-version teamspeak2-version tftp-version ubiquiti-discovery ventrilo-info vmware-version
    wdb-version weblogic-t3-info xmpp-info""".split()
)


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
) -> Plan:
    """Accept only one literal IP; no hostnames, networks, zones or option syntax."""
    if profile not in PROFILES and profile != SERVICE_DETECTION:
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
    else:
        selection = PROFILES[profile][0]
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
            "-sT",
            *(("-sV",) if profile == SERVICE_DETECTION else ()),
            "--max-parallelism",
            str(limits.max_parallelism),
            "--max-rate",
            str(limits.max_rate),
            *selection,
            "-oX",
            "-",
            normalized,
        ),
        ports,
    )


def timeout_for(profile: str) -> int:
    return SERVICE_TIMEOUT if profile == SERVICE_DETECTION else PROFILES[profile][1]


def executable() -> str | None:
    return shutil.which("nmap")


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
    try:
        root = workspace_root(root)
    except WorkspaceError as exc:
        raise ExecutionError(f"Invalid workspace: {exc}") from exc
    binary = runtime.vet(executable(), "nmap")
    if operation == "version" and target is None:
        arguments = ("--version",)
        timeout = 10
    elif (
        (operation in PROFILES or operation == SERVICE_DETECTION)
        and target is not None
        and authorized is True
    ):
        arguments = plan(target, operation, ports=ports, limits=limits).arguments
        timeout = timeout_for(operation)
    else:
        raise ExecutionError("Unsupported operation, target or missing explicit authorization.")
    command = [binary, *arguments]
    event_id = uuid.uuid4().hex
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
                "authorization": None if operation == "version" else "explicit-command",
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
        process = runtime.Bounded(
            subprocess.Popen(
                command,
                shell=False,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=runtime.clean_environment(),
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
        elif code != 0:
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
    files = []
    try:
        for label, data in (("stdout", stdout), ("stderr", stderr)):
            path = root / "evidence" / f"nmap-{event_id}-{label}.bin"
            with path.open("xb") as stream:
                stream.write(data)
            files.append({"type": label, "path": str(path), "sha256": digest(data)})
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


def detected_version(result: Result) -> str:
    if result.return_code != 0 or not result.stdout:
        raise ExecutionError("Unable to determine Nmap version; see audit evidence.")
    return result.stdout.decode("utf-8", errors="replace").splitlines()[0]


def _recorded_ports(xml: bytes, expected_count: int) -> set[int]:
    """Validate the scaninfo recorded by Nmap for the selected TCP profile."""
    try:
        root = ElementTree.fromstring(xml, forbid_entities=True, forbid_external=True)
        rows = root.findall("scaninfo")
        if len(rows) != 1 or rows[0].get("protocol") != "tcp" or rows[0].get("type") != "connect":
            raise ValueError("missing TCP connect scaninfo")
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
        if probed and selected.ports:
            allowed = port_ranges.expand(selected.ports)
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
            if any(port.protocol != "tcp" or port.number not in allowed for port in host.ports):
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


def unreviewed_scripts(xml: bytes) -> list[str]:
    """Script output from a version scan whose script is not in the reviewed list."""
    observations = nmap.parse(xml)
    return sorted(
        {
            name
            for host in observations.hosts
            for port in host.ports
            for name, _ in port.scripts
            if name not in VERSION_SCRIPTS
        }
    )


def gave_up(result: Result) -> bool:
    """Nmap says it stopped retransmitting: some ports of this run may be misreported."""
    return b"giving up on port" in result.stderr
