"""Closed Nmap operations for one explicitly authorized IP address."""

import ipaddress
import json
import os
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
from zeroscope.parsers import nmap
from zeroscope.reporting.audit import digest, record_event, source_snapshot
from zeroscope.storage.database import MAX_INPUT_SIZE, save_import, workspace_root

PORTS = "21,22,25,53,80,110,139,143,443,445,3306,3389,5432,5900,8080,8443"
PROFILE = "tcp-basic"
TIMEOUT = 300
PROFILES = {
    PROFILE: (("-p", PORTS), TIMEOUT, "16 selected TCP ports"),
    "tcp-common": (("--top-ports", "1000"), 1800, "Nmap's 1,000 most common TCP ports"),
    "tcp-full": (("-p", "1-65535"), 7200, "all 65,535 TCP ports (1-65535)"),
}
PROGRESS_INTERVAL = 5.0
STOP_TIMEOUT = 10


class ExecutionError(Exception):
    """An operation could not safely execute or be recorded."""


@dataclass(frozen=True)
class Plan:
    target: str
    profile: str
    arguments: tuple[str, ...]


@dataclass(frozen=True)
class Result:
    stdout: bytes
    stderr: bytes
    return_code: int | None
    status: str
    event_id: str
    files: tuple[dict, ...]


def plan(target: str, profile: str = PROFILE) -> Plan:
    """Accept only one literal IP; no hostnames, networks, zones or option syntax."""
    if profile not in PROFILES:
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
            "--max-parallelism",
            "8",
            *PROFILES[profile][0],
            "-oX",
            "-",
            normalized,
        ),
    )


def executable() -> str | None:
    return shutil.which("nmap")


def _bytes(value: bytes | str | None) -> bytes:
    if isinstance(value, bytes):
        return value
    return (value or "").encode("utf-8", errors="replace")


def _stop(process) -> tuple[bytes, bytes]:
    try:
        process.kill()
    except OSError:
        pass  # The child may already have exited.
    try:
        # A surviving grandchild could hold the pipes open; never wait indefinitely.
        stdout, stderr = process.communicate(timeout=STOP_TIMEOUT)
        return _bytes(stdout), _bytes(stderr)
    except subprocess.TimeoutExpired as exc:
        return _bytes(exc.stdout), _bytes(exc.stderr)
    except (OSError, ValueError):
        return b"", b""


def run_operation(
    root: Path,
    operation: str,
    *,
    target: str | None = None,
    tool_version: str | None = None,
    authorized: bool = False,
    progress: Callable[[float], None] | None = None,
) -> Result:
    """Execute only a predefined version or TCP inventory operation, with private audit."""
    try:
        root = workspace_root(root)
    except WorkspaceError as exc:
        raise ExecutionError(f"Invalid workspace: {exc}") from exc
    binary = executable()
    if not binary:
        raise ExecutionError("Nmap is not available on PATH.")
    if os.name == "nt" and Path(binary).suffix.lower() != ".exe":
        raise ExecutionError("On Windows Nmap must be an executable, not a command script.")
    if operation == "version" and target is None:
        arguments = ("--version",)
        timeout = 10
    elif operation in PROFILES and target is not None and authorized is True:
        arguments = plan(target, operation).arguments
        timeout = PROFILES[operation][1]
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
                "authorization": "explicit-command" if operation in PROFILES else None,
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
        process = subprocess.Popen(
            command,
            shell=False,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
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
        if code != 0:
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
        if selected.profile not in PROFILES:
            raise ExecutionError("Unsupported scan profile.")
        if selected.profile == "tcp-basic":
            allowed = {int(port) for port in PORTS.split(",")}
        elif selected.profile == "tcp-common":
            allowed = _recorded_ports(result.stdout, 1000)
        else:
            allowed = _recorded_ports(result.stdout, 65535)
        for host in observations.hosts:
            if any(address != selected.target for _, address in host.addresses):
                raise ExecutionError("Nmap XML contains an address outside the authorized target.")
            if host.scripts or any(port.scripts for port in host.ports):
                raise ExecutionError("Unexpected NSE script data in Nmap output.")
            if any(port.protocol != "tcp" or port.number not in allowed for port in host.ports):
                raise ExecutionError("Nmap XML contains a port outside the selected profile.")
            if any(port.product or port.version for port in host.ports):
                raise ExecutionError("Unexpected product or version data in Nmap output.")
            if any(port.service_method == "probed" for port in host.ports):
                raise ExecutionError("Unexpected probe-derived service in Nmap output.")
        source = Path(next(item["path"] for item in result.files if item["type"] == "stdout"))
        import_id = save_import(
            root,
            "nmap",
            source,
            result.stdout,
            f"zeroscope:port-label:{selected.profile}",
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
