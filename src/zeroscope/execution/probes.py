"""Minimal descriptive socket queries: a passive greeting read and SMB2 negotiation."""

import ipaddress
import socket
import struct
import sys
import time
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

from zeroscope.core.observations import (
    DuplicateImportError,
    ImportDataError,
    Observations,
    ServiceObservation,
)
from zeroscope.execution.nmap import ExecutionError, plan
from zeroscope.reporting.audit import digest, record_event, source_snapshot
from zeroscope.storage.database import save_import, workspace_root

TIMEOUT = 10
GREETING_LIMIT = 4096
SMB_LIMIT = 64 * 1024
SMB_DIALECTS = {0x0202: "SMB 2.0.2", 0x0210: "SMB 2.1", 0x0300: "SMB 3.0", 0x0302: "SMB 3.0.2"}
SMB_HEADER = struct.Struct("<4sHHIHHIIQIIQ16s")
PROBES = ("greeting", "smb")


def validate(target: str, port: int) -> tuple[str, int]:
    ip = plan(target).target
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise ExecutionError("Port must be an integer from 1 to 65535.")
    return ip, port


def smb_request(client: bytes) -> bytes:
    """One SMB2 NEGOTIATE: the dialect offer every client sends before any session."""
    header = SMB_HEADER.pack(b"\xfeSMB", 64, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, bytes(16))
    body = struct.pack("<HHHHI16sQ", 36, len(SMB_DIALECTS), 1, 0, 0, client, 0)
    body += struct.pack(f"<{len(SMB_DIALECTS)}H", *SMB_DIALECTS)
    message = header + body
    return len(message).to_bytes(4, "big") + message


def parse_smb(response: bytes) -> list[tuple[str, str]]:
    message = response[4:]
    if len(message) < 64 or message[:4] != b"\xfeSMB":
        raise ImportDataError("Response is not an SMB2 message.")
    status = struct.unpack_from("<I", message, 8)[0]
    if status != 0 or struct.unpack_from("<H", message, 12)[0] != 0:
        raise ImportDataError(f"SMB2 negotiation was not accepted (status 0x{status:08x}).")
    if len(message) < 64 + 56 or struct.unpack_from("<H", message, 64)[0] != 65:
        raise ImportDataError("SMB2 negotiate response is incomplete.")
    mode, dialect = struct.unpack_from("<HH", message, 66)
    server = uuid.UUID(bytes_le=bytes(message[72:88]))
    system_time = struct.unpack_from("<Q", message, 104)[0]
    attributes = [
        ("dialect", SMB_DIALECTS.get(dialect, f"0x{dialect:04x}")),
        ("signing_enabled", "yes" if mode & 1 else "no"),
        ("signing_required", "yes" if mode & 2 else "no"),
        ("server_guid", str(server)),
    ]
    if system_time:
        try:
            moment = datetime(1601, 1, 1, tzinfo=UTC) + timedelta(microseconds=system_time // 10)
            attributes.append(("server_time", moment.isoformat(timespec="seconds")))
        except OverflowError:
            attributes.append(("server_time", "invalid value"))
    return attributes


def _printable(data: bytes) -> str:
    return "".join(chr(byte) if 32 <= byte < 127 else "." for byte in data)


def parse_greeting(data: bytes) -> list[tuple[str, str]]:
    lines = [line for line in data.replace(b"\r", b"").split(b"\n") if line][:10]
    attributes = [("greeting", _printable(line)[:512]) for line in lines]
    # Only self-describing protocol prefixes are named; other greetings stay unclassified.
    if data.startswith(b"SSH-"):
        attributes.append(("protocol_from_greeting", "SSH"))
    elif data.startswith(b"RFB "):
        attributes.append(("protocol_from_greeting", "RFB (VNC)"))
    attributes.append(("bytes", str(len(data))))
    return attributes


def _read_greeting(sock) -> bytes:
    data = b""
    for _ in range(8):
        try:
            chunk = sock.recv(GREETING_LIMIT - len(data))
        except TimeoutError:
            break
        data += chunk
        if not chunk or b"\n" in data or len(data) >= GREETING_LIMIT:
            break
        sock.settimeout(1)
    return data


def _read_exact(sock, size: int, received: bytearray) -> None:
    deadline = time.monotonic() + TIMEOUT
    remaining = size
    while remaining:
        if time.monotonic() > deadline:
            raise TimeoutError
        chunk = sock.recv(remaining)
        if not chunk:
            raise ExecutionError("Connection closed before a complete response.")
        received.extend(chunk)
        remaining -= len(chunk)


def run(root: Path, target: str, port: int, probe: str, *, authorized: bool = False) -> dict:
    """Perform one fixed query, retaining the exact bytes sent and received."""
    root = workspace_root(root)
    target, port = validate(target, port)
    if probe not in PROBES:
        raise ExecutionError("Unsupported socket query.")
    if authorized is not True:
        raise ExecutionError("Explicit authorization is required.")
    event_id = uuid.uuid4().hex
    arguments = [probe, target, str(port)]
    try:
        record_event(
            root,
            {
                "event_id": event_id,
                "status": "started",
                "command": "python-socket",
                "arguments": arguments,
                "tool": "python-socket",
                "version": "Python {}.{}.{}".format(*sys.version_info[:3]),
                "started_at": datetime.now(UTC).isoformat(),
                "target": target,
                "workspace": str(root),
                "operation": probe,
                "timeout_seconds": TIMEOUT,
                "authorization": "explicit-command",
            },
            source_snapshot(),
        )
    except Exception as exc:
        raise ExecutionError(f"Cannot initialize audit; {probe} was not started: {exc}") from exc
    started = time.monotonic()
    status, error, identifier, import_status = "completed", None, None, "empty"
    request, response, attributes = b"", bytearray(), []
    try:
        version = ipaddress.ip_address(target).version
        family = socket.AF_INET if version == 4 else socket.AF_INET6
        with socket.socket(family, socket.SOCK_STREAM) as connection:
            connection.settimeout(TIMEOUT)
            connection.connect((target, port))
            if probe == "greeting":
                response.extend(_read_greeting(connection))
            else:
                request = smb_request(uuid.uuid4().bytes)
                connection.sendall(request)
                _read_exact(connection, 4, response)
                length = int.from_bytes(response[1:4], "big")
                if response[0] != 0 or not 64 <= length <= SMB_LIMIT:
                    raise ExecutionError("Invalid SMB transport header.")
                _read_exact(connection, length, response)
    except KeyboardInterrupt:
        status, error = "interrupted", f"{probe} query interrupted."
    except TimeoutError:
        status, error = "timeout", f"{probe} query timed out."
    except Exception as exc:
        status, error = "failed", f"{probe} query failed: {exc}"
    files = []
    response = bytes(response)
    try:
        for label, data in (("request", request), ("response", response)):
            path = root / "evidence" / f"{probe}-{event_id}-{label}.bin"
            with path.open("xb") as stream:
                stream.write(data)
            files.append({"type": label, "path": str(path), "sha256": digest(data)})
    except OSError as exc:
        status, error = "failed", f"Cannot save {probe} evidence: {exc}"
    if error is None and response:
        try:
            parser = parse_greeting if probe == "greeting" else parse_smb
            attributes = parser(response)
            kind = "greeting" if probe == "greeting" else "smb"
            name = "greeting" if probe == "greeting" else "smb2-negotiate"
            identifier = save_import(
                root,
                kind,
                Path(files[-1]["path"]),
                response,
                f"zeroscope:{name}:{target}:{port}",
                Observations(services=[ServiceObservation(target, port, name, attributes)]),
            )
            import_status = "imported"
        except DuplicateImportError as exc:
            identifier, import_status = exc.existing_id, "duplicate"
        except (ImportDataError, OSError) as exc:
            status, error = "failed", f"{probe} response could not be imported: {exc}"
    try:
        record_event(
            root,
            {
                "event_id": event_id,
                "status": status,
                "duration_seconds": round(time.monotonic() - started, 6),
                "return_code": None,
                "stdout": response.decode("utf-8", errors="replace"),
                "stderr": error or "",
                "generated_files": files,
                "import_id": identifier,
                "import_status": import_status,
                "result": [f"{name}: {value}" for name, value in attributes],
                "error": error,
            },
        )
    except Exception as exc:
        raise ExecutionError(f"{probe} finished, but audit recording failed: {exc}") from exc
    if error:
        failure = ExecutionError(error)
        failure.status = status
        raise failure
    return {
        "import_id": identifier,
        "import_status": import_status,
        "attributes": attributes,
        "files": files,
    }
