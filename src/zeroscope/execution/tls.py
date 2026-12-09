"""One explicitly authorized, descriptive TLS handshake with no client credentials."""

import ipaddress
import json
import socket
import ssl
import sys
import time
import uuid
from datetime import UTC, datetime
from pathlib import Path

from zeroscope.core.observations import DuplicateImportError, Observations, TLSObservation
from zeroscope.core.privacy import open_private
from zeroscope.execution.nmap import ExecutionError, plan
from zeroscope.reporting.audit import digest, record_event, source_snapshot
from zeroscope.storage.database import save_import, workspace_root

TIMEOUT = 10


def validate(target: str, port: int) -> tuple[str, int]:
    ip = plan(target).target
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise ExecutionError("TLS port must be an integer from 1 to 65535.")
    return ip, port


def store_certificate(
    root: Path,
    event_id: str,
    target: str,
    port: int,
    protocol: str,
    cipher: str,
    certificate: bytes,
    files: list[dict],
) -> tuple[int, str, dict]:
    """Keep the certificate as evidence and as a TLS observation; append its file to ``files``."""
    if not certificate or len(certificate) > 1024 * 1024:
        raise ExecutionError("TLS peer certificate is missing or exceeds 1 MiB.")
    certificate_hash = digest(certificate)
    path = root / "evidence" / f"tls-{event_id}-certificate.der"
    with open_private(path) as stream:
        stream.write(certificate)
    files.append({"type": "certificate", "path": str(path), "sha256": certificate_hash})
    metadata = {
        "target": target,
        "port": port,
        "protocol": protocol,
        "cipher": cipher,
        "certificate_sha256": certificate_hash,
        "certificate_verification": False,
    }
    context_key = json.dumps(metadata, sort_keys=True, separators=(",", ":"))
    try:
        identifier = save_import(
            root,
            "tls",
            path,
            certificate,
            context_key,
            Observations(tls=[TLSObservation(target, port, protocol, cipher, certificate_hash)]),
        )
    except DuplicateImportError as exc:
        return exc.existing_id, "duplicate", metadata
    return identifier, "imported", metadata


def run(root: Path, target: str, port: int, *, authorized: bool = False) -> dict:
    """Record one handshake, retaining the server's public DER certificate as evidence."""
    root = workspace_root(root)
    target, port = validate(target, port)
    if authorized is not True:
        raise ExecutionError("Explicit authorization is required for TLS.")
    event_id = uuid.uuid4().hex
    version = (
        f"Python {sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}; "
        f"{ssl.OPENSSL_VERSION}"
    )
    try:
        record_event(
            root,
            {
                "event_id": event_id,
                "status": "started",
                "command": "python-ssl",
                "arguments": ["tls-handshake", target, str(port)],
                "tool": "python-ssl",
                "version": version,
                "started_at": datetime.now(UTC).isoformat(),
                "target": target,
                "workspace": str(root),
                "operation": "tls-handshake",
                "timeout_seconds": TIMEOUT,
                "certificate_verification": False,
                "authorization": "explicit-command",
            },
            source_snapshot(),
        )
    except Exception as exc:
        raise ExecutionError(f"Cannot initialize audit; TLS was not started: {exc}") from exc
    started = time.monotonic()
    status, error, files, identifier, metadata = "completed", None, [], None, {}
    import_status = None
    try:
        address = ipaddress.ip_address(target)
        family = socket.AF_INET if address.version == 4 else socket.AF_INET6
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        with socket.socket(family, socket.SOCK_STREAM) as raw:
            raw.settimeout(TIMEOUT)
            raw.connect((target, port))
            with context.wrap_socket(raw, server_hostname=None) as connection:
                certificate = connection.getpeercert(binary_form=True)
                protocol = connection.version() or "unknown"
                cipher = connection.cipher()
                cipher_name = cipher[0] if cipher else "unknown"
        identifier, import_status, metadata = store_certificate(
            root, event_id, target, port, protocol, cipher_name, certificate, files
        )
    except KeyboardInterrupt:
        status, error = "interrupted", "TLS handshake interrupted."
    except TimeoutError:
        status, error = "timeout", "TLS handshake timed out."
    except Exception as exc:
        status, error = "failed", f"TLS handshake or import failed: {exc}"
    try:
        record_event(
            root,
            {
                "event_id": event_id,
                "status": status,
                "duration_seconds": round(time.monotonic() - started, 6),
                "return_code": None,
                "stdout": "",
                "stderr": error or "",
                "generated_files": files,
                "import_id": identifier,
                "import_status": import_status,
                "result": metadata,
                "error": error,
            },
        )
    except Exception as exc:
        raise ExecutionError(f"TLS finished, but audit recording failed: {exc}") from exc
    if error:
        failure = ExecutionError(error)
        failure.status = status
        raise failure
    return {"import_id": identifier, "import_status": import_status, **metadata, "files": files}
