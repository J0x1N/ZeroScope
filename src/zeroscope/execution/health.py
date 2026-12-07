"""Is the target still answering? Audited TCP connections to ports that were already open.

Silence after a burst of queries can mean saturation, a firewall that started dropping, or a lost
VPN route. In all three cases further results would be unreliable and further traffic unwelcome,
so the caller pauses or stops instead of reporting ports as filtered.
"""

import ipaddress
import socket
import sys
import time
import uuid
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from pathlib import Path

from zeroscope.execution.nmap import ExecutionError, plan
from zeroscope.reporting.audit import record_event, source_snapshot

TIMEOUT = 5
COOLDOWN = 30  # seconds of silence before the second and last attempt


def accepts(target: str, port: int, timeout: float = TIMEOUT) -> bool:
    """Open and close one TCP connection; nothing is sent."""
    family = socket.AF_INET6 if ipaddress.ip_address(target).version == 6 else socket.AF_INET
    try:
        with socket.socket(family, socket.SOCK_STREAM) as connection:
            connection.settimeout(timeout)
            connection.connect((target, port))
    except OSError:
        return False
    return True


def still_answers(
    root: Path,
    target: str,
    ports: Sequence[int],
    *,
    announce: Callable[[str], None] = lambda text: None,
) -> tuple[bool, bool]:
    """Return (answers now or after one pause, whether the pause was needed).

    One accepted connection on any of the ports is an answer, so a single service that closes
    after its first client does not look like a dead target.
    """
    target = plan(target).target
    if not ports or not all(type(port) is int and 1 <= port <= 65535 for port in ports):
        raise ExecutionError("Health checks need open port numbers from 1 to 65535.")
    shown = ", ".join(f"tcp/{port}" for port in ports)
    event_id = uuid.uuid4().hex
    try:
        record_event(
            root,
            {
                "event_id": event_id,
                "status": "started",
                "command": "python-socket",
                "arguments": ["connect", target, *(str(port) for port in ports)],
                "tool": "python-socket",
                "version": "Python {}.{}.{}".format(*sys.version_info[:3]),
                "started_at": datetime.now(UTC).isoformat(),
                "target": target,
                "workspace": str(root),
                "operation": "health-check",
                "timeout_seconds": TIMEOUT,
                "authorization": "explicit-command",
            },
            source_snapshot(),
        )
    except Exception as exc:
        raise ExecutionError(f"Cannot initialize audit; health check not started: {exc}") from exc
    started = time.monotonic()
    paused = False
    status = "completed"
    answers = False
    try:
        answers = any(accepts(target, port) for port in ports)
        if not answers:
            paused = True
            announce(f"No answer on {shown}; pausing {COOLDOWN}s before one more attempt.")
            time.sleep(COOLDOWN)
            answers = any(accepts(target, port) for port in ports)
    except KeyboardInterrupt:
        status = "interrupted"
        raise
    finally:
        record_event(
            root,
            {
                "event_id": event_id,
                "status": status,
                "duration_seconds": round(time.monotonic() - started, 6),
                "return_code": None,
                "result": [f"answers: {'yes' if answers else 'no'}", f"paused: {paused}"],
            },
        )
    return answers, paused
