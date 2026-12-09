"""Shared audited execution of one fixed external command, without a shell."""

import re
import subprocess
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from zeroscope.core.observations import DuplicateImportError, ImportDataError, Observations
from zeroscope.core.privacy import open_private
from zeroscope.execution import runtime
from zeroscope.execution.nmap import Result
from zeroscope.execution.runtime import (  # noqa: F401
    DependencyError,
    ExecutionError,
    _bytes,
    _stop,
    clean_environment,
    locate,
)
from zeroscope.parsers import curl
from zeroscope.reporting.audit import digest, record_event, source_snapshot
from zeroscope.storage.database import save_import

VERSION_TIMEOUT = 10


@dataclass(frozen=True)
class ImportOutcome:
    identifier: int | None
    status: str  # imported, duplicate, partial or empty


def _first_line(*streams: bytes) -> str | None:
    for data in streams:
        for line in data.decode("utf-8", errors="replace").splitlines():
            if line.strip():
                return line.strip()
    return None


def version_line(result: Result, pattern: re.Pattern) -> str | None:
    """Return the recognized version line from a successful version query, else None."""
    if result.return_code != 0:
        return None
    text = (result.stdout + b"\n" + result.stderr).decode("utf-8", errors="replace")
    return next((line.strip() for line in text.splitlines() if pattern.search(line.strip())), None)


def execute(
    root: Path,
    *,
    tool: str,
    binary: str,
    arguments: tuple[str, ...],
    operation: str,
    target: str | None,
    timeout: int,
    record: Callable = record_event,
    tool_version: str | None = None,
    authorized: bool = False,
    url: str | None = None,
    env: dict[str, str] | None = None,
    inputs: tuple[tuple[str, Path, bytes], ...] = (),
    event_id: str | None = None,
    details: dict | None = None,
    max_output: int | None = None,
    watch: Callable[[bytes, bytes], bool] | None = None,
    metadata_only: bool = False,
) -> Result:
    """Audit, run and retain the output of an argument vector built by a closed catalogue."""
    event_id = event_id or uuid.uuid4().hex
    try:
        record(
            root,
            {
                "event_id": event_id,
                "status": "started",
                "command": binary,
                "arguments": list(arguments),
                "tool": tool,
                "version": tool_version,
                "started_at": datetime.now(UTC).isoformat(),
                "target": target,
                "workspace": str(root),
                "operation": operation,
                "url": url,
                "timeout_seconds": timeout,
                "authorization": "explicit-command" if authorized else None,
                **runtime.identify(binary),
                **(details or {}),
            },
            source_snapshot(),
        )
    except Exception as exc:
        raise ExecutionError(f"Cannot initialize audit; {tool} was not started: {exc}") from exc
    files = []
    for label, path, data in inputs:
        try:
            with open_private(path) as stream:
                stream.write(data)
            files.append({"type": label, "path": str(path), "sha256": digest(data)})
        except OSError as exc:
            message = f"Cannot save {label} evidence; {tool} was not started: {exc}"
            try:
                record(
                    root,
                    {
                        "event_id": event_id,
                        "status": "failed",
                        "error": message,
                        "return_code": None,
                        "generated_files": files,
                    },
                )
            except Exception as audit_error:
                message += f"; audit update failed: {audit_error}"
            raise ExecutionError(message) from exc
    stdout, stderr, code, status, failure = b"", b"", None, "completed", None
    started = time.monotonic()
    process = None
    try:
        process = runtime.Bounded(
            subprocess.Popen(
                [binary, *arguments],
                shell=False,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=clean_environment() if env is None else env,
            ),
            max_output,
        )
        if watch is None:
            stdout, stderr = process.communicate(timeout=timeout)
        else:
            stdout, stderr = process.communicate(timeout=timeout, watch=watch)
        stdout, stderr, code = _bytes(stdout), _bytes(stderr), process.returncode
        if process.stopped:
            status = "stopped"
            failure = f"{tool} was stopped early: {getattr(watch, 'reason', None) or 'requested'}."
        elif process.overflow:
            status = "failed"
            failure = (
                f"{tool} output exceeded {process.limit} bytes; the process was stopped "
                "and the truncated output was retained."
            )
        elif code != 0:
            status = "failed"
    except subprocess.TimeoutExpired:
        assert process is not None
        stdout, stderr = _stop(process)
        code, status, failure = process.returncode, "timeout", f"{tool} timed out."
    except KeyboardInterrupt:
        if process is not None:
            stdout, stderr = _stop(process)
            code = process.returncode
        status, failure = "interrupted", f"{tool} was interrupted."
    except OSError as exc:
        if process is not None:
            stdout, stderr = _stop(process)
            code = process.returncode
        status, failure = "failed", f"Cannot start {tool}: {exc}"
    retention = None
    if metadata_only:
        # Fail closed even if a server or external program violates HEAD semantics. Only a
        # syntactically valid first header block is allowed to reach disk or the audit trail.
        retention = {
            "policy": "http-headers-only",
            "stdout_sha256": digest(stdout),
            "stdout_size": len(stdout),
            "stderr_sha256": digest(stderr),
            "stderr_size": len(stderr),
            "stderr": "omitted",
        }
        candidates = [(stdout.find(sep), sep) for sep in (b"\r\n\r\n", b"\n\n")]
        candidates = [(offset, sep) for offset, sep in candidates if offset >= 0]
        kept = b""
        if candidates:
            offset, separator = min(candidates, key=lambda item: item[0])
            candidate = stdout[: offset + len(separator)]
            try:
                curl.parse(candidate, headers_only=True)
                kept = candidate
            except ImportDataError:
                pass
        retention["stdout"] = "headers-only" if kept else "omitted"
        stdout, stderr = kept, b""
    try:
        for label, data in (("stdout", stdout), ("stderr", stderr)):
            path = root / "evidence" / f"{tool}-{event_id}-{label}.bin"
            with open_private(path) as stream:
                stream.write(data)
            files.append({"type": label, "path": str(path), "sha256": digest(data)})
        reported = _first_line(stdout, stderr) if operation.startswith("version") else None
        record(
            root,
            {
                "event_id": event_id,
                "status": status,
                "duration_seconds": round(time.monotonic() - started, 6),
                "return_code": code,
                "stdout": stdout.decode("utf-8", errors="replace"),
                "stderr": stderr.decode("utf-8", errors="replace"),
                "generated_files": files,
                "version": reported if reported and code == 0 else tool_version,
                "error": failure,
                **({"output_retention": retention} if retention is not None else {}),
            },
        )
    except Exception as exc:
        raise ExecutionError(
            f"{tool} finished, but audit/evidence recording failed: {exc}"
        ) from exc
    result = Result(stdout, stderr, code, status, event_id, tuple(files))
    if failure:
        error = ExecutionError(failure + " Evidence: " + "; ".join(item["path"] for item in files))
        error.status = status
        error.result = result
        raise error
    return result


def stdout_path(result: Result) -> Path:
    return Path(next(entry["path"] for entry in result.files if entry["type"] == "stdout"))


def store(
    root: Path,
    kind: str,
    result: Result,
    data: bytes,
    context: str,
    observations: Observations,
    *,
    status: str = "imported",
) -> ImportOutcome:
    """Import retained output and link it to its execution event."""
    try:
        identifier = save_import(root, kind, stdout_path(result), data, context, observations)
    except DuplicateImportError as exc:
        identifier, status = exc.existing_id, "duplicate"
    try:
        record_event(
            root,
            {
                "event_id": result.event_id,
                "import_id": identifier,
                "import_sha256": digest(data),
                "import_status": status,
            },
        )
    except Exception as exc:
        raise ExecutionError(
            f"Import #{identifier} was saved, but its audit record failed: {exc}"
        ) from exc
    return ImportOutcome(identifier, status)
