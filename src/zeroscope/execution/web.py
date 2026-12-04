"""Closed HTTP header and directory operations for a single authorized IP."""

import ipaddress
import os
import re
import shutil
import subprocess
import time
import uuid
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlsplit

from zeroscope.core.observations import ImportDataError
from zeroscope.execution.nmap import ExecutionError, Result, _bytes, _stop
from zeroscope.execution.nmap import plan as ip_plan
from zeroscope.parsers import curl, gobuster
from zeroscope.reporting.audit import digest, record_event, source_snapshot
from zeroscope.storage.database import save_import, workspace_root

WORD = re.compile(r"[A-Za-z0-9._~/-]{1,128}\Z")
MAX_WORDLIST = 256 * 1024
MAX_WORDS = 1000


def endpoint(target: str, url: str) -> str:
    """Accept only the explicitly authorized literal-IP origin, without paths or credentials."""
    try:
        ip = ipaddress.ip_address(ip_plan(target).target)
        gobuster.validate_url(url)
        parsed = urlsplit(url)
        if ipaddress.ip_address(parsed.hostname or "") != ip or parsed.path not in ("", "/"):
            raise ValueError
        if parsed.query or parsed.fragment or "%" in url or "\\" in url:
            raise ValueError
    except (ValueError, ImportDataError) as exc:
        raise ExecutionError(
            "Web URL must be an HTTP(S) origin on the authorized literal IP."
        ) from exc
    return url.rstrip("/")


def _validate_words(raw: bytes) -> bytes:
    if len(raw) > MAX_WORDLIST:
        raise ValueError("Wordlist exceeds 256 KiB.")
    if re.search(rb"[\x00-\x09\x0b\x0c\x0e-\x1f\x7f]", raw):
        raise ValueError("Wordlist contains unsupported control characters.")
    words = raw.decode("ascii").splitlines()
    if not words or len(words) > MAX_WORDS:
        raise ValueError("Wordlist must contain 1 to 1000 entries.")
    for word in words:
        if not WORD.fullmatch(word) or any(part in ("", ".", "..") for part in word.split("/")):
            raise ValueError("Wordlist contains an unsafe path entry.")
    return ("\n".join(words) + "\n").encode("ascii")


def read_wordlist(path: Path) -> bytes:
    try:
        if path.is_symlink() or not path.is_file():
            raise ValueError("Wordlist must be a regular file, not a symbolic link.")
        with path.open("rb") as stream:
            raw = stream.read(MAX_WORDLIST + 1)
        return _validate_words(raw)
    except (OSError, UnicodeError, ValueError) as exc:
        raise ExecutionError(f"Invalid wordlist: {exc}") from exc


def plan(
    tool: str, operation: str, url: str | None = None, wordlist: Path | None = None
) -> tuple[str, ...]:
    if tool not in {"curl", "gobuster"}:
        raise ExecutionError("Unsupported web tool.")
    if operation == "version" and url is None and wordlist is None:
        return ("--version",) if tool == "curl" else ("version",)
    if tool == "curl" and operation == "headers" and url is not None and wordlist is None:
        return (
            "-q",
            "--silent",
            "--show-error",
            "--head",
            "--globoff",
            "--noproxy",
            "*",
            "--proto",
            "=http,https",
            "--connect-timeout",
            "5",
            "--max-time",
            "20",
            "--",
            url,
        )
    if (
        tool == "gobuster"
        and operation == "directories"
        and url is not None
        and wordlist is not None
    ):
        return (
            "dir",
            "--url",
            url,
            "--wordlist",
            str(wordlist),
            "--threads",
            "2",
            "--timeout",
            "10s",
            "--delay",
            "100ms",
            "--no-progress",
            "--no-color",
            "--quiet",
            "--method",
            "HEAD",
        )
    raise ExecutionError("Unsupported web operation.")


def run(
    root: Path,
    target: str,
    tool: str,
    operation: str,
    *,
    url: str | None = None,
    words: bytes | None = None,
    tool_version: str | None = None,
    authorized: bool = False,
) -> Result:
    root = workspace_root(root)
    if tool not in {"curl", "gobuster"}:
        raise ExecutionError("Unsupported web tool.")
    binary = shutil.which(tool)
    if not binary:
        raise ExecutionError(f"{tool} is not available on PATH.")
    if os.name == "nt" and Path(binary).suffix.lower() != ".exe":
        raise ExecutionError("On Windows external tools must be executables, not command scripts.")
    if operation != "version" and authorized is not True:
        raise ExecutionError("Explicit authorization is required.")
    if operation != "version":
        if url is None:
            raise ExecutionError("Web origin is required.")
        url = endpoint(target, url)
    if words is not None:
        try:
            words = _validate_words(words)
        except (UnicodeError, ValueError) as exc:
            raise ExecutionError(f"Invalid wordlist: {exc}") from exc
    event_id = uuid.uuid4().hex
    snapshot = (
        root / "evidence" / f"gobuster-{event_id}-wordlist.txt" if words is not None else None
    )
    arguments = plan(tool, operation, url, snapshot)
    if (operation == "directories") != (words is not None):
        raise ExecutionError("Directory enumeration requires a validated wordlist.")
    timeout = 10 if operation == "version" else 30 if tool == "curl" else 600
    start = datetime.now(UTC).isoformat()
    try:
        record_event(
            root,
            {
                "event_id": event_id,
                "status": "started",
                "command": binary,
                "arguments": list(arguments),
                "tool": tool,
                "version": tool_version,
                "started_at": start,
                "target": target,
                "workspace": str(root),
                "operation": operation,
                "url": url,
                "timeout_seconds": timeout,
                "authorization": "confirmed" if authorized else None,
            },
            source_snapshot(),
        )
    except Exception as exc:
        raise ExecutionError(f"Cannot initialize audit; {tool} was not started: {exc}") from exc
    files = []
    if snapshot is not None:
        try:
            with snapshot.open("xb") as stream:
                stream.write(words or b"")
            files.append(
                {"type": "wordlist", "path": str(snapshot), "sha256": digest(words or b"")}
            )
        except OSError as exc:
            message = f"Cannot save wordlist evidence; {tool} was not started: {exc}"
            try:
                record_event(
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
    # Do not let proxy variables redirect requests outside the authorized origin.
    env = {
        key: value
        for key, value in os.environ.items()
        if key.casefold() not in {"http_proxy", "https_proxy", "all_proxy", "no_proxy"}
    }
    stdout, stderr, code, status, failure = b"", b"", None, "completed", None
    started = time.monotonic()
    process = None
    try:
        process = subprocess.Popen(
            [binary, *arguments],
            shell=False,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
        )
        stdout, stderr = process.communicate(timeout=timeout)
        stdout, stderr, code = _bytes(stdout), _bytes(stderr), process.returncode
        if code != 0:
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
    try:
        for label, data in (("stdout", stdout), ("stderr", stderr)):
            path = root / "evidence" / f"{tool}-{event_id}-{label}.bin"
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
                "version": stdout.decode("utf-8", errors="replace").splitlines()[0]
                if operation == "version" and code == 0 and stdout
                else tool_version,
                "error": failure,
            },
        )
    except Exception as exc:
        raise ExecutionError(
            f"{tool} finished, but audit/evidence recording failed: {exc}"
        ) from exc
    if failure:
        error = ExecutionError(failure + " Evidence: " + "; ".join(item["path"] for item in files))
        error.status = status
        raise error
    return Result(stdout, stderr, code, status, event_id, tuple(files))


def import_result(root: Path, tool: str, url: str, result: Result) -> int | None:
    if result.return_code != 0:
        raise ExecutionError(f"{tool} failed; its output was retained without import.")
    if tool == "gobuster" and not result.stdout.strip():
        return None
    try:
        if tool == "curl":
            observations = curl.parse(result.stdout, url, headers_only=True)
        elif tool == "gobuster":
            observations = gobuster.parse(result.stdout, url)
        else:
            raise ExecutionError("Unsupported web import.")
        path = Path(next(entry["path"] for entry in result.files if entry["type"] == "stdout"))
        identifier = save_import(root, tool, path, result.stdout, url, observations)
        record_event(
            root,
            {
                "event_id": result.event_id,
                "import_id": identifier,
                "import_sha256": digest(result.stdout),
                "import_status": "imported",
            },
        )
        return identifier
    except (ImportDataError, OSError, StopIteration) as exc:
        raise ExecutionError(f"{tool} output could not be imported: {exc}") from exc
