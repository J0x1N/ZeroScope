"""Private local audit records and reusable execution event infrastructure."""

import hashlib
import json
import os
import sys
import threading
import time
import uuid
from contextlib import contextmanager, redirect_stderr, redirect_stdout
from contextvars import ContextVar
from datetime import UTC, datetime
from importlib.metadata import distribution, version
from pathlib import Path

from typer.core import TyperGroup

from zeroscope.core import filelock
from zeroscope.core.privacy import open_private, private_directory, reject_symlinks
from zeroscope.storage.database import list_rows
from zeroscope.ui.terminal import ColorMode, command_color, plain_terminal_text

_REPORT_ATTEMPT: ContextVar[str | None] = ContextVar("report_attempt", default=None)


@contextmanager
def report_attempt(identifier: str):
    """Associate recorded tool evidence with the current report attempt."""
    token = _REPORT_ATTEMPT.set(identifier)
    try:
        yield
    finally:
        _REPORT_ATTEMPT.reset(token)


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def source_snapshot() -> dict[str, bytes]:
    """Capture the installed package files and its project declaration when available."""
    package = Path(__file__).resolve().parents[1]
    result = {
        "src/zeroscope/" + path.relative_to(package).as_posix(): path.read_bytes()
        for path in sorted(package.rglob("*.py"))
        if not path.is_symlink() and "__pycache__" not in path.parts
    }
    project = package.parent.parent / "pyproject.toml"
    if project.is_file() and not project.is_symlink():
        result["pyproject.toml"] = project.read_bytes()
    metadata = distribution("zeroscope").read_text("METADATA")
    if metadata:
        result["distribution/METADATA"] = metadata.encode("utf-8")
    return result


def installation_type() -> str:
    """Use PEP 610 metadata to distinguish editable from installed distributions."""
    try:
        direct_url = distribution("zeroscope").read_text("direct_url.json")
        if direct_url:
            data = json.loads(direct_url)
            return "editable" if data.get("dir_info", {}).get("editable") else "installed"
        return "installed"
    except (OSError, ValueError, TypeError):
        return "unknown"


def fingerprint(snapshot: dict[str, bytes]) -> str:
    manifest = "".join(f"{digest(data)}  {name}\n" for name, data in sorted(snapshot.items()))
    return digest(manifest.encode("utf-8"))


def record_event(root: Path, event: dict, snapshot: dict[str, bytes] | None = None) -> None:
    """Store a private event. Future execution engines may provide the same event fields."""
    directory = root / ".zeroscope" / "audit"
    private_directory(directory.parent)
    private_directory(directory)
    if snapshot is not None:
        identity = fingerprint(snapshot)
        archive = directory / "sources" / identity
        for name, data in snapshot.items():
            if Path(name).is_absolute() or ".." in Path(name).parts:
                raise OSError("Unsafe audit source path")
            path = archive / name
            private_directory(path.parent)
            reject_symlinks(path)
            if not path.exists():
                with open_private(path) as stream:
                    stream.write(data)
            elif digest(path.read_bytes()) != digest(data):
                raise OSError("Stored audit source snapshot failed verification")
        event["source_fingerprint"] = identity
    if identifier := _REPORT_ATTEMPT.get():
        event = {**event, "report_attempt": identifier}
    line = json.dumps(event, ensure_ascii=False, sort_keys=True) + "\n"
    _append(directory / "events.jsonl", line.encode("utf-8", errors="backslashreplace"))


_APPEND = threading.Lock()


def _append(path: Path, line: bytes) -> None:
    """Append one record in a single write, then force it to disk.

    Writers are serialized (threads and processes) so records never interleave. A previous crash
    can leave a line without its terminator; the new record then starts on a fresh line instead
    of being glued to the damaged one.
    """
    with _APPEND, open_private(path.with_name("events.lock"), append=True) as guard:
        filelock.acquire(guard, wait=True)
        try:
            with open_private(path, append=True) as stream:
                descriptor = stream.fileno()
                if os.fstat(descriptor).st_size:
                    os.lseek(descriptor, -1, os.SEEK_END)
                    if os.read(descriptor, 1) != b"\n":
                        line = b"\n" + line
                view = memoryview(line)
                while view:
                    written = os.write(descriptor, view)
                    if written <= 0:
                        raise OSError("Audit write made no progress")
                    view = view[written:]
                os.fsync(descriptor)
        finally:
            filelock.release(guard)


def read_records(root: Path) -> list[dict]:
    """Return individual records; damaged lines are reported, never dropped silently.

    Only a line feed ends a record: str.splitlines() would also split on U+2028, U+0085 and
    similar characters that tool output may legitimately contain.
    """
    path = root / ".zeroscope" / "audit" / "events.jsonl"
    if not path.exists():
        return []
    events = []
    for number, raw in enumerate(path.read_bytes().split(b"\n"), 1):
        if not raw.strip():
            continue
        try:
            event = json.loads(raw.decode("utf-8"))
            if not isinstance(event, dict):
                raise ValueError("not an object")
        except ValueError:
            events.append(
                {
                    "status": "malformed-audit-line",
                    "line": number,
                    "bytes": len(raw),
                    "sha256": digest(raw),
                }
            )
            continue
        events.append(event)
    return events


def read_events(root: Path) -> list[dict]:
    """Combine records for each operation for display, keeping malformed lines visible."""
    events = []
    pending = {}
    for event in read_records(root):
        event_id = event.get("event_id")
        if isinstance(event_id, str) and event_id and event_id in pending:
            pending[event_id].update(event)
        else:
            events.append(event)
            if isinstance(event_id, str) and event_id:
                pending[event_id] = event
    return events


class _Tee:
    """Mirror a text stream and keep only what the stream actually accepted."""

    def __init__(self, stream):
        self.stream = stream
        self.parts: list[str] = []

    def write(self, text):
        if isinstance(text, str):
            self.parts.append(text)
            return self.stream.write(text)
        # Click probes streams with write(b""). A text stream rejects it and nothing was
        # written, so nothing may be recorded. Bytes that are accepted are retained.
        written = self.stream.write(text)
        if text:
            self.parts.append(bytes(text).decode("utf-8", errors="backslashreplace"))
        return written

    def flush(self):
        return self.stream.flush()

    def __getattr__(self, name):
        return getattr(self.stream, name)


def _option(args: list[str], long: str, short: str | None = None) -> str | None:
    for index, value in enumerate(args):
        if value == long or value == short:
            return args[index + 1] if index + 1 < len(args) else None
        if value.startswith(long + "="):
            return value.split("=", 1)[1]
    return None


class _CommandAudit:
    """One CLI invocation, recorded in every workspace it is attached to."""

    def __init__(
        self, args: list[str], command_args: list[str], stdout: _Tee, stderr: _Tee, log=None
    ):
        self.log = log  # the --tee copy of the console, when there is one
        self.args = args
        self.command_args = command_args
        self.stdout = stdout
        self.stderr = stderr
        self.event_id = uuid.uuid4().hex
        self.started_at = datetime.now(UTC).isoformat()
        self.clock = time.monotonic()
        self.roots: list[Path] = []
        self.import_ids: dict[Path, list[int]] = {}
        self.generated: dict[Path, list[dict]] = {}

    def attach(self, root: Path) -> None:
        """Persist the start event; a failure must prevent the operation."""
        if root in self.roots:
            return
        snapshot = source_snapshot()
        previous = next(
            (
                e.get("source_fingerprint")
                for e in reversed(read_events(root))
                if e.get("source_fingerprint")
            ),
            None,
        )
        identity = fingerprint(snapshot)
        record_event(
            root,
            {
                "event_id": self.event_id,
                "status": "started",
                "command": "zeroscope",
                "arguments": self.args,
                "started_at": self.started_at,
                "workspace": str(root),
                "target": _option(self.args, "--target"),
                "tool": "ZeroScope",
                "version": version("zeroscope"),
                "installation_type": installation_type(),
                "previous_source_fingerprint": previous,
                "source_changed": previous is not None and previous != identity,
                "stdout": "",
                "stderr": "",
                "return_code": None,
                **self._console_copy("started"),
            },
            snapshot,
        )
        self.roots.append(root)

    def _console_copy(self, phase: str) -> dict:
        """Where the --tee copy is. It is derived text, outside the workspace and the audit."""
        if self.log is None:
            return {}
        details = {"path": str(self.log.path), "derived": True, "ansi_removed": True}
        if phase == "finished":
            details = self.log.summary()
        return {"console_copy": details}

    def finish(self, status: str, exit_code: int) -> list[str]:
        """Record completion everywhere and report every failure to the caller."""
        problems = []
        for root in self.roots:
            try:
                evidence, evidence_error = [], None
                try:
                    if (root / ".zeroscope" / "workspace.json").is_file():
                        evidence = [
                            {"id": row[0], "sha256": row[4]} for row in list_rows(root, "imports")
                        ]
                except Exception as exc:
                    evidence_error = f"Cannot list evidence: {exc}"
                    problems.append(evidence_error)
                generated = list(self.generated.get(root, ()))
                output = _option(self.args, "--output", "-o")
                if exit_code == 0 and output:
                    path = Path(output).expanduser()
                    if path.is_file() and not path.is_symlink():
                        generated.append(
                            {"path": str(path.resolve()), "sha256": digest(path.read_bytes())}
                        )
                target = _option(self.args, "--target")
                if (
                    target is None
                    and len(self.command_args) > 2
                    and self.command_args[:2] == ["target", "show"]
                ):
                    target = self.command_args[2]
                event = {
                    "event_id": self.event_id,
                    "status": "audit-incomplete" if evidence_error else status,
                    "duration_seconds": round(time.monotonic() - self.clock, 6),
                    "stdout": plain_terminal_text("".join(self.stdout.parts)),
                    "stderr": plain_terminal_text("".join(self.stderr.parts)),
                    "return_code": exit_code,
                    "evidence": evidence,
                    "generated_files": generated,
                    **self._console_copy("finished"),
                }
                if self.import_ids.get(root):
                    event["import_ids"] = list(self.import_ids[root])
                if target is not None:
                    event["target"] = target
                if evidence_error:
                    event["audit_error"] = evidence_error
                record_event(root, event)
            except Exception as exc:
                problems.append(str(exc))
        return problems


_ACTIVE: _CommandAudit | None = None


def attach_command_audit(root: Path) -> None:
    """Associate the running CLI invocation with a workspace selected after startup."""
    if _ACTIVE is not None:
        _ACTIVE.attach(root.expanduser().resolve())


def link_command_import(root: Path, import_id: int) -> None:
    """Link an import to the CLI invocation that actually created it."""
    if _ACTIVE is not None:
        root = root.expanduser().resolve()
        _ACTIVE.import_ids.setdefault(root, []).append(import_id)


def link_command_output(root: Path, path: Path) -> None:
    """Record a locally written output whose destination was chosen by the command."""
    if _ACTIVE is not None:
        reject_symlinks(path)
        _ACTIVE.generated.setdefault(root.resolve(), []).append(
            {"path": str(path.resolve()), "sha256": digest(path.read_bytes())}
        )


# These commands may select or create their workspace after argument parsing.
SELECTING_COMMANDS = frozenset({"scan", "web", "tls", "banner", "smb", "dns", "ldap", "udp"})
AUDIT_FAILURE_EXIT = 3


class AuditedGroup(TyperGroup):
    """Record workspace commands once, without recording the audit export itself."""

    def main(self, args=None, **kwargs):
        args = list(sys.argv[1:] if args is None else args)
        # Inspect the root presentation option before Click renders help or dispatches. Click
        # still validates its value and placement, and the audit retains the original arguments.
        index = 0
        mode = ColorMode.AUTO
        tee = None
        while index < len(args):
            option, separator, value = args[index].partition("=")
            if option not in ("--color", "--tee"):
                break
            index += 1
            if not separator and index < len(args):
                value = args[index]
                index += 1
            if option == "--tee":
                tee = Path(value) if value else None
                continue
            try:
                mode = ColorMode(value)
            except ValueError:
                break
        if args[index : index + 1] == ["--"]:
            index += 1
        with command_color(mode, tee) as log:
            return self._audited_main(args, args[index:], log, **kwargs)

    def _audited_main(self, args: list[str], command_args: list[str], log=None, **kwargs):
        global _ACTIVE
        if command_args[:1] == ["audit"]:
            return super().main(args=args, **kwargs)
        workspace = _option(args, "--workspace", "-w")
        if (
            workspace is None
            and len(command_args) > 1
            and command_args[0] in {"init", "status"}
            and not command_args[1].startswith("-")
        ):
            workspace = command_args[1]
        requested = Path(workspace or ".").expanduser().absolute()
        try:
            reject_symlinks(requested)
        except OSError as exc:
            print(f"Error: unsafe workspace path: {exc}", file=sys.stderr)
            raise SystemExit(1) from exc
        root = requested.resolve()
        auditing = (root / ".zeroscope" / "workspace.json").is_file() or bool(
            command_args[:1] == ["init"] and "--help" not in command_args
        )
        # Without --workspace these commands report the directory they select themselves.
        selecting = bool(command_args and command_args[0] in SELECTING_COMMANDS)
        if not auditing and not selecting:
            return super().main(args=args, **kwargs)
        stdout, stderr = _Tee(sys.stdout), _Tee(sys.stderr)
        session = _CommandAudit(args, command_args, stdout, stderr, log)
        if auditing:
            try:
                session.attach(root)
            except Exception as exc:
                print(
                    f"Error: cannot initialize audit; command was not started: {exc}",
                    file=sys.stderr,
                )
                raise SystemExit(1) from exc
        previous, _ACTIVE = _ACTIVE, session
        exit_code = 0
        status = "completed"
        try:
            with redirect_stdout(stdout), redirect_stderr(stderr):
                return super().main(args=args, **kwargs)
        except BaseException as exc:
            exit_code = getattr(exc, "exit_code", getattr(exc, "code", 1)) or 0
            if (
                isinstance(exc, KeyboardInterrupt)
                or exit_code in (130, -2)
                or "Aborted!" in "".join(stderr.parts)
            ):
                status = "interrupted"
            elif exit_code:
                status = "failed"
            raise
        finally:
            _ACTIVE = previous
            problems = session.finish(status, exit_code)
            if problems:
                print(
                    "Error: audit completion could not be recorded: "
                    + "; ".join(problems)
                    + ". This execution is NOT fully documented; review the audit trail.",
                    file=sys.stderr,
                )
                # Never report success for an execution whose record is incomplete.
                if exit_code == 0:
                    raise SystemExit(AUDIT_FAILURE_EXIT)
