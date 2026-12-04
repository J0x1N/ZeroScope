"""Private local audit records and reusable execution event infrastructure."""

import hashlib
import json
import sys
import time
import uuid
from contextlib import redirect_stderr, redirect_stdout
from datetime import UTC, datetime
from importlib.metadata import distribution, version
from pathlib import Path

from typer.core import TyperGroup

from zeroscope.storage.database import list_rows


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
    directory.mkdir(parents=True, exist_ok=True)
    if snapshot is not None:
        identity = fingerprint(snapshot)
        archive = directory / "sources" / identity
        for name, data in snapshot.items():
            path = archive / name
            path.parent.mkdir(parents=True, exist_ok=True)
            if not path.exists():
                path.write_bytes(data)
            elif digest(path.read_bytes()) != digest(data):
                raise OSError("Stored audit source snapshot failed verification")
        event["source_fingerprint"] = identity
    with (directory / "events.jsonl").open("a", encoding="utf-8", newline="\n") as stream:
        stream.write(json.dumps(event, ensure_ascii=False, sort_keys=True) + "\n")


def read_events(root: Path) -> list[dict]:
    path = root / ".zeroscope" / "audit" / "events.jsonl"
    if not path.exists():
        return []
    events = []
    pending = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line:
            continue
        event = json.loads(line)
        event_id = event.get("event_id")
        if event_id and event_id in pending:
            pending[event_id].update(event)
        else:
            events.append(event)
            if event_id:
                pending[event_id] = event
    return events


class _Tee:
    def __init__(self, stream):
        self.stream = stream
        self.parts: list[str] = []

    def write(self, text):
        self.parts.append(text)
        return self.stream.write(text)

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


class AuditedGroup(TyperGroup):
    """Record workspace commands once, without recording the audit export itself."""

    def main(self, args=None, **kwargs):
        args = list(sys.argv[1:] if args is None else args)
        if args and args[0] == "audit" and "export" in args:
            return super().main(args=args, **kwargs)
        workspace = _option(args, "--workspace", "-w")
        if (
            workspace is None
            and args
            and args[0] in {"init", "status"}
            and len(args) > 1
            and not args[1].startswith("-")
        ):
            workspace = args[1]
        root = Path(workspace or ".").expanduser().resolve()
        auditing = (root / ".zeroscope" / "workspace.json").is_file() or bool(
            args and args[0] == "init" and "--help" not in args
        )
        if not auditing:
            return super().main(args=args, **kwargs)
        start = datetime.now(UTC).isoformat()
        clock = time.monotonic()
        stdout, stderr = _Tee(sys.stdout), _Tee(sys.stderr)
        event_id = uuid.uuid4().hex
        try:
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
                    "event_id": event_id,
                    "status": "started",
                    "command": "zeroscope",
                    "arguments": args,
                    "started_at": start,
                    "workspace": str(root),
                    "target": _option(args, "--target"),
                    "tool": "ZeroScope",
                    "version": version("zeroscope"),
                    "installation_type": installation_type(),
                    "previous_source_fingerprint": previous,
                    "source_changed": previous is not None and previous != identity,
                    "stdout": "",
                    "stderr": "",
                    "return_code": None,
                },
                snapshot,
            )
        except Exception as exc:
            print(
                f"Error: cannot initialize audit; command was not started: {exc}", file=sys.stderr
            )
            raise SystemExit(1) from exc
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
            raise
        finally:
            try:
                evidence = []
                if (root / ".zeroscope" / "workspace.json").is_file():
                    evidence = [
                        {"id": row[0], "sha256": row[4]} for row in list_rows(root, "imports")
                    ]
                generated = []
                output = _option(args, "--output", "-o")
                if exit_code == 0 and output:
                    path = Path(output).expanduser()
                    if path.is_file() and not path.is_symlink():
                        generated.append(
                            {"path": str(path.resolve()), "sha256": digest(path.read_bytes())}
                        )
                target = _option(args, "--target")
                if target is None and len(args) > 2 and args[:2] == ["target", "show"]:
                    target = args[2]
                record_event(
                    root,
                    {
                        "event_id": event_id,
                        "status": status,
                        "duration_seconds": round(time.monotonic() - clock, 6),
                        "target": target,
                        "stdout": "".join(stdout.parts),
                        "stderr": "".join(stderr.parts),
                        "return_code": exit_code,
                        "evidence": evidence,
                        "generated_files": generated,
                    },
                )
            except Exception as exc:
                print(f"Warning: audit completion could not be recorded: {exc}", file=sys.stderr)
