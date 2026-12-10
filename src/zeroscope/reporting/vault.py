"""Readable, collision-free folder names for the Obsidian export.

Each workspace keeps the internal identifier it always had (``workspace_identity``). The folder
that holds its notes is named after the workspace's only target (``192.0.2.10``, then
``192.0.2.10 (2)`` for the next distinct workspace with the same name, and so on) or, when it has
several targets, ``multi-target``: no target is ranked above another. A small
hidden marker inside the folder records which workspace owns it, so:

* exporting the same workspace again updates its own folder and never creates another one;
* two different workspaces never share a folder, whatever their address is;
* the folder can be renamed in Obsidian and is still recognised, because the marker moves with it;
* a folder without a valid marker is never adopted or overwritten.

Nothing here reads input as a path: names are rebuilt from a small safe alphabet.
"""

import hashlib
import json
import os
import re
import stat
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from ipaddress import IPv4Address, IPv6Address, ip_address
from pathlib import Path

from zeroscope.core import filelock
from zeroscope.core.observations import ImportDataError
from zeroscope.core.privacy import open_private, private_directory, reject_symlinks

MARKER = ".zeroscope-workspace.json"
LOCK = ".zeroscope-folders.lock"
MARKER_LIMIT = 4096
MAX_LABEL = 64
MAX_COPIES = 9999
# Windows refuses these names, with or without an extension.
RESERVED = frozenset(
    {"con", "prn", "aux", "nul"}
    | {f"com{n}" for n in range(1, 10)}
    | {f"lpt{n}" for n in range(1, 10)}
)
_SAFE = re.compile(r"[^A-Za-z0-9._-]+")
_IDENTITY = re.compile(r"[0-9a-f]{12}")


def workspace_identity(root: Path) -> str:
    """The internal workspace identifier. The algorithm is unchanged since the first release."""
    return hashlib.sha256(str(root).encode()).hexdigest()[:12]


def _address(value: str) -> IPv4Address | IPv6Address | None:
    try:
        return ip_address(value.partition("%")[0])
    except ValueError:
        return None


MULTI = "multi-target"


def primary_target(targets: set[str]) -> str | None:
    """The name a workspace's folder is built from; it never ranks targets against each other.

    One recorded target names the folder after it. Several targets have no "main" one, so they
    share the neutral name ``multi-target`` (numbered like any other when several workspaces
    collide). No targets at all gives ``None``, and the folder falls back to the internal id.
    """
    names = {item for item in targets if item}
    if len(names) > 1:
        return MULTI
    return next(iter(names), None)


def folder_label(target: str | None, identity: str) -> str:
    """A folder name that is valid on Windows, macOS and Linux, built from a safe alphabet."""
    text = (target or "").strip()
    address = _address(text) if text else None
    if address is not None:
        text = address.compressed
    text = _SAFE.sub("_", text.replace(":", "_"))
    # Trailing dots and spaces are invalid on Windows, and a leading dot hides the folder in
    # Obsidian; reserved device names break on Windows even with an extension.
    text = re.sub(r"_{4,}", "___", text)[:MAX_LABEL].strip(" .")
    if text.partition(".")[0].casefold() in RESERVED:
        text = "_" + text
    if not text or set(text) <= {"_", "-", "."}:
        return identity
    return text


def _candidate(label: str, number: int) -> str:
    return label if number == 1 else f"{label} ({number})"


def read_marker(folder: Path) -> dict | None:
    """The owner record of a folder, or None when there is no valid one. Never follows links."""
    path = folder / MARKER
    try:
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_size > MARKER_LIMIT:
            return None
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
        descriptor = os.open(path, flags)
        with os.fdopen(descriptor, "rb") as stream:
            record = json.loads(stream.read(MARKER_LIMIT + 1))
    except (OSError, ValueError):
        return None
    if (
        isinstance(record, dict)
        and record.get("format_version") == 1
        and isinstance(record.get("workspace_id"), str)
        and _IDENTITY.fullmatch(record["workspace_id"])
    ):
        return record
    return None


def _write_marker(folder: Path, identity: str, label: str, previous: str | None) -> None:
    record = {
        "format_version": 1,
        "workspace_id": identity,
        "label": label,
        "created_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "previous_folder": previous,
    }
    with open_private(folder / MARKER) as stream:
        stream.write((json.dumps(record, indent=2) + "\n").encode("utf-8"))


@contextmanager
def exclusive(workspaces: Path) -> Iterator[None]:
    """Serialize exports into one vault; the operating system releases the lock on exit."""
    try:
        private_directory(workspaces)
        stream = open_private(workspaces / LOCK, append=True)
    except OSError as exc:
        raise ImportDataError(f"Cannot prepare the vault folder: {exc}") from exc
    with stream:
        try:
            filelock.acquire(stream, wait=True)
        except OSError as exc:
            raise ImportDataError(
                "Another ZeroScope export is using this vault; wait for it to finish."
            ) from exc
        try:
            yield
        finally:
            filelock.release(stream)


def _children(workspaces: Path) -> Iterator[Path]:
    try:
        entries = sorted(workspaces.iterdir())
    except OSError as exc:
        raise ImportDataError(f"Cannot read the vault folder: {exc}") from exc
    for entry in entries:
        if entry.is_dir() and not entry.is_symlink():
            yield entry


def find_folder(workspaces: Path, identity: str) -> Path | None:
    """The folder whose marker names this workspace, wherever it was renamed to."""
    for entry in _children(workspaces):
        record = read_marker(entry)
        if record and record["workspace_id"] == identity:
            return entry
    return None


def legacy_folder(workspaces: Path, identity: str) -> Path | None:
    """The folder older versions created, named after the identifier, when it is still there."""
    path = workspaces / identity
    return path if path.is_dir() and not path.is_symlink() and not read_marker(path) else None


def claim(
    workspaces: Path,
    identity: str,
    target: str | None,
    *,
    migrate_legacy: bool = False,
) -> Path:
    """Return this workspace's folder, creating it under the next free name when it has none.

    Call it while holding ``exclusive``. Creating a directory is atomic, so even a process that
    ignored the lock could not obtain a name that is already taken.
    """
    existing = find_folder(workspaces, identity)
    if existing is not None:
        return existing
    old = legacy_folder(workspaces, identity)
    if old is not None and not migrate_legacy:
        return old
    label = folder_label(target, identity)
    for number in range(1, MAX_COPIES + 1):
        name = _candidate(label, number)
        path = workspaces / name
        try:
            reject_symlinks(path)
            if old is not None:
                # A rename keeps every note and every relative link exactly as it was, and the
                # marker records the old name so the step can be undone by renaming back.
                if path.exists():
                    continue
                old.rename(path)
                try:
                    _write_marker(path, identity, name, old.name)
                except BaseException:
                    path.rename(old)
                    raise
            else:
                path.mkdir(mode=0o700)
                try:
                    _write_marker(path, identity, name, None)
                except BaseException:
                    path.rmdir()
                    raise
        except FileExistsError:
            continue
        except OSError as exc:
            raise ImportDataError(f"Cannot create the workspace folder {name!r}: {exc}") from exc
        return path
    raise ImportDataError(f"Too many workspace folders named like {label!r}.")
