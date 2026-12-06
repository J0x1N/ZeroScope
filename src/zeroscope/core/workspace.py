"""Local workspace creation and inspection."""

import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, ValidationError

MARKER = Path(".zeroscope") / "workspace.json"
WORKSPACE_DIRECTORIES = ("results", "evidence", "reports")


class WorkspaceMetadata(BaseModel):
    model_config = ConfigDict(extra="forbid")

    format_version: Literal[1]
    created_at: datetime


class WorkspaceError(Exception):
    """A workspace could not be created or inspected."""


def harden(path: Path) -> None:
    """Make a workspace directory private to its owner (evidence can hold cookies or tokens)."""
    if os.name != "nt" and path.is_dir() and not path.is_symlink():
        try:
            path.chmod(0o700)
        except OSError:
            pass  # Not owned by this user, or on a file system without permissions.


def private_directory(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    harden(path)


def init_workspace(path: Path) -> Path:
    root = path.expanduser().resolve()
    marker = root / MARKER
    if marker.exists():
        raise WorkspaceError(f"A workspace already exists at {root}.")

    try:
        root.mkdir(parents=True, exist_ok=True)
        for directory in WORKSPACE_DIRECTORIES:
            private_directory(root / directory)
        private_directory(marker.parent)
        metadata = WorkspaceMetadata(format_version=1, created_at=datetime.now(UTC))
        with marker.open("x", encoding="utf-8") as file:
            file.write(metadata.model_dump_json(indent=2) + "\n")
    except OSError as exc:
        raise WorkspaceError(f"Cannot initialize workspace at {root}: {exc}") from exc
    return root


def inspect_workspace(path: Path) -> tuple[Path, WorkspaceMetadata, list[str]]:
    root = path.expanduser().resolve()
    marker = root / MARKER
    try:
        metadata = WorkspaceMetadata.model_validate_json(marker.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise WorkspaceError(f"No workspace found at {root}. Run 'zeroscope init' first.") from exc
    except (OSError, UnicodeError, ValidationError) as exc:
        raise WorkspaceError(f"Cannot read workspace at {root}: {exc}") from exc
    missing = [name for name in WORKSPACE_DIRECTORIES if not (root / name).is_dir()]
    return root, metadata, missing


def default_workspace(target: str, current: Path) -> Path:
    """Select the current workspace, or a stable per-target one independent of the directory."""
    if (current / MARKER).is_file():
        return current.resolve()
    base = os.environ.get("ZEROSCOPE_HOME")
    root = Path(base) if base else Path.home() / "zeroscope"
    return (root.expanduser() / ("ip-" + target.replace(":", "_"))).resolve()
