"""One execution per workspace and per target; the operating system releases locks on exit."""

import os
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from zeroscope.core import filelock
from zeroscope.core.workspace import private_directory
from zeroscope.execution.nmap import ExecutionError


@contextmanager
def _held(path: Path, busy: str) -> Iterator[None]:
    with path.open("a+b") as stream:
        try:
            filelock.acquire(stream, wait=False)
        except OSError as exc:
            raise ExecutionError(busy) from exc
        try:
            yield
        finally:
            filelock.release(stream)


@contextmanager
def execution_lock(root: Path) -> Iterator[None]:
    """Refuse concurrent network operations that would share evidence and limits."""
    with _held(
        root / ".zeroscope" / "execution.lock",
        "Another ZeroScope execution is active in this workspace; wait for it to finish.",
    ):
        yield


def lock_directory() -> Path:
    base = os.environ.get("ZEROSCOPE_HOME")
    return (Path(base) if base else Path.home() / "zeroscope").expanduser() / ".locks"


@contextmanager
def target_lock(target: str) -> Iterator[None]:
    """Keep two runs, even from different workspaces, from adding up their load on one address."""
    directory = lock_directory()
    path = directory / (target.replace(":", "_") + ".lock")
    try:
        private_directory(directory)
        path.touch(exist_ok=True)
    except OSError as exc:
        raise ExecutionError(
            f"Cannot create the per-target lock in {directory} ({exc}); "
            "set ZEROSCOPE_HOME to a directory you can write."
        ) from exc
    with _held(
        path,
        f"Another ZeroScope execution is already querying {target}; running both would add up "
        "their load. Wait for it to finish.",
    ):
        yield
