"""One active execution per workspace; the operating system releases the lock on exit."""

import os
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from zeroscope.execution.nmap import ExecutionError


def _acquire(stream) -> None:
    if os.name == "nt":
        import msvcrt

        stream.seek(0)
        msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
    else:
        import fcntl

        fcntl.flock(stream.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)


def _release(stream) -> None:
    if os.name == "nt":
        import msvcrt

        stream.seek(0)
        msvcrt.locking(stream.fileno(), msvcrt.LK_UNLCK, 1)
    else:
        import fcntl

        fcntl.flock(stream.fileno(), fcntl.LOCK_UN)


@contextmanager
def execution_lock(root: Path) -> Iterator[None]:
    """Refuse concurrent network operations that would share evidence and limits."""
    with (root / ".zeroscope" / "execution.lock").open("a+b") as stream:
        try:
            _acquire(stream)
        except OSError as exc:
            raise ExecutionError(
                "Another ZeroScope execution is active in this workspace; wait for it to finish."
            ) from exc
        try:
            yield
        finally:
            _release(stream)
