"""One active execution per workspace; the operating system releases the lock on exit."""

from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from zeroscope.core import filelock
from zeroscope.execution.nmap import ExecutionError


@contextmanager
def execution_lock(root: Path) -> Iterator[None]:
    """Refuse concurrent network operations that would share evidence and limits."""
    with (root / ".zeroscope" / "execution.lock").open("a+b") as stream:
        try:
            filelock.acquire(stream, wait=False)
        except OSError as exc:
            raise ExecutionError(
                "Another ZeroScope execution is active in this workspace; wait for it to finish."
            ) from exc
        try:
            yield
        finally:
            filelock.release(stream)
