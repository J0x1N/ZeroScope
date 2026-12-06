"""Advisory whole-file locks that the operating system releases when the process exits."""

import os


def acquire(stream, *, wait: bool) -> None:
    """Lock the file exclusively. Without ``wait`` an already held lock raises OSError."""
    if os.name == "nt":
        import msvcrt

        stream.seek(0)
        # LK_LOCK retries for about ten seconds before failing; LK_NBLCK fails at once.
        msvcrt.locking(stream.fileno(), msvcrt.LK_LOCK if wait else msvcrt.LK_NBLCK, 1)
    else:
        import fcntl

        fcntl.flock(stream.fileno(), fcntl.LOCK_EX | (0 if wait else fcntl.LOCK_NB))


def release(stream) -> None:
    if os.name == "nt":
        import msvcrt

        stream.seek(0)
        msvcrt.locking(stream.fileno(), msvcrt.LK_UNLCK, 1)
    else:
        import fcntl

        fcntl.flock(stream.fileno(), fcntl.LOCK_UN)
