"""Process plumbing shared by every external tool: binary vetting, environment, bounded capture."""

import errno
import hashlib
import os
import shutil
import stat
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from pathlib import Path

# Output beyond the import limit could never be stored as evidence; a hostile or broken server
# must not be able to exhaust the memory of the machine that is auditing it.
MAX_OUTPUT = 50 * 1024 * 1024
STOP_TIMEOUT = 10
WATCH_INTERVAL = 0.5
PROXY_VARIABLES = frozenset({"http_proxy", "https_proxy", "all_proxy", "no_proxy"})
# Variables that would silently change what a tool loads or which data files it reads.
HIJACK_VARIABLES = frozenset(
    {"ld_preload", "ld_audit", "dyld_insert_libraries", "nmapdir", "curl_home", "hostaliases"}
)


class ExecutionError(Exception):
    """An operation could not safely execute or be recorded."""


class DependencyError(ExecutionError):
    """A required external tool is not installed."""


def clean_environment(extra: dict[str, str] | None = None) -> dict[str, str]:
    """Drop variables that could redirect requests or change which code or data a tool loads."""
    env = {
        key: value
        for key, value in os.environ.items()
        if key.casefold() not in PROXY_VARIABLES | HIJACK_VARIABLES
        and not key.upper().startswith("LDAP")
    }
    env.update(extra or {})
    return env


def vet(binary: str | None, tool: str) -> str:
    """Accept only an absolute executable path that other users cannot rewrite.

    ``shutil.which`` returns a relative path when PATH has a relative entry (or, on Windows, when
    the working directory holds a same-named file); running that would execute whatever happens
    to sit in the current directory.
    """
    if not binary:
        raise DependencyError(f"{tool} is not available on PATH.")
    if os.name == "posix" and os.geteuid() == 0:
        raise ExecutionError("External tools cannot be started by ZeroScope as root.")
    if not os.path.isabs(binary):
        raise ExecutionError(
            f"{tool} resolved to a relative path ({binary}); remove relative entries from PATH."
        )
    if os.name == "nt" and Path(binary).suffix.lower() != ".exe":
        raise ExecutionError("On Windows external tools must be executables, not command scripts.")
    try:
        mode = os.stat(binary).st_mode
    except OSError:
        return binary  # Not inspectable here; the audit records that it could not be hashed.
    if os.name != "nt" and mode & stat.S_IWOTH:
        raise ExecutionError(f"{tool} at {binary} is writable by every user; refusing to run it.")
    if os.name == "posix" and mode & (stat.S_ISUID | stat.S_ISGID):
        raise ExecutionError(f"{tool} has setuid or setgid permissions; refusing to run it.")
    if sys.platform.startswith("linux"):
        try:
            capability = os.getxattr(binary, "security.capability")
        except OSError as exc:
            if exc.errno not in (errno.ENODATA, errno.ENOTSUP, errno.EOPNOTSUPP):
                raise ExecutionError(f"Cannot inspect {tool} file capabilities: {exc}") from exc
        else:
            if capability:
                raise ExecutionError(f"{tool} has file capabilities; refusing to run it.")
    return binary


def locate(tool: str) -> str:
    return vet(shutil.which(tool), tool)


_IDENTITIES: dict[tuple[str, int, int], dict] = {}


def identify(binary: str) -> dict:
    """Real path and SHA-256 of the executable, so the audit names the exact program that ran."""
    try:
        real = os.path.realpath(binary)
        info = os.stat(real)
        key = (real, info.st_mtime_ns, info.st_size)
        if key not in _IDENTITIES:
            sha = hashlib.sha256()
            with open(real, "rb") as stream:
                for block in iter(lambda: stream.read(1 << 20), b""):
                    sha.update(block)
            _IDENTITIES[key] = {"binary_realpath": real, "binary_sha256": sha.hexdigest()}
        return dict(_IDENTITIES[key])
    except OSError:
        return {"binary_realpath": None, "binary_sha256": None}


def _bytes(value: bytes | str | None) -> bytes:
    if isinstance(value, bytes):
        return value
    return (value or "").encode("utf-8", errors="replace")


def _stop(process, grace: float = 0) -> tuple[bytes, bytes]:
    """Stop a child. With ``grace``, ask it to end first (SIGTERM) and wait that long."""
    if grace:
        try:
            process.terminate()
            stdout, stderr = process.communicate(timeout=grace)
            return _bytes(stdout), _bytes(stderr)
        except (subprocess.TimeoutExpired, OSError, ValueError):
            pass  # still running, or not ours to signal: SIGKILL below
    try:
        process.kill()
    except OSError:
        pass  # The child may already have exited.
    try:
        # A surviving grandchild could hold the pipes open; never wait indefinitely.
        stdout, stderr = process.communicate(timeout=STOP_TIMEOUT)
        return _bytes(stdout), _bytes(stderr)
    except subprocess.TimeoutExpired as exc:
        return _bytes(exc.stdout), _bytes(exc.stderr)
    except (OSError, ValueError):
        return b"", b""


class Bounded:
    """A ``Popen`` whose stdout and stderr are captured up to ``limit`` bytes each.

    It offers the parts of the Popen interface ZeroScope uses. If the limit is exceeded the child
    is killed and ``overflow`` is set; what was read until then is kept as evidence. Objects that
    expose no pipes (test doubles) are used through their own ``communicate``.
    """

    def __init__(self, process, limit: int | None = None):
        self._process = process
        self.limit = MAX_OUTPUT if limit is None else limit
        self.overflow = False
        self.stopped = False  # the watcher asked for the child to be killed
        self._full = threading.Event()
        self._buffers = (bytearray(), bytearray())
        self._threads: list[threading.Thread] = []
        pipes = (getattr(process, "stdout", None), getattr(process, "stderr", None))
        self._piped = all(hasattr(pipe, "read") for pipe in pipes)
        if self._piped:
            for buffer, pipe in zip(self._buffers, pipes, strict=True):
                thread = threading.Thread(target=self._drain, args=(buffer, pipe), daemon=True)
                thread.start()
                self._threads.append(thread)

    def _drain(self, buffer: bytearray, pipe) -> None:
        reader = getattr(pipe, "read1", pipe.read)
        try:
            while chunk := reader(65536):
                room = self.limit - len(buffer)
                if len(chunk) > room:
                    buffer += chunk[: max(room, 0)]
                    self.overflow = True
                    self._full.set()
                    return
                buffer += chunk
        except (OSError, ValueError):
            return

    @property
    def returncode(self):
        return self._process.returncode

    def kill(self) -> None:
        self._process.kill()

    def terminate(self) -> None:
        """SIGTERM, which sudo relays to the command it runs; SIGKILL would orphan it."""
        getattr(self._process, "terminate", self._process.kill)()

    @property
    def draining(self) -> bool:
        """A process (a grandchild, such as the Nmap that sudo started) still holds the pipes."""
        return any(thread.is_alive() for thread in self._threads)

    def communicate(
        self,
        timeout: float | None = None,
        watch: Callable[[bytes, bytes], bool] | None = None,
    ) -> tuple[bytes, bytes]:
        """Wait for the child. ``watch`` sees the output so far and may ask to stop it."""
        if not self._piped:
            stdout, stderr = self._process.communicate(timeout=timeout)
            if watch is not None:
                self.stopped = watch(_bytes(stdout), _bytes(stderr))
            return stdout, stderr
        deadline = None if timeout is None else time.monotonic() + timeout
        due = time.monotonic() + WATCH_INTERVAL
        while self._process.poll() is None:
            if watch is not None and time.monotonic() >= due:
                due = time.monotonic() + WATCH_INTERVAL
                self.stopped = watch(*self._buffers)
            if self._full.is_set() or self.stopped:
                try:
                    self._process.kill()
                except OSError:
                    pass
                break
            if deadline is not None and time.monotonic() >= deadline:
                raise subprocess.TimeoutExpired(
                    self._process.args,
                    timeout,
                    output=bytes(self._buffers[0]),
                    stderr=bytes(self._buffers[1]),
                )
            self._full.wait(0.05)
        self._process.wait()
        end = time.monotonic() + STOP_TIMEOUT
        for thread in self._threads:
            thread.join(max(0.0, end - time.monotonic()))
        return bytes(self._buffers[0]), bytes(self._buffers[1])
