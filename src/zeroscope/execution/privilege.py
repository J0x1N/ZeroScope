"""Raw-socket privileges for the Nmap UDP scan, with the least privilege that works.

``nmap -sU`` needs raw sockets. ZeroScope itself never runs as root: Python, the workspace, the
database, the evidence and the reports stay with the ordinary user, and only the Nmap process
that needs privileges gets them. In order of preference:

1. ``root``: ZeroScope was started as root by the operator; nothing is added.
2. ``capabilities``: the installed Nmap program carries file capabilities that this module reads
   from the file system and checks can really apply (CAP_NET_RAW permitted and effective, inside
   the bounding set, no ``nosuid`` mount, no ``no_new_privs``). Nmap stays an ordinary user's
   process, started with ``--privileged``. Nothing is configured by ZeroScope.
3. ``sudo``: only that Nmap process is started as ``sudo -n -- nmap``. ZeroScope asks sudo whether
   it would run Nmap without a password and, if it would not, lets sudo ask on the terminal. The
   password is read by sudo, never by ZeroScope. No SUID bit and no sudoers rule is created.
4. ``windows``: no elevation; Nmap needs Npcap and the rights its installation requires.
5. ``none``: no privileges are available (``--no-sudo``, no sudo): the UDP scan is skipped and
   the reason is recorded.

sudo credentials are available to ZeroScope only while the UDP scan needs them: from the moment
sudo accepts them until the last elevated Nmap has started, then ones that ZeroScope obtained or
renewed are dropped (``sudo -k``); credentials the operator had already established are left
alone. The one renewal (``sudo -n -v`` every minute) runs only while the first elevated process
is running and a second one will follow, because that first process can outlast sudo's
``timestamp_timeout`` (15 minutes) and the second would otherwise need a second password. It never
runs during the TCP scan or the follow-up queries, and a started Nmap needs no credentials any
more: sudo has already checked them.
"""

import os
import stat
import struct
import subprocess
import sys
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from zeroscope.execution import runtime
from zeroscope.execution.runtime import ExecutionError

ROOT = "root"
CAPABILITIES = "capabilities"
SUDO = "sudo"
WINDOWS = "windows"
NONE = "none"
CHECK_TIMEOUT = 15
PROMPT_TIMEOUT = 300
RENEWAL_INTERVAL = 60
PROMPT = "[sudo] password for %u (ZeroScope, Nmap UDP scan only): "
CAP_NET_RAW = 13
VFS_CAP_FLAGS_EFFECTIVE = 0x000001


class PrivilegeError(ExecutionError):
    """Nmap cannot be given raw sockets in this run; nothing was sent."""


def interactive() -> bool:
    """A person is at a terminal on which sudo can ask for a password."""
    if os.name == "nt":
        return False
    try:
        return os.isatty(sys.stdin.fileno()) and os.isatty(sys.stderr.fileno())
    except (AttributeError, OSError, ValueError):
        return False


def file_capabilities(path: str | Path) -> int | None:
    """Permitted capability bits of a file whose effective flag is set; None if it has none."""
    try:
        data = os.getxattr(path, "security.capability")
    except (AttributeError, OSError):
        return None
    if len(data) < 12:
        return None
    magic = struct.unpack_from("<I", data)[0]
    if not magic & VFS_CAP_FLAGS_EFFECTIVE:
        return None  # permitted only: Nmap does not raise capabilities itself
    permitted = struct.unpack_from("<I", data, 4)[0]
    if len(data) >= 20:
        permitted |= struct.unpack_from("<I", data, 12)[0] << 32
    return permitted


def _process_status(field_name: str) -> str | None:
    try:
        with open("/proc/self/status", encoding="ascii", errors="replace") as stream:
            for line in stream:
                if line.startswith(field_name + ":"):
                    return line.split(":", 1)[1].strip()
    except OSError:
        return None
    return None


def capability_problem(binary: str) -> str | None:
    """Why file capabilities would not give the Nmap program raw sockets; None if they would.

    Read from the file system and /proc; nothing is executed. Linux only.
    """
    if not sys.platform.startswith("linux") or not hasattr(os, "getxattr"):
        return "file capabilities exist on Linux only"
    from zeroscope.execution import nmapdata

    paths = [str(path) for path in nmapdata.layout(binary)[1].values()]
    for path in paths[::-1]:  # the compiled program comes last, behind a launcher
        permitted = file_capabilities(path)
        if permitted is None or not permitted & (1 << CAP_NET_RAW):
            continue
        try:
            if os.statvfs(path).f_flag & os.ST_NOSUID:
                return f"{path} is on a nosuid file system, which ignores file capabilities"
        except OSError:
            return f"cannot inspect the file system of {path}"
        if _process_status("NoNewPrivs") == "1":
            return "this process runs with no_new_privs, which ignores file capabilities"
        bounding = _process_status("CapBnd")
        if bounding is None or permitted & ~int(bounding, 16):
            return "the file capabilities are outside this process's bounding set"
        return None
    return "the Nmap program has no effective CAP_NET_RAW file capability"


def sudo_problem(path: str) -> str | None:
    """Why this is not the system's sudo (root's setuid program); None if it is.

    The password is typed to this program, so it must be one that only root could have put there.
    """
    try:
        info = os.stat(path)
    except OSError as exc:
        return f"cannot inspect {path}: {exc}"
    if info.st_uid != 0 or not info.st_mode & stat.S_ISUID or info.st_mode & 0o022:
        return f"{path} is not a root-owned setuid program that only root can change"
    return None


def _quiet(command: list[str], timeout: float = CHECK_TIMEOUT) -> int | None:
    """Run one local sudo check without a terminal; None when it could not finish."""
    try:
        process = subprocess.Popen(
            command,
            shell=False,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            env=runtime.clean_environment(),
        )
    except OSError:
        return None
    try:
        process.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        process.kill()
        process.communicate()
        return None
    return process.returncode


@dataclass
class Elevation:
    """How the Nmap UDP processes get raw sockets, and the sudo credentials that come with it."""

    mode: str
    sudo: str | None = None
    note: str = ""
    arguments: tuple[str, ...] = ()  # Nmap options this mode needs (``--privileged``)
    authorized: bool = False  # sudo accepted the credentials in this run: dropped at release()
    prompted: bool = False  # sudo asked for the password during this run
    renewed: bool = False  # the renewal extended credentials during this run
    _stop: threading.Event = field(default_factory=threading.Event, repr=False)
    _thread: threading.Thread | None = field(default=None, repr=False)

    @property
    def usable(self) -> bool:
        return self.mode != NONE

    @property
    def prefix(self) -> tuple[str, ...]:
        """What precedes the Nmap command. ``-n``: sudo never prompts inside a running scan."""
        return (self.sudo, "-n", "--") if self.mode == SUDO and self.sudo else ()

    def summary(self) -> dict:
        found: dict = {"mode": self.mode, "note": self.note}
        if self.arguments:
            found["arguments"] = list(self.arguments)
        if self.mode == SUDO and self.sudo:
            identity = runtime.identify(self.sudo)
            found.update(
                command=list(self.prefix),
                sudo_realpath=identity["binary_realpath"],
                sudo_sha256=identity["binary_sha256"],
                password_prompted=self.prompted,
            )
        return found

    def allowed(self, binary: str) -> bool:
        """sudo would run this Nmap now without asking for a password. Local check only."""
        if self.mode != SUDO:
            return True
        return _quiet([self.sudo, "-n", "-l", "--", binary]) == 0

    def authorize(
        self,
        binary: str,
        *,
        can_ask: bool,
        before_prompt: Callable[[], None] | None = None,
    ) -> None:
        """Before any traffic: sudo must run Nmap without asking. Ask once, if allowed to."""
        if self.mode != SUDO:
            return
        if self.allowed(binary):
            self.authorized = True
            return
        if not can_ask:
            raise PrivilegeError(
                "sudo needs a password to run Nmap and there is no terminal to ask it on. Run "
                "`sudo -v` in this terminal first, run Nmap with file capabilities, or leave "
                "the UDP scan out (--no-udp)."
            )
        if before_prompt is not None:
            before_prompt()
        try:
            process = subprocess.Popen(
                [self.sudo, "-v", "-p", PROMPT], shell=False, env=runtime.clean_environment()
            )
        except OSError as exc:
            raise PrivilegeError(f"Cannot start sudo: {exc}") from exc
        try:
            process.communicate(timeout=PROMPT_TIMEOUT)
        except subprocess.TimeoutExpired as exc:
            process.kill()
            process.communicate()
            raise PrivilegeError("sudo waited too long for the password.") from exc
        except KeyboardInterrupt:
            process.kill()
            process.communicate()
            raise
        if process.returncode != 0:
            raise PrivilegeError("sudo did not accept the credentials.")
        self.prompted = self.authorized = True
        if not self.allowed(binary):
            self.release()
            raise PrivilegeError(
                f"sudo accepted the password but will not run {binary} without asking again "
                "(sudoers may not allow Nmap, or timestamp_timeout is 0)."
            )

    def hold(self) -> None:
        """Keep the sudo timestamp alive while the first elevated process runs.

        Called when that process has started and a second one will follow; ``release`` ends it.
        """
        if self.mode != SUDO or self._thread is not None:
            return
        self._stop.clear()
        command = [self.sudo, "-n", "-v"]

        def renew() -> None:
            while not self._stop.wait(RENEWAL_INTERVAL):
                if _quiet(command) != 0:
                    return
                self.renewed = True

        self._thread = threading.Thread(target=renew, name="sudo-renewal", daemon=True)
        self._thread.start()

    def release(self) -> None:
        """The last elevated process has started: stop renewing and drop the credentials."""
        self._stop.set()
        if self._thread is not None:
            self._thread.join(CHECK_TIMEOUT + 1)
            self._thread = None
        if self.authorized and self.sudo:
            self.authorized = False
            if self.prompted or self.renewed:
                _quiet([self.sudo, "-k"])


def resolve(binary: str | None, *, allow_sudo: bool = True) -> Elevation:
    """How the Nmap UDP processes will get raw sockets. Nothing is executed."""
    if os.name == "nt":
        npcap = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "Npcap"
        found = "Npcap found" if npcap.is_dir() else "Npcap not found"
        return Elevation(
            WINDOWS,
            note=f"Windows: {found}; Nmap needs Npcap and the rights its installation requires",
        )
    if os.geteuid() == 0:
        return Elevation(ROOT, note="ZeroScope was started as root; Nmap inherits raw sockets")
    problem = capability_problem(binary) if binary else "Nmap was not found"
    if problem is None:
        return Elevation(
            CAPABILITIES,
            note="Nmap has file capabilities (CAP_NET_RAW); it runs as you, without sudo",
            arguments=("--privileged",),
        )
    if not allow_sudo:
        return Elevation(NONE, note=f"--no-sudo and no file capabilities ({problem})")
    try:
        sudo = runtime.locate("sudo")
    except ExecutionError as exc:
        return Elevation(NONE, note=f"no file capabilities ({problem}) and {exc}")
    if distrust := sudo_problem(sudo):
        return Elevation(NONE, note=f"no file capabilities ({problem}) and {distrust}")
    return Elevation(
        SUDO,
        sudo=sudo,
        note=f"only the Nmap UDP process runs through sudo -n; no file capabilities ({problem})",
    )
