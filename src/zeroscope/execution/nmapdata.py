"""The data files ZeroScope gives Nmap for version detection and UDP scans.

``-sV`` runs the NSE scripts of the ``version`` category and Nmap documents no switch for that,
and some probes of ``nmap-service-probes`` do more than identify: they ask a service to compile,
print or open a session, or present a default community string. ``--datadir`` is the documented
way to replace data files, so ZeroScope builds a private directory with

* ``scripts/script.db`` listing no script, and
* a copy of the installed ``nmap-service-probes`` reduced to the reviewed probes below.

Nothing is written or modified by ZeroScope inside a probe: this only removes. Probes that a later
Nmap adds are left out until they are reviewed. UDP payloads come from the same file, so the same
copy decides what a UDP scan sends.
"""

import hashlib
import os
import shutil
from dataclasses import dataclass
from pathlib import Path

from zeroscope.execution.runtime import ExecutionError

PROBES_FILE = "nmap-service-probes"
MAX_PROBES_BYTES = 20 * 1024 * 1024
# Connection greeting, protocol negotiation, or a version/status/capability request.
TCP_PROBES = frozenset(
    """NULL GenericLines GetRequest HTTPOptions RTSPRequest RPCCheck DNSVersionBindReqTCP
    DNSStatusRequestTCP Hello Help SSLSessionReq TerminalServerCookie TLSSessionReq
    SSLv23SessionReq Kerberos SMBProgNeg X11Probe FourOhFourRequest LDAPSearchReq LDAPBindReq
    SIPOptions LANDesk-RC TerminalServer NotesRPC JavaRMI oracle-tns ms-sql-s ajp DNS-SD-TCP afp
    mongodb redis-server Memcache docker VersionRequest epmd giop ibm-db2-das minecraft-ping
    HELP4STOMP""".split()
)
# No community string, no file request, no access or routing request.
UDP_PROBES = frozenset(
    """RPCCheck DNSVersionBindReq DNSStatusRequest DNS-SD NBTStat NTPRequest NTP_REQ
    SNMPv3GetRequest LDAPSearchReqUDP SIPOptions Sqlping Kerberos NFSPROC_NULL""".split()
)
REVIEWED = {"TCP": TCP_PROBES, "UDP": UDP_PROBES}
SCRIPT_DB = "-- ZeroScope: no NSE script is available to this Nmap run.\n"


@dataclass(frozen=True)
class DataDirectory:
    path: Path
    source: str
    source_sha256: str
    kept: tuple[str, ...]
    removed: tuple[str, ...]

    def summary(self) -> dict:
        return {
            "datadir": str(self.path),
            "probes_source": self.source,
            "probes_source_sha256": self.source_sha256,
            "probes_kept": len(self.kept),
            "probes_removed": list(self.removed),
            "nse_scripts": "none",
        }


def locate(binary: str | None = None) -> Path:
    """The installed probes file that belongs to the Nmap on PATH."""
    binary = binary or shutil.which("nmap")
    candidates = []
    if os.environ.get("NMAPDIR"):
        candidates.append(Path(os.environ["NMAPDIR"]))
    if binary:
        folder = Path(binary).resolve().parent
        candidates += [folder, folder.parent / "share" / "nmap"]
    candidates += [Path("/usr/share/nmap"), Path("/usr/local/share/nmap")]
    for folder in candidates:
        path = folder / PROBES_FILE
        if path.is_file():
            return path
    raise ExecutionError(
        f"{PROBES_FILE} was not found next to Nmap; version detection and UDP scanning need it."
    )


def reduce(text: str) -> tuple[str, tuple[str, ...], tuple[str, ...]]:
    """Keep the header directives and the reviewed probe blocks only."""
    kept: list[str] = []
    removed: list[str] = []
    output: list[str] = []
    names: set[str] = set()
    blocks: list[tuple[bool, list[str]]] = [(True, [])]  # the header before the first probe
    for line in text.split("\n"):
        if line.startswith("Probe "):
            parts = line.split(" ", 3)
            if len(parts) < 4:
                raise ExecutionError(f"Unreadable {PROBES_FILE}: malformed Probe line.")
            protocol, name = parts[1], parts[2]
            keep = name in REVIEWED.get(protocol, frozenset())
            (kept if keep else removed).append(f"{protocol} {name}")
            if keep:
                names.add(name)
            blocks.append((keep, []))
        blocks[-1][1].append(line)
    if not any(item.startswith("TCP ") for item in kept):
        raise ExecutionError(f"Unreadable {PROBES_FILE}: no reviewed TCP probe in it.")
    for keep, lines in blocks:
        if not keep:
            continue
        for line in lines:
            if line.startswith("fallback "):
                # A fallback naming a removed probe would stop Nmap from loading the file.
                wanted = [name for name in line.split(None, 1)[1].split(",") if name in names]
                if wanted:
                    output.append("fallback " + ",".join(wanted))
            else:
                output.append(line)
    return "\n".join(output) + "\n", tuple(kept), tuple(removed)


def prepare(root: Path, binary: str | None = None) -> DataDirectory:
    """Write the private data directory for one workspace, replacing any earlier content."""
    source = locate(binary)
    try:
        with source.open("rb") as stream:
            raw = stream.read(MAX_PROBES_BYTES + 1)
        if len(raw) > MAX_PROBES_BYTES:
            raise ExecutionError(f"{source} is larger than {MAX_PROBES_BYTES} bytes.")
        text, kept, removed = reduce(raw.decode("latin-1").replace("\r\n", "\n"))
        directory = Path(root).resolve() / ".zeroscope" / "nmap-data"
        (directory / "scripts").mkdir(parents=True, exist_ok=True)
        (directory / "scripts" / "script.db").write_bytes(SCRIPT_DB.encode())
        (directory / PROBES_FILE).write_bytes(text.encode("latin-1"))
    except OSError as exc:
        raise ExecutionError(f"Cannot prepare the Nmap data directory: {exc}") from exc
    return DataDirectory(directory, str(source), hashlib.sha256(raw).hexdigest(), kept, removed)
