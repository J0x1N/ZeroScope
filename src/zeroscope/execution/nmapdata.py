"""The data files ZeroScope gives Nmap for version detection.

``-sV`` runs the NSE scripts of the ``version`` category and Nmap documents no switch for that,
and some probes of ``nmap-service-probes`` do more than identify: they ask a service to compile,
print or open a session, or present a default community string. ``--datadir`` is the documented
way to replace data files, so ZeroScope builds a private directory with

* ``scripts/script.db`` listing no script,
* a copy of the installed ``nmap-service-probes`` reduced to the reviewed probes below, and
* copies of the listed reviewed data files (service tables, ``nse_main.lua`` and NSE libraries).
  Nmap may take files missing from that directory from the system.

Nothing is used unless the executable and every one of those files has the SHA-256 recorded for a
reviewed build (``execution.nmapreleases``), and the private directory holds exactly those files.

Nothing is written or modified by ZeroScope inside a probe: this only removes. Probes that a later
Nmap adds, or whose payload it changes (PAYLOADS), are left out until they are reviewed.

The UDP scan (``-sU``, with or without ``-sV``) uses the same directory. Since Nmap 7.94 both
scans take their payloads from the ``Probe`` lines of ``nmap-service-probes`` (the old
``nmap-payloads`` file is gone, and ``verify`` refuses one as unexpected), so only the reviewed
UDP probes below can be sent.

Which files Nmap reads is settled **before** it starts, not inferred from its output. It searches
``--datadir`` first, then ``NMAPDIR``, then ``~/.nmap`` of the user it runs as, then the
installation. ``restrict`` therefore requires the private directory to hold every data file Nmap
can request (``REQUIRED``), so that the search never goes past ``--datadir``, and refuses to run
if ``~/.nmap`` holds a data table the directory does not replace. ``NMAPDIR`` and the other
variables that redirect Nmap are removed from its environment. Nmap's own ``-v`` report is still
read after the run (``read_only_from``) as a second check, never as the only one.
"""

import hashlib
import os
import re
import shutil
import uuid
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

from zeroscope.core.privacy import open_private, private_directory
from zeroscope.execution.nmapreleases import RELEASES, Release
from zeroscope.execution.runtime import ExecutionError

PROBES_FILE = "nmap-service-probes"
SCRIPT_DB_FILE = "scripts/script.db"
# Data files at the top of Nmap's data directory; any other ``nmap-*`` file there is unexpected.
DATA_FILES = (
    "nmap-mac-prefixes",
    "nmap-os-db",
    "nmap-protocols",
    "nmap-rpc",
    PROBES_FILE,
    "nmap-services",
    "nmap.xsl",
    "nse_main.lua",
)
# Every data file Nmap can request for a port scan, version detection and NSE start-up (-sV
# always starts NSE). The private directory must hold all of them: whatever is missing from it
# would be looked for in ``NMAPDIR``, ``~/.nmap`` and the installation.
REQUIRED = (*DATA_FILES, SCRIPT_DB_FILE)
LIBRARY_DIR = "nselib"  # only its ``*.lua`` modules: its data files are read by scripts alone
MAX_FILE_BYTES = 20 * 1024 * 1024
SHOWN_PROBLEMS = 5
# What Nmap prints with -v about the tables and probes it loaded (output.cc, printdatafilepaths).
DATA_REPORT = re.compile(rb"^Read (data files from: |from )([^\r\n]*)", re.MULTILINE)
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
# SHA-256 of each reviewed ``Probe`` line as shipped with Nmap 7.94 and 7.991: the bytes a probe
# sends. A line that differs is a probe nobody has reviewed, so it is not used.
PAYLOADS = {
    "TCP DNS-SD-TCP": ("b34e9a9743ab25d40c418505882ffff3bf361e849894de4e1a30cfcaeea76492",),
    "TCP DNSStatusRequestTCP": (
        "d036e8ea18501f418edebe21f7ed56b5aaaf67011f0ee92ac25ed0be62e83d56",
    ),
    "TCP DNSVersionBindReqTCP": (
        "2f4641fbb2b77fc949219a743d3971e7e905037c21e5c516cfef38d648554039",
    ),
    "TCP FourOhFourRequest": ("5c4752a832e9e365fa3b7d644576fce74c58c462a90c0476ab318e55e2acf553",),
    "TCP GenericLines": ("567acb5dad4700bb84d6f33bae43f9b5b383954c013958eea4e704488d143bfe",),
    "TCP GetRequest": ("bab448902f8dfde7ae686aa03e4e64207daf807294080ac9de39238cef403593",),
    "TCP HELP4STOMP": ("234423792ac8d073bb8e3b800ea71a3b56db0f448e0d5e65cb96c7a8f9f2bdda",),
    "TCP HTTPOptions": ("6c2f43a1d75961d37e52a56f46acf62ffcc45f0f6031758d977536eae8521638",),
    "TCP Hello": ("69613abe020b2ba1cbac31b1af411e382fe6d1f3b17bedb819e9fd385c5a125d",),
    "TCP Help": ("d94f3bc3e96a7f1c337d359e58455bb60577fc6229dd2224712dab9e5a5ed7f7",),
    "TCP JavaRMI": ("459f9d011cdf861e98bff6b87e313dffbe2b4a985d661e2722bcd8b8a4e289cd",),
    "TCP Kerberos": ("0a767c79a3dcdf8ef46ffe61ace879ec6ae7c85504b6538e8f3bcdede44c96b9",),
    "TCP LANDesk-RC": ("88acafea09642dc067f185844677311040dde60223879af6b26aa3c76dbfaa60",),
    "TCP LDAPBindReq": ("6ab6adccc9ea13126b1abcc93e6a87b73eac2f9b15a0393b5b630a232bbebfb6",),
    "TCP LDAPSearchReq": ("3338d9304a70e2dba505592e246cbabbfdb7d0fe15fad0b1a01a08bb0bf971b0",),
    "TCP Memcache": ("a191502fb92febbae47d8e91ab5f368a104c1e5bb5ff0bd3ef547e5f0bc8c5a9",),
    "TCP NULL": ("51ad56a6d631260d167bc8c6f769c9e2b762d76454c84fdad03af70a431b42c1",),
    "TCP NotesRPC": ("74590500398fba05a99a5af764738b54723145453dd90fc3ba3caca21df806c1",),
    "TCP RPCCheck": ("fa0a6b412f3ef4e193354fd1fe22d3d9f5779868b88c8005c91ac791f4d90128",),
    "TCP RTSPRequest": ("e7524eb7ef1b5f2757387afe077c05793d79126dbbc88f024cb5867aed9f68e7",),
    "TCP SIPOptions": ("5e889ad1ee95b3d2a19ae94978cbc8bd96c13ece7e02627f5f4abc330b320b34",),
    "TCP SMBProgNeg": ("448afe9fbac946369e0c815a2f9e82dfe52c3c61ca2f63c92594ea48a487de8c",),
    "TCP SSLSessionReq": ("c5d9cdacd23d4fc827629b0b37ccfa1db336e80c8b19950cf01694cc1fcf1d6f",),
    "TCP SSLv23SessionReq": ("db9a8fb4303cfcf5ecb618169709714dacffdb2b0222683a1472d978bb610fd8",),
    "TCP TLSSessionReq": ("f47659b08fa53addeadf2267e85d0d060ef95564f0ef7ab0f07756bcde173982",),
    "TCP TerminalServer": ("54066ab23209b21ea18d0a396c13f0b70ef1bc299aa9d1f54efd4cc076f9b234",),
    "TCP TerminalServerCookie": (
        "a9a527e57192d05a4d957981835ec7572d94b746cd2a678d84cb6bde810de2a2",
    ),
    "TCP VersionRequest": ("28a664e490b8f035325496d3d09762efdb6b96cf23f5d7c0b41cde9238f54691",),
    "TCP X11Probe": ("dc826d52cb80d28eff26ea7ef146f1529a08df89961a9b6dcb9a6b04d981ad58",),
    "TCP afp": ("6286700c993a7acc6e3c4431e65e9516c834b7f8ce86fbd4070503a26c55d38d",),
    "TCP ajp": ("cc37cd408324a01582e65995a650aff429fbac33762539f4584141c38adccf67",),
    "TCP docker": ("adf725bbca8982cb810faf99427f512a3c47a71c70f6b286fe40f05af80b67db",),
    "TCP epmd": ("f992363032fbf0122432d2ed39cdf85e6c4c1f3de256641837506524d0f79c67",),
    "TCP giop": ("93e5df32c19106f15f001c832724daf2ab74f328bdc2db5053c83c7c13b8bb88",),
    "TCP ibm-db2-das": ("56c449f0b21025e1480e5120695cab8dccfdf66b5283d1e493c006a965f35fc4",),
    "TCP minecraft-ping": ("0a278d71690db15b7ffa1f11124be137b509797c90d159d6d6a92df9d29ab024",),
    "TCP mongodb": ("e0f50f00a3dfabe208fe87a71f5ca403bf79b7cf0445d4beda91f3deda935413",),
    "TCP ms-sql-s": ("91c4df1d122d5c43e543460ac31f2283f6aebc777e8e6b727e405d29ae366008",),
    "TCP oracle-tns": (
        "29a8828ad6dced7e2600e9380c2b2e04c361962218165aec80c34da5a46e46a9",
        "ee9d5efaea03fa5b50d87ef4ceddb4c8f5ee7737252a982940895e040a96597d",
    ),
    "TCP redis-server": ("bbebe36d522798cd8d1c4295c30e1667cfe65690f70245b54361b1156d7fb1d9",),
    "UDP DNS-SD": ("63e7c39536fe30d316eafdfa06fee0179f7d031b7f3b602828ed7959c9c8945c",),
    "UDP DNSStatusRequest": ("bb03686f95283796794d252158877cf037eab68bccd9cd42395780747e2d50e5",),
    "UDP DNSVersionBindReq": ("57e02f86515381940c717b9a29ddf22b5b063a7b158feff6515286f0d63b6009",),
    "UDP Kerberos": ("1e03a37c54d3d5de69a6f87c59d6469c986828e0eb136803987e2c0fc3ba4299",),
    "UDP LDAPSearchReqUDP": ("5a71169f70500f23aa3dea709fa66038ce3c028b42de4cc0671090ecb16da109",),
    "UDP NBTStat": ("1725cb22bd8bbe23145201013d40cf5bb867ca19fa1367edd306f4aa0bb79dc9",),
    "UDP NFSPROC_NULL": ("96a74e56260a8ebfc4a35779994af5e0e3c26f5e0781fbdc0e014852a2ac1b1e",),
    "UDP NTPRequest": ("8b9867f21b85fd2b6048019ac37716cd056d2773585f331a70c48791070d1408",),
    "UDP NTP_REQ": ("2223fd6826c224dd1ae34952d5d6ff33b10abb39a2d402460a138ff2376b0ea0",),
    "UDP RPCCheck": ("746da373cf2160d89f39b09d73e3b16f60ecd12e7fc0b9c23ddea8511c7e02f6",),
    "UDP SIPOptions": ("7a302945b38a8d75b7b8a4ff9478ba586c645a12d1ea68c1a2f47074ec780d5b",),
    "UDP SNMPv3GetRequest": ("29badaa48668932f264788c164839b19a3eb195ff9fd1ab8bc0c2973905798e1",),
    "UDP Sqlping": ("05e5e2ef962d216f8cac1ba9d8e038569d24d0cc029348e5c29b3a8490c8fc3e",),
}
SCRIPT_DB = "-- ZeroScope: no NSE script is available to this Nmap run.\n"


class IntegrityError(ExecutionError):
    """Nmap, or a file it would read, is not exactly what was reviewed."""


@dataclass(frozen=True)
class Installation:
    """An installed Nmap whose executable and data files match at least one reviewed release."""

    releases: tuple[Release, ...]
    data_root: Path

    @property
    def release(self) -> Release:
        return self.releases[0]

    def check_version(self, line: str) -> Release:
        """The reviewed release that Nmap's own version line names."""
        found = re.match(r"Nmap version (\S+)", line)
        reported = found.group(1) if found else None
        for release in self.releases:
            if release.version == reported:
                return release
        expected = " or ".join(sorted({release.version for release in self.releases}))
        raise IntegrityError(
            f"Nmap reports {line.strip()!r}, but its files are the reviewed ones of version "
            f"{expected}."
        )


@dataclass(frozen=True)
class DataDirectory:
    path: Path
    source: str
    source_sha256: str
    kept: tuple[str, ...]
    removed: tuple[str, ...]
    probes_sha256: str = ""
    script_db_sha256: str = ""
    release: str = ""
    version: str = ""
    programs: Mapping[str, str] = field(default_factory=dict)
    files: Mapping[str, str] = field(default_factory=dict)

    @property
    def changed(self) -> tuple[str, ...]:
        """Reviewed probes whose payload is no longer the reviewed one."""
        return tuple(name for name in self.removed if name in PAYLOADS)

    def summary(self) -> dict:
        library = {n: h for n, h in self.files.items() if n.startswith(f"{LIBRARY_DIR}/")}
        return {
            "datadir": str(self.path),
            "reviewed_release": self.release,
            "reviewed_version": self.version,
            "programs": dict(self.programs),
            "files": {n: h for n, h in self.files.items() if n not in library},
            "library_files": len(library),
            "library_sha256": tree_digest(library),
            "probes_source": self.source,
            "probes_source_sha256": self.source_sha256,
            "probes_kept": len(self.kept),
            "probes_removed": list(self.removed),
            "probes_changed_since_review": list(self.changed),
            "probes_sha256": self.probes_sha256,
            "script_db_sha256": self.script_db_sha256,
            "nse_scripts": "none",
        }


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def tree_digest(files: Mapping[str, str]) -> str:
    """One SHA-256 for a set of files, over their sorted ``sha256sum`` lines."""
    return _sha256("".join(f"{files[name]}  {name}\n" for name in sorted(files)).encode())


def _read(path: Path) -> bytes:
    try:
        with path.open("rb") as stream:
            data = stream.read(MAX_FILE_BYTES + 1)
    except OSError as exc:
        raise IntegrityError(f"Cannot read {path}: {exc}") from exc
    if len(data) > MAX_FILE_BYTES:
        raise IntegrityError(f"{path} is larger than {MAX_FILE_BYTES} bytes.")
    return data


def _differences(expected: Mapping[str, str], found: Mapping[str, str]) -> list[str]:
    problems = [f"missing file {name}" for name in sorted(set(expected) - set(found))]
    problems += [
        f"modified file {name} (reviewed SHA-256 {expected[name]}, found {found[name]})"
        for name in sorted(set(expected) & set(found))
        if expected[name] != found[name]
    ]
    return problems + [f"unexpected file {name}" for name in sorted(set(found) - set(expected))]


def _listed(problems: list[str]) -> str:
    more = len(problems) - SHOWN_PROBLEMS
    return "; ".join(problems[:SHOWN_PROBLEMS]) + (f"; and {more} more" if more > 0 else "")


def layout(binary: str) -> tuple[Path, dict[str, Path]]:
    """(data directory, program files) of one installation; the program that is run comes first.

    Only the directory that belongs to this executable is considered: neither ``NMAPDIR`` nor the
    usual system paths can point ZeroScope at other files.
    """
    real = Path(os.path.realpath(binary))
    folder = real.parent
    programs = {real.name: real}
    if (folder / PROBES_FILE).is_file():  # Windows installer: everything in one directory
        programs.update({path.name: path for path in sorted(folder.glob("*.dll"))})
        return folder, programs
    compiled = folder.parent / "lib" / "nmap" / "nmap"
    if compiled.is_file():  # Debian and Kali: ``bin/nmap`` is a launcher script for this one
        programs["../lib/nmap/nmap"] = compiled
    return folder.parent / "share" / "nmap", programs


def program_hashes(binary: str) -> dict[str, str]:
    """SHA-256 of every program file of an installation; unreadable ones are left out."""
    found = {}
    for name, path in layout(binary)[1].items():
        try:
            found[name] = _sha256(_read(path))
        except IntegrityError:
            continue
    return found


def inventory(binary: str) -> tuple[Path, dict[str, str], dict[str, str]]:
    """(data directory, program hashes, data file hashes) as installed now."""
    data_root, paths = layout(binary)
    programs = {name: _sha256(_read(path)) for name, path in paths.items()}
    names = {name for name in DATA_FILES if (data_root / name).is_file()}
    names |= {path.name for path in data_root.glob("nmap-*") if path.is_file()}
    names |= {f"{LIBRARY_DIR}/{path.name}" for path in (data_root / LIBRARY_DIR).glob("*.lua")}
    return data_root, programs, {n: _sha256(_read(data_root / n)) for n in sorted(names)}


def verify(binary: str | None) -> Installation:
    """Compare the installed Nmap with the reviewed releases. Nothing is executed."""
    if not binary:
        raise IntegrityError("Nmap is not available on PATH.")
    data_root, programs, data = inventory(binary)
    main = next(iter(programs))
    candidates = [r for r in RELEASES if r.programs.get(main) == programs[main]]
    reviewed = ", ".join(release.name for release in RELEASES)
    if not candidates:
        raise IntegrityError(
            f"{binary} is not a reviewed Nmap build (SHA-256 {programs[main]}). "
            f"Reviewed: {reviewed}."
        )
    results = [
        (release, _differences(release.programs, programs) + _differences(release.data, data))
        for release in candidates
    ]
    matching = tuple(release for release, problems in results if not problems)
    if not matching:
        release, problems = min(results, key=lambda item: len(item[1]))
        raise IntegrityError(
            f"The installation at {data_root} does not match the reviewed {release.name}: "
            f"{_listed(problems)}."
        )
    return Installation(matching, data_root)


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
            digest = hashlib.sha256(line.encode("latin-1")).hexdigest()
            keep = name in REVIEWED.get(protocol, frozenset()) and digest in PAYLOADS.get(
                f"{protocol} {name}", ()
            )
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


def _check_location(root: Path, directory: Path) -> None:
    """No link may lead the data directory, or the way to it, somewhere else."""
    for path in (root / ".zeroscope", directory.parent, directory):
        if os.path.lexists(path) and (not path.is_dir() or path.resolve() != path):
            raise IntegrityError(f"Unexpected Nmap data directory: {path} is not a plain folder.")


def check_directory(directory: Path, expected: Mapping[str, str]) -> None:
    """The private directory holds exactly the expected files, unchanged."""
    found = {}
    for folder, folders, files in os.walk(directory):
        for name in (*folders, *files):
            path = Path(folder) / name
            if path.resolve() != path:
                raise IntegrityError(f"Unexpected Nmap data directory: {path} is a link.")
        for name in files:
            path = Path(folder) / name
            found[path.relative_to(directory).as_posix()] = _sha256(_read(path))
    problems = _differences(expected, found)
    if problems:
        raise IntegrityError(
            f"ZeroScope's Nmap data directory {directory} is not what was prepared: "
            f"{_listed(problems)}. Review it, then delete it to have it rebuilt."
        )


def _create(directory: Path, contents: Mapping[str, bytes]) -> None:
    """Write the whole directory aside and rename it, so it never exists half written."""
    stage = directory.parent / f".new-{uuid.uuid4().hex[:8]}"
    try:
        for name, data in contents.items():
            path = stage / name
            private_directory(path.parent)
            with open_private(path) as stream:
                stream.write(data)
        os.rename(stage, directory)
    finally:
        if stage.exists():
            shutil.rmtree(stage, ignore_errors=True)


def prepare(
    root: Path, binary: str | None = None, version_line: str | None = None
) -> DataDirectory:
    """Verify the installation and return the private data directory, creating it if absent.

    The directory is named after its content, so a reviewed update gets a new one. An existing
    directory is never repaired: any difference refuses the run.
    """
    binary = binary or shutil.which("nmap")
    installation = verify(binary)
    release = installation.check_version(version_line) if version_line else installation.release
    contents = {}
    for name, expected in release.data.items():
        contents[name] = _read(installation.data_root / name)
        if _sha256(contents[name]) != expected:
            raise IntegrityError(f"{installation.data_root / name} changed while it was read.")
    source = contents[PROBES_FILE]
    text, kept, removed = reduce(source.decode("latin-1").replace("\r\n", "\n"))
    contents[PROBES_FILE] = text.encode("latin-1")
    contents[SCRIPT_DB_FILE] = SCRIPT_DB.encode()
    files = {name: _sha256(contents[name]) for name in sorted(contents)}
    base = Path(root).resolve()
    directory = base / ".zeroscope" / "nmap-data" / tree_digest(files)[:16]
    try:
        _check_location(base, directory)
        if not os.path.lexists(directory):
            private_directory(directory.parent)
            _create(directory, contents)
        check_directory(directory, files)
    except OSError as exc:
        raise IntegrityError(f"Cannot prepare the Nmap data directory: {exc}") from exc
    return DataDirectory(
        directory,
        str(installation.data_root / PROBES_FILE),
        _sha256(source),
        kept,
        removed,
        files[PROBES_FILE],
        files[SCRIPT_DB_FILE],
        release.name,
        release.version,
        dict(release.programs),
        files,
    )


def _user_data_dir() -> Path | None:
    """``~/.nmap`` of the user Nmap would run as, found as Nmap finds it (not from ``$HOME``)."""
    try:
        import pwd

        return Path(pwd.getpwuid(os.getuid()).pw_dir) / ".nmap"
    except (ImportError, KeyError):
        return None


def stray_user_files(data: DataDirectory, user_dir: Path | None) -> list[str]:
    """Data tables in ``~/.nmap`` that ``data`` does not replace: Nmap could read them instead.

    Only the tables Nmap fetches by name count. ``scripts/`` and ``nselib/`` there do not: Nmap
    reads scripts through ``scripts/script.db``, which is the private directory's empty one, and
    a library only when a script asks for it. Operators keep their own scripts there.
    """
    if user_dir is None or not user_dir.is_dir():
        return []
    try:
        names = {entry.name for entry in user_dir.iterdir() if entry.is_file()}
    except OSError:
        return []
    return sorted(
        name
        for name in names
        if (name.startswith("nmap-") or name in ("nse_main.lua", "nmap.xsl"))
        and name not in data.files
    )


def restrict(data: DataDirectory, *, user_dir: Path | None = None, inspect_user_dir: bool) -> dict:
    """Settle, before Nmap starts, that it can only read ZeroScope's reviewed data files.

    ``inspect_user_dir`` is False when Nmap will run as another user (root through sudo): that
    user's ``~/.nmap`` cannot be read here, is not writable by the user ZeroScope runs as, and
    sits behind ``--datadir`` anyway. Returns what was checked, for the audit.
    """
    missing = [name for name in REQUIRED if name not in data.files]
    if missing:
        raise IntegrityError(
            "ZeroScope's Nmap data directory lacks " + ", ".join(missing) + ", so Nmap could take "
            "them from elsewhere; the run was not started."
        )
    stray = stray_user_files(data, user_dir or _user_data_dir()) if inspect_user_dir else []
    if stray:
        raise IntegrityError(
            "~/.nmap holds data tables that ZeroScope's directory does not replace ("
            + _listed(stray)
            + "), so Nmap could read them instead of the reviewed ones; the run was not started."
        )
    return {
        "required_files": list(REQUIRED),
        "search_stops_at_datadir": True,
        "nmapdir_in_environment": False,
        "user_data_dir": "checked, nothing unshadowed"
        if inspect_user_dir
        else "not inspected: Nmap runs as another user",
    }


def _same_folder(reported: bytes, directory: Path) -> bool:
    expected = os.path.normcase(os.path.normpath(directory))
    for encoding in ("utf-8", "mbcs") if os.name == "nt" else ("utf-8",):
        text = reported.decode(encoding, errors="surrogateescape")
        if os.path.normcase(os.path.normpath(text)) == expected:
            return True
    return False


def read_only_from(report: bytes, directory: Path) -> bool:
    """Nmap's own ``-v`` report names this directory, and no other, for its data files."""
    lines = DATA_REPORT.findall(report)
    return (
        len(lines) == 1
        and lines[0][0] == b"data files from: "
        and _same_folder(lines[0][1], directory)
    )
