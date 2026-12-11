"""Port discovery, then identification of what listens on the open ports.

A full scan runs as consecutive blocks. Each finished block is imported at once, so an
interruption or a timeout loses at most one block, and everything else stays listed as not
examined: a port is only called closed when a probe of this run got that answer.
"""

import time
import uuid
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from rich.text import Text

from zeroscope.cli.session import ERRORS, Record, Session, say, warn
from zeroscope.core.observations import Observations
from zeroscope.execution import health, privilege, runtime, selection, sensitive
from zeroscope.execution import nmap as nmap_execution
from zeroscope.execution import ports as port_ranges
from zeroscope.overview import nmapinfo
from zeroscope.parsers import nmap
from zeroscope.reporting.audit import record_event
from zeroscope.storage.database import original_evidence
from zeroscope.ui import live
from zeroscope.ui.terminal import console, error_console, safe

MAX_CONSECUTIVE_FAILURES = 2  # two failed blocks in a row: the problem is not one block
CANARIES = 3  # open ports tried before concluding that the target stopped answering
NOT_A_SERVICE = frozenset({"", "unknown", "tcpwrapped"})
DETECTION_LABEL = f"nmap {nmap_execution.SERVICE_DETECTION}"


CHECKPOINT = "scan-checkpoint"  # audit record of the blocks finished so far


@dataclass
class Discovery:
    """What this run examined, what it did not, and what answered."""

    profile: str
    requested: port_ranges.Ranges  # empty for tcp-common: Nmap chooses the ports
    count: int
    examined: list[tuple[int, int]] = field(default_factory=list)
    suspect: list[tuple[int, int]] = field(default_factory=list)  # the target went silent
    imports: list[int] = field(default_factory=list)
    open: dict[int, str] = field(default_factory=dict)  # port -> label from the port number
    observed: int = 0  # ports Nmap listed one by one
    gave_up: bool = False
    stopped: str | None = None
    silent: bool = False  # the target stopped answering
    errors: list[str] = field(default_factory=list)
    tool_version: str | None = None
    detection: dict | None = None
    identified: dict[int, str] = field(default_factory=dict)  # port -> service that answered
    detections: list[int] = field(default_factory=list)  # every identification import

    @property
    def examined_count(self) -> int:
        return port_ranges.count(port_ranges.merge(self.examined))

    @property
    def pending(self) -> port_ranges.Ranges:
        return port_ranges.subtract(self.requested, [*self.examined, *self.suspect])

    @property
    def complete(self) -> bool:
        return not self.suspect and self.examined_count >= self.count

    def coverage_text(self) -> str:
        return f"{self.examined_count} of {self.count} ports examined"

    def summary(self) -> dict:
        """What the audit trail keeps about the coverage of this run."""
        return {
            "profile": self.profile,
            "requested": self.count,
            "examined": self.examined_count,
            "examined_ports": port_ranges.spell(port_ranges.merge(self.examined)),
            "not_examined_ports": port_ranges.spell(self.pending),
            "unreliable_ports": port_ranges.spell(port_ranges.merge(self.suspect)),
            "imports": list(self.imports),
            "gave_up": self.gave_up,
            "stopped": self.stopped,
            "tool_version": self.tool_version,
            "service_detection": {**(self.detection or {}), "imports": list(self.detections)}
            if self.detection or self.detections
            else None,
        }


def new(profile: str) -> Discovery:
    if profile == "tcp-full":
        return Discovery(profile, port_ranges.ALL, port_ranges.count(port_ranges.ALL))
    if profile == "tcp-basic":
        requested = port_ranges.from_ports(int(port) for port in nmap_execution.PORTS.split(","))
        return Discovery(profile, requested, port_ranges.count(requested))
    return Discovery(profile, (), 1000)


def blocks(profile: str) -> list[port_ranges.Ranges | None]:
    """The Nmap runs of one profile; None means the profile's own port selection."""
    if profile == "tcp-full":
        return list(port_ranges.split(port_ranges.ALL, nmap_execution.BLOCK_SIZE))
    return [None]


def restore(root: Path, target: str, previous: dict) -> Discovery:
    """Continue from what an earlier run recorded: its imports, open ports and identifications."""
    found = new(previous["profile"])
    try:
        found.examined = list(port_ranges.parse(previous.get("examined_ports") or ""))
    except ValueError as exc:
        raise nmap_execution.ExecutionError(f"The earlier run record is unreadable: {exc}") from exc
    found.imports = [int(item) for item in previous.get("imports") or ()]
    for identifier in found.imports:
        observations = nmap.parse(original_evidence(root, identifier))
        found.open.update(dict(selection.open_tcp_ports(observations, target)))
    detection = previous.get("service_detection") or {}
    single = [detection["import"]] if detection.get("import") else []
    found.detections = [int(item) for item in detection.get("imports") or single]
    for identifier in found.detections:
        found.identified.update(identified_services(original_evidence(root, identifier)))
    return found


def remaining(found: Discovery) -> list[port_ranges.Ranges | None]:
    """The Nmap runs still needed: only ports without a reliable answer."""
    if found.profile == "tcp-full":
        return list(port_ranges.split(found.pending, nmap_execution.BLOCK_SIZE))
    return [] if found.complete else [None]


def _progress(compact: bool, limit: int, what: str = "") -> Callable[[float], None]:
    """Report elapsed time against the time limit; sparsely when compact. No invented percentage."""
    reported = [0.0]

    def show(seconds: float) -> None:
        gap = 0 if not compact else 15 if seconds < 60 else 60
        if seconds - reported[0] >= gap - 1:
            reported[0] = seconds
            suffix = f" on {what}" if what else ""
            console.print(f"Nmap running{suffix}; elapsed {seconds:.0f}s (limit {limit}s).")

    return show


def _tally(xml: bytes, observations: Observations) -> str:
    """``3 open · 8189 closed``: listed ports plus the runs Nmap collapsed."""
    coverage = nmapinfo.parse(xml)
    counts = Counter(coverage.counts if coverage else {})
    counts.update(port.state for host in observations.hosts for port in host.ports)
    states = ("open", "closed", "filtered")
    shown = [f"{counts[state]} {state}" for state in states if counts[state]]
    return ", ".join(shown) or "no port listed"


def _failure(summary: str, exc: Exception) -> None:
    """What failed, then the reason on its own line so that it stays readable."""
    warn(summary)
    error_console.print(Text(safe(str(exc))))


def _list_ports(observations: Observations) -> None:
    """The verbose listing of every port Nmap reported individually."""
    ports = [port for host in observations.hosts for port in host.ports]
    listed = [port for port in ports if port.state != "closed"]
    for port in listed[:50]:
        say(
            f"{port.protocol}/{port.number}: {port.state}; "
            f"port-based service label: {port.service or 'unknown'}"
        )
    if len(listed) > 50:
        console.print(f"{len(listed) - 50} additional observations are available in the workspace.")
    if len(ports) > len(listed):
        console.print(f"{len(ports) - len(listed)} closed ports are retained in the inventory.")


def run(
    session: Session,
    target: str,
    profile: str,
    limits: nmap_execution.Limits,
    previous: dict | None = None,
) -> Discovery:
    """Examine the ports of a profile. Failures are recorded, never discard finished blocks."""
    found = restore(session.root, target, previous) if previous else new(profile)
    session.discovery = found
    label = f"nmap {profile}"
    started = time.monotonic()
    try:
        if not session.compact:
            console.print("Running local Nmap version check...")
        version = nmap_execution.detected_version(
            nmap_execution.run_operation(session.root, "version")
        )
        found.tool_version = version
        say(f"Running {profile} with {version}...")
        earlier = (previous or {}).get("tool_version")
        if earlier and earlier != version:
            warn(
                f"--resume: the earlier ports were examined with {earlier}, the rest with "
                f"{version}. Their records say which."
            )
        planned = remaining(found) if previous else blocks(profile)
        if previous:
            live.note(
                console,
                f"Resuming: {found.examined_count} of {found.count} ports were already examined; "
                f"{len(planned)} Nmap runs left.",
            )
        elif len(planned) > 1:
            live.note(
                console,
                f"All {found.count} ports in {len(planned)} blocks of "
                f"{nmap_execution.BLOCK_SIZE}; each finished block is saved at once.",
            )
        _run_blocks(session, found, target, planned, limits)
    except KeyboardInterrupt:
        found.stopped = "interrupted"
        detail = found.coverage_text() if len(blocks(profile)) > 1 else "Nmap was interrupted."
        session.records.append(Record(label, "interrupted", detail, time.monotonic() - started))
        _report_gaps(found)
        raise
    except ERRORS as exc:
        if getattr(exc, "status", None) == "interrupted":
            session.records.append(
                Record(label, "interrupted", str(exc), time.monotonic() - started)
            )
            warn(str(exc))
            raise KeyboardInterrupt from exc
        found.errors.append(str(exc))
        _failure("Nmap failed.", exc)
    _finish(session, found, label, time.monotonic() - started)
    return found


def _scan_block(
    session: Session,
    found: Discovery,
    target: str,
    block: port_ranges.Ranges | None,
    limits: nmap_execution.Limits,
):
    selected = nmap_execution.plan(target, found.profile, ports=block, limits=limits)
    what = f"ports {port_ranges.spell(block)}" if block else ""
    result = nmap_execution.run_operation(
        session.root,
        found.profile,
        target=target,
        tool_version=found.tool_version,
        authorized=True,
        progress=_progress(session.compact, nmap_execution.timeout_for(found.profile), what),
        ports=block,
        limits=limits,
    )
    session.files(result.files)
    return result, nmap_execution.import_result(session.root, selected, result)


def _run_blocks(
    session: Session,
    found: Discovery,
    target: str,
    planned: list[port_ranges.Ranges | None],
    limits: nmap_execution.Limits,
) -> None:
    index, failures, repeated = 0, 0, set()
    while index < len(planned):
        block = planned[index]
        what = f"ports {port_ranges.spell(block)}" if block else ""
        began = time.monotonic()
        try:
            result, import_id = _scan_block(session, found, target, block, limits)
        except ERRORS as exc:
            elapsed = time.monotonic() - began
            if getattr(exc, "status", None) == "interrupted":
                warn(str(exc))
                raise KeyboardInterrupt from exc
            _failure(f"Nmap failed{' on ' + what if what else ''}; elapsed {elapsed:.1f}s.", exc)
            found.errors.append(str(exc))
            failures += 1
            if failures >= MAX_CONSECUTIVE_FAILURES and index + 1 < len(planned):
                found.stopped = f"{failures} blocks in a row failed; the rest was not attempted"
                warn(found.stopped)
                return
            index += 1
            continue
        failures = 0
        elapsed = time.monotonic() - began
        observations = nmap.parse(result.stdout)
        found.open.update(dict(selection.open_tcp_ports(observations, target)))
        if len(planned) > 1 and found.open:
            canaries = sorted(found.open)[:CANARIES]
            answers, paused = health.still_answers(session.root, target, canaries, announce=warn)
            if not answers:
                found.observed += sum(len(host.ports) for host in observations.hosts)
                found.suspect.extend(block)
                found.silent = True
                session.load_events.append(f"the target stopped answering during {what}")
                found.stopped = (
                    f"the target stopped answering after {what}; the results of that block are "
                    "unreliable and the rest was not attempted"
                )
                warn(found.stopped)
                return
            if paused and index not in repeated:
                # What was reported closed or filtered during the silence cannot be trusted.
                repeated.add(index)
                session.load_events.append(
                    f"the target was silent for a while during {what}; examined again"
                )
                warn(f"The target answers again; {what} is examined once more.")
                continue
        _accept(session, found, block, result, import_id, observations, elapsed)
        index += 1
        if index < len(planned):
            _checkpoint(session, found, target)


def _checkpoint(session: Session, found: Discovery, target: str) -> None:
    """Keep what is already examined, in case the process is killed before it can summarise."""
    record_event(
        session.root,
        {
            "event_id": uuid.uuid4().hex,
            "status": "completed",
            "command": "zeroscope",
            "tool": "ZeroScope",
            "operation": CHECKPOINT,
            "report_group": session.report_group,
            "target": target,
            "workspace": str(session.root),
            "discovery": found.summary(),
        },
    )


def _accept(session, found: Discovery, block, result, import_id, observations, elapsed) -> None:
    ports = [port for host in observations.hosts for port in host.ports]
    found.observed += len(ports)
    found.imports.append(import_id)
    if block is not None:
        found.examined.extend(block)
    else:
        coverage = nmapinfo.parse(result.stdout)
        if found.requested:
            found.examined.extend(found.requested)
        elif coverage is not None and coverage.ranges:
            found.examined.extend(coverage.ranges)
        else:
            found.examined.append((1, found.count))  # no scaninfo to say which ports
    if nmap_execution.gave_up(result):
        found.gave_up = True
    if block is not None:
        live.step(
            console,
            "completed",
            f"ports {port_ranges.spell(block)}",
            f"{_tally(result.stdout, observations)}; "
            f"{found.examined_count} of {found.count} examined; import #{import_id}",
            elapsed,
        )
    if not session.compact:
        say(f"Import #{import_id} saved; SHA-256 {nmap_execution.digest(result.stdout)}")
        _list_ports(observations)


def _imports_text(identifiers: list[int]) -> str:
    return ("import " if len(identifiers) == 1 else "imports ") + ", ".join(
        f"#{identifier}" for identifier in identifiers
    )


def _finish(session: Session, found: Discovery, label: str, elapsed: float) -> None:
    status = "completed" if found.complete else "partial" if found.imports else "failed"
    if len(blocks(found.profile)) > 1:
        detail = found.coverage_text()
        if found.imports:
            detail += f"; {_imports_text(found.imports)}"
        if found.stopped:
            detail += f"; {found.stopped}"
        elif not found.imports and found.errors:
            detail += f"; {found.errors[0]}"
    elif found.imports:
        detail = _imports_text(found.imports)
    else:
        detail = found.errors[0] if found.errors else "no result"
    session.records.append(Record(label, status, detail, elapsed))
    if found.imports:
        line = f"Nmap status: {status}; elapsed {elapsed:.1f}s; {_imports_text(found.imports)}"
        if session.compact:
            live.step(console, status, label, line)
        else:
            say(line)
        console.print(
            f"Recorded {found.observed} TCP port observations; {len(found.open)} reported open."
        )
    _report_gaps(found)


def _report_gaps(found: Discovery) -> None:
    """Say plainly what this run does not know."""
    if found.imports and found.pending:
        warn(
            f"Not examined: {port_ranges.spell(found.pending, 6)} "
            f"({port_ranges.count(found.pending)} ports). Their state is unknown, not closed."
        )
    if found.gave_up:
        warn(
            "Nmap stopped retransmitting to some ports; ports it reports filtered may be open. "
            "Rerun with a lower --max-rate."
        )
    if found.profile == "tcp-full" and found.complete and not found.open:
        warn(
            f"None of the {found.count} ports answered as open. Check that the target is up and "
            "reachable (VPN, route) before drawing conclusions."
        )


def identified_services(xml: bytes) -> dict[int, str]:
    """TCP ports whose service answered a version probe, labelled like Nmap prints them."""
    return {
        port: service.label.lower()
        for (protocol, port), service in nmapinfo.services(xml).items()
        if protocol == "tcp"
        and service.method == "probed"
        and service.name.lower() not in NOT_A_SERVICE
    }


def identify(
    session: Session,
    found: Discovery,
    target: str,
    limits: nmap_execution.Limits,
    authorize: Callable[[list[str]], None],
) -> None:
    """Run version detection on the open ports; without it follow-ups rely on port numbers."""
    excluded = sorted(set(found.open) & nmap_execution.UNPROBED_PORTS)
    # A resumed run does not probe again what already answered.
    candidates = sorted(set(found.open) - nmap_execution.UNPROBED_PORTS - set(found.identified))
    asked = candidates[: nmap_execution.MAX_PROBED_PORTS]
    excess = candidates[nmap_execution.MAX_PROBED_PORTS :]
    found.detection = {
        "ports": port_ranges.spell(port_ranges.from_ports(asked)),
        "not_queried": port_ranges.spell(port_ranges.from_ports([*excluded, *excess])),
        "status": "not run",
        "import": None,
    }
    if excluded:
        say("ZeroScope leaves these ports alone (no version probe, no follow-up query):")
        for port in excluded:
            say(f"  tcp/{port}: {sensitive.reason(port)}")
    if excess:
        warn(
            f"{len(excess)} open ports above the limit of {nmap_execution.MAX_PROBED_PORTS} were "
            f"not identified: {port_ranges.spell(port_ranges.from_ports(excess), 6)}"
        )
        session.records.append(
            Record("service identification", "partial", f"{len(excess)} open ports over the limit")
        )
    if not asked:
        return
    ranges = port_ranges.from_ports(asked)
    selected = nmap_execution.plan(
        target, nmap_execution.SERVICE_DETECTION, ports=ranges, limits=limits
    )
    authorize(["nmap " + " ".join(selected.arguments)])
    say(
        f"Identifying the services on {len(asked)} open ports "
        "(nmap -sV: reviewed probes only, no NSE script)..."
    )
    started = time.monotonic()
    try:
        result = nmap_execution.run_operation(
            session.root,
            nmap_execution.SERVICE_DETECTION,
            target=target,
            tool_version=found.tool_version,
            authorized=True,
            progress=_progress(session.compact, nmap_execution.SERVICE_TIMEOUT),
            ports=ranges,
            limits=limits,
        )
        session.files(result.files)
        import_id = nmap_execution.import_result(session.root, selected, result)
    except ERRORS as exc:
        seconds = time.monotonic() - started
        interrupted = getattr(exc, "status", None) == "interrupted"
        found.detection["status"] = "interrupted" if interrupted else "failed"
        session.records.append(
            Record(DETECTION_LABEL, found.detection["status"], str(exc), seconds)
        )
        if interrupted:
            warn(str(exc))
            raise KeyboardInterrupt from exc
        warn(f"Service identification failed; follow-ups rely on port numbers: {exc}")
        return
    except KeyboardInterrupt:
        found.detection["status"] = "interrupted"
        session.records.append(
            Record(DETECTION_LABEL, "interrupted", "", time.monotonic() - started)
        )
        raise
    seconds = time.monotonic() - started
    found.identified.update(identified_services(result.stdout))
    found.detection.update(status="completed", **{"import": import_id})
    if import_id not in found.detections:
        found.detections.append(import_id)
    scripts = nmap_execution.script_names(result.stdout)
    if scripts:
        warn(
            "Nmap reported script output although ZeroScope gave it no script to run: "
            + ", ".join(scripts)
            + ". Check the Nmap installation."
        )
    if nmap_execution.gave_up(result):
        warn("Nmap stopped retransmitting during identification; some services may be missing.")
    detail = f"{len(found.identified)} of {len(asked)} services identified; import #{import_id}"
    session.records.append(Record(DETECTION_LABEL, "completed", detail, seconds))
    live.step(console, "completed", DETECTION_LABEL, detail, seconds)
    services = nmapinfo.services(result.stdout)
    for port in asked[:40]:
        service = services.get(("tcp", port))
        if port in found.identified and service is not None:
            words = (service.label, service.product, service.version)
            live.note(console, f"  tcp/{port}  " + " ".join(item for item in words if item))
        else:
            live.note(console, f"  tcp/{port}  not identified")


UDP_LABEL = f"nmap {nmap_execution.UDP}"
UDP_DETECTION_LABEL = f"nmap {nmap_execution.UDP_DETECTION}"
UDP_STATES = ("open", "open|filtered", "filtered", "closed")
# Where a UDP service worth identifying is most often found, tried first when more ports answer
# (or stay silent) than the identification run may probe.
UDP_PRIORITY = (53, 69, 88, 111, 123, 137, 161, 389, 500, 1434, 1900, 2049, 4500, 5060, 5353)
SUDO_NOTICE = (
    "Nmap -sU needs raw sockets: sudo will ask for your password once, before anything is sent. "
    "sudo reads it, not ZeroScope; only the Nmap UDP processes run with it, and sudo forgets it "
    "when the last of them has started."
)


def udp_candidates(found: dict[int, str]) -> tuple[list[int], list[int]]:
    """(ports to identify, ports left alone) from the UDP ports that answered or stayed silent.

    ``found`` maps each such port to its state. Ports ZeroScope leaves alone on principle
    (``sensitive.PORTS``) are never probed. When more remain than one run may probe, confirmed
    open ports come first, then the usual UDP services, then the lowest numbers.
    """
    leave = sorted(set(found) & nmap_execution.UNPROBED_PORTS)
    wanted = sorted(
        set(found) - nmap_execution.UNPROBED_PORTS,
        key=lambda number: (
            found[number] != "open",
            number not in UDP_PRIORITY,
            number,
        ),
    )
    asked = sorted(wanted[: nmap_execution.MAX_UDP_PROBED_PORTS])
    return asked, sorted([*leave, *wanted[nmap_execution.MAX_UDP_PROBED_PORTS :]])


def _states(xml: bytes) -> dict[int, str]:
    """State of each UDP port that the XML lists."""
    return {
        port.number: port.state
        for host in nmap.parse(xml).hosts
        for port in host.ports
        if port.protocol == "udp"
    }


def udp(
    session: Session,
    target: str,
    limits: nmap_execution.Limits,
    authorize: Callable[[list[str]], None],
    *,
    ports: port_ranges.Ranges | None = None,
    detect: bool = True,
) -> dict:
    """The UDP stage: Nmap's 1,000 common UDP ports, then the ports that answered, identified.

    Raw sockets come from ``session.elevation`` and only the Nmap processes of this stage get
    them. Everything that can refuse the stage (the Nmap build, its data files, the privileges) is
    settled before anything is sent; sudo is asked first, once, and forgets the password when the
    last Nmap has started. Each phase is imported as soon as it ends, so a failure of the second
    never discards the first, and none ever discards the TCP results. The returned coverage keeps
    the four port states apart: silence is ``open|filtered``, never closed or open.
    """
    if session.elevation is None:
        session.elevation = privilege.resolve(nmap_execution.executable())
    elevation = session.elevation
    scope = (
        f"Nmap's {nmap_execution.UDP_TOP_PORTS} most common UDP ports"
        if ports is None
        else f"UDP ports {port_ranges.spell(ports, 8)}"
    )
    coverage: dict = {
        "ports": "top-ports " + str(nmap_execution.UDP_TOP_PORTS)
        if ports is None
        else port_ranges.spell(ports),
        "status": "not run",
        "import": None,
        "states": {},
        "open": [],
        "open_filtered": [],
        "privileges": elevation.mode,
        "detection": {"status": "not run", "ports": "", "not_queried": "", "import": None},
    }
    selected = nmap_execution.plan(
        target, nmap_execution.UDP, ports=ports, limits=limits, elevation=elevation
    )
    started = time.monotonic()

    def record(status: str, detail: str, label: str = UDP_LABEL, since: float | None = None):
        seconds = time.monotonic() - (started if since is None else since)
        session.records.append(Record(label, status, detail, seconds))
        live.step(console, status, label, detail, seconds)
        return round(seconds, 1)

    try:
        try:
            if not elevation.usable:
                raise privilege.PrivilegeError(
                    f"No raw-socket privileges are available ({elevation.note}). Run as root, "
                    "give Nmap file capabilities (setcap cap_net_raw+eip), allow sudo for it, or "
                    "leave the UDP scan out (--no-udp)."
                )
            session.version(
                "nmap",
                lambda: nmap_execution.detected_version(
                    nmap_execution.run_operation(session.root, "version")
                ),
            )
            binary = runtime.vet(nmap_execution.executable(), "nmap")
            # The build, its data files and its search path are checked before a password is.
            nmap_execution.preflight(session.root, nmap_execution.UDP, elevation)
            elevation.authorize(
                binary, can_ask=privilege.interactive(), before_prompt=lambda: say(SUDO_NOTICE)
            )
            first = _udp_phase(
                session,
                coverage,
                selected,
                target,
                limits,
                authorize,
                ports=ports,
                label=UDP_LABEL,
                what=f"Scanning {scope} (nmap -sU, reviewed payloads only; no version detection)",
                # A second elevated process follows: keep the credentials until it has started.
                after_start=elevation.hold if detect else elevation.release,
            )
            if first is None:
                return coverage
            result, import_id = first
            coverage["import"] = import_id
            session.imports.append(import_id)
            found = _states(result.stdout)
            coverage["states"] = {
                state: count
                for state in UDP_STATES
                if (count := sum(value == state for value in found.values()))
            }
            coverage["open"] = sorted(n for n, state in found.items() if state == "open")
            coverage["open_filtered"] = sorted(
                n for n, state in found.items() if state == "open|filtered"
            )
            counted = ", ".join(f"{count} {state}" for state, count in coverage["states"].items())
            if nmap_execution.gave_up(result):
                counted += "; Nmap gave up retransmitting, some states may be misreported"
            coverage["seconds"] = record(
                "completed", f"{counted or 'no port listed'}; import #{import_id}"
            )
            coverage["status"] = "completed"
            for number, state in found.items():
                if state in ("open", "open|filtered") and len(found) < 60:
                    live.note(console, f"  udp/{number}  {state}")
            if not detect:
                return coverage
            answered = {n: s for n, s in found.items() if s in ("open", "open|filtered")}
            asked, left = udp_candidates(answered)
            coverage["detection"].update(
                ports=port_ranges.spell(port_ranges.from_ports(asked)),
                not_queried=port_ranges.spell(port_ranges.from_ports(left), 6),
            )
            if not asked:
                coverage["detection"]["status"] = "not needed"
                return coverage
            _udp_detection(session, coverage, asked, target, limits, authorize, elevation)
        except privilege.PrivilegeError as exc:
            coverage["status"] = "skipped"
            coverage["reason"] = str(exc)
            record("skipped", str(exc))
            warn(f"UDP scan not run: {exc}")
        except ERRORS as exc:
            interrupted = getattr(exc, "status", None) == "interrupted"
            coverage["status"] = "interrupted" if interrupted else "failed"
            coverage["reason"] = str(exc)
            record(coverage["status"], str(exc))
            if interrupted:
                warn(str(exc))
                raise KeyboardInterrupt from exc
            warn(f"UDP scan failed; the UDP ports stay unexamined: {exc}")
        except KeyboardInterrupt:
            if coverage["status"] != "completed":  # else it was the identification that stopped
                coverage["status"] = "interrupted"
                record("interrupted", "")
            raise
    finally:
        elevation.release()
    return coverage


def _udp_phase(
    session: Session,
    coverage: dict,
    selected: nmap_execution.Plan,
    target: str,
    limits: nmap_execution.Limits,
    authorize: Callable[[list[str]], None],
    *,
    ports: port_ranges.Ranges | None,
    label: str,
    what: str,
    after_start: Callable[[], None],
):
    """Run and import one UDP scan. Returns (result, import id), or None when it did not run."""
    elevation = session.elevation
    authorize([nmap_execution.command_line(selected, elevation)])
    say(what + "...")
    begun = time.monotonic()
    result = nmap_execution.run_operation(
        session.root,
        selected.profile,
        target=target,
        authorized=True,
        progress=_progress(
            session.compact, nmap_execution.timeout_for(selected.profile, ports), "UDP"
        ),
        ports=selected.ports,
        limits=limits,
        elevation=elevation,
        after_start=after_start,
    )
    session.files(result.files)
    if nmap_execution.sudo_refused(result):
        reason = result.stderr.decode("utf-8", errors="replace").strip().splitlines()[0]
        coverage["status"] = "skipped"
        coverage["reason"] = f"sudo refused to start Nmap: {reason[:120]}"
        session.records.append(
            Record(
                label,
                "skipped",
                f"sudo refused to start Nmap ({reason[:80]}); nothing was sent. Run `sudo -v`, "
                f"then `zeroscope udp {target}`",
                time.monotonic() - begun,
            )
        )
        return None
    if nmap_execution.needs_privileges(result):
        coverage["status"] = "skipped"
        coverage["reason"] = "Nmap had no raw-socket privileges for -sU"
        session.records.append(
            Record(
                label,
                "skipped",
                "Nmap had no raw-socket privileges for -sU; nothing was scanned. Run "
                f"`zeroscope udp {target}` as root or with sudo",
                time.monotonic() - begun,
            )
        )
        return None
    return result, nmap_execution.import_result(session.root, selected, result)


def _udp_detection(
    session: Session,
    coverage: dict,
    asked: list[int],
    target: str,
    limits: nmap_execution.Limits,
    authorize: Callable[[list[str]], None],
    elevation: privilege.Elevation,
) -> None:
    """Identify the UDP ports that answered or stayed silent (nmap -sU -sV, reviewed probes only).

    The first phase is already imported and recorded: whatever happens here only affects the
    ``detection`` part of the coverage.
    """
    detection = coverage["detection"]
    ranges = port_ranges.from_ports(asked)
    selected = nmap_execution.plan(
        target, nmap_execution.UDP_DETECTION, ports=ranges, limits=limits, elevation=elevation
    )
    began = time.monotonic()
    try:
        outcome = _udp_phase(
            session,
            detection,
            selected,
            target,
            limits,
            authorize,
            ports=ranges,
            label=UDP_DETECTION_LABEL,
            what=(
                f"Identifying the services on {len(asked)} UDP ports "
                "(nmap -sU -sV: reviewed probes only, no NSE script)"
            ),
            after_start=elevation.release,  # the last elevated process: forget the credentials
        )
    except privilege.PrivilegeError as exc:
        detection.update(status="skipped", reason=str(exc))
        session.records.append(
            Record(UDP_DETECTION_LABEL, "skipped", str(exc), time.monotonic() - began)
        )
        return
    except ERRORS as exc:
        interrupted = getattr(exc, "status", None) == "interrupted"
        detection.update(status="interrupted" if interrupted else "failed", reason=str(exc))
        session.records.append(
            Record(UDP_DETECTION_LABEL, detection["status"], str(exc), time.monotonic() - began)
        )
        if interrupted:
            warn(str(exc))
            raise KeyboardInterrupt from exc
        warn(f"UDP service identification failed; the scan results are kept: {exc}")
        return
    except KeyboardInterrupt:
        detection["status"] = "interrupted"
        session.records.append(
            Record(UDP_DETECTION_LABEL, "interrupted", "", time.monotonic() - began)
        )
        raise
    if outcome is None:
        return
    result, import_id = outcome
    session.imports.append(import_id)
    scripts = nmap_execution.script_names(result.stdout)
    if scripts:
        warn(
            "Nmap reported script output although ZeroScope gave it no script to run: "
            + ", ".join(scripts)
            + ". Check the Nmap installation."
        )
    services = nmapinfo.services(result.stdout)
    identified = {
        number: service
        for (protocol, number), service in services.items()
        if protocol == "udp"
        and service.method == "probed"
        and service.name.lower() not in NOT_A_SERVICE
    }
    states = _states(result.stdout)
    detection.update(
        status="completed",
        **{"import": import_id},
        identified={
            number: " ".join(
                item for item in (service.label, service.product, service.version) if item
            )
            for number, service in sorted(identified.items())
        },
        states={
            number: state for number, state in sorted(states.items()) if state != "open|filtered"
        },
    )
    note = f"{len(identified)} of {len(asked)} services identified; import #{import_id}"
    if nmap_execution.gave_up(result):
        note += "; Nmap gave up retransmitting, some services may be missing"
    session.records.append(Record(UDP_DETECTION_LABEL, "completed", note, time.monotonic() - began))
    live.step(console, "completed", UDP_DETECTION_LABEL, note, time.monotonic() - began)
    for number in asked[:40]:
        service = identified.get(number)
        words = (
            " ".join(item for item in (service.label, service.product, service.version) if item)
            if service is not None
            else f"not identified ({states.get(number, 'not listed')})"
        )
        live.note(console, f"  udp/{number}  {words}")
