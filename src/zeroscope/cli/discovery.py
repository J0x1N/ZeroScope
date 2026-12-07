"""Port discovery, then identification of what listens on the open ports.

A full scan runs as consecutive blocks. Each finished block is imported at once, so an
interruption or a timeout loses at most one block, and everything else stays listed as not
examined: a port is only called closed when a probe of this run got that answer.
"""

import time
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field

from rich.text import Text

from zeroscope.cli.session import ERRORS, Record, Session, say, warn
from zeroscope.core.observations import Observations
from zeroscope.execution import health, selection
from zeroscope.execution import nmap as nmap_execution
from zeroscope.execution import ports as port_ranges
from zeroscope.overview import nmapinfo
from zeroscope.parsers import nmap
from zeroscope.ui import live
from zeroscope.ui.terminal import console, error_console, safe

MAX_CONSECUTIVE_FAILURES = 2  # two failed blocks in a row: the problem is not one block
CANARIES = 3  # open ports tried before concluding that the target stopped answering
NOT_A_SERVICE = frozenset({"", "unknown", "tcpwrapped"})
DETECTION_LABEL = f"nmap {nmap_execution.SERVICE_DETECTION}"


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
            "service_detection": self.detection,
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


def run(session: Session, target: str, profile: str, limits: nmap_execution.Limits) -> Discovery:
    """Examine the ports of a profile. Failures are recorded, never discard finished blocks."""
    found = new(profile)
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
        planned = blocks(profile)
        if len(planned) > 1:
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
                found.stopped = (
                    f"the target stopped answering after {what}; the results of that block are "
                    "unreliable and the rest was not attempted"
                )
                warn(found.stopped)
                return
            if paused and index not in repeated:
                # What was reported closed or filtered during the silence cannot be trusted.
                repeated.add(index)
                warn(f"The target answers again; {what} is examined once more.")
                continue
        _accept(session, found, block, result, import_id, observations, elapsed)
        index += 1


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
    candidates = sorted(set(found.open) - nmap_execution.UNPROBED_PORTS)
    asked = candidates[: nmap_execution.MAX_PROBED_PORTS]
    excess = candidates[nmap_execution.MAX_PROBED_PORTS :]
    found.detection = {
        "ports": port_ranges.spell(port_ranges.from_ports(asked)),
        "not_queried": port_ranges.spell(port_ranges.from_ports([*excluded, *excess])),
        "status": "not run",
        "import": None,
    }
    if excluded:
        say(
            "Version detection leaves these ports alone (see docs/OSCP_COMPLIANCE.md): "
            + ", ".join(f"tcp/{port}" for port in excluded)
        )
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
    say(f"Identifying the services on {len(asked)} open ports (nmap -sV)...")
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
    found.identified = identified_services(result.stdout)
    found.detection.update(status="completed", **{"import": import_id})
    unreviewed = nmap_execution.unreviewed_scripts(result.stdout)
    if unreviewed:
        warn(
            "Your Nmap ran version scripts that ZeroScope has not reviewed: "
            + ", ".join(unreviewed)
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
