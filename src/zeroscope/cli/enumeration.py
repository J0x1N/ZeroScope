"""Commands that query one explicitly authorized IP address."""

import os
import shutil
import ssl
import time
import uuid
from collections.abc import Callable
from contextlib import nullcontext
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated
from urllib.parse import urlsplit

import typer
from rich.table import Table
from rich.text import Text

from zeroscope.cli import discovery
from zeroscope.cli.common import show_error
from zeroscope.cli.report_output import REPORT_ERRORS, publish_report
from zeroscope.cli.session import (
    ERRORS,
    TOOLS,
    Record,
    Session,
    describe,
    label_of,
    references_note,
    say,
    warn,
)
from zeroscope.core.privacy import reject_symlinks
from zeroscope.core.workspace import MARKER, default_workspace, init_workspace
from zeroscope.execution import budget as budgets
from zeroscope.execution import health, nmapdata, privilege, probes, protocols, selection
from zeroscope.execution import nmap as nmap_execution
from zeroscope.execution import ports as port_ranges
from zeroscope.execution import tls as tls_execution
from zeroscope.execution import web as web_execution
from zeroscope.execution import wordlist as wordlists
from zeroscope.execution.lock import execution_lock, target_lock
from zeroscope.findings.engine import analyze as analyze_findings
from zeroscope.overview.build import build as build_overview
from zeroscope.reporting.audit import (
    attach_command_audit,
    read_events,
    record_event,
    report_attempt,
    source_snapshot,
)
from zeroscope.reporting.runs import select_run
from zeroscope.storage.database import DATABASE, workspace_root
from zeroscope.storage.views import read_view
from zeroscope.ui import live
from zeroscope.ui import overview as overview_ui
from zeroscope.ui.terminal import console, error_console, safe
from zeroscope.ui.views import show_dashboard

INTERRUPTED_EXIT = 130
# ``scan`` includes the UDP stage unless --no-udp or the quick tcp-basic profile; a switch rather
# than a constant so that tests of other behaviour do not each need Nmap's raw-socket privileges.
UDP_BY_DEFAULT = True
MAX_SILENT_STEPS = 3  # follow-ups without any answer before the target itself is checked
DISABLED = (
    "Disabled by design: NSE script scans (-sC, --script), exploitation, password attacks, "
    "vulnerability scanning, SNMP queries (community strings), SMB share and user listing, "
    "FTP/SMB login attempts, DNS zone transfers, NFS export listing, NTLM or CredSSP exchanges. "
    "Version detection (-sV) runs by default on open ports with a reviewed probe set and no NSE "
    "script. Nmap UDP scanning (-sU on the 1,000 most common UDP ports, reviewed payloads) runs "
    "in scan by default and in the udp command; -sV then identifies only the UDP ports that "
    "answered or stayed silent, with the reviewed probes. --no-udp leaves it out."
)

TargetArgument = Annotated[str, typer.Argument(help="One explicitly authorized IP address.")]
SelectedWorkspace = Annotated[
    Path | None,
    typer.Option(
        "--workspace",
        "-w",
        help="Workspace directory (default: current workspace, else ~/zeroscope/ip-TARGET).",
    ),
]
DryRun = Annotated[bool, typer.Option("--dry-run", help="Preview only; no tools or traffic.")]
Wordlist = Annotated[
    Path | None,
    typer.Option("--wordlist", help="Path wordlist for Gobuster; any readable file, read-only."),
]
Method = Annotated[str, typer.Option("--gobuster-method", help="HEAD or GET.")]
Threads = Annotated[
    int,
    typer.Option("--threads", min=1, max=web_execution.MAX_THREADS, help="Gobuster workers."),
]
Delay = Annotated[
    int,
    typer.Option(
        "--delay",
        min=0,
        max=web_execution.MAX_DELAY_MS,
        help="Gobuster delay between requests per worker, in milliseconds.",
    ),
]
Extensions = Annotated[
    str | None, typer.Option("--extensions", help="Up to 5 extensions, e.g. php,txt.")
]
ExcludeStatus = Annotated[
    str | None,
    typer.Option("--exclude-status", help="Gobuster status codes to hide besides 404."),
]
ExcludeLength = Annotated[
    str | None,
    typer.Option("--exclude-length", help="Gobuster body lengths to hide (GET only)."),
]
MaxRequests = Annotated[
    int,
    typer.Option(
        "--max-requests",
        min=1,
        max=wordlists.HARD_MAX_REQUESTS,
        help="Requests allowed per origin (entries times extensions).",
    ),
]
GobusterTimeout = Annotated[
    int | None,
    typer.Option(
        "--gobuster-timeout", help="Seconds allowed per Gobuster run (default: estimated)."
    ),
]
StrictWordlist = Annotated[
    bool,
    typer.Option("--strict-wordlist", help="Fail if any wordlist entry cannot be requested."),
]
UdpPorts = Annotated[
    str | None,
    typer.Option(
        "--udp-ports",
        help="UDP ports instead of Nmap's 1,000 most common: 'all', or e.g. 53,161,1000-2000.",
    ),
]
NoSudo = Annotated[
    bool,
    typer.Option(
        "--no-sudo",
        help="Never run Nmap through sudo; without root or file capabilities UDP is skipped.",
    ),
]
Verbose = Annotated[
    bool,
    typer.Option(
        "--verbose", "-v", help="Show every tool command, file and response while running."
    ),
]
SkipUnsafe = Annotated[
    bool,
    typer.Option(
        "--skip-unsafe-words",
        hidden=True,
        help="Deprecated: unusable entries are always skipped and reported.",
    ),
]


CheckReferences = Annotated[
    bool,
    typer.Option(
        "--check-references",
        help=(
            "Also GET same-origin links of stored pages, sitemap.xml, security.txt and one "
            "not-found probe; never scripts, source maps, queries or forms."
        ),
    ),
]
MaxReferences = Annotated[
    int,
    typer.Option(
        "--max-references",
        min=0,
        max=web_execution.HARD_MAX_REFERENCES,
        help="Most referenced paths requested per origin; the rest stays pending.",
    ),
]


Load = Annotated[
    str,
    typer.Option("--load", help="Load budget for all tools: normal or low (fragile hosts)."),
]
MaxRate = Annotated[
    int | None,
    typer.Option(
        "--max-rate",
        min=nmap_execution.RATE_RANGE[0],
        max=nmap_execution.RATE_RANGE[1],
        help="Ceiling of probes and requests per second for every tool (default 500).",
    ),
]
MaxConnections = Annotated[
    int | None,
    typer.Option("--max-connections", min=1, help="Most connections open at once, for every tool."),
]


def _numbers(text: str | None, name: str) -> tuple[int, ...]:
    if not text:
        return ()
    parts = text.split(",")
    if not all(part.isascii() and part.isdigit() and len(part) <= 10 for part in parts):
        raise nmap_execution.ExecutionError(f"{name} must be comma-separated numbers.")
    return tuple(int(part) for part in parts)


def _dir_inputs(
    *,
    wordlist: Path | None,
    method: str,
    threads: int,
    delay: int,
    extensions: str | None,
    exclude_status: str | None,
    exclude_length: str | None,
    max_requests: int,
    timeout: int | None,
    strict: bool,
    echo: bool = True,
) -> tuple[wordlists.Wordlist | None, web_execution.DirOptions]:
    options = web_execution.DirOptions(
        method=method.upper(),
        threads=threads,
        delay_ms=delay,
        extensions=tuple(item.lstrip(".") for item in extensions.split(",")) if extensions else (),
        exclude_status=_numbers(exclude_status, "--exclude-status"),
        exclude_length=_numbers(exclude_length, "--exclude-length"),
        max_requests=max_requests,
        time_limit=timeout,
    ).validate()
    if wordlist is None:
        if options != web_execution.DirOptions() or strict:
            raise nmap_execution.ExecutionError("Gobuster options require --wordlist.")
        return None, options
    words = wordlists.prepare(wordlist, strict=strict, max_requests=max_requests)
    if echo:
        for line in words.describe():
            say(line)
    options.requests(words.entries)
    return words, options


def _gobuster_summary(words: wordlists.Wordlist, options: web_execution.DirOptions) -> str:
    return (
        f"Gobuster: {options.method} requests, {options.threads} workers, "
        f"delay {options.delay_ms} ms, {words.entries} entries, up to "
        f"{options.requests(words.entries)} requests per origin, "
        f"timeout {options.timeout(words.entries)}s."
    )


def _silent(text: str) -> None:
    """Accept a line and show nothing; the plan is still recorded in the audit trail."""


def _web_preview(
    url: str,
    words: wordlists.Wordlist | None,
    options: web_execution.DirOptions,
    get: bool,
    echo: Callable[[str], None] = say,
    check_references: bool = False,
    max_references: int = web_execution.DEFAULT_MAX_REFERENCES,
    load: budgets.Budget | None = None,
    metadata_only: bool = False,
) -> list[str]:
    """Print (through ``echo``) and return the exact explicit web operations."""
    echo(f"Authorized web origin: {web_execution.origin_of(url)}; nothing outside it is requested.")
    base = urlsplit(url).path
    if base:
        if metadata_only:
            echo(f"Base path: {base}.")
        else:
            echo(
                f"Base path: {base}. Wordlist entries beginning with / and entries outside it "
                "are requested from the origin root; nothing leaves the origin."
            )
    if url.startswith("https://"):
        echo("HTTPS certificate trust is not verified for these queries.")
    get = get or check_references
    operations = list(web_execution.ORIGIN_OPERATIONS) if get else ["headers"]
    planned = ["curl " + " ".join(web_execution.plan("curl", item, url)) for item in operations]
    if words is not None:
        echo(_gobuster_summary(words, options))
        groups = words.groups(url)
        if not groups:
            echo("No wordlist entry applies to this URL.")
        for group in groups:
            arguments = web_execution.plan(
                "gobuster", "directories", group.url, Path("<validated-wordlist>"), options
            )
            planned.append(f"gobuster ({group.count} entries) " + " ".join(arguments))
    if get:
        planned.append(references_note(check_references, max_references))
    if load is not None:
        budget = "HEAD requests one at a time" if metadata_only else load.describe_web()
        planned.append(f"with this load budget ({load.load}): {budget}")
    for line in planned:
        echo("Planned: " + line)
    return planned


def _explicit_web(
    session: Session,
    url: str,
    words: wordlists.Wordlist | None,
    options: web_execution.DirOptions,
    get: bool,
) -> None:
    get = get or session.check_references
    answered = session.curl(url, "headers")
    if get:
        for operation in ("root", "robots", "options"):
            if session.pause:
                time.sleep(session.pause)
            session.curl(url, operation)
    if words is not None:
        session.gobuster(url, words, options)
    if get and answered:
        delay = session.budget.delay_ms if session.budget else 0
        session.explore(web_execution.origin_of(url), max(options.delay_ms, delay))


def _select_workspace(option: Path | None, target: str, *, echo: bool = True) -> tuple[Path, bool]:
    """Resolve the workspace and start auditing into it when it already exists."""
    if option:
        try:
            reject_symlinks(option.expanduser().absolute())
        except OSError as exc:
            raise nmap_execution.ExecutionError(f"Unsafe workspace path: {exc}") from exc
    root = option.expanduser().resolve() if option else default_workspace(target, Path.cwd())
    exists = (root / MARKER).is_file()
    if exists:
        root = workspace_root(root)
        try:
            attach_command_audit(root)
        except Exception as exc:
            raise nmap_execution.ExecutionError(
                f"Cannot initialize audit; command was not started: {exc}"
            ) from exc
    if echo:
        say(f"Workspace: {root} ({'existing' if exists else 'will be created'})")
    return root, exists


def _prepare_workspace(root: Path, exists: bool, target: str) -> Path:
    """Create the displayed workspace only after authorization, with its own audit record."""
    if exists:
        return workspace_root(root)
    event_id = uuid.uuid4().hex
    record_event(
        root,
        {
            "event_id": event_id,
            "status": "started",
            "command": "zeroscope",
            "operation": "create-workspace",
            "workspace": str(root),
            "target": target,
            "started_at": datetime.now(UTC).isoformat(),
        },
        source_snapshot(),
    )
    try:
        init_workspace(root)
    except BaseException:
        record_event(root, {"event_id": event_id, "status": "failed"})
        raise
    record_event(root, {"event_id": event_id, "status": "completed"})
    attach_command_audit(root)
    return workspace_root(root)


def _record_authorization(root: Path, target: str, plan: list[str]) -> None:
    """The explicit command is the authorization; record what it covers before it runs."""
    record_event(
        root,
        {
            "event_id": uuid.uuid4().hex,
            "status": "completed",
            "command": "zeroscope",
            "tool": "ZeroScope",
            "operation": "authorization",
            "target": target,
            "workspace": str(root),
            "started_at": datetime.now(UTC).isoformat(),
            "authorization": "explicit-command",
            "plan": plan,
        },
    )


def _show_summary(session: Session) -> None:
    if len(session.records) < 2:
        return
    table = Table(title="Execution summary", show_lines=False)
    for column in ("Step", "Status", "Detail"):
        table.add_column(column, overflow="fold")
    for record in session.records:
        detail = record.detail if len(record.detail) <= 160 else record.detail[:157] + "..."
        table.add_row(Text(safe(record.step)), Text(record.status), Text(safe(detail)))
    console.print(table)


def _outcome(session: Session, *, interrupted: bool, failed: bool) -> str:
    """One word for the whole run, from the recorded steps."""
    if interrupted:
        return "interrupted"
    if failed or session.failed:
        useful = ("completed", "partial")
        return "partial" if any(item.status in useful for item in session.records) else "failed"
    return "completed"


def _record_run(session: Session, outcome: str) -> str:
    """Keep what this execution did, and what it did not do, in the audit trail."""
    steps = [
        {
            "step": item.step,
            "status": item.status,
            "detail": item.detail[:300],
            "seconds": None if item.seconds is None else round(item.seconds, 2),
        }
        for item in session.records
    ]
    identifier = session.run_id
    record_event(
        session.root,
        {
            "event_id": identifier,
            "status": "completed",
            "command": "zeroscope",
            "tool": "ZeroScope",
            "operation": "run-summary",
            "report_group": session.report_group,
            "report_imports": sorted(set(session.imports)),
            "target": session.target,
            "workspace": str(session.root),
            "profile": session.profile,
            "discovery": session.discovery.summary() if session.discovery else None,
            "udp": session.udp,
            "operations": list(session.operations.values()),
            "load": session.budget.summary() if session.budget else None,
            "references": "all" if session.check_references else "page",
            "settings": session.settings,
            "load_events": session.load_events,
            "outcome": outcome,
            "started_at": session.started.isoformat(),
            "duration_seconds": round(session.seconds, 1),
            "not_applicable": session.not_applicable,
            "steps": steps,
        },
    )
    return identifier


def _show_steps(session: Session) -> None:
    """The steps of a run that stored nothing, so there is no overview to show."""
    for item in session.records:
        live.step(console, item.status, item.step, item.detail, item.seconds)


def _finish(
    session: Session, *, outcome: str, report_count: bool = True, overview: bool = False
) -> None:
    """Analyze whatever was imported and show it, even after failures or cancellation."""
    # A UDP scan on its own is coverage too: record what it asked and what did not answer.
    identifier = _record_run(session, outcome) if overview or session.udp is not None else None
    try:
        _present_results(session, outcome=outcome, report_count=report_count, overview=overview)
    finally:
        if identifier is not None:
            _publish_run_report(session.root, identifier)


def _publish_run_report(root: Path, identifier: str) -> None:
    vault = os.environ.get("ZEROSCOPE_OBSIDIAN_VAULT")
    try:
        publish_report(
            root,
            recorded=select_run(root, identifier),
            vault=Path(vault) if vault else None,
        )
    except REPORT_ERRORS as exc:
        warn(f"Automatic report export failed: {exc}")


def _present_results(session: Session, *, outcome: str, report_count: bool, overview: bool) -> None:
    if not overview:
        _show_summary(session)
    if not (session.root / DATABASE).exists():
        if overview:
            _show_steps(session)
        return
    analyze_findings(session.root)
    if not (overview and session.compact):
        console.print(
            f"Analysis updated; {len(session.imports)} additional imports saved."
            if report_count
            else "Analysis updated."
        )
    if overview:
        overview_ui.render(
            console,
            build_overview(session.root, session.target),
            status=outcome,
            show_all=not session.compact,
        )
    else:
        show_dashboard(console, read_view(session.root, session.target))


def _execute(
    session: Session,
    work: Callable[[], bool],
    *,
    report_count: bool = True,
    overview: bool = False,
) -> None:
    """Run authorized steps under both locks and always preserve partial results."""
    interrupted = failed = False
    try:
        try:
            with (
                execution_lock(session.root),
                target_lock(session.target),
                report_attempt(session.run_id) if overview else nullcontext(),
            ):
                failed = work()
        except KeyboardInterrupt:
            interrupted = True
            warn("Interrupted; remaining steps were not run. Completed results are retained.")
        _finish(
            session,
            outcome=_outcome(session, interrupted=interrupted, failed=failed),
            report_count=report_count or bool(session.imports) or interrupted,
            overview=overview,
        )
    except ERRORS as exc:
        show_error(exc)
    if interrupted:
        raise typer.Exit(code=INTERRUPTED_EXIT)
    if failed or session.failed:
        raise typer.Exit(code=1)


def _follow_ups(
    session: Session,
    ports: list[tuple[int, str]],
    *,
    skip: frozenset[str],
    covered: frozenset[tuple[str, int]],
    words: wordlists.Wordlist | None,
    options: web_execution.DirOptions,
    domain: str | None,
    identified: dict[int, str],
    probe_unknown: bool,
    explicit_list: bool,
    no_paths_reason: str | None,
    done: frozenset[tuple[str, int]] = frozenset(),
) -> None:
    references = {
        "check_references": session.check_references,
        "max_references": session.max_references,
        "metadata_only": session.metadata_only,
    }
    for kind in selection.KINDS:
        if kind in skip:
            session.records.append(Record(kind, "skipped", f"--skip {kind}"))
    _note_omissions(session, ports, skip=skip, identified=identified, probe_unknown=probe_unknown)
    covered = covered | done
    if not ports:
        console.print("No open ports; no follow-up queries.")
        session.not_applicable = [kind for kind in selection.KINDS if kind not in skip]
        return
    steps, omitted = selection.select(
        ports, skip=skip, covered=covered, identified=identified, probe_unknown=probe_unknown
    )
    handled = {step.kind for step in (*steps, *omitted)} | {kind for kind, _ in covered}
    handled |= selection.FOLLOWING
    session.not_applicable = [
        kind for kind in selection.KINDS if kind not in skip and kind not in handled
    ]
    for step in omitted:
        label = label_of(step.kind, step.port)
        say(f"Not selected (per-protocol limit): {label}; run it explicitly.")
        session.records.append(Record(label, "not run", "limit"))
        session.operation(step.kind, step.port, "omitted", "per-protocol limit")
    for step in steps:
        session.operation(step.kind, step.port, "pending")
    if not steps:
        console.print("No additional descriptive queries apply to the open ports.")
        return
    console.print(
        "Follow-up queries selected from the open ports (closed catalogue)"
        + (f": {len(steps)} steps" if session.compact else ":")
    )
    with_tls = {step.port for step in steps if step.kind == "tls"}
    with_tls |= {port for kind, port in covered if kind == "tls"}

    def tls_after(step: selection.Step) -> bool:
        return step.kind == "web" and "tls" not in skip and step.port not in with_tls

    planned = []
    for step in steps:
        lines = describe(
            step, session.target, domain=domain, words=words, options=options, **references
        )
        if tls_after(step):
            lines.append(f"web tcp/{step.port}: if HTTPS answers, one TLS handshake")
        tool = TOOLS.get(step.kind)
        if tool and not shutil.which(tool):
            say(f"  {label_of(step.kind, step.port)}: will be skipped; {tool} is not available.")
        if not session.compact:
            for line in lines:
                say("  " + line)
        planned.extend(lines)
    _record_authorization(session.root, session.target, planned)
    web_seen = False
    silent = 0
    session.indent = 2
    try:
        for index, step in enumerate(steps, 1):
            if session.pause and index > 1:
                time.sleep(session.pause)
            if not session.compact:
                live.counter(console, index, len(steps), label_of(step.kind, step.port))
            before = len(session.records)
            if session.follow_up(
                step,
                words=words,
                options=options,
                domain=domain,
                tls_after_https=tls_after(step),
            ):
                web_seen = True
            results = [record.status for record in session.records[before:]]
            unanswered = results and all(item in ("failed", "no response") for item in results)
            silent = silent + 1 if unanswered else 0
            if silent >= MAX_SILENT_STEPS and index < len(steps):
                canaries = [number for number, _ in ports][: discovery.CANARIES]
                answers, _ = health.still_answers(
                    session.root, session.target, canaries, announce=warn
                )
                silent = 0
                if not answers:
                    warn("The target stopped answering; the remaining follow-ups were not run.")
                    session.load_events.append("the target stopped answering during the queries")
                    session.records.append(
                        Record("target health", "failed", "stopped answering during follow-ups")
                    )
                    for rest in steps[index:]:
                        label = label_of(rest.kind, rest.port)
                        session.records.append(
                            Record(label, "not run", "the target stopped answering")
                        )
                        session.operation(
                            rest.kind, rest.port, "not run", "the target stopped answering"
                        )
                    break
    except KeyboardInterrupt:
        for rest in steps[index:]:
            session.records.append(
                Record(label_of(rest.kind, rest.port), "not run", "interrupted before it started")
            )
        raise
    finally:
        session.indent = 0
    if explicit_list and words is not None and not web_seen:
        warn("The wordlist was not used: no HTTP(S) origin answered.")
    if no_paths_reason and any(step.kind == "web" for step in steps):
        session.records.append(Record("gobuster paths", "not run", no_paths_reason))


def _note_omissions(
    session: Session,
    ports: list[tuple[int, str]],
    *,
    skip: frozenset[str],
    identified: dict[int, str],
    probe_unknown: bool,
) -> None:
    """Record what applies to the open ports and is deliberately not done."""
    for number, why in selection.left_alone(ports, identified):
        session.operation("any query", number, "omitted", why)
        session.records.append(Record(f"queries tcp/{number}", "skipped", why))
    if skip:
        applicable, _ = selection.select(ports, identified=identified, probe_unknown=probe_unknown)
        for step in applicable:
            if step.kind in skip:
                session.operation(step.kind, step.port, "omitted", f"--skip {step.kind}")


CATALOGUE = {
    "web": "curl HEAD, GET /, GET /robots.txt, OPTIONS on HTTP(S) ports",
    "tls": "one TLS handshake on TLS ports",
    "greeting": "passive server greeting read (FTP, SSH, SMTP, POP3, IMAP and similar)",
    "starttls": "FTP, SMTP, POP3, IMAP capability list and TLS upgrade; no login",
    "smb": "SMB2 NEGOTIATE on 445",
    "netbios": "one NetBIOS node status request (UDP 137) when 139 or 445 is open",
    "ldap": "anonymous LDAP rootDSE read (LDAP and LDAPS)",
    "dns": "DNS reverse lookup on the target with recursion disabled",
    "rdp": "RDP security negotiation and certificate; no logon",
    "rpc": "portmapper list of RPC programs",
    "nfs": "disabled: no NFS export listing",
    "snmp": "disabled: no SNMP query is sent",
}


def _check_earlier_origins(session: Session, ports: set[int]) -> None:
    """On resume with --check-references: origins whose web queries are not repeated."""
    if not ports:
        return
    for item in build_overview(session.root, session.target).web:
        if item.port in ports and item.port not in selection.WINRM_PORTS:
            _record_authorization(
                session.root,
                session.target,
                [
                    f"{item.origin}: "
                    + references_note(True, session.max_references, content_files=False)
                ],
            )
            session.explore(item.origin, content_files=False)


def _previous_run(root: Path, target: str, profile: str) -> dict:
    """The latest recorded scan of this target, which --resume continues.

    A run that was killed left no summary, only checkpoints of the port blocks it finished.
    """
    runs = [
        event
        for event in read_events(root)
        if event.get("operation") in ("run-summary", discovery.CHECKPOINT)
        and event.get("target") == target
        and event.get("discovery")
    ]
    if not runs:
        raise nmap_execution.ExecutionError("--resume: no earlier scan of this target here.")
    if runs[-1]["discovery"].get("profile") != profile:
        raise nmap_execution.ExecutionError(
            f"--resume: the earlier scan used {runs[-1]['discovery'].get('profile')}; "
            "pass the same --profile."
        )
    return runs[-1]


SETTING_NAMES = {
    "skip": "--skip",
    "ports_only": "--ports-only",
    "check_references": "--check-references",
    "load": "--load",
    "wordlist": "the wordlist",
    "service_detection": "service detection",
    "metadata_only": "--metadata-only",
    "udp": "the UDP scan",
    "udp_ports": "--udp-ports",
}


def _changed_settings(previous: dict, current: dict) -> list[str]:
    earlier = previous.get("settings") or {}
    return [
        name
        for key, name in SETTING_NAMES.items()
        if key in earlier and earlier[key] != current.get(key)
    ]


def _udp_ports(spec: str | None) -> port_ranges.Ranges | None:
    """The UDP ports the operator asked for; None means Nmap's 1,000 most common."""
    if spec is None:
        return None
    try:
        return port_ranges.parse_list(spec)
    except ValueError as exc:
        raise nmap_execution.ExecutionError(
            f"--udp-ports takes 'all' or ports and ranges such as 53,161,1000-2000: {exc}."
        ) from exc


def _udp_scope(ranges: port_ranges.Ranges | None) -> str:
    if ranges is None:
        return f"Nmap's {nmap_execution.UDP_TOP_PORTS} most common UDP ports"
    return f"{port_ranges.count(ranges)} UDP ports ({port_ranges.spell(ranges, 6)})"


def _udp_detection_preview(
    target: str, limits: nmap_execution.Limits, elevation: privilege.Elevation
) -> str:
    """The second UDP command with a placeholder where the ports that answered will go."""
    selected = nmap_execution.plan(
        target, nmap_execution.UDP_DETECTION, ports=((1, 1),), limits=limits, elevation=elevation
    )
    arguments = list(selected.arguments)
    arguments[arguments.index("-p") + 1] = "<UDP ports that answered>"
    return nmap_execution.command_line(replace(selected, arguments=tuple(arguments)), elevation)


def _plan_lines(
    *,
    skipped: frozenset[str],
    ports_only: bool,
    origin: str | None,
    get: bool,
    tls_port: int | None,
    words: wordlists.Wordlist | None,
    follow_words: wordlists.Wordlist | None,
    detect: bool,
    probe_unknown: bool,
    check_references: bool = False,
    metadata_only: bool = False,
    elevation: privilege.Elevation | None = None,
    udp_scope: str = "",
    udp_off: str = "",
) -> list[str]:
    """What the command will do, in a few words. The exact commands are in --dry-run."""
    lines = []
    if elevation is not None and not elevation.usable:
        udp = (
            f"Nmap UDP cannot run here ({elevation.note}): it will be skipped, with the reason "
            "recorded, and the TCP scan goes on"
        )
    elif elevation is not None:
        udp = (
            f"First, Nmap UDP: {udp_scope} (-sU, reviewed payloads only)"
            + (
                ", then -sV on the UDP ports that answered or stayed silent (reviewed probes, "
                "no NSE script)"
                if detect
                else "; no -sV"
            )
            + f"; raw sockets: {elevation.mode}"
        )
    else:
        udp = f"No Nmap UDP scan ({udp_off})"
    if not ports_only and "netbios" not in skipped:
        udp += (
            "; besides it, one NetBIOS node status request (UDP 137) when 139 or 445 is open"
            if elevation is not None
            else "; the only UDP sent is one NetBIOS node status request (UDP 137) when 139 or "
            "445 is open"
        )
    lines.append(udp)
    lines.append(
        "Nmap TCP connect inventory, then -sV on the open ports (reviewed probes only; no NSE "
        "script)"
        if detect
        else "Nmap TCP connect inventory; no -sV, no NSE: service names stay port labels"
    )
    if origin:
        extra = " + GET /, GET /robots.txt, OPTIONS" if get else ""
        gobuster = f" + gobuster ({words.entries} entries)" if words is not None else ""
        lines.append(f"Web origin {origin}: curl HEAD{extra}{gobuster}")
    if tls_port is not None:
        lines.append(f"TLS handshake on tcp/{tls_port}; certificate trust is not verified")
    if ports_only:
        lines.append("Follow-up queries disabled (--ports-only)")
        return lines
    kinds = [
        kind for kind in selection.KINDS if kind not in skipped and kind not in {"nfs", "snmp"}
    ]
    lines.append("Then, on open ports only: " + (", ".join(kinds) or "nothing (all skipped)"))
    if probe_unknown and kinds:
        lines.append("Unrecognised open ports: passive greeting read, then HTTP and HTTPS")
    if follow_words is not None:
        lines.append(f"gobuster ({follow_words.entries} entries) on origins that answer HTTP")
    if "web" in kinds and metadata_only:
        lines.append("Web: HEAD only; no content or reference requests")
    elif "web" in kinds:
        lines.append(
            "Web: also GET every same-origin link, API path and redirect (--check-references); "
            "scripts and source maps are never downloaded"
            if check_references
            else "Web: HEAD of redirect targets of stored pages; --check-references adds links"
        )
    return lines


def _tips(
    profile: str,
    words: wordlists.Wordlist | None,
    ports_only: bool,
    skipped: frozenset[str],
    wordlist_source: str,
    metadata_only: bool = False,
) -> list[str]:
    tips = []
    if profile == "tcp-basic":
        tips.append(
            "tcp-basic checks 16 ports; wider coverage: --profile tcp-common (1000) or tcp-full "
            "(all, the default)."
        )
    elif profile == "tcp-common":
        tips.append(
            "tcp-common checks 1,000 ports and leaves the other 64,535 unexamined; "
            "tcp-full (the default) checks all."
        )
    if words is None and not ports_only and "web" not in skipped and not metadata_only:
        tips.append(
            f"No --wordlist and no default list ({wordlist_source}): web paths are not "
            "enumerated; add --wordlist PATH."
        )
    return tips


def scan(
    target: TargetArgument,
    workspace: SelectedWorkspace = None,
    profile: Annotated[
        str,
        typer.Option(
            "--profile",
            help="tcp-full (all 65,535 ports), tcp-common (1,000) or tcp-basic (16).",
        ),
    ] = nmap_execution.DEFAULT_PROFILE,
    dry_run: DryRun = False,
    create_workspace: Annotated[
        bool,
        typer.Option(
            "--create-workspace", help="Accepted for compatibility; creation is automatic."
        ),
    ] = False,
    ports_only: Annotated[
        bool, typer.Option("--ports-only", help="Inventory ports without follow-up queries.")
    ] = False,
    service_detection: Annotated[
        bool | None,
        typer.Option(
            "--service-detection/--no-service-detection",
            help="nmap -sV on the open ports (default: yes, except tcp-basic and --ports-only).",
        ),
    ] = None,
    max_rate: MaxRate = None,
    max_parallelism: Annotated[
        int | None,
        typer.Option(
            "--max-parallelism",
            min=nmap_execution.PARALLELISM_RANGE[0],
            max=nmap_execution.PARALLELISM_RANGE[1],
            help="Ceiling of Nmap probes waiting for an answer at once (default 32).",
        ),
    ] = None,
    load: Load = "normal",
    max_connections: MaxConnections = None,
    udp: Annotated[
        bool | None,
        typer.Option(
            "--udp/--no-udp",
            help=(
                "Nmap -sU on the 1,000 most common UDP ports, then -sV on the ports that "
                "answered (default: yes, except tcp-basic). Raw sockets: root, file "
                "capabilities or sudo; without them UDP is skipped and TCP goes on."
            ),
        ),
    ] = None,
    udp_ports: UdpPorts = None,
    no_sudo: NoSudo = False,
    resume: Annotated[
        bool,
        typer.Option(
            "--resume",
            help="Continue the last scan: only unexamined ports and unfinished queries.",
        ),
    ] = False,
    skip: Annotated[
        list[str] | None,
        typer.Option("--skip", help="Follow-up kind to omit: " + ", ".join(selection.KINDS) + "."),
    ] = None,
    domain: Annotated[
        str | None,
        typer.Option("--domain", help="Authorized DNS zone to query (SOA/NS) on an open port 53."),
    ] = None,
    web_url: Annotated[
        str | None,
        typer.Option("--web-url", help="Additional authorized HTTP(S) origin on target."),
    ] = None,
    get: Annotated[
        bool, typer.Option("--get", help="Add GET /, GET /robots.txt and OPTIONS for --web-url.")
    ] = False,
    tls_port: Annotated[
        int | None,
        typer.Option("--tls-port", min=1, max=65535, help="Authorized TLS handshake port."),
    ] = None,
    check_references: CheckReferences = False,
    metadata_only: Annotated[
        bool, typer.Option("--metadata-only", help="Use HEAD only; do not request web bodies.")
    ] = False,
    max_references: MaxReferences = web_execution.DEFAULT_MAX_REFERENCES,
    wordlist: Wordlist = None,
    no_wordlist: Annotated[
        bool,
        typer.Option("--no-wordlist", help="Do not enumerate web paths with the default list."),
    ] = False,
    gobuster_method: Method = "HEAD",
    threads: Annotated[
        int | None,
        typer.Option("--threads", min=1, max=100, help="Gobuster workers (default 5)."),
    ] = None,
    delay: Annotated[
        int | None,
        typer.Option(
            "--delay",
            min=0,
            max=60000,
            help="Gobuster wait per worker in ms (default: keeps within --max-rate).",
        ),
    ] = None,
    extensions: Extensions = None,
    exclude_status: ExcludeStatus = None,
    exclude_length: ExcludeLength = None,
    max_requests: MaxRequests = wordlists.DEFAULT_MAX_REQUESTS,
    gobuster_timeout: GobusterTimeout = None,
    strict_wordlist: StrictWordlist = False,
    skip_unsafe_words: SkipUnsafe = False,
    verbose: Verbose = False,
) -> None:
    """Examine the TCP ports of one authorized IP, identify services and query them."""
    try:
        if ports_only:
            incompatible = [
                name
                for name, enabled in (
                    ("--service-detection", service_detection is True),
                    ("--web-url", web_url is not None),
                    ("--tls-port", tls_port is not None),
                    ("--get", get),
                    ("--check-references", check_references),
                    ("--wordlist", wordlist is not None),
                    ("--domain", domain is not None),
                    ("--skip", bool(skip)),
                    ("--resume", resume),
                )
                if enabled
            ]
            if incompatible:
                raise nmap_execution.ExecutionError(
                    "--ports-only cannot be combined with " + ", ".join(incompatible) + "."
                )
        use_udp = udp if udp is not None else UDP_BY_DEFAULT and profile != "tcp-basic"
        udp_off = "--no-udp" if udp is False else "tcp-basic skips it; add --udp"
        for name, given in (("--no-sudo", no_sudo), ("--udp-ports", udp_ports is not None)):
            if given and not use_udp:
                raise nmap_execution.ExecutionError(
                    f"{name} applies to the UDP scan, which is off for this command "
                    "(--no-udp, or the tcp-basic profile without --udp)."
                )
        udp_ranges = _udp_ports(udp_ports)
        if metadata_only and (get or check_references or wordlist or gobuster_method != "HEAD"):
            raise nmap_execution.ExecutionError(
                "--metadata-only excludes --get, --check-references and Gobuster."
            )
        if metadata_only and service_detection:
            raise nmap_execution.ExecutionError(
                "--metadata-only excludes Nmap service detection because it can send HTTP GET."
            )
        if profile not in nmap_execution.PROFILES:
            raise nmap_execution.ExecutionError("Unsupported scan profile.")
        budget = budgets.resolve(
            load,
            rate=max_rate,
            parallelism=max_parallelism,
            threads=threads,
            delay_ms=delay,
            connections=max_connections,
        )
        limits = budget.limits
        selected = nmap_execution.plan(target, profile, limits=limits)
        # Local only: how Nmap -sU would get raw sockets. sudo is not run before the plan is shown.
        elevation = (
            privilege.resolve(nmap_execution.executable(), allow_sudo=not no_sudo)
            if use_udp
            else None
        )
        datagrams = nmap_execution.plan(
            selected.target,
            nmap_execution.UDP,
            ports=udp_ranges,
            limits=limits,
            elevation=elevation,
        )
        skipped = frozenset(skip or ())
        if not skipped <= set(selection.KINDS):
            raise nmap_execution.ExecutionError(
                "--skip accepts: " + ", ".join(selection.KINDS) + "."
            )
        if get and not web_url:
            raise nmap_execution.ExecutionError("--get requires --web-url.")
        if wordlist and ports_only and not web_url:
            raise nmap_execution.ExecutionError("--wordlist requires --web-url or follow-ups.")
        if wordlist and no_wordlist:
            raise nmap_execution.ExecutionError("Choose --wordlist or --no-wordlist.")
        if domain:
            protocols.validate_domain(domain)
        origin = web_execution.endpoint(selected.target, web_url) if web_url else None
        if tls_port is not None:
            tls_execution.validate(selected.target, tls_port)
        root, exists = _select_workspace(workspace, selected.target, echo=False)
        if resume and not exists:
            raise nmap_execution.ExecutionError("--resume needs the workspace of an earlier scan.")
        previous = _previous_run(root, selected.target, selected.profile) if resume else None
        live.banner(console, "dry run" if dry_run else "running")
        default = None
        source = "disabled by --metadata-only" if metadata_only else "turned off by --no-wordlist"
        if not metadata_only and not no_wordlist and not ports_only and "web" not in skipped:
            default, source = wordlists.default_path()
        inputs = {
            "method": gobuster_method,
            "threads": budget.threads,
            "delay": budget.delay_ms,
            "extensions": extensions,
            "exclude_status": exclude_status,
            "exclude_length": exclude_length,
            "max_requests": max_requests,
            "timeout": gobuster_timeout,
            "strict": strict_wordlist,
            "echo": False,
        }
        if wordlist is None and default is None:
            # No list to run: keep the operator's own values so unusable options are still refused.
            inputs["threads"] = web_execution.DEFAULT_THREADS if threads is None else threads
            inputs["delay"] = delay or 0
        words, options = _dir_inputs(wordlist=wordlist or default, **inputs)
        # A list named together with --web-url is for that origin; the others get the default.
        follow_words = words
        if wordlist and origin:
            follow_words = _dir_inputs(wordlist=default, **inputs)[0] if default else None
        if ports_only:
            follow_words = None
    except ERRORS as exc:
        show_error(exc)
    detect = (
        service_detection
        if service_detection is not None
        else profile != "tcp-basic" and not ports_only and not metadata_only
    )
    probe_unknown = profile != "tcp-basic"
    detailed = verbose or dry_run
    found = {
        tool: nmap_execution.executable() if tool == "nmap" else shutil.which(tool)
        for tool in ("nmap", "curl", "gobuster", "dig", "ldapsearch")
        if not (metadata_only and tool == "gobuster")
    }
    _, timeout, description = nmap_execution.PROFILES[selected.profile]
    runs = discovery.blocks(selected.profile)
    planned = [
        "nmap "
        + " ".join(
            nmap_execution.plan(selected.target, profile, ports=block, limits=limits).arguments
        )
        for block in runs
    ]
    echo = say if detailed else _silent
    if origin:
        planned += _web_preview(
            origin,
            words,
            options,
            get,
            echo,
            check_references,
            max_references,
            metadata_only=metadata_only,
        )
    if tls_port is not None:
        line = (
            f"TLS handshake: {selected.target}:{tls_port}; certificate trust will not be verified."
        )
        echo("Planned " + line)
        planned.append(line)
    udp_detection = None
    if elevation is not None:
        planned.append(nmap_execution.command_line(datagrams, elevation))
        if detect:
            udp_detection = _udp_detection_preview(selected.target, limits, elevation)
            planned.append(udp_detection)
    limit = f"timeout {timeout}s"
    if len(runs) > 1:
        limit += f" for each of {len(runs)} blocks"
    load_text = budget.describe(paths=words is not None or follow_words is not None)
    rows: list[tuple[str, Text | str]] = [
        ("Target", f"{selected.target}  one literal IP; no other address is contacted"),
        ("Workspace", f"{root} ({'existing' if exists else 'will be created'})"),
        ("Profile", f"{selected.profile} · {description} · {limit}"),
        ("Load", load_text + "; one tool at a time"),
        ("Tools", live.tools(console, found)),
    ]
    shown_words = words if words is not None else follow_words
    if shown_words is not None:
        described = [line.removeprefix("Wordlist: ") for line in shown_words.describe()]
        if wordlist is None:
            described[0] += f" Default: {source}."
        rows.append(("Wordlist", "\n".join(described)))
    rows.append(
        (
            "Plan",
            "\n".join(
                _plan_lines(
                    skipped=skipped,
                    ports_only=ports_only,
                    origin=origin,
                    get=get,
                    tls_port=tls_port,
                    words=words,
                    follow_words=follow_words,
                    detect=detect,
                    probe_unknown=probe_unknown,
                    check_references=check_references,
                    metadata_only=metadata_only,
                    elevation=elevation,
                    udp_scope=_udp_scope(udp_ranges),
                    udp_off=udp_off,
                )
            ),
        )
    )
    if elevation is not None:
        rows.append(("UDP privileges", f"{elevation.mode}: {elevation.note}"))
    live.facts(console, rows)
    for tip in _tips(selected.profile, shown_words, ports_only, skipped, source, metadata_only):
        live.note(console, tip)
    if detailed:
        for tool, path in found.items():
            say(f"Dependency {tool}: {path or 'not available'}")
        console.print("Planned dependency check: nmap --version")
        if elevation is not None:
            say(
                "Planned command (UDP, first): "
                + nmap_execution.command_line(datagrams, elevation)
                + f" (timeout {nmap_execution.timeout_for(nmap_execution.UDP, udp_ranges)}s)"
            )
            if udp_detection:
                say(
                    "Planned command (UDP, if ports answer): "
                    + udp_detection
                    + f" (timeout {nmap_execution.UDP_DETECTION_TIMEOUT}s)"
                )
        for command in planned[: len(runs)]:
            say("Planned command: " + command)
        if detect:
            probe = list(
                nmap_execution.plan(
                    selected.target,
                    nmap_execution.SERVICE_DETECTION,
                    ports=((1, 1),),
                    limits=limits,
                ).arguments
            )
            probe[probe.index("-p") + 1] = "<open ports>"
            say("Planned command, if ports are open: nmap " + " ".join(probe))
        else:
            console.print("Service names are port-based guesses; no NSE or version probes are run.")
        if not ports_only:
            console.print("Follow-ups on open ports only, shown exactly before they run:")
            for kind, text in CATALOGUE.items():
                if kind not in skipped:
                    if metadata_only and kind == "web":
                        text = "curl HEAD on HTTP(S) ports"
                    say(f"  {kind}: {text}")
            if follow_words is not None:
                summary = _gobuster_summary(follow_words, options)
                say("  " + summary + " Only on origins that answer HTTP.")
    if dry_run:
        console.print("Dry run: no tool executed and no network traffic generated.")
        return
    console.print("Running: this command is the authorization for the plan above.")
    live.note(console, "It is limited to the displayed address. Ctrl+C keeps what is finished.")
    try:
        root = _prepare_workspace(root, exists, selected.target)
        _record_authorization(root, selected.target, planned)
    except ERRORS as exc:
        show_error(exc)
    session = Session(root, selected.target, compact=not verbose)
    session.elevation = elevation
    session.profile = selected.profile
    session.budget = budget
    session.pause = budget.pause
    session.check_references = check_references
    session.metadata_only = metadata_only
    session.max_references = max_references
    session.resume = resume
    if previous:
        session.report_group = (
            previous.get("report_group") or previous.get("event_id") or session.run_id
        )
    session.skip = skipped
    session.settings = {
        "skip": sorted(skipped),
        "ports_only": ports_only,
        "check_references": check_references,
        "load": budget.load,
        "wordlist": follow_words.sha256 if follow_words else None,
        "service_detection": detect,
        "metadata_only": metadata_only,
        "udp": elevation is not None,
        "udp_ports": udp_ports,
    }
    changed = _changed_settings(previous or {}, session.settings)
    if changed:
        warn(
            f"--resume with other settings than the earlier run ({', '.join(changed)}). "
            "Operations it already completed are not repeated with the new ones; run without "
            "--resume to repeat them."
        )
    explicit = bool(origin) or tls_port is not None
    done = frozenset(
        (item["kind"], item["port"])
        for item in (previous or {}).get("operations") or ()
        if item.get("status") in ("completed", "no response")
    )

    def authorize(lines: list[str]) -> None:
        _record_authorization(session.root, session.target, lines)

    def work() -> bool:
        if previous:
            for item in previous.get("operations") or ():
                if (item.get("kind"), item.get("port")) in done:
                    session.operation(item["kind"], item["port"], item["status"], "earlier run")
        if elevation is not None:
            # First, so that sudo is asked once before anything is sent, and its credentials are
            # dropped before the long TCP scan instead of being kept alive through it.
            _udp_stage(session, selected.target, limits, authorize, previous, udp_ranges, detect)
        result = discovery.run(
            session,
            selected.target,
            selected.profile,
            limits,
            previous["discovery"] if previous else None,
        )
        ports = sorted(result.open.items()) if result.imports or result.open else None
        if detect and result.open and not result.silent:
            discovery.identify(session, result, selected.target, limits, authorize)
        if origin:
            # A wordlist given with --web-url applies to that origin only.
            _explicit_web(session, origin, words, options, get)
        if tls_port is not None:
            session.tls(tls_port)
        if ports_only:
            session.records.append(Record("follow-ups", "skipped", "--ports-only"))
            applicable, _ = selection.select(
                ports or [], identified=result.identified, probe_unknown=probe_unknown
            )
            for step in applicable:
                session.operation(step.kind, step.port, "omitted", "--ports-only")
        elif result.silent:
            session.records.append(Record("follow-ups", "not run", "the target stopped answering"))
        elif ports is not None:
            covered = set()
            if origin:
                default_port = 443 if origin.startswith("https") else 80
                covered.add(("web", urlsplit(origin).port or default_port))
            if tls_port is not None:
                covered.add(("tls", tls_port))
            no_paths = None
            if words is None and follow_words is None:
                no_paths = "--no-wordlist" if no_wordlist else "no --wordlist given"
            _follow_ups(
                session,
                ports,
                skip=skipped,
                covered=frozenset(covered),
                words=follow_words,
                options=options,
                domain=domain,
                identified=result.identified,
                probe_unknown=probe_unknown,
                explicit_list=wordlist is not None and not origin,
                no_paths_reason=no_paths,
                done=done,
            )
            if check_references and previous and previous.get("references") != "all":
                _check_earlier_origins(session, {port for kind, port in done if kind == "web"})
        return not result.imports

    try:
        _execute(session, work, report_count=explicit, overview=True)
    finally:
        if elevation is not None:
            elevation.release()  # idempotent: nothing stays authorized after the command


def _udp_stage(
    session: Session,
    target: str,
    limits: nmap_execution.Limits,
    authorize: Callable[[list[str]], None],
    previous: dict | None,
    ports: port_ranges.Ranges | None,
    detect: bool,
) -> None:
    """The UDP stage of ``scan``; a resumed run does not repeat one that finished."""
    earlier = (previous or {}).get("udp") or {}
    follow = (earlier.get("detection") or {}).get("status", "not run")
    if earlier.get("status") == "completed" and (
        not detect or follow in ("completed", "not needed")
    ):
        session.udp = earlier
        live.note(console, "UDP was scanned completely by the earlier run; not repeated.")
        return
    session.udp = discovery.udp(session, target, limits, authorize, ports=ports, detect=detect)


def web_command(
    target: TargetArgument,
    url: Annotated[
        str,
        typer.Option("--url", help="HTTP(S) URL on the same IP; an optional base path is allowed."),
    ],
    workspace: SelectedWorkspace = None,
    get: Annotated[
        bool,
        typer.Option(
            "--get", help="Add GET /, robots.txt, OPTIONS and the standard content files."
        ),
    ] = False,
    check_references: CheckReferences = False,
    metadata_only: Annotated[
        bool, typer.Option("--metadata-only", help="Use HEAD only; do not request web bodies.")
    ] = False,
    max_references: MaxReferences = web_execution.DEFAULT_MAX_REFERENCES,
    dry_run: DryRun = False,
    wordlist: Wordlist = None,
    gobuster_method: Method = "HEAD",
    threads: Annotated[
        int | None,
        typer.Option("--threads", min=1, max=web_execution.MAX_THREADS, help="Gobuster workers."),
    ] = None,
    delay: Annotated[
        int | None,
        typer.Option(
            "--delay",
            min=0,
            max=web_execution.MAX_DELAY_MS,
            help="Gobuster wait per worker in ms (default: keeps within --max-rate).",
        ),
    ] = None,
    extensions: Extensions = None,
    exclude_status: ExcludeStatus = None,
    exclude_length: ExcludeLength = None,
    max_requests: MaxRequests = wordlists.DEFAULT_MAX_REQUESTS,
    gobuster_timeout: GobusterTimeout = None,
    strict_wordlist: StrictWordlist = False,
    skip_unsafe_words: SkipUnsafe = False,
    load: Load = "normal",
    max_rate: MaxRate = None,
    max_connections: MaxConnections = None,
) -> None:
    """Query one HTTP(S) URL of the authorized IP and optionally enumerate paths."""
    try:
        if metadata_only and (get or check_references or wordlist or gobuster_method != "HEAD"):
            raise nmap_execution.ExecutionError(
                "--metadata-only excludes --get, --check-references and Gobuster."
            )
        selected = nmap_execution.plan(target)
        origin = web_execution.endpoint(selected.target, url)
        # The same budget as an integrated scan: a standalone command is not a faster one.
        budget = budgets.resolve(
            load,
            rate=max_rate,
            threads=threads,
            delay_ms=delay,
            connections=max_connections,
        )
        if wordlist is None:
            # No list to run: keep the operator's own values so unusable options are refused.
            workers = web_execution.DEFAULT_THREADS if threads is None else threads
            wait = delay or 0
        else:
            workers, wait = budget.threads, budget.delay_ms
        words, options = _dir_inputs(
            wordlist=wordlist,
            method=gobuster_method,
            threads=workers,
            delay=wait,
            extensions=extensions,
            exclude_status=exclude_status,
            exclude_length=exclude_length,
            max_requests=max_requests,
            timeout=gobuster_timeout,
            strict=strict_wordlist,
        )

        def work(session: Session) -> None:
            session.check_references = check_references
            session.metadata_only = metadata_only
            session.max_references = max_references
            session.budget = budget
            session.pause = budget.pause
            _explicit_web(session, origin, words, options, get)

        _single(
            selected.target,
            workspace,
            dry_run,
            lambda: _web_preview(
                origin,
                words,
                options,
                get,
                check_references=check_references,
                max_references=max_references,
                load=budget,
                metadata_only=metadata_only,
            ),
            work,
        )
    except ERRORS as exc:
        show_error(exc)


def _single(
    target: str,
    workspace: Path | None,
    dry_run: bool,
    preview: Callable[[], list[str]],
    work: Callable[[Session], object],
    failed: Callable[[Session], bool] | None = None,
) -> None:
    """Shared preview, audit and analysis for one explicit query command.

    ``failed`` says, after ``work``, that the command did not do what it was asked (exit 1).
    """
    root, exists = _select_workspace(workspace, target)
    planned = preview()
    if dry_run:
        console.print("Dry run: no tool executed, no connection made.")
        return
    console.print("Running: this command is the authorization for the plan above.")
    root = _prepare_workspace(root, exists, target)
    _record_authorization(root, target, planned)
    session = Session(root, target)

    def run() -> bool:
        work(session)
        return failed is not None and failed(session)

    _execute(session, run)


def _planned(lines: list[str]) -> list[str]:
    for line in lines:
        say("Planned: " + line)
    return lines


def tls_command(
    target: TargetArgument,
    port: Annotated[int, typer.Option("--port", min=1, max=65535, help="Authorized TLS port.")],
    workspace: SelectedWorkspace = None,
    dry_run: DryRun = False,
) -> None:
    """Record one descriptive TLS handshake without validating certificate trust."""
    try:
        selected, port = tls_execution.validate(target, port)

        def preview() -> list[str]:
            line = f"Authorized TLS scope: {selected}:{port}; certificate trust not verified."
            say(line)
            return [line]

        _single(
            selected,
            workspace,
            dry_run,
            preview,
            lambda session: session.tls(port),
        )
    except ERRORS as exc:
        show_error(exc)


def _socket_command(
    probe: str, target: str, port: int, workspace: Path | None, dry_run: bool
) -> None:
    try:
        selected, port = probes.validate(target, port)
        step = selection.Step(probe, port)
        _single(
            selected,
            workspace,
            dry_run,
            lambda: _planned(describe(step, selected)),
            lambda session: session.probe(probe, port),
        )
    except ERRORS as exc:
        show_error(exc)


def udp_command(
    target: TargetArgument,
    workspace: SelectedWorkspace = None,
    dry_run: DryRun = False,
    ports: Annotated[
        str | None,
        typer.Option(
            "--ports",
            help="UDP ports instead of Nmap's 1,000 most common: 'all', or e.g. 53,161,1000-2000.",
        ),
    ] = None,
    service_detection: Annotated[
        bool,
        typer.Option(
            "--service-detection/--no-service-detection",
            help="nmap -sV on the UDP ports that answered or stayed silent (default: yes).",
        ),
    ] = True,
    max_rate: Annotated[
        int | None,
        typer.Option(
            "--max-rate",
            min=1,
            max=nmap_execution.UDP_MAX_RATE,
            help=f"Ceiling of UDP probes per second (default {nmap_execution.UDP_MAX_RATE}).",
        ),
    ] = None,
    load: Load = "normal",
    no_sudo: NoSudo = False,
) -> None:
    """Scan the UDP ports with nmap -sU (reviewed payloads), then identify the ports that answer."""
    elevation = None
    try:
        budget = budgets.resolve(load)
        limits = nmap_execution.Limits(
            max_rate or min(budget.rate, nmap_execution.UDP_MAX_RATE), budget.parallelism
        ).validate()
        ranges = _udp_ports(ports)
        elevation = privilege.resolve(nmap_execution.executable(), allow_sudo=not no_sudo)
        selected = nmap_execution.plan(
            target, nmap_execution.UDP, ports=ranges, limits=limits, elevation=elevation
        )

        def preview() -> list[str]:
            lines = [nmap_execution.command_line(selected, elevation)]
            if service_detection:
                lines.append(_udp_detection_preview(selected.target, limits, elevation))
            _planned(lines)
            say(f"Scope: {_udp_scope(ranges)}")
            say(f"UDP privileges: {elevation.mode}: {elevation.note}")
            say(f"Timeout: {nmap_execution.timeout_for(nmap_execution.UDP, ranges)}s")
            return lines

        def work(session: Session) -> None:
            session.elevation = elevation
            session.udp = discovery.udp(
                session,
                selected.target,
                limits,
                lambda lines: _record_authorization(session.root, session.target, lines),
                ports=ranges,
                detect=service_detection,
            )

        def failed(session: Session) -> bool:
            # Asked for UDP and got none: the exit status says so, unlike in ``scan``.
            return session.udp is None or session.udp["status"] != "completed"

        _single(selected.target, workspace, dry_run, preview, work, failed)
    except ERRORS as exc:
        show_error(exc)
    finally:
        if elevation is not None:
            elevation.release()


def banner_command(
    target: TargetArgument,
    port: Annotated[int, typer.Option("--port", min=1, max=65535, help="Authorized TCP port.")],
    workspace: SelectedWorkspace = None,
    dry_run: DryRun = False,
) -> None:
    """Read a server greeting without sending any data."""
    _socket_command("greeting", target, port, workspace, dry_run)


def smb_command(
    target: TargetArgument,
    port: Annotated[int, typer.Option("--port", min=1, max=65535)] = 445,
    workspace: SelectedWorkspace = None,
    dry_run: DryRun = False,
) -> None:
    """Record SMB2 dialect and signing settings; no session, login or share access."""
    _socket_command("smb", target, port, workspace, dry_run)


def _protocol_command(
    protocol: str,
    target: str,
    port: int,
    domain: str | None,
    workspace: Path | None,
    dry_run: bool,
    ad_srv: bool = False,
) -> None:
    try:
        selected = nmap_execution.plan(target).target
        if domain:
            protocols.validate_domain(domain)
        if ad_srv and not domain:
            raise nmap_execution.ExecutionError("--ad-srv requires an explicit --domain.")
        step = selection.Step(protocol, port)
        _single(
            selected,
            workspace,
            dry_run,
            lambda: _planned(describe(step, selected, domain=domain, ad_srv=ad_srv)),
            lambda session: session.query(protocol, port, domain=domain, ad_srv=ad_srv),
        )
    except ERRORS as exc:
        show_error(exc)


def dns_command(
    target: TargetArgument,
    domain: Annotated[
        str | None,
        typer.Option("--domain", help="Authorized zone for SOA, NS and optional AD SRV."),
    ] = None,
    port: Annotated[int, typer.Option("--port", min=1, max=65535)] = 53,
    workspace: SelectedWorkspace = None,
    dry_run: DryRun = False,
    ad_srv: Annotated[
        bool, typer.Option("--ad-srv", help="Query fixed AD SRV records for --domain.")
    ] = False,
) -> None:
    """Query the target DNS server with dig; recursion disabled, no zone transfer."""
    _protocol_command("dns", target, port, domain, workspace, dry_run, ad_srv=ad_srv)


def ldap_command(
    target: TargetArgument,
    port: Annotated[int, typer.Option("--port", min=1, max=65535)] = 389,
    workspace: SelectedWorkspace = None,
    dry_run: DryRun = False,
) -> None:
    """Read the LDAP rootDSE anonymously with ldapsearch; no directory entries."""
    _protocol_command("ldap", target, port, None, workspace, dry_run)


def doctor(workspace: SelectedWorkspace = None) -> None:
    """Check dependencies; with a workspace, record their local version queries."""
    binary = nmap_execution.executable()
    if not binary:
        error_console.print("Nmap is not available on PATH.")
        raise typer.Exit(code=1)
    console.print(Text.assemble(("Nmap executable: ", "bold"), safe(binary)))
    try:
        say(f"Nmap files: reviewed ({nmapdata.verify(binary).release.name})")
    except ERRORS as exc:
        warn(f"Nmap files: {exc} Version detection will not run.")
    root = None
    try:
        if workspace is not None or (Path.cwd() / MARKER).is_file():
            root = workspace_root(workspace or Path("."))
            result = nmap_execution.run_operation(root, "version")
            say(nmap_execution.detected_version(result))
    except ERRORS as exc:
        show_error(exc)
    checks = {
        "curl": lambda: web_execution.detect_version(root, None, "curl"),
        "gobuster": lambda: web_execution.detect_version(root, None, "gobuster"),
        "dig": lambda: protocols.detect_version(root, None, "dns"),
        "ldapsearch": lambda: protocols.detect_version(root, None, "ldap"),
    }
    for tool, detect in checks.items():
        path = shutil.which(tool)
        say(f"{tool}: {path or 'not available (optional)'}")
        if path and root:
            try:
                say(f"  {detect()}")
            except ERRORS as exc:
                warn(str(exc))
    say(f"TLS, greeting and SMB negotiation: Python ssl/socket; {ssl.OPENSSL_VERSION}")
    say(
        f"Nmap UDP scan (scan, udp): {nmap_execution.UDP_TOP_PORTS} most common ports with "
        "reviewed payloads, then -sV on the ports that answered; raw sockets: "
        + nmap_execution.privilege_note(binary)
    )
    say(
        "Other UDP: scan sends one NetBIOS node status request (UDP 137) when 139 or 445 is "
        "open; --skip netbios omits it. No SNMP or NFS query is ever sent."
    )
    words, source = wordlists.default_path()
    shown = words if words is not None and words.is_file() else "not available"
    say(f"Default web wordlist: {shown} ({source})")
    say(DISABLED)
    if root is None:
        console.print("Use -w WORKSPACE to check and audit tool versions.")


def register(app: typer.Typer) -> None:
    app.command()(doctor)
    app.command()(scan)
    app.command("web")(web_command)
    app.command("tls")(tls_command)
    app.command("banner")(banner_command)
    app.command("smb")(smb_command)
    app.command("udp")(udp_command)
    app.command("dns")(dns_command)
    app.command("ldap")(ldap_command)
