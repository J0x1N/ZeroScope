"""Commands that query one explicitly authorized IP address."""

import shutil
import ssl
import time
import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated
from urllib.parse import urlsplit

import typer
from rich.table import Table
from rich.text import Text

from zeroscope.cli.common import show_error
from zeroscope.cli.session import ERRORS, TOOLS, Record, Session, describe, say, warn
from zeroscope.core.workspace import MARKER, default_workspace, init_workspace
from zeroscope.execution import nmap as nmap_execution
from zeroscope.execution import probes, protocols, selection
from zeroscope.execution import tls as tls_execution
from zeroscope.execution import web as web_execution
from zeroscope.execution import wordlist as wordlists
from zeroscope.execution.lock import execution_lock
from zeroscope.findings.engine import analyze as analyze_findings
from zeroscope.overview.build import build as build_overview
from zeroscope.parsers import nmap
from zeroscope.reporting.audit import attach_command_audit, record_event, source_snapshot
from zeroscope.storage.database import DATABASE, workspace_root
from zeroscope.storage.views import read_view
from zeroscope.ui import live
from zeroscope.ui import overview as overview_ui
from zeroscope.ui.terminal import console, error_console, safe
from zeroscope.ui.views import show_dashboard

INTERRUPTED_EXIT = 130
DISABLED = (
    "Disabled by design: Nmap -sV and NSE, UDP and SNMP queries (community strings), SMB share "
    "and user listing, FTP/SMB login attempts, DNS zone transfers, NFS export listing."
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
) -> list[str]:
    """Print (through ``echo``) and return the exact explicit web operations."""
    echo(f"Authorized web origin: {web_execution.origin_of(url)}; redirects will not be followed.")
    base = urlsplit(url).path
    if base:
        echo(
            f"Base path: {base}. Wordlist entries beginning with / and entries outside it "
            "are requested from the origin root; nothing leaves the origin."
        )
    if url.startswith("https://"):
        echo("HTTPS certificate trust is not verified for these queries.")
    operations = ["headers"] + (["root", "robots", "options"] if get else [])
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
    session.curl(url, "headers")
    if get:
        for operation in ("root", "robots", "options"):
            session.curl(url, operation)
    if words is not None:
        session.gobuster(url, words, options)


def _select_workspace(option: Path | None, target: str, *, echo: bool = True) -> tuple[Path, bool]:
    """Resolve the workspace and start auditing into it when it already exists."""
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
        return (
            "partial" if any(item.status == "completed" for item in session.records) else "failed"
        )
    return "completed"


def _record_run(session: Session, outcome: str) -> None:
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
    record_event(
        session.root,
        {
            "event_id": uuid.uuid4().hex,
            "status": "completed",
            "command": "zeroscope",
            "tool": "ZeroScope",
            "operation": "run-summary",
            "target": session.target,
            "workspace": str(session.root),
            "profile": session.profile,
            "outcome": outcome,
            "started_at": session.started.isoformat(),
            "duration_seconds": round(session.seconds, 1),
            "not_applicable": session.not_applicable,
            "steps": steps,
        },
    )


def _show_steps(session: Session) -> None:
    """The steps of a run that stored nothing, so there is no overview to show."""
    for item in session.records:
        live.step(console, item.status, item.step, item.detail, item.seconds)


def _finish(
    session: Session, *, outcome: str, report_count: bool = True, overview: bool = False
) -> None:
    """Analyze whatever was imported and show it, even after failures or cancellation."""
    if overview:
        _record_run(session, outcome)
    else:
        _show_summary(session)
    if not (session.root / DATABASE).exists():
        if overview:
            _show_steps(session)
        return
    analyze_findings(session.root)
    console.print(
        f"Analysis updated; {len(session.imports)} additional imports saved."
        if report_count
        else "Analysis updated."
    )
    if overview:
        overview_ui.render(console, build_overview(session.root, session.target), status=outcome)
    else:
        show_dashboard(console, read_view(session.root, session.target))


def _execute(
    session: Session,
    work: Callable[[], bool],
    *,
    report_count: bool = True,
    overview: bool = False,
) -> None:
    """Run authorized steps under the workspace lock and always preserve partial results."""
    interrupted = failed = False
    try:
        try:
            with execution_lock(session.root):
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


def _progress(compact: bool, limit: int) -> Callable[[float], None]:
    """Report elapsed time against the profile limit; sparsely when compact."""
    reported = [0.0]

    def show(seconds: float) -> None:
        gap = 0 if not compact else 15 if seconds < 60 else 60
        if seconds - reported[0] >= gap - 1:
            reported[0] = seconds
            console.print(f"Nmap running; elapsed {seconds:.0f}s (limit {limit}s).")

    return show


def _run_nmap(
    session: Session, selected: nmap_execution.Plan, *, tolerate: bool
) -> list[tuple[int, str]] | None:
    """Return open ports, or None when Nmap failed but explicit stages may continue."""
    started = None
    label = f"nmap {selected.profile}"
    try:
        if not session.compact:
            console.print("Running local Nmap version check...")
        version = nmap_execution.detected_version(
            nmap_execution.run_operation(session.root, "version")
        )
        say(f"Running {selected.profile} with {version}...")
        started = time.monotonic()
        result = nmap_execution.run_operation(
            session.root,
            selected.profile,
            target=selected.target,
            tool_version=version,
            authorized=True,
            progress=_progress(session.compact, nmap_execution.PROFILES[selected.profile][1]),
        )
        elapsed = time.monotonic() - started
        if not session.compact:
            console.print(f"Nmap status: {result.status}; elapsed {elapsed:.1f}s.")
        session.files(result.files)
        import_id = nmap_execution.import_result(session.root, selected, result)
    except ERRORS as exc:
        elapsed = None if started is None else time.monotonic() - started
        if elapsed is not None:
            console.print(f"Scan stopped or failed; elapsed {elapsed:.1f}s.")
        interrupted = getattr(exc, "status", None) == "interrupted"
        session.records.append(
            Record(label, "interrupted" if interrupted else "failed", str(exc), elapsed)
        )
        if interrupted:
            warn(str(exc))
            raise KeyboardInterrupt from exc
        if not tolerate:
            show_error(exc)
        warn(f"Nmap failed: {exc}")
        return None
    session.records.append(Record(label, "completed", f"import #{import_id}", elapsed))
    if session.compact:
        live.step(
            console,
            "completed",
            label,
            f"Nmap status: {result.status}; elapsed {elapsed:.1f}s; import #{import_id}",
        )
    else:
        say(f"Import #{import_id} saved; SHA-256 {nmap_execution.digest(result.stdout)}")
    observations = nmap.parse(result.stdout)
    ports = [port for host in observations.hosts for port in host.ports]
    console.print(
        f"Recorded {len(ports)} TCP port observations; "
        f"{sum(port.state == 'open' for port in ports)} reported open."
    )
    if not session.compact:
        listed = [port for port in ports if port.state != "closed"]
        for port in listed[:50]:
            say(
                f"{port.protocol}/{port.number}: {port.state}; "
                f"port-based service label: {port.service or 'unknown'}"
            )
        if len(listed) > 50:
            console.print(
                f"{len(listed) - 50} additional observations are available in the workspace."
            )
        if len(ports) > len(listed):
            console.print(f"{len(ports) - len(listed)} closed ports are retained in the inventory.")
    return selection.open_tcp_ports(observations, selected.target)


def _follow_ups(
    session: Session,
    ports: list[tuple[int, str]],
    *,
    skip: frozenset[str],
    covered: frozenset[tuple[str, int]],
    words: wordlists.Wordlist | None,
    options: web_execution.DirOptions,
    domain: str | None,
    wordlist_given: bool,
) -> None:
    for kind in selection.KINDS:
        if kind in skip:
            session.records.append(Record(kind, "skipped", f"--skip {kind}"))
    if not ports:
        console.print("No open ports; no follow-up queries.")
        session.not_applicable = [kind for kind in selection.KINDS if kind not in skip]
        return
    steps, omitted = selection.select(ports, skip=skip, covered=covered)
    handled = {step.kind for step in (*steps, *omitted)} | {kind for kind, _ in covered}
    session.not_applicable = [
        kind for kind in selection.KINDS if kind not in skip and kind not in handled
    ]
    for step in omitted:
        say(f"Not selected (per-protocol limit): {step.kind} tcp/{step.port}; run it explicitly.")
        session.records.append(Record(f"{step.kind} tcp/{step.port}", "not run", "limit"))
    if not steps:
        console.print("No additional descriptive queries apply to the open ports.")
        return
    console.print(
        "Follow-up queries selected from the open ports (closed catalogue)"
        + (f": {len(steps)} steps" if session.compact else ":")
    )
    if session.compact:
        live.note(console, " · ".join(f"{step.kind} tcp/{step.port}" for step in steps))
    planned = []
    for step in steps:
        lines = describe(step, session.target, domain=domain, words=words, options=options)
        tool = TOOLS.get(step.kind)
        if tool and not shutil.which(tool):
            say(f"  {step.kind} tcp/{step.port}: will be skipped; {tool} is not available.")
        if not session.compact:
            for line in lines:
                say("  " + line)
        planned.extend(lines)
    _record_authorization(session.root, session.target, planned)
    web_seen = False
    session.indent = 2
    try:
        for index, step in enumerate(steps, 1):
            live.counter(console, index, len(steps), f"{step.kind} tcp/{step.port}")
            if session.follow_up(step, words=words, options=options, domain=domain):
                web_seen = True
    except KeyboardInterrupt:
        for rest in steps[index:]:
            session.records.append(
                Record(f"{rest.kind} tcp/{rest.port}", "not run", "interrupted before it started")
            )
        raise
    finally:
        session.indent = 0
    if words is not None and not web_seen:
        warn("The wordlist was not used: no HTTP(S) origin answered.")
    if not wordlist_given and any(step.kind == "web" for step in steps):
        session.records.append(Record("gobuster paths", "not run", "no --wordlist given"))


CATALOGUE = {
    "web": "curl HEAD, GET /, GET /robots.txt, OPTIONS on HTTP(S) ports",
    "tls": "one TLS handshake on TLS ports",
    "greeting": "passive server greeting read (FTP, SSH, SMTP, POP3, IMAP and similar)",
    "smb": "SMB2 NEGOTIATE on 445",
    "ldap": "anonymous LDAP rootDSE read",
    "dns": "DNS reverse lookup on the target with recursion disabled",
}


def _plan_lines(
    *,
    skipped: frozenset[str],
    ports_only: bool,
    origin: str | None,
    get: bool,
    tls_port: int | None,
    words: wordlists.Wordlist | None,
) -> list[str]:
    """What the command will do, in a few words. The exact commands are in --dry-run."""
    lines = ["Nmap TCP connect inventory; no -sV, no NSE: service names stay port labels"]
    if origin:
        extra = " + GET /, GET /robots.txt, OPTIONS" if get else ""
        gobuster = f" + gobuster ({words.entries} entries)" if words is not None else ""
        lines.append(f"Web origin {origin}: curl HEAD{extra}{gobuster}")
    if tls_port is not None:
        lines.append(f"TLS handshake on tcp/{tls_port}; certificate trust is not verified")
    if ports_only:
        lines.append("Follow-up queries disabled (--ports-only)")
        return lines
    kinds = [kind for kind in selection.KINDS if kind not in skipped]
    lines.append("Then, on open ports only: " + (", ".join(kinds) or "nothing (all skipped)"))
    if words is not None and not origin:
        lines.append(f"gobuster ({words.entries} entries) on origins that answer HTTP")
    return lines


def _tips(
    profile: str, words: wordlists.Wordlist | None, ports_only: bool, skipped: frozenset[str]
) -> list[str]:
    tips = []
    if profile == "tcp-basic":
        tips.append(
            "tcp-basic checks 16 ports; wider coverage: --profile tcp-common (1000) or tcp-full."
        )
    if words is None and not ports_only and "web" not in skipped:
        tips.append("No --wordlist: web paths are not enumerated; add --wordlist PATH to do it.")
    return tips


def scan(
    target: TargetArgument,
    workspace: SelectedWorkspace = None,
    profile: Annotated[
        str, typer.Option("--profile", help="tcp-basic, tcp-common, or tcp-full.")
    ] = "tcp-basic",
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
    skip: Annotated[
        list[str] | None,
        typer.Option("--skip", help="Follow-up kind to omit: web, tls, greeting, smb, ldap, dns."),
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
    wordlist: Wordlist = None,
    gobuster_method: Method = "HEAD",
    threads: Threads = 10,
    delay: Delay = 0,
    extensions: Extensions = None,
    exclude_status: ExcludeStatus = None,
    exclude_length: ExcludeLength = None,
    max_requests: MaxRequests = wordlists.DEFAULT_MAX_REQUESTS,
    gobuster_timeout: GobusterTimeout = None,
    strict_wordlist: StrictWordlist = False,
    skip_unsafe_words: SkipUnsafe = False,
    verbose: Verbose = False,
) -> None:
    """Inventory one authorized IP, then run descriptive queries on its open ports."""
    try:
        selected = nmap_execution.plan(target, profile)
        skipped = frozenset(skip or ())
        if not skipped <= set(selection.KINDS):
            raise nmap_execution.ExecutionError(
                "--skip accepts: " + ", ".join(selection.KINDS) + "."
            )
        if get and not web_url:
            raise nmap_execution.ExecutionError("--get requires --web-url.")
        if wordlist and ports_only and not web_url:
            raise nmap_execution.ExecutionError("--wordlist requires --web-url or follow-ups.")
        if domain:
            protocols.validate_domain(domain)
        origin = web_execution.endpoint(selected.target, web_url) if web_url else None
        if tls_port is not None:
            tls_execution.validate(selected.target, tls_port)
        root, exists = _select_workspace(workspace, selected.target, echo=False)
        live.banner(console, "dry run" if dry_run else "running")
        words, options = _dir_inputs(
            wordlist=wordlist,
            method=gobuster_method,
            threads=threads,
            delay=delay,
            extensions=extensions,
            exclude_status=exclude_status,
            exclude_length=exclude_length,
            max_requests=max_requests,
            timeout=gobuster_timeout,
            strict=strict_wordlist,
            echo=False,
        )
    except ERRORS as exc:
        show_error(exc)
    detailed = verbose or dry_run
    found = {
        tool: nmap_execution.executable() if tool == "nmap" else shutil.which(tool)
        for tool in ("nmap", "curl", "gobuster", "dig", "ldapsearch")
    }
    _, timeout, description = nmap_execution.PROFILES[selected.profile]
    planned = ["nmap " + " ".join(selected.arguments)]
    echo = say if detailed else _silent
    if origin:
        planned += _web_preview(origin, words, options, get, echo)
    if tls_port is not None:
        line = (
            f"TLS handshake: {selected.target}:{tls_port}; certificate trust will not be verified."
        )
        echo("Planned " + line)
        planned.append(line)
    rows: list[tuple[str, Text | str]] = [
        ("Target", f"{selected.target}  one literal IP; no other address is contacted"),
        ("Workspace", f"{root} ({'existing' if exists else 'will be created'})"),
        ("Profile", f"{selected.profile} · {description} · timeout {timeout}s"),
        ("Tools", live.tools(console, found)),
    ]
    if words is not None:
        described = (line.removeprefix("Wordlist: ") for line in words.describe())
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
                )
            ),
        )
    )
    live.facts(console, rows)
    for tip in _tips(selected.profile, words, ports_only, skipped):
        live.note(console, tip)
    if detailed:
        for tool, path in found.items():
            say(f"Dependency {tool}: {path or 'not available'}")
        console.print("Planned dependency check: nmap --version")
        say("Planned command: nmap " + " ".join(selected.arguments))
        console.print("Service names are port-based guesses; no NSE or version probes are run.")
        if not ports_only:
            console.print("Follow-ups on open ports only, shown exactly before they run:")
            for kind, text in CATALOGUE.items():
                if kind not in skipped:
                    say(f"  {kind}: {text}")
            if words is not None and not origin:
                say("  " + _gobuster_summary(words, options) + " Only on origins that answer HTTP.")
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
    session.profile = selected.profile
    explicit = bool(origin) or tls_port is not None

    def work() -> bool:
        ports = _run_nmap(session, selected, tolerate=explicit)
        if origin:
            # A wordlist given with --web-url applies to that origin only.
            _explicit_web(session, origin, words, options, get)
        if tls_port is not None:
            session.tls(tls_port)
        if ports_only:
            session.records.append(Record("follow-ups", "skipped", "--ports-only"))
        elif ports is not None:
            covered = set()
            if origin:
                default = 443 if origin.startswith("https") else 80
                covered.add(("web", urlsplit(origin).port or default))
            if tls_port is not None:
                covered.add(("tls", tls_port))
            _follow_ups(
                session,
                ports,
                skip=skipped,
                covered=frozenset(covered),
                words=None if origin else words,
                options=options,
                domain=domain,
                wordlist_given=words is not None,
            )
        return ports is None

    _execute(session, work, report_count=explicit, overview=True)


def web_command(
    target: TargetArgument,
    url: Annotated[
        str,
        typer.Option("--url", help="HTTP(S) URL on the same IP; an optional base path is allowed."),
    ],
    workspace: SelectedWorkspace = None,
    get: Annotated[
        bool, typer.Option("--get", help="Add GET /, GET /robots.txt and OPTIONS.")
    ] = False,
    dry_run: DryRun = False,
    wordlist: Wordlist = None,
    gobuster_method: Method = "HEAD",
    threads: Threads = 10,
    delay: Delay = 0,
    extensions: Extensions = None,
    exclude_status: ExcludeStatus = None,
    exclude_length: ExcludeLength = None,
    max_requests: MaxRequests = wordlists.DEFAULT_MAX_REQUESTS,
    gobuster_timeout: GobusterTimeout = None,
    strict_wordlist: StrictWordlist = False,
    skip_unsafe_words: SkipUnsafe = False,
) -> None:
    """Query one HTTP(S) URL of the authorized IP and optionally enumerate paths."""
    try:
        selected = nmap_execution.plan(target)
        origin = web_execution.endpoint(selected.target, url)
        words, options = _dir_inputs(
            wordlist=wordlist,
            method=gobuster_method,
            threads=threads,
            delay=delay,
            extensions=extensions,
            exclude_status=exclude_status,
            exclude_length=exclude_length,
            max_requests=max_requests,
            timeout=gobuster_timeout,
            strict=strict_wordlist,
        )
        _single(
            selected.target,
            workspace,
            dry_run,
            lambda: _web_preview(origin, words, options, get),
            lambda session: _explicit_web(session, origin, words, options, get),
        )
    except ERRORS as exc:
        show_error(exc)


def _single(
    target: str,
    workspace: Path | None,
    dry_run: bool,
    preview: Callable[[], list[str]],
    work: Callable[[Session], object],
) -> None:
    """Shared preview, audit and analysis for one explicit query command."""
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
        return False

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
) -> None:
    try:
        selected = nmap_execution.plan(target).target
        if domain:
            protocols.validate_domain(domain)
        step = selection.Step(protocol, port)
        _single(
            selected,
            workspace,
            dry_run,
            lambda: _planned(describe(step, selected, domain=domain)),
            lambda session: session.query(protocol, port, domain=domain),
        )
    except ERRORS as exc:
        show_error(exc)


def dns_command(
    target: TargetArgument,
    domain: Annotated[
        str | None, typer.Option("--domain", help="Authorized zone for SOA and NS queries.")
    ] = None,
    port: Annotated[int, typer.Option("--port", min=1, max=65535)] = 53,
    workspace: SelectedWorkspace = None,
    dry_run: DryRun = False,
) -> None:
    """Query the target DNS server with dig; recursion disabled, no zone transfer."""
    _protocol_command("dns", target, port, domain, workspace, dry_run)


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
    app.command("dns")(dns_command)
    app.command("ldap")(ldap_command)
