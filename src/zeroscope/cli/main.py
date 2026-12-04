"""The ZeroScope command-line entry point."""

import json
import shutil
import ssl
import time
import uuid
from datetime import UTC, datetime
from enum import StrEnum
from importlib.metadata import version
from pathlib import Path
from typing import Annotated

import typer
from rich.table import Table
from rich.text import Text

from zeroscope.core.observations import ImportDataError
from zeroscope.core.workspace import WorkspaceError, init_workspace, inspect_workspace
from zeroscope.execution import nmap as nmap_execution
from zeroscope.execution import tls as tls_execution
from zeroscope.execution import web as web_execution
from zeroscope.findings.engine import analyze as analyze_findings
from zeroscope.findings.engine import evidence_metadata, read_findings, review
from zeroscope.parsers import curl, gobuster, nmap
from zeroscope.reporting.audit import AuditedGroup, read_events, record_event, source_snapshot
from zeroscope.reporting.package import export_package
from zeroscope.reporting.reports import export_obsidian, report, write_managed
from zeroscope.storage.database import (
    import_details,
    list_rows,
    original_evidence,
    read_source,
    save_import,
    workspace_root,
)
from zeroscope.storage.views import read_view
from zeroscope.ui.terminal import console, error_console, safe, show_banner
from zeroscope.ui.views import (
    display_title,
    finding_category,
    show_dashboard,
    show_findings,
    show_target,
    sort_findings,
    values,
)

app = typer.Typer(
    help="Organize security assessment work locally.",
    no_args_is_help=True,
    add_completion=False,
    cls=AuditedGroup,
)
import_app = typer.Typer(help="Import local files; no external tools are executed.")
app.add_typer(import_app, name="import")
findings_app = typer.Typer(
    help="View and manually review deterministic observations.", invoke_without_command=True
)
app.add_typer(findings_app, name="findings")
target_app = typer.Typer(help="Inspect one explicitly recorded target.")
app.add_typer(target_app, name="target")
report_app = typer.Typer(help="Generate descriptive local reports.", invoke_without_command=True)
app.add_typer(report_app, name="report")
audit_app = typer.Typer(
    help="Inspect or export the private audit trail.", invoke_without_command=True
)
app.add_typer(audit_app, name="audit")

WorkspaceOption = Annotated[
    Path,
    typer.Option("--workspace", "-w", help="Workspace directory (default: current directory)."),
]


class FindingSort(StrEnum):
    rule = "rule"
    target = "target"
    category = "category"
    review = "review"
    date = "date"


def version_callback(value: bool) -> None:
    if value:
        console.print(f"ZeroScope {version('zeroscope')}")
        raise typer.Exit()


@app.callback()
def main(
    _version: Annotated[
        bool,
        typer.Option(
            "--version",
            callback=version_callback,
            is_eager=True,
            help="Show the installed version and exit.",
        ),
    ] = False,
) -> None:
    """Local-first assessment workspace management."""


@app.command()
def init(
    path: Annotated[
        Path,
        typer.Argument(help="Workspace directory (defaults to the current directory)."),
    ] = Path("."),
) -> None:
    """Initialize a local workspace without overwriting existing files."""
    try:
        root = init_workspace(path)
    except WorkspaceError as exc:
        error_console.print(Text.assemble(("Error: ", "bold red"), safe(exc)))
        raise typer.Exit(code=1) from exc
    show_banner()
    console.print(Text.assemble(("Workspace initialized: ", "green"), safe(root)))
    console.print("Directories: results, evidence, reports")


@app.command()
def status(
    path: Annotated[
        Path,
        typer.Argument(help="Workspace directory (defaults to the current directory)."),
    ] = Path("."),
) -> None:
    """Display the state of a local workspace."""
    try:
        root, metadata, missing = inspect_workspace(path)
    except WorkspaceError as exc:
        error_console.print(Text.assemble(("Error: ", "bold red"), safe(exc)))
        raise typer.Exit(code=1) from exc
    show_banner()
    table = Table(show_header=False, box=None, padding=(0, 2))
    table.add_column(style="bold")
    table.add_column(overflow="fold")
    table.add_row("Workspace", Text(safe(root)))
    table.add_row("Created", metadata.created_at.isoformat())
    table.add_row("Format", str(metadata.format_version))
    table.add_row("Directories", "Missing: " + ", ".join(missing) if missing else "Ready")
    console.print(table)
    if missing:
        raise typer.Exit(code=1)


def _show_error(exc: Exception) -> None:
    error_console.print(Text.assemble(("Error: ", "bold red"), safe(exc)))
    raise typer.Exit(code=1) from exc


@app.command()
def doctor(workspace: WorkspaceOption = Path(".")) -> None:
    """Check the Nmap dependency and record its local version query."""
    binary = nmap_execution.executable()
    if not binary:
        error_console.print("Nmap is not available on PATH.")
        raise typer.Exit(code=1)
    console.print(Text.assemble(("Nmap executable: ", "bold"), safe(binary)))
    try:
        root = workspace_root(workspace)
        result = nmap_execution.run_operation(root, "version")
        tool_version = nmap_execution.detected_version(result)
    except (WorkspaceError, ImportDataError, nmap_execution.ExecutionError) as exc:
        _show_error(exc)
    console.print(Text(safe(tool_version)))
    for tool in ("curl", "gobuster"):
        path = shutil.which(tool)
        console.print(Text(safe(f"{tool}: {path or 'not available (optional)'}")))
    console.print(Text(safe(f"TLS: Python ssl; {ssl.OPENSSL_VERSION}")))
    console.print("Optional external-tool versions are checked and audited when selected.")


def _web_preview(target: str, url: str, wordlist: Path | None) -> tuple[str, bytes | None]:
    origin = web_execution.endpoint(target, url)
    words = web_execution.read_wordlist(wordlist) if wordlist else None
    console.print(Text(safe(f"Authorized web origin: {origin}; redirects will not be followed.")))
    console.print(
        Text(safe("Planned: curl " + " ".join(web_execution.plan("curl", "headers", origin))))
    )
    if words is not None:
        console.print(
            Text(safe(f"Gobuster: HEAD requests, 2 workers, {len(words.splitlines())} entries."))
        )
        console.print(
            Text(
                safe(
                    "Planned: gobuster "
                    + " ".join(
                        web_execution.plan(
                            "gobuster", "directories", origin, Path("<validated-wordlist>")
                        )
                    )
                )
            )
        )
    return origin, words


def _web_operations(
    root: Path, target: str, origin: str, words: bytes | None
) -> tuple[list[int], list[str]]:
    imports, errors = [], []
    operations = [("curl", "headers")] + ([("gobuster", "directories")] if words else [])
    for tool, operation in operations:
        try:
            console.print(f"Checking {tool} version...")
            version_result = web_execution.run(root, target, tool, "version")
            if version_result.return_code != 0 or not version_result.stdout:
                raise nmap_execution.ExecutionError(f"Cannot determine {tool} version.")
            version = version_result.stdout.decode("utf-8", errors="replace").splitlines()[0]
            console.print(Text(safe(f"Running {tool} {operation} on {origin}...")))
            result = web_execution.run(
                root,
                target,
                tool,
                operation,
                url=origin,
                words=words if tool == "gobuster" else None,
                tool_version=version,
                authorized=True,
            )
            for item in result.files:
                console.print(
                    Text(safe(f"{item['type']}: {item['path']} SHA-256 {item['sha256']}"))
                )
            identifier = web_execution.import_result(root, tool, origin, result)
            if identifier is not None:
                imports.append(identifier)
                console.print(f"{tool} import #{identifier} saved.")
            else:
                console.print(f"{tool}: no matching resources; output retained.")
        except (nmap_execution.ExecutionError, WorkspaceError, ImportDataError, OSError) as exc:
            if getattr(exc, "status", None) == "interrupted":
                raise
            errors.append(f"{tool}: {exc}")
            error_console.print(Text.assemble(("Warning: ", "yellow"), safe(errors[-1])))
    return imports, errors


def _tls_operation(root: Path, target: str, port: int) -> tuple[list[int], list[str]]:
    try:
        console.print(
            f"Running TLS handshake on {safe(target)}:{port}; certificate trust is not verified."
        )
        result = tls_execution.run(root, target, port, authorized=True)
        console.print(
            Text(
                safe(
                    f"TLS {result['protocol']} / {result['cipher']}; "
                    f"certificate SHA-256 {result['certificate_sha256']}; "
                    f"import #{result['import_id']}"
                )
            )
        )
        for item in result["files"]:
            console.print(Text(safe(f"{item['type']}: {item['path']} SHA-256 {item['sha256']}")))
        return [result["import_id"]], []
    except (nmap_execution.ExecutionError, WorkspaceError, ImportDataError, OSError) as exc:
        if getattr(exc, "status", None) == "interrupted":
            raise
        message = f"TLS: {exc}"
        error_console.print(Text.assemble(("Warning: ", "yellow"), safe(message)))
        return [], [message]


def _additional_operations(
    root: Path, target: str, origin: str | None, words: bytes | None, tls_port: int | None
) -> tuple[list[int], list[str]]:
    imports, errors = [], []
    if origin:
        added, failed = _web_operations(root, target, origin, words)
        imports.extend(added)
        errors.extend(failed)
    if tls_port is not None:
        added, failed = _tls_operation(root, target, tls_port)
        imports.extend(added)
        errors.extend(failed)
    return imports, errors


@app.command("tls")
def tls_command(
    target: Annotated[str, typer.Argument(help="One authorized IP address.")],
    port: Annotated[int, typer.Option("--port", min=1, max=65535, help="Authorized TLS port.")],
    workspace: WorkspaceOption = Path("."),
    dry_run: Annotated[bool, typer.Option("--dry-run")] = False,
) -> None:
    """Record one descriptive TLS handshake without validating certificate trust."""
    try:
        selected, port = tls_execution.validate(target, port)
        console.print(
            Text(safe(f"Authorized TLS scope: {selected}:{port}; certificate trust not verified."))
        )
        if dry_run:
            console.print("Dry run: no connection made.")
            return
        if not typer.confirm(
            "Do you explicitly authorize a TLS handshake to the displayed address?"
        ):
            console.print("TLS query cancelled.")
            return
        root = workspace_root(workspace)
        imports, errors = _tls_operation(root, selected, port)
        if imports:
            analyze_findings(root)
            console.print("Analysis updated.")
            show_dashboard(console, read_view(root, selected))
        if errors:
            raise typer.Exit(code=1)
    except (WorkspaceError, ImportDataError, nmap_execution.ExecutionError, OSError) as exc:
        _show_error(exc)


@app.command("web")
def web_command(
    target: Annotated[str, typer.Argument(help="One authorized IP address.")],
    url: Annotated[str, typer.Option("--url", help="HTTP(S) origin on the same IP.")],
    workspace: WorkspaceOption = Path("."),
    wordlist: Annotated[Path | None, typer.Option("--wordlist")] = None,
    dry_run: Annotated[bool, typer.Option("--dry-run")] = False,
) -> None:
    """Query headers and optionally enumerate paths on one confirmed origin."""
    try:
        selected = nmap_execution.plan(target)
        origin, words = _web_preview(selected.target, url, wordlist)
        if dry_run:
            console.print("Dry run: no tool executed and no network traffic generated.")
            return
        if not typer.confirm("Do you explicitly authorize requests to the displayed origin?"):
            console.print("Web enumeration cancelled.")
            return
        root = workspace_root(workspace)
        imports, errors = _web_operations(root, selected.target, origin, words)
        if imports:
            analyze_findings(root)
            console.print(f"Analysis updated; {len(imports)} web imports saved.")
            show_dashboard(console, read_view(root, selected.target))
        if errors:
            raise typer.Exit(code=1)
    except (WorkspaceError, ImportDataError, nmap_execution.ExecutionError, OSError) as exc:
        _show_error(exc)


@app.command()
def scan(
    target: Annotated[str, typer.Argument(help="One explicitly authorized IPv4 or IPv6 address.")],
    workspace: WorkspaceOption = Path("."),
    profile: Annotated[
        str, typer.Option("--profile", help="tcp-basic, tcp-common, or tcp-full.")
    ] = "tcp-basic",
    dry_run: Annotated[
        bool, typer.Option("--dry-run", help="Preview without executing Nmap.")
    ] = False,
    create_workspace: Annotated[
        bool, typer.Option("--create-workspace", help="Initialize a missing workspace.")
    ] = False,
    web_url: Annotated[
        str | None, typer.Option("--web-url", help="Authorized HTTP(S) origin on target.")
    ] = None,
    wordlist: Annotated[
        Path | None, typer.Option("--wordlist", help="Bounded web path wordlist.")
    ] = None,
    tls_port: Annotated[
        int | None,
        typer.Option("--tls-port", min=1, max=65535, help="Authorized TLS handshake port."),
    ] = None,
) -> None:
    """Inventory a single authorized IP using a fixed Nmap TCP profile."""
    try:
        selected = nmap_execution.plan(target, profile)
    except nmap_execution.ExecutionError as exc:
        _show_error(exc)
    console.print(Text(safe(f"Authorized scope: {selected.target} (one IP address)")))
    _, timeout, description = nmap_execution.PROFILES[selected.profile]
    console.print(Text(safe(f"Profile: {selected.profile}; {description}; timeout: {timeout}s")))
    console.print("Planned dependency check: nmap --version")
    console.print(Text(safe("Planned command: nmap " + " ".join(selected.arguments))))
    console.print("Service names are port-based guesses; no NSE or version probes are run.")
    origin, words = None, None
    try:
        if wordlist and not web_url:
            raise nmap_execution.ExecutionError("--wordlist requires --web-url.")
        if web_url:
            origin, words = _web_preview(selected.target, web_url, wordlist)
        if tls_port is not None:
            tls_execution.validate(selected.target, tls_port)
            console.print(
                Text(
                    safe(
                        f"Planned TLS handshake: {selected.target}:{tls_port}; "
                        "certificate trust will not be verified."
                    )
                )
            )
    except nmap_execution.ExecutionError as exc:
        _show_error(exc)
    if dry_run:
        console.print("Dry run: no tool executed and no network traffic generated.")
        return
    if not typer.confirm("Do you explicitly authorize this scan of the displayed address?"):
        console.print("Scan cancelled.")
        return
    scan_started = None
    root = workspace.expanduser().resolve()
    nmap_error = None
    try:
        if create_workspace and not (root / ".zeroscope" / "workspace.json").exists():
            event_id = uuid.uuid4().hex
            record_event(
                root,
                {
                    "event_id": event_id,
                    "status": "started",
                    "command": "zeroscope",
                    "operation": "create-workspace",
                    "workspace": str(root),
                    "target": selected.target,
                    "started_at": datetime.now(UTC).isoformat(),
                },
                source_snapshot(),
            )
            try:
                root = init_workspace(root)
            except BaseException:
                record_event(root, {"event_id": event_id, "status": "failed"})
                raise
            record_event(root, {"event_id": event_id, "status": "completed"})
        root = workspace_root(root)
        console.print("Running local Nmap version check...")
        version_result = nmap_execution.run_operation(root, "version")
        tool_version = nmap_execution.detected_version(version_result)
        console.print(Text(safe(f"Running {selected.profile} with {tool_version}...")))
        scan_started = time.monotonic()
        result = nmap_execution.run_operation(
            root,
            selected.profile,
            target=selected.target,
            tool_version=tool_version,
            authorized=True,
            progress=lambda seconds: console.print(f"Nmap running; elapsed {seconds:.0f}s."),
        )
        console.print(
            f"Nmap status: {result.status}; elapsed {time.monotonic() - scan_started:.1f}s."
        )
        for item in result.files:
            console.print(Text(safe(f"{item['type']}: {item['path']} SHA-256 {item['sha256']}")))
        import_id = nmap_execution.import_result(root, selected, result)
    except (WorkspaceError, ImportDataError, nmap_execution.ExecutionError, OSError) as exc:
        if scan_started is not None:
            console.print(
                f"Scan stopped or failed; elapsed {time.monotonic() - scan_started:.1f}s."
            )
        if (not origin and tls_port is None) or getattr(exc, "status", None) == "interrupted":
            _show_error(exc)
        nmap_error = exc
        error_console.print(Text.assemble(("Warning: Nmap failed: ", "yellow"), safe(exc)))
    if nmap_error is not None:
        try:
            root = workspace_root(root)
        except WorkspaceError as exc:
            _show_error(exc)
        try:
            imports, errors = _additional_operations(root, selected.target, origin, words, tls_port)
            if imports:
                analyze_findings(root)
                console.print(f"Analysis updated; {len(imports)} additional imports saved.")
                show_dashboard(console, read_view(root, selected.target))
        except (nmap_execution.ExecutionError, ImportDataError, OSError) as exc:
            _show_error(exc)
        raise typer.Exit(code=1)
    console.print(
        Text(safe(f"Import #{import_id} saved; SHA-256 {nmap_execution.digest(result.stdout)}"))
    )
    observations = nmap.parse(result.stdout)
    ports = [port for host in observations.hosts for port in host.ports]
    console.print(
        f"Recorded {len(ports)} TCP port observations; "
        f"{sum(port.state == 'open' for port in ports)} reported open."
    )
    for port in ports[:50]:
        console.print(
            Text(
                safe(
                    f"{port.protocol}/{port.number}: {port.state}; "
                    f"port-based service label: {port.service or 'unknown'}"
                )
            )
        )
    if len(ports) > 50:
        console.print(f"{len(ports) - 50} additional observations are available in the workspace.")
    if origin or tls_port is not None:
        try:
            web_imports, errors = _additional_operations(
                root, selected.target, origin, words, tls_port
            )
            analyze_findings(root)
        except (nmap_execution.ExecutionError, ImportDataError, OSError) as exc:
            _show_error(exc)
        console.print(f"Analysis updated; {len(web_imports)} additional imports saved.")
        show_dashboard(console, read_view(root, selected.target))
        if errors:
            raise typer.Exit(code=1)
    else:
        try:
            analyze_findings(root)
            console.print("Analysis updated.")
            show_dashboard(console, read_view(root, selected.target))
        except (ImportDataError, OSError) as exc:
            _show_error(exc)


@audit_app.callback()
def audit_command(ctx: typer.Context, workspace: WorkspaceOption = Path(".")) -> None:
    """Show a summary of recorded operations."""
    if ctx.invoked_subcommand:
        return
    try:
        events = read_events(workspace_root(workspace))
    except (WorkspaceError, OSError, ValueError) as exc:
        _show_error(exc)
    console.print(f"Recorded operations: {len(events)}")
    for event in events:
        console.print(
            Text(
                safe(
                    f"{event.get('started_at')} {event.get('command')} "
                    f"status={event.get('status', 'legacy')} exit={event.get('return_code')}"
                )
            )
        )


@audit_app.command("export")
def audit_export(
    output: Annotated[Path, typer.Option("--output", "-o")],
    private: Annotated[
        bool, typer.Option("--private", help="Include private originals and output.")
    ] = False,
    workspace: WorkspaceOption = Path("."),
) -> None:
    """Create a deterministic ZIP without overwriting an existing file."""
    try:
        export_package(workspace_root(workspace), output, private)
    except (WorkspaceError, ImportDataError, OSError, ValueError) as exc:
        _show_error(exc)
    console.print(Text.assemble(("Audit package written: ", "green"), safe(output)))


@report_app.callback()
def report_command(
    ctx: typer.Context,
    target: Annotated[str | None, typer.Option("--target")] = None,
    language: Annotated[str, typer.Option("--language", "-l")] = "es",
    workspace: WorkspaceOption = Path("."),
) -> None:
    """Display a Markdown report from locally stored observations."""
    if ctx.invoked_subcommand:
        return
    try:
        text = report(workspace_root(workspace), target, language)
    except (WorkspaceError, ImportDataError, OSError) as exc:
        _show_error(exc)
    console.print(Text(text))


@report_app.command("export")
def report_export(
    format: Annotated[str, typer.Option("--format")] = "markdown",
    target: Annotated[str | None, typer.Option("--target")] = None,
    output: Annotated[Path | None, typer.Option("--output")] = None,
    vault: Annotated[Path | None, typer.Option("--vault")] = None,
    language: Annotated[str, typer.Option("--language", "-l")] = "es",
    workspace: WorkspaceOption = Path("."),
) -> None:
    """Export Markdown or a managed document in an Obsidian vault."""
    try:
        root = workspace_root(workspace)
        if format == "markdown" and output is not None and vault is None:
            write_managed(output, report(root, target, language))
            destination = output
        elif format == "obsidian" and vault is not None and output is None:
            destination = export_obsidian(root, vault, target, language)
        else:
            raise ImportDataError("Choose markdown with --output or obsidian with --vault.")
    except (WorkspaceError, ImportDataError, OSError, UnicodeError) as exc:
        _show_error(exc)
    console.print(Text.assemble(("Report written: ", "green"), safe(destination)))


def _import_file(kind: str, source: Path, workspace: Path, context: str = "") -> None:
    try:
        root = workspace_root(workspace)
        data = read_source(source)
        if kind == "nmap":
            observations = nmap.parse(data)
        elif kind == "gobuster":
            observations = gobuster.parse(data, context)
        else:
            observations = curl.parse(data, context or None)
        import_id = save_import(root, kind, source, data, context, observations)
    except (WorkspaceError, ImportDataError) as exc:
        _show_error(exc)
    console.print(Text.assemble(("Import saved: ", "green"), f"#{import_id} ({kind})"))


@import_app.command("nmap")
def import_nmap(
    source: Annotated[Path, typer.Argument(help="Local Nmap XML file.")],
    workspace: WorkspaceOption = Path("."),
) -> None:
    """Import a completed Nmap XML file."""
    _import_file("nmap", source, workspace)


@import_app.command("gobuster")
def import_gobuster(
    source: Annotated[Path, typer.Argument(help="Local Gobuster directory output.")],
    base_url: Annotated[str, typer.Option("--base-url", help="Base URL for discovered paths.")],
    workspace: WorkspaceOption = Path("."),
) -> None:
    """Import Gobuster directory-mode text output."""
    _import_file("gobuster", source, workspace, base_url)


@import_app.command("curl")
def import_curl(
    source: Annotated[Path, typer.Argument(help="Local HTTP response with headers and body.")],
    url: Annotated[
        str | None, typer.Option("--url", help="Original response URL, if known.")
    ] = None,
    workspace: WorkspaceOption = Path("."),
) -> None:
    """Import HTTP response bytes saved locally."""
    _import_file("curl", source, workspace, url or "")


def _list(kind: str, workspace: Path, columns: tuple[str, ...]) -> None:
    try:
        rows = list_rows(workspace_root(workspace), kind)
    except (WorkspaceError, ImportDataError) as exc:
        _show_error(exc)
    if not rows:
        console.print(f"No {kind} recorded.")
        return
    table = Table(title=kind.capitalize(), show_lines=True)
    for column in columns:
        table.add_column(column, overflow="fold")
    for row in rows:
        table.add_row(*(Text(safe(value)) for value in row))
    console.print(table)


@app.command()
def targets(workspace: WorkspaceOption = Path(".")) -> None:
    """List imported target addresses and hostnames."""
    _list("targets", workspace, ("Address", "Type", "State", "Hostnames", "Import"))


@app.command()
def services(workspace: WorkspaceOption = Path(".")) -> None:
    """List imported ports and service observations."""
    _list(
        "services", workspace, ("Address", "Port", "State", "Service / product / version", "Import")
    )


@app.command()
def resources(workspace: WorkspaceOption = Path(".")) -> None:
    """List imported HTTP resources."""
    _list("resources", workspace, ("URL / path", "Status", "Size", "Redirect", "Type", "Import"))


@app.command("imports")
def imports_command(workspace: WorkspaceOption = Path(".")) -> None:
    """List import history and source hashes."""
    _list("imports", workspace, ("ID", "Type", "Imported (UTC)", "Source", "SHA-256", "Context"))


@app.command("import-info")
def import_info(
    import_id: Annotated[int, typer.Argument(min=1, help="Import ID.")],
    workspace: WorkspaceOption = Path("."),
) -> None:
    """Inspect private, source-reported import provenance and evidence integrity."""
    try:
        root = workspace_root(workspace)
        details = import_details(root, import_id)
        original_evidence(root, import_id)
    except (WorkspaceError, ImportDataError) as exc:
        _show_error(exc)
    for label, value in (
        ("Import", details["id"]),
        ("Type", details["kind"]),
        ("Imported UTC", details["imported_at"]),
        ("Source", details["source_path"]),
        ("SHA-256", details["sha256"]),
        ("Evidence integrity", "verified"),
        ("Nmap version reported in XML", details["reported_version"] or "unknown"),
        ("Nmap command reported in XML", details["reported_arguments"] or "unknown"),
    ):
        console.print(Text.assemble((label + ": ", "bold"), safe(value)))
    console.print("Component-level probe or NSE provenance is not established by this metadata.")


@app.command()
def evidence(
    import_id: Annotated[int, typer.Argument(min=1, help="Import ID.")],
    output: Annotated[Path, typer.Option("--output", "-o", help="New output file.")],
    workspace: WorkspaceOption = Path("."),
) -> None:
    """Restore original import bytes after verifying their SHA-256."""
    try:
        data = original_evidence(workspace_root(workspace), import_id)
        try:
            with output.open("xb") as file:
                try:
                    file.write(data)
                except OSError:
                    file.close()
                    output.unlink()
                    raise
        except OSError as exc:
            raise ImportDataError(f"Cannot write evidence: {exc}") from exc
    except (WorkspaceError, ImportDataError) as exc:
        _show_error(exc)
    console.print(Text.assemble(("Evidence restored: ", "green"), safe(output)))


@app.command()
def analyze(workspace: WorkspaceOption = Path(".")) -> None:
    """Run deterministic rules over previously imported local data."""
    try:
        count = analyze_findings(workspace_root(workspace))
    except (WorkspaceError, ImportDataError) as exc:
        _show_error(exc)
    console.print(f"Analysis complete: {count} active observations.")


@app.command()
def dashboard(
    workspace: WorkspaceOption = Path("."),
    target: Annotated[str | None, typer.Option(help="Exact address or recorded URL host.")] = None,
) -> None:
    """Display a local workspace overview."""
    try:
        view = read_view(workspace_root(workspace), target)
    except (WorkspaceError, ImportDataError) as exc:
        _show_error(exc)
    show_banner()
    show_dashboard(console, view)


@target_app.command("show")
def target_show(
    target: Annotated[str, typer.Argument(help="Exact address or recorded URL host.")],
    workspace: WorkspaceOption = Path("."),
    verbose: Annotated[
        bool, typer.Option("--verbose", "-v", help="Show full history and evidence.")
    ] = False,
) -> None:
    """Show stored information for one explicitly identified target."""
    try:
        view = read_view(workspace_root(workspace), target)
        if view.target not in view.known_targets:
            raise ImportDataError(f"Target not found: {target}")
        show_banner()
        show_target(console, view, verbose=verbose)
    except (WorkspaceError, ImportDataError) as exc:
        _show_error(exc)


def _sources(row: dict) -> list:
    try:
        refs = json.loads(row["sources_json"])
    except (json.JSONDecodeError, TypeError) as exc:
        raise ImportDataError("Invalid finding source data in database.") from exc
    if not isinstance(refs, list) or not all(
        isinstance(ref, list)
        and len(ref) == 3
        and isinstance(ref[0], int)
        and isinstance(ref[1], str)
        and isinstance(ref[2], int)
        for ref in refs
    ):
        raise ImportDataError("Invalid finding source data in database.")
    return refs


def _resolve(rows: list[dict], identifier: str) -> dict:
    if len(identifier) < 8:
        raise ImportDataError("Provide at least 8 characters of the finding ID.")
    matches = [row for row in rows if row["id"].startswith(identifier)]
    if len(matches) != 1:
        raise ImportDataError("Finding ID not found or ambiguous.")
    return matches[0]


@findings_app.callback()
def findings_list(
    ctx: typer.Context,
    workspace: WorkspaceOption = Path("."),
    target: Annotated[str | None, typer.Option(help="Filter by target substring.")] = None,
    service: Annotated[
        str | None, typer.Option(help="Filter by reported service substring.")
    ] = None,
    category: Annotated[str | None, typer.Option(help="Filter by exact category.")] = None,
    source: Annotated[
        str | None, typer.Option(help="Import ID, source path or hash substring.")
    ] = None,
    pending: Annotated[
        bool, typer.Option("--pending", help="Show only unreviewed observations.")
    ] = False,
    sort: Annotated[
        FindingSort, typer.Option("--sort", help="Order observations by field.")
    ] = FindingSort.rule,
    reverse: Annotated[bool, typer.Option("--reverse", help="Reverse the sort order.")] = False,
    verbose: Annotated[
        bool, typer.Option("--verbose", "-v", help="List every finding separately.")
    ] = False,
    include_inactive: Annotated[
        bool, typer.Option("--include-inactive", help="Include retained inactive findings.")
    ] = False,
) -> None:
    """List active observations (run analyze after importing)."""
    if ctx.invoked_subcommand is not None:
        return
    try:
        root = workspace_root(workspace)
        rows = read_findings(root, include_inactive=include_inactive)
        if target:
            rows = [r for r in rows if target.casefold() in (r["target"] or "").casefold()]
        if service:
            rows = [r for r in rows if service.casefold() in (r["service"] or "").casefold()]
        if category:
            rows = [r for r in rows if finding_category(r).casefold() == category.casefold()]
        if pending:
            rows = [r for r in rows if r["review_state"] == "unreviewed"]
        if source:
            ids = {ref[0] for row in rows for ref in _sources(row)}
            metadata = evidence_metadata(root, ids) if ids else {}
            rows = [
                row
                for row in rows
                if any(
                    source == str(ref[0])
                    or (
                        ref[0] in metadata
                        and (
                            source.casefold() in metadata[ref[0]]["source_path"].casefold()
                            or source.casefold() in metadata[ref[0]]["sha256"].casefold()
                        )
                    )
                    for ref in _sources(row)
                )
            ]
        rows = sort_findings(rows, sort.value, reverse)
        ids = {ref[0] for row in rows for ref in _sources(row)}
        metadata = evidence_metadata(root, ids) if ids else {}
        if set(metadata) != ids:
            raise ImportDataError("A referenced import is missing from the database.")
        if rows:
            show_banner()
            show_findings(console, rows, metadata, verbose=verbose)
    except (WorkspaceError, ImportDataError) as exc:
        _show_error(exc)
    if not rows:
        console.print("No matching observations. Run 'zeroscope analyze' after importing.")
        return


@findings_app.command("show")
def finding_show(
    identifier: Annotated[str, typer.Argument(help="Finding ID or unique prefix (8+ characters).")],
    workspace: WorkspaceOption = Path("."),
) -> None:
    """Show an observation and its original values and evidence references."""
    try:
        root = workspace_root(workspace)
        row = _resolve(read_findings(root, include_inactive=True), identifier)
        refs = _sources(row)
        metadata = evidence_metadata(root, {ref[0] for ref in refs})
        if len(metadata) != len({ref[0] for ref in refs}):
            raise ImportDataError("A referenced import is missing from the database.")
        records = values(row)
        category = finding_category(row)
        title = display_title(row)
    except (WorkspaceError, ImportDataError) as exc:
        _show_error(exc)
    for label, value in (
        ("ID", row["id"]),
        ("Rule", row["rule"]),
        ("Target", row["target"] or "(unknown)"),
        ("Service", row["service"] or "(not applicable)"),
        ("Category", category),
        ("Title", title),
        ("Description", row["description"]),
        ("Created", row["created_at"]),
        ("Review", row["review_state"]),
        ("Status", "active" if row["active"] else "inactive (retained)"),
    ):
        console.print(
            Text.assemble((label + ": ", "bold"), safe(value)), width=min(console.width, 100)
        )
    if category != row["category"]:
        console.print(
            "Stored legacy category: contradictory (HTTP request conditions unknown).",
            width=min(console.width, 100),
        )
    console.print(Text("Original values:", style="bold"))
    for record in records:
        console.print(
            Text(safe(f"  Import #{record.get('import_id')}:")), width=min(console.width, 100)
        )
        for key, value in record.items():
            console.print(
                Text.assemble(("    " + safe(key) + ": ", "cyan"), safe(value)),
                width=min(console.width, 100),
            )
    console.print(Text("Evidence references:", style="bold"))
    for import_id, table, record_id in refs:
        item = metadata[import_id]
        console.print(
            Text(
                safe(
                    f"Import #{import_id} ({item['kind']}), {table} #{record_id}, "
                    f"SHA-256 {item['sha256']}, source {item['source_path']}, "
                    f"imported {item['imported_at']}"
                )
            ),
            width=min(console.width, 100),
        )


@findings_app.command("review")
def finding_review(
    identifier: Annotated[str, typer.Argument(help="Finding ID or unique prefix.")],
    state: Annotated[str, typer.Option("--state", help="reviewed or unreviewed")],
    workspace: WorkspaceOption = Path("."),
) -> None:
    """Set a manual review state."""
    try:
        root = workspace_root(workspace)
        row = _resolve(read_findings(root), identifier)
        review(root, row["id"], state)
    except (WorkspaceError, ImportDataError) as exc:
        _show_error(exc)
    console.print("Review state updated.")
