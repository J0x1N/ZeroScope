"""The ZeroScope command-line entry point."""

import ipaddress
import json
from enum import StrEnum
from importlib.metadata import version
from pathlib import Path
from typing import Annotated

import typer
from rich.table import Table
from rich.text import Text

from zeroscope.cli import enumeration, summary
from zeroscope.cli.common import WorkspaceOption
from zeroscope.cli.common import show_error as _show_error
from zeroscope.cli.report_output import REPORT_ERRORS, publish_report
from zeroscope.core.observations import ImportDataError, Observations, ServiceObservation
from zeroscope.core.privacy import inspect_permissions, open_private
from zeroscope.core.workspace import WorkspaceError, init_workspace, inspect_workspace
from zeroscope.execution import protocols
from zeroscope.findings.engine import analyze as analyze_findings
from zeroscope.findings.engine import evidence_metadata, read_findings, review
from zeroscope.overview import nmapinfo
from zeroscope.overview.correlate import identification, port_facts, source_description
from zeroscope.overview.presentation import udp_coverage_text
from zeroscope.parsers import captures, curl, gobuster, nmap
from zeroscope.reporting.audit import (
    AuditedGroup,
    link_command_import,
    read_events,
)
from zeroscope.reporting.package import export_package
from zeroscope.reporting.reconciliation import inspect as inspect_audit
from zeroscope.reporting.reconciliation import reconcile as reconcile_audit
from zeroscope.reporting.reports import export_obsidian, report, write_managed
from zeroscope.reporting.runs import select_run
from zeroscope.reporting.vault import workspace_identity
from zeroscope.storage.database import (
    body_inventory,
    evidence_state,
    import_details,
    list_rows,
    original_evidence,
    read_source,
    save_import,
    workspace_root,
)
from zeroscope.storage.sanitized import sanitized_copy
from zeroscope.storage.views import read_view
from zeroscope.ui.terminal import TONE_STYLE, ColorMode, console, error_console, safe, show_banner
from zeroscope.ui.views import (
    display_title,
    finding_category,
    show_dashboard,
    show_findings,
    show_target,
    sort_findings,
    values,
)
from zeroscope.ui.views import records as show_records

app = typer.Typer(
    help=(
        "Organize security assessment work locally. OSCP+ compliance is not confirmed; "
        "do not use ZeroScope during the exam."
    ),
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
    _color: Annotated[
        ColorMode,
        typer.Option("--color", help="Terminal color. NO_COLOR and TERM=dumb take precedence."),
    ] = ColorMode.AUTO,
    _tee: Annotated[
        Path | None,
        typer.Option(
            "--tee",
            help="Also write the console text, without color codes, to this NEW file; an "
            "existing file is refused. It is a derived copy, not original evidence, and is "
            "outside the audit's retention. The screen keeps its color.",
            dir_okay=False,
        ),
    ] = None,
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


enumeration.register(app)
summary.register(app)


@audit_app.callback()
def audit_command(ctx: typer.Context, workspace: WorkspaceOption = Path(".")) -> None:
    """Show a summary of recorded operations."""
    if ctx.invoked_subcommand:
        return
    try:
        root = workspace_root(workspace)
        events = read_events(root)
        check = inspect_audit(root)
    except (WorkspaceError, ImportDataError, OSError, ValueError) as exc:
        _show_error(exc)
    console.print(f"Audit: {check['status']} ({len(check['issues'])} issues)")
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


def _show_audit_check(result: dict) -> None:
    tone = "warning" if result["issues"] else "success"
    console.print(Text.assemble("Audit: ", (safe(result["status"]), TONE_STYLE[tone])))
    console.print(
        "Audit cannot guarantee that all original outputs were captured or retained; "
        "review the evidence and documentation manually."
    )
    issues = result["issues"]
    # A discrepancy can contain the entire reference; display it once without losing fields.
    references = [
        reference
        for reference in result.get("file_references", [])
        if not any(
            all(key in issue and issue[key] == value for key, value in reference.items())
            for issue in issues
        )
    ]
    show_records(console, "References", references)
    show_records(console, "Issues", issues)


@audit_app.command("check")
def audit_check(
    workspace: WorkspaceOption = Path("."),
    verify_file: Annotated[
        list[Path] | None,
        typer.Option("--verify-file", help="Verify this exact recorded file; repeat as needed."),
    ] = None,
) -> None:
    """Check evidence and optionally verify explicitly selected generated files."""
    try:
        result = inspect_audit(workspace_root(workspace), verify_files=tuple(verify_file or ()))
    except (WorkspaceError, ImportDataError, OSError, ValueError) as exc:
        _show_error(exc)
    _show_audit_check(result)
    if result["issues"]:
        raise typer.Exit(code=1)


@audit_app.command("permissions")
def audit_permissions(workspace: WorkspaceOption = Path(".")) -> None:
    """Inspect workspace permissions without modifying old files or directories."""
    try:
        result = inspect_permissions(workspace_root(workspace))
    except (WorkspaceError, OSError, ValueError) as exc:
        _show_error(exc)
    console.print(f"Permissions: {result['status']}")
    if result["status"] == "unverified":
        console.print("Permissions could not be verified on this platform.")
    if result["issues"]:
        console.print("Existing files were not changed; review permissions and links manually.")
    show_records(console, "Permission issues", result["issues"])
    if result["status"] != "no-issues-detected":
        raise typer.Exit(code=1)


@audit_app.command("reconcile")
def audit_reconcile(workspace: WorkspaceOption = Path(".")) -> None:
    """Record observed gaps without changing original records or guessing outcomes."""
    try:
        result = reconcile_audit(workspace_root(workspace))
    except (WorkspaceError, ImportDataError, OSError, ValueError) as exc:
        _show_error(exc)
    _show_audit_check(result)
    if result["issues"]:
        raise typer.Exit(code=1)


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
    console.print(
        "The audit package cannot guarantee that all original outputs were captured or retained; "
        "review it manually."
    )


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
    # Exact Markdown: wrapping to the terminal width would cut table rows in a redirected file.
    console.print(Text(text), soft_wrap=True)


@report_app.command("export")
def report_export(
    format: Annotated[str, typer.Option("--format")] = "markdown",
    target: Annotated[str | None, typer.Option("--target")] = None,
    output: Annotated[Path | None, typer.Option("--output")] = None,
    vault: Annotated[Path | None, typer.Option("--vault")] = None,
    language: Annotated[str, typer.Option("--language", "-l")] = "es",
    migrate_legacy: Annotated[
        bool,
        typer.Option(
            "--migrate-legacy",
            help="Rename a folder created by an older version (named after a hash) to the "
            "readable name. Notes and relative links are unchanged; renaming it back undoes it.",
        ),
    ] = False,
    workspace: WorkspaceOption = Path("."),
) -> None:
    """Export Markdown or a managed document in an Obsidian vault."""
    legacy = False
    try:
        root = workspace_root(workspace)
        if format == "markdown" and output is not None and vault is None:
            write_managed(output, report(root, target, language))
            destination = output
        elif format == "obsidian" and vault is not None and output is None:
            destination = export_obsidian(
                root, vault, target, language, migrate_legacy=migrate_legacy
            )
            legacy = destination.relative_to(vault.expanduser().resolve()).parts[2:3] == (
                workspace_identity(root),
            )
        else:
            raise ImportDataError("Choose markdown with --output or obsidian with --vault.")
    except (WorkspaceError, ImportDataError, OSError, UnicodeError) as exc:
        _show_error(exc)
    console.print(Text.assemble(("Report written: ", "green"), safe(destination)))
    if legacy:
        console.print(
            Text(
                "This workspace still uses the folder name from an older version. "
                "Add --migrate-legacy to rename it after its address; links are unchanged.",
                style="dim",
            )
        )


@report_app.command("prepare")
def report_prepare(
    workspace: WorkspaceOption = Path("."),
    run: Annotated[
        str | None,
        typer.Option("--run", help="Use a saved run summary by ID or choose 'latest'."),
    ] = None,
    target: Annotated[str | None, typer.Option("--target")] = None,
    vault: Annotated[
        Path | None, typer.Option("--vault", help="Also write a note in this existing vault.")
    ] = None,
    language: Annotated[str, typer.Option("--language", "-l")] = "es",
) -> None:
    """Prepare a report from stored evidence without starting any network operation."""
    try:
        root = workspace_root(workspace)
        recorded = select_run(root, run, target) if run is not None else None
        publish_report(
            root, recorded=recorded, target=target, language=language, vault=vault, manual=True
        )
    except REPORT_ERRORS as exc:
        _show_error(exc)


def _import_file(
    kind: str, source: Path, workspace: Path, context: str = "", *, omit_body: bool = False
) -> None:
    try:
        root = workspace_root(workspace)
        data = read_source(source)
        if kind == "nmap":
            observations = nmap.parse(data)
        elif kind == "gobuster":
            observations = gobuster.parse(data, context)
        else:
            observations = curl.parse(data, context or None)
        import_id = save_import(
            root, kind, source, data, context, observations, omit_http_body=omit_body
        )
        link_command_import(root, import_id)
    except (WorkspaceError, ImportDataError) as exc:
        _show_error(exc)
    console.print(Text.assemble(("Import saved: ", "green"), f"#{import_id} ({kind})"))
    if omit_body:
        console.print("Original response and bodies omitted; the input file remains unchanged.")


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
    omit_body: Annotated[
        bool,
        typer.Option(
            "--omit-body",
            help="Do not retain the imported response or its body; keep HTTP metadata and hashes.",
        ),
    ] = False,
    workspace: WorkspaceOption = Path("."),
) -> None:
    """Import HTTP response bytes saved locally."""
    _import_file("curl", source, workspace, url or "", omit_body=omit_body)


def _import_capture(
    kind: str,
    source: Path,
    url: str,
    names: list[str] | None,
    workspace: Path,
    *,
    omit_body: bool = False,
) -> None:
    parser = captures.parse_har if kind == "har" else captures.parse_burp
    try:
        root = workspace_root(workspace)
        data = read_source(source)
        capture = parser(data, url, tuple(names or ()))
        if not capture.imported:
            raise ImportDataError(
                f"No exchange with {url} found ({capture.other_origins} belong to other origins, "
                f"{capture.unusable} are unusable). If the capture uses a host name, add --name."
            )
        context = url + ("" if not names else "#NAMES:" + ",".join(sorted(names)))
        import_id = save_import(
            root, kind, source, data, context, capture.observations, omit_http_body=omit_body
        )
        link_command_import(root, import_id)
    except (WorkspaceError, ImportDataError) as exc:
        _show_error(exc)
    console.print(
        Text.assemble(
            ("Import saved: ", "green"),
            f"#{import_id} ({kind}): {capture.imported} exchanges; "
            f"{capture.other_origins} of other origins and {capture.unusable} unusable left out.",
        )
    )
    if omit_body:
        console.print("Original capture and bodies omitted; the input file remains unchanged.")
    else:
        console.print(
            "The capture file is kept unchanged as evidence, including any cookies, tokens or "
            "form data it holds."
        )


CaptureUrl = Annotated[
    str, typer.Option("--url", help="Origin on the target, e.g. http://10.0.0.5:8080.")
]
CaptureNames = Annotated[
    list[str] | None,
    typer.Option("--name", help="Host name the capture used for this origin (repeatable)."),
]
OmitBody = Annotated[
    bool,
    typer.Option("--omit-body", help="Omit original capture and request and response bodies."),
]


@import_app.command("har")
def import_har(
    source: Annotated[Path, typer.Argument(help="HAR file saved from a browser or proxy.")],
    url: CaptureUrl,
    name: CaptureNames = None,
    omit_body: OmitBody = False,
    workspace: WorkspaceOption = Path("."),
) -> None:
    """Import the exchanges of one origin from a HAR capture. Sends nothing."""
    _import_capture("har", source, url, name, workspace, omit_body=omit_body)


@import_app.command("burp")
def import_burp(
    source: Annotated[Path, typer.Argument(help="Burp Suite 'save items' XML file.")],
    url: CaptureUrl,
    name: CaptureNames = None,
    omit_body: OmitBody = False,
    workspace: WorkspaceOption = Path("."),
) -> None:
    """Import the items of one origin saved from Burp Suite. Sends nothing."""
    _import_capture("burp", source, url, name, workspace, omit_body=omit_body)


def _import_query(
    kind: str, source: Path, target: str, port: int, workspace: Path, transport: str | None = None
) -> None:
    probe = "ldap-rootdse" if kind == "ldap" else "dns-imported"
    try:
        root = workspace_root(workspace)
        data = read_source(source)
        parse = protocols.parse_ldif if kind == "ldap" else protocols.parse_dig
        try:
            address = ipaddress.ip_address(target).compressed
        except ValueError as exc:
            raise ImportDataError("--target must be a literal IP address.") from exc
        context = f"manual:{probe}:{address}:{port}"
        if kind == "dns":
            labels = protocols.dig_transports(data)
            if transport is not None and labels and labels != {transport}:
                raise ImportDataError("--transport conflicts with the saved dig transport.")
            transport = transport or (next(iter(labels)) if len(labels) == 1 else "unknown")
            context = f"manual:dns-imported-{transport}:{address}:{port}"
        observation = ServiceObservation(address, port, probe, parse(data), transport or "tcp")
        observations = Observations(services=[observation])
        import_id = save_import(root, kind, source, data, context, observations)
    except (WorkspaceError, ImportDataError) as exc:
        _show_error(exc)
    console.print(Text.assemble(("Import saved: ", "green"), f"#{import_id} ({kind})"))


TargetAddress = Annotated[str, typer.Option("--target", help="The IP the query was sent to.")]


@import_app.command("ldap")
def import_ldap(
    source: Annotated[Path, typer.Argument(help="LDIF of an ldapsearch rootDSE read.")],
    target: TargetAddress,
    port: Annotated[int, typer.Option("--port", min=1, max=65535)] = 389,
    workspace: WorkspaceOption = Path("."),
) -> None:
    """Import rootDSE attributes you read by hand. Other LDIF attributes are ignored."""
    _import_query("ldap", source, target, port, workspace)


class DnsTransport(StrEnum):
    TCP = "tcp"
    UDP = "udp"


@import_app.command("dns")
def import_dns(
    source: Annotated[Path, typer.Argument(help="Saved dig output.")],
    target: TargetAddress,
    port: Annotated[int, typer.Option("--port", min=1, max=65535)] = 53,
    workspace: WorkspaceOption = Path("."),
    transport: Annotated[
        DnsTransport | None,
        typer.Option(help="Recorded transport when absent from the saved dig output."),
    ] = None,
) -> None:
    """Import the records of a dig answer you obtained by hand."""
    _import_query("dns", source, target, port, workspace, transport.value if transport else None)


def _with_identification(root: Path, rows: list[tuple]) -> list[tuple]:
    """Under an imported record, what all the evidence says when it knows more."""
    view = read_view(root)
    facts = port_facts(root, view.data, view.imports)
    result = []
    for row in rows:
        protocol, number = row[1].split("/")
        fact = facts.get((row[0].split(", ")[0], protocol, int(number)))
        known = row[3]
        if fact and (fact.tentative or (fact.confirmed and fact.source != "Nmap probe")):
            known = f"{known}\nnow: {identification(fact)} ({source_description(fact)})".strip()
        result.append((*row[:3], known, *row[4:]))
    return result


def _list(kind: str, workspace: Path, columns: tuple[str, ...]) -> None:
    try:
        root = workspace_root(workspace)
        rows = list_rows(root, kind)
        if kind == "services" and rows:
            rows = _with_identification(root, rows)
    except (WorkspaceError, ImportDataError) as exc:
        _show_error(exc)
    if not rows:
        console.print(f"No {kind} recorded.")
        return
    table = Table(title=kind.capitalize(), show_lines=True)
    for column in columns:
        table.add_column(column, overflow="fold")
    for row in rows:
        if kind == "resources" and row[2] == "":
            # HEAD responses carry no measured size: unknown is not the same as zero.
            row = (row[0], row[1], "unknown", *row[3:])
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
        original, state = evidence_state(root, import_id)
    except (WorkspaceError, ImportDataError) as exc:
        _show_error(exc)
    for label, value in (
        ("Import", details["id"]),
        ("Type", details["kind"]),
        ("Imported UTC", details["imported_at"]),
        ("Source", details["source_path"]),
        ("SHA-256", details["sha256"]),
        ("Evidence integrity", "verified" if state["state"] == "verified" else "omitted by choice"),
        ("Original size (bytes)", state["source_size"]),
        ("Nmap version reported in XML", details["reported_version"] or "unknown"),
        ("Nmap command reported in XML", details["reported_arguments"] or "unknown"),
    ):
        console.print(Text.assemble((label + ": ", "bold"), safe(value)))
    if details["kind"] == "nmap" and original:
        for record in nmapinfo.host_coverage(original):
            if record.protocol != "udp":
                continue
            console.print(
                Text(safe(f"UDP coverage ({record.target}): {udp_coverage_text(record)}"))
            )
    if state["state"] == "omitted":
        console.print(
            "Original and body hashes were recorded, but cannot be verified from this workspace."
        )
        for index, body in enumerate(state["bodies"], start=1):
            if body is not None:
                scope = f" ({body['scope']})" if body.get("scope") else ""
                console.print(
                    f"Body {index}{scope}: {body['size']} bytes; SHA-256 {body['sha256']}"
                )
    console.print("Component-level probe or NSE provenance is not established by this metadata.")


@app.command("retention")
def retention(workspace: WorkspaceOption = Path(".")) -> None:
    """List retained HTTP imports that may contain response or request bodies."""
    try:
        rows = body_inventory(workspace_root(workspace))
    except (WorkspaceError, ImportDataError, OSError) as exc:
        _show_error(exc)
    table = Table(title="HTTP evidence retention", show_lines=True)
    for column in ("Import", "Type", "Original", "Stored nonempty bodies"):
        table.add_column(column)
    for row in rows:
        original = (
            "omitted by choice" if row["original"] == "omitted" else "retained; may include bodies"
        )
        table.add_row(str(row["id"]), row["kind"], original, str(row["stored_bodies"]))
    console.print(table)
    console.print("External files and audit outputs may also contain bodies; inspect separately.")


@app.command("sanitize-workspace")
def sanitize_workspace(
    destination: Annotated[Path, typer.Argument(help="New workspace outside the source.")],
    workspace: WorkspaceOption = Path("."),
) -> None:
    """Create a separate metadata-only copy; original evidence is left untouched."""
    try:
        root = workspace_root(workspace)
        result = sanitized_copy(root, destination)
    except (WorkspaceError, ImportDataError, OSError) as exc:
        _show_error(exc)
    console.print(Text.assemble(("Sanitized workspace created: ", "green"), safe(result)))
    console.print("All original imports, body bytes, raw outputs and findings were omitted.")
    console.print("Headers and other retained metadata may still contain sensitive information.")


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
            # Original evidence can hold cookies or tokens: owner-only, never over a file or link.
            with open_private(output) as file:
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
