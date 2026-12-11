"""Publish local reports from a workspace or a saved execution summary."""

from pathlib import Path

from rich.text import Text

from zeroscope.core.observations import ImportDataError
from zeroscope.core.workspace import WorkspaceError
from zeroscope.overview.presentation import operation_tone
from zeroscope.reporting.audit import link_command_output
from zeroscope.reporting.reports import (
    export_obsidian,
    export_obsidian_run,
    report,
    run_manifest,
    write_managed,
    write_snapshot,
)
from zeroscope.reporting.runs import RecordedRun, select_run
from zeroscope.reporting.vault import exclusive
from zeroscope.ui.terminal import TONE_STYLE, console, safe

REPORT_ERRORS = (WorkspaceError, ImportDataError, OSError, UnicodeError)


def publish_report(
    root: Path,
    *,
    recorded: RecordedRun | None,
    target: str | None = None,
    language: str = "es",
    vault: Path | None = None,
    manual: bool = False,
) -> None:
    """Write the Markdown first so a vault failure cannot prevent its publication."""
    if recorded:
        with exclusive(root / "reports", area="reports"):
            # The latest saved attempt may have changed while waiting for an earlier export.
            recorded = select_run(root, recorded.identifier)
            path = root / "reports" / recorded.filename
            content = report(
                root,
                language=language,
                obsidian=True,
                evidence_href=recorded.manifest_name,
                recorded_run=recorded,
            )
            manifest = run_manifest(root, recorded, language)
            write_managed(
                path.with_name(recorded.manifest_name), manifest, run_group=recorded.group
            )
            write_managed(path, content, run_group=recorded.group)
            _announce(root, path, recorded, manual)
            _vault(root, vault, recorded, None, language, manual, path, content, manifest)
        return
    content = report(root, target, language)
    path = write_snapshot(root / "reports" / "report.md", content)
    _announce(root, path, None, manual)
    _vault(root, vault, None, target, language, manual, path, content)


def _announce(root: Path, path: Path, recorded: RecordedRun | None, manual: bool) -> None:
    if manual:
        console.print(Text.assemble(("Workspace: ", "cyan"), safe(root)), soft_wrap=True)
    console.print(Text.assemble(("Report written: ", "green"), safe(path)), soft_wrap=True)
    if manual:
        link_command_output(root, path)
        if recorded:
            outcome = recorded.event.get("outcome") or "unknown"
            console.print(
                Text.assemble(
                    ("Recorded run: ", "cyan"),
                    recorded.identifier,
                    " · ",
                    safe(recorded.target),
                    " · ",
                    (safe(outcome), TONE_STYLE[operation_tone(outcome)]),
                )
            )
        else:
            console.print(Text("Scope: accumulated workspace evidence", style="dim"))


def _vault(
    root: Path,
    vault: Path | None,
    recorded: RecordedRun | None,
    target: str | None,
    language: str,
    manual: bool,
    path: Path,
    content: str,
    manifest: str = "",
) -> None:
    if vault is None:
        return
    try:
        destination = (
            export_obsidian_run(root, vault, recorded, content, manifest)
            if recorded
            else export_obsidian(root, vault, target, language)
        )
        if manual and recorded:
            link_command_output(root, destination)
    except REPORT_ERRORS as exc:
        raise ImportDataError(f"Obsidian export failed. Report kept at {path}. {exc}") from exc
    console.print(Text.assemble(("Obsidian: ", "green"), safe(destination)), soft_wrap=True)
