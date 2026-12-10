"""Publish local reports from a workspace or a saved execution summary."""

from pathlib import Path

from rich.text import Text

from zeroscope.core.observations import ImportDataError
from zeroscope.core.workspace import WorkspaceError
from zeroscope.overview.presentation import operation_tone
from zeroscope.reporting.audit import link_command_output
from zeroscope.reporting.reports import export_obsidian, export_obsidian_run, report, write_snapshot
from zeroscope.reporting.runs import RecordedRun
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
    path = root / "reports" / (f"run-{recorded.identifier}.md" if recorded else "report.md")
    content = report(root, None if recorded else target, language, recorded_run=recorded)
    path = write_snapshot(path, content)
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
    if vault is None:
        return
    try:
        destination = (
            export_obsidian_run(root, vault, recorded, language)
            if recorded
            else export_obsidian(root, vault, target, language)
        )
        if manual and recorded:
            link_command_output(root, destination)
    except REPORT_ERRORS as exc:
        raise ImportDataError(f"Obsidian export failed. Report kept at {path}. {exc}") from exc
    console.print(Text.assemble(("Obsidian: ", "green"), safe(destination)), soft_wrap=True)
