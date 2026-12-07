"""Commands that show what a workspace already holds. They run no tool and send no traffic."""

from pathlib import Path
from typing import Annotated

import typer

from zeroscope.cli.common import WorkspaceOption, show_error
from zeroscope.core.observations import ImportDataError
from zeroscope.core.workspace import WorkspaceError
from zeroscope.overview.build import build
from zeroscope.storage.database import workspace_root
from zeroscope.ui import overview as overview_ui
from zeroscope.ui.terminal import console

TargetOption = Annotated[
    str | None,
    typer.Option("--target", help="Recorded address; needed only when several are recorded."),
]


def _overview(workspace: Path, target: str | None):
    try:
        return build(workspace_root(workspace), target)
    except (WorkspaceError, ImportDataError) as exc:
        show_error(exc)


def summary(
    workspace: WorkspaceOption = Path("."),
    target: TargetOption = None,
    show_all: Annotated[
        bool, typer.Option("--all", help="Show every highlight and web path, not the first ones.")
    ] = False,
) -> None:
    """Show the recorded overview of one target: highlights, services, web paths and coverage."""
    overview_ui.render(console, _overview(workspace, target), show_all=show_all)


def inventory(
    workspace: WorkspaceOption = Path("."),
    target: TargetOption = None,
) -> None:
    """List every recorded TCP port with its state, service, source and the not-open counts."""
    overview_ui.render_inventory(console, _overview(workspace, target))


def windows(
    workspace: WorkspaceOption = Path("."),
    target: TargetOption = None,
) -> None:
    """Windows and Active Directory inventory from recorded evidence. Sends no traffic."""
    overview_ui.render_windows(console, _overview(workspace, target))


def register(app: typer.Typer) -> None:
    app.command()(summary)
    app.command()(inventory)
    app.command()(windows)
