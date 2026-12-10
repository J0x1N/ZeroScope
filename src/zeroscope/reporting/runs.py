"""Scope local reporting to import IDs explicitly referenced by a recorded run."""

import re
from dataclasses import dataclass, replace
from ipaddress import ip_address
from pathlib import Path

from zeroscope.core.observations import ImportDataError
from zeroscope.core.privacy import reject_symlinks
from zeroscope.reporting.audit import read_events
from zeroscope.storage.views import ViewData, read_view

_RUN_ID = re.compile(r"[a-f0-9]{32}")
_IMPORT_DETAIL = re.compile(r"(?:identical to )?import #([0-9]{1,19})(?:; .*)?")


@dataclass(frozen=True)
class RecordedRun:
    identifier: str
    target: str
    event: dict
    references: frozenset[int]

    def view(self, root: Path) -> ViewData:
        view = read_view(root, self.target)
        imports = [row for row in view.imports if row["id"] in self.references]
        selected = {row["id"] for row in imports}
        return replace(
            view,
            known_targets={self.target},
            data={
                kind: [row for row in rows if row["import_id"] in selected]
                for kind, rows in view.data.items()
            },
            # A workspace finding can depend on a comparison with another execution.
            findings=[],
            imports=imports,
            last_import=imports[-1] if imports else None,
            freshness="No imports" if not imports else "Recorded run evidence only",
        )


def _references(event: dict) -> frozenset[int]:
    candidates = []
    discovery = event.get("discovery")
    if isinstance(discovery, dict):
        detection = discovery.get("service_detection")
        for item in (discovery, detection):
            if isinstance(item, dict):
                if isinstance(item.get("imports"), list):
                    candidates.extend(item["imports"])
                if item is detection:
                    candidates.append(item.get("import"))
    for step in event.get("steps", []):
        if isinstance(step, dict) and step.get("status") in {"completed", "partial"}:
            match = _IMPORT_DETAIL.fullmatch(str(step.get("detail", "")))
            if match:
                candidates.append(int(match[1]))
    return frozenset(i for i in candidates if type(i) is int and i > 0)


def _validate_summary(event: dict) -> None:
    for key in ("steps", "operations", "not_applicable", "load_events"):
        if key in event and not isinstance(event[key], list):
            raise ImportDataError(f"Invalid {key} in run summary {event['event_id']}.")
    for key in ("started_at", "profile", "outcome"):
        if event.get(key) is not None and not isinstance(event[key], str):
            raise ImportDataError(f"Invalid {key} in run summary {event['event_id']}.")
    if any(
        not isinstance(step, dict)
        or not isinstance(step.get("step"), str)
        or not isinstance(step.get("status"), str)
        for step in event.get("steps", [])
    ):
        raise ImportDataError(f"Invalid step in run summary {event['event_id']}.")
    discovery = event.get("discovery")
    if discovery is not None and (
        not isinstance(discovery, dict)
        or any(type(discovery.get(key, 0)) is not int for key in ("examined", "requested"))
        or not isinstance(discovery.get("imports", []), list)
        or any(type(number) is not int for number in discovery.get("imports", []))
    ):
        raise ImportDataError(f"Invalid discovery in run summary {event['event_id']}.")


def select_run(root: Path, selector: str, target: str | None = None) -> RecordedRun:
    """Resolve a saved summary without reconstructing ownership from timestamps."""
    if selector != "latest" and not _RUN_ID.fullmatch(selector):
        raise ImportDataError("Use 'latest' or the 32-character ID of a recorded run.")
    try:
        selected_target = str(ip_address(target)) if target is not None else None
    except ValueError as exc:
        raise ImportDataError("--target must be a literal IP address for a recorded run.") from exc
    reject_symlinks(root / ".zeroscope" / "audit" / "events.jsonl")
    for event in reversed(read_events(root)):
        if event.get("operation") != "run-summary":
            continue
        identifier = event.get("event_id")
        if selector != "latest" and selector != identifier:
            continue
        recorded_target = event.get("target")
        if not isinstance(recorded_target, str):
            if selected_target is not None:
                continue
            raise ImportDataError("The recorded summary has no usable target.")
        try:
            address = str(ip_address(recorded_target))
        except ValueError as exc:
            if selected_target is not None:
                continue
            raise ImportDataError("The recorded summary has no usable target.") from exc
        if selected_target is not None and selected_target != address:
            continue
        if not isinstance(identifier, str) or not _RUN_ID.fullmatch(identifier):
            raise ImportDataError("The recorded summary has no usable run ID.")
        _validate_summary(event)
        return RecordedRun(identifier, address, {**event, "target": address}, _references(event))
    raise ImportDataError("No matching run summary is recorded in this workspace.")
