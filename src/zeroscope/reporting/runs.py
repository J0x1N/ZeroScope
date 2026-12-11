"""Attribute stored imports and tool records to recorded runs for local reporting."""

import re
from collections.abc import Iterable
from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from hashlib import sha256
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
    group: str
    number: int
    attempt_ids: tuple[str, ...]
    attempts: tuple[dict, ...]
    tool_events: tuple[dict, ...]
    unattributed: tuple[int, ...]

    @property
    def filename(self) -> str:
        address, _, scope = self.target.partition("%")
        name = address.replace(":", "-")
        if scope:
            name += "-" + sha256(scope.encode()).hexdigest()[:16]
        return f"run-{name}-({self.number}).md"

    @property
    def manifest_name(self) -> str:
        return f"{self.filename.removesuffix('.md')}.evidence.md"

    def view(self, root: Path) -> ViewData:
        view = read_view(root, self.target, linked_imports=self.references)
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
    linked = event.get("report_imports")
    candidates = list(linked) if isinstance(linked, list) else []
    discovery = event.get("discovery")
    if isinstance(discovery, dict):
        detection = discovery.get("service_detection")
        for item in (discovery, detection):
            if isinstance(item, dict):
                if isinstance(item.get("imports"), list):
                    candidates.extend(item["imports"])
                if item is detection:
                    candidates.append(item.get("import"))
    steps = event.get("steps")
    for step in steps if isinstance(steps, list) else ():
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


def _address(value: object) -> str | None:
    if isinstance(value, str):
        try:
            return str(ip_address(value))
        except ValueError:
            pass
    return None


def _within(event: dict, summary: dict) -> bool:
    """Legacy attribution needs both a matching import and a recorded time window."""
    try:
        start = datetime.fromisoformat(summary["started_at"])
        when = datetime.fromisoformat(event["started_at"])
        return start <= when <= start + timedelta(seconds=summary["duration_seconds"])
    except (KeyError, TypeError, ValueError, OverflowError):
        return False


def _invocation(event: dict) -> tuple[str, str | None]:
    args = event.get("arguments")
    if event.get("operation") or event.get("tool") != "ZeroScope" or not isinstance(args, list):
        return "", None
    index = 0
    while index < len(args) and isinstance(args[index], str):
        option, equals, _ = args[index].partition("=")
        if option not in ("--color", "--tee"):
            break
        index += 1 if equals else 2
    if index < len(args) and args[index] == "--":
        index += 1
    command = args[index : index + 1]
    target = _address(args[index + 1]) if len(args) > index + 1 else None
    return (command[0], target) if command and isinstance(command[0], str) else ("", None)


def _legacy_owner(
    event: dict, summary: dict, invocations: list[tuple[dict, str, str | None]]
) -> bool:
    """Attribute an otherwise unlinked event only inside an unambiguous scan invocation."""
    covering = [
        (command, kind, target)
        for command, kind, target in invocations
        if target in (None, summary["target"]) and _within(event, command)
    ]
    return (
        len(covering) == 1
        and covering[0][1:] == ("scan", summary["target"])
        and _within(summary, covering[0][0])
        and _within(event, summary)
    )


def _event_imports(event: dict) -> set[int]:
    return {
        event[key]
        for key in ("import_id", "certificate_import_id")
        if type(event.get(key)) is int and event[key] > 0
    }


def output_import_index(imports: Iterable[dict]) -> dict[tuple[str, str], list[int]]:
    by_output: dict[tuple[str, str], list[int]] = {}
    for item in imports:
        by_output.setdefault((item["source_path"], item["sha256"]), []).append(item["id"])
    return by_output


def matching_output_imports(event: dict, by_output: dict[tuple[str, str], list[int]]) -> set[int]:
    """Match recorded output paths and hashes to import metadata without opening those paths."""
    matched = set()
    files = event.get("generated_files")
    for item in files if isinstance(files, list) else ():
        if (
            isinstance(item, dict)
            and item.get("type") in ("stdout", "xml", "result", "response", "certificate")
            and isinstance(item.get("path"), str)
            and isinstance(item.get("sha256"), str)
        ):
            candidates = by_output.get((item["path"], item["sha256"]), ())
            if len(candidates) == 1:
                matched.add(candidates[0])
    return matched


def select_run(root: Path, selector: str, target: str | None = None) -> RecordedRun:
    """Resolve an attempt to the current report for its logical run."""
    if selector != "latest" and not _RUN_ID.fullmatch(selector):
        raise ImportDataError("Use 'latest' or the 32-character ID of a recorded run.")
    selected_target = _address(target)
    if target is not None and selected_target is None:
        raise ImportDataError("--target must be a literal IP address for a recorded run.")
    reject_symlinks(root / ".zeroscope" / "audit" / "events.jsonl")
    events = read_events(root)
    numbers: dict[str, dict[str, int]] = {}
    attempts: dict[tuple[str, str], list[dict]] = {}
    seen_attempts: dict[tuple[str, str], dict[str, None]] = {}
    selected = None
    for event in events:
        operation = event.get("operation")
        if operation not in ("run-summary", "scan-checkpoint"):
            continue
        identifier = event.get("event_id")
        address = _address(event.get("target"))
        if address is None or (selected_target is not None and selected_target != address):
            continue
        group = event.get("report_group")
        if group is None and operation == "run-summary":
            group = identifier
        if not isinstance(group, str) or not _RUN_ID.fullmatch(group):
            continue
        target_numbers = numbers.setdefault(address, {})
        target_numbers.setdefault(group, len(target_numbers) + 1)
        key = address, group
        attempt = identifier if operation == "run-summary" else event.get("report_attempt")
        if isinstance(attempt, str) and _RUN_ID.fullmatch(attempt):
            seen_attempts.setdefault(key, {}).setdefault(attempt)
        if operation != "run-summary":
            continue
        if not isinstance(identifier, str) or not _RUN_ID.fullmatch(identifier):
            continue
        attempts.setdefault(key, []).append({**event, "target": address})
        if selector in {"latest", identifier}:
            selected = key
    if selected is None:
        raise ImportDataError("No matching run summary is recorded in this workspace.")
    address, group = selected
    own = tuple(attempts[selected])
    for event in own:
        _validate_summary(event)
    own_refs = {event["event_id"]: _references(event) for event in own}
    tagged = seen_attempts[selected]
    invocations = [
        (event, command, target)
        for event in events
        for command, target in [_invocation(event)]
        if command in {"scan", "web", "tls", "smb", "banner", "dns", "ldap", "udp", "import"}
    ]
    summaries = [
        summary
        for (target, _), group_summaries in attempts.items()
        if target == address
        for summary in group_summaries
    ]
    all_attempts = {
        identifier
        for (target, _), identifiers in seen_attempts.items()
        if target == address
        for identifier in identifiers
    }
    by_output = output_import_index(read_view(root).imports)
    tools = []
    attributed = set().union(*own_refs.values())
    already_linked = set().union(*map(_references, summaries))
    for event in events:
        if (
            event.get("operation") in ("run-summary", "scan-checkpoint", "authorization")
            or _address(event.get("target")) != address
        ):
            continue
        stamp = event.get("report_attempt")
        if "report_attempt" not in event and event.get("tool") not in (None, "ZeroScope"):
            owners = [s for s in summaries if _legacy_owner(event, s, invocations)]
            if len(owners) == 1:
                stamp = owners[0]["event_id"]
        if isinstance(stamp, str) and stamp in all_attempts:
            imports = _event_imports(event) | matching_output_imports(event, by_output)
            already_linked.update(imports)
            if stamp in tagged:
                attributed.update(imports)
                tools.append(event)
        elif (
            "report_attempt" not in event
            and type(event.get("import_id")) is int
            and any(
                event["import_id"] in own_refs[summary["event_id"]] and _within(event, summary)
                for summary in own
            )
        ):
            # Older reports could describe a tool event already linked by its import ID. That
            # alone does not establish ownership of its other outputs.
            tools.append(event)
    references = frozenset(attributed)
    view = read_view(root, address)
    return RecordedRun(
        own[-1]["event_id"],
        address,
        own[-1],
        references,
        group,
        numbers[address][group],
        tuple(tagged),
        own,
        tuple(tools),
        tuple(sorted(row["id"] for row in view.imports if row["id"] not in already_linked)),
    )
