"""Compact, source-aware presentation of stored observations."""

import json
from collections import defaultdict
from collections.abc import Iterable

from rich import box
from rich.console import Console
from rich.table import Table
from rich.text import Text

from zeroscope.core.observations import ImportDataError
from zeroscope.core.provenance import service_provenance
from zeroscope.findings.rules import STANDARD_HEADERS
from zeroscope.overview import nmapinfo, webtech, windows
from zeroscope.overview.build import build
from zeroscope.overview.correlate import identification, port_facts, source_description
from zeroscope.overview.model import PortRow
from zeroscope.overview.presentation import udp_coverage_lines
from zeroscope.reporting.reports import display_text
from zeroscope.storage.views import ViewData, latest_ports, summary
from zeroscope.ui.terminal import safe

MAX_WIDTH = 100


def source_name(path: str) -> str:
    return path.replace("\\", "/").rsplit("/", 1)[-1]


def values(row: dict) -> list[dict]:
    try:
        result = json.loads(row["values_json"])
    except (ValueError, TypeError) as exc:
        raise ImportDataError("Invalid finding values in database.") from exc
    if not isinstance(result, list) or not all(isinstance(item, dict) for item in result):
        raise ImportDataError("Invalid finding values in database.")
    return result


def finding_category(row: dict) -> str:
    records = values(row)
    if (
        row["rule"] == "contradictions"
        and records
        and all(item.get("table") == "web_resources" for item in records)
    ):
        return "observed"
    return row["category"]


def display_title(row: dict) -> str:
    records = values(row)
    if (
        row["rule"] in ("changes", "contradictions")
        and records
        and all(item.get("table") == "web_resources" for item in records)
    ):
        return "HTTP response variants"
    return row["title"]


def _width(console: Console) -> int:
    return min(console.width, MAX_WIDTH)


def heading(console: Console, title: str) -> None:
    console.print(Text(title, style="bold cyan"), width=_width(console))


def records(console: Console, title: str, items: list[dict]) -> None:
    """Show structured local records without treating their values as terminal instructions."""
    if not items:
        return
    heading(console, f"{title} ({len(items)})")
    for item in items:
        keys = sorted(item, key=lambda key: (key not in ("kind", "status"), key))
        for index, key in enumerate(keys):
            line = Text("  " if index else "- ")
            line.append(safe(key) + ": ", style="cyan")
            value = item[key]
            if isinstance(value, (dict, list)):
                value = json.dumps(value, ensure_ascii=False, sort_keys=True)
            style = ""
            if key == "status":
                style = {
                    "verified": "green",
                    "unverified": "yellow",
                    "missing": "red",
                    "hash-mismatch": "red",
                    "unsafe": "red",
                    "unreadable": "red",
                }.get(value, "")
            line.append(safe(value), style=style)
            console.print(line, width=_width(console), highlight=False)


def table(console: Console, title: str, columns: tuple[str, ...], rows: list[tuple]) -> None:
    heading(console, title)
    if not rows:
        console.print("None recorded.", width=_width(console))
        return
    if console.width < 55:
        for row in rows:
            for label, item in zip(columns, row):
                content = Text(label + ": ", style="cyan")
                content.append_text(
                    item if isinstance(item, Text) else Text(safe(display_text(item)))
                )
                console.print(content, width=_width(console))
            console.print(width=_width(console))
        return
    result = Table(box=box.SIMPLE, show_edge=False, pad_edge=False, padding=(0, 1))
    for label in columns:
        result.add_column(label, overflow="fold", header_style="bold cyan")
    for row in rows:
        result.add_row(
            *(item if isinstance(item, Text) else Text(safe(display_text(item))) for item in row)
        )
    console.print(result, width=_width(console))


def _imports(rows: Iterable[dict]) -> str:
    return ", ".join(f"#{number}" for number in sorted({r["import_id"] for r in rows}))


def _distinct(rows: list[dict], field: str) -> str:
    grouped: dict[str, list[dict]] = defaultdict(list)
    for row in rows:
        value = row.get(field)
        if value is not None and value != "":
            grouped[str(value)].append(row)
    return "; ".join(f"{value} ({_imports(items)})" for value, items in grouped.items()) or "-"


def show_dashboard(console: Console, view: ViewData) -> None:
    counts = summary(view)
    rows = [
        ("Workspace", view.root.name or str(view.root)),
        ("Scope", view.target if view.target is not None else "All targets"),
        *(
            ("Reported service names" if label == "Identified services" else label, str(count))
            for label, count in counts.items()
        ),
        (
            "Last import (workspace)",
            view.last_import["imported_at"] if view.last_import else "None",
        ),
        ("Analysis (workspace)", view.freshness),
    ]
    table(console, "Dashboard", ("Metric", "Value"), rows)
    console.print(
        Text("Ports: latest recorded state by import order; not live state.", style="dim"),
        width=_width(console),
    )


def _resource_groups(view: ViewData) -> dict[str, list[dict]]:
    groups: dict[str, list[dict]] = defaultdict(list)
    for row in view.data["resources"]:
        groups[row["resource_key"]].append(row)
    return dict(groups)


def _with_method(rows: list[dict]) -> list[dict]:
    """Label statuses obtained with OPTIONS so they do not read as resource variants."""
    return [
        row | {"status": f"{row['status']} to {row['request_method']}"}
        if row.get("request_method")
        else row
        for row in rows
    ]


def _port_differences(rows: list[dict]) -> list[tuple]:
    groups: dict[tuple, dict[int, list[dict]]] = defaultdict(lambda: defaultdict(list))
    for row in rows:
        groups[(row["protocol"], row["number"])][row["import_id"]].append(row)
    result = []
    for (protocol, number), imports in sorted(groups.items()):
        ids = sorted(imports)
        for before, after in zip(ids, ids[1:]):
            changes = []
            for field in ("state", "service", "product", "version"):
                old, new = (
                    {
                        str(r[field])
                        for r in imports[identifier]
                        if r[field] not in (None, "")
                        and not (field == "service" and r.get("port_based_label"))
                    }
                    for identifier in (before, after)
                )
                if old and new and old != new:
                    changes.append(f"{field}: {', '.join(sorted(old))} -> {', '.join(sorted(new))}")
            if changes:
                result.append(
                    (f"{protocol}/{number}", "; ".join(changes), f"#{before} -> #{after}")
                )
    return result


def _highlight_rows(view: ViewData) -> list[tuple]:
    rows = [
        ("Port difference", f"{port}: {change}", source)
        for port, change, source in _port_differences(view.data["ports"])
    ]
    facts = port_facts(view.root, view.data, view.imports)
    latest = {
        (row["target"], row["protocol"], row["number"]): row
        for row in latest_ports(view.data["ports"])
    }
    for key, fact in facts.items():
        if fact.state != "open":
            continue
        source = f"#{latest[key]['import_id']}"
        where = f"{fact.protocol}/{fact.number}"
        named = (fact.service or "").lower() not in ("", "unknown", "tcpwrapped")
        if not named or not (fact.confirmed or fact.reported):
            rows.append(("Incomplete", f"{where}: {identification(fact)}", source))
        elif not fact.version:
            rows.append(("Incomplete", f"{where}: version not reported", source))
    versions = [key for key, fact in facts.items() if fact.version]
    if versions:
        rows.append(
            (
                "Versions",
                f"{len(versions)} ports have a reported version; see inventory",
                _imports(latest[key] for key in versions),
            )
        )
    resources = _resource_groups(view)
    redirected = [row for row in view.data["resources"] if row["redirect"]]
    if redirected:
        rows.append(
            (
                "Redirects",
                f"{len({r['resource_key'] for r in redirected})} resources; see inventory",
                _imports(redirected),
            )
        )
    custom = [row for row in view.data["headers"] if row["name"].lower() not in STANDARD_HEADERS]
    if custom:
        rows.append(
            ("Other/custom headers", f"{len(custom)} recorded; see headers", _imports(custom))
        )
    variants = [
        row
        for group in resources.values()
        if len({r["status"] for r in group if r.get("request_method") != "OPTIONS"}) > 1
        for row in group
    ]
    if variants:
        rows.append(
            (
                "HTTP response variants",
                "Request conditions unknown; see web resources",
                _imports(variants),
            )
        )
    return rows


def _port_cells(record: dict, fact: PortRow) -> tuple[str, str, str, str]:
    """One port: what all the evidence says it is, where that comes from and which imports."""
    known = identification(fact)
    source = source_description(fact)
    if source in ("Nmap probe", "port label", "reported", "-") and (
        record["service"] or record.get("service_method") or record["product"]
    ):
        # Nothing but Nmap's own report: say how Nmap says it obtained it.
        source = service_provenance(record)
    if fact.source == "port label" and fact.service:
        known = f"{fact.service}? not identified"
    return (
        f"{record['protocol']}/{record['number']}",
        record["state"],
        known if source == "-" else f"{known} ({source})",
        ", ".join(f"#{number}" for number in fact.imports),
    )


def show_target(console: Console, view: ViewData, *, verbose: bool = False) -> None:
    console.print(
        Text(safe(f"Target: {view.target} | Analysis (workspace): {view.freshness}")),
        width=_width(console),
    )
    hosts = view.data["hosts"]
    names = view.data["hostnames"]
    general = []
    if hosts:
        latest = max(hosts, key=lambda row: (row["import_id"], row["id"]))
        general.append(("Latest host state", f"{latest['state']} (#{latest['import_id']})"))
    for name in sorted({row["name"] for row in names}):
        general.append(("Hostname", f"{name} ({_imports(r for r in names if r['name'] == name)})"))
    if view.target is not None and view.target in view.known_targets:
        overview = build(view.root, view.target)
        gaps = overview.gaps
        general.append(("Reconnaissance coverage", gaps.verdict))
        if gaps.unfinished:
            general.append(("Still unknown", "; ".join(gaps.unfinished)))
        if gaps.not_requested:
            general.append(
                (
                    "Not requested",
                    "; ".join(
                        "UDP unexamined" if gap == "UDP not scanned" else gap
                        for gap in gaps.not_requested
                    ),
                )
            )
        general.extend(("UDP coverage", line) for line in udp_coverage_lines(overview))
    table(console, "General", ("Field", "Observed"), general)

    if view.target is not None and view.target in view.known_targets and overview.windows:
        found = overview.windows
        rows = [("Controller", found.controller_status), ("Windows", found.windows_status)]
        rows.append(("Assessment", found.statement))
        rows += [("Evidence limit", note) for note in found.evidence_limits]
        rows += [("Domain (declared)", f"{item.value} ({item.source})") for item in found.domains]
        rows += [("Host (declared)", f"{item.value} ({item.source})") for item in found.computers]
        rows += [("Realm (declared)", f"{item.value} ({item.source})") for item in found.realms]
        if not found.realms:
            rows.append(("Realm", "unknown: no LDAP realm recorded"))
        rows += [
            ("Naming context (declared)", f"{item.value} ({item.source})")
            for item in found.naming_contexts
        ]
        rows += [
            ("SMB negotiation (declared)", f"{item.value} ({item.source})")
            for item in found.smb_facts
        ]
        rows += [
            ("NetBIOS domain or workgroup (declared)", f"{item.value} ({item.source})")
            for item in found.netbios_domains
        ]
        rows += [
            ("DNS SRV (tentative)", windows.describe_ad_service(item)) for item in found.ad_services
        ]
        rows += [("Conflict", value) for value in found.conflicts]
        table(console, "Windows / directory evidence", ("Field", "Observed"), rows)

    if view.target is not None and view.target in view.known_targets and overview.web:
        web_rows = []
        for origin in overview.web:
            content = origin.content
            if origin.title:
                web_rows.append((origin.origin, "Title (declared)", origin.title))
            if origin.server:
                web_rows.append((origin.origin, "Server (declared)", origin.server))
            web_rows.extend(
                (origin.origin, "Technology", webtech.describe(f)) for f in content.technologies
            )
            web_rows.extend(
                (
                    origin.origin,
                    "Form (declared)",
                    f"{f.page}: {f.method} {f.action}; " + ", ".join(name for name, _ in f.fields),
                )
                for f in content.forms
            )
            web_rows.extend(
                (origin.origin, "Cookie", f"{name}: {flags}") for name, flags in content.cookies
            )
            web_rows.extend(
                (origin.origin, f"Parameter ({f.state})", f"{f.name}: {f.source}")
                for f in content.parameter_facts
            )
            web_rows.extend(
                (origin.origin, "JS call (declared)", f"{page}: {method} {value}")
                for page, method, value in content.js_calls
            )
            web_rows.extend(
                (origin.origin, "JS dependency", f"{page}: {value}")
                for page, value in content.dependencies
            )
            web_rows.extend(
                (origin.origin, "Metadata (declared)", f"{name}: {value}")
                for name, value in content.metadata
            )
            web_rows.extend(
                (origin.origin, "Resource " + r.state, r.path) for r in origin.map.resources
            )
        if web_rows:
            table(
                console, "Web intelligence (stored evidence)", ("Origin", "Type", "Value"), web_rows
            )

    facts = port_facts(view.root, view.data, view.imports)
    table(
        console,
        "Ports and services (all evidence; latest recorded; historical)",
        ("Port", "State", "Identified as (evidence)", "Imports"),
        [
            _port_cells(r, facts[(r["target"], r["protocol"], r["number"])])
            for r in latest_ports(view.data["ports"])
        ],
    )
    nmap_reports = []
    for row in latest_ports(view.data["ports"]):
        fact = facts[(row["target"], row["protocol"], row["number"])]
        if (
            row.get("service_method") not in (None, "unknown")
            or row.get("port_based_label")
            or not (row.get("product") or row.get("version"))
            or (row.get("product"), row.get("version")) == (fact.product, fact.version)
        ):
            continue
        nmap_reports.append(
            (
                f"{row['protocol']}/{row['number']}",
                row.get("service") or "unknown",
                " ".join(part for part in (row.get("product"), row.get("version")) if part),
                f"{service_provenance(row)}; #{row['import_id']}",
            )
        )
    if nmap_reports:
        table(
            console,
            "Separate Nmap reports (not independently verified)",
            ("Port", "Reported service", "Reported product / version", "Source"),
            nmap_reports,
        )
    console.print(
        Text("'target show --verbose' lists every imported record exactly as it was reported."),
        width=_width(console),
    )
    if view.data["tls"]:
        table(
            console,
            "TLS observations (certificate trust not verified)",
            ("Port", "Protocol / cipher", "Certificate SHA-256", "Import"),
            [
                (
                    str(row["port"]),
                    f"{row['protocol']} / {row['cipher']}",
                    row["certificate_sha256"],
                    f"#{row['import_id']}",
                )
                for row in view.data["tls"]
            ],
        )
    if view.data["responses"]:
        table(
            console,
            "Service query responses (server-supplied; not verified)",
            ("Port", "Query", "Value", "Import"),
            [
                (
                    f"{row['transport']}/{row['port']}",
                    row["probe"],
                    f"{row['name']}: {row['value']}",
                    f"#{row['import_id']}",
                )
                for row in view.data["responses"]
            ],
        )
    protocol_outputs = [
        (
            f"udp/{row['number']}" if row["protocol"] == "udp" else "Host, transport unrecorded",
            f"{row['name']}: {display_text(row['output'])}",
            f"#{row['import_id']}",
        )
        for row in view.data["scripts"]
        if nmapinfo.is_imported_protocol_output(row)
    ]
    if protocol_outputs:
        table(
            console,
            "Imported Nmap protocol outputs",
            ("Port", "Recorded output", "Import"),
            protocol_outputs,
        )
    resources = _resource_groups(view)
    table(
        console,
        "Web resources (observed values)",
        ("URL", "HTTP / size / redirect"),
        [
            (
                rows[0]["url"] or rows[0]["path"] or "(unknown)",
                f"HTTP: {_distinct(_with_method(rows), 'status')}; "
                f"size: {_distinct(rows, 'size')}; redirect: {_distinct(rows, 'redirect')}",
            )
            for rows in resources.values()
        ],
    )
    header_groups: dict[str, list[dict]] = defaultdict(list)
    for row in view.data["headers"]:
        header_groups[row["resource_key"]].append(row)
    header_rows = []
    for rows in header_groups.values():
        grouped: dict[tuple[str, str], list[dict]] = defaultdict(list)
        for row in rows:
            grouped[(row["name"], row["value"])].append(row)
        header_rows.append(
            (
                rows[0]["url"] or rows[0]["path"] or "(unknown)",
                "; ".join(
                    f"{name}: {value} ({_imports(items)})"
                    for (name, value), items in grouped.items()
                ),
            )
        )
    table(console, "HTTP headers (grouped by resource)", ("URL", "Headers"), header_rows)
    table(console, "Highlights", ("Type", "Observed", "Imports"), _highlight_rows(view))
    table(
        console,
        "Evidence and imports",
        ("Import", "Source"),
        [(f"#{r['id']}", source_name(r["source_path"])) for r in view.imports],
    )
    console.print(
        Text("Differences are descriptive; HTTP request conditions may differ.", style="dim"),
        width=_width(console),
    )
    if verbose:
        show_target_details(console, view)


def _record_text(record: dict) -> str:
    fields = (
        "protocol",
        "transport",
        "number",
        "port",
        "state",
        "service",
        "product",
        "version",
        "cipher",
        "certificate_sha256",
        "probe",
        "name",
        "output",
        "url",
        "path",
        "status",
        "size",
        "redirect",
        "content_type",
        "value",
    )
    parts = [f"{key}={record[key]}" for key in fields if record.get(key) not in (None, "")]
    return "; ".join(parts) or "(no displayed values)"


def _record_brief(record: dict) -> str:
    if record.get("table") == "scripts":
        return f"{record.get('name', '')}: {record.get('output', '')}"
    if record.get("table") == "tls_observations":
        return (
            f"TCP/{record.get('port')}: {record.get('protocol')} / {record.get('cipher')}; "
            "certificate trust not verified"
        )
    if record.get("table") == "service_observations":
        transport = record.get("transport") or "unknown transport"
        return (
            f"{transport}/{record.get('port')} {record.get('probe')}: "
            f"{record.get('name')}: {record.get('value')}"
        )
    if record.get("protocol") and record.get("number") is not None:
        parts = [
            f"{record['protocol']}/{record['number']}",
            *(
                str(record[key])
                for key in ("state", "service", "product", "version")
                if record.get(key)
            ),
        ]
        return " ".join(parts)
    if record.get("table") == "http_headers":
        return f"{record.get('name', '')}: {record.get('value', '')}"
    if record.get("table") == "web_resources":
        return f"HTTP {record.get('status', '-')} {record.get('url') or record.get('path') or ''}"
    return str(record.get("name") or record.get("state") or record.get("url") or "(none)")


def _grouped_brief(records: list[dict]) -> str | None:
    """Summarize findings that hold several headers or query attributes."""
    if len(records) < 2:
        return None
    table_name = records[0].get("table")
    if table_name == "http_headers":
        names = ", ".join(dict.fromkeys(str(item.get("name", "")) for item in records))
        return f"{records[0].get('url') or '(unknown)'}: {names}"
    if table_name == "service_observations":
        return "; ".join(dict.fromkeys(_record_brief(item) for item in records))
    return None


def show_target_details(console: Console, view: ViewData) -> None:
    rows = []
    kinds = ("hosts", "ports", "hostnames", "scripts", "resources", "headers", "tls", "responses")
    for kind in kinds:
        for record in view.data[kind]:
            rows.append(
                (f"{kind} #{record['id']}", _record_text(record), f"#{record['import_id']}")
            )
    table(console, "All recorded values", ("Type", "Values", "Import"), rows)
    table(
        console,
        "All findings",
        ("ID", "Category / title", "Review"),
        [
            (row["id"][:12], f"{finding_category(row)} | {display_title(row)}", row["review_state"])
            for row in view.findings
        ],
    )
    table(
        console,
        "Full evidence references",
        ("Import", "Source / SHA-256"),
        [(f"#{r['id']}", f"{r['source_path']} | SHA-256 {r['sha256']}") for r in view.imports],
    )


def _comparison_key(row: dict) -> tuple | None:
    if row["rule"] not in ("changes", "contradictions"):
        return None
    records = values(row)
    if not records:
        return None
    item = records[0]
    return (
        item.get("table"),
        item.get("target"),
        item.get("protocol"),
        item.get("number"),
        item.get("url"),
    )


def _group_key(row: dict) -> tuple | None:
    if row["rule"] in ("web_paths", "http_status", "redirects", "changes", "contradictions"):
        records = values(row)
        if records and all(record.get("table") == "web_resources" for record in records):
            first = records[0]
            return ("resource", first.get("target"), first.get("resource_key"))
    return _comparison_key(row)


def group_findings(rows: list[dict], verbose: bool) -> list[list[dict]]:
    groups: list[list[dict]] = []
    positions: dict[tuple, int] = {}
    for row in rows:
        key = None if verbose else _group_key(row)
        if key is not None and key in positions:
            groups[positions[key]].append(row)
        else:
            if key is not None:
                positions[key] = len(groups)
            groups.append([row])
    return groups


def _comparison_summary(group: list[dict]) -> str:
    records = list(
        {(r["import_id"], r["table"], r["id"]): r for row in group for r in values(row)}.values()
    )
    if not records:
        return "(none)"
    if records[0]["table"] == "ports":
        differences = _port_differences(records)
        if differences:
            return "; ".join(f"{port}: {change} ({source})" for port, change, source in differences)
    if records[0]["table"] == "web_resources":
        return f"HTTP: {_distinct(records, 'status')} (request conditions unknown)"
    return f"state: {_distinct(records, 'state')}"


def _web_summary(group: list[dict]) -> str:
    records = list(
        {(r["import_id"], r["table"], r["id"]): r for row in group for r in values(row)}.values()
    )
    if not records:
        return "(none)"
    first = records[0]
    url = first.get("url") or first.get("path") or "(unknown)"
    suffix = " (request conditions unknown)" if len({r.get("status") for r in records}) > 1 else ""
    return (
        f"{url}; HTTP: {_distinct(records, 'status')}; size: {_distinct(records, 'size')}; "
        f"redirect: {_distinct(records, 'redirect')}{suffix}"
    )


def show_findings(
    console: Console, rows: list[dict], metadata: dict[int, dict], *, verbose: bool = False
) -> None:
    groups = group_findings(rows, verbose)
    output = []
    used = set()
    for group in groups:
        references = [json.loads(row["sources_json"]) for row in group]
        ids = sorted({ref[0] for refs in references for ref in refs})
        used.update(ids)
        label = Text()
        for index, row in enumerate(group):
            if index:
                label.append("\n")
            label.append(
                safe(
                    f"ID: {row['id'][:12]} ({row['review_state']}"
                    f"{', inactive' if not row['active'] else ''})"
                )
            )
            if len(group) > 1:
                label.append("\n")
                label.append(safe(f"  {finding_category(row)}"))
        key = _group_key(group[0])
        is_resource = key is not None and key[0] == "resource"
        if len(group) > 1 and is_resource:
            title = "Web resource observations"
        elif len(group) > 1:
            title = "Observed differences"
        else:
            title = display_title(group[0])
        category = (
            ("observed" if is_resource else "difference")
            if len(group) > 1
            else finding_category(group[0])
        )
        first = group[0]
        records = values(first)
        # The correlated record says what the port is; the others are what it was read from.
        correlated = [record for record in records if record.get("correlated")]
        latest = (
            max(
                correlated or records,
                key=lambda record: (record.get("import_id", 0), record.get("id", 0)),
            )
            if records
            else None
        )
        raw = (
            _web_summary(group)
            if is_resource and len(group) > 1
            else _comparison_summary(group)
            if _comparison_key(first) is not None
            else (None if correlated else _grouped_brief(records)) or _record_brief(latest)
            if latest
            else "(none)"
        )
        excerpt = raw if verbose or len(raw) <= 65 else raw[:62] + "..."
        info = (
            f"{first['target'] or '(unknown)'} | {category} | {title}: {excerpt}"
            f" ({', '.join(f'#{number}' for number in ids)})"
        )
        output.append((label, info))
    table(console, "Observations", ("ID / review", "Target / category / observed values"), output)
    heading(console, "Sources")
    for number in sorted(used):
        console.print(
            Text(safe(f"Source #{number}: {source_name(metadata[number]['source_path'])}")),
            width=_width(console),
        )
    console.print(
        Text(
            "Use 'findings show ID' for full values and evidence; --verbose lists every ID.",
            style="dim",
        ),
        width=_width(console),
    )


def sort_findings(rows: list[dict], order: str, reverse: bool) -> list[dict]:
    fields = {
        "rule": "rule",
        "target": "target",
        "category": "category",
        "review": "review_state",
        "date": "created_at",
    }
    return sorted(
        rows,
        key=lambda row: (
            str(
                finding_category(row) if order == "category" else row[fields[order]] or ""
            ).casefold(),
            row["id"],
        ),
        reverse=reverse,
    )
