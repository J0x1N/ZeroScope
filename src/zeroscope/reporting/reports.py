"""Offline, descriptive reports based on existing workspace snapshots."""

import hashlib
import html
import json
import os
import re
import unicodedata
import uuid
from collections import Counter
from collections.abc import Iterable
from dataclasses import replace
from itertools import count
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

from zeroscope.core.observations import ImportDataError
from zeroscope.core.privacy import open_existing, open_private, private_directory, reject_symlinks
from zeroscope.core.provenance import service_provenance
from zeroscope.execution import ports as port_ranges
from zeroscope.overview import nmapinfo
from zeroscope.overview.build import build, build_from_view
from zeroscope.overview.correlate import authority, identification
from zeroscope.overview.model import HIGHLIGHT_ORDER
from zeroscope.overview.presentation import (
    operation_summary,
    operation_tone,
    recorded_steps,
    service_status,
    service_tone,
)
from zeroscope.overview.webcontent import cookie_attributes
from zeroscope.overview.windows import describe_ad_service
from zeroscope.reporting import labels, methodology
from zeroscope.reporting.audit import read_events
from zeroscope.reporting.runs import RecordedRun
from zeroscope.reporting.vault import claim, exclusive, primary_target, workspace_identity
from zeroscope.storage.database import evidence_state
from zeroscope.storage.views import read_view

BEGIN = "<!-- zeroscope:begin -->"
END = "<!-- zeroscope:end -->"
HIDDEN = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})


# Each substitution below can only match text that contains one of its own literal words, so one
# case-insensitive search for all of those words decides whether any of them has work to do. The
# same flags are used, so this is never narrower than the substitutions themselves.
_SECRET_HINTS = re.compile(
    r"(?i)authorization|cookie|pass|pwd|token|secret|api|sess|credential|jwt|bearer|basic|@"
)
_HEADER_SECRET = re.compile(
    r"(?i)\b(authorization|proxy-authorization|cookie|set-cookie)\s*[:=]\s*[^\r\n]*"
)
_URL_CREDENTIALS = re.compile(r"(?i)(https?://)[^/@\s]+@")
# The name may be a compound such as access_token, client_secret or PHPSESSID. It is a whole run
# of name characters that contains one of the words and is followed by ":" or "=" and a value.
# (Written as one regular expression this takes quadratic time on a long run of name characters
# without a separator, and a hostile server can send one; looking at each run once cannot.)
_NAME_RUN = re.compile(r"(?i)[a-z0-9_-]+")
_SECRET_WORD = re.compile(
    r"(?i)password|passwd|pwd|token|secret|api[_-]?key|session(?:id)?|sessid|credential|jwt"
)
_NAMED_VALUE = re.compile(r"(?i)([\"']?\s*[:=]\s*[\"']?)([^\s,;&\"']+)")
_BEARER = re.compile(r"(?i)\b(bearer|basic)\s+[a-z0-9._~+/=-]+")
_DISPLAY_AUTH = re.compile(r"(?i)(?<![\w-])\b(bearer|basic)\s+[a-z0-9._~+/=-]+")
_DISPLAY_URL = re.compile(r"""(?i)https?://[^\s<>"']+""")
_DISPLAY_PATH = re.compile(r"""(?<![\w:/])(/[^\s<>"'?#]*)[?#][^\s<>"']*""")
_MARKDOWN = str.maketrans({c: "\\" + c for c in "\\`*_{}[]()#+.!|>~-"})


def redact(value: object) -> str:
    """Best-effort redaction; unknown secret formats still require manual review."""
    return _redact(value, _BEARER)


def _redact(value: object, auth_tokens: re.Pattern[str]) -> str:
    text = str(value if value is not None else "—")
    if not _SECRET_HINTS.search(text):
        return text
    text = _HEADER_SECRET.sub(r"\1: [REDACTED]", text)
    text = _URL_CREDENTIALS.sub(r"\1[REDACTED]@", text)
    text = _redact_named_values(text)
    return auth_tokens.sub(r"\1 [REDACTED]", text)


def _redact_named_values(text: str) -> str:
    """Replace the value that follows a secret-looking name, keeping the name and separator."""
    parts: list[str] = []
    position = 0
    for run in _NAME_RUN.finditer(text):
        if run.start() < position or not _SECRET_WORD.search(run[0]):
            continue
        value = _NAMED_VALUE.match(text, run.end())
        if value is None:
            continue
        parts.append(text[position : value.start(2)])
        parts.append("[REDACTED]")
        position = value.end()
    parts.append(text[position:])
    return "".join(parts)


def display_text(value: object) -> str:
    """Redact known secret fields and omit queries and fragments from displayed HTTP paths."""
    text = _DISPLAY_URL.sub(lambda match: safe_url(match[0]), str(value))
    text = _DISPLAY_PATH.sub(lambda match: safe_reference_path(match[1]), text)
    return _redact(text, _DISPLAY_AUTH)


def md(value: object) -> str:
    """Escape untrusted values so they cannot create Markdown or HTML structure."""
    return _escape_md(redact(value))


def _presentation_md(value: object) -> str:
    return _escape_md(display_text(value) if value is not None else "—")


def _escape_md(value: str) -> str:
    # Control and format characters (ANSI escapes, bidirectional overrides, line separators) must
    # not reach an editor or a Markdown renderer as instructions or as visual spoofing. Printable
    # text has none of them, so only unusual text needs the character-by-character pass.
    if not value.isprintable():
        value = "".join(" " if unicodedata.category(c) in HIDDEN else c for c in value)
    return html.escape(value, quote=True).translate(_MARKDOWN)


def safe_url(value: object) -> str:
    """Omit URL credentials, queries and fragments, which may contain secrets."""
    if not value:
        return "—"
    try:
        parts = urlsplit(str(value))
        if not parts.scheme or not parts.hostname:
            return "[ruta omitida]"
        host = parts.hostname
        if ":" in host:
            host = f"[{host}]"
        if parts.port:
            host += f":{parts.port}"
        return urlunsplit((parts.scheme, host, parts.path, "", ""))
    except ValueError:
        return "[URL omitida]"


def safe_reference_path(value: str) -> str:
    """Keep a referenced path without credentials, query values or fragments."""
    try:
        parts = urlsplit(value)
        return safe_url(value) if parts.netloc else parts.path or "/"
    except ValueError:
        return "[URL omitted]"


def _reference_source(value: str, *, include_id: bool = True) -> str:
    path, separator, reference = value.rpartition(" #")
    if separator and reference.isdecimal():
        shown = safe_reference_path(path)
        return f"{shown} #{reference}" if include_id else shown
    return safe_reference_path(value)


def _empty(value: object) -> bool:
    if isinstance(value, EvidenceRef):
        return not value.ids
    return value is None or value == "" or value == "—"


def _table(headers: list[str], rows: list[list[object]]) -> str:
    """A Markdown table without rows or columns that say nothing."""
    rows = [row for row in rows if not all(_empty(value) for value in row)]
    columns = [n for n in range(len(headers)) if any(not _empty(row[n]) for row in rows)]
    if not rows or not columns:
        return ""
    lines = [
        "| " + " | ".join(headers[n] for n in columns) + " |",
        "| " + " | ".join("---" for _ in columns) + " |",
    ]
    lines.extend(
        "| "
        + " | ".join(
            row[n].markdown() if isinstance(row[n], EvidenceRef) else _presentation_md(row[n])
            for n in columns
        )
        + " |"
        for row in rows
    )
    return "\n".join(lines)


class EvidenceRef:
    """Only numeric workspace IDs can create Markdown links or anchors.

    ``href`` is the note that holds the anchors (the evidence manifest) when it is not the
    document itself. It is a fixed relative path chosen by the exporter, never evidence text.
    """

    def __init__(
        self,
        ids: Iterable[int],
        *,
        available: frozenset[int] = frozenset(),
        anchor: bool = False,
        href: str = "",
    ):
        self.ids = tuple(dict.fromkeys(n for n in ids if type(n) is int and n > 0))
        self.available = available
        self.anchor = anchor
        self.href = href

    def markdown(self) -> str:
        items = []
        for number in self.ids:
            if self.anchor:
                items.append(f'<a id="evidence-{number}"></a>#{number}')
            elif number in self.available:
                items.append(f"[#{number}]({self.href}#evidence-{number})")
            else:
                items.append(f"#{number}")
        return ", ".join(items) or "—"


def _finding_imports(row: dict) -> list[int]:
    try:
        refs = json.loads(row["sources_json"])
    except (ValueError, KeyError, TypeError):
        return []
    if not isinstance(refs, list):
        return []
    return sorted({ref[0] for ref in refs if isinstance(ref, list) and ref and type(ref[0]) is int})


def _reference_ids(source: str) -> Iterable[int]:
    # Render model-supplied import suffixes. A path or message may also contain a literal '#'.
    match = re.search(r"(?:^|\s)(#[0-9]+(?:, #[0-9]+)*)$", source)
    if match:
        yield from (int(part[1:]) for part in match[1].split(", ") if len(part) <= 19)


_INDICATORS = {"success": "🟢", "warning": "🟡", "neutral": "⚪", "danger": "🔴", "info": "🔵"}
SOURCES = {
    "port label": ("etiqueta de puerto", "port label"),
    "Nmap probe": ("sonda de Nmap", "Nmap probe"),
    "Nmap probe + TLS": ("sonda de Nmap + TLS", "Nmap probe + TLS"),
    "Nmap probe + portmapper list": (
        "sonda de Nmap + lista del portmapper",
        "Nmap probe + portmapper list",
    ),
}
# Where the service name comes from an imported tool result, the way that tool says it got it.
IMPORTED_SOURCES = frozenset(
    {
        "port label",
        "Nmap probe",
        "Nmap probe + TLS",
        "Nmap probe + portmapper list",
        "reported",
        "-",
    }
)
# Observation kinds that the web chapter or the service tables already present from structured
# data, so the highlights chapter does not repeat them.
COVERED_ELSEWHERE = frozenset(
    {
        "web-found",
        "web-status",
        "redirect",
        "incomplete",
        "protocol",
        "form",
        "header",
        "robots",
        "reference",
        "variant",
    }
)


def _callout(kind: str, title: str, *paragraphs: str) -> str:
    """Render native Obsidian callouts as readable Markdown blockquotes elsewhere."""
    content = "\n\n".join(paragraphs)
    lines = "\n".join(f"> {line}" if line else ">" for line in content.splitlines())
    return f"> [!{kind}] {title}\n{lines}"


def _bullets(items: Iterable[str]) -> str:
    return "\n".join(f"- {item}" for item in items)


def _import_rows(
    root: Path,
    imports: list[dict],
    *,
    nmap_coverage: dict[int, list[nmapinfo.HostCoverage]] | None = None,
) -> tuple[list[dict], bool]:
    """Stored imports with the result of checking each original against its SHA-256."""
    rows = []
    omitted = False
    for item in imports:
        try:
            original, evidence = evidence_state(root, item["id"])
            if nmap_coverage is not None and item["kind"] == "nmap" and original:
                nmap_coverage[item["id"]] = nmapinfo.host_coverage(original)
            integrity = "OK" if evidence["state"] == "verified" else "omitted (not verifiable)"
            omitted |= evidence["state"] == "omitted"
        except ImportDataError:
            integrity = "ERROR"
        rows.append(
            {
                "id": item["id"],
                "kind": item["kind"],
                "time": item["imported_at"],
                "sha256": item["sha256"],
                "integrity": integrity,
            }
        )
    return rows, omitted


def _origin_and_path(url: object) -> tuple[str, str]:
    shown = safe_url(url)
    parts = urlsplit(shown)
    if parts.scheme and parts.netloc:
        return f"{parts.scheme}://{parts.netloc}", parts.path or "/"
    return shown, ""


def report(
    root: Path,
    target: str | None = None,
    language: str = "es",
    *,
    obsidian: bool = False,
    evidence_href: str | None = None,
    recorded_run: RecordedRun | None = None,
) -> str:
    """Describe the recorded evidence.

    References link to the companion manifest when supplied, or to local anchors.
    """
    if language not in ("es", "en"):
        raise ImportDataError("Language must be es or en.")
    if recorded_run is not None and target is not None:
        raise ImportDataError("A recorded run has its own target.")
    view = recorded_run.view(root) if recorded_run else read_view(root, target)
    if target is not None and view.target not in view.known_targets:
        raise ImportDataError("Target not found in workspace.")
    es = language == "es"
    addresses = [view.target] if view.target else sorted(view.known_targets)
    multi = len(addresses) > 1
    scope = view.target or (addresses[0] if addresses else root.name)
    title = (
        ("Informe de ejecución registrada" if es else "Recorded run report")
        if recorded_run
        else ("Informe descriptivo" if es else "Descriptive report")
    )
    listed = view if evidence_href is None or target is None else read_view(root)
    available = frozenset(item["id"] for item in listed.imports)
    href = evidence_href or ""

    def refs(*ids: int) -> EvidenceRef:
        return EvidenceRef(ids, available=available, href=href)

    def label(spanish: str, english: str) -> str:
        return spanish if es else english

    def indicator(value: str, tone: str) -> str:
        return f"{_INDICATORS[tone]} {value}" if obsidian else value

    def word(value: object) -> str:
        return labels.state(value, es)

    def where(address: str) -> str | None:
        return address if multi else None

    overviews = (
        {
            recorded_run.target: build_from_view(
                view, recorded_run.target, [*recorded_run.attempts, *recorded_run.tool_events]
            )
        }
        if recorded_run
        else {address: build(root, address) for address in addresses}
    )
    facts = {
        (address, row.protocol, row.number): row
        for address, overview in overviews.items()
        for row in overview.ports
    }
    for key, fact in facts.items():
        if fact.protocol == "udp" and fact.state == "open|filtered":
            hint = fact.tentative or (fact.service if fact.confirmed or fact.reported else None)
            facts[key] = replace(
                fact,
                confirmed=False,
                reported=False,
                tentative=hint,
                product=None,
                version=None,
                product_source=None,
            )
    shown_facts = {
        key: fact
        for key, fact in sorted(facts.items())
        if fact.state == "open" or fact.confirmed or fact.reported or fact.tentative
    }

    # --- ports and services -----------------------------------------------------------------
    latest_row: dict[tuple, dict] = {}
    for row in view.data["ports"]:
        key = (row["target"], row["protocol"], row["number"])
        if key not in latest_row or row["import_id"] >= latest_row[key]["import_id"]:
            latest_row[key] = row
    services = []
    for key, fact in sorted(facts.items()):
        address, protocol, number = key
        source = SOURCES.get(fact.source, (fact.source, fact.source))[0 if es else 1]
        if fact.source in IMPORTED_SOURCES and key in latest_row:
            source = service_provenance(latest_row[key], language)
        if fact.product_source:
            source = " · ".join(
                filter(
                    None,
                    (
                        source,
                        (
                            label("producto/versión según", "product/version reported by")
                            if fact.product_source.startswith("Nmap ")
                            else label("producto/versión declarados:", "product/version declared:")
                        )
                        + f" {fact.product_source}",
                    ),
                )
            )
        services.append(
            [
                where(address),
                number,
                protocol,
                label("abierto (anterior)", "open (earlier)")
                if fact.earlier or fact.stale_by
                else word(fact.state),
                identification(replace(fact, product=None, version=None), language) or "—",
                fact.product or label("Sin dato", "Unrecorded"),
                fact.version or label("Sin dato", "Unrecorded"),
                indicator(service_status(fact, language), service_tone(fact)),
                source,
                refs(*fact.imports, *_reference_ids(fact.product_source or "")),
            ]
        )
    # Keep differing claims alongside the consolidated inventory.
    claims = []
    seen = set()
    for row in view.data["ports"]:
        key = (row["target"], row["protocol"], row["number"])
        fact = facts.get(key)
        if not fact:
            continue
        differing_product = (row["product"] or row["version"]) and (
            row["product"],
            row["version"],
        ) != (fact.product, fact.version)
        unresolved_claim = (
            fact.protocol == "udp"
            and fact.state == "open|filtered"
            and row["service"]
            and row.get("service_method") != "table"
        )
        if not (differing_product or unresolved_claim):
            continue
        claim = (
            row["target"],
            f"{row['number']}/{row['protocol']}",
            row["service"],
            row["product"],
            row["version"],
            service_provenance(row, language),
        )
        entry = (*claim, row["import_id"])
        if entry not in seen:
            claims.append([where(claim[0]), *claim[1:], refs(row["import_id"])])
            seen.add(entry)
    tls = [
        [
            where(r["target"]),
            r["port"],
            r["protocol"],
            r["cipher"],
            _short_hash(r["certificate_sha256"]),
            refs(r["import_id"]),
        ]
        for r in view.data["tls"]
    ]
    # One row per query: its attributes are listed together instead of one row each.
    answered: dict[tuple, list[str]] = {}
    for r in view.data["responses"]:
        if r["probe"] in {"greeting", "smb2-negotiate"} or r["name"].casefold() in {
            "authorization",
            "cookie",
            "set-cookie",
            "proxy-authorization",
            "greeting",
        }:
            continue
        # The import is part of the key: answers of different imports are different records.
        key = (r["target"], r["transport"], r["port"], r["probe"], r["import_id"])
        answered.setdefault(key, []).append(f"{r['name']}: {r['value']}")
    responses_by_port: dict[tuple, list[list[object]]] = {}
    for (address, transport, port, probe, identifier), values in answered.items():
        responses_by_port.setdefault((where(address), f"{port}/{transport}"), []).append(
            [probe, "; ".join(values), refs(identifier)]
        )

    for row in view.data["scripts"]:
        if not nmapinfo.is_imported_protocol_output(row):
            continue
        location = (
            f"{row['number']}/udp"
            if row["protocol"] == "udp"
            else label("Host, transporte sin registrar", "Host, transport unrecorded")
        )
        endpoint = where(row["target"]), location
        responses_by_port.setdefault(endpoint, []).append(
            [
                label("Salida Nmap importada", "Imported Nmap output") + f" · {row['name']}",
                row["output"],
                refs(row["import_id"]),
            ]
        )

    # --- web enumeration --------------------------------------------------------------------
    mapped_resources = {
        (origin.origin, item.path): item
        for overview in overviews.values()
        for origin in overview.web
        for item in origin.map.resources
    }
    # First retain provenance and outcomes, then combine methods for each displayed path.
    groups: dict[tuple, list[tuple[str, str]]] = {}
    web_events = (
        recorded_run.tool_events
        if recorded_run
        else [event for event in read_events(root) if event.get("target") in addresses]
    )
    recorded_methods = methodology.recorded_web_methods(web_events, view.imports)
    for row in view.data["resources"]:
        origin_name, path = _origin_and_path(row["url"])
        found = authority(row["url"])
        state = None
        ids = {row["import_id"]} if type(row["import_id"]) is int else set()
        if found:
            parts = urlsplit(row["url"])
            item = mapped_resources.get(
                (found[0], (parts.path or "/") + (f"?{parts.query}" if parts.query else ""))
            )
            if item:
                state = item.state
                ids.update(number for source in item.sources for number in _reference_ids(source))
        if row["status"] in (404, 410):
            state = "HTTP not found" if row["status"] == 404 else "HTTP gone"
        elif row["status"] is not None and row["status"] >= 400:
            state = "inaccessible"
        key = (
            origin_name,
            row.get("request_method") or recorded_methods.get(row["import_id"]),
            row["status"],
            row["size"],
            safe_reference_path(row["redirect"]) if row["redirect"] else None,
            state,
            tuple(sorted(ids)),
        )
        groups.setdefault(key, []).append((path, row["url"]))
    for overview in overviews.values():
        for origin in overview.web:
            for item in origin.map.resources:
                if item.state not in {"pending", "skipped"}:
                    continue
                ids = {
                    n
                    for n in (
                        *item.imports,
                        *(n for source in item.sources for n in _reference_ids(source)),
                    )
                    if type(n) is int
                }
                reasons = [labels.reason(item.reason, es)] if item.reason else []
                if item.sources:
                    pages = dict.fromkeys(
                        _reference_source(page, include_id=False) for page in item.sources
                    )
                    reasons.append(label("referencia en ", "reference on ") + ", ".join(pages))
                key = (
                    safe_url(origin.origin),
                    None,
                    None,
                    None,
                    " · ".join(reasons) or None,
                    item.state,
                    tuple(sorted(ids)),
                )
                groups.setdefault(key, []).append((safe_reference_path(item.path), item.path))
            for page, _kind, url in origin.map.relations:
                if url.startswith("/"):
                    continue
                address, path = _origin_and_path(url)
                source_page = _reference_source(page, include_id=False)
                key = (
                    address,
                    None,
                    None,
                    None,
                    source_page,
                    "external reference",
                    tuple(_reference_ids(page)),
                )
                groups.setdefault(key, []).append((path, url))
    for event in web_events:
        if (
            event.get("tool") != "curl"
            or not event.get("url")
            or event.get("status") not in ("failed", "timeout", "interrupted")
        ):
            continue
        origin_name, path = _origin_and_path(event["url"])
        key = (origin_name, methodology.web_method(event), None, None, None, "no response", ())
        groups.setdefault(key, []).append((path, event["url"]))

    def outcome(status, size, redirect, state) -> str:
        if state == "no response":
            return label(
                "Consulta registrada sin respuesta válida guardada",
                "Recorded query with no usable response stored",
            )
        if state in {"pending", "skipped"}:
            text = (
                label("Referenciado, sin consultar", "Referenced, not requested")
                if state == "pending"
                else label("Omitido a propósito", "Left alone on purpose")
            )
            return text + (f" ({redirect})" if redirect else "")
        if state == "external reference":
            reference = label("Referencia a otro origen", "Reference to another origin")
            return f"{reference} · {redirect}" if redirect else reference
        text = f"HTTP {status}" if status else label("sin código", "no code")
        if size not in (None, ""):
            text += f" · {size} bytes"
        return text + (f" → {redirect}" if redirect else "")

    categories = (
        label("Archivos", "Files"),
        label("Directorios", "Directories"),
        label("Otras rutas observadas", "Other observed paths"),
        label("Redirecciones", "Redirects"),
        label("Respuestas 403", "403 responses"),
        label("Respuestas 404 y 410", "404 and 410 responses"),
        label("Consultas sin respuesta válida", "Queries without a usable response"),
        label("Referencias pendientes", "Pending references"),
        label("Omisiones deliberadas", "Deliberate omissions"),
        label("Referencias a otros orígenes", "References to other origins"),
    )

    def category(path: str, key: tuple) -> int:
        _, _, status, _, redirect, state, _ = key
        if state in ("no response", "pending", "skipped", "external reference"):
            return ("no response", "pending", "skipped", "external reference").index(state) + 6
        if status == 403:
            return 4
        if status in (404, 410):
            return 5
        if redirect or (type(status) is int and 300 <= status < 400):
            return 3
        if path.endswith("/"):
            return 1
        return 0 if "." in path.rsplit("/", 1)[-1] else 2

    by_path: dict[tuple, dict[tuple, tuple[set[str | None], set[int], set[str]]]] = {}
    for key, paths in groups.items():
        origin, method, status, size, redirect, state, ids = key
        for path, original in paths:
            path_results = by_path.setdefault((category(path, key), origin, path), {})
            methods, sources, originals = path_results.setdefault(
                (status, size, redirect, state), (set(), set(), set())
            )
            methods.add(method)
            sources.update(ids)
            originals.add(original)
    web_rows: dict[int, list[list[object]]] = {}
    for (index, origin, path), outcomes in sorted(by_path.items()):
        for (status, size, redirect, state), (methods, ids, originals) in outcomes.items():
            description = outcome(status, size, redirect, state)
            known_methods = sorted(method for method in methods if method)
            if known_methods:
                if None in methods:
                    known_methods.append(label("método sin registrar", "method unrecorded"))
                description = f"{' / '.join(known_methods)} {description}"
            if len(originals) > 1:
                description += f" ×{len(originals)}"
            if state == "no response":
                shown_state = indicator(word(state), "danger")
            elif state == "external reference":
                shown_state = label("Solo referenciado", "Referenced only")
            elif state == "HTTP not found":
                shown_state = label("404 observado", "Observed 404")
            elif state == "HTTP gone":
                shown_state = label("410 observado", "Observed 410")
            else:
                shown_state = word(state) if state else None
            web_rows.setdefault(index, []).append(
                [origin, path, description, shown_state, refs(*sorted(ids))]
            )
    declared: dict[tuple[str, str, str], set[int]] = {}

    def web_fact(origin: str, kind: str, value: str, ids: Iterable[int] = ()) -> None:
        declared.setdefault((origin, kind, value), set()).update(n for n in ids if type(n) is int)

    windows_inventory: list[list[object]] = []
    for address, overview in overviews.items():
        found = overview.windows
        if found:
            windows_inventory.extend(_windows_rows(address, found, es, refs, where))
        for origin in overview.web:
            content = origin.content
            web_origin = safe_url(origin.origin)
            if origin.title:
                web_fact(
                    web_origin,
                    label("título (declarado)", "title (declared)"),
                    origin.title,
                    (origin.title_import,) if origin.title_import else (),
                )
            for name, value in origin.robots or ():
                web_fact(
                    web_origin,
                    "robots.txt",
                    f"{name} {safe_reference_path(value)}",
                    (origin.robots_import,) if origin.robots_import else (),
                )
            for f in content.technologies:
                web_fact(
                    web_origin,
                    label("tecnología", "technology"),
                    f"{f.name} {f.version or ''}".rstrip() + f" · {word(f.state)} · {f.evidence}",
                    _reference_ids(f.source),
                )
            for f in content.forms:
                web_fact(
                    web_origin,
                    label("formulario (declarado)", "form (declared)"),
                    f"{safe_reference_path(f.page)} → {f.method} {safe_reference_path(f.action)}"
                    + (" (" + ", ".join(n for n, _ in f.fields) + ")" if f.fields else ""),
                    (f.import_id,) if f.import_id else (),
                )
            for f in content.parameter_facts:
                web_fact(
                    web_origin,
                    f"{label('parámetro', 'parameter')} ({word(f.state)})",
                    f"{f.name}: {_reference_source(f.source, include_id=False)}",
                    _reference_ids(f.source),
                )
            for name, flags in content.cookies:
                web_fact(
                    web_origin,
                    label("cookie (nombre y atributos)", "cookie name and attributes"),
                    f"{name} ({flags})",
                    (source,) if (source := content.cookie_imports.get(name)) else (),
                )
            for page, method, value in content.js_calls:
                web_fact(
                    web_origin,
                    label("llamada JS (declarada)", "JS call (declared)"),
                    f"{_reference_source(page, include_id=False)}: {method} "
                    f"{safe_reference_path(value)}",
                    _reference_ids(page),
                )
            for page, value in content.dependencies:
                web_fact(
                    web_origin,
                    label("dependencia JS", "JS dependency"),
                    f"{_reference_source(page, include_id=False)}: {safe_reference_path(value)}",
                    _reference_ids(page),
                )
    # Show selected values only. Authentication challenges, cookies and arbitrary headers
    # may contain opaque secrets, which a name-based redactor cannot reliably locate.
    header_paths: dict[tuple, set[str]] = {}
    header_ids: dict[tuple, set[int]] = {}
    for row in view.data["headers"]:
        name = row["name"].casefold()
        origin_name, path = _origin_and_path(row["url"])
        if name == "set-cookie" and (attributes := cookie_attributes(row["value"])):
            cookie, flags = attributes
            web_fact(
                origin_name,
                label("cookie (nombre y atributos)", "cookie name and attributes"),
                f"{cookie} ({flags})",
                (row["import_id"],),
            )
        if name in {"content-type", "allow"}:
            key = (origin_name, name, row["value"])
            header_paths.setdefault(key, set()).add(path)
            header_ids.setdefault(key, set()).add(row["import_id"])
    header_rows = [
        [
            key[0] if len({k[0] for k in header_paths}) > 1 else None,
            key[1],
            key[2],
            _paths(chunk, es),
            refs(*sorted(header_ids[key])),
        ]
        for key, paths in header_paths.items()
        for chunk in _chunks(sorted(paths))
    ]

    web_facts = [
        [origin, kind, value, refs(*sorted(ids))]
        for (origin, kind, value), ids in sorted(declared.items())
    ]

    # --- highlights and review --------------------------------------------------------------
    signals = []
    for address, overview in overviews.items():
        for item in overview.highlights:
            if item.in_port_table or item.kind in COVERED_ELSEWHERE:
                continue
            title_text = labels.title(item.title, es)
            if item.kind == "auth":
                title_text = labels.title(
                    item.title.split(" asks for authentication:", 1)[0], es
                ) + label(" (autenticación HTTP)", " (HTTP auth)")
            signals.append(
                (
                    HIGHLIGHT_ORDER.index(item.kind),
                    address,
                    [
                        where(address),
                        title_text,
                        labels.context(item.why, es),
                        refs(*_reference_ids(item.source)),
                    ],
                )
            )
    findings = [
        [
            where(r["target"]),
            r["title"],
            r["category"],
            word(r["review_state"]),
            refs(*_finding_imports(r)),
        ]
        for r in sorted(
            view.findings, key=lambda row: (row["target"] or "", row["title"], row["id"])
        )
    ]

    def state_counts(counts: Counter[str]) -> list[int]:
        return [
            counts["open"],
            counts["closed"],
            counts["filtered"],
            counts["open|filtered"],
            counts.total()
            - sum(counts[state] for state in ("open", "closed", "filtered", "open|filtered")),
        ]

    inventory_counts: dict[tuple[str, str], Counter[str]] = {}
    for (address, protocol, _), fact in facts.items():
        inventory_counts.setdefault((address, protocol), Counter())[fact.state] += 1
    count_headings = label(
        "Abiertos|Cerrados|Filtrados|Abiertos o filtrados|Otros o sin determinar",
        "Open|Closed|Filtered|Open or filtered|Other or undetermined",
    ).split("|")

    # --- evidence ---------------------------------------------------------------------------
    nmap_coverage: dict[int, list[nmapinfo.HostCoverage]] = {}
    imports, omitted_originals = _import_rows(root, view.imports, nmap_coverage=nmap_coverage)
    coverage_by_import = [
        [
            where(scan.target),
            scan.protocol,
            port_ranges.spell(scan.ranges),
            port_ranges.count(scan.ranges) if scan.complete else label("Sin determinar", "Unknown"),
            port_ranges.count(port_ranges.ALL) - port_ranges.count(scan.ranges)
            if scan.ranges
            else None,
            *state_counts(scan.states),
            ", ".join(
                f"{count} {word(state)}" for state, count in sorted(scan.unassigned_states.items())
            ),
            refs(identifier),
        ]
        for identifier, scans in nmap_coverage.items()
        for scan in scans
        if scan.target in overviews
    ]
    damaged = sum(item["integrity"] == "ERROR" for item in imports)
    verified = sum(item["integrity"] == "OK" for item in imports)

    # --- coverage and operations ------------------------------------------------------------
    coverage = []
    unknowns: list[tuple[str, str]] = []
    outside: list[tuple[str, str]] = []
    incomplete = []
    completed_names: Counter[str] = Counter()
    failed = 0  # operations that ended in error
    unfinished = 0  # operations that did not complete without an error
    run_failed = False
    coverage_verdicts = []
    for address, overview in overviews.items():
        discovery = overview.run.discovery or {}
        unknown = [labels.gap(gap, es) for gap in overview.gaps.unfinished]
        if discovery.get("not_examined_ports"):
            unknown.append(
                label("Intervalos TCP sin examinar", "TCP ranges not examined")
                + f" ({discovery['not_examined_ports']})"
            )
        if discovery.get("unreliable_ports"):
            unknown.append(
                label("Resultados TCP poco fiables", "Unreliable TCP results")
                + f" ({discovery['unreliable_ports']})"
            )
        unknowns.extend((address, text) for text in unknown)
        outside.extend((address, labels.gap(gap, es)) for gap in overview.gaps.not_requested)
        verdict = overview.gaps.verdict
        coverage_verdicts.append(verdict)
        coverage.append(
            [
                where(address),
                (
                    label("Objetivo del resumen de ejecución", "Target in the run summary")
                    if recorded_run
                    else labels.scope(overview.run.scope, es)
                ),
                overview.run.profile
                or overview.stats.profile
                or ("Importaciones" if es else "Imports"),
                indicator(
                    labels.operation(overview.run.outcome, es), operation_tone(overview.run.outcome)
                )
                if overview.run.outcome
                else None,
                indicator(word(verdict), "warning")
                if verdict in {"incomplete", "limited"}
                else word(verdict),
                overview.stats.scanned,
            ]
        )
        _, exceptions = operation_summary(overview)
        for (status, _), names in exceptions.items():
            if operation_tone(status) == "danger":
                failed += len(names)
            else:
                unfinished += len(names)
        run_failed |= operation_tone(overview.run.outcome or "") == "danger"
        completed_names.update(
            row.step.partition(" ")[0]
            for row in recorded_steps(overview)
            if not row.earlier and row.status == "completed"
        )
        incomplete.extend(
            [
                where(address),
                indicator(labels.operation(status, es), operation_tone(status)),
                ", ".join(names),
                labels.reason(reason, es) or None,
            ]
            for (status, reason), names in exceptions.items()
        )
        if recorded_run and overview.not_applicable:
            incomplete.append(
                [
                    where(address),
                    label("No aplicable", "Not applicable"),
                    ", ".join(str(item) for item in overview.not_applicable),
                    None,
                ]
            )

    # --- summary ----------------------------------------------------------------------------
    open_count = sum(row.state == "open" for row in facts.values())
    confirmed = sum(
        row.state == "open" and service_tone(row) == "success" for row in facts.values()
    )
    tentative = sum(bool(row.tentative) for row in facts.values())
    limited = any(verdict != "no known gaps" for verdict in coverage_verdicts)
    conflicts = any(
        priority == HIGHLIGHT_ORDER.index("contradiction") for priority, _, _ in signals
    )
    verdicts = ", ".join(dict.fromkeys(map(word, coverage_verdicts)))

    def n(number: int, es_one: str, es_many: str, en_one: str, en_many: str) -> str:
        """A count with its noun in the right number: ``1 operación``, ``2 operaciones``."""
        return f"{number} " + (
            (es_one if number == 1 else es_many) if es else (en_one if number == 1 else en_many)
        )

    confirmed_facts = []
    if confirmed:
        ports_word = n(
            open_count,
            "puerto abierto registrado",
            "puertos abiertos registrados",
            "recorded open port",
            "recorded open ports",
        )
        confirmed_facts.append(
            label(
                f"{confirmed} de {ports_word} con protocolo confirmado por la respuesta del "
                "servidor.",
                f"{confirmed} of {ports_word} with a protocol confirmed by the server's answer.",
            )
        )
    open_facts = []
    if limited:
        open_facts.append(
            label(
                f"Cobertura {verdicts}; el detalle está en «Alcance y cobertura».",
                f"Coverage {verdicts}; see “Scope and coverage” for the detail.",
            )
        )
    if tentative:
        open_facts.append(
            n(
                tentative,
                "indicio tentativo que requiere más evidencia.",
                "indicios tentativos que requieren más evidencia.",
                "tentative indication that needs more evidence.",
                "tentative indications that need more evidence.",
            )
        )
    if unfinished:
        open_facts.append(
            n(
                unfinished,
                "operación sin completar.",
                "operaciones sin completar.",
                "operation not completed.",
                "operations not completed.",
            )
        )
    if recorded_run is None and view.freshness not in {"Up to date", "No imports"}:
        open_facts.append(
            label(
                f"Análisis de observaciones: {labels.state(view.freshness, es)}.",
                f"Findings analysis: {view.freshness}.",
            )
        )
    problems = []
    if damaged:
        problems.append(
            n(
                damaged,
                "importación con error de integridad.",
                "importaciones con error de integridad.",
                "import with an integrity error.",
                "imports with an integrity error.",
            )
        )
    if failed:
        problems.append(
            n(
                failed,
                "operación fallida.",
                "operaciones fallidas.",
                "failed operation.",
                "failed operations.",
            )
        )
    if run_failed:
        problems.append(label("La ejecución registrada falló.", "The recorded run failed."))
    summary_blocks = []
    if recorded_run:
        summary_blocks.append(
            label("**Ejecución registrada.** ", "**Recorded run.** ")
            + f"{recorded_run.number} · "
            + label("Resultado del proceso: ", "Process outcome: ")
            + _presentation_md(labels.operation(recorded_run.event.get("outcome") or "unknown", es))
        )
    open_services = [
        f"{fact.number}/{fact.protocol} {identification(fact, language)}"
        + (
            f" ({fact.product_source.split()[0]})"
            if (fact.product_source or "").startswith("Nmap ")
            else label(" (declarado)", " (declared)")
            if fact.product_source
            else ""
        )
        for fact in shown_facts.values()
        if fact.state == "open"
    ]
    if open_services:
        summary_blocks.append(
            "**"
            + n(
                open_count,
                "puerto abierto registrado",
                "puertos abiertos registrados",
                "recorded open port",
                "recorded open ports",
            )
            + ".** "
            + ", ".join(_presentation_md(item) for item in open_services[:8])
            + (f" +{len(open_services) - 8}" if len(open_services) > 8 else "")
        )
    found_paths = {
        (key[0], path)
        for key, paths in groups.items()
        if type(key[2]) is int and 200 <= key[2] < 400
        for path, _ in paths
    }
    if found_paths:
        examples = ", ".join(_presentation_md(path) for _, path in sorted(found_paths)[:5])
        summary_blocks.append(
            "**"
            + n(
                len(found_paths),
                "ruta con respuesta HTTP 2xx/3xx",
                "rutas con respuesta HTTP 2xx/3xx",
                "path with an HTTP 2xx/3xx response",
                "paths with HTTP 2xx/3xx responses",
            )
            + ".** "
            + examples
        )
    if not summary_blocks:
        summary_blocks.append(label("Sin descubrimientos registrados.", "No discoveries recorded."))
    if recorded_run:
        missing = sorted(recorded_run.references - available)
        if missing:
            problems.append(
                label(
                    "Referencias sin una importación verificable para este objetivo",
                    "References without a verifiable import for this target",
                )
                + " ("
                + ", ".join(f"#{number}" for number in missing)
                + ")."
            )
        if not available:
            open_facts.append(
                label(
                    "El resumen carece de importaciones vinculadas disponibles.",
                    "The run summary has no available linked imports.",
                )
            )
    pending_findings = sum(row["review_state"] == "unreviewed" for row in view.findings)
    ambiguous_udp = sum(
        counts["open|filtered"]
        for (_, protocol), counts in inventory_counts.items()
        if protocol == "udp"
    )
    unidentified_open = sum(
        fact.state == "open" and not (fact.confirmed or fact.reported) for fact in facts.values()
    )
    if signals or pending_findings or ambiguous_udp or unidentified_open:
        review_counts = []
        if ambiguous_udp:
            review_counts.append(
                n(
                    ambiguous_udp,
                    "puerto UDP abierto o filtrado",
                    "puertos UDP abiertos o filtrados",
                    "open or filtered UDP port",
                    "open or filtered UDP ports",
                )
            )
        if unidentified_open:
            review_counts.append(
                n(
                    unidentified_open,
                    "puerto abierto sin identificar",
                    "puertos abiertos sin identificar",
                    "unidentified open port",
                    "unidentified open ports",
                )
            )
        if signals:
            review_counts.append(
                n(
                    len(signals),
                    "observación de la evidencia",
                    "observaciones de la evidencia",
                    "observation from evidence",
                    "observations from evidence",
                )
            )
        if pending_findings:
            review_counts.append(
                n(
                    pending_findings,
                    "anotación sin revisar",
                    "anotaciones sin revisar",
                    "unreviewed finding",
                    "unreviewed findings",
                )
            )
        summary_blocks.append(
            label("**Revisión manual.** ", "**Manual review.** ") + " · ".join(review_counts)
        )
    for kind, heading, items in (
        ("success", label("Confirmado", "Confirmed"), confirmed_facts),
        ("warning", label("Incompleto o tentativo", "Incomplete or tentative"), open_facts),
        ("danger", label("Errores e incidencias", "Errors and incidents"), problems),
    ):
        if items:
            summary_blocks.append(
                _callout(kind, heading, _bullets(items))
                if obsidian
                else f"**{heading}**\n\n{_bullets(items)}"
            )

    # --- chapters, in reading order ---------------------------------------------------------
    chapters: list[tuple[str, str]] = []

    def chapter(heading: str, *blocks: tuple[str | None, str]) -> None:
        present = [(name, content) for name, content in blocks if content]
        if not present:
            return
        chapters.append(
            (
                heading,
                "\n\n".join(
                    f"### {name}\n\n{content}" if name else content for name, content in present
                ),
            )
        )

    def coverage_notes() -> str:
        """What the run left unknown and what it was not asked to examine, as one callout."""

        def items(rows: list[tuple[str, str]]) -> str:
            return _bullets(
                f"{_presentation_md(a)}: {_presentation_md(t)}"
                if multi
                else _presentation_md(t[:1].upper() + t[1:])
                for a, t in rows
            )

        parts = []
        if unknowns:
            parts.append(f"**{label('Sin determinar', 'Still unknown')}**\n{items(unknowns)}")
        if outside:
            parts.append(
                f"**{label('Fuera de lo solicitado', 'Not requested')}**\n{items(outside)}"
            )
        if not parts:
            return ""
        if not obsidian:
            return "\n\n".join(parts)
        heading = (
            label("Cobertura incompleta", "Incomplete coverage")
            if unknowns
            else label("Cobertura limitada", "Limited coverage")
        )
        return _callout("warning", heading, *parts)

    chapter(
        label("Puertos y servicios", "Ports and services"),
        (
            label("Resumen del inventario mostrado", "Displayed inventory totals"),
            _table(
                [label("Objetivo", "Target"), label("Protocolo", "Protocol"), *count_headings],
                [
                    [where(address), protocol, *state_counts(counts)]
                    for (address, protocol), counts in sorted(inventory_counts.items())
                ],
            ),
        ),
        (
            None,
            _table(
                label(
                    "Objetivo|Puerto|Protocolo|Estado|Servicio|Producto|Versión|Identificación|Procedencia|Evidencia",
                    "Target|Port|Protocol|State|Service|Product|Version|Identification|Provenance|Evidence",
                ).split("|"),
                services,
            ),
        ),
    )
    group_labels = (
        label("Tecnologías observadas", "Observed technologies"),
        label("Formularios y parámetros", "Forms and parameters"),
        label("Cookies y cabeceras", "Cookies and headers"),
        label("Recursos referenciados", "Referenced resources"),
    )
    web_sections: list[list[list[object]]] = [[], [], [], []]
    for row in web_facts:
        kind = str(row[1])
        if kind == label("tecnología", "technology"):
            section = 0
        elif kind.startswith((label("formulario", "form"), label("parámetro", "parameter"))):
            section = 1
        elif kind.startswith("cookie"):
            section = 2
        else:
            section = 3
        web_sections[section].append(row)
    fact_headers = label(
        "Origen|Tipo|Observación|Evidencia", "Origin|Type|Observation|Evidence"
    ).split("|")
    chapter(
        label("Enumeración web", "Web enumeration"),
        (
            None,
            label(
                "Un 404 o 410 se limita a ese método, origen y momento. Por sí solo deja "
                "sin determinar si el recurso existe en otras condiciones.",
                "A 404 or 410 applies to that request, origin and time. It leaves the "
                "resource's existence under other conditions undetermined.",
            )
            if 5 in web_rows
            else "",
        ),
        *(
            (
                categories[index],
                _table(
                    label(
                        "Origen|Ruta|Respuesta o referencia|Estado|Evidencia",
                        "Origin|Path|Response or reference|State|Evidence",
                    ).split("|"),
                    rows,
                ),
            )
            for index, rows in sorted(web_rows.items())
        ),
        *(
            (
                name,
                "\n\n".join(
                    filter(
                        None,
                        (
                            _table(fact_headers, rows),
                            _table(
                                label(
                                    "Origen|Cabecera|Valor|Rutas|Evidencia",
                                    "Origin|Header|Value|Paths|Evidence",
                                ).split("|"),
                                header_rows,
                            )
                            if index == 2
                            else "",
                        ),
                    )
                ),
            )
            for index, (name, rows) in enumerate(zip(group_labels, web_sections))
        ),
    )
    tls_by_port: dict[tuple, list[list[object]]] = {}
    claims_by_port: dict[tuple, list[list[object]]] = {}
    for host, port, *details in tls:
        tls_by_port.setdefault((host, port), []).append(details)
    for host, port, *details in claims:
        claims_by_port.setdefault((host, port), []).append(details)
    service_details = []
    for (address, protocol, number), fact in shown_facts.items():
        if fact.state != "open":
            continue
        endpoint = f"{number}/{protocol}"
        host = where(address)
        heading = (
            f"{endpoint} · {identification(replace(fact, product=None, version=None), language)}"
        )
        if host is not None:
            heading = f"{host} · {heading}"
        details = [
            _presentation_md(indicator(service_status(fact, language), service_tone(fact)))
            + (" · " + refs(*fact.imports).markdown() if fact.imports else ""),
        ]
        if fact.product or fact.version:
            product = " ".join(value for value in (fact.product, fact.version) if value)
            if (fact.product_source or "").startswith("Nmap "):
                product += f" · {label('según Nmap', 'Nmap reported')}"
            elif fact.product_source:
                product += f" · {label('declarado por el servidor', 'server declared')}"
            details.append(_presentation_md(product))
        for lead, values, fields in (
            (
                label(
                    "TLS (confianza del certificado sin verificar)",
                    "TLS (certificate trust not verified)",
                ),
                tls_by_port.pop((host, number), []) if protocol == "tcp" else [],
                label(
                    "Protocolo|Cifrado|Huella del certificado|Evidencia",
                    "Protocol|Cipher|Certificate fingerprint|Evidence",
                ),
            ),
            (
                label(
                    "Respuestas de consultas (sin verificar)",
                    "Service query responses (not verified)",
                ),
                responses_by_port.pop((host, endpoint), []),
                label("Consulta|Atributos|Evidencia", "Query|Attributes|Evidence"),
            ),
            (
                label("Otras declaraciones de la fuente", "Additional source claims"),
                claims_by_port.pop((host, endpoint), []),
                label(
                    "Servicio|Producto|Versión|Procedencia|Evidencia",
                    "Service|Product|Version|Provenance|Evidence",
                ),
            ),
        ):
            if values:
                details.append(f"**{lead}**\n\n" + _table(fields.split("|"), values))
        service_details.append((_presentation_md(heading), "\n\n".join(details)))
    chapter(
        label("Detalle por servicio", "Service details"),
        *service_details,
        (
            label(
                "TLS en otros puertos observados (certificado no verificado)",
                "TLS on other observed ports (certificate not verified)",
            ),
            _table(
                label(
                    "Objetivo|Puerto|Protocolo|Cifrado|Huella del certificado|Evidencia",
                    "Target|Port|Protocol|Cipher|Certificate fingerprint|Evidence",
                ).split("|"),
                [[*endpoint, *row] for endpoint, rows in tls_by_port.items() for row in rows],
            ),
        ),
        (
            label("Otras respuestas de consultas", "Other service query responses"),
            _table(
                label(
                    "Objetivo|Puerto|Consulta|Atributos|Evidencia",
                    "Target|Port|Query|Attributes|Evidence",
                ).split("|"),
                [[*endpoint, *row] for endpoint, rows in responses_by_port.items() for row in rows],
            ),
        ),
        (
            label("Inventario Windows y directorio", "Windows and directory inventory"),
            _table(
                label(
                    "Objetivo|Campo|Valor|Fuente|Evidencia", "Target|Field|Value|Source|Evidence"
                ).split("|"),
                windows_inventory,
            ),
        ),
        (
            label("Otras declaraciones de la fuente", "Additional source claims"),
            _table(
                label(
                    "Objetivo|Puerto|Servicio|Producto|Versión|Procedencia|Evidencia",
                    "Target|Port|Service|Product|Version|Provenance|Evidence",
                ).split("|"),
                [row for row in claims if tuple(row[:2]) in claims_by_port],
            ),
        ),
    )
    difference = ""
    if conflicts:
        text = label(
            "Compare las referencias de las observaciones que discrepan.",
            "Compare the references for observations that disagree.",
        )
        difference = (
            _callout(
                "warning", label("Diferencias entre fuentes", "Differences between sources"), text
            )
            if obsidian
            else text
        )
    chapter(
        label("Hallazgos importantes", "Key findings"),
        (None, difference),
        (
            None,
            _table(
                label(
                    "Objetivo|Observación|Contexto|Evidencia",
                    "Target|Observation|Context|Evidence",
                ).split("|"),
                [row for _, _, row in sorted(signals, key=lambda signal: signal[:2])],
            ),
        ),
        (
            label("Observaciones para revisión manual", "Observations for manual review"),
            _table(
                label(
                    "Objetivo|Título|Categoría|Revisión|Evidencia",
                    "Target|Title|Category|Review|Evidence",
                ).split("|"),
                findings,
            ),
        ),
    )
    chapter(
        label("Alcance y cobertura", "Scope and coverage"),
        (
            None,
            _table(
                label(
                    "Objetivo|Alcance registrado|Perfil|Ejecución|Cobertura|TCP examinados",
                    "Target|Recorded scope|Profile|Run|Coverage|TCP examined",
                ).split("|"),
                coverage,
            ),
        ),
        (
            label("Alcance por importación de Nmap", "Scope per Nmap import"),
            _table(
                label(
                    "Objetivo|Protocolo|Rangos registrados|Examinados según XML|"
                    "Fuera de esos rangos",
                    "Target|Protocol|Recorded ranges|Examined per XML|Outside those ranges",
                ).split("|")
                + count_headings
                + [
                    label("Recuentos sin transporte", "Counts with unknown transport"),
                    label("Evidencia", "Evidence"),
                ],
                coverage_by_import,
            ),
        ),
        (None, coverage_notes()),
        (
            label("Operaciones completadas", "Completed operations"),
            _table(
                [label("Operación", "Operation"), label("Registros", "Records")],
                [list(item) for item in completed_names.items()],
            ),
        ),
    )
    if recorded_run:
        methods_note = label(
            "Configuración y resultados recuperados de los resúmenes y eventos asociados.",
            "Settings and results from the associated summaries and audit events.",
        )
        chapter(
            label("Metodología registrada", "Recorded methodology"),
            (
                None,
                _callout(
                    "info",
                    label("Configuración registrada", "Recorded configuration"),
                    methods_note,
                )
                if obsidian
                else methods_note,
            ),
            *(
                (tool, _table([label("Dato", "Field"), label("Registro", "Record")], rows))
                for tool, rows in methodology.sections(
                    recorded_run, es, safe_url, view.data["resources"]
                )
            ),
        )
    operations_note = ""
    if (failed or run_failed) and obsidian:
        operations_note = _callout(
            "danger",
            label("Operaciones con errores", "Operations with errors"),
            label(
                "Consulte el estado y los motivos registrados.",
                "See the recorded states and reasons.",
            ),
        )
    chapter(
        label("Operaciones incompletas", "Incomplete operations"),
        (None, operations_note),
        (
            None,
            _table(
                label(
                    "Objetivo|Estado|Operaciones o pasos|Motivo",
                    "Target|Status|Operations / steps|Reason",
                ).split("|"),
                incomplete,
            ),
        ),
    )
    evidence_summary = label(
        f"**Integridad del alcance mostrado.** {verified}/{len(imports)} importaciones "
        "verificadas por SHA-256.",
        f"**Integrity of this scope.** {verified}/{len(imports)} imports verified by SHA-256.",
    )
    if recorded_run and recorded_run.unattributed:
        unattributed_count = len(recorded_run.unattributed)
        evidence_summary += "\n\n" + label(
            "Importaciones del objetivo sin atribución fiable a la ejecución: "
            f"{unattributed_count}.",
            f"Target imports without reliable attribution to the run: {unattributed_count}.",
        )
        if not evidence_href:
            evidence_summary += " " + ", ".join(f"#{i}" for i in recorded_run.unattributed) + "."
    if recorded_run and evidence_href and not imports:
        evidence_summary += "\n\n" + label(
            f"[Manifiesto de evidencias]({evidence_href}).",
            f"[Evidence manifest]({evidence_href}).",
        )
    chapter(
        label("Evidencias y referencias", "Evidence and references"),
        (None, evidence_summary if imports or recorded_run else ""),
        (
            None,
            _evidence_block(
                imports,
                evidence_href,
                obsidian,
                es,
                refs,
                indicator,
                word,
                damaged,
                omitted_originals,
            ),
        ),
    )
    limits = label(
        "Los datos ausentes y las operaciones no ejecutadas dejan incógnitas sobre el objetivo. "
        "Las respuestas acreditan el protocolo observado. Los productos y versiones declarados "
        "dependen de su fuente. Un indicio tentativo conserva su incertidumbre. El estado actual "
        "queda fuera del alcance de este informe descriptivo. "
        "No use ZeroScope durante el examen OSCP+. OffSec no ha aprobado el proyecto. "
        "El informe omite consultas y fragmentos de URL. Revise posibles datos sensibles antes de "
        "compartirlo. La auditoría puede carecer de salidas originales.",
        "Missing data and unexecuted operations leave the target's state open. "
        "Responses establish the observed protocol. Declared products and versions depend on "
        "their source. Tentative indications remain uncertain. Current state is outside the scope "
        "of this descriptive report. "
        "Do not use ZeroScope during the OSCP+ exam. OffSec has not approved the project. "
        "The report omits URL queries and fragments. Review for sensitive data before sharing. "
        "The audit trail may lack original output.",
    )
    sections = [
        (label("Resumen ejecutivo", "Executive summary"), "\n\n".join(summary_blocks)),
        *chapters,
        (
            label("Limitaciones", "Limitations"),
            _callout("note", label("Lectura del informe", "Reading this report"), limits)
            if obsidian
            else limits,
        ),
    ]
    body = "\n\n".join(f"## {heading}\n\n{content}" for heading, content in sections)
    return f"# {title}: {_presentation_md(scope)}\n\n{body}\n"


def _short_hash(value: object) -> str:
    text = str(value or "")
    return f"{text[:12]}…{text[-6:]}" if len(text) > 24 else text


ROW_ITEMS = 8


def _chunks(items: list[str]) -> list[list[str]]:
    """Rows of at most ROW_ITEMS values: a long group becomes several rows, none is dropped."""
    return [items[i : i + ROW_ITEMS] for i in range(0, len(items), ROW_ITEMS)] or [[]]


def _paths(paths: list[str], es: bool) -> str:
    """The paths of one row, with how many there are when it is more than one."""
    shown = ", ".join(paths)
    if len(paths) > 1:
        return f"{len(paths)} {'rutas' if es else 'paths'}: {shown}"
    return shown


def _windows_rows(address, found, es, refs, where) -> list[list[object]]:
    def label(spanish: str, english: str) -> str:
        return spanish if es else english

    rows: list[list[object]] = []
    if found.controller_status != "unknown":
        rows.append(
            [
                where(address),
                label("controlador", "controller"),
                labels.state(found.controller_status, es),
                found.statement,
                refs(),
            ]
        )
    rows.extend(
        [
            where(address),
            label("límite de la evidencia", "evidence limit"),
            note,
            "Nmap",
            refs(*_reference_ids(note)),
        ]
        for note in found.evidence_limits
    )
    if not found.realms:
        rows.append(
            [
                where(address),
                "realm",
                labels.state("unknown", es),
                label("sin realm LDAP registrado", "no LDAP realm recorded"),
                refs(),
            ]
        )
    declared = label(" (declarado)", " (declared)")
    for field, recorded in (
        (label("dominio", "domain"), found.domains),
        (label("bosque", "forest"), found.forests),
        ("realm", found.realms),
        (label("equipo", "computer"), found.computers),
        (
            label("dominio NetBIOS o grupo de trabajo", "NetBIOS domain or workgroup"),
            found.netbios_domains,
        ),
        (label("contexto de nomenclatura", "naming context"), found.naming_contexts),
        (label("negociación SMB", "SMB negotiation"), found.smb_facts),
    ):
        rows.extend(
            [
                where(address),
                field + declared,
                fact.value,
                fact.source,
                refs(*_reference_ids(fact.source)),
            ]
            for fact in recorded
        )
    rows.extend(
        [
            where(address),
            label("diferencia", "difference"),
            conflict,
            label("evidencia registrada", "recorded evidence"),
            refs(*_reference_ids(conflict)),
        ]
        for conflict in found.conflicts
    )
    rows.extend(
        [
            where(address),
            label("DNS SRV (tentativo)", "DNS SRV (tentative)"),
            item.hostname,
            describe_ad_service(item),
            refs(*_reference_ids(item.source)),
        ]
        for item in found.ad_services
    )
    return rows


def _evidence_block(
    imports, href, obsidian, es, refs, indicator, word, damaged, omitted, *, manifest=False
) -> str:
    """Link to the manifest or embed local anchors for a standalone document."""

    def label(spanish: str, english: str) -> str:
        return spanish if es else english

    if not imports:
        return ""
    commands = label(
        "Consulte la procedencia con `zeroscope import-info ID` y los argumentos registrados "
        "con `zeroscope audit`. Recupere un original conservado con "
        "`zeroscope evidence ID --output ARCHIVO`.",
        "Inspect provenance with `zeroscope import-info ID` and recorded arguments with "
        "`zeroscope audit`. Restore a retained original with "
        "`zeroscope evidence ID --output FILE`.",
    )
    tone = {"OK": "success", "ERROR": "danger"}
    parts = []
    if href is None:
        parts.append(
            _table(
                label(
                    "Importación|Tipo|UTC|SHA-256|Integridad",
                    "Import|Type|UTC|SHA-256|Integrity",
                ).split("|"),
                [
                    [
                        EvidenceRef((item["id"],), anchor=True),
                        item["kind"],
                        item["time"] if manifest else None,
                        item["sha256"] if manifest else None,
                        indicator(word(item["integrity"]), tone.get(item["integrity"], "neutral")),
                    ]
                    for item in imports
                ],
            )
        )
        parts.append(commands)
    else:
        grouped: dict[tuple[str, str], list[int]] = {}
        for item in imports:
            grouped.setdefault((item["kind"], item["integrity"]), []).append(item["id"])
        parts.append(
            _table(
                label("Tipo|Importaciones|Integridad", "Type|Imports|Integrity").split("|"),
                [
                    [
                        kind,
                        EvidenceRef(ids, available=frozenset(ids), href=href),
                        indicator(word(integrity), tone.get(integrity, "neutral")),
                    ]
                    for (kind, integrity), ids in grouped.items()
                ],
            )
        )
        pointer = label(
            f"Los hashes SHA-256 completos, las fechas y cada referencia están en el "
            f"[manifiesto de evidencias]({href}).",
            f"The full SHA-256 hashes, dates and every reference are in the "
            f"[evidence manifest]({href}).",
        )
        parts.append(
            _callout("info", label("Referencias", "References"), pointer, commands)
            if obsidian
            else f"{pointer}\n\n{commands}"
        )
    if damaged and obsidian:
        parts.append(
            _callout(
                "danger",
                label("Error de integridad", "Integrity error"),
                label(
                    f"Importaciones con error: **{damaged}**. "
                    "Revise sus referencias en el manifiesto.",
                    f"Imports with an error: **{damaged}**. "
                    "Review their references in the manifest.",
                ),
            )
        )
    if omitted:
        note = label(
            "El original indicado como omitido no se almacenó aquí. Su hash SHA-256 "
            "no puede verificarse desde este workspace.",
            "The original marked omitted was not stored here. Its SHA-256 hash is not "
            "verifiable from this workspace.",
        )
        parts.append(
            _callout("warning", label("Original omitido", "Original omitted"), note)
            if obsidian
            else note
        )
    return "\n\n".join(part for part in parts if part)


def _managed_bounds(text: str, path: Path) -> tuple[int, int]:
    if text.count(BEGIN) != 1 or text.count(END) != 1 or text.index(BEGIN) > text.index(END):
        raise ImportDataError(f"Refusing to overwrite an unmanaged file: {path}")
    return text.index(BEGIN), text.index(END) + len(END)


def _file_stamp(info: os.stat_result) -> tuple[int, ...]:
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def write_managed(
    path: Path, content: str, *, create_only: bool = False, run_group: str | None = None
) -> None:
    """Atomically publish a private note, retaining text outside its managed block."""
    owner = f"<!-- zeroscope:run-group {run_group} -->\n" if run_group else ""
    block = f"{BEGIN}\n{owner}{content.rstrip()}\n{END}"
    staging = path.parent / f".zeroscope-{uuid.uuid4().hex}.tmp"
    try:
        reject_symlinks(path)
        private_directory(path.parent)
        stamp = None
        text = block + "\n"
        try:
            path_stamp = _file_stamp(path.lstat())
            existing_file = open_existing(path)
        except FileNotFoundError:
            existing_file = None
        if existing_file is not None:
            with existing_file as stream:
                descriptor_stamp = _file_stamp(os.fstat(stream.fileno()))
                existing = stream.read().decode("utf-8")
                if _file_stamp(os.fstat(stream.fileno())) != descriptor_stamp:
                    raise OSError("The note changed while exporting; retry after saving its edits.")
            reject_symlinks(path)
            if _file_stamp(path.lstat()) != path_stamp:
                raise OSError("The note changed while exporting; retry after saving its edits.")
            # Windows may report different inode or timestamp values for fstat and lstat.
            # Compare each kind of metadata only with another reading of the same kind.
            stamp = path_stamp
            if create_only:
                if existing == text:
                    return
                raise FileExistsError(path)
            start, end = _managed_bounds(existing, path)
            if owner and not existing.startswith(f"{BEGIN}\n{owner}", start):
                raise ImportDataError(
                    f"Report path already belongs to a different document: {path}"
                )
            text = existing[:start] + block + existing[end:]
            if text == existing:
                return

        staged = open_private(staging)
        try:
            with staged as stream:
                stream.write(text.encode("utf-8"))
                stream.flush()
                os.fsync(stream.fileno())
            reject_symlinks(path)
            if stamp is None:
                # Windows rename and POSIX hard linking both fail if the destination appeared.
                if os.name == "nt":
                    staging.rename(path)
                else:
                    os.link(staging, path)
            else:
                if _file_stamp(path.lstat()) != stamp:
                    raise OSError("The note changed while exporting; retry after saving its edits.")
                os.replace(staging, path)
        finally:
            staging.unlink(missing_ok=True)
    except FileExistsError as exc:
        if create_only:
            raise
        raise ImportDataError(f"Cannot write report: {exc}") from exc
    except (OSError, UnicodeError) as exc:
        raise ImportDataError(f"Cannot write report: {exc}") from exc


def write_snapshot(path: Path, content: str) -> Path:
    """Keep earlier reports and reuse an identical snapshot."""
    for version in count(1):
        destination = path if version == 1 else path.with_stem(f"{path.stem}-{version}")
        try:
            write_managed(destination, content, create_only=True)
        except FileExistsError:
            continue
        return destination


def _open_vault(vault: Path) -> Path:
    try:
        reject_symlinks(vault.expanduser().absolute())
    except OSError as exc:
        raise ImportDataError(f"Unsafe vault: {exc}") from exc
    vault = vault.expanduser().resolve(strict=True)
    if not vault.is_dir():
        raise ImportDataError("Vault must be an existing directory.")
    return vault


def run_manifest(root: Path, run: RecordedRun, language: str) -> str:
    """Keep identifiers, timestamps and complete evidence hashes separate from discoveries."""
    es = language == "es"
    view = run.view(root)
    imports, omitted = _import_rows(root, view.imports)
    damaged = sum(item["integrity"] == "ERROR" for item in imports)
    title = "Manifiesto de evidencias" if es else "Evidence manifest"
    parts = [
        f"# {title} · {_presentation_md(run.target)} ({run.number})",
        f"[{('Informe' if es else 'Report')}]({run.filename})",
        f"**UUID** · `{run.group}`",
    ]
    attempt_rows = [
        [row["event_id"], row.get("started_at"), row.get("outcome")] for row in run.attempts
    ]
    parts.append(_table(["UUID", "UTC", "Resultado" if es else "Outcome"], attempt_rows))
    parts.append(
        _evidence_block(
            imports,
            None,
            False,
            es,
            EvidenceRef,
            lambda value, _tone: value,
            lambda value: labels.state(value, es),
            damaged,
            omitted,
            manifest=True,
        )
    )
    wordlists = {
        (str(item.get("path") or ""), str(item.get("sha256") or ""))
        for event in run.tool_events
        if isinstance(item := event.get("wordlist"), dict)
    }
    if wordlists:
        parts.append(_table(["Wordlist", "SHA-256"], [list(item) for item in sorted(wordlists)]))
    certificates = [
        [
            row["port"],
            row["certificate_sha256"],
            EvidenceRef((row["import_id"],), available=run.references),
        ]
        for row in view.data["tls"]
    ]
    if certificates:
        parts.append(_table(["TLS", "SHA-256", "Evidencia" if es else "Evidence"], certificates))
    missing = run.references - {row["id"] for row in imports}
    if missing:
        label = "Referencias sin una importación verificable" if es else "Unresolved import links"
        parts.append(f"{label} · " + ", ".join(f"#{identifier}" for identifier in sorted(missing)))
    if run.unattributed:
        title = "Importaciones sin atribución fiable" if es else "Unattributed imports"
        parts.append(f"{title} · " + ", ".join(f"#{identifier}" for identifier in run.unattributed))
    return "\n\n".join(filter(None, parts)) + "\n"


def export_obsidian_run(
    root: Path, vault: Path, run: RecordedRun, content: str, manifest: str
) -> Path:
    """Publish a run note and its companion manifest in the vault."""
    vault = _open_vault(vault)
    workspaces = vault / "ZeroScope" / "Workspaces"
    with exclusive(workspaces):
        known = read_view(root).known_targets or {run.target}
        base = claim(workspaces, workspace_identity(root), primary_target(known))
        destination = base / "Runs" / run.filename
        write_managed(destination.with_name(run.manifest_name), manifest, run_group=run.group)
        write_managed(destination, content, run_group=run.group)
        return destination


def export_obsidian(
    root: Path,
    vault: Path,
    target: str | None,
    language: str,
    *,
    migrate_legacy: bool = False,
) -> Path:
    """Write the notes of one workspace into its own folder of the vault.

    The folder is named after the workspace's only target (``192.0.2.10``, ``192.0.2.10 (2)`` for
    another distinct workspace with the same name) or ``multi-target`` when it has several.
    Exporting the same workspace again updates its own folder. A folder created by an older
    version, named after the internal identifier, keeps being used unless ``migrate_legacy``
    renames it, which can be undone by renaming it back.
    """
    vault = _open_vault(vault)
    view = read_view(root)
    if target is not None and read_view(root, target).target not in view.known_targets:
        raise ImportDataError("Target not found in workspace.")
    es = language == "es"

    def label(spanish: str, english: str) -> str:
        return spanish if es else english

    def filename(value: str) -> str:
        return hashlib.sha256(value.encode("utf-8")).hexdigest() + ".md"

    identity = workspace_identity(root)
    targets = sorted(view.known_targets)
    findings = sorted(view.findings, key=lambda row: row["id"])
    available = {row["id"] for row in view.imports}
    manifest_link = "Evidence/manifest.md"
    # Paths are relative to the workspace folder, which is only chosen once everything renders.
    documents: dict[Path, str] = {}
    overview = report(root, language=language, obsidian=True, evidence_href=manifest_link)
    if len(targets) > 1:
        overview += f"\n## {label('Objetivos', 'Targets')}\n\n" + "".join(
            f"- [{_presentation_md(item)}](Targets/{filename(item)})\n" for item in targets
        )
    overview += f"\n[{label('Evidencias', 'Evidence')}]({manifest_link})\n"
    documents[Path("Overview.md")] = overview
    for item in targets:
        scoped = read_view(root, item)
        links = "".join(
            f"- [{_presentation_md(row['title'])}](../Findings/{filename(row['id'])})\n"
            for row in sorted(scoped.findings, key=lambda row: row["id"])
        )
        navigation = (
            f"[{label('Resumen', 'Overview')}](../Overview.md) · "
            f"[{label('Evidencias', 'Evidence')}](../{manifest_link})\n"
        )
        if len(targets) == 1:
            # The overview already describes the only target; this note would repeat it.
            text = (
                f"# {_presentation_md(item)}\n\n"
                + label(
                    "Todo el contenido de este objetivo está en el resumen del workspace.",
                    "Everything recorded for this target is in the workspace overview.",
                )
                + "\n\n"
                + navigation
            )
        else:
            text = (
                report(root, item, language, obsidian=True, evidence_href=f"../{manifest_link}")
                + f"\n{navigation}"
            )
        documents[Path("Targets") / filename(item)] = text + (
            f"\n## {label('Observaciones', 'Observations')}\n\n{links}" if links else ""
        )
    for row in findings:
        try:
            refs = json.loads(row["sources_json"])
            ids = sorted({int(ref[0]) for ref in refs})
        except (ValueError, TypeError, IndexError, json.JSONDecodeError) as exc:
            raise ImportDataError("Invalid finding sources.") from exc
        text = f"# {_presentation_md(row['title'])}\n\nID: {_presentation_md(row['id'])}\n\n"
        kind = label("Importación", "Import")
        text += (
            f"{_presentation_md(row['description'])}\n\n"
            f"[{label('Evidencias', 'Evidence')}](../{manifest_link})"
        )
        if ids:
            text += (
                "\n\n"
                + ", ".join(
                    f"[{kind} #{number}](../{manifest_link}#evidence-{number})"
                    if number in available
                    else f"{kind} #{number}"
                    for number in ids
                )
                + "\n"
            )
        if row["target"] and row["target"].casefold() in view.known_targets:
            owner = filename(row["target"].casefold())
            text += f"\n[{label('Objetivo', 'Target')}](../Targets/{owner})\n"
        documents[Path("Findings") / filename(row["id"])] = text
    imports, omitted = _import_rows(root, view.imports)
    tone = {"OK": "🟢", "ERROR": "🔴"}
    evidence = (
        f"# {label('Evidencias', 'Evidence')}\n\n"
        f"[{label('Resumen', 'Overview')}](../Overview.md)\n\n"
        f"{label('Identificador interno del workspace', 'Internal workspace identifier')}: "
        f"`{identity}`\n\n"
    )
    if imports:
        evidence += _table(
            label(
                "Importación|Tipo|UTC|SHA-256|Integridad", "Import|Type|UTC|SHA-256|Integrity"
            ).split("|"),
            [
                [
                    EvidenceRef((item["id"],), anchor=True),
                    item["kind"],
                    item["time"],
                    item["sha256"],
                    f"{tone.get(item['integrity'], '⚪')} {labels.state(item['integrity'], es)}",
                ]
                for item in imports
            ],
        )
        certificates = _table(
            label(
                "Objetivo|Puerto|SHA-256 del certificado|Evidencia",
                "Target|Port|Certificate SHA-256|Evidence",
            ).split("|"),
            [
                [
                    row["target"] if len(targets) > 1 else None,
                    row["port"],
                    row["certificate_sha256"],
                    EvidenceRef((row["import_id"],), available=frozenset(available)),
                ]
                for row in view.data["tls"]
            ],
        )
        if certificates:
            evidence += f"\n\n## {label('Certificados TLS', 'TLS certificates')}\n\n{certificates}"
        evidence += "\n\n" + label(
            "Consulte la procedencia con `zeroscope import-info ID` y recupere un original "
            "conservado con `zeroscope evidence ID --output ARCHIVO`.",
            "Inspect provenance with `zeroscope import-info ID` and restore a retained original "
            "with `zeroscope evidence ID --output FILE`.",
        )
        if omitted:
            evidence += "\n\n" + label(
                "Un original omitido no se almacenó en este workspace; su SHA-256 no puede "
                "verificarse desde aquí.",
                "An omitted original was not stored in this workspace; its SHA-256 cannot be "
                "verified from here.",
            )
    if findings:
        evidence += f"\n\n## {label('Observaciones', 'Observations')}\n\n" + "".join(
            f"- [{_presentation_md(row['title'])}](../Findings/{filename(row['id'])})\n"
            for row in findings
        )
    if targets:
        evidence += f"\n\n## {label('Objetivos', 'Targets')}\n\n" + "".join(
            f"- [{_presentation_md(item)}](../Targets/{filename(item)})\n" for item in targets
        )
    evidence += "\n\n" + label(
        "Las evidencias originales permanecen en la base de datos del workspace.",
        "Original evidence remains in the workspace database.",
    )
    documents[Path("Evidence") / "manifest.md"] = evidence + "\n"
    workspaces = vault / "ZeroScope" / "Workspaces"
    # One export at a time per vault: choosing the folder, checking it and writing are one step.
    with exclusive(workspaces):
        label = primary_target(view.known_targets)
        base = claim(workspaces, identity, label, migrate_legacy=migrate_legacy)
        placed = {base / relative: content for relative, content in documents.items()}
        # Preflight all destinations before touching any existing note.
        for path in placed:
            try:
                reject_symlinks(path)
            except OSError as exc:
                raise ImportDataError(f"Unsafe export path: {exc}") from exc
            if not path.resolve().is_relative_to(vault) or path.is_symlink():
                raise ImportDataError("Export path leaves the vault or is a symbolic link.")
            if path.exists():
                existing = path.read_text(encoding="utf-8")
                _managed_bounds(existing, path)
        for path, content in placed.items():
            write_managed(path, content)
    return base / (
        Path("Targets") / filename(read_view(root, target).target)
        if target
        else Path("Overview.md")
    )
