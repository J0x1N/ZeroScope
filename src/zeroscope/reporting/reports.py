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
from zeroscope.overview.webtech import describe as describe_technology
from zeroscope.overview.windows import describe_ad_service
from zeroscope.reporting import labels, methodology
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


def _reference_source(value: str) -> str:
    path, separator, reference = value.rpartition(" #")
    if separator and reference.isdecimal():
        return f"{safe_reference_path(path)} #{reference}"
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
WEB_ORDER = ("verified", "inaccessible", "ambiguous", "pending", "skipped", "absent")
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


def _import_rows(root: Path, imports: list[dict]) -> tuple[list[dict], bool]:
    """Stored imports with the result of checking each original against its SHA-256."""
    rows = []
    omitted = False
    for item in imports:
        try:
            _, evidence = evidence_state(root, item["id"])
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

    With ``evidence_href`` the report does not repeat the SHA-256 table: references link to that
    manifest note instead. Without it the document is self-contained.
    """
    if language not in ("es", "en"):
        raise ImportDataError("Language must be es or en.")
    if recorded_run is not None and (target is not None or evidence_href is not None):
        raise ImportDataError("A recorded run has its own target and evidence manifest.")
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
    products = []
    for key, fact in shown_facts.items():
        address, protocol, number = key
        port = f"{number}/{protocol}"
        source = SOURCES.get(fact.source, (fact.source, fact.source))[0 if es else 1]
        if fact.source in IMPORTED_SOURCES and key in latest_row:
            source = service_provenance(latest_row[key], language)
        services.append(
            [
                where(address),
                port,
                label("abierto (anterior)", "open (earlier)")
                if fact.earlier or fact.stale_by
                else word(fact.state),
                identification(replace(fact, product=None, version=None), language),
                indicator(service_status(fact, language), service_tone(fact)),
                source,
                refs(*fact.imports),
            ]
        )
        if fact.product or fact.version:
            declared = (
                f"{label('producto/versión declarados', 'product/version declared')}: "
                f"{fact.product_source}"
                if fact.product_source
                else source
            )
            products.append(
                [
                    where(address),
                    port,
                    fact.product,
                    fact.version,
                    declared,
                    refs(*(tuple(_reference_ids(fact.product_source or "")) or fact.imports)),
                ]
            )
    # Keep raw source claims where they differ from the consolidated observation. Routine
    # closed/filtered records and repeated rows remain available in the original import.
    claims = []
    seen = set()
    for row in view.data["ports"]:
        key = (row["target"], row["protocol"], row["number"])
        fact = facts.get(key)
        if not fact or (fact.state != "open" and not row["product"] and not row["version"]):
            continue
        if not (
            (row["product"] or row["version"])
            and (row["product"], row["version"]) != (fact.product, fact.version)
        ):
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
            _short_hash(r["certificate_sha256"]) if evidence_href else r["certificate_sha256"],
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
        key = (r["target"], r["port"], r["probe"], r["import_id"])
        answered.setdefault(key, []).append(f"{r['name']}: {r['value']}")
    responses = [
        [where(key[0]), key[1], key[2], "; ".join(values), refs(key[3])]
        for key, values in answered.items()
    ]

    # --- web enumeration --------------------------------------------------------------------
    resource_states = {
        (origin.origin, item.path): item.state
        for overview in overviews.values()
        for origin in overview.web
        for item in origin.map.resources
    }
    # A group is a set of records with the same visible outcome *and* the same sources. Paths are
    # kept once per record (a repeated display path is counted, never dropped), so two distinct
    # records are never presented as one.
    groups: dict[tuple, list[str]] = {}
    for row in view.data["resources"]:
        origin_name, path = _origin_and_path(row["url"])
        found = authority(row["url"])
        state = None
        if found:
            parts = urlsplit(row["url"])
            state = resource_states.get(
                (found[0], (parts.path or "/") + (f"?{parts.query}" if parts.query else ""))
            )
        key = (
            origin_name,
            row.get("request_method"),
            row["status"],
            row["size"],
            safe_reference_path(row["redirect"]) if row["redirect"] else None,
            state,
            (row["import_id"],) if type(row["import_id"]) is int else (),
        )
        groups.setdefault(key, []).append(path)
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
                key = (
                    safe_url(origin.origin),
                    None,
                    None,
                    None,
                    item.reason or None,
                    item.state,
                    tuple(sorted(ids)),
                )
                groups.setdefault(key, []).append(safe_reference_path(item.path))
    if recorded_run:
        for event in recorded_run.tool_events:
            if (
                event.get("tool") != "curl"
                or not event.get("url")
                or event.get("status") not in ("failed", "timeout", "interrupted")
            ):
                continue
            origin_name, path = _origin_and_path(event["url"])
            key = (origin_name, methodology.web_method(event), None, None, None, "no response", ())
            groups.setdefault(key, []).append(path)
    origins = {key[0] for key in groups}

    def outcome(key: tuple) -> str:
        _, method, status, size, redirect, state, _ids = key
        if state == "no response":
            details = label(
                "Consulta registrada sin respuesta válida guardada",
                "Recorded query with no usable response stored",
            )
            return f"{method} · {details}" if method else details
        if state in {"pending", "skipped"}:
            text = (
                label("Referenciado, sin consultar", "Referenced, not requested")
                if state == "pending"
                else label("Omitido a propósito", "Left alone on purpose")
            )
            return text + (f" ({labels.reason(redirect, es)})" if redirect else "")
        text = (f"{method} " if method else "") + (
            f"HTTP {status}" if status else label("sin código", "no code")
        )
        if size not in (None, ""):
            text += f" · {size} bytes"
        return text + (f" → {redirect}" if redirect else "")

    web_rows = [
        [
            key[0] if recorded_run or len(origins) > 1 else None,
            outcome(key),
            _paths(chunk, es),
            (
                indicator(word(key[5]), "danger")
                if key[5] == "no response"
                else word(key[5])
                if key[5]
                else None
            ),
            refs(*key[6]),
        ]
        for key, paths in sorted(
            groups.items(),
            key=lambda item: (
                item[0][0],
                WEB_ORDER.index(item[0][5]) if item[0][5] in WEB_ORDER else len(WEB_ORDER),
                item[1][0],
                item[0][6],
            ),
        )
        for chunk in _chunks(_counted(paths))
    ]
    declared: dict[tuple[str, str, tuple[int, ...]], list[str]] = {}

    def web_fact(origin: str, kind: str, value: str, ids: Iterable[int] = ()) -> None:
        # Facts that come from different imports stay in different rows.
        key = (origin, kind, tuple(sorted({n for n in ids if type(n) is int})))
        if value not in declared.setdefault(key, []):
            declared[key].append(value)

    windows_inventory: list[list[object]] = []
    for address, overview in overviews.items():
        found = overview.windows
        if found:
            windows_inventory.extend(_windows_rows(address, found, es, refs, where))
        for origin in overview.web:
            content = origin.content
            web_origin = safe_url(origin.origin)
            fact = facts.get((address, "tcp", origin.port))
            server_in_service = bool(fact and (fact.product_source or "").startswith("HTTP Server"))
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
                if f.name != "Server" or not server_in_service:
                    web_fact(
                        web_origin,
                        label("tecnología", "technology"),
                        describe_technology(f),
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
                    f"{f.name}: {_reference_source(f.source)}",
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
                    f"{_reference_source(page)}: {method} {safe_reference_path(value)}",
                    _reference_ids(page),
                )
            for page, value in content.dependencies:
                web_fact(
                    web_origin,
                    label("dependencia JS", "JS dependency"),
                    f"{_reference_source(page)}: {safe_reference_path(value)}",
                    _reference_ids(page),
                )
    web_facts = [
        [
            origin if len({k[0] for k in declared}) > 1 else None,
            kind,
            ", ".join(chunk),
            refs(*ids),
        ]
        for (origin, kind, ids), values in declared.items()
        for chunk in _chunks(values)
    ]
    # Show selected values only. Authentication challenges, cookies and arbitrary headers
    # may contain opaque secrets, which a name-based redactor cannot reliably locate.
    header_paths: dict[tuple, list[str]] = {}
    for row in view.data["headers"]:
        name = row["name"].casefold()
        if name in {"content-type", "allow"}:
            origin_name, path = _origin_and_path(row["url"])
            key = (origin_name, name, row["value"], row["import_id"])
            header_paths.setdefault(key, []).append(path)
    header_rows = [
        [
            key[0] if len({k[0] for k in header_paths}) > 1 else None,
            key[1],
            key[2],
            _paths(chunk, es),
            refs(key[3]),
        ]
        for key, paths in header_paths.items()
        for chunk in _chunks(_counted(paths))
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
            r["id"],
            refs(*_finding_imports(r)),
        ]
        for r in sorted(
            view.findings, key=lambda row: (row["target"] or "", row["title"], row["id"])
        )
    ]

    # --- evidence ---------------------------------------------------------------------------
    imports, omitted_originals = _import_rows(root, view.imports)
    damaged = sum(item["integrity"] == "ERROR" for item in imports)
    verified = sum(item["integrity"] == "OK" for item in imports)

    # --- coverage and operations ------------------------------------------------------------
    coverage = []
    unknowns: list[tuple[str, str]] = []
    outside: list[tuple[str, str]] = []
    incomplete = []
    completed_total = 0
    completed_names: Counter[str] = Counter()
    failed = 0  # operations that ended in error
    unfinished = 0  # operations that did not complete without an error
    run_failed = False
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
        counts, exceptions = operation_summary(overview)
        completed_total += counts.get("completed", 0)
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
    confirmed = sum(service_tone(row) == "success" for row in facts.values())
    tentative = sum(bool(row.tentative) for row in facts.values())
    limited = any(overview.gaps.verdict != "no known gaps" for overview in overviews.values())
    conflicts = any(
        priority == HIGHLIGHT_ORDER.index("contradiction") for priority, _, _ in signals
    )
    verdicts = ", ".join(dict.fromkeys(word(item.gaps.verdict) for item in overviews.values()))
    introduction = label(
        "Análisis descriptivo de registros históricos para un laboratorio autorizado. "
        "No use ZeroScope durante el examen OSCP+. OffSec no ha aprobado el proyecto.",
        "Descriptive analysis of historical records from an authorized lab. "
        "Do not use ZeroScope during the OSCP+ exam. OffSec has not approved the project.",
    )
    scope_line = label(
        "**Alcance registrado.** 1 objetivo."
        if len(addresses) == 1
        else f"**Alcance registrado.** {len(addresses)} objetivos.",
        "**Recorded scope.** 1 target."
        if len(addresses) == 1
        else f"**Recorded scope.** {len(addresses)} targets.",
    )

    def n(number: int, es_one: str, es_many: str, en_one: str, en_many: str) -> str:
        """A count with its noun in the right number: ``1 operación``, ``2 operaciones``."""
        return f"{number} " + (
            (es_one if number == 1 else es_many) if es else (en_one if number == 1 else en_many)
        )

    confirmed_facts = []
    if confirmed:
        ports_word = n(open_count, "puerto abierto", "puertos abiertos", "open port", "open ports")
        confirmed_facts.append(
            label(
                f"{confirmed} de {ports_word} con protocolo confirmado por la respuesta del "
                "servidor.",
                f"{confirmed} of {ports_word} with a protocol confirmed by the server's answer.",
            )
        )
    if verified:
        word_imports = n(len(imports), "importación", "importaciones", "import", "imports")
        confirmed_facts.append(
            label(
                f"{verified}/{word_imports} verificadas por SHA-256."
                if len(imports) != 1
                else f"{verified}/{word_imports} verificada por SHA-256.",
                f"{verified}/{word_imports} verified by SHA-256.",
            )
        )
    if completed_total:
        names = ", ".join(f"{name} ({count})" for name, count in completed_names.items())
        suffix = f": {names}." if names else "."
        confirmed_facts.append(
            n(
                completed_total,
                "operación completada",
                "operaciones completadas",
                "operation completed",
                "operations completed",
            )
            + suffix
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
    summary_blocks = [
        (_callout("info", label("Contexto", "Context"), introduction, scope_line))
        if obsidian
        else "\n\n".join((introduction, scope_line)),
    ]
    if recorded_run:
        summary_blocks.append(
            label("**Ejecución registrada.** ", "**Recorded run.** ")
            + f"{_presentation_md(recorded_run.target)} · {recorded_run.number} · "
            + _presentation_md(labels.operation(recorded_run.event.get("outcome") or "unknown", es))
        )
        summary_blocks.append(
            label("**UUID de los intentos guardados.** ", "**Saved attempt UUIDs.** ")
            + ", ".join(f"`{identifier}`" for identifier in recorded_run.attempt_ids)
        )
        found_paths = {
            (key[0], path)
            for key, paths in groups.items()
            if key[5] == "verified"
            for path in paths
        }
        open_services = [
            f"{fact.number}/{fact.protocol} {fact.service}"
            if fact.service and (fact.confirmed or fact.reported)
            else f"{fact.number}/{fact.protocol}"
            for fact in shown_facts.values()
            if fact.state == "open"
        ]
        if open_services:
            summary_blocks.append(
                label("**Puertos abiertos registrados.** ", "**Recorded open ports.** ")
                + ", ".join(_presentation_md(item) for item in open_services[:8])
                + (f" +{len(open_services) - 8}" if len(open_services) > 8 else "")
            )
        if found_paths or signals:
            summary_blocks.append(
                label(
                    f"**Resumen de observaciones.** {len(found_paths)} rutas con respuesta "
                    f"verificada. {len(signals)} indicios o diferencias para revisión.",
                    f"**Observation summary.** {len(found_paths)} paths with verified responses. "
                    f"{len(signals)} indications or differences for review.",
                )
            )
        if started := recorded_run.event.get("started_at"):
            summary_blocks.append(
                label("**Inicio registrado.** ", "**Recorded start.** ") + _presentation_md(started)
            )
        summary_blocks.append(
            label(
                "Se incluyen las importaciones referenciadas por este resumen. Una referencia "
                "puede corresponder a evidencia reutilizada. Pueden faltar importaciones sin "
                "vínculo explícito. El historial y los hallazgos "
                "acumulados se consultan en el informe general.",
                "This report includes imports referenced by this summary. A reference can "
                "point to reused evidence. Imports without explicit links may be absent. "
                "Workspace history and accumulated findings "
                "are available in the general report.",
            )
        )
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
        (None, coverage_notes()),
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
    tentative_ports = [
        f"{number}/{protocol}"
        for (_, protocol, number), fact in shown_facts.items()
        if fact.tentative
    ]
    tentative_note = ""
    if tentative_ports:
        text = label(
            "Los indicios tentativos requieren más evidencia: ",
            "Tentative indications need more evidence: ",
        ) + ", ".join(tentative_ports)
        tentative_note = (
            _callout("warning", label("Indicios tentativos", "Tentative indications"), text)
            if obsidian
            else text
        )
    chapter(
        label("Puertos y servicios", "Ports and services"),
        (
            None,
            _table(
                label(
                    "Objetivo|Puerto|Estado|Servicio|Identificación|Fuente|Evidencia",
                    "Target|Port|State|Service|Identification|Source|Evidence",
                ).split("|"),
                services,
            ),
        ),
        (None, tentative_note),
        (
            label("TLS (certificado no verificado)", "TLS (certificate trust not verified)"),
            _table(
                label(
                    "Objetivo|Puerto|Protocolo|Cifrado|SHA-256 del certificado|Evidencia",
                    "Target|Port|Protocol|Cipher|Certificate SHA-256|Evidence",
                ).split("|"),
                tls,
            ),
        ),
        (
            label(
                "Respuestas de consultas (sin verificar)", "Service query responses (not verified)"
            ),
            _table(
                label(
                    "Objetivo|Puerto|Consulta|Atributos|Evidencia",
                    "Target|Port|Query|Attributes|Evidence",
                ).split("|"),
                responses,
            ),
        ),
    )
    chapter(
        label("Productos y versiones", "Products and versions"),
        (
            None,
            _table(
                label(
                    "Objetivo|Puerto|Producto|Versión|Procedencia|Evidencia",
                    "Target|Port|Product|Version|Provenance|Evidence",
                ).split("|"),
                products,
            ),
        ),
        (
            label("Otras declaraciones de la fuente", "Additional source claims"),
            _table(
                label(
                    "Objetivo|Puerto|Servicio|Producto|Versión|Procedencia|Evidencia",
                    "Target|Port|Service|Product|Version|Provenance|Evidence",
                ).split("|"),
                claims,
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
            label("Observaciones para revisión", "Observations for review"),
            _table(
                label(
                    "Objetivo|Título|Categoría|Revisión|ID|Evidencia",
                    "Target|Title|Category|Review|ID|Evidence",
                ).split("|"),
                findings,
            ),
        ),
        (
            label("Inventario Windows y directorio", "Windows and directory inventory"),
            _table(
                label(
                    "Objetivo|Campo|Valor|Fuente|Evidencia",
                    "Target|Field|Value|Source|Evidence",
                ).split("|"),
                windows_inventory,
            ),
        ),
    )
    chapter(
        label("Enumeración web", "Web enumeration"),
        (
            None,
            label(
                "**Alcance de rutas.** Una ruta sin prueba registrada queda como no probada. "
                "Las referencias pendientes y las omisiones tienen su propio estado. "
                "Una consulta sin respuesta válida no acredita la ausencia del recurso.",
                "**Path coverage.** A path with no recorded test remains untested. Pending "
                "references and deliberate omissions have separate states. A query without "
                "a usable response does not establish that the resource is absent.",
            )
            if recorded_run and groups
            else "",
        ),
        (
            label("Recursos agrupados por respuesta", "Resources grouped by answer"),
            _table(
                label(
                    "Origen|Resultado|Rutas|Estado|Evidencia",
                    "Origin|Result|Paths|State|Evidence",
                ).split("|"),
                web_rows,
            ),
        ),
        (
            label("Información declarada por el sitio", "Information the site declares"),
            _table(
                label(
                    "Origen|Tipo|Observación|Evidencia", "Origin|Type|Observation|Evidence"
                ).split("|"),
                web_facts,
            ),
        ),
        (
            label("Cabeceras HTTP seleccionadas", "Selected HTTP headers"),
            _table(
                label(
                    "Origen|Cabecera|Valor|Rutas|Evidencia",
                    "Origin|Header|Value|Paths|Evidence",
                ).split("|"),
                header_rows,
            ),
        ),
    )
    chapter(
        label("Evidencias y referencias", "Evidence and references"),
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
    limits = label(
        "Los datos ausentes y las operaciones no ejecutadas dejan incógnitas sobre el objetivo. "
        "Las respuestas acreditan el protocolo observado. Los productos y versiones declarados "
        "dependen de su fuente. Un indicio tentativo conserva su incertidumbre. El estado actual "
        "queda fuera del alcance de este informe descriptivo. "
        "El informe omite consultas y fragmentos de URL. Revise posibles datos sensibles antes de "
        "compartirlo. La auditoría puede carecer de salidas originales.",
        "Missing data and unexecuted operations leave the target's state open. "
        "Responses establish the observed protocol. Declared products and versions depend on "
        "their source. Tentative indications remain uncertain. Current state is outside the scope "
        "of this descriptive report. "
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


def _counted(paths: list[str]) -> list[str]:
    """Each path once, with ``×N`` when several records show the same path.

    Queries and fragments are never shown, so ``/a?x=1`` and ``/a?x=2`` both display as ``/a``;
    the count keeps them from looking like one record.
    """
    seen: dict[str, int] = {}
    for path in paths:
        seen[path] = seen.get(path, 0) + 1
    return [f"{path} ×{count}" if count > 1 else path for path, count in seen.items()]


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


def _evidence_block(imports, href, obsidian, es, refs, indicator, word, damaged, omitted) -> str:
    """Evidence chapter: the full hash table when self-contained, a grouped summary otherwise."""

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
                        item["time"],
                        item["sha256"],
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
            existing_file = open_existing(path)
        except FileNotFoundError:
            existing_file = None
        if existing_file is not None:
            with existing_file as stream:
                stamp = _file_stamp(os.fstat(stream.fileno()))
                existing = stream.read().decode("utf-8")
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


def export_obsidian_run(root: Path, vault: Path, run: RecordedRun, content: str) -> Path:
    """Add a self-contained run note without updating the accumulated workspace notes."""
    vault = _open_vault(vault)
    workspaces = vault / "ZeroScope" / "Workspaces"
    with exclusive(workspaces):
        known = read_view(root).known_targets or {run.target}
        base = claim(workspaces, workspace_identity(root), primary_target(known))
        destination = base / "Runs" / run.filename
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
