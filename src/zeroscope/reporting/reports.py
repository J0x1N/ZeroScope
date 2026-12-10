"""Offline, descriptive reports based on existing workspace snapshots."""

import hashlib
import html
import json
import re
import unicodedata
from collections import Counter
from collections.abc import Iterable
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

from zeroscope.core.observations import ImportDataError
from zeroscope.core.privacy import open_existing, open_private, private_directory, reject_symlinks
from zeroscope.core.provenance import service_provenance
from zeroscope.overview.build import build
from zeroscope.overview.correlate import authority, identification, source_description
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


def _table(headers: list[str], rows: list[list[object]]) -> str:
    lines = ["| " + " | ".join(headers) + " |", "| " + " | ".join("---" for _ in headers) + " |"]
    lines.extend(
        "| "
        + " | ".join(
            value.markdown() if isinstance(value, EvidenceRef) else _presentation_md(value)
            for value in row
        )
        + " |"
        for row in rows
    )
    return "\n".join(lines)


class EvidenceRef:
    """Only numeric workspace IDs can create Markdown links or anchors."""

    def __init__(
        self, ids: Iterable[int], *, available: frozenset[int] = frozenset(), anchor: bool = False
    ):
        self.ids = tuple(dict.fromkeys(n for n in ids if type(n) is int and n > 0))
        self.available = available
        self.anchor = anchor

    def markdown(self) -> str:
        items = []
        for number in self.ids:
            if self.anchor:
                items.append(f'<a id="evidence-{number}"></a>#{number}')
            elif number in self.available:
                items.append(f"[#{number}](#evidence-{number})")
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


def _callout(kind: str, title: str, *paragraphs: str) -> str:
    """Render native Obsidian callouts as readable Markdown blockquotes elsewhere."""
    content = "\n\n".join(paragraphs)
    lines = "\n".join(f"> {line}" if line else ">" for line in content.splitlines())
    return f"> [!{kind}] {title}\n{lines}"


def report(
    root: Path, target: str | None = None, language: str = "es", *, obsidian: bool = False
) -> str:
    if language not in ("es", "en"):
        raise ImportDataError("Language must be es or en.")
    view = read_view(root, target)
    if target is not None and view.target not in view.known_targets:
        raise ImportDataError("Target not found in workspace.")
    es = language == "es"
    scope = target if target else root.name
    title = "Informe descriptivo" if es else "Descriptive report"
    available = frozenset(item["id"] for item in view.imports)

    def refs(*ids: int) -> EvidenceRef:
        return EvidenceRef(ids, available=available)

    addresses = [view.target] if view.target else sorted(view.known_targets)
    overviews = {address: build(root, address) for address in addresses}
    facts = {
        (address, row.protocol, row.number): row
        for address, overview in overviews.items()
        for row in overview.ports
    }

    def label(spanish: str, english: str) -> str:
        return spanish if es else english

    def indicator(value: str, tone: str) -> str:
        return f"{_INDICATORS[tone]} {value}" if obsidian else value

    services = [
        [
            address,
            f"{number}/{protocol}",
            label("abierto (anterior)", "open (earlier)")
            if fact.earlier or fact.stale_by
            else fact.state,
            identification(fact, language),
            indicator(service_status(fact, language), service_tone(fact)),
            source_description(fact, language),
            refs(*fact.imports),
        ]
        for (address, protocol, number), fact in sorted(facts.items())
        if fact.state == "open" or fact.confirmed or fact.reported or fact.tentative
    ]
    # Keep raw source claims where they differ from the consolidated observation. Routine
    # closed/filtered records and repeated rows remain available in the original import.
    ports = []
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
            *key,
            row["service"],
            row["product"],
            row["version"],
            service_provenance(row, language),
        )
        entry = (*claim, row["import_id"])
        if entry not in seen:
            ports.append([*claim, refs(row["import_id"])])
            seen.add(entry)

    # Group only visibly identical rows. Distinct resource states and provenance stay explicit.
    resource_states = {
        (origin.origin, item.path): item.state
        for overview in overviews.values()
        for origin in overview.web
        for item in origin.map.resources
    }
    resources = {}
    for row in view.data["resources"]:
        origin = authority(row["url"])
        state = None
        if origin:
            parts = urlsplit(row["url"])
            path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
            state = resource_states.get((origin[0], path))
        key = (
            safe_url(row["url"]),
            row.get("request_method"),
            row["status"],
            row["size"],
            safe_reference_path(row["redirect"]) if row["redirect"] else None,
            state,
        )
        resources.setdefault(key, set()).add(row["import_id"])
    # Show selected values only. Authentication challenges, cookies and arbitrary headers
    # may contain opaque secrets, which a name-based redactor cannot reliably locate.
    headers = {}
    for row in view.data["headers"]:
        header = row["name"].casefold()
        if header in {"content-type", "allow"}:
            parts = (safe_url(row["url"]), header, row["value"])
            headers.setdefault(parts, set()).add(row["import_id"])
    findings = [
        [
            r["target"],
            r["title"],
            r["category"],
            r["review_state"],
            r["id"],
            refs(*_finding_imports(r)),
        ]
        for r in sorted(
            view.findings, key=lambda row: (row["target"] or "", row["title"], row["id"])
        )
    ]
    imports = []
    omitted_originals = False
    for item in view.imports:
        try:
            _, evidence = evidence_state(root, item["id"])
            integrity = "OK" if evidence["state"] == "verified" else "omitted (not verifiable)"
            omitted_originals |= evidence["state"] == "omitted"
        except ImportDataError:
            integrity = "ERROR"
        imports.append(
            [
                EvidenceRef((item["id"],), anchor=True),
                item["kind"],
                item["imported_at"],
                item["sha256"],
                integrity,
            ]
        )

    coverage = []
    operations = []
    signals = []
    failed = False
    for address, overview in overviews.items():
        discovery = overview.run.discovery or {}
        unknown = list(overview.gaps.unfinished)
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
        coverage.append(
            [
                address,
                overview.run.profile
                or overview.stats.profile
                or ("Importaciones" if es else "Imports"),
                indicator(overview.run.outcome, operation_tone(overview.run.outcome))
                if obsidian and overview.run.outcome
                else overview.run.outcome,
                (
                    indicator(overview.gaps.verdict, "warning")
                    if overview.gaps.verdict in {"incomplete", "limited"}
                    else overview.gaps.verdict
                ),
                overview.stats.scanned,
                ". ".join(unknown) or None,
                ". ".join(overview.gaps.not_requested) or None,
            ]
        )
        counts, exceptions = operation_summary(overview)
        failed |= any(operation_tone(status) == "danger" for status, _ in exceptions)
        failed |= operation_tone(overview.run.outcome or "") == "danger"
        if counts.get("completed"):
            completed = Counter(
                row.step.partition(" ")[0]
                for row in recorded_steps(overview)
                if not row.earlier and row.status == "completed"
            )
            totals = ", ".join(f"{name} ({count})" for name, count in completed.items())
            operations.append(
                [address, indicator(label("Completadas", "Completed"), "success"), totals, None]
            )
        operations.extend(
            [address, indicator(status, operation_tone(status)), ", ".join(labels), reason or None]
            for (status, reason), labels in exceptions.items()
        )
        for item in overview.highlights:
            # HTTP answers and structured web/directory fields have their own sections below.
            if item.in_port_table or item.kind in {
                "web-found",
                "web-status",
                "redirect",
                "incomplete",
                "protocol",
                "form",
                "header",
            }:
                continue
            title_text = item.title
            if item.kind == "auth":
                title_text = item.title.split(" asks for authentication:", 1)[0] + " (HTTP auth)"
            signals.append(
                (
                    HIGHLIGHT_ORDER.index(item.kind),
                    address,
                    [
                        address,
                        title_text,
                        item.why,
                        item.source,
                        refs(*_reference_ids(item.source)),
                    ],
                )
            )
    web_intelligence = []
    windows_inventory = []
    for address, overview in overviews.items():
        found = overview.windows
        if found:
            windows_inventory.append(
                [address, "controller", found.controller_status, found.statement, refs()]
            )
            windows_inventory.extend(
                [address, "evidence limit", note, "Nmap report", refs(*_reference_ids(note))]
                for note in found.evidence_limits
            )
            if not found.realms:
                windows_inventory.append(
                    [address, "realm", "unknown", "no LDAP realm recorded", refs()]
                )
            for field, recorded in (
                ("domain", found.domains),
                ("forest", found.forests),
                ("realm", found.realms),
                ("computer", found.computers),
                ("NetBIOS domain or workgroup", found.netbios_domains),
                ("naming context", found.naming_contexts),
                ("SMB negotiation", found.smb_facts),
            ):
                windows_inventory.extend(
                    [
                        address,
                        field + " (declared)",
                        fact.value,
                        fact.source,
                        refs(*_reference_ids(fact.source)),
                    ]
                    for fact in recorded
                )
            windows_inventory.extend(
                [
                    address,
                    "difference",
                    conflict,
                    "recorded evidence",
                    refs(*_reference_ids(conflict)),
                ]
                for conflict in found.conflicts
            )
            windows_inventory.extend(
                [
                    address,
                    "DNS SRV (tentative)",
                    item.hostname,
                    describe_ad_service(item),
                    refs(*_reference_ids(item.source)),
                ]
                for item in found.ad_services
            )
        for origin in overview.web:
            content = origin.content
            web_origin = safe_url(origin.origin)
            fact = facts.get((address, "tcp", origin.port))
            server_in_service = bool(fact and (fact.product_source or "").startswith("HTTP Server"))

            def web_fact(kind: str, value: str, ids: Iterable[int] = ()) -> list[object]:
                return [web_origin, kind, value, refs(*ids)]

            if origin.title:
                ids = (origin.title_import,) if origin.title_import else ()
                web_intelligence.append(web_fact("title (declared)", origin.title, ids))
            web_intelligence.extend(
                web_fact("technology", describe_technology(f), _reference_ids(f.source))
                for f in content.technologies
                if f.name != "Server" or not server_in_service
            )
            web_intelligence.extend(
                web_fact(
                    "form (declared)",
                    f"{safe_reference_path(f.page)} → {f.method} {safe_reference_path(f.action)}"
                    + (" (" + ", ".join(n for n, _ in f.fields) + ")" if f.fields else ""),
                    (f.import_id,) if f.import_id else (),
                )
                for f in content.forms
            )
            web_intelligence.extend(
                web_fact(
                    f"parameter ({f.state})",
                    f"{f.name}: {_reference_source(f.source)}",
                    _reference_ids(f.source),
                )
                for f in content.parameter_facts
            )
            web_intelligence.extend(
                web_fact(
                    "cookie name and attributes",
                    f"{name} ({flags})",
                    (source,) if (source := content.cookie_imports.get(name)) else (),
                )
                for name, flags in content.cookies
            )
            web_intelligence.extend(
                web_fact(
                    "JS call (declared)",
                    f"{_reference_source(page)}: {method} {safe_reference_path(value)}",
                    _reference_ids(page),
                )
                for page, method, value in content.js_calls
            )
            web_intelligence.extend(
                web_fact(
                    "JS dependency",
                    f"{_reference_source(page)}: {safe_reference_path(value)}",
                    _reference_ids(page),
                )
                for page, value in content.dependencies
            )
            web_intelligence.extend(
                web_fact(
                    f"resource ({r.state})",
                    safe_reference_path(r.path),
                    (*r.imports, *(n for source in r.sources for n in _reference_ids(source))),
                )
                for r in origin.map.resources
                if r.state in {"pending", "skipped"}
            )
    sections: list[tuple[str, str]] = []

    def section(
        heading: str, columns: list[str], rows: list[list[object]], *, callout: str = ""
    ) -> None:
        if rows:
            table = _table(columns, rows)
            sections.append((heading, f"{callout}\n\n{table}" if callout else table))

    limited = any(overview.gaps.verdict != "no known gaps" for overview in overviews.values())
    tentative = any(row.tentative for row in facts.values())
    confirmed = sum(service_tone(row) == "success" for row in facts.values())
    conflicts = any(
        priority == HIGHLIGHT_ORDER.index("contradiction") for priority, _, _ in signals
    )
    damaged = sum(item[-1] == "ERROR" for item in imports)
    coverage_notes = []
    if limited:
        coverage_notes.append(
            label(
                "Revise las incógnitas y el alcance registrado.",
                "Check the recorded scope and remaining unknowns.",
            )
        )
    if tentative:
        coverage_notes.append(
            label(
                "Los indicios tentativos requieren más evidencia.",
                "Tentative results require more evidence.",
            )
        )

    section(
        label("Alcance y objetivo", "Scope and objective"),
        [label("Objetivo", "Target"), label("Alcance registrado", "Scope recorded")],
        [[address, overview.run.scope] for address, overview in overviews.items()],
    )
    section(
        label("Ejecución y cobertura", "Execution and coverage"),
        label(
            "Objetivo|Perfil|Resultado|Cobertura|TCP examinados|Incógnitas|Fuera de alcance",
            "Target|Profile|Run outcome|Coverage|TCP examined|Still unknown|Not requested",
        ).split("|"),
        coverage,
        callout=_callout(
            "warning",
            label("Cobertura e indicios", "Coverage and indications"),
            " ".join(coverage_notes),
        )
        if obsidian and coverage_notes
        else "",
    )
    section(
        label("Servicios según todas las evidencias", "Services from all the evidence"),
        label(
            "Objetivo|Puerto|Estado|Servicio / producto / versión|Identificación|Fuente|Evidencia",
            "Target|Port|State|Service / product / version|Identification|Source|Evidence",
        ).split("|"),
        services,
        callout=_callout(
            "success",
            label("Protocolos confirmados", "Confirmed protocols"),
            label(
                f"Confirmaciones de protocolo registradas: **{confirmed}**. La procedencia de "
                "productos y versiones se indica en la tabla.",
                f"Recorded protocol confirmations: **{confirmed}**. See the table for product "
                "and version provenance.",
            ),
        )
        if obsidian and confirmed
        else "",
    )
    section(
        label("Otras declaraciones de la fuente", "Additional source claims"),
        label(
            "Objetivo|Protocolo|Puerto|Servicio|Producto|Versión|Método|Evidencia",
            "Target|Protocol|Port|Service|Product|Version|Method|Evidence",
        ).split("|"),
        ports,
    )
    section(
        label("Hallazgos e indicios", "Highlights and indications"),
        label(
            "Objetivo|Observación|Contexto|Fuente|Evidencia",
            "Target|Observation|Context|Source|Evidence",
        ).split("|"),
        [row for _, _, row in sorted(signals, key=lambda signal: signal[:2])],
        callout=_callout(
            "warning",
            label("Diferencias entre fuentes", "Differences between sources"),
            label(
                "Compare las referencias de las observaciones que discrepan.",
                "Compare the references for observations that disagree.",
            ),
        )
        if obsidian and conflicts
        else "",
    )
    section(
        label("Recursos web", "Web resources"),
        label(
            "URL|Método|Código|Bytes|Redirección|Estado|Evidencia",
            "URL|Method|Code|Bytes|Redirect|State|Evidence",
        ).split("|"),
        [[*key, refs(*sorted(ids))] for key, ids in resources.items()],
    )
    section(
        label("Inteligencia web (evidencia almacenada)", "Web intelligence (stored evidence)"),
        label("Origen|Tipo|Observación|Evidencia", "Origin|Type|Observation|Evidence").split("|"),
        web_intelligence,
    )
    section(
        label("Cabeceras HTTP seleccionadas", "Selected HTTP headers"),
        label("URL|Cabecera|Valor|Evidencia", "URL|Header|Value|Evidence").split("|"),
        [[*key, refs(*sorted(ids))] for key, ids in headers.items()],
    )
    section(
        label("Inventario Windows y directorio", "Windows and directory inventory"),
        label("Objetivo|Campo|Valor|Fuente|Evidencia", "Target|Field|Value|Source|Evidence").split(
            "|"
        ),
        windows_inventory,
    )
    section(
        label("TLS (certificado no verificado)", "TLS (certificate trust not verified)"),
        label(
            "Objetivo|Puerto|Protocolo|Cifrado|SHA-256 del certificado|Evidencia",
            "Target|Port|Protocol|Cipher|Certificate SHA-256|Evidence",
        ).split("|"),
        [
            [
                r["target"],
                r["port"],
                r["protocol"],
                r["cipher"],
                r["certificate_sha256"],
                refs(r["import_id"]),
            ]
            for r in view.data["tls"]
        ],
    )
    section(
        label("Respuestas de consultas (sin verificar)", "Service query responses (not verified)"),
        label(
            "Objetivo|Puerto|Consulta|Atributo|Valor|Evidencia",
            "Target|Port|Query|Attribute|Value|Evidence",
        ).split("|"),
        [
            [r["target"], r["port"], r["probe"], r["name"], r["value"], refs(r["import_id"])]
            for r in view.data["responses"]
            if r["probe"] not in {"greeting", "smb2-negotiate"}
            and r["name"].casefold()
            not in {
                "authorization",
                "cookie",
                "set-cookie",
                "proxy-authorization",
                "greeting",
            }
        ],
    )
    section(
        label("Observaciones para revisión", "Observations for review"),
        label(
            "Objetivo|Título|Categoría|Revisión|ID|Evidencia",
            "Target|Title|Category|Review|ID|Evidence",
        ).split("|"),
        findings,
    )
    section(
        label("Historial y evidencias", "History and evidence"),
        label("Importación|Tipo|UTC|SHA-256|Integridad", "Import|Type|UTC|SHA-256|Integrity").split(
            "|"
        ),
        [
            [
                *item[:-1],
                indicator(item[-1], {"OK": "success", "ERROR": "danger"}.get(item[-1], "neutral")),
            ]
            for item in imports
        ],
        callout=_callout(
            "danger",
            label("Error de integridad", "Integrity error"),
            label(
                f"Importaciones con error: **{damaged}**. Revise sus referencias en el manifiesto.",
                f"Imports with an error: **{damaged}**. Review their references in the manifest.",
            ),
        )
        if obsidian and damaged
        else "",
    )
    if imports:
        name, body = sections[-1]
        body += "\n\n" + label(
            "Consulte la procedencia con `zeroscope import-info ID` y los argumentos registrados "
            "con `zeroscope audit`. Recupere un original conservado con "
            "`zeroscope evidence ID --output ARCHIVO`.",
            "Inspect provenance with `zeroscope import-info ID` and recorded arguments with "
            "`zeroscope audit`. Restore a retained original with "
            "`zeroscope evidence ID --output FILE`.",
        )
        if omitted_originals:
            body += "\n\n" + label(
                "El original indicado como omitido no se almacenó aquí. Su hash SHA-256 "
                "no puede verificarse desde este workspace.",
                "The original marked omitted was not stored here. Its SHA-256 hash is not "
                "verifiable from this workspace.",
            )
        sections[-1] = (name, body)
    section(
        label("Operaciones registradas", "Recorded operations"),
        label(
            "Objetivo|Estado|Operaciones o pasos|Motivo",
            "Target|Status|Operations / steps|Reason",
        ).split("|"),
        operations,
        callout=_callout(
            "danger",
            label("Operaciones con errores", "Operations with errors"),
            label(
                "Consulte el estado y los motivos registrados.",
                "See the recorded states and reasons.",
            ),
        )
        if obsidian and failed
        else "",
    )

    introduction = label(
        "Análisis descriptivo de registros históricos para un laboratorio autorizado. "
        "No use ZeroScope durante el examen OSCP+. OffSec no ha aprobado el proyecto.",
        "Descriptive analysis of historical records from an authorized lab. "
        "Do not use ZeroScope during the OSCP+ exam. OffSec has not approved the project.",
    )
    executive = [
        label("Resumen ejecutivo", "Executive summary"),
        introduction,
        label(
            "**Alcance registrado.** 1 objetivo."
            if len(addresses) == 1
            else f"**Alcance registrado.** {len(addresses)} objetivos.",
            "**Recorded scope.** 1 target."
            if len(addresses) == 1
            else f"**Recorded scope.** {len(addresses)} targets.",
        ),
        label(
            f"**Análisis del workspace.** {_presentation_md(view.freshness)}.",
            f"**Workspace analysis.** {_presentation_md(view.freshness)}.",
        ),
    ]
    if coverage:
        verdicts = ", ".join(dict.fromkeys(item.gaps.verdict for item in overviews.values()))
        executive.append(
            label("**Cobertura registrada.** ", "**Recorded coverage.** ")
            + _presentation_md(verdicts)
        )
    open_count = sum(row.state == "open" for row in facts.values())
    if open_count:
        executive.append(
            label(
                f"**Puertos con registro de apertura.** {open_count}.",
                f"**Ports recorded as open.** {open_count}.",
            )
        )
    if imports:
        verified = sum(item[-1] == "OK" for item in imports)
        executive.append(
            label(
                f"**Evidencias.** {verified}/{len(imports)} importaciones verificadas por SHA-256."
                + (f" Fallos de integridad: {damaged}." if damaged else ""),
                f"**Evidence.** {verified}/{len(imports)} imports verified by SHA-256."
                + (f" Integrity failures: {damaged}." if damaged else ""),
            )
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
        (
            executive[0],
            _callout("info", label("Estado general", "At a glance"), *executive[1:])
            if obsidian
            else "\n\n".join(executive[1:]),
        ),
        *sections,
        (
            label("Limitaciones", "Limitations"),
            _callout("note", label("Lectura del informe", "Reading this report"), limits)
            if obsidian
            else limits,
        ),
    ]
    body = "\n\n".join(f"## {heading}\n\n{content}" for heading, content in sections)
    return f"# {title}: {_presentation_md(scope)}\n\n{body}\n"


def write_managed(path: Path, content: str) -> None:
    """Update only our marked block; refuse to take ownership of existing files."""
    block = f"{BEGIN}\n{content.rstrip()}\n{END}"
    try:
        reject_symlinks(path)
        private_directory(path.parent)
        if path.exists():
            with open_existing(path) as stream:
                existing = stream.read().decode("utf-8")
                if (
                    existing.count(BEGIN) != 1
                    or existing.count(END) != 1
                    or existing.index(BEGIN) > existing.index(END)
                ):
                    raise ImportDataError(f"Refusing to overwrite an unmanaged file: {path}")
                start = existing.index(BEGIN)
                end = existing.index(END) + len(END)
                content = existing[:start] + block + existing[end:]
                stream.seek(0)
                stream.write(content.encode("utf-8"))
                stream.truncate()
        else:
            with open_private(path) as stream:
                stream.write((block + "\n").encode("utf-8"))
    except (OSError, UnicodeError) as exc:
        raise ImportDataError(f"Cannot write report: {exc}") from exc


def export_obsidian(root: Path, vault: Path, target: str | None, language: str) -> Path:
    try:
        reject_symlinks(vault.expanduser().absolute())
    except OSError as exc:
        raise ImportDataError(f"Unsafe vault: {exc}") from exc
    vault = vault.expanduser().resolve(strict=True)
    if not vault.is_dir():
        raise ImportDataError("Vault must be an existing directory.")
    identity = hashlib.sha256(str(root).encode()).hexdigest()[:12]
    base = vault / "ZeroScope" / "Workspaces" / identity
    view = read_view(root)
    if target is not None and read_view(root, target).target not in view.known_targets:
        raise ImportDataError("Target not found in workspace.")

    def filename(value: str) -> str:
        return hashlib.sha256(value.encode("utf-8")).hexdigest() + ".md"

    targets = sorted(view.known_targets)
    findings = sorted(view.findings, key=lambda row: row["id"])
    available = {row["id"] for row in view.imports}
    documents = {}
    overview = report(root, language=language, obsidian=True)
    if targets:
        overview += "\n## Targets\n\n" + "".join(
            f"- [{_presentation_md(item)}](Targets/{filename(item)})\n" for item in targets
        )
    overview += "\n[Evidence](Evidence/manifest.md)\n"
    documents[base / "Overview.md"] = overview
    for item in targets:
        scoped = read_view(root, item)
        links = "".join(
            f"- [{_presentation_md(row['title'])}](../Findings/{filename(row['id'])})\n"
            for row in sorted(scoped.findings, key=lambda row: row["id"])
        )
        documents[base / "Targets" / filename(item)] = (
            report(root, item, language, obsidian=True) + "\n[Overview](../Overview.md) · "
            "[Evidence](../Evidence/manifest.md)\n"
            + ("\n## Observations\n\n" + links if links else "")
        )
    for row in findings:
        try:
            refs = json.loads(row["sources_json"])
            ids = sorted({int(ref[0]) for ref in refs})
        except (ValueError, TypeError, IndexError, json.JSONDecodeError) as exc:
            raise ImportDataError("Invalid finding sources.") from exc
        text = f"# {_presentation_md(row['title'])}\n\nID: {_presentation_md(row['id'])}\n\n"
        text += f"{_presentation_md(row['description'])}\n\n[Evidence](../Evidence/manifest.md)"
        if ids:
            text += (
                "\n\n"
                + ", ".join(
                    f"[Import #{number}](../Evidence/manifest.md#evidence-{number})"
                    if number in available
                    else f"Import #{number}"
                    for number in ids
                )
                + "\n"
            )
        if row["target"] and row["target"].casefold() in view.known_targets:
            text += f"\n[Target](../Targets/{filename(row['target'].casefold())})\n"
        documents[base / "Findings" / filename(row["id"])] = text
    evidence = "# Evidence\n\n[Overview](../Overview.md)\n\n"
    if view.imports:
        evidence += _table(
            ["Import", "Type", "UTC", "SHA-256"],
            [
                [EvidenceRef((r["id"],), anchor=True), r["kind"], r["imported_at"], r["sha256"]]
                for r in view.imports
            ],
        )
    if findings:
        evidence += "\n\n## Observations\n\n" + "".join(
            f"- [{_presentation_md(row['title'])}](../Findings/{filename(row['id'])})\n"
            for row in findings
        )
    if targets:
        evidence += "\n## Targets\n\n" + "".join(
            f"- [{_presentation_md(item)}](../Targets/{filename(item)})\n" for item in targets
        )
    evidence += "\n\nOriginal evidence remains in the workspace database.\n"
    documents[base / "Evidence" / "manifest.md"] = evidence
    # Preflight all destinations before touching any existing note.
    for path in documents:
        try:
            reject_symlinks(path)
        except OSError as exc:
            raise ImportDataError(f"Unsafe export path: {exc}") from exc
        if not path.resolve().is_relative_to(vault) or path.is_symlink():
            raise ImportDataError("Export path leaves the vault or is a symbolic link.")
        if path.exists():
            existing = path.read_text(encoding="utf-8")
            if (
                existing.count(BEGIN) != 1
                or existing.count(END) != 1
                or existing.index(BEGIN) > existing.index(END)
            ):
                raise ImportDataError(f"Refusing to overwrite an unmanaged file: {path}")
    for path, content in documents.items():
        write_managed(path, content)
    return base / (
        "Targets" / Path(filename(read_view(root, target).target))
        if target
        else Path("Overview.md")
    )
