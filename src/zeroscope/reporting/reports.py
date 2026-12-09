"""Offline, descriptive reports based on existing workspace snapshots."""

import hashlib
import html
import json
import re
import unicodedata
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

from zeroscope.core.observations import ImportDataError
from zeroscope.core.privacy import open_existing, open_private, private_directory, reject_symlinks
from zeroscope.core.provenance import service_provenance
from zeroscope.overview.build import build
from zeroscope.overview.correlate import identification, port_facts, source_description
from zeroscope.overview.webtech import describe as describe_technology
from zeroscope.overview.windows import describe_ad_service
from zeroscope.storage.database import evidence_state
from zeroscope.storage.views import read_view

BEGIN = "<!-- zeroscope:begin -->"
END = "<!-- zeroscope:end -->"
HEADERS = {"server", "content-type", "content-length", "location", "allow"}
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
_MARKDOWN = str.maketrans({c: "\\" + c for c in "\\`*_{}[]()#+.!|>~-"})


def redact(value: object) -> str:
    """Best-effort redaction; unknown secret formats still require manual review."""
    text = str(value if value is not None else "—")
    if not _SECRET_HINTS.search(text):
        return text
    text = _HEADER_SECRET.sub(r"\1: [REDACTED]", text)
    text = _URL_CREDENTIALS.sub(r"\1[REDACTED]@", text)
    text = _redact_named_values(text)
    return _BEARER.sub(r"\1 [REDACTED]", text)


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


def md(value: object) -> str:
    """Escape untrusted values so they cannot create Markdown or HTML structure."""
    value = redact(value)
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


def _reference_path(value: str) -> str:
    """Keep a referenced path without credentials, query values or fragments."""
    try:
        parts = urlsplit(value)
        return safe_url(value) if parts.netloc else parts.path or "/"
    except ValueError:
        return "[URL omitted]"


def _reference_source(value: str) -> str:
    path, separator, reference = value.rpartition(" #")
    if separator and reference.isdecimal():
        return f"{_reference_path(path)} #{reference}"
    return _reference_path(value)


def _table(headers: list[str], rows: list[list[object]]) -> str:
    lines = ["| " + " | ".join(headers) + " |", "| " + " | ".join("---" for _ in headers) + " |"]
    lines.extend("| " + " | ".join(md(value) for value in row) + " |" for row in rows)
    if not rows:
        lines.append("| " + " | ".join("—" for _ in headers) + " |")
    return "\n".join(lines)


def report(root: Path, target: str | None = None, language: str = "es") -> str:
    if language not in ("es", "en"):
        raise ImportDataError("Language must be es or en.")
    view = read_view(root, target)
    if target is not None and view.target not in view.known_targets:
        raise ImportDataError("Target not found in workspace.")
    es = language == "es"
    scope = target if target else root.name
    title = "Informe descriptivo" if es else "Descriptive report"
    summary = (
        "Los datos son históricos y no prueban el estado actual. Las observaciones no son "
        "vulnerabilidades confirmadas."
        if es
        else "These are historical records, not proof of current state. Observations are "
        "not confirmed vulnerabilities."
    )
    ports = [
        [
            r["target"],
            r["protocol"],
            r["number"],
            r["state"],
            r["service"],
            r["product"],
            r["version"],
            service_provenance(r, language),
            r["import_id"],
        ]
        for r in view.data["ports"]
    ]
    facts = port_facts(root, view.data, view.imports)
    services = [
        [
            address,
            protocol,
            number,
            fact.state,
            identification(fact, language),
            source_description(fact, language),
            ", ".join(str(item) for item in fact.imports),
        ]
        for (address, protocol, number), fact in facts.items()
    ]
    resources = [
        [
            safe_url(r["url"]),
            r["status"],
            r["size"] if r["size"] is not None else ("desconocido" if es else "unknown"),
            safe_url(r["redirect"]),
            r["import_id"],
        ]
        for r in view.data["resources"]
    ]
    headers = [
        [
            safe_url(r["url"]),
            r["name"],
            safe_url(r["value"]) if r["name"].casefold() == "location" else r["value"],
            r["import_id"],
        ]
        for r in view.data["headers"]
        if r["name"].casefold() in HEADERS
    ]
    findings = [[r["id"], r["category"], r["title"], r["review_state"]] for r in view.findings]
    imports = []
    omitted_originals = False
    for item in view.imports:
        try:
            _, evidence = evidence_state(root, item["id"])
            integrity = "OK" if evidence["state"] == "verified" else "omitted (not verifiable)"
            omitted_originals |= evidence["state"] == "omitted"
        except ImportDataError:
            integrity = "ERROR"
        imports.append([item["id"], item["kind"], item["imported_at"], item["sha256"], integrity])
    coverage = []
    overviews = {}
    for address in [view.target] if view.target else sorted({key[0] for key in facts}):
        overview = build(root, address)
        overviews[address] = overview
        coverage.append(
            [
                address,
                overview.run.outcome or "-",
                overview.gaps.verdict,
                "; ".join(overview.gaps.unfinished) or "-",
                "; ".join(overview.gaps.not_requested) or "-",
            ]
        )
    web_intelligence = []
    windows_inventory = []
    for address in [view.target] if view.target else sorted(view.known_targets):
        overview = overviews.get(address) or build(root, address)
        found = overview.windows
        if found:
            windows_inventory.append(
                [address, "controller", found.controller_status, found.statement]
            )
            windows_inventory.extend(
                [address, "evidence limit", note, "Nmap report"] for note in found.evidence_limits
            )
            if not found.realms:
                windows_inventory.append([address, "realm", "unknown", "no LDAP realm recorded"])
            for label, recorded in (
                ("domain", found.domains),
                ("forest", found.forests),
                ("realm", found.realms),
                ("computer", found.computers),
                ("NetBIOS domain or workgroup", found.netbios_domains),
                ("naming context", found.naming_contexts),
                ("SMB negotiation", found.smb_facts),
            ):
                windows_inventory.extend(
                    [address, label + " (declared)", fact.value, fact.source] for fact in recorded
                )
            windows_inventory.extend(
                [address, "difference", conflict, "recorded evidence"]
                for conflict in found.conflicts
            )
            windows_inventory.extend(
                [address, "DNS SRV (tentative)", item.hostname, describe_ad_service(item)]
                for item in found.ad_services
            )
        for origin in overview.web:
            content = origin.content
            if origin.title:
                web_intelligence.append([safe_url(origin.origin), "title (declared)", origin.title])
            if origin.server:
                web_intelligence.append(
                    [safe_url(origin.origin), "server (declared)", origin.server]
                )
            web_intelligence.extend(
                [safe_url(origin.origin), "technology", describe_technology(f)]
                for f in content.technologies
            )
            web_intelligence.extend(
                [
                    safe_url(origin.origin),
                    "form (declared)",
                    f"{_reference_path(f.page)}: {f.method} {_reference_path(f.action)}; "
                    + ", ".join(n for n, _ in f.fields),
                ]
                for f in content.forms
            )
            web_intelligence.extend(
                [
                    safe_url(origin.origin),
                    f"parameter ({f.state})",
                    f"{f.name}: {_reference_source(f.source)}",
                ]
                for f in content.parameter_facts
            )
            web_intelligence.extend(
                [safe_url(origin.origin), "cookie", f"{name}: {flags}"]
                for name, flags in content.cookies
            )
            web_intelligence.extend(
                [
                    safe_url(origin.origin),
                    "JS call (declared)",
                    f"{_reference_source(page)}: {method} {_reference_path(value)}",
                ]
                for page, method, value in content.js_calls
            )
            web_intelligence.extend(
                [
                    safe_url(origin.origin),
                    "JS dependency",
                    f"{_reference_source(page)}: {_reference_path(value)}",
                ]
                for page, value in content.dependencies
            )
            web_intelligence.extend(
                [safe_url(origin.origin), "metadata (declared)", f"{name}: {value}"]
                for name, value in content.metadata
            )
            web_intelligence.extend(
                [safe_url(origin.origin), f"resource ({r.state})", _reference_path(r.path)]
                for r in origin.map.resources
            )
    sections = [
        (
            "Ejecución y cobertura" if es else "Execution and coverage",
            _table(["Target", "Execution", "Coverage", "Still unknown", "Not requested"], coverage),
        ),
        (
            "Servicios según todas las evidencias" if es else "Services from all the evidence",
            _table(
                [
                    "Target",
                    "Protocol",
                    "Port",
                    "State",
                    "Identified as",
                    "Evidence",
                    "Imports",
                ],
                services,
            ),
        ),
        (
            "Registros de puertos importados" if es else "Imported port records",
            _table(
                [
                    "Target",
                    "Protocol",
                    "Port",
                    "State",
                    "Service",
                    "Product",
                    "Version",
                    "Identification",
                    "Import",
                ],
                ports,
            ),
        ),
        (
            "Recursos web" if es else "Web resources",
            _table(["URL", "Status", "Size", "Redirect", "Import"], resources),
        ),
        (
            "Inteligencia web (evidencia almacenada)"
            if es
            else "Web intelligence (stored evidence)",
            _table(["Origin", "Type", "Evidence"], web_intelligence),
        ),
        (
            "Cabeceras HTTP seleccionadas" if es else "Selected HTTP headers",
            _table(["URL", "Header", "Value", "Import"], headers),
        ),
        (
            "Observaciones, diferencias e información incompleta"
            if es
            else "Observations, differences and incomplete information",
            _table(["ID", "Category", "Title", "Review"], findings),
        ),
        (
            "Historial y evidencias" if es else "History and evidence",
            _table(["Import", "Type", "UTC", "SHA-256", "Integrity"], imports)
            + (
                "\n\nEl original indicado como omitido no se almacenó en este workspace; "
                "su hash SHA-256 no puede verificarse desde este workspace."
                if omitted_originals and es
                else "\n\nThe original marked omitted was not stored in this workspace; "
                "its SHA-256 hash is not verifiable from this workspace."
                if omitted_originals
                else ""
            ),
        ),
    ]
    if windows_inventory:
        sections.insert(
            1,
            (
                "Inventario Windows y directorio" if es else "Windows and directory inventory",
                _table(["Target", "Field", "Value", "Evidence"], windows_inventory),
            ),
        )
    if view.data["tls"]:
        sections.insert(
            1,
            (
                "TLS (certificado no verificado)" if es else "TLS (certificate trust not verified)",
                _table(
                    ["Target", "Port", "Protocol", "Cipher", "Certificate SHA-256", "Import"],
                    [
                        [
                            r["target"],
                            r["port"],
                            r["protocol"],
                            r["cipher"],
                            r["certificate_sha256"],
                            r["import_id"],
                        ]
                        for r in view.data["tls"]
                    ],
                ),
            ),
        )
    if view.data["responses"]:
        sections.insert(
            1,
            (
                "Respuestas de consultas (sin verificar)"
                if es
                else "Service query responses (not verified)",
                _table(
                    ["Target", "Port", "Query", "Attribute", "Value", "Import"],
                    [
                        [
                            r["target"],
                            r["port"],
                            r["probe"],
                            r["name"],
                            r["value"],
                            r["import_id"],
                        ]
                        for r in view.data["responses"]
                    ],
                ),
            ),
        )
    body = f"# {title}: {md(scope)}\n\n{summary}\n\n"
    body += ("Estado del análisis: " if es else "Analysis freshness: ") + md(view.freshness) + "\n"
    body += (
        "Los servicios sin marca requieren revisar la fuente para conocer su método "
        "de identificación.\n"
        if es
        else "Inspect the source to determine the identification method of unmarked services.\n"
    )
    for heading, content in sections:
        body += f"\n## {heading}\n\n{content}\n"
    body += (
        "\n## Limitaciones\n\nNo se han comprobado el estado actual ni los datos ausentes. "
        "Las consultas y fragmentos de las URL se omiten; los originales conservados permanecen "
        "en el workspace. Revise la integridad y las omisiones antes de compartir.\n"
        if es
        else "\n## Limitations\n\nCurrent state and missing information have not been verified. "
        "URL queries and fragments are omitted; retained originals remain in the workspace. "
        "Review integrity and omissions before sharing.\n"
    )
    return body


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
    documents = {}
    overview = report(root, language=language)
    overview += "\n## Targets\n\n" + "".join(
        f"- [{md(item)}](Targets/{filename(item)})\n" for item in targets
    )
    overview += "\n[Evidence](Evidence/manifest.md)\n"
    documents[base / "Overview.md"] = overview
    for item in targets:
        scoped = read_view(root, item)
        links = "".join(
            f"- [{md(row['title'])}](../Findings/{filename(row['id'])})\n"
            for row in sorted(scoped.findings, key=lambda row: row["id"])
        )
        documents[base / "Targets" / filename(item)] = (
            report(root, item, language) + "\n[Overview](../Overview.md) · "
            "[Evidence](../Evidence/manifest.md)\n\n## Observations\n\n" + links
        )
    for row in findings:
        try:
            refs = json.loads(row["sources_json"])
            ids = sorted({int(ref[0]) for ref in refs})
        except (ValueError, TypeError, IndexError, json.JSONDecodeError) as exc:
            raise ImportDataError("Invalid finding sources.") from exc
        text = f"# {md(row['title'])}\n\nID: {md(row['id'])}\n\n"
        text += f"{md(row['description'])}\n\n[Evidence](../Evidence/manifest.md)"
        text += "\n\n" + ", ".join(f"Import #{number}" for number in ids) + "\n"
        if row["target"] and row["target"].casefold() in view.known_targets:
            text += f"\n[Target](../Targets/{filename(row['target'].casefold())})\n"
        documents[base / "Findings" / filename(row["id"])] = text
    evidence = "# Evidence\n\n[Overview](../Overview.md)\n\n"
    evidence += _table(
        ["Import", "Type", "UTC", "SHA-256"],
        [[r["id"], r["kind"], r["imported_at"], r["sha256"]] for r in view.imports],
    )
    evidence += "\n\n## Observations\n\n" + "".join(
        f"- [{md(row['title'])}](../Findings/{filename(row['id'])})\n" for row in findings
    )
    evidence += "\n## Targets\n\n" + "".join(
        f"- [{md(item)}](../Targets/{filename(item)})\n" for item in targets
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
