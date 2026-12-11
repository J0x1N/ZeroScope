"""Spanish labels for the states and fixed phrases shown in reports.

Only presentation words are translated. Technical names (``tcp-basic``, ``HTTP``, product names,
header names) and values taken from evidence are never touched. A phrase this module does not
know is returned unchanged, so a missing entry shows the original English and never a wrong
statement.
"""

import re
from collections.abc import Callable, Sequence

STATES = {
    # port and resource states
    "open": "abierto",
    "closed": "cerrado",
    "filtered": "filtrado",
    "verified": "verificado",
    "inaccessible": "inaccesible",
    "ambiguous": "ambiguo",
    "absent": "ausente",
    "pending": "pendiente",
    "skipped": "omitido",
    # operation and run outcomes
    "completed": "completada",
    "partial": "parcial",
    "failed": "fallida",
    "interrupted": "interrumpida",
    "timeout": "tiempo agotado",
    "not run": "no ejecutada",
    "no response": "sin respuesta",
    "running": "en curso",
    "dry run": "simulacro",
    "omitted": "omitida",
    "unknown": "desconocido",
    # coverage verdicts
    "incomplete": "incompleta",
    "limited": "limitada",
    "no known gaps": "sin lagunas conocidas",
    # integrity of stored evidence
    "OK": "verificada",
    "ERROR": "ERROR",
    "omitted (not verifiable)": "omitida (no verificable)",
    # analysis freshness and review
    "No imports": "sin importaciones",
    "Not analyzed": "sin analizar",
    "Up to date": "al día",
    "Outdated (run analyze)": "desactualizado (ejecute analyze)",
    "Unknown (legacy analysis; run analyze)": "desconocido (análisis antiguo; ejecute analyze)",
    "unreviewed": "pendiente de revisión",
    "reviewed": "revisada",
}

SCOPE = {
    "1 literal IP; authorized by the explicit command (recorded)": (
        "1 IP literal; autorizada por el comando explícito (registrado)"
    ),
    "from imported data; no ZeroScope run recorded": (
        "datos importados; sin ejecución de ZeroScope registrada"
    ),
}

CONTEXT = {
    "Declared by the server, not verified.": "Declarado por el servidor; sin verificar.",
    "Declared by the server; not verified.": "Declarado por el servidor; sin verificar.",
    "Challenge only; ZeroScope tries no credentials.": (
        "Solo el desafío; ZeroScope no prueba credenciales."
    ),
    "Names declared by the certificate; trust not verified, scope unchanged.": (
        "Nombres declarados por el certificado; confianza sin verificar, alcance sin cambios."
    ),
    "Referenced only; not resolved, contacted or added to the scope.": (
        "Solo referenciados; no se resolvieron, contactaron ni añadieron al alcance."
    ),
    "Historical record; the old state may no longer apply.": (
        "Registro histórico; el estado antiguo puede no seguir vigente."
    ),
    "Neither a ZeroScope query nor a version probe identified them; check by hand.": (
        "Ninguna consulta de ZeroScope ni sonda de versión los identificó; compruébelo a mano."
    ),
    "Nothing identified this port; check it manually.": (
        "Nada identificó este puerto; compruébelo manualmente."
    ),
    "Step did not complete; results are partial or missing.": (
        "El paso no se completó; los resultados son parciales o faltan."
    ),
    "Reported in the negotiate response; no session was opened.": (
        "Indicado en la respuesta de negociación; no se abrió ninguna sesión."
    ),
    "Server spoke first; protocol not recognized. Identify by hand.": (
        "El servidor habló primero; protocolo no reconocido. Identifíquelo a mano."
    ),
    "Anonymous rootDSE only; no directory entry was read.": (
        "Solo rootDSE anónimo; no se leyó ninguna entrada del directorio."
    ),
    "Answer from the target's DNS server, recursion off.": (
        "Respuesta del servidor DNS del objetivo, sin recursión."
    ),
}


def _plural(number: str, one: str, many: str) -> str:
    return f"{number} {one if number == '1' else many}"


_GAPS: Sequence[tuple[re.Pattern[str], Callable[[re.Match[str]], str]]] = tuple(
    (re.compile(pattern), render)
    for pattern, render in (
        (r"no port scan recorded", lambda m: "sin escaneo de puertos registrado"),
        (r"no TCP port scan recorded", lambda m: "sin inventario TCP registrado"),
        (
            r"(\d+) requested TCP ports? left",
            lambda m: (
                _plural(m[1], "puerto TCP solicitado", "puertos TCP solicitados") + " sin examinar"
            ),
        ),
        (
            r"which TCP ports were examined is not recorded",
            lambda m: "no consta qué puertos TCP se examinaron",
        ),
        (r"TCP: (\d+) of (\d+) ports", lambda m: f"TCP: {m[1]} de {m[2]} puertos"),
        (
            r"some closed or filtered TCP results are unreliable",
            lambda m: "algunos resultados TCP cerrados o filtrados son poco fiables",
        ),
        (r"UDP not scanned", lambda m: "UDP no examinado"),
        (r"UDP requested but not scanned", lambda m: "UDP solicitado pero no examinado"),
        (
            r"UDP coverage is limited to the ranges of each import\.",
            lambda m: "Cobertura UDP limitada a los rangos de cada importación.",
        ),
        (
            r"UDP port states are recorded; examined ranges are unknown\.",
            lambda m: "Estados UDP registrados; rangos examinados desconocidos.",
        ),
        (
            r"UDP: only (\d+) ports?",
            lambda m: "UDP: solo " + _plural(m[1], "puerto", "puertos"),
        ),
        (r"UDP: only selected ports", lambda m: "UDP: solo puertos seleccionados"),
        (r"the run failed", lambda m: "la ejecución falló"),
        (r"the run was partial", lambda m: "la ejecución fue parcial"),
        (r"the run was interrupted", lambda m: "la ejecución fue interrumpida"),
        (
            r"(\d+) steps? did not finish",
            lambda m: _plural(m[1], "paso sin terminar", "pasos sin terminar"),
        ),
        (
            r"(\d+) operations? not run",
            lambda m: _plural(m[1], "operación sin ejecutar", "operaciones sin ejecutar"),
        ),
        (
            r"(\d+) open ports? without an identified service",
            lambda m: (
                _plural(m[1], "puerto abierto", "puertos abiertos") + " sin servicio identificado"
            ),
        ),
        (
            r"(\d+) referenced web resources? not requested( \(--check-references\))?",
            lambda m: (
                _plural(m[1], "recurso web referenciado", "recursos web referenciados")
                + " sin consultar"
                + (" (--check-references)" if m[2] else "")
            ),
        ),
        (
            r"(\d+) web references? left alone on purpose \(forms, actions\)",
            lambda m: (
                _plural(m[1], "referencia web omitida", "referencias web omitidas")
                + " a propósito (formularios, acciones)"
            ),
        ),
        (
            r"no path enumeration on (\d+) web origins?",
            lambda m: "sin enumeración de rutas en " + _plural(m[1], "origen web", "orígenes web"),
        ),
    )
)

_REASONS = {
    "not selected": "no seleccionada",
    "the server asked to be queried less": "el servidor pidió que se le consultara menos",
    "no applicable entries": "sin entradas aplicables",
}
_FAILED_REQUESTS = re.compile(r"(.*; )?(\d+) failed requests")


def state(value: object, es: bool) -> str:
    text = str(value if value is not None else "—")
    return STATES.get(text, text) if es else text


def operation(value: object, es: bool) -> str:
    """State of an operation or run; Spanish takes the feminine of "operación" and "ejecución"."""
    if es and value == "skipped":
        return "omitida"
    return state(value, es)


def scope(value: str, es: bool) -> str:
    return SCOPE.get(value, value) if es else value


def context(value: str, es: bool) -> str:
    return CONTEXT.get(value, value) if es else value


def gap(value: str, es: bool) -> str:
    if es:
        for pattern, render in _GAPS:
            found = pattern.fullmatch(value)
            if found:
                return render(found)
    return value


def reason(value: str | None, es: bool) -> str | None:
    if not value or not es:
        return value
    if value in _REASONS:
        return _REASONS[value]
    found = _FAILED_REQUESTS.fullmatch(value)
    if found:
        return (found[1] or "") + f"{found[2]} solicitudes fallidas"
    return value


_TITLES: Sequence[tuple[re.Pattern[str], Callable[[re.Match[str]], str]]] = tuple(
    (re.compile(pattern, re.DOTALL), render)
    for pattern, render in (
        (
            r"TLS certificate on tcp/(\d+): CN (.*?)(?:; names (.*?))?"
            r"; (?:subject equals issuer|issuer (.*))",
            lambda m: (
                f"Certificado TLS en tcp/{m[1]}: CN {m[2]}"
                + (f"; nombres {m[3]}" if m[3] else "")
                + (f"; emisor {m[4]}" if m[4] else "; el sujeto coincide con el emisor")
            ),
        ),
        (
            r"HTTP server on tcp/(\d+) declares (.*)",
            lambda m: f"Servidor HTTP en tcp/{m[1]} declara {m[2]}",
        ),
        (
            r"(.+) banner on tcp/(\d+) declares (.*)",
            lambda m: f"Banner {m[1]} en tcp/{m[2]} declara {m[3]}",
        ),
        (
            r"responses on tcp/(\d+) mention other host names: (.*)",
            lambda m: f"las respuestas en tcp/{m[1]} mencionan otros nombres de host: {m[2]}",
        ),
        (
            r"tcp/(\d+) was open in an older import but not in scan #(\d+)",
            lambda m: (
                f"tcp/{m[1]} estaba abierto en una importación anterior, "
                f"pero no en el escaneo #{m[2]}"
            ),
        ),
        (r"(.+) on tcp/(\d+)", lambda m: f"{m[1]} en tcp/{m[2]}"),
    )
)


def title(value: str, es: bool) -> str:
    """Translate the fixed wording of an observation title; the values inside stay as they are."""
    if es:
        for pattern, render in _TITLES:
            found = pattern.fullmatch(value)
            if found:
                return render(found)
    return value
