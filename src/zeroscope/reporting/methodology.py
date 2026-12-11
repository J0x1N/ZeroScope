"""Describe recorded commands and settings without running tools or reading external paths."""

from collections.abc import Callable, Iterable
from urllib.parse import urlsplit, urlunsplit

from zeroscope.reporting import labels
from zeroscope.reporting.runs import RecordedRun, matching_output_imports, output_import_index


def argument(event: dict, flag: str) -> str | None:
    args = event.get("arguments")
    if not isinstance(args, list) or not all(isinstance(item, str) for item in args):
        return None
    for index, value in enumerate(args):
        if value == "--":
            break
        if value == flag and index + 1 < len(args):
            return args[index + 1]
        if value.startswith(flag + "="):
            return value.partition("=")[2]
    return None


def gobuster_extensions(event: dict, es: bool) -> str | None:
    args = event.get("arguments")
    if not isinstance(args, list) or not args or args[0] != "dir":
        return None
    if not all(isinstance(item, str) for item in args):
        return None
    configured = set()
    for index, value in enumerate(args):
        if value == "--":
            break
        option, equals, attached = value.partition("=")
        if option in ("--extensions", "-x"):
            extensions = attached if equals else next(iter(args[index + 1 : index + 2]), "")
            if not extensions or extensions.startswith("-"):
                return None
            configured.add(extensions)
    if len(configured) > 1:
        return None
    if configured:
        extensions = next(iter(configured))
        if event.get("status") != "completed" or event.get("return_code") != 0:
            note = (
                "configuradas; cobertura no confirmada"
                if es
                else "configured; coverage unconfirmed"
            )
            return f"{extensions} ({note})"
        return extensions
    return (
        "Ninguna explícita. Solo constan las entradas literales de la lista."
        if es
        else "None specified. Only the literal entries in the list are recorded."
    )


def web_method(event: dict) -> str | None:
    if method := argument(event, "--request"):
        return method
    args = event.get("arguments")
    if isinstance(args, list) and args:
        if "--head" in args:
            return "HEAD"
        # A recorded curl invocation without a method option uses HTTP GET.
        return "GET"
    return None


def recorded_web_methods(events: Iterable[dict], imports: Iterable[dict]) -> dict[int, str]:
    """Recover a missing HTTP method from the audit output that matches the original import."""
    by_output = output_import_index(imports)
    candidates: dict[int, set[str]] = {}
    for event in events:
        if event.get("tool") == "curl" and event.get("url"):
            method = web_method(event)
        elif event.get("tool") == "gobuster" and event.get("operation") == "directories":
            method = argument(event, "--method")
        else:
            continue
        if method:
            for identifier in matching_output_imports(event, by_output):
                candidates.setdefault(identifier, set()).add(method)
    return {i: next(iter(methods)) for i, methods in candidates.items() if len(methods) == 1}


def sections(
    run: RecordedRun,
    es: bool,
    show_url: Callable[[object], str],
    web_records: Iterable[dict],
) -> list[tuple[str, list[list[object]]]]:
    def label(spanish: str, english: str) -> str:
        return spanish if es else english

    missing = label("No registrado", "Not recorded")

    def row(spanish: str, english: str, value: object) -> list[object]:
        return [label(spanish, english), missing if value is None or value == "" else value]

    def distinct(values) -> str | None:
        found = dict.fromkeys(str(value) for value in values if value is not None and value != "")
        return ", ".join(found) or None

    summary = run.event
    discovery = summary.get("discovery") or {}
    settings = summary.get("settings")
    settings = settings if isinstance(settings, dict) else {}
    limits = summary.get("load")
    limits = limits if isinstance(limits, dict) else {}
    nmap = [
        event
        for event in run.tool_events
        if event.get("tool") == "nmap"
        and not str(event.get("operation", "")).startswith(("version", "script"))
    ]
    detection = settings.get("service_detection")
    nmap_rows = [
        row(
            "Versión",
            "Version",
            distinct([discovery.get("tool_version"), *(event.get("version") for event in nmap)]),
        ),
        row("Perfil", "Profile", summary.get("profile")),
        row("Intervalos TCP examinados", "TCP ranges examined", discovery.get("examined_ports")),
        row(
            "Detección de servicios configurada",
            "Service detection configured",
            label("Activada", "Enabled")
            if detection is True
            else label("Desactivada", "Disabled")
            if detection is False
            else None,
        ),
        row(
            "Tasa registrada (sondas/s)",
            "Recorded rate (probes/s)",
            distinct(argument(e, "--max-rate") for e in nmap) or limits.get("max_rate"),
        ),
        row(
            "Paralelismo registrado",
            "Recorded parallelism",
            distinct(argument(e, "--max-parallelism") for e in nmap)
            or limits.get("nmap_parallelism"),
        ),
    ]
    result = [("Nmap", nmap_rows)]

    for event in run.tool_events:
        if event.get("tool") != "gobuster" or event.get("operation") != "directories":
            continue
        wordlist = event.get("wordlist")
        wordlist = wordlist if isinstance(wordlist, dict) else {}
        origin = show_url(event.get("url"))
        rows = [
            row("Origen", "Origin", origin),
            row("Versión", "Version", event.get("version")),
            row("Ruta de la lista original", "Original wordlist path", wordlist.get("path")),
            row("Entradas de la lista usada", "Entries in the list used", event.get("entries")),
            row("Método HTTP", "HTTP method", argument(event, "--method")),
            row("Extensiones", "Extensions", gobuster_extensions(event, es)),
            row("Hilos", "Threads", argument(event, "--threads")),
            row("Espera por hilo", "Delay per thread", argument(event, "--delay")),
            row("Timeout HTTP", "HTTP timeout", argument(event, "--timeout")),
            row("Límite del proceso (s)", "Process timeout (s)", event.get("timeout_seconds")),
            row(
                "Códigos excluidos explícitos",
                "Explicit excluded codes",
                argument(event, "--status-codes-blacklist"),
            ),
            row("Solicitudes realizadas", "Requests sent", event.get("requests_sent")),
            row(
                "Resultado del proceso",
                "Process outcome",
                labels.operation(event["status"], es)
                if isinstance(event.get("status"), str)
                else None,
            ),
            row("Código de salida", "Exit code", event.get("return_code")),
            row("Error registrado", "Recorded error", event.get("error")),
        ]
        result.append(("Gobuster", rows))

    gobuster_steps = [
        step
        for attempt in run.attempts
        for step in attempt.get("steps", [])
        if step["step"].casefold().startswith("gobuster")
    ]
    if gobuster_steps:
        result.append(
            (
                label("Cobertura de Gobuster", "Gobuster coverage"),
                [
                    [
                        step["step"],
                        labels.operation(step["status"], es)
                        + (f" · {step['detail']}" if step.get("detail") else ""),
                    ]
                    for step in gobuster_steps
                ],
            )
        )

    web = [event for event in run.tool_events if event.get("tool") == "curl" and event.get("url")]
    web_records = tuple(web_records)

    def origin(url: object) -> str:
        shown = show_url(url)
        parts = urlsplit(shown)
        return urlunsplit((parts.scheme, parts.netloc, "", "", "")) if parts.netloc else shown

    metadata_only = settings.get("metadata_only")
    result.append(
        (
            "Web",
            [
                row(
                    "Orígenes con consulta registrada",
                    "Origins with recorded requests",
                    distinct(
                        origin(event["url"]) for event in (*web, *web_records) if event.get("url")
                    ),
                ),
                row(
                    "Métodos registrados",
                    "Recorded methods",
                    distinct(
                        [
                            *(web_method(event) for event in web),
                            *(item.get("request_method") for item in web_records),
                        ]
                    ),
                ),
                row(
                    "Adquisición de contenido",
                    "Content acquisition",
                    (
                        label("Solo metadatos", "Metadata only")
                        if metadata_only is True
                        else label(
                            "Retención según la operación y la evidencia guardada",
                            "Retention depends on the operation and stored evidence",
                        )
                        if metadata_only is False
                        else None
                    ),
                ),
            ],
        )
    )
    protocols = ("greeting", "tls", "starttls", "smb", "netbios", "dns", "ldap", "rdp", "rpc")
    steps = list(
        dict.fromkeys(
            (step["step"], step["status"])
            for attempt in run.attempts
            for step in attempt.get("steps", [])
            if step["step"].casefold().startswith(protocols)
            and step["status"] in {"completed", "no response"}
        )
    )
    if steps:
        result.append(
            (
                label("Consultas de otros protocolos", "Other protocol queries"),
                [[step, labels.operation(status, es)] for step, status in steps],
            )
        )
    return result
