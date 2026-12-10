"""Labels and grouping shared by the console and Markdown renderers."""

from collections import Counter

from zeroscope.overview.model import CoverageRow, Overview, PortRow

ATTENTION = (
    "failed",
    "timeout",
    "interrupted",
    "partial",
    "pending",
    "not run",
    "omitted",
    "skipped",
)


def service_status(row: PortRow, language: str = "en") -> str:
    es = language == "es"
    if row.confirmed and row.source == "Nmap probe + portmapper list":
        return "Según el registro RPC" if es else "RPC registry declared"
    if row.confirmed and (
        row.source == "Nmap probe" or (row.source == "Nmap probe + TLS" and row.service != "tls")
    ):
        return "Según Nmap" if es else "Nmap reported"
    if row.confirmed:
        return "Protocolo confirmado" if es else "Protocol confirmed"
    if row.tentative:
        return "Tentativo" if es else "Tentative"
    if row.reported:
        return "Según la importación" if es else "Import reported"
    if row.source == "port label" and row.service:
        return "Etiqueta de puerto" if es else "Port label"
    return "Desconocido" if es else "Unknown"


def service_tone(row: PortRow) -> str:
    """Distinguish protocol evidence from tool reports and conventional port labels."""
    return {
        "Protocol confirmed": "success",
        "Tentative": "warning",
        "Unknown": "neutral",
        "Port label": "neutral",
    }.get(service_status(row), "info")


def operation_tone(status: str) -> str:
    return {
        "completed": "success",
        "failed": "danger",
        "timeout": "danger",
        "partial": "warning",
        "interrupted": "warning",
        "pending": "warning",
        "running": "info",
        "dry run": "info",
    }.get(status, "neutral")


def recorded_steps(data: Overview) -> list[CoverageRow]:
    # These synthetic rows describe scope. They are already presented as coverage limits.
    return [r for r in data.coverage if r.step not in {"UDP ports", "TCP ports beyond tcp-basic"}]


def operation_summary(data: Overview) -> tuple[Counter[str], dict[tuple[str, str], list[str]]]:
    """Keep request counts apart from the operation ledger, which may summarize those requests."""
    steps = [row for row in recorded_steps(data) if not row.earlier]
    counts = Counter(row.status for row in steps)
    exceptions: dict[tuple[str, str], list[str]] = {}
    for row in steps:
        if row.status != "completed":
            exceptions.setdefault((row.status, row.detail), []).append(row.step)
    for item in data.run.operations:
        status = str(item.get("status", "unknown"))
        if status == "completed":
            continue
        label = f"{item.get('kind', '?')} {item.get('transport', 'tcp')}/{item.get('port', '?')}"
        reason = str(item.get("reason") or "")
        labels = exceptions.setdefault((status, reason), [])
        if label not in labels:
            labels.append(label)
    exceptions = dict(
        sorted(
            exceptions.items(),
            key=lambda group: (
                ATTENTION.index(group[0][0]) if group[0][0] in ATTENTION else len(ATTENTION)
            ),
        )
    )
    return counts, exceptions
