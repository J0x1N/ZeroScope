"""Independent deterministic rules; each produces descriptive facts, not assessments."""

from collections import defaultdict
from collections.abc import Callable, Iterable
from typing import Any

from zeroscope.findings.model import Finding, canonical

Record = dict[str, Any]
Snapshot = dict[str, list[Record]]
Rule = Callable[[Snapshot], Iterable[Finding]]


def grouped(records: Iterable[Record], fields: tuple[str, ...]) -> dict[tuple, list[Record]]:
    groups: dict[tuple, list[Record]] = defaultdict(list)
    for record in records:
        groups[tuple(record.get(field) for field in fields)].append(record)
    return dict(groups)


def make(
    rule: str,
    key: tuple,
    rows: list[Record],
    category: str,
    title: str,
    description: str,
    service: str | None = None,
) -> Finding:
    return Finding(
        rule,
        key,
        rows[0].get("target"),
        service,
        category,
        title,
        description,
        sorted(rows, key=canonical),
    )


def open_ports(data: Snapshot) -> Iterable[Finding]:
    """Group explicitly open Nmap ports by address and protocol."""
    for key, rows in grouped(
        (r for r in data["ports"] if r["state"] == "open"), ("target", "protocol")
    ).items():
        yield make(
            "open_ports",
            key,
            rows,
            "observed",
            "Open ports",
            "Ports explicitly reported open, grouped by address and protocol.",
        )


def identified_services(data: Snapshot) -> Iterable[Finding]:
    """Record each reported service, product and version for its port."""
    for key, rows in grouped(
        (r for r in data["ports"] if r["service"]), ("target", "protocol", "number", "service")
    ).items():
        labels = any(row.get("port_based_label") for row in rows)
        probed = any(row.get("service_method") == "probed" for row in rows)
        unknown = any(row.get("service_method") == "unknown" for row in rows)
        mixed = probed and not all(row.get("service_method") == "probed" for row in rows)
        yield make(
            "identified_services",
            key,
            rows,
            "observed",
            (
                "Reported service including port-based labels"
                if labels
                else "Reported service; mixed or unknown methods"
                if mixed or unknown
                else "Nmap probe-reported service"
                if probed
                else "Identified service"
            ),
            (
                "Service names include port-based labels and may not identify the actual service."
                if labels
                else "Source identification methods differ or were not reported; inspect evidence."
                if mixed or unknown
                else "Nmap reports identification by probes; verify the original evidence."
                if probed
                else "Reported service, product and version; port state is retained."
            ),
            key[3],
        )


def missing_versions(data: Snapshot) -> Iterable[Finding]:
    """Record identified services for which no version was reported."""
    for key, rows in grouped(
        (r for r in data["ports"] if r["service"] and not r["version"]),
        ("target", "protocol", "number", "service"),
    ).items():
        yield make(
            "missing_versions",
            key,
            rows,
            "incomplete",
            "Service version not reported",
            "The imported service observation does not include a version.",
            key[3],
        )


WEB_NAMES = frozenset({"http", "https", "http-alt", "https-alt", "ssl/http"})


def multiple_web(data: Snapshot) -> Iterable[Finding]:
    """Flag multiple distinct explicitly named open web-service ports on one address."""
    for key, rows in grouped(
        (
            r
            for r in data["ports"]
            if r["state"] == "open" and (r["service"] or "").lower() in WEB_NAMES
        ),
        ("target", "import_id"),
    ).items():
        if len({(r["protocol"], r["number"]) for r in rows}) > 1:
            labels = any(row.get("port_based_label") for row in rows)
            yield make(
                "multiple_web",
                key,
                rows,
                "observed",
                "Multiple web port labels" if labels else "Multiple reported web services",
                (
                    "Distinct open ports have web-like labels; actual services are not verified."
                    if labels
                    else "Distinct open ports report recognized web service names."
                ),
                ", ".join(sorted({r["service"] for r in rows})),
            )


def hostnames(data: Snapshot) -> Iterable[Finding]:
    """Record each hostname explicitly supplied for an address."""
    for key, rows in grouped(data["hostnames"], ("target", "name")).items():
        yield make(
            "hostnames",
            key,
            rows,
            "observed",
            "Reported hostname",
            "Hostname supplied by the imported result; no DNS lookup was performed.",
        )


def web_domains(data: Snapshot) -> Iterable[Finding]:
    """Record hostnames or IP literals present in imported web URLs."""
    for key, rows in grouped((r for r in data["resources"] if r["target"]), ("target",)).items():
        yield make(
            "web_domains",
            key,
            rows,
            "observed",
            "Host in web URL",
            "The hostname or IP literal appears in a stored URL; no DNS lookup was made.",
        )


def web_paths(data: Snapshot) -> Iterable[Finding]:
    """Record reported web paths and URLs, including paths in URLs."""
    for key, rows in grouped(
        (r for r in data["resources"] if r["path"] or r["url"]), ("target", "resource_key", "path")
    ).items():
        yield make(
            "web_paths",
            key,
            rows,
            "observed",
            "Web resource",
            "A URL or path reported in a local import.",
        )


def http_status(data: Snapshot) -> Iterable[Finding]:
    """Record HTTP statuses by resource."""
    for key, rows in grouped(data["resources"], ("target", "resource_key", "status")).items():
        yield make(
            "http_status",
            key,
            rows,
            "observed",
            "HTTP status observed",
            "Status code recorded for this resource.",
        )


def redirects(data: Snapshot) -> Iterable[Finding]:
    """Record reported redirect locations without following them."""
    for key, rows in grouped(
        (r for r in data["resources"] if r["redirect"]),
        ("target", "resource_key", "redirect"),
    ).items():
        yield make(
            "redirects",
            key,
            rows,
            "observed",
            "Redirect observed",
            "A redirect location was recorded; it was not followed by ZeroScope.",
        )


STANDARD_HEADERS = frozenset(
    {
        "accept-ranges",
        "age",
        "allow",
        "cache-control",
        "connection",
        "content-encoding",
        "content-language",
        "content-length",
        "content-location",
        "content-range",
        "content-type",
        "date",
        "etag",
        "expires",
        "last-modified",
        "link",
        "location",
        "retry-after",
        "server",
        "set-cookie",
        "strict-transport-security",
        "transfer-encoding",
        "vary",
        "via",
        "www-authenticate",
        "content-security-policy",
        "access-control-allow-origin",
    }
)


def http_headers(data: Snapshot) -> Iterable[Finding]:
    """Label headers against a documented, non-exhaustive common-name list."""
    for key, rows in grouped(data["headers"], ("target", "resource_key", "name", "value")).items():
        label = "common standard" if key[2].lower() in STANDARD_HEADERS else "other/custom"
        yield make(
            "http_headers",
            key,
            rows,
            "observed",
            "HTTP header",
            f"Header name classified as {label} using a non-exhaustive list.",
        )


def nse_text(data: Snapshot) -> Iterable[Finding]:
    """Retain NSE textual output as data, not a vulnerability assessment."""
    for key, rows in grouped(
        data["scripts"], ("target", "protocol", "number", "name", "output")
    ).items():
        yield make(
            "nse_text",
            key,
            rows,
            "observed",
            "NSE text",
            "Text reported by an NSE script, without interpretation.",
            rows[0]["service"],
        )


def incomplete(data: Snapshot) -> Iterable[Finding]:
    """Record missing URL context and missing service identification."""
    for record in data["resources"]:
        if not record["url"] or not record["target"]:
            key = (record["import_id"], record["id"])
            yield make(
                "incomplete",
                key,
                [record],
                "incomplete",
                "Resource URL not provided",
                "The imported HTTP resource has no associated URL.",
            )
    for key, rows in grouped(
        (r for r in data["ports"] if not r["service"]), ("target", "protocol", "number")
    ).items():
        yield make(
            "incomplete",
            ("service", *key),
            rows,
            "incomplete",
            "Service not identified",
            "The imported port observation does not include a service name.",
        )


def duplicates(data: Snapshot) -> Iterable[Finding]:
    """Record repeated identical facts; imports themselves remain unchanged."""
    specifications = {
        "hosts": ("target", "state"),
        "ports": ("target", "protocol", "number", "state", "service", "product", "version"),
        "hostnames": ("target", "name"),
        "resources": (
            "target",
            "resource_key",
            "path",
            "status",
            "size",
            "redirect",
            "content_type",
        ),
        "headers": ("target", "resource_key", "name", "value"),
        "scripts": ("target", "protocol", "number", "name", "output"),
    }
    for kind, fields in specifications.items():
        for key, rows in grouped(data[kind], fields).items():
            if len({(r["import_id"], r["id"]) for r in rows}) > 1:
                yield make(
                    "duplicates",
                    (kind, *key),
                    rows,
                    "duplicate",
                    "Repeated observation",
                    "The same normalized fields occur in multiple source records.",
                    rows[0].get("service"),
                )


def comparison_groups(data: Snapshot) -> Iterable[tuple]:
    """Group explicit observations by key and import for the comparison rules."""
    specs = (
        ("hosts", ("target",), ("state",)),
        ("ports", ("target", "protocol", "number"), ("state", "service", "product", "version")),
        ("resources", ("target", "url"), ("status",)),
    )
    for kind, key_fields, value_fields in specs:
        records = data[kind]
        if kind == "resources":
            records = [r for r in records if r["url"]]
        for key, rows in grouped(records, key_fields).items():
            imports = grouped(rows, ("import_id",))
            if len(imports) < 2:
                continue
            signatures = {
                import_key[0]: {
                    field: {canonical(r[field]) for r in values if r[field] not in (None, "")}
                    for field in value_fields
                }
                for import_key, values in imports.items()
            }

            yield kind, key, rows, imports, signatures, value_fields


def contradictions(data: Snapshot) -> Iterable[Finding]:
    """Report differing explicitly present values across imports."""
    for kind, key, rows, _, signatures, fields in comparison_groups(data):
        if kind == "resources":
            continue
        if any(
            len(
                {
                    frozenset(signature[field])
                    for signature in signatures.values()
                    if signature[field]
                }
            )
            > 1
            for field in fields
        ):
            yield make(
                "contradictions",
                (kind, *key),
                rows,
                "contradictory",
                "Different reported values",
                "The same key has different explicit values across imports; "
                "this does not establish a simultaneous conflict.",
                rows[0].get("service"),
            )


def tls_negotiation(data: Snapshot) -> Iterable[Finding]:
    """Record negotiated TLS parameters without judging their security."""
    for key, rows in grouped(data.get("tls", []), ("target", "port")).items():
        yield make(
            "tls_negotiation",
            key,
            rows,
            "observed",
            "TLS negotiation observed",
            "Protocol, cipher and certificate hash were recorded; "
            "certificate trust was not checked.",
        )


def changes(data: Snapshot) -> Iterable[Finding]:
    """Compare consecutive imports containing a key; import order is not scan time."""
    for kind, key, _, imports, signatures, fields in comparison_groups(data):
        ordered = sorted(signatures)
        for before, after in zip(ordered, ordered[1:]):
            if any(
                signatures[before][field]
                and signatures[after][field]
                and signatures[before][field] != signatures[after][field]
                for field in fields
            ):
                pair = imports[(before,)] + imports[(after,)]
                yield make(
                    "changes",
                    (kind, *key, before, after),
                    pair,
                    "changed",
                    "Values changed between imports",
                    "Explicit values differ between successive imports containing "
                    "this key; import order is not scan time.",
                    pair[0].get("service"),
                )


RULES: tuple[Rule, ...] = (
    open_ports,
    identified_services,
    missing_versions,
    multiple_web,
    hostnames,
    web_domains,
    web_paths,
    http_status,
    redirects,
    http_headers,
    nse_text,
    tls_negotiation,
    incomplete,
    duplicates,
    contradictions,
    changes,
)
