"""Closed descriptive DNS and LDAP queries sent only to the authorized IP."""

import base64
import binascii
import re
from pathlib import Path

from zeroscope.core.observations import ImportDataError, Observations, ServiceObservation
from zeroscope.execution import process
from zeroscope.execution.nmap import ExecutionError, Result
from zeroscope.execution.nmap import plan as ip_plan
from zeroscope.reporting.audit import record_event
from zeroscope.storage.database import workspace_root

TOOLS = {"dns": "dig", "ldap": "ldapsearch"}
VERSION_ARGUMENTS = {"dig": ("-v",), "ldapsearch": ("-VV",)}
VERSION_PATTERNS = {
    "dig": re.compile(r"\bDiG\s+\d+\.\d+"),
    "ldapsearch": re.compile(r"ldapsearch.*?\d+\.\d+\.\d+"),
}
AD_SRV_OPERATIONS = {
    "srv-ldap-dc": "_ldap._tcp.dc._msdcs",
    "srv-kerberos-dc": "_kerberos._tcp.dc._msdcs",
    "srv-ldap-gc": "_ldap._tcp.gc._msdcs",
}
DNS_OPERATIONS = ("reverse", "soa", "ns", *AD_SRV_OPERATIONS)
LDAP_ATTRIBUTES = (
    "namingContexts",
    "defaultNamingContext",
    "rootDomainNamingContext",
    "dnsHostName",
    "serverName",
    "ldapServiceName",
    "domainFunctionality",
    "forestFunctionality",
    "domainControllerFunctionality",
    "isGlobalCatalogReady",
    "supportedLDAPVersion",
    "supportedSASLMechanisms",
    "vendorName",
    "vendorVersion",
)
LABEL = r"(?!-)[A-Za-z0-9_-]{1,63}"
DOMAIN = re.compile(rf"{LABEL}(?:\.{LABEL})*\.?\Z")
TIMEOUT = 20
MAX_ATTRIBUTES = 100
OUTPUT_LIMIT = 8 * 1024 * 1024  # a rootDSE or a few DNS records are tiny


def validate_port(port: int) -> int:
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise ExecutionError("Port must be an integer from 1 to 65535.")
    return port


def validate_domain(domain: str) -> str:
    if len(domain) > 253 or not DOMAIN.fullmatch(domain):
        raise ExecutionError("Domain must be a plain DNS name without spaces or options.")
    return domain


def plan(
    target: str, protocol: str, operation: str, port: int, domain: str | None = None
) -> tuple[str, ...]:
    """Build the exact argument vector; no caller-supplied options are accepted."""
    target = ip_plan(target).target
    port = validate_port(port)
    if protocol == "dns":
        common = (
            "-r",  # ignore ~/.digrc
            f"@{target}",
            "-p",
            str(port),
            "+norecurse",  # the target is never asked to contact third parties
            "+nosearch",
            "+tcp",
            "+time=5",
            "+tries=1",
        )
        if operation == "reverse":
            return (*common, "-x", target)
        if operation in ("soa", "ns") and domain:
            return (*common, validate_domain(domain), operation.upper())
        if operation in AD_SRV_OPERATIONS and domain:
            name = f"{AD_SRV_OPERATIONS[operation]}.{validate_domain(domain).rstrip('.')}"
            if len(name) > 253:
                raise ExecutionError("The complete DNS SRV query name is too long.")
            return (*common, name + ".", "SRV")
    if protocol == "ldap" and operation in ("rootdse", "rootdse-tls"):
        host = f"[{target}]" if ":" in target else target
        secure = operation == "rootdse-tls"
        return (
            "-x",
            "-LLL",
            "-H",
            f"{'ldaps' if secure else 'ldap'}://{host}:{port}",
            # The certificate is recorded by the TLS step; it is not used to trust anything.
            *(("-o", "TLS_REQCERT=never") if secure else ()),
            "-s",
            "base",
            "-b",
            "",
            "-o",
            "nettimeout=5",
            "-l",
            "10",
            "(objectClass=*)",
            *LDAP_ATTRIBUTES,
        )
    raise ExecutionError("Unsupported protocol query.")


def run(
    root: Path,
    target: str | None,
    protocol: str,
    operation: str,
    *,
    port: int | None = None,
    domain: str | None = None,
    tool_version: str | None = None,
    authorized: bool = False,
) -> Result:
    root = workspace_root(root)
    if protocol not in TOOLS:
        raise ExecutionError("Unsupported protocol query.")
    tool = TOOLS[protocol]
    binary = process.locate(tool)
    if operation == "version":
        arguments, timeout = VERSION_ARGUMENTS[tool], process.VERSION_TIMEOUT
    else:
        if authorized is not True:
            raise ExecutionError("Explicit authorization is required.")
        if target is None or port is None:
            raise ExecutionError("Target and port are required.")
        target = ip_plan(target).target
        arguments, timeout = plan(target, protocol, operation, port, domain), TIMEOUT
    # LDAPNOINIT disables ldap.conf and ldaprc so client settings cannot widen the query.
    extra = {"LDAPNOINIT": "1"} if protocol == "ldap" else None
    return process.execute(
        root,
        tool=tool,
        binary=binary,
        arguments=arguments,
        operation=operation,
        target=target,
        timeout=timeout,
        record=record_event,
        tool_version=tool_version,
        authorized=authorized,
        env=process.clean_environment(extra),
        max_output=OUTPUT_LIMIT,
    )


def detect_version(root: Path, target: str | None, protocol: str) -> str:
    tool = TOOLS[protocol]
    result = run(root, target, protocol, "version")
    line = process.version_line(result, VERSION_PATTERNS[tool])
    if not line:
        raise ExecutionError(f"Cannot determine {tool} version: exit code {result.return_code}.")
    return line


def dig_transports(data: bytes) -> set[str]:
    """Transport labels explicitly printed in the saved dig server footers."""
    return {
        label.decode("ascii").lower()
        for label in re.findall(
            rb"^;; SERVER:[^\r\n]+[ \t]\((UDP|TCP)\)[ \t]*\r?$", data, re.MULTILINE
        )
    }


def parse_dig(data: bytes) -> list[tuple[str, str]]:
    text = data.decode("utf-8", errors="replace")
    status = re.search(r"->>HEADER<<-.*?status:\s*([A-Z]+)", text)
    if not status:
        raise ImportDataError("Unsupported or incomplete dig response.")
    attributes = [("status", status[1])]
    section = None
    for line in text.splitlines():
        heading = re.fullmatch(r";; (ANSWER|AUTHORITY|ADDITIONAL) SECTION:", line.strip())
        if heading:
            section = heading[1].lower()
        elif not line.strip():
            section = None
        elif section and not line.startswith(";"):
            attributes.append((section, " ".join(line.split())[:512]))
    return attributes[:MAX_ATTRIBUTES]


def parse_ldif(data: bytes) -> list[tuple[str, str]]:
    """Read only the requested rootDSE attributes from LDIF output."""
    text = data.decode("utf-8", errors="replace").replace("\r\n", "\n")
    text = text.replace("\n ", "")  # unfold continuation lines
    allowed = {name.casefold(): name for name in LDAP_ATTRIBUTES}
    attributes = []
    for line in text.splitlines():
        name, separator, value = line.partition(":")
        if not separator or name.casefold() not in allowed:
            continue
        if value.startswith(":"):
            try:
                value = base64.b64decode(value[1:].strip(), validate=True).decode(
                    "utf-8", errors="replace"
                )
            except (binascii.Error, ValueError) as exc:
                raise ImportDataError("Invalid base64 value in LDAP response.") from exc
        attributes.append((allowed[name.casefold()], value.strip()[:512]))
    if not attributes:
        raise ImportDataError("LDAP response contains no rootDSE attributes.")
    return attributes[:MAX_ATTRIBUTES]


def import_result(
    root: Path,
    target: str,
    protocol: str,
    operation: str,
    port: int,
    result: Result,
) -> process.ImportOutcome:
    if result.return_code != 0:
        raise ExecutionError(
            f"{TOOLS[protocol]} exited with code {result.return_code}; output was retained."
        )
    try:
        attributes = parse_dig(result.stdout) if protocol == "dns" else parse_ldif(result.stdout)
        probe = f"dns-{operation}" if protocol == "dns" else "ldap-rootdse"
        observations = Observations(services=[ServiceObservation(target, port, probe, attributes)])
        context = f"zeroscope:{probe}:{target}:{port}"
        return process.store(root, protocol, result, result.stdout, context, observations)
    except (ImportDataError, OSError, StopIteration) as exc:
        raise ExecutionError(f"{protocol} output could not be imported: {exc}") from exc
