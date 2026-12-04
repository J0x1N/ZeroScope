"""Parse Nmap XML without resolving DTDs or entities."""

from ipaddress import ip_address
from xml.etree.ElementTree import ParseError

from defusedxml import ElementTree
from defusedxml.common import DefusedXmlException

from zeroscope.core.observations import Host, ImportDataError, Observations, Port


def parse(data: bytes) -> Observations:
    try:
        root = ElementTree.fromstring(data, forbid_entities=True, forbid_external=True)
    except (ParseError, DefusedXmlException, ValueError) as exc:
        raise ImportDataError(f"Invalid or unsafe Nmap XML: {exc}") from exc
    if root.tag != "nmaprun":
        raise ImportDataError("Expected an Nmap XML document.")
    finished = root.find("./runstats/finished")
    if finished is None or finished.get("exit") != "success":
        raise ImportDataError("Nmap XML does not contain a successful completed run.")
    observations = Observations(
        source_tool_version=root.get("version"), source_arguments=root.get("args")
    )
    for element in root.findall("host"):
        state = element.find("status")
        if state is None or not state.get("state"):
            raise ImportDataError("Nmap host is missing its state.")
        host = Host(state=state.get("state", ""))
        for address in element.findall("address"):
            kind, value = address.get("addrtype"), address.get("addr")
            if kind in ("ipv4", "ipv6"):
                try:
                    parsed = ip_address(value or "")
                except ValueError as exc:
                    raise ImportDataError(f"Invalid Nmap IP address: {value}") from exc
                if parsed.version != (4 if kind == "ipv4" else 6):
                    raise ImportDataError("Nmap address type does not match IP address.")
                host.addresses.append((kind, str(parsed)))
        if not host.addresses:
            raise ImportDataError("Nmap host has no IPv4 or IPv6 address.")
        for item in element.findall("./hostnames/hostname"):
            if not item.get("name"):
                raise ImportDataError("Nmap hostname is empty.")
            host.hostnames.append(item.get("name", ""))
        host.scripts = _scripts(element.findall("./hostscript/script"))
        for item in element.findall("./ports/port"):
            state_element = item.find("state")
            protocol = item.get("protocol")
            try:
                number = int(item.get("portid", ""))
            except ValueError as exc:
                raise ImportDataError("Invalid Nmap port number.") from exc
            if not 0 <= number <= 65535 or not protocol or state_element is None:
                raise ImportDataError("Nmap port is incomplete.")
            port_state = state_element.get("state")
            if not port_state:
                raise ImportDataError("Nmap port state is missing.")
            service = item.find("service")
            method = service.get("method") if service is not None else None
            if method not in ("table", "probed"):
                method = None
            confidence_text = service.get("conf") if service is not None else None
            confidence = None
            if (
                confidence_text
                and len(confidence_text) <= 2
                and confidence_text.isascii()
                and confidence_text.isdigit()
            ):
                number_value = int(confidence_text)
                if 0 <= number_value <= 10:
                    confidence = number_value
            host.ports.append(
                Port(
                    protocol=protocol,
                    number=number,
                    state=port_state,
                    service=service.get("name") if service is not None else None,
                    product=service.get("product") if service is not None else None,
                    version=service.get("version") if service is not None else None,
                    scripts=_scripts(item.findall("script")),
                    service_method=method,
                    service_confidence=confidence,
                )
            )
        observations.hosts.append(host)
    return observations


def _scripts(items) -> list[tuple[str, str]]:
    scripts = []
    for item in items:
        if item.get("id") is None or item.get("output") is None:
            raise ImportDataError("Nmap script is missing its id or output.")
        scripts.append((item.get("id"), item.get("output")))
    return scripts
