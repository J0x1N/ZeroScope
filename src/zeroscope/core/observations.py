"""Normalized, source-associated observations produced by local importers."""

from dataclasses import dataclass, field


@dataclass
class Port:
    protocol: str
    number: int
    state: str
    service: str | None = None
    product: str | None = None
    version: str | None = None
    scripts: list[tuple[str, str]] = field(default_factory=list)
    service_method: str | None = None
    service_confidence: int | None = None


@dataclass
class Host:
    state: str
    addresses: list[tuple[str, str]] = field(default_factory=list)
    hostnames: list[str] = field(default_factory=list)
    ports: list[Port] = field(default_factory=list)
    scripts: list[tuple[str, str]] = field(default_factory=list)


@dataclass
class WebResource:
    url: str | None
    path: str | None
    status: int
    size: int | None = None
    redirect: str | None = None
    content_type: str | None = None
    headers: list[tuple[str, str]] = field(default_factory=list)
    body: bytes | None = None
    method: str | None = None  # known only for imported captures
    parameters: tuple[str, ...] = ()  # names sent with the captured request; never values


@dataclass
class TLSObservation:
    target: str
    port: int
    protocol: str
    cipher: str
    certificate_sha256: str


@dataclass
class ServiceObservation:
    """Server-supplied attributes returned by one descriptive query; never verified claims."""

    target: str
    port: int
    probe: str
    attributes: list[tuple[str, str]]
    transport: str = "tcp"


@dataclass
class Observations:
    hosts: list[Host] = field(default_factory=list)
    resources: list[WebResource] = field(default_factory=list)
    source_tool_version: str | None = None
    source_arguments: str | None = None
    tls: list[TLSObservation] = field(default_factory=list)
    services: list[ServiceObservation] = field(default_factory=list)


class ImportDataError(ValueError):
    """The supplied file is not a supported, complete input."""


class DuplicateImportError(ImportDataError):
    """The same bytes, importer and context are already stored."""

    def __init__(self, existing_id: int):
        super().__init__(f"Duplicate import (existing import #{existing_id}).")
        self.existing_id = existing_id
