"""Parse locally saved HTTP response bytes, including redirect chains."""

import re
from urllib.parse import urljoin

from zeroscope.core.observations import ImportDataError, Observations, WebResource
from zeroscope.parsers.gobuster import validate_url

STATUS = re.compile(rb"HTTP/(?:1\.[01]|2|3)(?:\.[0-9]+)?[ \t]+([1-5][0-9]{2})(?:[ \t]+[^\r\n]*)?")
HEADER = re.compile(rb"([!#$%&'*+.^_`|~0-9A-Za-z-]+):[ \t]*(.*)")


def parse(data: bytes, url: str | None = None, *, headers_only: bool = False) -> Observations:
    if url is not None:
        validate_url(url, allow_query=True)
    observations = Observations()
    remaining = data
    while True:
        separator = remaining.find(b"\r\n\r\n")
        separator_len = 4
        if separator < 0:
            separator = remaining.find(b"\n\n")
            separator_len = 2
        if separator < 0:
            raise ImportDataError("HTTP response has incomplete headers.")
        lines = remaining[:separator].splitlines()
        match = STATUS.fullmatch(lines[0]) if lines else None
        if match is None:
            raise ImportDataError("Invalid HTTP status line.")
        headers: list[tuple[str, str]] = []
        for line in lines[1:]:
            header = HEADER.fullmatch(line)
            if not header:
                raise ImportDataError("Invalid HTTP header.")
            headers.append((header[1].decode("ascii"), header[2].decode("latin-1")))
        status = int(match[1])
        body = remaining[separator + separator_len :]
        location = next((v for k, v in headers if k.lower() == "location"), None)
        content_type = next((v for k, v in headers if k.lower() == "content-type"), None)
        # curl -i -L emits consecutive headers; only follow a block after a bodyless response.
        chained = (100 <= status < 200 or 300 <= status < 400) and body.startswith(b"HTTP/")
        lengths = [v for k, v in headers if k.lower() == "content-length"]
        encodings = [
            v for k, v in headers if k.lower() in ("transfer-encoding", "content-encoding")
        ]
        if (
            lengths
            and not chained
            and not encodings
            and status not in (204, 304)
            and not headers_only
        ):
            if len(set(lengths)) != 1 or not lengths[0].isdigit():
                raise ImportDataError("Invalid or conflicting Content-Length headers.")
            if len(body) < int(lengths[0]):
                raise ImportDataError("HTTP response body is incomplete.")
        observations.resources.append(
            WebResource(
                url=url,
                path=None,
                status=status,
                size=None if chained or headers_only else len(body),
                redirect=location,
                content_type=content_type,
                headers=headers,
                body=None if headers_only else b"" if chained else body,
            )
        )
        if not chained:
            break
        if 300 <= status < 400:
            if url is not None and location:
                try:
                    candidate = urljoin(url, location)
                    url = validate_url(candidate, allow_query=True)
                except (ImportDataError, ValueError):
                    url = None
            else:
                url = None
        remaining = body
    return observations
