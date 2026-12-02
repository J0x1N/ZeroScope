"""Parse Gobuster directory-mode text output."""

import re
from urllib.parse import urlsplit

from zeroscope.core.observations import ImportDataError, Observations, WebResource

LINE = re.compile(
    r"^(?P<path>/\S*)\s+\(Status:\s*(?P<status>\d{3})\)"
    r"\s+\[Size:\s*(?P<size>\d+)\](?:\s+\[-->\s*(?P<redirect>.*?)\])?\s*$"
)


def validate_url(url: str, *, allow_query: bool = False) -> str:
    try:
        parsed = urlsplit(url)
        if (
            parsed.scheme.lower() not in ("http", "https")
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or (parsed.query and not allow_query)
            or parsed.fragment
            or any(character.isspace() or ord(character) < 32 for character in url)
            or parsed.port is not None
            and not 1 <= parsed.port <= 65535
        ):
            raise ValueError("Invalid URL")
    except ValueError as exc:
        raise ImportDataError("Invalid HTTP(S) URL or unsupported URL components.") from exc
    return url


def parse(data: bytes, base_url: str) -> Observations:
    base_url = validate_url(base_url)
    try:
        text = data.decode("utf-8-sig")
    except UnicodeError as exc:
        raise ImportDataError("Gobuster output must be UTF-8.") from exc
    observations = Observations()
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith(
            ("=", "Gobuster", "by ", "[+] ", "Progress:", "Starting gobuster", "Finished")
        ):
            continue
        match = LINE.fullmatch(line)
        if not match:
            raise ImportDataError(f"Unsupported or incomplete Gobuster line: {line[:160]}")
        status = int(match["status"])
        if not 100 <= status <= 599:
            raise ImportDataError("Invalid HTTP status in Gobuster output.")
        path = match["path"]
        # A leading slash is a path within the supplied base, never a new authority.
        url = base_url.rstrip("/") + "/" + path.lstrip("/")
        observations.resources.append(
            WebResource(
                url=url,
                path=path,
                status=status,
                size=int(match["size"]),
                redirect=match["redirect"],
            )
        )
    if not observations.resources:
        raise ImportDataError("No Gobuster results found.")
    return observations
