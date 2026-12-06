"""Parse Gobuster directory-mode text output."""

import re
from urllib.parse import urlsplit

from zeroscope.core.observations import ImportDataError, Observations, WebResource

# Gobuster up to 3.6 prints "/admin"; 3.8 prints "admin" padded, without the slash. A word can
# contain spaces, so the path is everything before the status.
LINE = re.compile(
    r"^(?P<path>(?![\[(]).+?)\s+\(Status:\s*(?P<status>\d{3})\)"
    r"\s+\[Size:\s*(?P<size>\d+)\](?:\s+\[-->\s*(?P<redirect>.*?)\])?\s*$"
)
CLEAR_LINE = "\x1b[2K"
BANNER = ("=", "Gobuster", "by ", "[+] ", "Progress:", "Starting gobuster", "Finished")
ABSOLUTE_URL = re.compile(r"[A-Za-z][A-Za-z0-9+.\-]*://")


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


def parse(data: bytes, base_url: str, *, allow_empty: bool = False) -> Observations:
    base_url = validate_url(base_url)
    try:
        text = data.decode("utf-8-sig")
    except UnicodeError as exc:
        raise ImportDataError("Gobuster output must be UTF-8.") from exc
    observations = Observations()
    # Only a line feed ends a result: str.splitlines() would also split a redirect target that
    # contains U+2028 or U+0085, which a server controls.
    for line in text.split("\n"):
        line = line.strip().removeprefix(CLEAR_LINE).strip()
        if not line:
            continue
        match = LINE.fullmatch(line)
        if not match or ABSOLUTE_URL.match(match["path"].lstrip("/")):
            # Results are matched first: a discovered word may look like banner text.
            if line.startswith(BANNER):
                continue
            raise ImportDataError(f"Unsupported or incomplete Gobuster line: {line[:160]}")
        status = int(match["status"])
        if not 100 <= status <= 599:
            raise ImportDataError("Invalid HTTP status in Gobuster output.")
        # Every reported word is a path within the supplied base, never a new authority.
        path = "/" + match["path"].lstrip("/")
        observations.resources.append(
            WebResource(
                url=base_url.rstrip("/") + path.replace(" ", "%20"),
                path=path,
                status=status,
                size=int(match["size"]),
                redirect=match["redirect"],
            )
        )
    if not observations.resources and not allow_empty:
        raise ImportDataError("No Gobuster results found.")
    return observations
