"""Read path wordlists and prepare them for enumeration of one authorized origin.

The wordlist file can live anywhere readable and is only ever opened for reading. Entries are
validated as URL *path* entries, not as file names: characters such as ``@``, ``_``, ``~`` and
leading dots (``.git``, ``.well-known``) are ordinary path text. What is refused is what could
leave the authorized origin or turn enumeration into traversal: absolute URLs, network-path
references (``//host``), query strings and fragments, control characters, backslashes, encoded
separators, and dot segments (``..``) in any percent-encoded or multiply encoded form.

Entries are stored as decoded text, because Gobuster treats each word as decoded path text and
lets Go percent-encode it. Words are never interpreted by a shell or passed as arguments.
"""

import hashlib
import os
import re
import stat
import unicodedata
from collections import Counter
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from urllib.parse import quote, unquote, urlsplit

from zeroscope.execution.nmap import ExecutionError

MAX_SOURCE_BYTES = 512 * 1024 * 1024
MAX_LINE_BYTES = 8192
MAX_ENTRY_CHARS = 2048
DEFAULT_MAX_REQUESTS = 1_000_000
HARD_MAX_REQUESTS = 50_000_000
MAX_REPORTED = 1000
ENCODING_ROUNDS = 4
# The list a scan uses when none is named: dirb's common.txt (about 4,600 entries), which ships
# with Kali. ZEROSCOPE_WORDLIST names another one, or "none" turns the default off.
ENVIRONMENT = "ZEROSCOPE_WORDLIST"
DEFAULT_CANDIDATES = (
    "/usr/share/wordlists/dirb/common.txt",
    "/usr/share/dirb/wordlists/common.txt",
)

REASONS = {
    "traversal": "dot segment or encoded traversal sequence (automated traversal is out of scope)",
    "authority": "absolute URL or network-path reference that would change the authorized origin",
    "query": "query string or fragment is not part of a path entry",
    "control": "control character, NUL or encoded line break",
    "backslash": "backslash is ambiguous in URLs",
    "separator": "encoded slash or backslash cannot be sent as such",
    "encoding": "ambiguous encoding (invalid UTF-8, overlong or repeated percent-encoding)",
    "length": f"entry longer than {MAX_ENTRY_CHARS} characters",
    "empty": "empty path; the origin root is requested by the curl step",
}
CONTROL = re.compile("[\x00-\x1f\x7f-\x9f\u2028\u2029]")
SCHEME_URL = re.compile(r"[A-Za-z][A-Za-z0-9+.\-]*://")
SEPARATORS = re.compile(r"[/\\]")
# See normalize(): text that cannot hide anything except a dot-only segment.
PLAIN_ENTRY = re.compile(r"/?[A-Za-z0-9._~-][A-Za-z0-9._~/-]*")
DOT_SEGMENT = re.compile(r"(?:^|/)\.+(?=/|$)")
# Characters that urllib.parse.quote() leaves alone in a path, so the URL is origin + path.
UNQUOTED_PATH = re.compile(r"/[A-Za-z0-9._~/-]*")


def default_path() -> tuple[Path | None, str]:
    """Return the default wordlist and where that choice comes from."""
    value = os.environ.get(ENVIRONMENT, "").strip()
    if value.lower() == "none":
        return None, f"turned off by {ENVIRONMENT}"
    if value:
        return Path(value), f"from {ENVIRONMENT}"
    for candidate in DEFAULT_CANDIDATES:
        if Path(candidate).is_file():
            return Path(candidate), "installed dirb list"
    return None, "no default list installed"


class Reject(Exception):
    """An entry that must not be requested."""

    def __init__(self, category: str):
        super().__init__(REASONS[category])
        self.category = category


def _decode(text: str) -> str:
    try:
        return unquote(text, encoding="utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise Reject("encoding") from exc


def _check_text(text: str) -> None:
    """Refuse control characters, backslashes and dot segments in already decoded text."""
    if CONTROL.search(text):
        raise Reject("control")
    if "\\" in text:
        raise Reject("backslash")
    for segment in SEPARATORS.split(text):
        # ";" starts path parameters on some servers: "..;/" is a traversal segment there.
        name = segment.split(";", 1)[0]
        if name and not name.strip(". "):
            raise Reject("traversal")


def _check_deep(text: str) -> None:
    """Apply the same checks to every further decoding a server or proxy might perform."""
    current = text
    for _ in range(ENCODING_ROUNDS):
        _check_text(current)
        if not current.isascii():
            # Compatibility forms such as fullwidth dots or slashes.
            _check_text(unicodedata.normalize("NFKC", current))
        following = _decode(current)
        if following == current:
            return
        current = following
    raise Reject("encoding")


def normalize(line: str) -> tuple[bool, str]:
    """Return (origin-absolute, decoded entry) for one wordlist line, or raise Reject.

    Almost every real entry is plain: letters, digits and ``. _ ~ -`` with ``/`` between names.
    Such text has no percent-encoding, no backslash, query, fragment, scheme, control character,
    whitespace, non-ASCII character or ``;`` to decode or inspect, so the only rule left to check
    is the dot-only segment. Anything else takes the complete checks in ``_normalize_slow``, which
    is the reference these shortcuts are tested against.
    """
    text = line.strip()
    if (
        len(text) <= MAX_ENTRY_CHARS
        and PLAIN_ENTRY.fullmatch(text)
        and not DOT_SEGMENT.search(text)
    ):
        return (True, text[1:]) if text[0] == "/" else (False, text)
    return _normalize_slow(line)


def _normalize_slow(line: str) -> tuple[bool, str]:
    text = line.strip()
    if len(text) > MAX_ENTRY_CHARS:
        raise Reject("length")
    if CONTROL.search(text):
        raise Reject("control")
    if "\\" in text:
        raise Reject("backslash")
    if "?" in text or "#" in text:
        raise Reject("query")
    if text.startswith("//") or SCHEME_URL.match(text):
        raise Reject("authority")
    absolute = text.startswith("/")
    body = text[1:] if absolute else text
    segments = []
    for segment in body.split("/"):
        decoded = _decode(segment)
        if SEPARATORS.search(decoded):
            _check_text(decoded)
            raise Reject("separator")
        segments.append(decoded)
    entry = "/".join(segments)
    if SCHEME_URL.match(entry):
        raise Reject("authority")
    if not entry:
        raise Reject("empty")
    if entry != entry.strip():
        # Gobuster trims whitespace, so an encoded edge space would be silently dropped.
        raise Reject("encoding")
    _check_deep(entry)
    return absolute, entry


def check_entry(entry: str) -> None:
    """Defensive re-check of an already normalized entry (used again right before a run)."""
    if not entry or len(entry) > MAX_ENTRY_CHARS or entry != entry.strip():
        raise Reject("encoding")
    if entry.startswith("/") or SCHEME_URL.match(entry):
        raise Reject("authority")
    _check_deep(entry)


@lru_cache(maxsize=64)
def _origin_keeps_plain_paths(origin: str) -> bool:
    """True when the full origin checks pass for a plain path, which then holds for all of them.

    The scheme, host, port and absence of credentials depend on the origin string and on where
    the path starts, never on which unreserved characters follow the leading slash.
    """
    try:
        _request_url_slow(origin, "/a")
    except ExecutionError:
        return False
    return True


def request_url(origin: str, path: str) -> str:
    """Build the request URL with urllib and prove it stays on the authorized origin."""
    if UNQUOTED_PATH.fullmatch(path) and _origin_keeps_plain_paths(origin):
        return origin + path
    return _request_url_slow(origin, path)


def _request_url_slow(origin: str, path: str) -> str:
    if not path.startswith("/"):
        raise ExecutionError("Internal error: request path must be origin-absolute.")
    url = origin + quote(path, safe="/:@!$&'()*+,;=~")
    parts, base = urlsplit(url), urlsplit(origin)
    expected = (base.scheme, base.hostname, base.port)
    if (parts.scheme, parts.hostname, parts.port) != expected or (
        parts.username is not None
        or parts.password is not None
        or parts.query
        or parts.fragment
        or unquote(parts.path) != path
    ):
        raise ExecutionError("A wordlist entry would leave the authorized origin; run stopped.")
    return url


def split_base(url: str) -> tuple[str, str]:
    """Return (origin, base path ending in a slash) for an authorized web URL."""
    parts = urlsplit(url)
    origin = f"{parts.scheme}://{parts.netloc}"
    path = parts.path or "/"
    return origin, path if path.endswith("/") else path + "/"


@dataclass(frozen=True)
class Rejection:
    line: int
    text: str
    category: str


@dataclass(frozen=True)
class Group:
    """Words for one Gobuster run; every word is relative to ``url``."""

    url: str
    words: bytes
    count: int


@dataclass(frozen=True)
class Wordlist:
    path: str
    resolved: str
    sha256: str
    size: int
    lines: int
    blank: int
    comments: int
    duplicates: int
    relative: bytes
    absolute: bytes
    entries: int
    rejected: tuple[Rejection, ...]
    rejected_total: int
    rejected_by_category: dict
    _groups: dict = field(default_factory=dict, compare=False, repr=False)

    def summary(self) -> dict:
        """The facts that document which list was used and what was left out."""
        return {
            "path": self.path,
            "resolved_path": self.resolved,
            "sha256": self.sha256,
            "bytes": self.size,
            "lines": self.lines,
            "blank_lines": self.blank,
            "comment_lines": self.comments,
            "duplicates": self.duplicates,
            "entries": self.entries,
            "rejected": self.rejected_total,
            "rejected_by_reason": dict(self.rejected_by_category),
        }

    def describe(self) -> list[str]:
        lines = [
            f"Wordlist: {self.path} ({self.size} bytes, SHA-256 {self.sha256[:16]}...); "
            f"{self.entries} usable entries; {self.duplicates} duplicates, {self.blank} blank "
            f"and {self.comments} comment lines ignored."
        ]
        if self.rejected_total:
            reasons = ", ".join(
                f"{n} {name}" for name, n in sorted(self.rejected_by_category.items())
            )
            lines.append(f"Wordlist: {self.rejected_total} entries not requested ({reasons}).")
            lines.extend(
                f"  line {item.line}: {item.text!r} - {REASONS[item.category]}"
                for item in self.rejected[:5]
            )
            if self.rejected_total > 5:
                lines.append("  The complete list is stored as evidence when the run starts.")
        return lines

    def report(self) -> bytes:
        """Text evidence of every entry that was not requested, with its reason."""
        rows = [f"{item.line}\t{item.category}\t{item.text}" for item in self.rejected]
        if self.rejected_total > len(self.rejected):
            rows.append(f"... {self.rejected_total - len(self.rejected)} more not listed")
        return ("\n".join(rows) + "\n").encode("utf-8", errors="backslashreplace")

    def groups(self, base_url: str) -> list[Group]:
        """Split the entries by where they belong, checking every request URL.

        The answer for one base URL never changes (the list is immutable), and a run asks for it
        several times: to show the plan, to authorize it and to run it.
        """
        if base_url not in self._groups:
            self._groups[base_url] = self._split(base_url)
        return list(self._groups[base_url])

    def _split(self, base_url: str) -> list[Group]:
        origin, base = split_base(base_url)
        # Not str.splitlines(): that would also split on Unicode separators.
        relative = self.relative.decode("utf-8").split("\n")[:-1]
        absolute = self.absolute.decode("utf-8").split("\n")[:-1]
        under: dict[str, None] = {}
        outside: dict[str, None] = {}
        for entry in relative:
            under[entry] = None
        for entry in absolute:
            path = "/" + entry
            if path.startswith(base):
                remainder = path[len(base) :]
                if remainder:
                    under[remainder] = None
            else:
                outside[entry] = None
        for entry in under:
            request_url(origin, base + entry)
        for entry in outside:
            request_url(origin, "/" + entry)
        result = []
        for url, items in (
            (origin + base if base != "/" else origin, under),
            (origin, outside),
        ):
            if items:
                words = ("\n".join(items) + "\n").encode("utf-8")
                result.append(Group(url, words, len(items)))
        return result


def _lines(stream, state: dict):
    """Yield (number, bytes or None for an overlong line), reading in bounded pieces."""
    limit = MAX_LINE_BYTES + 3
    number = 0
    while True:
        raw = stream.readline(limit)
        if not raw:
            return
        state["bytes"] += len(raw)
        state["digest"].update(raw)
        number += 1
        if len(raw) >= limit:
            while not raw.endswith(b"\n"):
                raw = stream.readline(limit)
                if not raw:
                    break
                state["bytes"] += len(raw)
                state["digest"].update(raw)
            yield number, None
            continue
        yield number, raw
        if state["bytes"] > MAX_SOURCE_BYTES:
            raise ExecutionError("Wordlist exceeds 512 MiB.")


def prepare(
    path: Path, *, strict: bool = False, max_requests: int = DEFAULT_MAX_REQUESTS
) -> Wordlist:
    """Stream a wordlist, normalize its entries and report everything left out.

    Memory grows with the number of unique entries, never with the size of the file.
    """
    try:
        resolved = path.expanduser().resolve(strict=True)
        stream = resolved.open("rb")
    except OSError as exc:
        raise ExecutionError(f"Cannot read wordlist: {exc}") from exc
    state = {"bytes": 0, "digest": hashlib.sha256()}
    relative, absolute = bytearray(), bytearray()
    seen: tuple[set, set] = (set(), set())
    blank = comments = duplicates = entries = lines = 0
    rejected: list[Rejection] = []
    categories: Counter = Counter()
    try:
        with stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                raise ExecutionError("Wordlist must be a regular file.")
            for number, raw in _lines(stream, state):
                lines = number
                category = text = None
                if raw is None:
                    category, text = "length", "(line too long)"
                else:
                    try:
                        decoded = raw.decode("utf-8")
                    except UnicodeDecodeError:
                        category, text = "encoding", raw[:60].decode("latin-1")
                    else:
                        if number == 1:
                            decoded = decoded.removeprefix("﻿")
                        text = decoded.strip()
                if category is None:
                    if not text:
                        blank += 1
                        continue
                    if text.startswith("#"):
                        comments += 1
                        continue
                    try:
                        is_absolute, entry = normalize(text)
                    except Reject as exc:
                        category = exc.category
                if category is not None:
                    categories[category] += 1
                    if len(rejected) < MAX_REPORTED:
                        rejected.append(Rejection(number, text[:80], category))
                    continue
                bucket = seen[is_absolute]
                if entry in bucket:
                    duplicates += 1
                    continue
                bucket.add(entry)
                (absolute if is_absolute else relative).extend(entry.encode("utf-8") + b"\n")
                entries += 1
                if entries > max_requests:
                    raise ExecutionError(
                        f"Wordlist has more than {max_requests} usable entries; "
                        "raise the limit with --max-requests."
                    )
    except OSError as exc:
        raise ExecutionError(f"Cannot read wordlist: {exc}") from exc
    result = Wordlist(
        path=str(path.expanduser().absolute()),
        resolved=str(resolved),
        sha256=state["digest"].hexdigest(),
        size=state["bytes"],
        lines=lines,
        blank=blank,
        comments=comments,
        duplicates=duplicates,
        relative=bytes(relative),
        absolute=bytes(absolute),
        entries=entries,
        rejected=tuple(rejected),
        rejected_total=sum(categories.values()),
        rejected_by_category=dict(categories),
    )
    if strict and result.rejected_total:
        first = result.rejected[0]
        raise ExecutionError(
            f"Invalid wordlist: line {first.line} {first.text!r} - {REASONS[first.category]} "
            f"({result.rejected_total} entries rejected in total)."
        )
    if not entries:
        raise ExecutionError(
            f"Invalid wordlist: no usable entries ({result.rejected_total} rejected)."
        )
    return result
