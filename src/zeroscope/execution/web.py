"""Closed HTTP query and directory operations for a single authorized IP."""

import hashlib
import ipaddress
import re
import time
import uuid
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from zeroscope.core.observations import ImportDataError
from zeroscope.execution import process, wordlist
from zeroscope.execution.nmap import ExecutionError, Result
from zeroscope.execution.nmap import plan as ip_plan
from zeroscope.parsers import curl, gobuster
from zeroscope.reporting.audit import record_event
from zeroscope.storage.database import workspace_root

MAX_EXTENSIONS = 5
MAX_BODY = 2 * 1024 * 1024
# curl's own --max-filesize cannot stop a chunked body of unknown length; headers need room too.
CURL_OUTPUT_LIMIT = MAX_BODY + 256 * 1024
MAX_THREADS = 100
DEFAULT_THREADS = 5  # Gobuster's own default is 10; fewer keeps a small target answering
MAX_DELAY_MS = 10_000
CONNECT_TIMEOUT = 10  # seconds curl waits for a connection
REQUEST_TIMEOUT = 30  # seconds curl allows for the whole request
PROCESS_TIMEOUT = REQUEST_TIMEOUT + 15
TIME_LIMIT = (60, 172_800)
AUTO_TIMEOUT = (600, 43_200)

# operation -> (fixed path at the origin root or None, curl arguments, HTTP method). The
# catalogue is closed: an operation with a fixed path asks exactly that, the others ask the given
# URL, which must be on the authorized origin. Nothing sends a body, a query or a credential.
_GET = ("--include", "--max-filesize", str(MAX_BODY))
CURL_OPERATIONS = {
    "headers": (None, ("--head",), "HEAD"),
    "root": (None, _GET, "GET"),
    "robots": ("/robots.txt", _GET, "GET"),
    "options": (None, ("--include", "--request", "OPTIONS", *_GET[1:]), "OPTIONS"),
    "sitemap": ("/sitemap.xml", _GET, "GET"),
    "securitytxt": ("/.well-known/security.txt", _GET, "GET"),
    "notfound": (None, _GET, "GET"),  # a path chosen not to exist, to recognise such answers
    "resource": (None, _GET, "GET"),  # a path that a stored response refers to
}
# What every web origin is asked, in this order.
ORIGIN_OPERATIONS = ("headers", "root", "robots", "options")
CONTENT_OPERATIONS = ("sitemap", "securitytxt", "notfound")
DEFAULT_MAX_REFERENCES = 500
HARD_MAX_REFERENCES = 20_000
VERSION_PATTERNS = {
    "curl": re.compile(r"^curl\s+(?:version\s+)?\d+\.\d+"),
    "gobuster": re.compile(r"^(?:gobuster\s+(?:version\s+)?)?v?\d+\.\d+(?:\.\d+)?\b"),
}
# Gobuster 3.8 only understands --version; 3.6 and earlier only the version subcommand.
VERSION_OPERATIONS = {"curl": ("version",), "gobuster": ("version", "version-legacy")}
WILDCARD = re.compile(
    r"non existing urls\.\s*(\S+)\s*=>\s*(\d{3})\s*\(Length:\s*(\d+)\)", re.IGNORECASE
)


@dataclass(frozen=True)
class DirOptions:
    method: str = "HEAD"
    threads: int = DEFAULT_THREADS
    delay_ms: int = 0
    extensions: tuple[str, ...] = ()
    exclude_status: tuple[int, ...] = ()
    exclude_length: tuple[int, ...] = ()
    max_requests: int = wordlist.DEFAULT_MAX_REQUESTS
    time_limit: int | None = None

    def validate(self) -> "DirOptions":
        if self.method not in ("HEAD", "GET"):
            raise ExecutionError("Gobuster method must be HEAD or GET.")
        if not 1 <= self.threads <= MAX_THREADS:
            raise ExecutionError(f"Gobuster threads must be between 1 and {MAX_THREADS}.")
        if not 0 <= self.delay_ms <= MAX_DELAY_MS:
            raise ExecutionError(f"Gobuster delay must be between 0 and {MAX_DELAY_MS} ms.")
        if not 1 <= self.max_requests <= wordlist.HARD_MAX_REQUESTS:
            raise ExecutionError(
                f"--max-requests must be between 1 and {wordlist.HARD_MAX_REQUESTS}."
            )
        if self.time_limit is not None and not TIME_LIMIT[0] <= self.time_limit <= TIME_LIMIT[1]:
            raise ExecutionError(
                f"--gobuster-timeout must be between {TIME_LIMIT[0]} and {TIME_LIMIT[1]} seconds."
            )
        if len(self.extensions) > MAX_EXTENSIONS or not all(
            re.fullmatch(r"[A-Za-z0-9]{1,8}", item) for item in self.extensions
        ):
            raise ExecutionError("Use at most 5 alphanumeric extensions of up to 8 characters.")
        if len(self.exclude_status) > 20 or not all(
            100 <= code <= 599 for code in self.exclude_status
        ):
            raise ExecutionError("Excluded status codes must be at most 20 values from 100 to 599.")
        if len(self.exclude_length) > 10 or not all(
            0 <= size <= 10**9 for size in self.exclude_length
        ):
            raise ExecutionError("Excluded lengths must be at most 10 non-negative values.")
        if self.exclude_length and self.method != "GET":
            raise ExecutionError("--exclude-length requires GET: HEAD responses have no body.")
        return self

    def requests(self, entries: int) -> int:
        """Upper bound of requests per origin (each extension adds one request per entry)."""
        total = entries * (1 + len(self.extensions))
        if total > self.max_requests:
            raise ExecutionError(
                f"The wordlist and extensions would send {total} requests, above the limit of "
                f"{self.max_requests} per origin; raise it with --max-requests."
            )
        return total

    def timeout(self, entries: int) -> int:
        """Seconds allowed for one Gobuster run: explicit, or estimated from the request count."""
        if self.time_limit is not None:
            return self.time_limit
        seconds = self.requests(entries) * (0.2 + self.delay_ms / 1000) / self.threads
        return int(min(AUTO_TIMEOUT[1], max(AUTO_TIMEOUT[0], 120 + seconds)))


class LoadWatch:
    """Stop Gobuster when the server shows that it cannot or will not keep up.

    Counted over a sliding window: requests that failed (timeouts, resets), HTTP 429 answers and
    HTTP 503 answers. Pushing on would lose paths without saying which, and add load to a target
    that is already struggling.
    """

    WINDOW = 30.0
    LIMITS = {"failed requests": 25, "HTTP 429 answers": 10, "HTTP 503 answers": 25}
    PATTERNS = {
        "failed requests": re.compile(rb"^\[ERROR\]", re.MULTILINE),
        "HTTP 429 answers": re.compile(rb"\(Status:\s*429\)"),
        "HTTP 503 answers": re.compile(rb"\(Status:\s*503\)"),
    }
    REPORT_EVERY = 15.0

    def __init__(
        self,
        progress: Callable[[int], None] | None = None,
        clock: Callable[[], float] = time.monotonic,
    ):
        self.reason: str | None = None
        self._progress = progress
        self._clock = clock
        self._read = [0, 0]  # bytes of stdout and stderr already counted
        self._results = 0
        self._events: dict[str, deque] = {name: deque() for name in self.LIMITS}
        self._reported = clock()

    def _new_lines(self, index: int, data: bytes) -> bytes:
        """The complete lines that arrived since the last call."""
        start = self._read[index]
        end = data.rfind(b"\n", start) + 1
        if end <= start:
            return b""
        self._read[index] = end
        return bytes(data[start:end])

    def __call__(self, stdout: bytes, stderr: bytes) -> bool:
        now = self._clock()
        fresh = (self._new_lines(0, stdout), self._new_lines(1, stderr))
        self._results += fresh[0].count(b"(Status:")
        for name, pattern in self.PATTERNS.items():
            found = len(pattern.findall(fresh[1] if name == "failed requests" else fresh[0]))
            events = self._events[name]
            if found:
                events.append((now, found))
            while events and now - events[0][0] > self.WINDOW:
                events.popleft()
            total = sum(count for _, count in events)
            if total >= self.LIMITS[name] and self.reason is None:
                self.reason = f"{total} {name} within {self.WINDOW:.0f}s"
        if self._progress is not None and now - self._reported >= self.REPORT_EVERY:
            self._reported = now
            self._progress(self._results)
        return self.reason is not None


def rate_limited(response: bytes) -> str | None:
    """The status line of a response by which the server asks to be queried less."""
    head = response.partition(b"\r\n\r\n")[0].partition(b"\n\n")[0]
    lines = head.decode("latin-1").splitlines()
    parts = lines[0].split() if lines else []
    status = parts[1] if len(parts) > 1 else ""
    retry = any(line.lower().startswith("retry-after:") for line in lines[1:])
    if status == "429" or (status == "503" and retry):
        return lines[0].strip()[:80]
    return None


def _clean_base_path(path: str) -> str:
    """Validate the optional directory of a web URL with the rules for wordlist entries."""
    if not path or path == "/":
        return ""
    trailing = path.endswith("/")
    body = path.strip("/")
    try:
        _, entry = wordlist.normalize(body)
        wordlist.check_entry(entry)
    except wordlist.Reject as exc:
        raise ValueError(str(exc)) from exc
    # The caller's spelling (including any percent-encoding) is kept for the request itself.
    return "/" + body + ("/" if trailing else "")


def endpoint(target: str, url: str) -> str:
    """Accept an HTTP(S) URL on the authorized literal IP, with an optional base directory.

    The origin (scheme, host and port) is the security boundary. A path is allowed because
    other paths of the same origin may be enumerated; credentials, queries and fragments are not.
    """
    try:
        ip = ipaddress.ip_address(ip_plan(target).target)
        gobuster.validate_url(url)
        parsed = urlsplit(url)
        if ipaddress.ip_address(parsed.hostname or "") != ip:
            raise ValueError
        if parsed.query or parsed.fragment or "\\" in url or parsed.username or parsed.password:
            raise ValueError
        if "%" in (parsed.netloc or ""):
            raise ValueError
        path = _clean_base_path(parsed.path)
    except (ValueError, ImportDataError) as exc:
        raise ExecutionError(
            "Web URL must be an HTTP(S) URL on the authorized literal IP, without credentials, "
            "query or fragment, and with a plain path."
        ) from exc
    return f"{parsed.scheme}://{parsed.netloc}{path}"


def origin_for(target: str, scheme: str, port: int) -> str:
    host = f"[{target}]" if ":" in target else target
    default = {"http": 80, "https": 443}[scheme]
    return endpoint(target, f"{scheme}://{host}" + ("" if port == default else f":{port}"))


def origin_of(url: str) -> str:
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}"


def not_found_url(url: str) -> str:
    """A path that should not exist: stable for an origin, so repeated answers deduplicate."""
    origin = origin_of(url)
    return origin + "/nf-" + hashlib.sha256(origin.encode()).hexdigest()[:20]


def target_url(url: str, operation: str) -> str:
    """The URL a curl operation requests."""
    if operation == "notfound":
        return not_found_url(url)
    path = CURL_OPERATIONS[operation][0]
    return origin_of(url) + path if path else url


def display_url(url: str, operation: str) -> str:
    shown = target_url(url, operation)
    return shown + "/" if not urlsplit(shown).path else shown


def gobuster_url(url: str) -> str:
    """Base URL for Gobuster: a directory base always ends with a slash."""
    path = urlsplit(url).path
    return url if not path or path == "/" else url.rstrip("/") + "/"


def read_wordlist(path: Path) -> bytes:
    """Strict helper: every entry must be usable. Returns the normalized entries."""
    prepared = wordlist.prepare(path, strict=True)
    rooted = b"".join(b"/" + line + b"\n" for line in prepared.absolute.split(b"\n")[:-1])
    return prepared.relative + rooted


def plan(
    tool: str,
    operation: str,
    url: str | None = None,
    words_path: Path | None = None,
    options: DirOptions | None = None,
) -> tuple[str, ...]:
    if tool not in {"curl", "gobuster"}:
        raise ExecutionError("Unsupported web tool.")
    if operation in VERSION_OPERATIONS[tool] and url is None and words_path is None:
        return ("--version",) if operation == "version" else ("version",)
    if tool == "curl" and operation in CURL_OPERATIONS and url is not None and words_path is None:
        extra = CURL_OPERATIONS[operation][1]
        # Certificates rarely match a literal IP; trust is not asserted for HTTPS queries.
        insecure = ("--insecure",) if url.lower().startswith("https://") else ()
        return (
            "-q",
            "--silent",
            "--show-error",
            *extra,
            "--globoff",
            "--noproxy",
            "*",
            "--proto",
            "=http,https",
            *insecure,
            "--connect-timeout",
            str(CONNECT_TIMEOUT),
            "--max-time",
            str(REQUEST_TIMEOUT),
            "--",
            target_url(url, operation),
        )
    if (
        tool == "gobuster"
        and operation == "directories"
        and url is not None
        and words_path is not None
    ):
        chosen = (options or DirOptions()).validate()
        extra: list[str] = []
        if chosen.extensions:
            extra += ["--extensions", ",".join(chosen.extensions)]
        if chosen.exclude_status:
            # Gobuster replaces its default blacklist, so 404 is kept explicitly.
            codes = sorted({404, *chosen.exclude_status})
            extra += ["--status-codes-blacklist", ",".join(map(str, codes))]
        if chosen.exclude_length:
            extra += ["--exclude-length", ",".join(map(str, chosen.exclude_length))]
        if chosen.delay_ms:
            extra += ["--delay", f"{chosen.delay_ms}ms"]
        if url.lower().startswith("https://"):
            extra.append("--no-tls-validation")
        # No --quiet: it also hides request errors, which would make gaps look like results.
        return (
            "dir",
            "--url",
            gobuster_url(url),
            "--wordlist",
            str(words_path),
            "--threads",
            str(chosen.threads),
            "--timeout",
            "10s",
            "--no-progress",
            "--no-color",
            "--method",
            chosen.method,
            *extra,
        )
    raise ExecutionError("Unsupported web operation.")


def _verify_words(url: str, words: bytes) -> int:
    """Re-check every word and prove each request URL stays on the authorized origin."""
    origin, base = wordlist.split_base(url)
    count = 0
    for line in words.decode("utf-8").split("\n")[:-1]:
        try:
            wordlist.check_entry(line)
        except wordlist.Reject as exc:
            raise ExecutionError(f"Invalid wordlist entry {line[:60]!r}: {exc}") from exc
        wordlist.request_url(origin, base + line)
        count += 1
    if not count:
        raise ExecutionError("The wordlist has no entries for this URL.")
    return count


def run(
    root: Path,
    target: str | None,
    tool: str,
    operation: str,
    *,
    url: str | None = None,
    words: bytes | None = None,
    tool_version: str | None = None,
    authorized: bool = False,
    options: DirOptions | None = None,
    wordlist_info: dict | None = None,
    rejections: bytes | None = None,
    watch: Callable[[bytes, bytes], bool] | None = None,
    metadata_only: bool = False,
) -> Result:
    root = workspace_root(root)
    if metadata_only and (tool != "curl" or operation != "headers"):
        raise ExecutionError("Metadata-only mode allows only the curl HEAD operation.")
    if tool not in {"curl", "gobuster"}:
        raise ExecutionError("Unsupported web tool.")
    binary = process.locate(tool)
    version_query = operation in VERSION_OPERATIONS[tool]
    if not version_query:
        if authorized is not True:
            raise ExecutionError("Explicit authorization is required.")
        if url is None or target is None:
            raise ExecutionError("Web origin is required.")
        url = endpoint(target, url)
    if (operation == "directories") != (words is not None):
        raise ExecutionError("Directory enumeration requires a validated wordlist.")
    event_id = uuid.uuid4().hex
    inputs, snapshot, entries = [], None, 0
    if words is not None:
        entries = _verify_words(url, words)
        (options or DirOptions()).requests(entries)
        snapshot = root / "evidence" / f"gobuster-{event_id}-wordlist.txt"
        inputs.append(("wordlist", snapshot, words))
        if rejections:
            inputs.append(
                (
                    "wordlist-rejections",
                    root / "evidence" / f"gobuster-{event_id}-rejected.txt",
                    rejections,
                )
            )
    arguments = plan(tool, operation, url, snapshot, options)
    if version_query:
        timeout = process.VERSION_TIMEOUT
    elif tool == "curl":
        timeout = PROCESS_TIMEOUT
    else:
        timeout = (options or DirOptions()).timeout(entries)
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
        url=url,
        inputs=tuple(inputs),
        event_id=event_id,
        details={"wordlist": wordlist_info, "entries": entries} if words is not None else None,
        max_output=CURL_OUTPUT_LIMIT if tool == "curl" else None,
        watch=watch,
        **({"metadata_only": True} if metadata_only else {}),
    )


def detect_version(root: Path, target: str | None, tool: str) -> str:
    """Identify the installed tool version; unknown versions are never accepted."""
    detail = ""
    for operation in VERSION_OPERATIONS[tool]:
        result = run(root, target, tool, operation)
        line = process.version_line(result, VERSION_PATTERNS[tool])
        if line:
            return line
        output = (result.stderr or result.stdout).decode("utf-8", errors="replace").strip()
        detail = output.splitlines()[0][:200] if output else f"exit code {result.return_code}"
    raise ExecutionError(f"Cannot determine {tool} version: {detail}")


def request_errors(result: Result) -> int:
    """Count request failures Gobuster reports while still exiting successfully."""
    return sum(line.startswith(b"[ERROR]") for line in result.stderr.splitlines())


def throttled_answers(result: Result) -> int:
    """How many requests a finished Gobuster run had answered with HTTP 429."""
    return len(LoadWatch.PATTERNS["HTTP 429 answers"].findall(result.stdout))


def wildcard_advice(result: Result, method: str) -> str | None:
    """Explain Gobuster's wildcard stop with the exact options that would get past it."""
    text = (result.stderr + b"\n" + result.stdout).decode("utf-8", errors="replace")
    match = WILDCARD.search(text)
    if not match:
        return None
    status, length = match[2], match[3]
    advice = (
        f"the server answers paths that do not exist with HTTP {status} (length {length}), so "
        f"Gobuster cannot tell real results apart. Re-run with --exclude-status {status}"
    )
    if method == "GET":
        return advice + f", or --exclude-length {length} to keep other {status} responses."
    return advice + f", or use --gobuster-method GET with --exclude-length {length}."


def import_result(
    root: Path,
    tool: str,
    url: str,
    result: Result,
    *,
    operation: str = "headers",
    method: str = "HEAD",
    partial: bool = False,
) -> process.ImportOutcome:
    if result.return_code != 0 and not partial:
        raise ExecutionError(f"{tool} failed; its output was retained without import.")
    data = result.stdout
    try:
        if tool == "curl":
            if partial:
                raise ExecutionError("Incomplete HTTP responses are retained, not imported.")
            full = target_url(url, operation)
            observations = curl.parse(data, full, headers_only=operation == "headers")
            # The markers keep these answers out of cross-request comparisons and of the
            # list of resources.
            context = full + {"options": "#OPTIONS", "notfound": "#NOTFOUND"}.get(operation, "")
        elif tool == "gobuster":
            complete = data[: data.rfind(b"\n") + 1] if partial else data
            observations = gobuster.parse(complete, url, allow_empty=True)
            if not observations.resources:
                return process.ImportOutcome(None, "empty")
            if method == "HEAD":
                # Gobuster reports the length of the absent HEAD body, not the resource size:
                # the size is unknown, which is different from a size of zero.
                for resource in observations.resources:
                    resource.size = None
            context = gobuster_url(url)
        else:
            raise ExecutionError("Unsupported web import.")
        return process.store(
            root,
            tool,
            result,
            data,
            context,
            observations,
            status="partial" if partial else "imported",
        )
    except (ImportDataError, OSError, StopIteration) as exc:
        raise ExecutionError(f"{tool} output could not be imported: {exc}") from exc
