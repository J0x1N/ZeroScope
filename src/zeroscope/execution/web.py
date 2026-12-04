"""Closed HTTP query and directory operations for a single authorized IP."""

import ipaddress
import re
import uuid
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from zeroscope.core.observations import ImportDataError
from zeroscope.execution import process
from zeroscope.execution.nmap import ExecutionError, Result
from zeroscope.execution.nmap import plan as ip_plan
from zeroscope.parsers import curl, gobuster
from zeroscope.reporting.audit import record_event
from zeroscope.storage.database import workspace_root

WORD = re.compile(r"[A-Za-z0-9._~/-]{1,128}\Z")
MAX_WORDLIST = 1024 * 1024
MAX_WORDS = 50_000
MAX_REQUESTS = 100_000
MAX_EXTENSIONS = 5
MAX_BODY = 2 * 1024 * 1024
DIR_TIMEOUT = (600, 3600)

# operation -> (path, curl arguments, HTTP method). This catalogue is closed.
CURL_OPERATIONS = {
    "headers": ("", ("--head",), "HEAD"),
    "root": ("", ("--include", "--max-filesize", str(MAX_BODY)), "GET"),
    "robots": ("/robots.txt", ("--include", "--max-filesize", str(MAX_BODY)), "GET"),
    "options": (
        "",
        ("--include", "--request", "OPTIONS", "--max-filesize", str(MAX_BODY)),
        "OPTIONS",
    ),
}
VERSION_PATTERNS = {
    "curl": re.compile(r"^curl\s+(?:version\s+)?\d+\.\d+"),
    "gobuster": re.compile(r"^(?:gobuster\s+(?:version\s+)?)?v?\d+\.\d+(?:\.\d+)?\b"),
}
# Gobuster 3.8 only understands --version; 3.6 and earlier only the version subcommand.
VERSION_OPERATIONS = {"curl": ("version",), "gobuster": ("version", "version-legacy")}


@dataclass(frozen=True)
class DirOptions:
    method: str = "HEAD"
    threads: int = 2
    extensions: tuple[str, ...] = ()
    exclude_status: tuple[int, ...] = ()
    exclude_length: tuple[int, ...] = ()

    def validate(self) -> "DirOptions":
        if self.method not in ("HEAD", "GET"):
            raise ExecutionError("Gobuster method must be HEAD or GET.")
        if not 1 <= self.threads <= 10:
            raise ExecutionError("Gobuster threads must be between 1 and 10.")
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

    def requests(self, words: bytes) -> int:
        total = len(words.splitlines()) * (1 + len(self.extensions))
        if total > MAX_REQUESTS:
            raise ExecutionError(
                f"Wordlist and extensions would exceed {MAX_REQUESTS} requests per origin."
            )
        return total

    def timeout(self, words: bytes) -> int:
        estimate = 120 + self.requests(words) // (self.threads * 4)
        return min(DIR_TIMEOUT[1], max(DIR_TIMEOUT[0], estimate))


def endpoint(target: str, url: str) -> str:
    """Accept only the explicitly authorized literal-IP origin, without paths or credentials."""
    try:
        ip = ipaddress.ip_address(ip_plan(target).target)
        gobuster.validate_url(url)
        parsed = urlsplit(url)
        if ipaddress.ip_address(parsed.hostname or "") != ip or parsed.path not in ("", "/"):
            raise ValueError
        if parsed.query or parsed.fragment or "%" in url or "\\" in url:
            raise ValueError
    except (ValueError, ImportDataError) as exc:
        raise ExecutionError(
            "Web URL must be an HTTP(S) origin on the authorized literal IP."
        ) from exc
    return url.rstrip("/")


def origin_for(target: str, scheme: str, port: int) -> str:
    host = f"[{target}]" if ":" in target else target
    default = {"http": 80, "https": 443}[scheme]
    return endpoint(target, f"{scheme}://{host}" + ("" if port == default else f":{port}"))


def _normalize_words(raw: bytes, skip_unsafe: bool) -> tuple[bytes, int]:
    if len(raw) > MAX_WORDLIST:
        raise ValueError("Wordlist exceeds 1 MiB.")
    if not skip_unsafe and re.search(rb"[\x00-\x09\x0b\x0c\x0e-\x1f\x7f]", raw):
        raise ValueError("Wordlist contains unsupported control characters.")
    words, skipped = [], 0
    lines = raw.replace(b"\r\n", b"\n").split(b"\n")
    for number, line in enumerate(lines, 1):
        if not line or line.startswith(b"#"):
            continue
        try:
            word = line.decode("ascii")
            checked = word.removesuffix("/")
            if not WORD.fullmatch(word) or any(
                part in ("", ".", "..") for part in checked.split("/")
            ):
                raise ValueError
        except ValueError as exc:
            if not skip_unsafe:
                raise ValueError(
                    f"Wordlist contains an unsafe path entry on line {number}."
                ) from exc
            skipped += 1
            continue
        words.append(word)
    if not words or len(words) > MAX_WORDS:
        raise ValueError(f"Wordlist must contain 1 to {MAX_WORDS} entries.")
    return ("\n".join(words) + "\n").encode("ascii"), skipped


def load_wordlist(path: Path, *, skip_unsafe: bool = False) -> tuple[bytes, int]:
    """Return the normalized wordlist and the number of unsafe entries left out."""
    try:
        if path.is_symlink() or not path.is_file():
            raise ValueError("Wordlist must be a regular file, not a symbolic link.")
        with path.open("rb") as stream:
            raw = stream.read(MAX_WORDLIST + 1)
        return _normalize_words(raw, skip_unsafe)
    except (OSError, ValueError) as exc:
        raise ExecutionError(f"Invalid wordlist: {exc}") from exc


def read_wordlist(path: Path) -> bytes:
    return load_wordlist(path)[0]


def plan(
    tool: str,
    operation: str,
    url: str | None = None,
    wordlist: Path | None = None,
    options: DirOptions | None = None,
) -> tuple[str, ...]:
    if tool not in {"curl", "gobuster"}:
        raise ExecutionError("Unsupported web tool.")
    if operation in VERSION_OPERATIONS[tool] and url is None and wordlist is None:
        return ("--version",) if operation == "version" else ("version",)
    if tool == "curl" and operation in CURL_OPERATIONS and url is not None and wordlist is None:
        path, extra, _ = CURL_OPERATIONS[operation]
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
            "5",
            "--max-time",
            "20",
            "--",
            url + path,
        )
    if (
        tool == "gobuster"
        and operation == "directories"
        and url is not None
        and wordlist is not None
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
        if url.lower().startswith("https://"):
            extra.append("--no-tls-validation")
        # No --quiet: it also hides request errors, which would make gaps look like results.
        return (
            "dir",
            "--url",
            url,
            "--wordlist",
            str(wordlist),
            "--threads",
            str(chosen.threads),
            "--timeout",
            "10s",
            "--delay",
            "100ms",
            "--no-progress",
            "--no-color",
            "--method",
            chosen.method,
            *extra,
        )
    raise ExecutionError("Unsupported web operation.")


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
) -> Result:
    root = workspace_root(root)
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
    inputs, snapshot = (), None
    if words is not None:
        try:
            words = _normalize_words(words, False)[0]
        except ValueError as exc:
            raise ExecutionError(f"Invalid wordlist: {exc}") from exc
        snapshot = root / "evidence" / f"gobuster-{event_id}-wordlist.txt"
        inputs = (("wordlist", snapshot, words),)
    arguments = plan(tool, operation, url, snapshot, options)
    if version_query:
        timeout = process.VERSION_TIMEOUT
    elif tool == "curl":
        timeout = 30
    else:
        timeout = (options or DirOptions()).timeout(words or b"")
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
        inputs=inputs,
        event_id=event_id,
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
            full = url + CURL_OPERATIONS[operation][0]
            observations = curl.parse(data, full, headers_only=operation == "headers")
            # The marker keeps OPTIONS responses out of cross-request comparisons.
            context = full + ("#OPTIONS" if operation == "options" else "")
        elif tool == "gobuster":
            complete = data[: data.rfind(b"\n") + 1] if partial else data
            observations = gobuster.parse(complete, url, allow_empty=True)
            if not observations.resources:
                return process.ImportOutcome(None, "empty")
            if method == "HEAD":
                # Gobuster reports the length of the absent HEAD body, not the resource size.
                for resource in observations.resources:
                    resource.size = None
            context = url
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
