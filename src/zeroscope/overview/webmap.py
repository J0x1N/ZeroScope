"""The resources of one web origin: their state, their relations and what may be requested.

Pure reading of what is already stored. The same rules that describe a resource decide whether a
scan may request it, so what is shown as skipped is exactly what is never sent.

States:

``verified``      a recorded answer shows that the resource exists
``inaccessible``  the server refused (401, 403, 429, 5xx...) or gave no usable answer
``ambiguous``     the answer cannot be told apart from the answer for a path that does not exist
``absent``        the server said it does not exist (404, 410)
``pending``       referenced somewhere, never requested
``skipped``       referenced, and deliberately not requested; the reason says why

``verified``, ``inaccessible``, ``ambiguous`` and ``absent`` together are the *observed* resources.
"""

import re
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field
from urllib.parse import unquote

from zeroscope.execution import wordlist

STATES = ("verified", "inaccessible", "ambiguous", "pending", "skipped", "absent")
OBSERVED = ("verified", "inaccessible", "ambiguous", "absent")
# How a resource became known. The first group says a request was made, not that a page named it.
REQUESTED_BY = ("direct", "enumeration", "capture")
# References that only ever describe a request that changes something.
WRITE_ONLY = frozenset({"form", "api-spec-write"})
# What a scan requests without being asked, and only with HEAD: where a stored page redirects.
# Scripts and source maps are never requested automatically (see SCRIPT_FILE and skip_reason).
PAGE_KINDS = frozenset({"redirect"})
# Application code: listed with where it was referenced, but never downloaded by ZeroScope.
SCRIPT_KINDS = frozenset({"script", "sourcemap"})
SCRIPT_FILE = re.compile(r"(?i)\.(?:m?js|map)$")
STATIC = re.compile(
    r"(?i)\.(?:png|jpe?g|gif|webp|svg|ico|bmp|tiff?|css|woff2?|ttf|eot|otf|mp3|mp4|webm|avi|mov)$"
)
# Existence is checked with HEAD: the content would not be analysed and may be large.
BINARY = re.compile(
    r"(?i)\.(?:zip|tar|gz|tgz|bz2|xz|7z|rar|pdf|docx?|xlsx?|pptx?|exe|msi|dll|jar|war|ear|iso|img"
    r"|apk|bin|bak|old|sql|db|sqlite|kdbx|pcap|dmp)$"
)
# Words that name an action. A GET should change nothing, but real applications do not always
# keep that promise, so such addresses are left for a person to decide. Words that usually
# name a place (backup, archive, order, register) are not here.
ACTIONS = frozenset(
    """
    activate add approve ban block buy cancel checkout clear confirm create cron
    deactivate decline delete deny destroy disable disconnect drop edit enable exec
    execute flush generate import insert install invite kill migrate move pay poweroff
    publish purchase purge rebuild reboot refresh reindex reject remove rename reset
    restart restore revoke run send set setup shutdown start stop submit subscribe sync
    terminate toggle transfer trigger truncate unban unblock uninstall unlink unpublish
    unsubscribe update upgrade vote wipe
    """.split()
)
# Files that are only text to read, whatever they are called.
PLAIN_FILE = re.compile(r"(?i)\.(?:js|map|txt|md)$")
ACTION_PREFIXES = (
    "logout",
    "logoff",
    "signout",
    "delete",
    "remove",
    "destroy",
    "shutdown",
    "reboot",
    "poweroff",
    "unsubscribe",
    "deactivate",
)
CAMEL = re.compile(r"(?<=[a-z])(?=[A-Z])")


@dataclass
class Resource:
    path: str  # on this origin, with its query when a reference carries one
    state: str
    status: str = ""  # "200" or "200 / 403"
    reason: str = ""
    kinds: tuple[str, ...] = ()  # how it is known: link, script, redirect, enumeration...
    sources: tuple[str, ...] = ()  # pages that reference it
    imports: tuple[int, ...] = ()
    methods: tuple[str, ...] = ()  # methods with a recorded answer
    content_read: bool = False  # a GET answer was recorded

    @property
    def referenced(self) -> bool:
        return any(kind not in REQUESTED_BY for kind in self.kinds)


@dataclass(frozen=True)
class Baseline:
    """The answer to a path chosen not to exist."""

    path: str
    status: int
    body: bytes = b""
    location: str | None = None


@dataclass
class Map:
    resources: list[Resource] = field(default_factory=list)
    relations: list[tuple[str, str, str]] = field(default_factory=list)  # page, kind, target
    external: list[str] = field(default_factory=list)  # other origins: listed, never requested
    baseline: Baseline | None = None

    def counts(self) -> Counter:
        return Counter(resource.state for resource in self.resources)

    @property
    def observed(self) -> int:
        return sum(resource.state in OBSERVED for resource in self.resources)

    @property
    def referenced(self) -> int:
        return sum(resource.referenced for resource in self.resources)

    def candidates(self, *, everything: bool, again: bool) -> list[tuple[str, str]]:
        """(path, curl operation) of what may be requested now.

        Without ``everything``, only where stored pages redirect, and with HEAD: no body is
        downloaded. With ``everything`` (``--check-references``) the other references are read
        with GET. Scripts and source maps are never candidates. With ``again``, resources
        observed earlier are requested once more, so that the results describe the current
        execution.
        """
        chosen = []
        for resource in self.resources:
            kinds = {kind for kind in resource.kinds if kind not in REQUESTED_BY}
            if everything:
                wanted = bool(kinds) or (resource.state == "verified" and not resource.content_read)
            else:
                wanted = bool(kinds & PAGE_KINDS)
            if not wanted or skip_reason(resource.path, kinds):
                continue
            binary = bool(BINARY.search(resource.path))
            if not again and resource.state != "pending":
                unread = everything and resource.state == "verified" and not resource.content_read
                if not unread or binary:
                    continue
            chosen.append((resource.path, "headers" if binary or not everything else "resource"))
        return chosen


def action_word(path: str) -> str | None:
    words = [
        word.lower()
        for part in re.split(r"[^A-Za-z0-9]+", path)
        for word in CAMEL.split(part)
        if word
    ]
    joined = [a + b for a, b in zip(words, words[1:], strict=False)]
    for word in words:
        if word in ACTIONS:
            return word
    for word in (*words, *joined):
        if word.startswith(ACTION_PREFIXES):
            return word
    return None


SCRIPT_SKIP = "script or source map: listed, never downloaded automatically"


def skip_reason(path: str, kinds: Iterable[str] = ()) -> str | None:
    """Why a referenced path is never requested automatically, or None when it may be."""
    named = set(kinds)
    if named & SCRIPT_KINDS or SCRIPT_FILE.search(unquote(path.split("?", 1)[0])):
        return SCRIPT_SKIP
    if named and named <= {"js-literal"}:
        return "JavaScript reference: not automatically requested"
    if named and named <= WRITE_ONLY:
        if "form" in named:
            return "form action: forms are never submitted"
        return "declared only for methods that change data"
    if "?" in path:
        return "has a query string: parameters are never sent"
    decoded = unquote(path)
    if any(character in decoded for character in "{}<>*$[]|") or "/:" in decoded:
        return "pattern or template, not a concrete path"
    if STATIC.search(path):
        return "static asset"
    if not PLAIN_FILE.search(path) and (word := action_word(decoded)):
        return f"name suggests an action ({word}): open it by hand if appropriate"
    body = path.strip("/")
    if body:
        if any(character.isspace() for character in path):
            return "path not accepted: contains whitespace"
        try:
            _, entry = wordlist.normalize(body)
            wordlist.check_entry(entry)
        except wordlist.Reject as exc:
            return f"path not accepted: {exc}"
    return None


def _same_answer(body: bytes, path: str, other: bytes, other_path: str) -> bool:
    """Equal once each body forgets the path it was asked for."""

    def forget(data: bytes, asked: str) -> bytes:
        name = asked.strip("/")
        for text in (asked, name, unquote(name)):
            if len(text) > 2:
                data = data.replace(text.encode("utf-8", errors="replace"), b"")
        return data

    return forget(body, path) == forget(other, other_path)


def _ambiguity(
    path: str,
    codes: set[int],
    baseline: Baseline | None,
    body: bytes | None,
    location: str | None,
) -> str | None:
    if baseline is None or path == "/" or baseline.status in (404, 410):
        return None
    if baseline.status not in codes:
        return None
    if 300 <= baseline.status < 400:
        if location is None:
            return "paths that do not exist are redirected too"
        here = location.replace(path.strip("/"), "") if len(path) > 1 else location
        there = (baseline.location or "").replace(baseline.path.strip("/"), "")
        return "redirected like a path that does not exist" if here == there else None
    if body is None:
        return f"paths that do not exist answer HTTP {baseline.status} too; content not compared"
    if _same_answer(body, path, baseline.body, baseline.path):
        return "same answer as for a path that does not exist"
    return None


def build(
    rows: Iterable,
    relations: list[tuple[str, str, str]],
    bodies: dict[str, bytes],
    *,
    baseline: Baseline | None = None,
    unanswered: Iterable[str] = (),
    same_response: Iterable[tuple[str, str, int]] = (),
) -> Map:
    """``rows`` are the distinct recorded answers (overview.model.WebRow) of one origin."""
    answered: dict[str, list] = {}
    for row in rows:
        if row.method != "OPTIONS":
            answered.setdefault(row.path, []).append(row)
    kinds: dict[str, dict[str, None]] = {}
    sources: dict[str, dict[str, None]] = {}
    external: dict[str, None] = {}
    for page, kind, target in relations:
        if not target.startswith("/"):
            external[target] = None
            continue
        kinds.setdefault(target, {})[kind] = None
        if page != target:
            sources.setdefault(target, {})[page] = None
    generic = {(status, size): count for status, size, count in same_response}
    failed = set(unanswered)
    resources = []
    for path in sorted(set(answered) | set(kinds)):
        found = answered.get(path, [])
        named = dict(kinds.get(path, {}))
        for row in found:
            origin = {"gobuster": "enumeration", "har": "capture", "burp": "capture"}
            named[origin.get(row.tool, "direct")] = None
        resource = Resource(
            path,
            "pending",
            kinds=tuple(named),
            sources=tuple(sources.get(path, {})),
            imports=tuple(sorted({number for row in found for number in row.imports})),
            methods=tuple(sorted({row.method for row in found})),
            content_read=any(row.method == "GET" for row in found),
        )
        if found:
            statuses = list(
                dict.fromkeys(status for row in found for status in row.status.split(" / "))
            )
            resource.status = " / ".join(statuses)
            codes = {int(status) for status in statuses}
            group = next(
                (
                    generic[(row.status, row.size)]
                    for row in found
                    if row.tool == "gobuster" and (row.status, row.size) in generic
                ),
                None,
            )
            location = next((row.redirect for row in found if row.redirect), None)
            doubt = _ambiguity(path, codes, baseline, bodies.get(path), location)
            if codes <= {404, 410}:
                resource.state = "absent"
            elif doubt or group:
                resource.state = "ambiguous"
                resource.reason = doubt or f"same status and size as {group - 1} other paths"
            elif any(200 <= code < 400 or code == 405 for code in codes):
                resource.state = "verified"
            else:
                resource.state = "inaccessible"
        elif path in failed:
            resource.state, resource.reason = "inaccessible", "requested; no usable answer"
        elif reason := skip_reason(path, kinds.get(path, {})):
            resource.state, resource.reason = "skipped", reason
        resources.append(resource)
    return Map(resources, relations, list(external), baseline)
