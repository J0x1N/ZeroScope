"""Run authorized descriptive steps one at a time, keeping every result that succeeds."""

import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from rich.text import Text

from zeroscope.core.observations import ImportDataError
from zeroscope.core.workspace import WorkspaceError
from zeroscope.execution import probes, protocols, selection, web
from zeroscope.execution import tls as tls_execution
from zeroscope.execution.nmap import ExecutionError
from zeroscope.execution.process import DependencyError, ImportOutcome
from zeroscope.execution.selection import Step
from zeroscope.execution.wordlist import Group, Wordlist
from zeroscope.ui import live
from zeroscope.ui.terminal import console, error_console, safe

ERRORS = (ExecutionError, WorkspaceError, ImportDataError, OSError)
FAILED = frozenset({"failed", "partial", "interrupted"})
TOOLS = {"web": "curl", "dns": "dig", "ldap": "ldapsearch"}


@dataclass
class Record:
    step: str
    status: str  # completed, partial, failed, skipped, no response, interrupted or not run
    detail: str = ""
    seconds: float | None = None


def say(text: str) -> None:
    console.print(Text(safe(text)))


def warn(text: str) -> None:
    error_console.print(Text.assemble(("Warning: ", "yellow"), safe(text)))


def show_files(files) -> None:
    for item in files:
        say(f"{item['type']}: {item['path']} SHA-256 {item['sha256']}")


def label_of(kind: str, port: int) -> str:
    return f"{kind} {'udp' if kind == 'netbios' else 'tcp'}/{port}"


def settle(records: list["Record"]) -> tuple[str, str]:
    """One status for an operation from the records of its requests."""
    statuses = [record.status for record in records]
    reason = next((r.detail for r in records if r.status != "completed" and r.detail), "")
    done = "completed" in statuses
    for status in ("interrupted", "partial"):
        if status in statuses:
            return status, reason
    if "failed" in statuses:
        return ("partial" if done else "failed"), reason
    if done:
        return "completed", ""
    for status in ("no response", "skipped", "not run"):
        if status in statuses:
            return status, reason
    return "pending", reason


def describe(
    step: Step,
    target: str,
    *,
    domain: str | None = None,
    words: Wordlist | None = None,
    options: web.DirOptions | None = None,
) -> list[str]:
    """Spell out exactly what a selected step will do before it is authorized."""
    prefix = label_of(step.kind, step.port) + ": "
    if step.kind == "web":
        scheme = step.scheme or "http"
        origin = web.origin_for(target, scheme, step.port)
        other = "https" if scheme == "http" else "http"
        lines = [
            prefix + "curl " + " ".join(web.plan("curl", operation, origin))
            for operation in web.CURL_OPERATIONS
        ]
        lines.append(prefix + f"if {scheme} does not answer, the same queries over {other}")
        if step.tentative:
            note = "unrecognised service: only if the server does not speak first"
            lines.insert(0, prefix + note)
        if words is not None:
            arguments = web.plan(
                "gobuster", "directories", origin, Path("<validated-wordlist>"), options
            )
            lines.append(
                prefix
                + f"if HTTP answers, gobuster ({words.entries} entries) "
                + " ".join(arguments)
            )
        return lines
    if step.kind == "tls":
        return [prefix + "one TLS handshake; no SNI or client data; certificate not verified"]
    if step.kind == "greeting":
        unknown = "unrecognised service: " if step.tentative else ""
        return [
            prefix
            + unknown
            + "connect and read up to 4096 bytes of server greeting; nothing is sent"
        ]
    if step.kind == "smb":
        return [prefix + "one SMB2 NEGOTIATE message; no session, login or share access"]
    if step.kind == "starttls":
        protocol = step.scheme or selection.mail_protocol(step.port)
        return [
            prefix + f"{protocol.upper()} greeting and capability list; if offered, the protocol's "
            "TLS upgrade to read the certificate; no login"
        ]
    if step.kind == "netbios":
        return [prefix + "one NetBIOS node status request (names the host declares)"]
    if step.kind == "rdp":
        return [
            prefix + "one RDP connection request; if TLS is selected, a handshake to read the "
            "certificate; no logon"
        ]
    if step.kind == "rpc":
        return [prefix + "portmapper DUMP: registered RPC programs; no mount or file access"]
    operations = _query_operations(step, domain)
    tool = protocols.TOOLS[step.kind]
    return [
        prefix
        + f"{tool} "
        + " ".join(
            argument or '""'
            for argument in protocols.plan(target, step.kind, operation, step.port, domain)
        )
        for operation in operations
    ]


def _query_operations(step: Step, domain: str | None) -> list[str]:
    if step.kind == "ldap":
        return ["rootdse-tls" if step.scheme == "ldaps" else "rootdse"]
    return ["reverse", *(["soa", "ns"] if domain else [])]


class Session:
    """The steps of one execution. ``compact`` shows one line per step instead of every detail."""

    def __init__(self, root: Path, target: str, *, compact: bool = False):
        self.root = root
        self.target = target
        self.compact = compact
        self.imports: list[int] = []
        self.records: list[Record] = []
        self.not_applicable: list[str] = []
        self.profile: str | None = None
        self.indent = 0
        self.started = datetime.now(UTC)
        self.clock = time.monotonic()
        self.note = ""
        self.discovery = None  # what the port scan of this run examined (cli.discovery)
        self.greeted: set[int] = set()  # ports whose server spoke first
        self.throttled: set[str] = set()  # web origins that asked to be queried less
        self.operations: dict[tuple[str, int], dict] = {}  # what applies to which port
        self.udp: dict | None = None  # coverage of the optional UDP scan
        self.budget = None  # the load budget of a scan (execution.budget)
        self.pause = 0.0  # seconds between follow-ups under a reduced load budget
        self._versions: dict[str, str | Exception] = {}

    @property
    def seconds(self) -> float:
        return time.monotonic() - self.clock

    def operation(self, kind: str, port: int, status: str, reason: str = "") -> None:
        """Keep the state of one applicable operation, for coverage and for resuming."""
        self.operations[(kind, port)] = {
            "kind": kind,
            "port": port,
            "transport": "udp" if kind == "netbios" else "tcp",
            "status": status,
            "reason": reason[:200],
        }

    def detail(self, text: str) -> None:
        """Lines that repeat what the step result already says; shown unless compact."""
        if not self.compact:
            say(text)

    def files(self, files) -> None:
        if not self.compact:
            show_files(files)

    @property
    def failed(self) -> bool:
        return any(record.status in FAILED for record in self.records)

    def version(self, tool: str, detect: Callable[[], str]) -> str:
        """Check each tool once per execution; unknown versions stop its steps."""
        if tool not in self._versions:
            self.detail(f"Checking {tool} version...")
            try:
                self._versions[tool] = detect()
            except ERRORS as exc:
                if getattr(exc, "status", None) == "interrupted":
                    raise
                self._versions[tool] = exc
        value = self._versions[tool]
        if isinstance(value, Exception):
            raise value
        return value

    def attempt(
        self,
        label: str,
        action: Callable[[], tuple[str, str]],
        *,
        required: bool = True,
        tentative: bool = False,
    ) -> bool:
        """Record one step. Its failure never discards earlier results."""
        started = time.monotonic()
        self.note = ""
        try:
            status, detail = action()
        except DependencyError as exc:
            warn(f"{label}: {exc}")
            self.records.append(
                Record(
                    label, "failed" if required else "skipped", str(exc), time.monotonic() - started
                )
            )
            return False
        except ERRORS as exc:
            seconds = time.monotonic() - started
            if getattr(exc, "status", None) == "interrupted":
                self.records.append(Record(label, "interrupted", str(exc), seconds))
                raise KeyboardInterrupt from exc
            if tentative:
                say(f"{label}: no usable response; evidence retained.")
                self.records.append(Record(label, "no response", str(exc), seconds))
            else:
                warn(f"{label}: {exc}")
                self.records.append(Record(label, "failed", str(exc), seconds))
            return False
        except KeyboardInterrupt:
            self.records.append(Record(label, "interrupted", "", time.monotonic() - started))
            raise
        seconds = time.monotonic() - started
        self.records.append(Record(label, status, detail, seconds))
        if self.compact:
            live.step(
                console,
                status,
                label,
                "; ".join(item for item in (self.note, detail) if item),
                seconds,
                self.indent,
            )
        return True

    def keep(self, tool: str, outcome: ImportOutcome) -> tuple[str, str]:
        if outcome.status == "empty":
            self.detail(f"{tool}: no matching resources; output retained.")
            return "completed", "nothing to import"
        if outcome.status == "duplicate":
            self.detail(
                f"{tool}: identical to import #{outcome.identifier}; new evidence retained."
            )
            return "completed", f"identical to import #{outcome.identifier}"
        self.imports.append(outcome.identifier)
        self.detail(f"{tool} import #{outcome.identifier} saved.")
        return (
            "partial" if outcome.status == "partial" else "completed",
            f"import #{outcome.identifier}",
        )

    def keep_direct(self, result: dict) -> tuple[str, str]:
        """Track an import made by a socket or TLS query."""
        identifier = result["import_id"]
        if result["import_status"] == "duplicate":
            self.detail(f"Response identical to import #{identifier}; new evidence retained.")
            return "completed", f"identical to import #{identifier}"
        self.imports.append(identifier)
        return "completed", f"import #{identifier}"

    def _skip_throttled(self, label: str, url: str) -> bool:
        if web.origin_of(url) not in self.throttled:
            return False
        self.records.append(Record(label, "skipped", "the server asked to be queried less"))
        return True

    def _throttle(self, url: str, answer: str) -> None:
        """Stop querying an origin that says it is overloaded or rate limiting."""
        site = web.origin_of(url)
        if site in self.throttled:
            return
        self.throttled.add(site)
        warn(f"{site} answered {answer}: nothing more is sent to it in this run.")
        self.records.append(
            Record(
                f"web {site}",
                "partial",
                f"rate limited ({answer}); remaining requests and paths were not sent",
            )
        )

    def curl(
        self, origin: str, operation: str, *, required: bool = True, tentative: bool = False
    ) -> bool:
        method = web.CURL_OPERATIONS[operation][2]
        label = f"curl {method} {web.display_url(origin, operation)}"
        if self._skip_throttled(label, origin):
            return False
        limited: list[str] = []

        def action():
            version = self.version(
                "curl", lambda: web.detect_version(self.root, self.target, "curl")
            )
            self.detail(f"Running curl {operation} on {origin}...")
            result = web.run(
                self.root,
                self.target,
                "curl",
                operation,
                url=origin,
                tool_version=version,
                authorized=True,
            )
            self.files(result.files)
            outcome = web.import_result(self.root, "curl", origin, result, operation=operation)
            first_line = result.stdout.partition(b"\n")[0].decode("latin-1").strip()
            self.detail(f"Response: {first_line}")
            self.note = first_line[:80]
            answer = web.rate_limited(result.stdout)
            if answer:
                limited.append(answer)
            return self.keep("curl", outcome)

        done = self.attempt(label, action, required=required, tentative=tentative)
        if limited:
            self._throttle(origin, limited[0])
        return done

    def gobuster(
        self, url: str, words: Wordlist, options: web.DirOptions, *, required: bool = True
    ) -> bool:
        """Run Gobuster once per base URL: the base directory and, if needed, the origin root."""
        groups = words.groups(url)
        if not groups:
            warn(f"No wordlist entry applies to {url}; gobuster was not run.")
            self.records.append(Record(f"gobuster {url}", "skipped", "no applicable entries"))
            return True
        completed = True
        for group in groups:
            if self._skip_throttled(f"gobuster {group.url}", group.url):
                continue
            completed = self._gobuster_group(group, words, options, required=required) and completed
        return completed

    def _gobuster_group(
        self, group: Group, words: Wordlist, options: web.DirOptions, *, required: bool
    ) -> bool:
        def action():
            version = self.version(
                "gobuster", lambda: web.detect_version(self.root, self.target, "gobuster")
            )
            say(f"Running gobuster directories on {group.url}; {group.count} words...")
            watch = web.LoadWatch(
                progress=lambda results: live.note(
                    console, " " * self.indent + f"gobuster running; {results} results so far"
                )
            )
            try:
                result = web.run(
                    self.root,
                    self.target,
                    "gobuster",
                    "directories",
                    url=group.url,
                    words=group.words,
                    tool_version=version,
                    authorized=True,
                    options=options,
                    wordlist_info=words.summary(),
                    rejections=words.report() if words.rejected_total else None,
                    watch=watch,
                )
            except ExecutionError as exc:
                partial = getattr(exc, "result", None)
                kept = None
                if partial is not None and partial.stdout:
                    try:
                        kept = self.keep(
                            "gobuster",
                            web.import_result(
                                self.root,
                                "gobuster",
                                group.url,
                                partial,
                                method=options.method,
                                partial=True,
                            ),
                        )
                    except ERRORS as import_error:
                        warn(f"gobuster partial output: {import_error}")
                if getattr(exc, "status", None) != "stopped":
                    raise
                warn(
                    f"gobuster stopped early on {group.url}: {watch.reason}. The remaining words "
                    "were not requested; rerun with --delay or fewer --threads."
                )
                detail = f"stopped early: {watch.reason}"
                return "partial", f"{detail}; {kept[1]}" if kept else detail
            self.files(result.files)
            if result.return_code != 0:
                advice = web.wildcard_advice(result, options.method)
                if advice:
                    raise ExecutionError(f"gobuster stopped: {advice}")
                lines = result.stderr.decode("utf-8", errors="replace").strip().splitlines()
                reason = lines[-1][:300] if lines else "no error output"
                raise ExecutionError(
                    f"gobuster exited with code {result.return_code}; output retained: {reason}"
                )
            status, detail = self.keep(
                "gobuster",
                web.import_result(self.root, "gobuster", group.url, result, method=options.method),
            )
            limited = web.throttled_answers(result)
            if limited >= web.LoadWatch.LIMITS["HTTP 429 answers"]:
                self.throttled.add(web.origin_of(group.url))
                warn(f"gobuster got {limited} HTTP 429 answers; paths are incomplete.")
                return "partial", f"{detail}; rate limited ({limited} answers with HTTP 429)"
            errors = web.request_errors(result)
            if errors:
                warn(f"gobuster reported {errors} failed requests; results are incomplete.")
                return "partial", f"{detail}; {errors} failed requests"
            return status, detail

        return self.attempt(f"gobuster {group.url}", action, required=required)

    def tls(self, port: int, *, required: bool = True) -> bool:
        def action():
            self.detail(
                f"Running TLS handshake on {self.target}:{port}; certificate trust is not verified."
            )
            result = tls_execution.run(self.root, self.target, port, authorized=True)
            self.detail(
                f"TLS {result['protocol']} / {result['cipher']}; "
                f"certificate SHA-256 {result['certificate_sha256']}; "
                f"import #{result['import_id']}"
            )
            self.files(result["files"])
            self.note = f"{result['protocol']} / {result['cipher']}"
            return self.keep_direct(result)

        return self.attempt(f"TLS tcp/{port}", action, required=required)

    def probe(
        self,
        probe: str,
        port: int,
        *,
        required: bool = True,
        tentative: bool = False,
        variant: str | None = None,
    ) -> bool:
        def action():
            self.detail(f"Running {probe} query on {self.target}:{port}...")
            result = probes.run(
                self.root, self.target, port, probe, authorized=True, variant=variant
            )
            self.files(result["files"])
            if result.get("certificate_import_id"):
                self.imports.append(result["certificate_import_id"])
                self.detail(f"  certificate import #{result['certificate_import_id']}")
            for name, value in result["attributes"]:
                self.detail(f"  {name}: {value}")
            if result["import_status"] == "empty":
                self.detail("No data received; nothing imported.")
                return "completed", "no data received"
            if probe == "greeting":
                self.greeted.add(port)
            shown = result["attributes"][:1] if probe == "greeting" else result["attributes"][:2]
            self.note = "; ".join(
                v if probe == "greeting" else f"{n.replace('_', ' ')}: {v}" for n, v in shown
            )[:90]
            status, detail = self.keep_direct(result)
            if result.get("warning"):
                warn(f"{label_of(probe, port)}: {result['warning']}")
                return "partial", f"{detail}; {result['warning']}"
            return status, detail

        return self.attempt(label_of(probe, port), action, required=required, tentative=tentative)

    def query(
        self,
        protocol: str,
        port: int,
        *,
        domain: str | None = None,
        required: bool = True,
        scheme: str | None = None,
    ) -> None:
        operations = _query_operations(Step(protocol, port, scheme), domain)
        tool = protocols.TOOLS[protocol]
        for operation in operations:

            def action(operation=operation):
                version = self.version(
                    tool, lambda: protocols.detect_version(self.root, self.target, protocol)
                )
                self.detail(f"Running {tool} {operation} against {self.target}:{port}...")
                result = protocols.run(
                    self.root,
                    self.target,
                    protocol,
                    operation,
                    port=port,
                    domain=domain,
                    tool_version=version,
                    authorized=True,
                )
                self.files(result.files)
                outcome = protocols.import_result(
                    self.root, self.target, protocol, operation, port, result
                )
                return self.keep(tool, outcome)

            self.attempt(f"{protocol} {operation} tcp/{port}", action, required=required)

    def web_port(self, step: Step, words: Wordlist | None, options: web.DirOptions) -> str | None:
        """Identify HTTP or HTTPS by an actual response, then query that origin."""
        first = step.scheme or "http"
        origin = None
        for scheme in (first, "https" if first == "http" else "http"):
            candidate = web.origin_for(self.target, scheme, step.port)
            if self.curl(candidate, "headers", required=False, tentative=True):
                origin = candidate
                break
            if self.records[-1].status == "skipped":
                return None
        if origin is None:
            if not step.tentative:
                warn(f"web tcp/{step.port}: neither HTTP nor HTTPS answered.")
            self.records.append(
                Record(
                    f"web tcp/{step.port}",
                    "no response" if step.tentative else "failed",
                    "no HTTP(S) response",
                )
            )
            return None
        answered = f"tcp/{step.port} answered as {origin.split(':', 1)[0].upper()}."
        if self.compact:
            live.note(console, " " * self.indent + answered)
        else:
            say(answered)
        for operation in ("root", "robots", "options"):
            self.curl(origin, operation, required=False)
        if words is not None:
            if step.port in selection.WINRM_PORTS:
                self.records.append(
                    Record(
                        f"gobuster {origin}",
                        "skipped",
                        "WinRM endpoint: paths are not enumerated",
                    )
                )
            else:
                self.gobuster(origin, words, options, required=False)
        return origin

    def follow_up(
        self,
        step: Step,
        *,
        words: Wordlist | None,
        options: web.DirOptions,
        domain: str | None,
        tls_after_https: bool = False,
    ) -> str | None:
        """Run one selected step and keep its resulting state."""
        start = len(self.records)
        interrupted = False
        try:
            return self._follow_up(
                step,
                words=words,
                options=options,
                domain=domain,
                tls_after_https=tls_after_https,
            )
        except KeyboardInterrupt:
            interrupted = True
            raise
        finally:
            status, reason = settle(self.records[start:])
            self.operation(step.kind, step.port, "interrupted" if interrupted else status, reason)

    def _follow_up(
        self,
        step: Step,
        *,
        words: Wordlist | None,
        options: web.DirOptions,
        domain: str | None,
        tls_after_https: bool,
    ) -> str | None:
        if step.kind == "web":
            if step.tentative and step.port in self.greeted:
                # HTTP servers wait for the request: a greeting rules HTTP out.
                self.records.append(
                    Record(f"web tcp/{step.port}", "skipped", "the server spoke first: not HTTP")
                )
                return None
            origin = self.web_port(step, words, options)
            if origin and tls_after_https and origin.startswith("https:"):
                self.tls(step.port, required=False)
            return origin
        if step.kind == "tls":
            self.tls(step.port, required=False)
        elif step.kind in ("greeting", "smb", "rdp", "rpc"):
            self.probe(step.kind, step.port, required=False, tentative=step.tentative)
        elif step.kind == "netbios":
            # Silence to a UDP request says nothing about the host.
            self.probe(step.kind, step.port, required=False, tentative=True)
        elif step.kind == "starttls":
            protocol = step.scheme or selection.mail_protocol(step.port)
            self.probe(step.kind, step.port, required=False, variant=protocol)
        else:
            self.query(step.kind, step.port, domain=domain, required=False, scheme=step.scheme)
        return None
