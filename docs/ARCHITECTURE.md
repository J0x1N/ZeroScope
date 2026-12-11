# Architecture

ZeroScope uses a `src/` layout with separate packages for command handling (`cli`), shared
models and workspace logic (`core`), future importers (`parsers`), deterministic observation
classification (`findings`), persistence (`storage`), reporting (`reporting`), and terminal
presentation (`ui`). Automated tests live in `tests/`.

The current CLI delegates workspace operations to `core` and presentation to `ui`. A Pydantic
model validates the versioned local JSON workspace marker. Initialization creates only the
marker and three directories; workspace commands additionally write a private audit record.

The three independent parsers read bytes supplied by the CLI and produce normalized observations.
`storage` records the observations and original bytes in a workspace-local SQLite database,
with a SHA-256, source path, timestamp, importer and context. Each observation refers to its
import; hosts and ports provide parent relationships. HTTP headers and bodies and NSE output
are stored without vulnerability interpretation. Each import is atomic and duplicate identity
is importer, exact content hash and URL context. Conflicts are kept as separate observations.
The database is created lazily. On analysis, a transaction upgrades schema version 1 or 2
to version 3, adding findings when necessary and a single analysis checkpoint containing
the latest covered import ID and analysis timestamp. Imports and original evidence are not
rewritten. Existing commands accept versions 1, 2 and 3. Older ZeroScope versions do not
support version-3 databases; back up a workspace before upgrading.

Manual curl, HAR and Burp imports can omit original bytes and parsed response bodies transactionally;
the omission table records the original size and bounded body hashes. Omitted hashes cannot be
verified from the workspace. `scan` and `web` metadata-only mode avoids GET, reference requests,
Gobuster and Nmap service detection; the curl execution layer accepts only a validated first HEAD
header block and records hashes and sizes for discarded output. Existing evidence is not changed.
`sanitize-workspace` creates a separate copy from an in-memory SQLite snapshot, removes all original
import blobs, bodies, raw scripts, service responses and findings, and writes a vacuumed database.
Only selected audit command metadata is copied; raw output, source snapshots and external evidence
files are excluded. Unknown tables, columns, triggers and views cause the copy to fail closed.
Retained metadata, headers and arguments can still be sensitive; hashes of omitted originals cannot
be verified in the copy.

The 50 MiB input limit bounds input size. Nmap XML uses defusedxml with entities and external
references forbidden. Parsers reject unsupported or incomplete input rather than pretending
to import it successfully. Evidence restoration checks the hash and refuses to overwrite a file.
The `findings` engine reads only normalized records in SQLite. Rules are independent generators
with stable IDs and are registered explicitly. Each finding holds its rule ID, stable SHA-256
identity derived from its rule and grouping key, target (nullable), category, title, description,
original stored values, record/import references, creation date and manual review state.
Detailed evidence references include the source path and import SHA-256. Displayed untrusted
control and formatting characters are escaped; they are not evaluated as Rich markup.
Reanalysis updates active findings atomically, retains their original creation date and review
state if values and sources are unchanged, resets review if they change, and marks obsolete
findings inactive. Imported content is never executed.

### Rule definitions

| Rule ID | Objective |
| --- | --- |
| `open_ports` | Explicitly open ports grouped by address and protocol. |
| `identified_services` | Reported service, product and version per address and port; closed ports with only a port-table label are skipped. |
| `missing_versions` | Services with an absent version; port-table labels are skipped. |
| `multiple_web` | Multiple distinct open ports in the same import and address whose reported names match `http`, `https`, `http-alt`, `https-alt` or `ssl/http`. |
| `hostnames` | Hostnames associated with addresses in Nmap data. |
| `web_domains` | Hostname, not a literal address, present in a web URL. |
| `web_paths` | Imported URL or path. |
| `http_status` | HTTP response status per resource. |
| `redirects` | Recorded redirect location, never followed. |
| `http_headers` | Headers grouped per resource into a fixed common-standard list and `other/custom` (not necessarily nonstandard). |
| `nse_text` | NSE script ID and output as unclassified text. |
| `tls_negotiation` | Negotiated TLS parameters and certificate hash per port. |
| `service_responses` | Values returned by a greeting, SMB2, DNS or LDAP query, per port and probe. |
| `incomplete` | Missing URL context, or a missing service name on a port not reported closed or filtered. |
| `duplicates` | Identical selected port, hostname, resource or script fields in distinct source records. |
| `contradictions` | Different explicitly present host states or port fields across imports for the same key; HTTP responses are excluded. |
| `changes` | Different explicitly present host states, port fields or HTTP statuses in consecutive imports containing that key; `OPTIONS` responses are excluded. |

These are descriptive categories, not vulnerability classifications. Unknown values do not
contradict known values; missing ports, resources or fields are not inferred to have changed.
An observation can differ between imports because time passed, not because either is incorrect.
Different HTTP statuses are response variants rather than contradictions, since request
conditions are not recorded. On reanalysis, earlier HTTP contradiction findings become inactive,
but their IDs, values, evidence and review states are retained and can be inspected with
`findings --include-inactive` and `findings show ID`.
URLs are compared literally, unknown URLs remain separate, and no DNS correlation is attempted.
Multiple-web grouping is restricted to the same imported host address and import. IP addresses
from the same Nmap host are shown separately. Header classification is deliberately
non-exhaustive. No findings logic infers CVEs, severity, exploits or recommendations.

The reporting module renders workspace snapshots as escaped, best-effort redacted Markdown and
verifies original evidence hashes. Managed Obsidian exports delimit generated text, preserve
outside notes and link target, finding and evidence documents with relative links. Each workspace
owns one vault folder (`reporting/vault.py`), named after its only target or `multi-target` when
it has several (no target is ranked above another): the name is rebuilt from a safe alphabet, claimed atomically under a vault lock, and tied to the workspace by a hidden
marker that holds the internal identifier. Reports translate presentation states in
`reporting/labels.py`; the stored evidence and its identifiers are never rewritten. The CLI records workspace command
events and captured package sources in `.zeroscope/audit`; audit export is excluded from recording.
Private ZIPs include recorded source and evidence; redacted ZIPs omit both. ZIP entries use fixed
timestamps and sorted paths. SHA-256 manifests permit integrity verification, not authentication.
Captured source files are not proof of the bytecode already loaded. A start event is written
before workspace operations; startup failure prevents execution. A completion failure is reported
as an error, turns an otherwise successful exit into code 3 and leaves the record `started` or
`audit-incomplete`. Commands that select their workspace attach to the audit after parsing, with
output captured from the start. Incomplete starts remain visible. Redaction cannot guarantee
removal of all secrets.

### Controlled execution

`execution.nmap` exposes only the local version query, the closed `tcp-basic`, `tcp-common`
and `tcp-full` (default) profiles and one `service-detection` operation. A scan
requires one validated literal IP; running the command with that target is the explicit
authorization, recorded with the displayed plan (no interactive prompts). The argument vector is constructed
internally and passed without a shell. `-n -Pn --disable-arp-ping -sT` disables DNS and Nmap's
host-discovery probes, and every run carries `--max-parallelism` and `--max-rate` ceilings; the operating system may still use ARP/ND to reach the target. The fixed TCP
port selections and timeouts are documented in the README. `tcp-common` uses Nmap's installed
frequency data; the XML scaninfo is validated as 1,000 distinct ports and checked against each
reported port. The data file is not archived, and the actual selection can vary between installs.
`tcp-full` runs as eight blocks, and the scaninfo of each must name exactly the ports requested.
Elapsed time is displayed periodically without an estimated completion percentage. Discovery runs
no NSE or version detection, so its service names are guesses; `service-detection` adds `-sV` for
a list of open ports and is the only operation whose XML may carry products or port scripts.
Before either external process, a private start event and source
snapshot are stored; stdout and stderr are saved as original bytes and hashed. The tool event
records arguments, timing, version, status and return code. Timeout and interruption kill the
child and retain available output. An audit start failure prevents process launch; a later failure
is surfaced. Successful XML is parsed with the existing importer only after target, protocol,
port and (for discovery) absence-of-NSE checks; host scripts are always refused. Private audit ZIPs verify and include external output files.
`doctor` runs version queries only with a workspace, so that they are audited.

`cli.enumeration` defines the network commands; `cli.session` runs authorized steps one at a time
and records each as completed, partial, failed, skipped, interrupted or not run, so one failure
never discards earlier imports. `execution.selection` is a pure function from open TCP ports (and
what version detection identified) to at most 32 follow-ups per kind; an unrecognised port gets
tentative steps whose silence is not a failure. `core.workspace.default_workspace` selects the
current workspace or a per-address directory under `~/zeroscope` (`ZEROSCOPE_HOME`).
`execution.lock` allows one network execution per workspace and per target address.

| Module | Role in reliability and load |
| --- | --- |
| `execution.ports` | Port range arithmetic: blocks, what is pending, compact spelling |
| `cli.discovery` | Runs the blocks, imports each one, keeps what was examined, unreliable and pending, then runs version detection |
| `execution.health` | Audited TCP connect to ports already found open; pause and one retry |
| `execution.web.LoadWatch` | Watches Gobuster's output while it runs and asks `runtime.Bounded` to stop it on errors or rate limiting |

A `Discovery` is the single source of truth for coverage: it is updated after each block, printed
at the end and written into the `run-summary` event (`discovery`: requested and examined counts,
examined, not examined and unreliable ranges, imports, whether Nmap gave up on ports, why it
stopped, service detection). The overview reads that record, so coverage survives interruption.

`execution.runtime` holds the plumbing shared by every external-tool runner (Nmap included):
`clean_environment` (drops proxy, loader-injection, tool-configuration and `LDAP*` variables),
`vet`/`locate` (absolute path required, `.exe` on Windows, world-writable files refused on
POSIX), `identify` (real path and SHA-256 recorded in the audit start event) and `Bounded`, a
`Popen` wrapper that reads stdout and stderr in threads up to a per-call byte limit, stops the
child on overflow, and keeps the truncated bytes. `core.filelock` is the small cross-platform file
lock (`flock` / `msvcrt.locking`) used by the audit appender and the network execution lock.

`execution.process` is the shared runner for curl, Gobuster, dig and ldapsearch: audit start
before launch, no shell, no standard input, cleaned environment, bounded output (curl about
2.25 MiB, dig and ldapsearch 8 MiB, default 50 MiB), timeout and interruption handling,
stdout/stderr evidence with hashes, and linking of the import to the execution event. Versions
must match a known pattern before a tool is used.

`reporting.audit` appends one JSON record per write under a thread lock and a file lock, then
`fsync`s it; a missing terminator from an earlier crash is repaired by starting the new record on
a fresh line. `read_events` splits on `\n` bytes only (never on Unicode separators in tool
output) and turns damaged lines into `malformed-audit-line` events instead of failing.
`core.workspace.private_directory` and `harden` create or tighten sensitive directories to
owner-only on POSIX. Archives and restored evidence are created `O_EXCL`, owner-only, never
through a symbolic link, and a failed archive write leaves no partial file. See the
[security audit](SECURITY_AUDIT.md).

`execution.web` holds the closed curl and Gobuster catalogue. Only a literal-IP HTTP(S) origin
matching the authorized target is accepted, optionally with a validated base path; the origin
(scheme, host, port) is the boundary. Redirects are never followed and HTTPS certificates are not
verified. `execution.wordlist` reads a local wordlist as a stream (read-only, SHA-256 while
reading), validates each line as URL path text (accepting `@`, hidden names, nested paths and
percent-encoding; rejecting origin changes, queries, backslashes, control characters, NUL and
dot segments), reports what it skipped and splits the entries into at most two groups: below the
base path and at the origin root. Every request URL is built with `urllib` and its scheme, host
and port are compared with the authorized origin before a run, and again on the stored copy.
Gobuster receives only the normalized copy, kept as evidence together with the rejection list;
word content never reaches the command line. Thread, delay, request and time limits are
configurable within wide bounds. `HEAD` imports carry no size (unknown, not zero), and `OPTIONS`
imports are marked in their context.

`execution.protocols` builds the dig and ldapsearch argument vectors. `execution.probes` performs
the passive greeting read and the single SMB2 negotiation with Python sockets, keeping the exact
bytes sent and received. `execution.tls` performs one handshake with verification and SNI disabled
and stores the server's DER certificate.

Greeting, SMB, DNS and LDAP imports add rows to the optional `service_observations` table
(target, port, transport, probe, name, value), and TLS imports to `tls_observations`. Both are
created on first use without changing SQLite `user_version`; older workspaces remain readable.
Values are server claims and are not verified.

### Imported service provenance

New Nmap imports retain the XML's optional `service` method (`table` or `probed`) and confidence
in an optional `nmap_service_metadata` table, keyed by port record. The optional
`nmap_import_metadata` table stores the Nmap version and command text reported in the XML.
Both tables are created transactionally on Nmap import without changing SQLite `user_version`;
readers accept older version-1/2/3 workspaces without these tables. Existing evidence and rows
are not rewritten or automatically backfilled. A `probed` value is an assertion from the input,
not verification by ZeroScope or attribution to a specific probe/script. Confidence is Nmap's
0–10 scale, not a probability. Missing or unsupported methods remain unknown and missing products
or versions remain incomplete. Exact argument vectors and process outputs are available only for
executions recorded by ZeroScope; imported XML's command text is not guaranteed to preserve argv.

`import-info ID` displays the private, XML-reported version and command after verifying the stored
evidence hash. It may expose sensitive command text in the terminal and private audit trail. The
original evidence remains authoritative; component-level probe and NSE-script provenance is not
recoverable from the XML alone. The sentence in earlier versions of this section stating that
version detection was not enabled referred to the historical import-only phase; controlled TCP
service detection is now available as described above.

### Interface for future execution modules

`zeroscope.reporting.audit.record_event(root, event, snapshot=None)` appends a private JSON event;
`source_snapshot()` and `fingerprint(snapshot)` provide the source files and their SHA-256 identity.
For future execution, append a `started` event with a unique `event_id`, timestamp, tool and version,
exact arguments, target and workspace before performing the operation. Append a second event with
the same ID and `completed` or `interrupted` status, duration, stdout, stderr, return code, generated
file references and SHA-256 evidence hashes. `read_events(root)` merges both records, leaving an
unmatched `started` event as incomplete. Initialize successfully before execution; report failures
to append the final record. This interface stores private data and does not execute external tools.

### Terminal views and freshness

The dashboard and target detail consume a read-only, consistent SQLite snapshot of the same
normalized records and findings as the rules. Counters use distinct target identifiers (IP
addresses and URL hosts), latest-recorded open address/protocol/port combinations, latest-recorded
named services per address/protocol/port, and resource URLs; a resource without a URL is
counted separately by source record. A target filter matches the exact normalized IP or URL
host. Nmap's hostnames appear under their explicitly associated IP but are not used to merge
other records. The same Nmap host's multiple IPs count separately. Latest means highest import ID,
then highest record ID within that import; a port omitted from later imports retains its last
recorded state. This is historical data, not a current-state claim.

Summary views use compact tables capped at 100 columns and escape untrusted values separately
from application-generated line breaks. Web statuses, sizes, redirects and headers are grouped by
resource; port differences are grouped instead of repeating change and contradiction findings.
Grouped findings retain their individual IDs and review states. Summaries show filenames and
import numbers; verbose target output and individual finding details expose full references.

The dashboard compares the latest import ID to the checkpoint written atomically with the
findings. It displays `Not analyzed`, `Up to date`, `Outdated`, or `Unknown` for a legacy
version-2 analysis; the comparison and last-import date always cover the whole workspace.
Review changes do not alter freshness. Target-scoped findings can be stale after an import.
Views escape control and formatting characters and use Rich's terminal/color detection; no
untrusted input is rendered as markup.

### Overview, provenance and live output (phase 9)

`zeroscope.overview` turns what a workspace already stores into plain data (`overview.model`); the
renderer in `zeroscope.ui.overview` draws it. Building is pure reading: no network, no tool and
no write. `build(root, target=None)` opens the SQLite database read-only, re-reads the original
bytes of the imports it needs (greetings, TLS DER certificates, HTTP responses, Nmap XML), and
verifies every import's SHA-256 so that the evidence line is a check and not a claim. Because it
only reads, `summary` and `inventory` also work on workspaces filled by manual imports.

| Module | Role |
| --- | --- |
| `overview.model` | Dataclasses (`Overview`, `PortRow`, `WebOrigin`, `Highlight`, `CoverageRow`, ...) and the provenance vocabulary |
| `overview.correlate` | What each port is, from all its evidence together; the single source for `summary`, `target show`, `services`, `dashboard`, the observation rules and reports |
| `overview.identify` | Why an open port has no identification, and what the evidence only suggests (shown as tentative) |
| `overview.webmap` | One state per web resource (verified, inaccessible, ambiguous, pending, skipped, absent), relations, and what may still be requested |
| `overview.build` | Port inventory, web grouping, highlights, coverage, gaps and evidence derived from SQLite, the audit log and the stored originals |
| `overview.banner` | Names a greeting only when it is self-describing (SSH, FTP, SMTP, POP3, IMAP, RFB/VNC, Telnet option negotiation, MySQL/MariaDB handshake); the product and version are the words the server printed |
| `overview.webinfo` | Title, `generator`, `X-Powered-By`, `robots.txt` entries, `Allow` from a bounded body; repeats declared values, requests nothing |
| `overview.nmapinfo` | `extraports` and `scaninfo` from the stored Nmap XML, to say how much of the port space a run covered (defusedxml, bounded ranges) |
| `overview.webcontent` | Local reading of stored bodies and headers (stdlib HTML parser, no execution): references, forms, parameters, API paths, cookies without values, host names, technology indications with their evidence; referenced versus observed |
| `overview.windows` | Windows and directory inventory from recorded answers; rootDSE controller attributes are declared, and matching DNS AD SRV records are tentative indications |
| `overview.certificate` | Bounded DER reader (size, depth, element count): subject, issuer, validity, key, names, SHA-256. Descriptive only |
| `ui.overview` | Rich renderer; chooses a layout from the terminal width and a Unicode or ASCII symbol set |
| `ui.live` | One-line step output for `scan` (`step`, `counter`, `facts`, `tools`, `note`) |
| `cli.summary` | The `summary`, `inventory`, `windows` and `map` commands |
| `parsers.captures` | HAR and Burp XML imports, limited to the authorized origin, with secrets removed |

**One correlation.** `overview.correlate` reads the latest record of each port together with the
greeting, certificate, protocol and HTTP answers recorded for it. Imported rows are never rewritten.
The observation rules receive the same result as `data["services"]`; each observation cites the
correlated record, earlier records that said the same and one record of each other kind of evidence.
The rules about duplicates, changes and contradictions keep comparing the imported rows.

**Execution and coverage.** The run outcome says how the commands ended. `Overview.gaps` separates
what is still unknown (`unfinished`: ports left, steps or operations not finished, open ports without
an identified service) from what nobody asked for (`not_requested`: ports outside the profile, UDP,
references, path enumeration). The verdict is `incomplete`, `limited` or `no known gaps`; it never
says that a target is fully known.

**Provenance, not scores.** Every value carries one of five words: *confirmed* (ZeroScope sent a
query and the server answered in that protocol), *declared* (the server or page states it about
itself), *label* (Nmap's port table; the service was not identified), *tool* (reported by an
imported tool result) and *historical* (an older import that a newer scan no longer lists). They
describe where a value came from; they are not ranks. Nothing is classified as a vulnerability,
and there is no severity or confidence score. The port table distinguishes protocol confirmation
from an imported tool report. A product or version from a banner or an HTTP `Server` header
is a declaration, linked to the import that supplied it.

**Highlights.** They are an ordering of attention, not severity, and the order is fixed:
banners (declared product and version; hidden without `--all` when the port table already says
it), contradictions between sources, web resources found, web
statuses, redirects (never followed), authentication challenges (never answered),
`robots.txt` entries (never requested), forms with a password field, other host names,
referenced paths without a recorded answer, response headers, TLS certificate facts, a path whose
recorded answers differ, other protocol answers and incomplete results. Inside a kind they are
sorted by port and a stable key, so the same workspace always yields the same list. The terminal
shows up to ten after removing entries already covered elsewhere in the compact view.
`summary --all` includes the remaining highlights.

**Web grouping.** Answers for the same URL and method form one row that lists every distinct
status (`200 / 403` marks a path whose recorded answers differ) and every import behind it.
When five or more Gobuster results share one status and size they are shown once as "the same
answer" (a wildcard or catch-all) instead of as rows. A size is `-` when the method returns no
body (`HEAD`), never `0`.

**Coverage.** Steps come from the `run-summary` audit event (below); steps of older runs are
marked as such and do not raise warnings. Counts of closed, filtered and unexamined ports describe
the latest run (all its blocks), or a file imported by hand after it. An open port the latest run
did not examine is shown as `open (earlier)`. The executive summary opens with the limits
of the recorded coverage. The detailed view lists follow-up kinds without a matching port as
not applicable. Historical UDP imports remain visible. A workspace without a recorded run
indicates this in its summary. A page title comes from a recorded `GET /` answer with 2xx.

**Terminal safety.** All server-supplied text goes through one sanitizer: control characters,
bidirectional overrides and C1 codes are shown as visible escapes (such as `\x1b`), never emitted. With
no terminal or `NO_COLOR` there are no escape sequences. The ASCII symbol set is used when the
output encoding cannot represent the Unicode one. Rich's own truncation marker is avoided because
it is not ASCII; long cells are folded.

**Live output and the run summary.** `cli.session.Session` records every step with its status,
detail and duration. With `compact=True` (the default for `scan`) the console groups follow-ups
and shows important warnings as they occur. `-v` shows planned commands, evidence files,
responses and an expanded overview. After the run, `cli.enumeration` appends one
`operation: "run-summary"` event to the audit log: command, target, workspace, profile, outcome
(`completed`, `partial`, `failed`, `interrupted`), start time, duration, follow-up kinds that did
not apply and every step (`status`, detail up to 300 characters, seconds; steps that never started
are listed as `not run`). The authorization events are unchanged: exactly one `explicit-command`
per stage. Console output is also copied into the audit by `AuditedGroup`, so progress is printed
as lines, never with live-updating widgets.

### Reconnaissance engine (advanced review)

| Module | Role |
| --- | --- |
| `execution.nmapdata` | Verifies listed Nmap files against reviewed builds and prepares a private data directory with an empty script database and reduced probe file; it does not prove that every possible Nmap data source is covered |
| `execution.nmapreleases` | SHA-256 of the programs and data files of each reviewed Nmap build |
| `execution.sensitive` | One list of ports and answering services that get no probe and no query |
| `execution.metadata` | Fixed pre-authentication exchanges (mail upgrade, RDP, RPC, NetBIOS) and their bounded parsers |
| `execution.selection` | Chooses queries by what answered, else by port number; the extension point for a new protocol family |
| `execution.budget` | One load budget from which Nmap and Gobuster take their ceilings, in `scan` and standalone `web`; the Nmap UDP scan is capped at 100 probes/s |
| `execution.privilege` | How the Nmap UDP processes get raw sockets with the least privilege: root, verified file capabilities, `sudo -n` for that process only, none; the sudo credentials' lifetime (asked once before any traffic, renewed only while the first elevated process runs, dropped after the last has started) |

A new protocol family needs a fixed operation (no free arguments), a parser with bounds, a
selection rule, a side-effect entry in the compliance matrix and a test against a stand-in and,
where possible, a real daemon.

**Coverage ledger.** `Session.operation(kind, port, status, reason)` keeps one state per applicable
query: pending, completed, partial, failed, no response, skipped, omitted, not run or interrupted.
It is written into the `run-summary` event together with the port coverage, the UDP states and the
load budget, the settings of the run and the load events (rate limiting, a silent target, a tool
stopped early). `--resume` reads the latest such event: examined port ranges, discovery and
identification imports and completed queries are not repeated, and differences in settings or Nmap
version are announced. A `scan-checkpoint` event after each finished port block covers a process
that is killed before it can write its summary. The overview compares the two
latest scans of a target; a port that the newer run did not examine is not reported as closed.

### Performance (phase 9)

`scripts/benchmark.py` builds synthetic, fictional data (a 1,000,000-line wordlist, 20,000
Gobuster results, 5,000 ports, a 19 MiB audit log) in a temporary directory and times the local
paths. It sends no traffic and is a development tool, not part of the installed package. The
bottlenecks it found were all local text processing:

| Change | Why it is safe |
| --- | --- |
| `reporting.reports.redact` and `md`: a trigger-word check before the heavy patterns, precompiled patterns, a linear scan for secret-like names, `html.escape` plus a translation table | The previous expression took quadratic time on long runs of name characters. `tests/test_performance_equivalence.py` keeps verbatim copies of the old functions and compares them on fixed cases and thousands of random strings |
| `execution.wordlist.normalize` and `request_url`: a fast path for plain entries; anything else (percent-encoding, dots, unusual characters) still takes the full validator | Differential tests against the reference implementation over every origin and entry class; the origin check on every request is unchanged |
| `Wordlist.groups()` caches the split per base path | The cache is keyed by the validated entries, which are immutable after preparation |
| `Finding.id` is a `cached_property`; `target_key` is `lru_cache`d; `analyze` writes with `executemany` | Same values and same rows; a repeatability test checks identifiers and stored values |

Evidence integrity is untouched: hashing, audit appends with `fsync`, the origin and scope checks
and the output limits were not changed for speed. The numbers are in the [roadmap](ROADMAP.md).

This architecture makes no claim of OSCP+ compliance or specific approval from OffSec.
