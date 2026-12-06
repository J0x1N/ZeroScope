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
outside notes and link target, finding and evidence documents. The CLI records workspace command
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

`execution.nmap` exposes only the local version query and the closed `tcp-basic`, `tcp-common`,
and `tcp-full` profiles. A scan
requires one validated literal IP; running the command with that target is the explicit
authorization, recorded with the displayed plan (no interactive prompts). The argument vector is constructed
internally and passed without a shell. `-n -Pn --disable-arp-ping -sT --max-parallelism 8` disables DNS and Nmap's
host-discovery probes; the operating system may still use ARP/ND to reach the target. The fixed TCP
port selections and timeouts are documented in the README. `tcp-common` uses Nmap's installed
frequency data; the XML scaninfo is validated as 1,000 distinct ports and checked against each
reported port. The data file is not archived, and the actual selection can vary between installs.
`tcp-full` scaninfo must cover all TCP ports from 1 through 65535.
Elapsed time is displayed periodically without an estimated completion percentage. No NSE or
version detection is enabled: Nmap's port-based
service labels are guesses. Before either external process, a private start event and source
snapshot are stored; stdout and stderr are saved as original bytes and hashed. The tool event
records arguments, timing, version, status and return code. Timeout and interruption kill the
child and retain available output. An audit start failure prevents process launch; a later failure
is surfaced. Successful XML is parsed with the existing importer only after target, protocol,
port and absence-of-NSE checks. Private audit ZIPs verify and include external output files.
`doctor` runs version queries only with a workspace, so that they are audited.

`cli.enumeration` defines the network commands; `cli.session` runs authorized steps one at a time
and records each as completed, partial, failed, skipped, interrupted or not run, so one failure
never discards earlier imports. `execution.selection` is a pure function from open TCP ports to at
most eight follow-ups per kind. `core.workspace.default_workspace` selects the current workspace
or a per-address directory under `~/zeroscope` (`ZEROSCOPE_HOME`). `execution.lock` allows one
network execution per workspace.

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
recoverable from the XML alone. No version-detection profile has been enabled.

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

This architecture makes no claim of OSCP+ compliance or specific approval from OffSec.
