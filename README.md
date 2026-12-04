# ZeroScope

**Discover. Enumerate. Understand.**

ZeroScope is a local-first foundation for organizing security assessment work. The current
release imports previously collected local Nmap XML, Gobuster text, and HTTP responses into
workspace-local SQLite storage and organizes those records using deterministic descriptive rules.
Rich dashboards present the locally stored results. Explicitly confirmed, fixed profiles can
inventory TCP ports and query HTTP(S) or TLS on one authorized IP. ZeroScope does not perform exploitation, automated
vulnerability detection, credential attacks, or AI/API integration.

> **OSCP+ compliance is not confirmed.** The user reports an OffSec response dated 3 December
> 2026 allowing custom tools and recognition automation under stated conditions, while forbidding
> automated exploitation. This is not a specific approval of ZeroScope; the use of AI assistance
> in prior development remains unresolved. Check the applicable rules with OffSec.

## Requirements and installation

Python 3.11 or newer is required. Kali Linux is the primary target; Windows and macOS are
development platforms. From the project root:

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev]"
```

For a stable Kali installation, install `pipx` using the system package manager, then run
`pipx ensurepath` and, from the project root, `pipx install .`. Open a new shell if needed:
`zeroscope --version` should then work from any directory. Installing dependencies may require
network access; import, reporting and audit operations remain offline. A regular pipx
installation is separate from the editable development installation above.

On Windows PowerShell, use `py -3.13 -m venv .venv` (or another installed Python 3.11+)
and activate it with `.\.venv\Scripts\Activate.ps1`. The executable can also be run directly
as `.\.venv\Scripts\zeroscope.exe` without activation.

## Usage

```sh
zeroscope --help
zeroscope --version
zeroscope init /path/to/workspace
zeroscope status /path/to/workspace
zeroscope import nmap /path/to/nmap.xml --workspace /path/to/workspace
zeroscope import gobuster /path/to/gobuster.txt --base-url https://example.test --workspace /path/to/workspace
zeroscope import curl /path/to/response.http --url https://example.test --workspace /path/to/workspace
zeroscope targets --workspace /path/to/workspace
zeroscope services --workspace /path/to/workspace
zeroscope resources --workspace /path/to/workspace
zeroscope imports --workspace /path/to/workspace
zeroscope import-info 1 --workspace /path/to/workspace
zeroscope evidence 1 --output /path/to/restored-file --workspace /path/to/workspace
zeroscope analyze --workspace /path/to/workspace
zeroscope findings --workspace /path/to/workspace --target 192.0.2.10 --category observed
zeroscope findings --workspace /path/to/workspace --service https --source 1
zeroscope findings show FINDING_ID --workspace /path/to/workspace
zeroscope findings review FINDING_ID --state reviewed --workspace /path/to/workspace
zeroscope dashboard --workspace /path/to/workspace
zeroscope dashboard --target 192.0.2.10 --workspace /path/to/workspace
zeroscope target show 192.0.2.10 --workspace /path/to/workspace
zeroscope target show 192.0.2.10 --verbose --workspace /path/to/workspace
zeroscope findings --pending --sort category --workspace /path/to/workspace
zeroscope findings --include-inactive --verbose --workspace /path/to/workspace
zeroscope report -w /path/to/workspace
zeroscope report --target 192.0.2.10 --language en -w /path/to/workspace
zeroscope report export --format markdown --output ./report.md -w /path/to/workspace
zeroscope report export --format obsidian --vault /path/to/vault -w /path/to/workspace
zeroscope audit -w /path/to/workspace
zeroscope audit export --output ./audit-redacted.zip -w /path/to/workspace
zeroscope audit export --private --output ./audit-private.zip -w /path/to/workspace
zeroscope doctor -w /path/to/workspace
zeroscope scan 192.0.2.10 --dry-run -w /path/to/workspace
zeroscope scan 192.0.2.10 --profile tcp-basic -w /path/to/workspace
zeroscope scan 192.0.2.10 --profile tcp-common -w /path/to/workspace
zeroscope scan 192.0.2.10 --profile tcp-full -w /path/to/workspace
zeroscope scan 192.0.2.10 --create-workspace -w /path/to/new-workspace
zeroscope scan 192.0.2.10 --web-url http://192.0.2.10:8080 --wordlist ./paths.txt --tls-port 443 -w /path/to/workspace
zeroscope web 192.0.2.10 --url http://192.0.2.10:8080 --wordlist ./paths.txt -w /path/to/workspace
zeroscope tls 192.0.2.10 --port 443 -w /path/to/workspace
```

`scan` accepts one literal IPv4 or IPv6 address, not names, CIDR ranges, address lists or
zone identifiers. It displays the scope and command and asks for confirmation before starting
Nmap. The fixed profiles all use `-n -Pn --disable-arp-ping -sT --max-parallelism 8` and XML output (plus `-6` for
IPv6); they use TCP connect scanning without NSE, UDP, OS detection or active version probing:

| Profile | Fixed port selection | Timeout |
| --- | --- | --- |
| `tcp-basic` | `-p 21,22,25,53,80,110,139,143,443,445,3306,3389,5432,5900,8080,8443` | 300 s |
| `tcp-common` | `--top-ports 1000` | 1,800 s |
| `tcp-full` | `-p 1-65535` | 7,200 s |

`tcp-common` uses the installed Nmap `nmap-services` frequency data; its exact list can vary with
that data and is recorded in Nmap's XML `scaninfo`. ZeroScope checks that the XML describes 1,000
distinct TCP ports and that each reported port belongs to that list. The data file itself is not
archived, so the scan is not guaranteed to be reproducible with a different Nmap installation.
For `tcp-full`, the XML scaninfo must cover all 65,535 TCP ports before it can be imported.
Larger profiles generate more connections and can reach their timeouts on slow networks. Elapsed
time and completion status are shown without estimating percentages.
Multicast, unspecified and IPv4 limited-broadcast addresses are rejected. ZeroScope cannot infer
whether an address is a directed broadcast on the operator's network; verify the target and scope.
Nmap service names in these profiles are port-based labels, not verified services or versions.
Newly executed scans mark that provenance in stored views, findings and reports. Older imports
without provenance markers cannot be classified retrospectively; inspect their original evidence
and Nmap options before treating a service name as verified.

New imports also retain Nmap XML's `service` method (`table` or `probed`) and confidence when
present. Views and reports describe `probed` as a claim reported by the imported XML, not an
independent verification; missing products or versions remain incomplete. The 0–10 confidence
is Nmap's reported scale, not a probability. `import-info ID` verifies the original evidence hash
and shows Nmap version and command text reported in the XML. That text is not necessarily a
recoverable exact argument vector and may contain sensitive data. Previously imported evidence is
unchanged; imports without recorded metadata remain of unknown origin. The XML does not reliably
identify which individual probe or NSE script supplied a result.

There is **no active service/version identification profile** in this release. `-sV` remains
disabled because it automatically selects installed NSE `version` scripts, whose behavior and
provenance cannot be restricted or verified solely by the `-sV` option. See the
[OSCP+ review](docs/OSCP_COMPLIANCE.md#nmap-version-detection-review).
`--dry-run` does not execute Nmap, create a workspace or generate network traffic. It records
the ZeroScope invocation when an existing workspace is supplied. `doctor` queries the local
Nmap version and requires an existing workspace so that query can be audited. A scan has a
profile-specific timeout shown above; Nmap's version query has a 10-second timeout. Nmap must be on PATH.

Optional `--web-url` adds a `curl` HEAD request to the explicitly displayed HTTP(S) origin. The
origin must contain the same literal IP as the authorized target, without credentials, paths,
queries or fragments. Redirects are recorded but never followed, and proxy environment variables
are ignored. `--wordlist` adds Gobuster HEAD requests to that origin with two workers, 100 ms
delay, a 10-second per-request timeout and a 600-second operation timeout. The ASCII wordlist must
contain 1–1,000 safe relative path entries and be at most 256 KiB; ZeroScope stores a normalized
copy and its SHA-256. Requests are sequential across tools. HEAD is intended to be read-only, but
servers can implement it incorrectly; review the target and wordlist before authorizing requests.
`curl` and Gobuster must be installed on PATH; their local versions and exact argument vectors are
audited. HTTPS requests use normal certificate validation and may fail for untrusted certificates.
Servers can return sensitive headers such as session cookies even to a HEAD request; original
output and private audit records are retained unredacted, so protect the workspace and review
any export before sharing.

Optional `--tls-port` adds one Python SSL handshake to the same IP and port. It records the
negotiated protocol, cipher and SHA-256 of the server-provided DER certificate. **Certificate
trust and hostname are not verified**; this is descriptive inventory, not a secure connection or
a vulnerability assessment. No client certificate, credentials, application request or SNI name
is sent. TCP connection and TLS handshake each have a 10-second timeout. The certificate bytes
are stored as original evidence; TLS observations appear in the target view, dashboard and reports.
The standalone `web` and `tls` commands provide the same confirmation and `--dry-run` behavior.
An optional stage failure produces a nonzero exit code while preserving successful earlier imports;
timeouts and interruptions preserve available process output. DNS and other protocol adapters
remain disabled pending a reviewed scope-safe design. All new stages require validation in an
authorized Kali lab; no external scans were performed during development.

The engine writes a private audit start event before each Nmap process, then records exact
arguments, return code, output and evidence hashes. Original stdout and stderr bytes are stored
in the workspace `evidence/` directory, including partial output from timeouts and interruptions
when available. Successful in-scope XML is imported into SQLite using the existing parser.
Incomplete, failed, out-of-scope or unexpected NSE results are retained as evidence but not
imported. Private audit archives include and verify the external output files. A recording
failure after Nmap has started is reported and may leave an incomplete event. Successful `scan`,
`web` and `tls` commands update analysis automatically; run `analyze` after manual imports.

The path is optional and defaults to the current directory. Initialization creates
`.zeroscope/workspace.json` and the `results/`, `evidence/`, and `reports/` directories.
Existing files are not overwritten. A workspace already containing the marker is not
reinitialized. Status returns a nonzero exit code when the workspace is invalid or required
directories are missing. Commands in an existing workspace now write private audit records.

Import commands read local files only. `--workspace` defaults to the current directory and
`--url` for curl is optional; no URL is contacted. Nmap inputs must contain a successful
finished run; NSE output is stored as text, never interpreted. Gobuster directory-mode output
must include status and size for each result; the supplied base URL is prepended to its paths.
Curl inputs must include HTTP response headers and a blank line followed by the body (including
an empty body). Bodyless informational/redirect header blocks followed immediately by another
HTTP status block are supported. HTTP response formats that interleave redirect bodies with
subsequent headers are not supported. Capture the full response, not `curl -I` output with a
nonzero Content-Length. Inputs must be at most 50 MiB.

The database `.zeroscope/zeroscope.sqlite3` is created on the first successful import. Each
import stores the exact original bytes, source path, UTC timestamp and SHA-256; parsed facts
retain their import ID. A duplicate means identical bytes, importer and URL context, regardless
of filename. Different contexts are retained independently. Contradictory observations are
preserved, not merged. `evidence` verifies the stored hash and restores bytes to a new file
without overwriting. HTTP headers, bodies and NSE text are also available in the SQLite database.
SHA-256 detects changes to stored bytes but is not a signature or protection against an attacker
modifying both the bytes and hash.

`analyze` processes stored records only, without modifying original evidence. It upgrades
version-1 and version-2 databases transactionally and recomputes active observations idempotently; run it
again after each import. Finding IDs are stable for the same rule and grouping key. Review
status defaults to `unreviewed`; use `reviewed` or `unreviewed` with `findings review`. If
the values or sources of a reviewed observation change, it becomes unreviewed again. The
`findings` list displays ID prefixes; `show` and `review` accept a unique prefix of at least
eight characters. `--target` and `--service` match substrings; `--category` is exact;
`--source` matches an import ID or a source-path/hash substring. Service filters apply only
to observations with a reported service. `--pending` hides reviewed observations; `--sort`
accepts `rule`, `target`, `category`, `review`, or `date`, and `--reverse` reverses the order.
The compact list groups related HTTP resource findings and comparison findings while preserving
each finding ID and review state. It shows value excerpts, import numbers and source filenames.
`findings --verbose` lists active findings separately. Use `findings show ID` for complete
stored values, full source paths, hashes and record references. `--include-inactive` includes
retained inactive findings, whose details remain accessible by ID.

Categories are `observed`, `incomplete`, `contradictory`, `changed`, and `duplicate`. Different
values across imports are not proof of a simultaneous conflict: imports can reflect different
times. Different HTTP responses are displayed as variants, not contradictions; request conditions
may differ. Legacy HTTP contradiction findings are retained as inactive after reanalysis, with
their IDs, evidence and review states intact. Changes compare consecutive imports that contain
the same key; order means import ID, not scan time, and absent values are not interpreted as
changes. URLs are grouped by their
literal recorded URL, and URL hosts are not correlated with IP addresses through DNS. Findings
are descriptive and do not classify vulnerability severity or recommend attacks. See the
[architecture](docs/ARCHITECTURE.md) for rule definitions and limitations.

The dashboard counts distinct observed target identifiers, open endpoints, named services and
web resources. Port state and service counters use the latest record per target, protocol and
port by import order, breaking ties by record order within an import. These are historical
observations, not live state. An omitted port is not assumed closed. Target identifiers are
recorded IP addresses and URL hosts, not inferred DNS associations. Target selection is an
exact address or URL host (case-insensitive for names); hostnames recorded by Nmap are shown
under their associated IP, but are not automatically merged with URL hosts. Resources with no
URL are included in global resource counts but cannot be assigned to a target. Findings counts
reflect the last analysis and may be stale. The last import and analysis freshness are always
workspace-wide, even when a target is selected. Version-2 workspaces show unknown freshness
until `analyze` runs. `NO_COLOR=1` disables terminal colors.

The target view groups ports and web resources and highlights differences, incomplete data,
versions, redirects and other/custom headers. `target show TARGET --verbose` includes every
stored target record, finding ID, full source path and hash; original file bytes remain available
with `evidence`. Displayed terminal control characters from imported data are escaped.

Reports list historical records,
analysis freshness and evidence hash verification, and default to Spanish (`--language en` for
English). Obsidian exports use `ZeroScope/Workspaces/<workspace-id>/Overview.md`, with linked
`Targets/`, `Findings/` and `Evidence/` documents. Regeneration replaces only a
marked block and preserves notes outside it; existing files without markers are refused.
URL credentials, queries and fragments are omitted, and only selected HTTP headers are included.
Best-effort redaction handles common credential patterns, but unknown formats and arbitrary
content can contain secrets: manual review is required before sharing any output. Original
evidence is never redacted in the workspace. Audit events and source snapshots are private:
they can contain full commands, output, secrets and filesystem paths. Protect the workspace.

Audit export writes a new deterministic ZIP. The default redacted archive omits original
evidence and source files, applies best-effort redaction to events, and is not a complete
record of commands and output. `--private` includes original evidence, unredacted events and
the available captured source files. It is not safe to share without reviewing it. The export
itself is deliberately excluded from the event log to make repeated exports reproducible.
Commands predating this feature and output written outside redirected Python streams cannot be
reconstructed. A start event is persisted before a workspace command begins; if that fails,
the command does not start. If recording completion fails, ZeroScope warns on stderr and the
start remains incomplete. A `started` entry can also indicate a forced termination. Commands
without an identifiable existing workspace cannot be associated with an audit log. Audit export
is excluded to avoid recursion.

Each event records the ZeroScope version, installation type (`editable` or `installed` when
detectable), source fingerprint and whether it differs from the preceding event. The private
archive retains the captured Python package files and installed distribution metadata for each
fingerprint. The fingerprint identifies captured files, not proof of loaded bytecode; an installed
distribution may lack the original `pyproject.toml`. Use a fixed stable installation during the
exam, preserve its full source distribution separately, and do not modify it during use.

## Fictional demo

The files in [`examples/demo/`](examples/demo/) contain only fictional documentation addresses
and `.test` names. From the project root, create a **new** local workspace:

```sh
zeroscope init ./demo-workspace
zeroscope import nmap examples/demo/nmap-initial.xml -w ./demo-workspace
zeroscope import nmap examples/demo/nmap-followup.xml -w ./demo-workspace
zeroscope import gobuster examples/demo/gobuster.txt --base-url http://192.0.2.10 -w ./demo-workspace
zeroscope import curl examples/demo/curl.http --url http://192.0.2.10/admin -w ./demo-workspace
zeroscope import curl examples/demo/second.http --url http://192.0.2.20:8080 -w ./demo-workspace
zeroscope analyze -w ./demo-workspace
zeroscope dashboard -w ./demo-workspace
zeroscope target show 192.0.2.10 -w ./demo-workspace
zeroscope findings --pending --sort category -w ./demo-workspace
```

URLs are identifiers only; ZeroScope does not contact them. Use a fresh workspace for repeated
demonstrations because identical imports are rejected.

Workspaces may contain sensitive material. Keep them private and outside version control.
The supplied `.gitignore` is a safeguard, not a guarantee: review all changes before sharing.

## Development and design

- [Architecture](docs/ARCHITECTURE.md)
- [Roadmap](docs/ROADMAP.md)
- [OSCP+ compliance](docs/OSCP_COMPLIANCE.md)
- [Development guide](docs/DEVELOPMENT.md)
