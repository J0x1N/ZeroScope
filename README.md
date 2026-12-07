# ZeroScope

**Discover. Enumerate. Understand.**

ZeroScope is a local-first tool for organizing and documenting security assessment work. One
command inventories the TCP ports of a single explicitly authorized IP, offers a closed set of
descriptive queries for the open ports, stores every output with its SHA-256 in a local SQLite
workspace, and records a private audit trail. It also imports previously collected Nmap XML,
Gobuster text and HTTP responses. ZeroScope does not perform exploitation, automated vulnerability
detection, credential attacks, or AI/API integration.

> **OSCP+ compliance is not confirmed.** The user reports an OffSec response dated 3 December
> 2026 allowing custom tools and recognition automation under stated conditions, while forbidding
> automated exploitation. This is not a specific approval of ZeroScope; the use of AI assistance
> in its development remains unresolved. Check the applicable rules with OffSec.

## Quick start

```sh
zeroscope doctor                       # which external tools are available
zeroscope scan 192.0.2.10 --dry-run    # preview: no tools, no traffic, nothing created
zeroscope scan 192.0.2.10              # from any directory
zeroscope scan 192.0.2.10 --wordlist ./paths.txt
```

`192.0.2.10` is a documentation placeholder; use only an address you are authorized to assess.
Running the command with a target **is** the authorization: `scan` shows the workspace, scope,
dependencies and exact commands, then runs the configured flow without asking per tool or stage.
Safety comes from technical validation (one literal IP, a closed operation catalogue, origin
checks on every request, no automatic scope expansion), the full audit log and `--dry-run`, not
from repeated questions. While it runs it prints one calm line per step; it ends with an
overview of what was found, what was not covered and where the evidence is (see
[Terminal output](#terminal-output)). Add `-v` for the full command, file and response detail.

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
installation is separate from the editable development installation above. After updating the
source, reinstall with `pipx install --force .`.

External tools are located on `PATH` and never installed by ZeroScope:

| Tool | Used for | Required |
| --- | --- | --- |
| `nmap` | port inventory (`scan`) | for `scan` |
| `curl` | HTTP(S) queries | optional |
| `gobuster` | path enumeration with a wordlist (3.8.2 and older output formats) | optional |
| `dig` (`bind9-dnsutils`) | DNS queries | optional |
| `ldapsearch` (`ldap-utils`) | LDAP rootDSE | optional |

A missing optional tool is reported and its automatic follow-up is marked `skipped`; a command
that explicitly requests it fails.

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
zeroscope scan 192.0.2.10 --profile tcp-common -w /path/to/workspace
zeroscope scan 192.0.2.10 --profile tcp-full --ports-only
zeroscope scan 192.0.2.10 --skip ldap --skip greeting
zeroscope scan 192.0.2.10 -v
zeroscope summary -w /path/to/workspace
zeroscope summary --all --target 192.0.2.10 -w /path/to/workspace
zeroscope inventory -w /path/to/workspace
zeroscope scan 192.0.2.10 --domain lab.example.test
zeroscope scan 192.0.2.10 --web-url http://192.0.2.10:8081 --get --tls-port 4443
zeroscope web 192.0.2.10 --url http://192.0.2.10:8080 --get
zeroscope web 192.0.2.10 --url http://192.0.2.10:8080 --wordlist ./paths.txt --gobuster-method GET --extensions php,txt
zeroscope tls 192.0.2.10 --port 443
zeroscope banner 192.0.2.10 --port 21
zeroscope smb 192.0.2.10
zeroscope dns 192.0.2.10 --domain lab.example.test
zeroscope ldap 192.0.2.10
```

Every command that sends traffic accepts `--dry-run` and `-w/--workspace`.

## Integrated scan

`scan` accepts one literal IPv4 or IPv6 address, not names, CIDR ranges, address lists or zone
identifiers. Nothing is added to the scope automatically: redirects, hostnames, certificate names
or DNS answers are recorded but never queried.

1. **Workspace.** `-w` if given; otherwise the current directory when it is a workspace; otherwise
   `~/zeroscope/ip-TARGET` (`$ZEROSCOPE_HOME` replaces `~/zeroscope`). A new workspace is created
   only after authorization.
2. **Preview.** Scope, profile, available tools, exact Nmap arguments, explicitly requested
   queries and the catalogue of possible follow-ups. The command itself is the authorization, which
   is recorded in the audit log together with the displayed plan.
3. **Port inventory** with the selected Nmap profile, imported automatically.
4. **Follow-up selection** from ports Nmap reported `open`, shown with their exact arguments and
   recorded as part of the authorization. There is no second question; use `--ports-only` or
   `--skip KIND` to leave queries out.
5. **Queries**, one at a time; each result is imported and a failure does not discard earlier ones.
6. **Analysis and overview.** The same deterministic analysis as `analyze`, then the overview
   described under [Terminal output](#terminal-output). A run summary (profile, outcome, duration
   and every step with its status) is added to the audit log.

| Open TCP port (or equivalent port label) | Follow-up |
| --- | --- |
| 80, 81, 443, 591, 3000, 5000, 8000, 8008, 8080, 8081, 8443, 8888, 9443 | `web` |
| 443, 465, 636, 853, 990, 993, 995, 3269, 4443, 8443, 9443 | `tls` |
| 21, 22, 23, 25, 110, 143, 587, 3306, 5900 | `greeting` |
| 445 | `smb` |
| 389, 3268 | `ldap` |
| 53 | `dns` |

At most 8 ports per follow-up kind are selected; the rest are listed for explicit execution.
`--ports-only` disables follow-ups and `--skip KIND` omits one kind. The default `tcp-basic`
profile does not include port 389 and several others above; use `tcp-common` or `tcp-full`, or
the individual commands. `--web-url` (with optional `--get` and `--wordlist`) and `--tls-port`
add explicit queries that run even if the port inventory does not select them; a `--wordlist`
given with `--web-url` applies only to that origin. `--create-workspace` is accepted for
compatibility but no longer needed.

| Exit code | Meaning |
| --- | --- |
| 0 | Finished; includes skipped optional tools |
| 1 | A step failed or returned partial results; completed results are retained |
| 3 | The operation ran but its audit completion could not be recorded |
| 130 | Interrupted; completed results are retained |

### Nmap profiles

All profiles use `-n -Pn --disable-arp-ping -sT --max-parallelism 8` and XML output (plus `-6`
for IPv6): TCP connect scanning without NSE, UDP, OS detection or active version probing.

| Profile | Fixed port selection | Timeout |
| --- | --- | --- |
| `tcp-basic` (default) | `-p 21,22,25,53,80,110,139,143,443,445,3306,3389,5432,5900,8080,8443` | 300 s |
| `tcp-common` | `--top-ports 1000` | 1,800 s |
| `tcp-full` | `-p 1-65535` | 7,200 s |

`tcp-common` uses the installed Nmap `nmap-services` frequency data; its exact list can vary with
that data and is recorded in Nmap's XML `scaninfo`. ZeroScope checks that the XML describes 1,000
distinct TCP ports and that each reported port belongs to that list. The data file itself is not
archived, so the scan is not guaranteed to be reproducible with a different Nmap installation.
For `tcp-full`, the XML scaninfo must cover all 65,535 TCP ports before it can be imported.
Larger profiles generate more connections and can reach their timeouts on slow networks. Elapsed
time and completion status are shown without estimating percentages. Multicast, unspecified and
IPv4 limited-broadcast addresses are rejected. ZeroScope cannot infer whether an address is a
directed broadcast on the operator's network; verify the target and scope.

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

There is **no active service/version identification profile**. `-sV` remains disabled because it
automatically selects installed NSE `version` scripts, whose behavior and provenance cannot be
restricted or verified solely by the `-sV` option. See the
[OSCP+ review](docs/OSCP_COMPLIANCE.md#nmap-version-detection-review). Version results collected
outside ZeroScope can still be imported with `import nmap`.

## Web enumeration

A web origin is `http(s)://` plus the same literal IP as the target and an optional port, without
credentials, query or fragment. **The origin (scheme, host and port) is the security boundary**,
not the directory of the URL: `--url http://192.0.2.10:8080/app/` is allowed and the wordlist can
also reach other routes of the same origin (see below). During `scan`, HTTP or HTTPS is decided by
which one actually answers (the expected scheme is tried first).

| Operation | Request | When |
| --- | --- | --- |
| headers | `HEAD /` | always |
| root | `GET /` | `scan` follow-up, or `--get` |
| robots | `GET /robots.txt` | `scan` follow-up, or `--get` |
| options | `OPTIONS /` | `scan` follow-up, or `--get` |

`curl` ignores its configuration file and proxies, never follows redirects, allows only HTTP and
HTTPS, limits connections to 5 s, requests to 20 s and bodies to 2 MiB. Every status code is
recorded as received, including 401, 403 and 501. **HTTPS certificates are not verified**
(`--insecure`, `--no-tls-validation`): certificates rarely match a literal IP, so no trust is
claimed.

`--wordlist` runs Gobuster directory enumeration:

| Setting | Default | Limits |
| --- | --- | --- |
| `--gobuster-method` | `HEAD` | `HEAD` or `GET` |
| `--threads` | 10 (Gobuster's default; 10 s per request) | 1–100 |
| `--delay` | 0 ms | 0–10,000 ms between requests of each worker |
| `--extensions` | none | up to 5 |
| `--exclude-status` | only 404 hidden | up to 20 extra codes |
| `--exclude-length` | none | up to 10; `GET` only |
| `--max-requests` | 1,000,000 per origin | 1–50,000,000 |
| `--gobuster-timeout` | derived from request count and threads | 60–172,800 s (derived: 600–43,200 s) |
| Wordlist file | — | any readable regular file, up to 512 MiB, read in a stream |

The wordlist is a local file anywhere on the system, for example
`/usr/share/wordlists/dirb/common.txt`, `/usr/share/seclists/Discovery/Web-Content/common.txt` or
`~/wordlists/custom.txt`. It is opened read-only, hashed while it is read and never modified; it
does not need to be inside the workspace. Large lists are read progressively (no full load into
memory) and no longer have the old 50,000-entry limit.

**Entry validation** treats every line as the text of a URL path (see
[OSCP+ compliance](docs/OSCP_COMPLIANCE.md#path-enumeration-versus-path-traversal)):

- Accepted: `@`, `_`, `-`, `~`, `$`, `.svn`, `.git`, `.git/HEAD`, `.well-known/...`, hidden
  files, extensions, nested directories, trailing slashes, names containing dots such as `..foo`
  or `a..b`, spaces, Unicode, other valid URL characters and percent-encoding (`%41` is `A`,
  `%20` is a space, `%25` is `%`). A leading `/` makes an entry origin-absolute.
- Not requested, and reported with its line number and reason: an absolute URL or `//host`
  (it would change protocol, host or port), `?` and `#` (query and fragment are not path text),
  backslashes, control characters, NUL and encoded line breaks, invalid UTF-8, encoded `/` or `\`
  inside a name, entries over 2,048 characters, and dot segments (`.`, `..`, `...`, also
  encoded, double-encoded, `..;/` or fullwidth forms).
- Blank lines and `#` comment lines, BOM, CRLF or LF line endings, and duplicates are handled and
  counted. Unusable entries are skipped and listed; `--strict-wordlist` aborts instead.

Every request URL is built with the Python URL library and its scheme, host and port are checked
against the authorized origin before anything runs; wordlist content is never part of a command
line and is never executed. With a base path (`/app/`), relative entries are requested below it
and entries beginning with `/` are requested from the origin root, in at most two Gobuster runs.
To enumerate the root of the same server, use the origin itself or origin-absolute entries.

The normalized list, the rejected entries and the SHA-256 and path of the original file are stored
as evidence of the run. Sizes are stored only for `GET`; with `HEAD` Gobuster reports 0, which is
recorded as an unknown size, not as zero. If Gobuster times out, is interrupted or reports failed
requests, complete result lines are imported and the step is marked partial. Gobuster runs without
`--quiet`, so request errors stay visible. A main page that answers 403 does not stop enumeration.
Gobuster 3.8.2 stops when the server answers nonexistent paths with a fixed response; ZeroScope
prints the exact `--exclude-status` or `--exclude-length` choice that gets past it. There is no
virtual-host or `Host` header option.

`GET`, `HEAD` and `OPTIONS` are intended to be read-only, but a server can implement them
incorrectly; review the target and wordlist before authorizing. Responses can contain session
cookies or other sensitive data, which are retained unredacted in the workspace.

## Other protocols

| Command | What is sent | Recorded |
| --- | --- | --- |
| `tls` | one handshake with Python `ssl`; no SNI, client certificate or data | protocol, cipher, certificate (DER) and SHA-256; **trust not verified** |
| `banner` | TCP connection only; nothing is sent | up to 4,096 bytes of server greeting |
| `smb` | one SMB2 `NEGOTIATE`; no session, login or share access | dialect, signing flags, server GUID and time (SMB1-only servers fail) |
| `dns` | `dig` to the target over TCP with recursion disabled: reverse lookup of the target, plus `SOA`/`NS` for `--domain` | status and records returned |
| `ldap` | `ldapsearch -x` base-scope read of the rootDSE (anonymous bind), fixed attribute list | naming contexts, DNS host name, LDAP versions, SASL mechanisms, vendor |

`ldapsearch` runs with `LDAPNOINIT=1` and `dig` with `-r`, so local client configuration cannot
widen a query. Nothing here reads directory entries, files or shares.

**Deliberately disabled:** Nmap `-sV` and NSE (unreviewed script set); UDP scanning (needs
privileges and its own review); SNMP queries (require community strings, which amounts to trying
credentials); SMB share and user listing and anonymous sessions (access to potentially sensitive
data); FTP and any other login, including anonymous (authentication); DNS zone transfers (bulk
data retrieval); NFS export listing and RPC enumeration (not yet reviewed; `rpcinfo` also offers
no version query to record). Run such checks manually if the rules allow them, document them, and
import the supported outputs.

## Terminal output

`scan` is quiet while it works and complete when it ends.

```text
ZEROSCOPE  Discover. Enumerate. Understand.                    v0.1.0 · ● running
───────────────────────────────────────────────────────────────────────────────
Target     192.0.2.10  one literal IP; no other address is contacted
Profile    tcp-basic · 16 selected TCP ports · timeout 300s
Tools      nmap ✔ · curl ✔ · gobuster ○ missing · dig ✔ · ldapsearch ○ missing
Plan       Nmap TCP connect inventory; no -sV, no NSE: service names stay port labels
           Then, on open ports only: web, tls, greeting, smb, ldap, dns
Running: this command is the authorization for the plan above.
✔ nmap tcp-basic  Nmap status: completed; elapsed 0.1s; import #1
[1/3] web tcp/80
  ✔ curl HEAD http://192.0.2.10/  HTTP/1.1 200 OK; import #2  0.1s
[2/3] greeting tcp/22
  ✔ greeting tcp/22  SSH-2.0-Lab; import #6  0.1s
```

The address is a documentation placeholder and the output above comes from test doubles.
The final overview has fixed sections, in the order a person reads them:

| Section | What it shows |
| --- | --- |
| Header, target panel | Name, slogan, version and run state; target, workspace, profile, run time and how the scope was authorized |
| Cards | Open ports, ports not open, services (confirmed or label only), web paths, highlights to review, evidence |
| Key highlights | The most useful observations first, each with why it matters and where it came from |
| Ports and services | `PORT STATE SERVICE PRODUCT VERSION SOURCE` for open ports; closed and filtered ports are only counted |
| Web enumeration | Per origin: declared server, title, technologies, `robots.txt`, methods and a table of paths with status, size, redirect and source; identical answers are grouped |
| Other protocols | Greetings, TLS certificates (descriptive only) and SMB2/LDAP/DNS values, only when data exist |
| Enumeration coverage | Every step as completed, partial, failed, skipped, interrupted or not run, with the reason, and what the profile did not cover |
| Evidence and audit | Imports verified by SHA-256 (short references only), audit records and the commands to export the report and the audit |

How to read it:

- Every value says where it came from. **Confirmed** means a ZeroScope query or an imported Nmap
  probe identified the protocol. **Declared** values are what a server says about itself (a banner,
  a `Server` header, a certificate); they can be wrong and are never verified. A **port label** is
  only the name Nmap's table gives a port number (`-sV` and NSE are not used), shown in grey with
  a `?`. Older results are marked historical.
- Highlights are an *ordering of attention*, not severity: ZeroScope does not classify an
  observation as a vulnerability and does not compute scores or confidence levels. The order is
  fixed and listed in [Architecture](docs/ARCHITECTURE.md).
- Colour is emphasis only. Emerald green is completed or confirmed, cyan is structure, yellow is
  worth a look or needs review, red is a real error (a failed step or a damaged import) and grey
  is secondary. Every colour also has a symbol or a word, so redirected output, `NO_COLOR` and
  terminals without UTF-8 lose nothing; there are no escape sequences unless the output is a
  terminal. Layouts adapt from 40 to 200 columns: tables become stacked lines when narrow, and the
  output never exceeds 118 columns.
- Text a server supplied (banners, headers, titles, certificate names) is shown as visible
  characters, never as terminal control codes.

Commands:

| Command | Purpose |
| --- | --- |
| `zeroscope summary [--all] [--target IP] [-w PATH]` | Show the same overview from what is already recorded. Reads only; opens no connection. `--all` lists every highlight |
| `zeroscope inventory [-w PATH]` | Every recorded port with its state, including closed and filtered ones |
| `zeroscope scan TARGET -v` | Restores the detailed stream: every planned command, evidence file and response |
| `zeroscope scan TARGET --dry-run` | The exact plan and the tools found; no traffic, nothing created |

The single-purpose commands (`web`, `tls`, `banner`, `smb`, `dns`, `ldap`) keep their own output.

## Execution, evidence and audit

External tools receive a fixed argument vector built by ZeroScope, without a shell, with proxy,
loader-injection, tool-configuration and `LDAP*` environment variables removed. A tool is run only
from an absolute path (not a world-writable file on POSIX); the start event records its real path
and SHA-256. Before each tool or socket query a private start event and a source snapshot are
written; if that fails, nothing is sent. The completion event records exact arguments, tool
version, timing, status, return code, stdout, stderr and evidence hashes. Tools whose version
cannot be recognized are not used. Original output bytes are stored in `evidence/`, including
partial output after a timeout or Ctrl+C. Each tool's output is capped (curl about 2.25 MiB,
dig and ldapsearch 8 MiB, others 50 MiB); a runaway response stops the child, is marked `failed`
and its truncated bytes are kept. Failed, incomplete or out-of-scope results are retained as
evidence but not imported. Output identical to an earlier import is kept as new evidence and
linked to that import. Only one network execution per workspace runs at a time. The explicit
command that authorizes each plan is recorded with the plan.

The audit log is read tolerantly: a damaged line is reported as `malformed-audit-line` and never
makes the log unreadable. On POSIX, the workspace, audit log, evidence and archives are created
owner-only. HTTPS and TLS queries do **not** verify certificate trust. Redaction in the shareable
archive is best-effort. See the [security audit](docs/SECURITY_AUDIT.md) for findings, pending
items and the per-operation compliance matrix; it does not establish OSCP+ approval.

`doctor` lists tools; with `-w` (or inside a workspace) it also runs and audits their local version
queries. `--dry-run` runs no tool, opens no connection and creates no workspace; it is recorded
when an existing workspace is used. `scan`, `web`, `tls`, `banner`, `smb`, `dns` and `ldap` update
the analysis automatically; run `analyze` after manual imports.

## Lab test

From a copy of the repository, with ZeroScope installed, on a machine where ports 8080, 8443 and
2121 are free:

```sh
bash scripts/lab/run-lab-test.sh
```

It starts fictional HTTP, HTTPS and greeting services on `127.0.0.1` only, checks that dry-run
creates nothing, runs the integrated scan with Gobuster, a Gobuster `GET` run, a greeting read,
the report and the private audit export, and verifies the archive hashes and records. It asks
no questions; read the printed plans. It needs `nmap`, `curl`, `gobuster`, `openssl` and `python3`. Other
services already listening on `127.0.0.1` are also queried. Without Nmap and Gobuster (for
example on Windows) `scripts/lab/services.py` can still be used with `zeroscope web`, `tls` and
`banner`, followed by `summary`, `report export`, `audit export` and `scripts/lab/verify_audit.py`.

`python scripts/benchmark.py` measures the local data paths (wordlists, parsing, storage, analysis,
reports and audit export) on synthetic fictional data. It sends no traffic.

## Local workspaces, imports and review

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
may differ. Responses to `OPTIONS` are labeled and excluded from change comparisons. HTTP headers
are grouped per resource, and closed ports that only carry a port-table label are kept in the
inventory without generating further observations. Legacy HTTP contradiction findings are retained as inactive after reanalysis, with
their IDs, evidence and review states intact. Changes compare consecutive imports that contain
the same key; order means import ID, not scan time, and absent values are not interpreted as
changes. URLs are grouped by their
literal recorded URL, and URL hosts are not correlated with IP addresses through DNS. Findings
are descriptive and do not classify vulnerability severity or recommend attacks. See the
[architecture](docs/ARCHITECTURE.md) for rule definitions and limitations.

The dashboard counts distinct observed target identifiers, open endpoints, reported service
names, web resources, TLS observations and service query responses. Names that come only from a
port table are counted separately as port-based labels, not as identified services. Port state and service counters use the latest record per target, protocol and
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
the command does not start. If recording completion fails, ZeroScope reports an error, exits
with code 3 when the command had otherwise succeeded, and the record remains `started` or
`audit-incomplete`. A `started` entry can also indicate a forced termination. A command that
selects or creates its workspace is recorded there from that moment, with the whole captured
output; refused targets create no workspace and therefore no record. Commands
without an identifiable workspace cannot be associated with an audit log. Audit export is
excluded to avoid recursion.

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
