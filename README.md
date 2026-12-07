# ZeroScope

**Discover. Enumerate. Understand.**

ZeroScope is a local-first tool for organizing and documenting security assessment work. One
command examines all 65,535 TCP ports of a single explicitly authorized IP, identifies the
services on the open ones, runs a closed set of descriptive queries on them, stores every output with its SHA-256 in a local SQLite
workspace, and records a private audit trail. It also imports previously collected Nmap XML,
Gobuster text and HTTP responses. ZeroScope does not perform exploitation, automated vulnerability
detection, credential attacks, or AI/API integration.

ZeroScope is licensed under the [MIT License](LICENSE).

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
A default scan takes minutes rather than seconds: it puts quality of the result first and keeps
the load on the target bounded (see [Load on the target](#load-on-the-target)).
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
zeroscope scan 192.0.2.10 --ports-only
zeroscope scan 192.0.2.10 --max-rate 200 --max-parallelism 16
zeroscope scan 192.0.2.10 --no-service-detection --no-wordlist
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
3. **Port discovery** with the selected Nmap profile, `tcp-full` unless you choose another.
4. **Service identification** (`nmap -sV`) on the ports found open, and only on them.
5. **Follow-up selection** from the open ports, shown with their exact arguments and recorded as
   part of the authorization. There is no second question; use `--ports-only` or `--skip KIND` to
   leave queries out.
6. **Queries**, one at a time; each result is imported and a failure does not discard earlier ones.
7. **Analysis and overview.** The same deterministic analysis as `analyze`, then the overview
   described under [Terminal output](#terminal-output). A run summary (profile, outcome, duration,
   which ports were examined and every step with its status) is added to the audit log.

When service identification recognised the protocol that answered, **that** decides the follow-up,
whatever the port number: SSH on 2222 gets a greeting read, HTTP on 3000 or 61234 gets web
queries. Otherwise the usual meaning of the port number does:

| Open TCP port (or equivalent port label) | Follow-up |
| --- | --- |
| 80, 81, 443, 591, 3000, 5000, 8000, 8008, 8080, 8081, 8443, 8888, 9443 | `web` |
| 443, 465, 636, 853, 990, 993, 995, 3269, 4443, 8443, 9443 | `tls` |
| 21, 22, 23, 25, 110, 143, 587, 3306, 5900 | `greeting` |
| 445 | `smb` |
| 389, 3268 | `ldap` |
| 53 | `dns` |

An open port that matches neither is still looked at (except with `tcp-basic`): a passive greeting
read and, only if the server does not speak first, HTTP and then HTTPS. Silence there is recorded
as "no response", not as a failure. Where HTTPS answers on a port without a TLS step, one
handshake is added to record the certificate.

At most 32 ports per follow-up kind are selected (and 32 unrecognised ports); the rest are listed
for explicit execution. `--web-url` (with optional `--get` and `--wordlist`) and `--tls-port`
add explicit queries that run even if the port inventory does not select them; a `--wordlist`
given with `--web-url` applies only to that origin, and the other origins use the default list.
`--create-workspace` is accepted for compatibility but no longer needed.

| Exit code | Meaning |
| --- | --- |
| 0 | Finished; includes skipped optional tools |
| 1 | A step failed or returned partial results, or ports could not be examined; completed results are retained |
| 3 | The operation ran but its audit completion could not be recorded |
| 130 | Interrupted; completed results are retained |

### Nmap profiles

All profiles use `-n -Pn --disable-arp-ping -sT --max-parallelism 32 --max-rate 500` and XML output
(plus `-6` for IPv6): a TCP connect scan with no NSE, UDP or OS detection.

| Profile | Port selection | Timeout |
| --- | --- | --- |
| `tcp-full` (default) | all of `1-65535`, in 8 consecutive blocks of 8,192 | 7,200 s per block |
| `tcp-common` | `--top-ports 1000` | 1,800 s |
| `tcp-basic` | `-p 21,22,25,53,80,110,139,143,443,445,3306,3389,5432,5900,8080,8443` | 300 s |

**A port that was not examined is never reported as closed.** `tcp-basic` and `tcp-common` are
quick looks: every port outside them stays unknown, and the overview says so. In a full scan each
finished block is imported at once, and its XML must name exactly the ports requested. If a block
times out or fails, its ports are listed as not examined and the next block still runs; two failed
blocks in a row stop the scan. Ctrl+C keeps the finished blocks. When Nmap reports that it stopped
retransmitting, the run is flagged because ports it calls filtered may be open.

**A firewalled target is much slower.** In the local lab a full scan of an answering host took a
little over 2 minutes. With a firewall silently dropping every other port, the first block took
56 s and the second 17 min, so a complete run would take well over an hour. For early results run
`--profile tcp-common` first and the full scan afterwards: both go to the same workspace.

Between blocks ZeroScope opens one TCP connection to a port that was open. If none of up to three
answers, it waits 30 s and tries once more: if the target answers again, that block is examined
again; if not, the scan stops, the block is marked unreliable and no follow-up runs.

`tcp-common` uses the installed Nmap `nmap-services` frequency data; its exact list can vary with
that data and is recorded in Nmap's XML `scaninfo`. The data file itself is not archived, so the
scan is not guaranteed to be reproducible with a different Nmap installation. Elapsed time and the
ports done are shown without estimating percentages. Multicast, unspecified and IPv4
limited-broadcast addresses are rejected. ZeroScope cannot infer whether an address is a directed
broadcast on the operator's network; verify the target and scope.

### Service identification

Finding a port open and knowing what listens there are different things. Discovery alone only has
the name Nmap's table gives a port number (port 3000 is `ppp` there). After discovery, ZeroScope
runs `nmap -sT -sV` against the open ports, with Nmap's default version intensity. It is on by
default with `tcp-full` and `tcp-common`; turn it off with `--no-service-detection`.

**`-sV` also runs the NSE scripts of Nmap's `version` category**, and Nmap offers no switch to
prevent it. `-sC` and `--script` are never used. The scripts of Nmap 7.94 and 7.991 were reviewed
([OSCP+ review](docs/OSCP_COMPLIANCE.md#nmap-version-detection-review)); as a result these open
ports are never given to `-sV`: 102 (the only script marked intrusive), 1883 and 8883 (the script
subscribes to the MQTT broker and reads messages) and 9100-9107 (printers print what they
receive). ZeroScope warns if your Nmap ran a version script that was not reviewed. At most 200
ports are queried. Names marked `probed` are what Nmap concluded from the answers, not proof.

New imports retain Nmap XML's `service` method (`table` or `probed`) and confidence when present.
Views and reports describe `probed` as a claim reported by the XML, not an independent
verification. The 0–10 confidence is Nmap's reported scale, not a probability. `import-info ID`
verifies the original evidence hash and shows Nmap version and command text reported in the XML.
Version results collected outside ZeroScope can still be imported with `import nmap`.

### Load on the target

| Activity | Limit |
| --- | --- |
| Port discovery | Nmap's adaptive timing, capped at 500 probes/s and 32 probes awaiting an answer. No minimum rate and no timing template |
| Version detection | open ports only, same ceilings |
| `curl` | one request at a time; 10 s to connect, 30 s per request |
| Gobuster | 5 workers (`--threads`), 10 s per request |
| Sockets, TLS, `dig`, `ldapsearch` | one query at a time |
| Between tools | strictly sequential; one ZeroScope execution per workspace **and per target address** |

The ceilings only lower what Nmap would do: it still slows down and retransmits by itself when the
path needs it. Change them with `--max-rate` (1–5,000) and `--max-parallelism` (1–256); on a slow
or fragile target lower them, and expect a longer scan.

ZeroScope backs off when the target says it is struggling:

- Gobuster is stopped when, within 30 s, there are 25 failed requests, 10 answers with HTTP 429 or
  25 with HTTP 503. What it found is imported and the step is marked partial.
- After a response with HTTP 429, or 503 with `Retry-After`, nothing more is sent to that origin
  in the run.
- After three follow-ups in a row without any answer the target is checked, and the remaining ones
  are not run if it stays silent.

These are safeguards, not a guarantee that a target cannot be disturbed.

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
HTTPS, limits connections to 10 s, requests to 30 s and bodies to 2 MiB. Every status code is
recorded as received, including 401, 403 and 501. **HTTPS certificates are not verified**
(`--insecure`, `--no-tls-validation`): certificates rarely match a literal IP, so no trust is
claimed.

`scan` enumerates paths on every origin that answers HTTP, with **dirb's `common.txt`** when it is
installed (about 4,600 entries; Kali ships it). `ZEROSCOPE_WORDLIST` names a different default
list, `ZEROSCOPE_WORDLIST=none` or `--no-wordlist` turns enumeration off, and `--wordlist` chooses
a list for one run. `doctor` and the plan show which one applies. The `web` command enumerates only
when you give `--wordlist`.

Gobuster directory enumeration:

| Setting | Default | Limits |
| --- | --- | --- |
| `--gobuster-method` | `HEAD` | `HEAD` or `GET` |
| `--threads` | 5 (Gobuster's own default is 10); 10 s per request | 1–100 |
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

**UDP is not scanned.** ZeroScope has no UDP profile: UDP scanning is slow, often cannot tell an
open port from a filtered one, and needs raw-socket privileges that ZeroScope does not ask for.
Services such as SNMP, TFTP, DNS over UDP or IKE are therefore **not** covered; the overview says
so and prints the command to run yourself and import (Kali's `nmap` launcher may not even need
`sudo`):

```sh
sudo nmap -sU --top-ports 100 -oX udp.xml 192.0.2.10
zeroscope import nmap udp.xml -w /path/to/workspace
```

**Deliberately disabled:** NSE script scans (`-sC`, `--script`); SNMP queries (require community
strings, which amounts to trying credentials); SMB share and user listing and anonymous sessions
(access to potentially sensitive data); FTP and any other login, including anonymous
(authentication); DNS zone transfers (bulk data retrieval); NFS export listing and RPC enumeration
beyond what the `version` scripts report (not yet reviewed). Run such checks manually if the rules
allow them, document them, and import the supported outputs.

## Terminal output

`scan` is quiet while it works and complete when it ends.

```text
ZEROSCOPE  Discover. Enumerate. Understand.                    v0.1.0 · ● running
───────────────────────────────────────────────────────────────────────────────
Target     192.0.2.10  one literal IP; no other address is contacted
Profile    tcp-full · all 65,535 TCP ports (1-65535) · timeout 7200s for each of 8 blocks
Load       nmap at most 500 probes/s and 32 waiting for an answer; one tool at a time
Plan       Nmap TCP connect inventory, then -sV on the open ports
           Then, on open ports only: web, tls, greeting, smb, ldap, dns
Running: this command is the authorization for the plan above.
✔ ports 1-8192  2 open, 8190 closed; 8192 of 65535 examined; import #1  17.2s
…
✔ nmap tcp-full  Nmap status: completed; elapsed 2m 14s; imports #1, #2, …
✔ nmap service-detection  2 of 2 services identified; import #9
  tcp/2222  ssh OpenSSH 9.6p1
  tcp/3000  http Node.js Express framework
[1/2] web tcp/3000
```

The example is abbreviated and illustrative: the address is a documentation placeholder.
The final overview has fixed sections, in the order a person reads them:

| Section | What it shows |
| --- | --- |
| Header, target panel | Name, slogan, version and run state; target, **every open port**, workspace, profile, run time and how the scope was authorized |
| Incomplete coverage | Only when there is something not to assume: ports not examined or unreliable, failed or partial steps, an interrupted run |
| Cards | Open ports, ports not open or not examined, services (confirmed or label only), distinct web paths, highlights to review, evidence |
| Ports and services | `PORT STATE SERVICE PRODUCT VERSION SOURCE` for open ports; closed and filtered ports are only counted. `open (earlier)` marks a port the latest run did not examine again |
| Key highlights | The most useful observations first, each with where it came from; what the port table already says appears with `--all` |
| Web enumeration | Per origin: declared server, title (only from a page served with 2xx), technologies, `robots.txt`, methods and a table of paths with status, size, redirect and source; identical answers are grouped |
| Other protocols | Greetings, TLS certificates (descriptive only), SMB2/LDAP/DNS values and Nmap script output, only when data exist |
| Enumeration coverage | Every step as completed, partial, failed, skipped, interrupted or not run, with the reason; steps of older runs are marked |
| Evidence and audit | Imports verified by SHA-256 (short references only), audit records and the commands to export the report and the audit |

How to read it:

- Every value says where it came from. **Confirmed** means a ZeroScope query or an imported Nmap
  probe identified the protocol. **Declared** values are what a server says about itself (a banner,
  a `Server` header, a certificate); they can be wrong and are never verified. A **port label** is
  only the name Nmap's table gives a port number, shown in grey with a `?` (version detection was
  off, failed or could not tell). Older results are marked historical.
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
linked to that import. Only one network execution per workspace and per target address runs at a
time (the lock files live in `~/zeroscope/.locks`, or under `$ZEROSCOPE_HOME`). The explicit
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

From a copy of the repository, with ZeroScope installed, on a machine where ports 2121, 2222,
3000, 8010-8012, 8080, 8443 and 61234 are free:

```sh
bash scripts/lab/run-lab-test.sh
```

It starts fictional services on `127.0.0.1` only and takes several minutes, because it runs real
full scans. It checks that dry-run creates nothing; that the default scan finds the services on
usual and unusual ports; Gobuster runs, a greeting read, the report and the private audit export
with its hashes; and the behaviour against a slow server, a rate limiting one, one that never
answers and a Ctrl+C in the middle of a scan. It asks no questions; read the printed plans. It
needs `nmap`, `curl`, `gobuster`, `openssl` and `python3`. Other services already listening on
`127.0.0.1` are also queried. Without Nmap and Gobuster (for example on Windows)
`scripts/lab/services.py` can still be used with `zeroscope web`, `tls` and `banner`, followed by
`summary`, `report export`, `audit export` and `scripts/lab/verify_audit.py`.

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
