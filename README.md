# ZeroScope

**Discover. Enumerate. Understand.**

ZeroScope is a local-first tool for organizing and documenting security assessment work. One
command examines all 65,535 TCP ports of a single explicitly authorized IP, identifies the
services on the open ones, runs a closed set of descriptive queries on them, stores captured output with its SHA-256 in a local SQLite
workspace, and records a private audit trail. It also imports previously collected Nmap XML,
Gobuster text and HTTP responses. ZeroScope does not perform exploitation, automated vulnerability
detection, credential attacks, or AI/API integration.

ZeroScope is licensed under the [MIT License](LICENSE).

> **OSCP+ compliance is not confirmed.** The user reports an OffSec response dated 3 December
> 2026 allowing custom tools and recognition automation under stated conditions, while forbidding
> automated exploitation. The user also reports written clarification that prior AI-assisted
> development is allowed under stated conditions, including no AI or LLM in the tool. We have
> not independently verified that correspondence. It is not approval of ZeroScope; check the
> current rules and your exam instructions with OffSec.
> **Do not use ZeroScope during the exam:** no separately isolated local-only variant has been
> verified. See [the final review](docs/OSCP_FINAL_REVIEW.md).

The planned `0.1.0` release is for authorized laboratories and development. For platform-specific
setup, validation evidence and outstanding release checks, see
[laboratory release readiness](docs/LAB_RELEASE_READINESS.md). No release has yet been published.

**Release limitations:** NFS export enumeration and SNMP queries are disabled as conservative
project restrictions. Nmap UDP scanning is part of `scan` (and the `udp` command), with reviewed
payloads and only that Nmap process elevated; see [UDP](#udp). A NetBIOS UDP 137 query is part of
`scan`. See the [UDP clarification](docs/OSCP_COMPLIANCE.md#udp-clarification).
TLS inspection does not validate certificate trust. Audit
records may be incomplete, and redacted exports may still contain secrets. Windows ACLs are not
verified automatically; inspect the workspace and its parent. The user-reported 937-test Kali run
applies to commit `f2be382`, not automatically to later revisions. The advanced TLS lab generates
temporary test material with OpenSSL; it is not suitable for real services.

## Quick start

```sh
zeroscope doctor                       # which external tools are available
zeroscope scan 192.0.2.10 --dry-run    # preview: no tools or traffic; an existing workspace may be audited
zeroscope scan 192.0.2.10              # from any directory
zeroscope scan 192.0.2.10 --wordlist ./paths.txt
```

`192.0.2.10` is a documentation placeholder; use only an address you are authorized to assess.
A default scan takes minutes rather than seconds: it puts quality of the result first and keeps
the load on the target bounded (see [Load on the target](#load-on-the-target)).
Running the command with a target **is** the authorization: `scan` shows the workspace, scope,
dependencies and exact commands, then runs the configured flow without asking per tool or stage.
Technical validation limits scope, but the audit log and `--dry-run` do not guarantee safety or
complete original output. While it runs it prints one calm line per step; it ends with an
overview of what was found, what was not covered and where the evidence is (see
[Terminal output](#terminal-output)). Add `-v` for the full command, file and response detail.

## Requirements and installation

Python 3.11 or newer is declared in the package metadata; that declaration does not mean every
version and platform has been validated. Kali Linux is the primary target; Windows and macOS are
development platforms. See the [validation record](docs/LAB_RELEASE_READINESS.md#registro-de-validación)
for the exact environments and limitations. From the project root:

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --require-hashes -r requirements/build.txt
python -m pip install --require-hashes -r requirements/development.txt
python -m pip install --no-build-isolation --no-deps -e .
```

For a version-pinned, verified offline installation, prepare a wheelhouse on a connected machine
with the same OS, architecture and Python implementation/minor as the destination, then follow
the [release and offline installation guide](docs/DEVELOPMENT.md#release-and-offline-installation).
Python and pipx must already be installed on the offline machine. The guide covers independent
manifest verification, updates and rollback; a hash on its own does not authenticate a release.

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
zeroscope import har /path/to/session.har --url https://192.0.2.10 --name app.lab.test -w /path/to/workspace
zeroscope import burp /path/to/items.xml --url http://192.0.2.10:8080 -w /path/to/workspace
zeroscope import ldap /path/to/ldapsearch.ldif --target 192.0.2.10 -w /path/to/workspace
zeroscope import dns /path/to/dig.txt --target 192.0.2.10 -w /path/to/workspace
zeroscope map --target 192.0.2.10 --state pending --relations -w /path/to/workspace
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
zeroscope report prepare -w /path/to/workspace
zeroscope report prepare -w /path/to/workspace --run latest --vault /path/to/existing/vault
zeroscope report export --format markdown --output ./report.md -w /path/to/workspace
zeroscope report export --format obsidian --vault /path/to/vault -w /path/to/workspace
zeroscope report export --format obsidian --vault /path/to/vault --migrate-legacy -w /path/to/workspace
zeroscope audit -w /path/to/workspace
zeroscope audit export --output ./audit-redacted.zip -w /path/to/workspace
zeroscope audit export --private --output ./audit-private.zip -w /path/to/workspace
zeroscope doctor -w /path/to/workspace
zeroscope scan 192.0.2.10 --profile tcp-common -w /path/to/workspace
zeroscope scan 192.0.2.10 --ports-only
zeroscope scan 192.0.2.10 --max-rate 200 --max-parallelism 16
zeroscope scan 192.0.2.10 --load low --max-connections 4
zeroscope scan 192.0.2.10 --resume
zeroscope windows -w /path/to/workspace
zeroscope scan 192.0.2.10 --no-service-detection --no-wordlist
zeroscope scan 192.0.2.10 --skip ldap --skip greeting
zeroscope scan 192.0.2.10 -v
zeroscope summary -w /path/to/workspace
zeroscope summary --all --target 192.0.2.10 -w /path/to/workspace
zeroscope inventory -w /path/to/workspace
zeroscope scan 192.0.2.10 --domain lab.example.test
zeroscope scan 192.0.2.10 --web-url http://192.0.2.10:8081 --get --tls-port 4443
zeroscope web 192.0.2.10 --url http://192.0.2.10:8080 --get
zeroscope web 192.0.2.10 --url http://192.0.2.10:8080 --check-references --load low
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
3. **UDP** (unless `--no-udp`), first of all so that sudo is asked once before any traffic: the
   1,000 common ports, then the ports that answered. See [UDP](#udp).
4. **Port discovery** with the selected Nmap profile, `tcp-full` unless you choose another, then
   **service identification** (`nmap -sV`, reviewed probes only) on the TCP ports found open, and
   only on them.
5. **Follow-up selection** from the open ports, shown with their exact arguments and recorded as
   part of the authorization. There is no second question; use `--ports-only` or `--skip KIND` to
   leave queries out. `--ports-only` rejects explicit service detection, web, TLS, domain,
   wordlist, skip, reference and resume options that are incompatible with that scope; UDP is
   a port inventory and still runs, without its identification phase.
6. **Queries**, one at a time; each result is imported and a failure does not discard earlier ones.
7. **Analysis and overview.** The same deterministic analysis as `analyze`, then the overview
   described under [Terminal output](#terminal-output). A run summary (profile, outcome, duration,
   which ports were examined and every step with its status) is added to the audit log.

When service identification recognised the protocol that answered, **that** decides the follow-up,
whatever the port number: SSH on 2222 gets a greeting read, HTTP on 3000 or 61234 gets web
queries. Otherwise the usual meaning of the port number does:

| Open TCP port (or equivalent port label) | Follow-up |
| --- | --- |
| 80, 81, 443, 591, 3000, 5000, 5985, 5986, 8000, 8008, 8080, 8081, 8443, 8888, 9443, 47001 | `web` (WinRM ports 5985, 5986 and 47001 get no path enumeration) |
| 443, 465, 636, 853, 990, 993, 995, 3269, 4443, 5986, 8443, 9443 | `tls` |
| 21, 22, 23, 25, 110, 143, 587, 3306, 5900 | `greeting` |
| 21, 25, 110, 143, 587 | `starttls` |
| 445 | `smb` |
| 139, 445 | `netbios` (one node status request to UDP 137) |
| 389, 3268 (cleartext), 636, 3269 (TLS) | `ldap` |
| 53 | `dns` |
| 3389 | `rdp` |
| 111 | `rpc`; NFS export listing is disabled |

An open port that matches neither is still looked at (except with `tcp-basic`): a passive greeting
read and, only if the server does not speak first, HTTP and then HTTPS. Silence there is recorded
as "no response", not as a failure. Where HTTPS answers on a port without a TLS step, one
handshake is added to record the certificate.

At most 32 ports per follow-up kind are selected (and 32 unrecognised ports); the rest are listed
for explicit execution. Ports 102, 502, 1883, 8883, 9100-9107, 20000 and 44818 (industrial
control, message brokers, raw printing), and ports where such a service answered, get **no version
probe and no follow-up query**; the run says so. `--web-url` (with optional `--get` and `--wordlist`) and `--tls-port`
add explicit queries that run even if the port inventory does not select them; a `--wordlist`
given with `--web-url` applies only to that origin, and the other origins use the default list.
`--create-workspace` is accepted for compatibility but no longer needed.

**Coverage ledger and resume.** Every applicable query is recorded as completed, partial, failed,
no response, skipped, omitted, pending or interrupted, with the reason, and open ports that nothing
identified keep the enumeration marked incomplete. `scan TARGET --resume` continues the latest scan
of that target in the same workspace: it examines only the ports without a reliable answer,
identifies only what was not identified and repeats only the queries that did not finish. Finished
port blocks are noted as they end, so a killed process does not lose them. Operations already
completed are not repeated with new settings, and ZeroScope says so when `--skip`, `--load`, the
wordlist or other settings differ, or when Nmap changed version in between.
`--resume` cannot be combined with `--ports-only`; resuming without that restriction may run
additional follow-ups. Review the effective plan before use in an authorized lab.

**Finished is not the same as complete.** The exit code and the run outcome say how the execution
ended. The overview, `target show` and the report also give the *reconnaissance coverage*:
`incomplete` (something applicable is still unknown, such as an open port without an identified
service), `limited` (only things nobody asked for are missing, such as UDP or referenced pages) or
`no known gaps`.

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
runs `nmap -sT -sV` against the open ports. It is on by default with `tcp-full` and `tcp-common`;
turn it off with `--no-service-detection`.

**No NSE script runs and only reviewed probes are sent.** By default `-sV` also starts the NSE
scripts of Nmap's `version` category, some of them on any open port, and Nmap has no switch for
that. ZeroScope therefore runs Nmap with its own data directory (`--datadir`), built in the
workspace from your installation's files: an empty script database, a copy of
`nmap-service-probes` that keeps only 40 TCP probes from a fixed list, and the other data files the
run reads. Before each run it asks
Nmap, without sending anything, which version scripts that directory offers; if any, identification
does not start. The probes left out include those that ask a server to do something (DistCCD asks
it to compile, LPD lists print jobs, ADB and TeamTalk log in). The trade-off: a service that only
a removed probe or a script would recognise stays unidentified, and the overview says so. See the
[OSCP+ review](docs/OSCP_COMPLIANCE.md#nmap-version-detection-review). At most 200 ports are
queried. Names marked `probed` are what Nmap concluded from the answers, not proof; the product it
guesses can be wrong (in the lab, dnsmasq was reported as NSD).

**Only reviewed Nmap builds.** Version detection runs only when the executable and
data files match, by SHA-256, Nmap 7.94 (Windows installer from nmap.org) or 7.991+dfsg-1kali1
(Kali amd64). Otherwise ZeroScope does not start them and says which file differs; TCP discovery
still runs. `zeroscope doctor` shows the result, and `python scripts/nmap_manifest.py` prints the
hashes of your installation for review. A Nmap update needs a reviewed entry before it is used. See
the [integrity review](docs/OSCP_COMPLIANCE.md#nmap-integrity-and-reproducibility-review).

New imports retain Nmap XML's `service` method (`table` or `probed`) and confidence when present.
Views and reports describe `probed` as a claim reported by the XML, not an independent
verification. The 0–10 confidence is Nmap's reported scale, not a probability. `import-info ID`
verifies the original evidence hash and shows Nmap version and command text reported in the XML.
Version results collected outside ZeroScope can still be imported with `import nmap`.

### Load on the target

One budget per run gives every tool its ceiling. ZeroScope runs one tool at a time, so the budget
bounds whatever is running.

| Activity | `--load normal` (default) | `--load low` |
| --- | --- | --- |
| Nmap TCP discovery and identification | 500 probes/s, 32 awaiting an answer | 100 probes/s, 8 awaiting |
| Nmap UDP scan and identification | 100 probes/s, 32 awaiting | 100 probes/s, 8 awaiting |
| Gobuster (in `scan` and in `web`) | 5 workers, 10 ms per worker | 2 workers, 100 ms per worker |
| Pause between follow-up queries | none | 1 s |
| `curl`, sockets, TLS, `dig`, `ldapsearch` | one request at a time; 10 s to connect, 30 s per request | same |

`web` takes `--load`, `--max-rate` and `--max-connections` too: a
standalone command is not a faster one. Single queries (`banner`, `smb`, `tls`, `dns`, `ldap`) send
one fixed exchange each.

`--max-rate` (1–5,000), `--max-parallelism` (1–256), `--threads` and `--delay` override single
values; `--max-connections` caps Nmap and Gobuster together. Without `--delay`, Gobuster's delay is
derived so that its workers stay within `--max-rate`. One ZeroScope execution runs per workspace
**and per target address**.

The ceilings only lower what Nmap would do: it still slows down and retransmits by itself. They
are targets, not guarantees, and they count different things:

| What is counted | What bounds it |
| --- | --- |
| TCP connection attempts of a port scan (SYN packets, retransmissions included) | `--max-rate`, as an average |
| Port-scan probes awaiting an answer | `--max-parallelism` |
| Connections of version detection (`-sV`) | Nmap paces them itself; `--max-rate` does not describe them |
| HTTP requests of Gobuster | workers and delay |
| Other follow-up queries | one at a time |

Measured packet by packet on loopback with a ceiling of 500: complete 65,535-port scans peaked at
505 attempts in one second, but when ports silently dropped packets Nmap stalled and then caught
up with 1,070 in one second (557/s over the busiest 10 seconds). On a fragile target use
`--load low`.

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
| redirect targets | `HEAD` the same-origin redirect targets of stored pages; no body is downloaded | `scan` follow-up, or `--get` |
| content files | `GET /sitemap.xml`, `/.well-known/security.txt` and one path that should not exist | only with `--check-references` |
| references | also `GET` links, API-looking paths and paths listed in `robots.txt` or a sitemap | only with `--check-references` |

**Scripts and source maps are never downloaded**, with or without `--check-references`: ZeroScope
never requests a `.js`, `.mjs` or `.map` path, nor anything referenced as a script or a source
map. They are listed as `skipped` with the page that referenced them, and anything those files
would have revealed is not followed. (Gobuster with `--gobuster-method GET` and manual imports are
separate, explicit paths.)

With `--check-references`, the path that should not exist shows how the server answers for missing
pages; answers like it are marked `ambiguous` rather than found. Referenced paths are requested without query string, only on
the same origin, never when they are form targets, write operations of an API description or look
like actions (logout, delete, reset and similar). At most `--max-references` per origin (500 by
default, up to 20,000); the rest stays `pending`. Requests stop when the server answers 429 or three
in a row get no usable answer.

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
| `--delay` | from the load budget (10 ms with `--load normal`) | 0–10,000 ms between requests of each worker |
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

### Resource map and imported captures

`zeroscope map` lists every resource of each origin with one state: `verified` (answered),
`inaccessible` (401, 403 and the like), `ambiguous` (answers like a missing page), `pending`
(referenced, not requested), `skipped` (referenced, deliberately never requested) or `absent`; and
with `--relations`, which page referred to what. It reads only the workspace.

`import har` and `import burp` bring in what you captured by hand with a browser or a proxy. Only
entries of the origin given with `--url` (and the host names added with `--name`) are imported;
query values are removed, cookie values redacted and request headers not stored. `import ldap` and
`import dns` take `ldapsearch` and `dig` output. Imported data are marked as not obtained by
ZeroScope.

### Evidence retention and conservative web mode

`zeroscope scan TARGET --metadata-only` and `zeroscope web TARGET --url URL --metadata-only`
use HTTP HEAD only and do not request pages, JavaScript or references. This mode also disables
Nmap service detection and Gobuster, and rejects `--get`, `--check-references` and a wordlist.
It does not change traffic from other selected non-web operations. The retained HEAD output is
restricted to one valid HTTP header block; standard error is omitted and its size and hash are
recorded. Headers and other metadata can still contain sensitive data.

By default `scan` and `web --get` keep the bodies of `GET /` and `GET /robots.txt` (at most 2 MiB
each) and the answer to `OPTIONS /`; they do not download scripts, source maps, `sitemap.xml`,
`security.txt` or any referenced page, and redirect targets are only asked with `HEAD`.
`--check-references` adds the bodies of the pages it verifies. Use `--metadata-only` to keep no
body at all.

Where the data lives and how to remove it: ZeroScope never deletes evidence and has no purge
command, because that would be a new capability. Everything below is removed manually, and
deleting only some of it leaves the rest.

| What | Where |
| --- | --- |
| Evidence files, outputs and bodies | `WORKSPACE/evidence/` and the SQLite database (and its `-wal`/`-shm` files) |
| Commands, outputs and a copy of ZeroScope's own code | `WORKSPACE/.zeroscope/audit/` |
| Default workspace | `~/zeroscope/ip-<address>/` (or `$ZEROSCOPE_HOME`) |
| Restored evidence, `--output` files, audit and private ZIP exports, sanitized copies | wherever you wrote them |
| `--tee` copies | the file you named |
| Obsidian exports and their `.zeroscope-workspace.json` marker | `VAULT/ZeroScope/Workspaces/<name>/`; a synchronized vault has also copied them elsewhere |
| Redirected output, shell history, terminal scrollback, backups, operating-system caches | outside ZeroScope |

`retention` only lists; `sanitize-workspace` creates a metadata-only copy and leaves the original
untouched. Redaction is best effort, so review anything before sharing it.

`import curl`, `import har` and `import burp` accept `--omit-body`: the original input and request
and response bodies are not copied into the workspace. The source file remains unchanged. Hashes
of omitted material cannot be verified from the workspace; capture body hashes cover only the
parser's bounded prefix. `zeroscope retention -w WORKSPACE` inventories HTTP imports; external
files and audit output may contain additional bodies and require separate review.

`zeroscope sanitize-workspace DESTINATION -w WORKSPACE` creates a separate, new workspace with
metadata and filtered command history. It omits **all** original imports, stored HTTP bodies,
raw script and service output, findings, external files and audit source snapshots. Re-run
analysis if needed. The copy preserves import hashes but cannot verify them without the originals;
its retained headers, URLs, paths and command arguments may still contain sensitive information.
This is not a guarantee of anonymity or compliance. The source remains unchanged apart from the
normal audit record of the command.

## Other protocols

Each query is fixed, sent before any authentication and recorded with the exact bytes sent and
received. The [compliance document](docs/OSCP_COMPLIANCE.md#protocol-coverage) lists side effects
and review status.

| Query | What is sent | Recorded |
| --- | --- | --- |
| `tls` | one handshake with Python `ssl`; no SNI, client certificate or data | protocol, cipher, certificate (DER) and SHA-256; **trust not verified** |
| `banner` | TCP connection only; nothing is sent | up to 4,096 bytes of server greeting |
| `starttls` (scan) | `EHLO client.invalid`, `CAPA`, `CAPABILITY` or `FEAT`, then the protocol's TLS upgrade when offered | greeting, capabilities, certificate |
| `smb` | one SMB2 `NEGOTIATE`; no session, login or share access | dialect, signing flags, server GUID and time (SMB1-only servers fail) |
| `netbios` (scan) | one node status request to UDP 137 | names with their roles, MAC address |
| `rdp` (scan) | the X.224 negotiation request, then only the TLS handshake | selected security layer, certificate; no CredSSP, NTLM or logon |
| `rpc` (scan) | portmapper `DUMP`, what `rpcinfo -p` asks | registered programs, versions and ports |
| `nfs` | disabled; no export query | historical imported records may remain |
| `snmp` after Nmap UDP | disabled; Nmap's reviewed SNMPv3 probe (no community string) is the only datagram ZeroScope lets Nmap send to 161 | historical imported records may remain |
| `dns` | `dig` to the target over TCP with recursion disabled: reverse lookup, `SOA`/`NS` for `--domain`, and three AD SRV queries only with `--ad-srv` | status and records returned |
| `ldap` | `ldapsearch -x` base-scope read of the rootDSE (anonymous bind), cleartext or `ldaps` (certificate not verified), fixed attribute list | naming contexts, host and server names, functional levels, SASL mechanisms, vendor |

`ldapsearch` runs with `LDAPNOINIT=1` and `dig` with `-r`, so local client configuration cannot
widen a query. Nothing here reads directory entries, files or shares.

### UDP

`scan TARGET` includes the UDP stage by default, and `zeroscope udp TARGET` runs it alone. It is
left out by `--no-udp` and, unless you add `--udp`, by the quick `tcp-basic` profile. It runs
**first**, before any TCP traffic, for the reason given under Privileges.

| Phase | Nmap arguments (`-Pn -n --disable-arp-ping` and the load ceilings omitted) | What it sends |
| --- | --- | --- |
| 1. Scan | `-sU -v --datadir DIR --host-timeout T --top-ports 1000` | Nmap's 1,000 most common UDP ports with the reviewed UDP payloads; no `-sV`, no NSE |
| 2. Identify | `-sU -sV -v --datadir DIR --host-timeout T -p PORTS` | the reviewed UDP probes, only to the ports that were `open` or `open\|filtered`; no NSE |

Phase 2 runs when service detection is on (the default; not with `--ports-only`,
`--no-service-detection` or `tcp-basic`). It leaves out the ports ZeroScope never probes
(printing, industrial and broker ports) and at most 100 ports are probed, confirmed-open ones
first. `--udp-ports 53,161,1000-2000` (or `all`, which can take hours) replaces the top 1,000,
and the `udp` command takes `--ports` the same way. The scan is capped at 100 probes per second.

**Payloads and data files, checked before Nmap starts.** Since Nmap 7.94 the `-sU` payloads come
from the `Probe UDP` lines of `nmap-service-probes`, which ZeroScope reduces to the reviewed UDP
probes (no community string, file or access request) in a private directory inside the
workspace. Before every run ZeroScope verifies the Nmap program and every data file against the
SHA-256 values of the reviewed builds and requires that private directory to hold *every* file
Nmap can request, so its search (`--datadir`, `NMAPDIR`, `~/.nmap`, then the installation) can
never reach another one. `NMAPDIR` and the other variables that redirect Nmap are removed, and an
unprivileged run is refused if `~/.nmap` holds a data table the directory does not replace. An
unreviewed build (Homebrew's, a distribution's other version) is refused: UDP is not run and the
reason is shown. Nmap's own `-v` report of where it read its files is still checked afterwards,
as a second check and never the only one.

**Privileges.** `nmap -sU` needs raw sockets. ZeroScope never runs as root and never elevates
itself: Python, the database, the evidence and the reports stay with your user, and only the
Nmap process that needs it gets privileges. Chosen without running anything:

| Situation | What runs |
| --- | --- |
| ZeroScope was started as root by you | `nmap` directly |
| Linux: the Nmap program has an effective `CAP_NET_RAW` file capability (checked from the file, the mount and the process: not `nosuid`, not `no_new_privs`, inside the bounding set) | `nmap --privileged ...` as you, no sudo |
| Otherwise, with a real sudo (root-owned setuid) | `sudo -n -- nmap ...`: that one process |
| Windows | no elevation: needs Npcap and the rights its installation requires |
| `--no-sudo`, or nothing above applies | UDP is skipped, with the reason recorded; Nmap is not started |

With sudo, the order is: local checks of Nmap and its data (no password yet, so an unusable
build never asks for one), then `sudo -n -l -- nmap`; if a password is needed, sudo asks for it on
the terminal, once, **before anything is sent**. sudo reads it, not ZeroScope. The scan itself
always runs `sudo -n`, never prompting. The UDP stage runs first so the credentials exist only
for it: while the first Nmap runs (it can outlast sudo's 15-minute cache, and a second one
follows) the timestamp is refreshed with `sudo -n -v` once a minute; as soon as the last elevated
Nmap has started, the renewal stops and credentials that ZeroScope asked for or refreshed are
dropped (`sudo -k`). Credentials you had already made are left alone. Nothing is renewed during
the TCP scan or the follow-up queries. ZeroScope creates no SUID file and no sudoers rule, and
refuses a `sudo` that root did not install. The audit records the sudo binary and its SHA-256
apart from Nmap's own arguments. Without a terminal, a needed password skips UDP with that reason
and the TCP scan goes on.

**Results.** The XML goes to a file ZeroScope creates before Nmap starts, so it stays yours even
when Nmap runs as root; it is imported once and kept with Nmap's report and standard error, each
with its SHA-256. The four states stay apart: `open` is an answer, `closed` an ICMP refusal,
`filtered` an ICMP prohibition, and silence is `open|filtered`: never confirmed open. A service
named for an `open|filtered` port stays tentative. Both phases are separate imports (the second
is a service detection import), so coverage, provenance, product and version are those of the
Nmap run that produced them. The report separates TCP from UDP, and its TCP statistics count TCP
only.

**Errors, time and cancellation.** Scan: 3,600 s (the top 1,000 take about 20 minutes against a
Linux host that rate-limits ICMP); identification: 1,800 s; explicit ranges about 3.6 s per
port, 600 s to 24 h. Nmap is given `--host-timeout` 60 s before ZeroScope's own limit, so an Nmap
that ZeroScope can no longer stop (sudo cannot always be signalled) ends by itself, and a host
that times out is never imported as an empty result. On a timeout or Ctrl+C the process gets
SIGTERM (sudo relays it) and 10 s before SIGKILL; if it may still be running as root the message
says so and how to check. A skipped, refused, failed or interrupted UDP step never discards TCP
results: it is recorded with its reason and the overview lists "UDP requested but not scanned".
`scan` exits 0 when UDP was skipped for lack of privileges; `zeroscope udp` exits 1.

The NetBIOS node status request to UDP 137, which `scan` sends when 139 or 445 is open
(`--skip netbios` omits it), is separate from this scan. No SNMP or NFS query is ever sent by
ZeroScope itself, and the SNMP datagram code is refused at its execution point.

**Validation status.** The behaviour above is covered by simulated tests. Against real Nmap it is
checked by `scripts/lab/udp_loopback.sh` (a controlled UDP service on 127.0.0.1 only: arguments,
sudo, cancellation, both time limits, orphan processes, evidence, report). Run it on each
platform before relying on it: until it has been run there, that platform is not validated. On
Windows (not validated), the operator needs Npcap installed, not restricted to administrators,
or a terminal started as Administrator; ZeroScope does not elevate itself there.

### Windows and directory services

`zeroscope windows` arranges what the workspace already holds about a Windows-like host: protocols
that answered, declared domain and computer names, LDAP rootDSE, SMB negotiation, RDP, WinRM and
NetBIOS answers, DNS records, certificates and what remains to verify. `summary` and `target show`
include a short inventory; the unfiltered `map` includes it alongside the web map. These views
send nothing. Protocol answers may be confirmed by recorded exchanges or identified by imported
tool results; server-supplied names, system versions and AD rootDSE attributes are declared, not
independently verified. A DNS AD service SRV record whose target matches a recorded hostname is a
tentative controller indication, not proof; a missing indication leaves the role unknown. Open
ports, SMB and NetBIOS controller-group names alone do not establish Windows or a controller.
An identified Windows product is a tentative system indication; an imported script's stated OS
is shown as declared.

Domain, forest, NetBIOS workgroup/domain and Kerberos realm names are kept separate. DNS address
and reverse records are associated with the target only when their address or reverse owner matches
it. DNS records, imported scripts and certificates can be incorrect or stale; certificate trust and
names are not verified. `zeroscope dns IP --domain ZONE --ad-srv` additionally queries three fixed
LDAP, Kerberos and global catalog SRV names, only from the specified DNS server. The returned hosts
remain unverified references and are not contacted. No Kerberos realm discovery or automatic
verification of declared names is performed.

**Deliberately disabled:** NSE script scans (`-sC`, `--script`); SNMP reads (require community
strings or users, which amounts to trying credentials); SMB share and user listing and anonymous sessions
(access to potentially sensitive data); NTLM session setup; FTP and any other login, including
anonymous (authentication); DNS zone transfers (bulk data retrieval); mounting NFS exports. Run
such checks manually if the rules allow them, document them, and import the supported outputs.

## Terminal output

`scan` groups related follow-ups and displays warnings as they occur. Its final overview
uses the same layout as `summary`. The two status indicators describe the execution outcome
and the known coverage of the target. See [before and after examples](docs/TERMINAL_UI_EXAMPLES.md).

| Section | What it shows |
| --- | --- |
| Executive summary | Target, recorded run, coverage, open-port count and relevant gaps |
| Key highlights | Observations selected from the recorded evidence, with their sources |
| Ports and services | Open ports with product, version, identification status and sources. `inventory` lists all recorded port states |
| Web enumeration | A short sample of recorded answers per origin. `map` holds the resource states, declared values and references |
| Operations | Status totals and grouped exceptions, with reasons where recorded |
| Evidence and audit | Imports verified by SHA-256, audit record count and ways to inspect originals and discrepancies |

`summary --all` expands highlights and web details, restores other protocol and Windows views,
compares runs when history exists and shows recorded coverage step by step.

**Reading stored pages.** The overview analyses responses already in the workspace, including those
brought in with `import curl --url`: titles, metadata and comments, links and script files, forms
with method and field names, parameter names, API-looking paths, cookie names and flags (never
values), host names, other origins, and indications of a technology with the evidence that
suggests it. A path found in a page is **referenced, unverified** until a response for it is
recorded. No JavaScript runs, no form is submitted, no parameter is changed and no link is
followed. Up to 256 KiB of each body are analysed; the stored evidence stays complete.

Technology evidence is labelled `confirmed` for a recognizable banner in a stored successful
JavaScript response, `probable` for a specific page marker or server declaration, and `unverified`
for a referenced filename or path. A banner confirms only what the stored response contains;
it does not independently verify the server, installation, or version. Static JavaScript analysis
records literal calls, module references and parameter names without executing code. Dynamic
expressions are not evaluated. Newly recognized relative JavaScript references are never scheduled
for automatic requests. `map`, `summary --all`, `target show`, and reports show derived web observations.

How to read it:

- `summary`, `target show`, `services`, `dashboard`, `findings` and the report use one correlation
  of all the evidence of a port, so they name it the same way. Imported records are never changed;
  `target show --verbose` lists them as they were reported.
- The overview labels recorded protocol responses **Protocol confirmed** and imported
  Nmap identifications **Nmap reported**. A banner, a `Server` header or a certificate can
  carry a **declaration**, whose accuracy depends on the source. **Tentative** marks an
  indication, **Unknown** marks insufficient evidence, and a **Port label** gives the
  conventional service name. Older results are marked historical.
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
| `zeroscope summary [--all] [--target IP] [-w PATH]` | Show recorded observations without a target connection. The command may append workspace audit events. |
| `zeroscope inventory [-w PATH]` | Every recorded port with its state, including closed and filtered ones |
| `zeroscope windows [-w PATH]` | Windows and directory inventory from recorded evidence; no traffic |
| `zeroscope scan TARGET -v` | Restores the detailed stream: every planned command, evidence file and response |
| `zeroscope scan TARGET --dry-run` | The plan and tools found; no traffic or new workspace, but an existing workspace may receive audit events |

Reports open with the target and a compact summary of discoveries. The port inventory includes
stored closed and filtered ports and distinguishes tool identification, protocol responses,
server declarations, and tentative indications. Web results come next. Each visible path has
its own row in the relevant response or reference section, with methods grouped when possible.
A separate detail section covers each recorded open service. Coverage, methodology, incomplete
operations and verification follow the discoveries. Web paths omit URL queries and fragments.
Cookie names and selected attributes are shown without cookie values. Workspace paths, hostnames,
product strings and other recorded labels may still be sensitive.

Verification is scoped to the imports shown. Full SHA-256 digests and audit timestamps are kept
in the manifest for saved runs and Obsidian exports. Standalone Markdown reports keep local
evidence anchors and integrity results. Use `import-info ID` to inspect the full recorded metadata.

Terminal color is automatic. Set `--color always` or `--color never` before the subcommand to
choose explicitly. A non-empty `NO_COLOR` or `TERM=dumb` disables color in all modes, including
`always`. Colors never carry a state alone: every state also has a word or a symbol.
`--tee FILE` (also before the subcommand) appends a copy of the console text without color codes to
`FILE` while the screen keeps its color; a plain shell `| tee` stores whatever it receives. The CLI
audit and `zeroscope report` stdout are always plain text.
`--tee` writes only to a **new** file: an existing file is refused, never overwritten or appended
to; the file is created owner-only with the workspace's private-file mechanism, and a symbolic
link in the path is refused. For workspace commands the audit records its path and, when the
command finishes, its size and SHA-256 (the text up to that record). The copy is **derived**: it
is not original evidence, it is not covered by `retention`, `sanitize-workspace` or `audit
export`, and it is not deleted by anything; commands without a workspace leave no audit record
of it. Do not use it on exam machines. See the
[terminal examples](docs/TERMINAL_UI_EXAMPLES.md#color-de-terminal) for the details. Obsidian exports
use native callouts (`success`, `warning`, `danger`, `info`, `note`) and text-labeled status
indicators, without custom CSS or plugins. Standard Markdown exports keep their conventional layout.

`report prepare` reads an existing workspace and writes a Markdown snapshot to
`reports/report.md`. It reuses identical snapshots and uses numbered filenames for changes.
With `--run latest` or `--run UUID` it writes a numbered note such as
`reports/run-192.0.2.10-(1).md`. The workspace audit orders runs independently for each IP.
IPv6 uses hyphens in place of colons. A resumed run keeps the same number. The companion
`run-IP-(number).evidence.md` lists the attempt UUIDs, timestamps, full hashes and import anchors. Re-exporting updates the managed block in that note, retaining personal text
and other runs. Existing UUID-named reports stay where they are. Legacy summaries lacking
an explicit resume link are counted individually. A run still needs a saved summary to export.

Run reports include imports linked by the summary or the stored attempt events. For older
records, recovery requires a single matching scan invocation and summary, a matching target,
and a tool event with an import ID or a generated output matching an import's path and SHA-256.
Attribution uses local audit and database records. Imports without a reliable link are listed
in the companion manifest when they can be associated with the target.

Reports, `summary`, `inventory` and `target show` distinguish TCP and UDP.
`open|filtered` remains indeterminate. See `import-info ID` for the scope of each retained
UDP XML. Counts that Nmap collapsed stay totals for that import. A DNS, SNMP or NetBIOS
reply alone establishes no UDP port inventory. For saved `dig` output, `import dns` uses an
explicit UDP/TCP footer or the optional `--transport udp|tcp` declaration. Without either,
the transport is unknown. The same applies to old manually imported DNS output whose transport
was not recorded. Importing XML retains its stored UDP script outputs as text. A 404 or 410
describes the recorded HTTP response for that request at that time.

The methodology lists the extensions recorded for Gobuster. For example, an entry named
`search` in `common.txt` with no extensions recorded does not establish that `/search.php` was
tested. Check the HTTP results for evidence of that literal path. Missing arguments are marked
as unrecorded. Workspace-wide findings remain available in the accumulated report.

`--vault` also exports to an existing Obsidian vault. A run-specific export places the report and
its companion manifest together in `Runs/`. Run reports use native Obsidian callouts in both
destinations. Ordinary Markdown viewers display those callouts as blockquotes. An accumulated
export updates the workspace's managed vault notes and `Evidence/manifest.md`. The command displays the file locations and keeps the Markdown snapshot if the vault
export fails. Files publish atomically on supported filesystems. A vault export updates one note
at a time. Review and retain reports as derived documents alongside the original evidence.

When `scan` saves its final run summary, it automatically writes the same local Markdown
report and companion manifest in `reports/` and prints the full path of the report. A recorded failure or interruption
still produces a report with the evidence available. Dry runs produce no report. Set
`ZEROSCOPE_OBSIDIAN_VAULT` to an existing vault directory to also write a run note. Previous
reports and notes are preserved. Export errors appear separately from the execution status,
and `report prepare --run ID` can regenerate a report from its saved summary.

The active single-purpose commands (`web`, `tls`, `banner`, `smb`, `dns`, `ldap`, `udp`) keep their own output.

## Execution, evidence and audit

Integrity checks and private audit exports cannot guarantee that every original output was captured
or retained. Truncation, interruption, omitted bodies and external tools can leave gaps even when
no discrepancy is detected; review the original evidence and documentation manually. Before
importing or retaining exam data, review the official rules and obtain clarification where needed.
Importing a file can copy sensitive or restricted content into SQLite, evidence and audit records;
redaction or deleting an external original does not remove all copies.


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

`zeroscope audit permissions -w WORKSPACE` inspects workspace modes and symbolic links without
changing old files. On POSIX, new private files and directories use modes at most `600` and `700`;
existing insecure SQLite databases, audit files and managed reports are not silently repaired and
must be reviewed and fixed manually before use. SQLite reads are also refused when the database or
sidecars have unsafe modes because a read can create WAL shared memory. SQLite temporary tables and indexes use memory;
its journal, WAL and shared-memory files also require review. On Windows, POSIX modes do not prove
ACL privacy and inspection reports `unverified`; this implementation has not verified Windows ACLs.
Private archives contain originals and unredacted output; redacted archives are separate,
best-effort exports, not guaranteed secret-free. Reports, headers, arguments, URLs, paths, source
snapshots, hostnames, tokens and cookies may remain sensitive. Review them before sharing and
protect workspaces, backups and exports; permissions are not encryption.

`doctor` lists tools; with `-w` (or inside a workspace) it also runs and audits their local version
queries. `--dry-run` runs no tool, opens no connection and creates no workspace; it is recorded
when an existing workspace is used. `scan`, `web`, `tls`, `banner`, `smb`, `dns` and `ldap` update
the analysis automatically; run `analyze` after manual imports.

## Lab test

From a copy of the repository, with ZeroScope installed, on a Linux machine where ports 2121, 2222,
2525, 3000, 3389, 8010-8012, 8080, 8081, 8443, 40001-40003 and 61234 are free:

```sh
bash scripts/lab/run-lab-test.sh
```

It starts fictional services on `127.0.0.1` only and takes several minutes, because it runs real
full scans. It checks that dry-run creates nothing; that services on usual and unusual ports are
found; Gobuster, a greeting read, the report and the private audit export with its hashes; the
mail upgrade, RDP negotiation, page analysis and Windows view; awkward services (nonsense, reset,
late greeting, slow, rate limiting, silent); a Ctrl+C in the middle of a scan and rejection of
`--ports-only --resume`. The updated lab script has not yet been rerun end to end.
`scripts/lab/measure.py` compares each workspace with the known inventory (ports found, protocols
identified rightly or wrongly, web paths, incomplete queries, duration, evidence integrity and the
load the services received). It asks no questions; read the printed plans. It needs `nmap`, `curl`,
`gobuster`, `openssl` and `python3`. Other services already listening on `127.0.0.1` are also
queried.

DNS, LDAP/LDAPS, SMB, NetBIOS and RPC are checked against real daemons (dnsmasq, slapd, Samba,
rpcbind) with `scripts/lab/real-services.sh`, **only on a disposable system**: it needs root.
NetBIOS needs the system's own non-loopback address (`ZEROSCOPE_LAB_ADDRESS`).
`ZEROSCOPE_LAB_DISPOSABLE=1 bash scripts/lab/real-services-extra.sh start|ad|stop DIR` starts
further real daemons (vsftpd, Postfix, Dovecot, xrdp, snmpd, rpcbind with NFS-Ganesha, Redis,
memcached, MariaDB, PostgreSQL) or, with `ad`, a Samba AD domain controller. It changes system
configuration, so use a container you will throw away; the packages it needs are listed in its
header. Without Nmap and
Gobuster (for example on Windows) `scripts/lab/services.py` can still be used with `zeroscope web`,
`tls` and `banner`, followed by `summary`, `report export`, `audit export` and
`scripts/lab/verify_audit.py`.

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
English). Obsidian exports use `ZeroScope/Workspaces/<address>/Overview.md`, with linked
`Targets/`, `Findings/` and `Evidence/` documents. `<address>` is the workspace's only target
(`192.0.2.10`; `2001:db8::7` becomes `2001_db8__7`); a workspace with several targets is named
`multi-target`, because no target is more "main" than another. **Numbering is per distinct
workspace:** a different workspace of the same name gets `192.0.2.10 (2)`, `(3)` and so on,
chosen atomically under a lock, while exporting the *same* workspace again updates its own folder,
preserves your notes outside the managed block and never creates another folder. A hidden `.zeroscope-workspace.json` in each
folder records which workspace owns it, together with the unchanged internal identifier, so the
folder can be renamed freely. A folder without a valid marker is never adopted or overwritten.
Folders made by earlier versions (named after a hash) keep working; `--migrate-legacy` renames one
atomically and reversibly. Regeneration replaces only a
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

- [Laboratory release readiness](docs/LAB_RELEASE_READINESS.md)
- [Changelog](CHANGELOG.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Roadmap](docs/ROADMAP.md)
- [OSCP+ compliance](docs/OSCP_COMPLIANCE.md)
- [Development guide](docs/DEVELOPMENT.md)

Audit gaps and integrity can be inspected with `zeroscope audit check -w WORKSPACE`.
To verify a specific recorded report or other generated file, add
`--verify-file /absolute/path/to/file`; repeat the option for each file. Other generated files
remain explicitly unverified, not classified as missing. Safe file verification requires the
no-follow filesystem operations described in the security audit.
`zeroscope audit reconcile -w WORKSPACE` appends observations of missing import links and starts
without finishes; it cannot reconstruct lost events or decide whether an operation is still
running. Run reconciliation when the workspace is quiescent. Detected gaps remain visible, and
both commands return a nonzero exit status while discrepancies remain. See the
[security audit](docs/SECURITY_AUDIT.md#audit-reconciliation-and-integrity-9-december-2026) for
the checks and their limitations; locally stored hashes and logs are not an immutability guarantee.
