# OSCP+ compliance

**Compatibility with OSCP+ rules and specific approval of ZeroScope are not confirmed.**
ZeroScope is not represented as approved or permitted for use during an exam.

The user reports a response from OffSec on 3 December 2026 permitting custom tools and
automatic enumeration under the exam restrictions, prohibiting automated exploitation, and
requiring knowledge and disclosure of the full code, commands and output. This is not specific
approval of ZeroScope.
The use of AI assistance during development, including the current version, remains
unresolved. ZeroScope itself contains no AI. Private audit archives
can include recorded commands, output, captured source files and original evidence; they may
contain secrets. A redacted archive omits source and original evidence and is not a complete
record of output. Neither archive establishes compliance. Earlier commands and output outside
captured streams are not recorded, and a captured file fingerprint does not prove bytecode.
For exam use, retain a stable release and its complete source and do not modify it during use.
The student must review the applicable rules and assemble the required complete documentation.
The exam guide currently asks for scripts and PoCs as text inside the submitted PDF; the private
ZIP is a working audit artifact and is not itself the specified exam submission format.

The [security audit](SECURITY_AUDIT.md) (phase 8) lists, for every operation, the tool, the exact
arguments, the restriction considered and whether it was really tested, simulated or is still
pending. It is an engineering review, not an OffSec determination. The official exam guide could
not be retrieved verbatim by the automated check that the audit used (HTTP 403); read the current
guide yourself and do not rely on this document for what it says.

## Network operations

Network operations are limited to one explicitly authorized literal IP. Running a command with
that target is the authorization: ZeroScope prints the plan, records the authorization and the
plan in the audit log, and runs it without per-tool or per-stage questions. The follow-up
queries of `scan` are chosen only from open ports of that address and are listed with their exact
arguments. This is the complete catalogue; no command accepts free-form tool arguments.

| Operation | Traffic |
| --- | --- |
| Nmap `tcp-full` (default), `tcp-common`, `tcp-basic` | TCP connect scan at no more than 500 probes/s and 32 outstanding (configurable); no NSE, UDP or OS detection |
| Nmap service identification | `-sT -sV` on the open ports only, with the `version` category scripts that `-sV` runs ([review](#nmap-version-detection-review)); on by default except for `tcp-basic` and `--ports-only` |
| curl | `HEAD /`, `GET /`, `GET /robots.txt`, `OPTIONS /`; no redirects |
| Gobuster `dir` | `HEAD` or `GET` of the paths in a wordlist (dirb `common.txt` by default in `scan`), on the authorized origin only; 5 threads by default, optional delay |
| Python TLS | one handshake; certificate not verified |
| Greeting read | TCP connection; nothing sent. Also on open ports whose service is not recognised, followed by the web queries if the server stays silent |
| Health check | one TCP connection to up to three ports already found open; nothing sent |
| SMB2 | one `NEGOTIATE`; no session, authentication or share access |
| dig | reverse lookup of the target, optional `SOA`/`NS` of a user-supplied zone; no recursion or transfer |
| ldapsearch | anonymous base-scope read of the rootDSE; fixed attributes |

The LDAP rootDSE read uses an anonymous bind. It returns server description attributes and no
directory entries; it is listed in the plan and can be omitted with `--skip ldap`. Review
it against the current rules like every other operation.

Path enumeration with a wordlist sends many requests. `scan` uses dirb's `common.txt` when it is
installed unless `--no-wordlist` or `ZEROSCOPE_WORDLIST=none` says otherwise; the plan shows the
list before it runs. It is not vulnerability detection: results are stored without interpretation. HTTP and TLS
certificate trust is not verified: the TLS handshake, curl `--insecure` and Gobuster
`--no-tls-validation` read what the server presents, so a TLS result says nothing about whether the
certificate is valid or belongs to the host. `GET`, `HEAD` and `OPTIONS` may still change state on
a server that implements them incorrectly. The anonymous LDAP rootDSE read, the SMB2 `NEGOTIATE`
and `OPTIONS` are descriptive queries whose admissibility OffSec has not confirmed. In `scan`,
`--skip ldap` and `--skip smb` omit the first two. `OPTIONS` is part of every web follow-up of
`scan` (together with `GET /` and `GET /robots.txt`) and of `web --get`; `--skip web` omits the
whole web follow-up, and `web` without `--get` sends only the `HEAD` query.

Port-database names from Nmap without `-sV` are labels, not identified services. What `-sV`
reports is Nmap's conclusion from the answers, not a verified fact. Previously recorded results are
history, not the current state of the target.

## Path enumeration versus path traversal

Three activities are kept apart:

1. **Automated reconnaissance and enumeration**, which ZeroScope performs: discovering open ports,
   reading banners and headers, and requesting the paths of a wordlist on the authorized origin.
2. **Manual vulnerability checks**, which the user performs and documents outside ZeroScope.
3. **Automated exploitation**, which ZeroScope never performs. Automated path-traversal attempts
   (for example `../../etc/passwd` or its encoded variants) are exploitation attempts, not
   enumeration. They stay out of the automatic flow while there is no specific OffSec
   confirmation for them.

The distinction is applied to wordlist entries and base paths without blocking legitimate
enumeration:

| Kept (technical reason) | Removed or relaxed |
| --- | --- |
| Exactly one literal IP; hostnames, CIDR ranges, lists and zones refused | Per-tool and per-stage confirmation prompts |
| A closed catalogue of operations; no free-form tool arguments, no arbitrary commands | The 1 MiB and 50,000-entry wordlist limits (now 512 MiB, streamed, with a configurable request limit) |
| The authorized origin (scheme, host and port) of every request, proven on the built URL; no redirects followed | The "safe relative path" rule that rejected `@`, `..foo`, spaces, `%` and hidden names |
| No scope expansion from redirects, names, certificates or DNS | The ban on a base path in `--url`; other routes of the same origin may be enumerated |
| Entries that would change protocol, host or port, or that carry a query, fragment, backslash, control character or NUL, are reported and skipped | The 1–10 thread and 100 ms delay ceilings (now 1–100 threads, optional delay) |
| Dot segments (`.`, `..`, `...`, encoded or `;`-parametrized forms) are not requested: they are traversal syntax, not names | Rejection of lists as a whole when a single entry is unusable (unusable entries are skipped and listed; `--strict-wordlist` restores abort) |
| Complete audit of commands, wordlist hash and snapshot, rejected entries and output; `--dry-run` | |

Names that merely contain dots or start with one, such as `.svn`, `.git`, `.well-known`, `.htaccess`,
`..foo` or `a..b`, are ordinary path text and are requested. Every request URL is built with a URL
library and then checked, so an entry such as `@evil.test` remains a path on the authorized
origin; an entry such as `http://evil.test/` is skipped. Wordlist content is never placed on a
command line or executed.

## Excluded and disabled

ZeroScope does not scan subnets, expand scope from discovered names, redirects or certificates,
run arbitrary commands, exploit targets, detect vulnerabilities, search CVEs, recommend exploits,
attack or test credentials, spoof or poison, generate payloads, or integrate AI or external APIs.

| Disabled | Reason |
| --- | --- |
| NSE script scans (`-sC`, `--script`) | Nmap documents that the default set includes intrusive scripts; no script is selected by ZeroScope |
| `-sV` on ports 102, 1883, 8883 and 9100-9107 | see the version-detection review |
| UDP scanning | not implemented or reviewed (slow, ambiguous results, raw-socket privileges); the overview prints the manual command |
| SNMP queries | require a community string; supplying or guessing one is credential testing |
| SMB shares, users, anonymous sessions | access to potentially sensitive data through a session |
| FTP or other logins, including anonymous | authentication |
| DNS zone transfer | bulk retrieval of zone data |
| NFS exports, RPC enumeration | not reviewed; `rpcinfo` has no version query to record |

Disabled means ZeroScope does not run them; it does not state that the rules forbid them.
Previously imported NSE output remains unclassified text. Deterministic rules and highlights only
organize recorded facts. These technical limitations alone do not establish exam compliance.

## Phase 9 review (presentation, enumeration and performance)

This phase changed how results are shown and how fast local data is processed. It changed no
network behaviour.

- **No new traffic.** The operation catalogue, the Nmap profiles and arguments, the curl,
  Gobuster, dig and ldapsearch argument vectors, the socket probes and the origin checks are the
  ones reviewed in phase 8. `summary` and `inventory` read the workspace and open no connection;
  `--dry-run` still runs nothing and creates nothing.
- **`-sV` and NSE stayed disabled in this phase** (changed later; see the review below). The
  port table shows a product or version only when a banner or an imported probe states it, and it
  labels that value as declared. A port name from Nmap's table is shown as a label (`?`), not as
  an identification.
- **No interpretation as vulnerability.** Highlights order attention; they do not grade it. There
  is no severity, no score, no confidence figure, no CVE lookup and no exploit suggestion. A
  `robots.txt` entry is listed but never requested; a redirect or certificate name is shown but
  never followed or added to the scope; an authentication challenge is shown and never answered.
- **More documentation of what ran.** Each `scan` appends a `run-summary` event to the audit log
  (profile, outcome, duration, every step with its status, and steps that did not run with the
  reason). It adds to the record of authorization events and does not replace any of them.
- **Performance changes did not weaken a control.** Scope checks, the origin comparison of every
  request URL, output limits, evidence hashing and audit `fsync` are unchanged; the faster
  paths are compared with the previous code by tests.
- **Evaluated and not enabled:** a passive greeting read on open ports outside the current
  greeting list (it would open sockets the catalogue does not cover, so it needs its own review and
  documentation); changing the default profile from `tcp-basic` to a wider one (it changes the
  amount of traffic; the plan instead tells the user that `tcp-common` and `tcp-full` exist).
- Nothing here is approved or certified by OffSec, and the open points above this section
  (specific approval and AI-assisted development) are unchanged.

## Exhaustive reconnaissance review

A default of 16 ports missed an open service during real use, so this review **changed network
behaviour** on purpose:

| Change | Traffic | Safeguard |
| --- | --- | --- |
| `tcp-full` is the default | 65,535 connection attempts instead of 16 | rate and parallelism ceilings, blocks, health checks |
| `-sV` after discovery | service probes and `version` scripts on open ports | port exclusions, 200-port limit, `--no-service-detection` |
| Queries on unrecognised open ports | one greeting read, then HTTP/HTTPS if silent | at most 32 such ports |
| Default web wordlist in `scan` | about 4,600 requests per web origin | 5 threads, stop on errors or rate limiting, `--no-wordlist` |
| Longer request timeouts | none extra | 10 s connect, 30 s per request |

On Kali, `/usr/bin/nmap` is a launcher that adds `--privileged` for ordinary users and the binary
carries raw-socket capabilities. ZeroScope's commands remain TCP connect scans, but the audit
records the arguments ZeroScope passed, not the ones the launcher adds.

Scope did not change: one literal IP, no expansion from names, redirects or certificates, no
exploitation, no credential testing, no vulnerability scanner, no AI, no free-form commands,
complete audit and `--dry-run`. Being exhaustive about discovery is not automated exploitation,
and nothing above interprets a result as a vulnerability. **Whether these defaults are admissible
in an exam is the candidate's determination**; each one can be turned off.

## Documentation obligations

Each tool or socket query records its start before running, then exact arguments, version, timing,
return code, output bytes and SHA-256; authorization decisions are recorded too. If completion
cannot be recorded, ZeroScope says the execution is not fully documented and does not report
success (exit code 3). Commands run outside ZeroScope, and external tools' internal behavior, are
not recorded. The start event also names the exact binary executed (real path and SHA-256), output
that exceeds a tool's limit is marked failed and kept truncated, and a damaged audit line is
reported rather than hidden. The audit log is not tamper-evident, and the private archive contains
unredacted output that may include secrets; the redacted archive is best-effort and incomplete.

### Nmap version-detection review

The [Nmap version-detection manual](https://nmap.org/book/man-version-detection.html) describes
`-sV` as active probing and response matching to identify the service, product and possibly
version. Even then, identification may be incomplete or incorrect. Without `-sV`, the service
names in the current profiles are port-database labels, not confirmed service identities.

[Nmap's NSE documentation](https://nmap.org/book/nse-vscan.html) states that `-sV` also runs the
applicable NSE `version` scripts automatically, even without `-sC`; no documented option turns that
off. [Nmap's script documentation](https://nmap.org/book/nse-usage.html) describes `version` as
exempt from the usual `safe`/`intrusive` categorization, so the category alone does not restrict
behaviour. `--version-intensity` and `--version-light` change which probes are sent, not whether
the scripts run.

**Review of the installed scripts** (read from the script database and script sources of Nmap
7.94 on Windows, 46 scripts, and Nmap 7.991 on Kali, 48 scripts):

| Finding | Decision |
| --- | --- |
| No `version` script is in the `exploit`, `brute`, `auth` or `dos` categories | `-sV` is enabled on open ports |
| [iec61850-mms](https://nmap.org/nsedoc/scripts/iec61850-mms.html) (Kali) is also `intrusive` and targets TCP 102 | port 102 is never probed |
| [wdb-version](https://nmap.org/nsedoc/scripts/wdb-version.html) is also `vuln`; it only targets UDP 17185 | cannot run: ZeroScope scans TCP only |
| `mqtt-subscribe` subscribes to the broker and records the messages it receives (TCP 1883, 8883) | ports 1883 and 8883 are never probed |
| Nmap warns that probes can make printers print, and excludes TCP 9100-9107 by default | ports 9100-9107 are never probed |

ZeroScope compares the script names in the XML with the reviewed list and warns about any other,
but only after that script has run; an updated or modified Nmap installation needs a new review.
Version detection sends more than a connect scan and can disturb fragile services. Use
`--no-service-detection` to keep the earlier behaviour.

For externally collected Nmap XML, `table` and `probed` are values reported by the source, not a
guarantee that the data is correct. The stored confidence is Nmap's scale, not a probability, and
the XML does not establish which specific probes or scripts produced a given result. Importing
such XML does not execute its scripts. Do not infer vulnerabilities from versions or labels.

The [OffSec exam guide](https://help.offsec.com/hc/en-us/articles/360040165632-OSCP-Exam-Guide)
**could not be retrieved** for this review (HTTP 403). A third-party copy, undated and not
authoritative ([mirror](https://github.com/verylazytech/OSCP-Resources/blob/main/Syllabus/OSCP-Exam-Guide.md)),
lists Nmap among allowed tools and prohibits spoofing, commercial tools, automatic exploitation
tools, mass vulnerability scanners, AI chatbots and features of other tools with similar functions.
General permission for Nmap is not approval of every option, script or use of it. **Read the
current official guide yourself** before relying on any default. No approval of ZeroScope and no
clarification about AI-assisted development is inferred.

Before any exam use, consult the current official exam rules and obtain the necessary
confirmation from OffSec. Future features require separate authorization and review.
