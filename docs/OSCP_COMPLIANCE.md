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
| Nmap `tcp-basic`, `tcp-common`, `tcp-full` | TCP connect scan; no NSE, `-sV`, UDP or OS detection |
| curl | `HEAD /`, `GET /`, `GET /robots.txt`, `OPTIONS /`; no redirects |
| Gobuster `dir` | `HEAD` or `GET` of the paths in a user-supplied wordlist, on the authorized origin only; 1–100 threads, optional delay |
| Python TLS | one handshake; certificate not verified |
| Greeting read | TCP connection; nothing sent |
| SMB2 | one `NEGOTIATE`; no session, authentication or share access |
| dig | reverse lookup of the target, optional `SOA`/`NS` of a user-supplied zone; no recursion or transfer |
| ldapsearch | anonymous base-scope read of the rootDSE; fixed attributes |

The LDAP rootDSE read uses an anonymous bind. It returns server description attributes and no
directory entries; it is listed in the plan and can be omitted with `--skip ldap`. Review
it against the current rules like every other operation.

Path enumeration with a wordlist sends many requests. It runs only when a wordlist is supplied
and is not vulnerability detection: results are stored without interpretation. HTTP and TLS
certificate trust is not verified: the TLS handshake, curl `--insecure` and Gobuster
`--no-tls-validation` read what the server presents, so a TLS result says nothing about whether the
certificate is valid or belongs to the host. `GET`, `HEAD` and `OPTIONS` may still change state on
a server that implements them incorrectly. The anonymous LDAP rootDSE read, the SMB2 `NEGOTIATE`
and `OPTIONS` are descriptive queries whose admissibility OffSec has not confirmed. In `scan`,
`--skip ldap` and `--skip smb` omit the first two. `OPTIONS` is part of every web follow-up of
`scan` (together with `GET /` and `GET /robots.txt`) and of `web --get`; `--skip web` omits the
whole web follow-up, and `web` without `--get` sends only the `HEAD` query.

Port-database names from Nmap without `-sV` are labels, not identified services, and previously
recorded results are history, not the current state of the target.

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
| Nmap `-sV`, NSE | the selected script set is not reviewed (below) |
| UDP scanning | needs privileges and separate review |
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
- **`-sV` and NSE stay disabled.** Nothing in the new output depends on version detection. The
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

[Nmap's NSE documentation](https://nmap.org/book/nse-vscan.html) states that `-sV` also selects
applicable NSE `version` scripts automatically, even without `-sC`; these can exchange additional
protocol messages. [Nmap's script documentation](https://nmap.org/book/nse-usage.html) describes
`version` as exempt from the usual `safe`/`intrusive` categorization rule; individual scripts may
have additional categories. Its output is blended with version
detection rather than reliably identifying every script in ordinary results. Effects and scripts
depend on the installed Nmap version, its data and the target. For example, Nmap documents that
version probes can cause some printers to print data and excludes TCP 9100 from version detection
by default. These are reasons to review the installed probes and scripts before enabling the option.
`--version-light` changes probe intensity; it should not be treated as a switch that disables the
NSE `version` category.

Concrete upstream examples show why the category alone is insufficient to restrict behavior:
[wdb-version](https://nmap.org/nsedoc/scripts/wdb-version.html) is categorized both `version`
and `vuln`, while [iec61850-mms](https://nmap.org/nsedoc/scripts/iec61850-mms.html) is categorized
both `version` and `intrusive`. These examples do not establish which scripts would run for a
particular TCP target: selection depends on the installed version, target and script rules. They
do show that `-sV` alone does not provide the requested reviewed component allowlist. The exact
installed script database, scripts, libraries and probe data would need identification and review;
their contents may differ from upstream. ZeroScope therefore does not enable active identification.

For externally collected Nmap XML, `table` and `probed` are values reported by the source, not a
guarantee that the data is correct. The stored confidence is Nmap's scale, not a probability, and
the XML does not establish which specific probes or scripts produced a given result. Importing
such XML does not execute its scripts. Do not infer vulnerabilities from versions or labels.

The [OffSec exam guide](https://help.offsec.com/hc/en-us/articles/360040165632-OSCP-Exam-Guide)
permits Nmap and its scripting engine while prohibiting automated exploitation tools, mass
vulnerability scanners and prohibited features of otherwise allowed tools. The candidate must
understand the functions and external utilities used. Version detection is not by itself a claim
of exploitation, and general permission for NSE is not blanket approval of every script or use.
The applicability of the rules to any proposed configuration requires review against the current
guide. No approval of ZeroScope or clarification of prior AI-assisted development is inferred.
`-sV` and NSE remain disabled in all ZeroScope execution profiles pending review.

Before any exam use, consult the current official exam rules and obtain the necessary
confirmation from OffSec. Future features require separate authorization and review.
