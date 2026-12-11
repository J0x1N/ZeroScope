# OSCP+ compliance

> **Conservative hardening:** NFS export enumeration and SNMP queries are disabled. Nmap UDP
> scanning is part of `scan`, with reviewed payloads. See the [UDP clarification](#udp-clarification)
> for the distinction between the public rules, the reported ticket and the implementation.
> `--ports-only` rejects incompatible active options. Other active operations remain available,
> so there is no verified isolated local-only variant and ZeroScope should not be used during
> the exam. [The final review](OSCP_FINAL_REVIEW.md) is a historical review of the earlier
> behavior; later historical descriptions below are not current behavior or exam approval.

**Compatibility with OSCP+ rules and specific approval of ZeroScope are not confirmed.**
ZeroScope is not represented as approved or permitted for use during an exam.

The user reports a response from OffSec on 3 December 2026 permitting custom tools and
automatic enumeration under the exam restrictions, prohibiting automated exploitation, and
requiring knowledge and disclosure of the full code, commands and output. This is not specific
approval of ZeroScope.
The user additionally reports written clarification that tools developed beforehand with AI
assistance are allowed under the stated restrictions, provided the tool itself has no AI or LLM;
the user reports that complete code, commands and results must be documented. This correspondence
has not been independently reviewed here and is not specific approval of ZeroScope. AI chatbots
and LLMs remain prohibited during the exam under the public guide. ZeroScope itself contains no AI.
Private audit archives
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
pending. It is an engineering review, not an OffSec determination. The earlier audit's automated
check received HTTP 403. The [official exam guide](https://help.offsec.com/hc/en-us/articles/360040165632-OSCP-Exam-Guide)
was retrieved for the web-intelligence review on 8 December 2026; check it again before use.
A later automated retrieval the same day, for the
[Nmap integrity review](#nmap-integrity-and-reproducibility-review), returned HTTP 403: that review
did not re-read the guide and relies on the restrictions summarised here.

**Limitation recorded for the definitive audit (10 December 2026):** while preparing the final
workspace and visual phase, another automated retrieval of the official guide also returned
HTTP 403. The guide was not consulted and nothing in this phase is based on its current text;
the restrictions above are those summarised earlier. Check the guide manually before the final
audit. This phase added no capability and no network operation: the existing blocks (including
Nmap UDP scanning and NFS export enumeration) are unchanged, and ZeroScope must still not be used
during the exam. Two local-only options were added for the later review: `--tee FILE` (writes a
plain-text copy of console output to a **new** file you choose; see below) and
`report export --migrate-legacy` (renames a local vault folder; opt-in, reversible). Neither
contacts a network or a target.

**Source access in the final corrections (10 December 2026).** The three official pages were
named for this phase: the
[exam guide](https://help.offsec.com/hc/en-us/articles/360040165632-OSCP-Exam-Guide), the
[exam FAQ](https://help.offsec.com/hc/en-us/articles/4412170923924-OSCP-Exam-FAQ) and the
[AI usage policy](https://help.offsec.com/hc/en-us/articles/35549468971156-AI-Usage-Policy-in-OffSec-Exams).
Only the guide was requested, and it answered HTTP 403 (not retried, in line with the earlier
refusals); the FAQ and the AI policy were not read. Nothing in this phase is therefore based on
their current text: the statements about them in this document come from the earlier review, from
an unverified search-engine summary, or from the user's report of OffSec's correspondence, which
has not been independently reviewed. The three pages must be read manually before any decision
about the exam.

**Revisión del flujo local de informes (10 de diciembre de 2026).** Se consultaron las tres
fuentes oficiales. La guía exige documentar los pasos, los comandos y las salidas necesarios
para reproducir el trabajo presentado. También restringe la descarga de archivos del entorno
del examen. La FAQ extiende la prohibición de chatbots a la fase de elaboración del informe y
la política precisa la prohibición de chatbots y LLM durante el examen OSCP+.
[Guía oficial](https://help.offsec.com/hc/en-us/articles/360040165632-OSCP-Exam-Guide),
[FAQ oficial](https://help.offsec.com/hc/en-us/articles/4412170923924-OSCP-Exam-FAQ),
[Política de IA](https://help.offsec.com/hc/en-us/articles/35549468971156-AI-Usage-Policy-in-OffSec-Exams).

`report prepare` genera documentación descriptiva de un workspace existente a partir de
registros locales. El informe puede omitir salidas originales y datos sin vínculo explícito.
La documentación exigida por OffSec debe prepararse por separado. El ticket 460397, facilitado
por el usuario, contiene aclaraciones generales y condicionadas sobre las herramientas propias
de enumeración. ZeroScope conserva sus bloqueos técnicos de NSE, Nmap UDP, SNMP y enumeración
de exportaciones NFS. **No se recomienda usar ZeroScope durante el examen OSCP+.**

Al guardar el resumen final de `scan`, ZeroScope también genera el informe descriptivo
local de esa ejecución. La exportación utiliza las referencias ya guardadas. Si se configura
un vault de Obsidian, se genera allí otra copia local. Ambos archivos están sujetos a las
mismas consideraciones de privacidad y retención que la exportación manual.

El informe numerado por IP conserva los UUID de los intentos guardados. La metodología
describe los parámetros y resultados registrados. Una ruta sin prueba registrada queda
como no probada. Esta presentación mantiene los límites de adquisición y las restricciones
conservadoras descritas en esta página.

**`--tee FILE`.** The file must not exist: it is created owner-only with the workspace's
private-file mechanism, never overwritten or appended to, and refused when it or a parent folder
is a symbolic link or not a regular file. It holds the console text without color codes. For
workspace commands the audit records the path given and, when the command ends, the size and
SHA-256 of the text written so far. It is a derived copy: it does not replace the audit, is not
evidence, and is outside `retention`, `sanitize-workspace` and `audit export`, so its retention
and deletion are the user's. Commands run without a workspace leave no audit record of it. It
adds no capability, but it creates another local copy of output the candidate must be able to
account for; do not use it during the exam.

The guide prohibits using AI chatbots and LLMs during the exam, as well as spoofing, automatic
exploitation and mass vulnerability scanners. The official FAQ also prohibits chatbots during the
exam reporting phase. The guide permits Nmap and its scripting engine (NSE), subject to the other
exam restrictions: a tool's general permission does not permit every script, option or action.
ZeroScope deliberately disables NSE as described below; this is a project safeguard, not an
assertion that OffSec bans NSE.

The guide prohibits downloading applications, files or source code from the exam environment to
the local machine unless necessary to compromise the exam machine, and requires their deletion
after completing the exam objectives. **ZeroScope retains some HTTP response bodies** as evidence;
private audit archives can also contain those originals. Since the final corrections it no
longer downloads scripts or source maps at all (they are listed as skipped), asks for redirect
targets with `HEAD` only, and reads `sitemap.xml`, `security.txt` and the not-found probe only
with `--check-references`. By default it keeps the bodies of `GET /` and `GET /robots.txt` and
the answer to `OPTIONS /`; `--metadata-only` keeps no body. Evidence acquired by earlier versions
is not touched or removed. ZeroScope has no deletion command: the README lists where data lives
so that it can be removed manually. The candidate must individually review their acquisition,
local storage, export and deletion against the current rules. Offline analysis does not make
earlier acquisition or retention permissible. OffSec has not specifically approved this
functionality or ZeroScope.

Manual curl, HAR and Burp imports accept `--omit-body`: the original file and parsed request and
response bodies are not copied to the workspace; the supplied file remains unchanged. Body hashes
for captures cover only the parser's bounded prefix. `scan` and `web` accept `--metadata-only`,
which avoids GET, web content and reference requests and disables Gobuster and Nmap service
detection. It retains a validated HEAD header block, not unsolicited output, and records hashes
and sizes of discarded stdout/stderr. A separate sanitized workspace copy can omit all original
imports, HTTP bodies and raw outputs without modifying source evidence. Original and discarded
output hashes cannot be verified from the copy alone.

These options do not delete older evidence, source files, other external outputs or operating-system
caches; non-web operations remain subject to individual review. Headers, URLs, audit arguments and
other metadata may contain sensitive material. None of these options establishes exam compliance;
review acquisition, retention and deletion individually and seek clarification from OffSec where
needed. They do not establish OffSec approval.

The reported 3 December response concerns custom tools and automated enumeration within the exam
restrictions, not permission to exploit automatically or approval of this project. Independently
review every operation and any external tool it invokes against the current exam instructions.
ZeroScope's own restrictions exclude automatic exploitation, automated credential attacks and
other prohibited functionality. Where an operation's admissibility is uncertain, it remains subject
to review; do not infer approval from the existence of a feature or a default setting.

The web-intelligence update adds only local parsing of previously recorded responses. It adds no
network operation; newly recognized relative JavaScript references are labelled and excluded from
automatic requests even with `--check-references`. Older, independently recognized references
retain the existing request rules. No JavaScript is executed, no payload is generated, and no new
credential or exploitation feature is added. Output is descriptive and may be stale or spoofed.

The SMB, NetBIOS, LDAP and Kerberos inventory refinements also analyze recorded evidence locally.
They add no network exchanges, credentials, authentication, directory enumeration or exploitation.
SMB signing and dialect values are server declarations from a particular negotiation; naming
contexts, domain names and realms are not independently verified. Differences between a domain
and a realm may be legitimate. Ports and names alone do not prove a controller role. Existing
collection operations, output retention and all proposed future requests remain subject to
individual review against the current exam rules; no approval of ZeroScope is implied.
The recorded dialect is the server's choice among the dialects offered in that exchange, not a
complete list of server capabilities. The existing SMB2 request offers SMB 2.0.2, 2.1, 3.0 and
3.0.2; it does not establish support or non-support for SMB 3.1.1. The signing flags do not prove
how a later authenticated session is configured. A Kerberos port label or DNS SRV reference is
not proof that the service was contacted, that a realm is valid, or that a host is a controller.

Kerberos-related presentation uses existing LDAP declarations and imported service or DNS
observations only; this change adds no network traffic and does not decode raw Kerberos messages.
LDAP-declared realm strings are retained with their original case and source, not verified as
realms accepted by a KDC. The SMB clock comparison is an estimate affected by timing and local
clock accuracy; the applicable Kerberos time policy is unknown. A missing LDAP realm is reported
as unknown, not as evidence that no realm exists. No new KDC discovery or host verification is
performed by this offline presentation change.

An imported Nmap XML file is retained as original evidence. Its `method="probed"` and service
name represent Nmap's reported identification; they do not necessarily include the particular
probe or the underlying response bytes. Some XML includes a `servicefp` with escaped response
data, especially for unmatched fingerprints, but its presence is not guaranteed. ZeroScope does
not decode that data as Kerberos messages: response types, error codes, realms and KDC identity
must not be inferred from its service label or an undecoded fingerprint. The `windows`, `summary`,
`target show` and report views explicitly flag this limit for Nmap-reported Kerberos services.
No additional network operation or authentication is introduced by this presentation.

## Network operations

Network operations are limited to one explicitly authorized literal IP. Running a command with
that target is the authorization: ZeroScope prints the plan, records the authorization and the
plan in the audit log, and runs it without per-tool or per-stage questions. The follow-up
queries of `scan` are chosen only from open ports of that address and are listed with their exact
arguments. This is the complete catalogue; no command accepts free-form tool arguments.

| Operation | Traffic |
| --- | --- |
| Nmap `tcp-full` (default), `tcp-common`, `tcp-basic` | TCP connect scan at no more than 500 probes/s and 32 outstanding (configurable); no NSE, UDP or OS detection |
| Nmap service identification | `-sT -sV --datadir` on the open ports only: reviewed probes, no NSE script ([review](#nmap-version-detection-review)); on by default except for `tcp-basic` and `--ports-only` |
| Nmap UDP scan | `scan` (unless `--no-udp`) and `udp`: `-sU -v --datadir --host-timeout --top-ports 1000` (or `-p` ranges you name), at most 100 probes/s, reviewed payloads from the reduced `nmap-service-probes`, verified before the run and confirmed from Nmap's `-v` report; no `-sV`, no NSE. Raw sockets from root, file capabilities or `sudo -n` for that one process |
| Nmap UDP identification | `-sU -sV -v --datadir --host-timeout -p PORTS` on the UDP ports that answered or stayed silent (at most 100, none of the sensitive ports): reviewed UDP probes only, no NSE |
| curl | `HEAD /`, `GET /`, `GET /robots.txt`, `OPTIONS /`; no redirects |
| curl, redirect targets | `HEAD` of the same-origin redirect targets of stored pages. Scripts and source maps are never requested |
| curl, content and references | only with `--check-references`: `GET /sitemap.xml`, `/.well-known/security.txt`, one path that should not exist, and links and listed or API-looking paths. No query strings, form targets, write operations or action-like names; at most 500 per origin by default |
| Gobuster `dir` | `HEAD` or `GET` of the paths in a wordlist (dirb `common.txt` by default in `scan`), on the authorized origin only; 5 threads by default |
| Python TLS | one handshake; certificate not verified |
| Greeting read | TCP connection; nothing sent. Also on open ports whose service is not recognised, followed by the web queries if the server stays silent |
| Mail and FTP upgrade | `EHLO client.invalid` / `CAPA` / `CAPABILITY` / `FEAT`, then `STARTTLS`, `STLS` or `AUTH TLS` when offered, and the TLS handshake |
| Health check | one TCP connection to up to three ports already found open; nothing sent |
| SMB2 | one `NEGOTIATE`; no session, authentication or share access |
| NetBIOS | one node status request to UDP 137 when 139 or 445 is open |
| RDP | X.224 negotiation request; when TLS or CredSSP is selected, only the TLS handshake |
| RPC | one portmapper `DUMP` call |
| NFS export enumeration | Disabled, including automatic follow-up after RPC |
| SNMP | Disabled: no datagram is sent; the code that built it is refused at its execution point, as for NFS |
| dig | reverse lookup of the target, optional `SOA`/`NS` of a user-supplied zone; `dns --ad-srv --domain` adds three fixed AD SRV queries; no recursion or transfer |
| ldapsearch | anonymous base-scope read of the rootDSE, cleartext or LDAPS (certificate not verified); fixed attributes |

Ports 102, 502, 1883, 8883, 9100-9107, 20000 and 44818, and ports where an industrial, broker or
raw-printing service answered, receive no version probe and no follow-up query. They are still
listed as open (a connect scan touches them).

## Protocol coverage

"Real" means exercised against the distribution's own daemon in a disposable Kali container;
"fictional" means a stand-in written for the lab; "unit" means only prepared bytes in tests. All
review is the developer's engineering review, not an OffSec determination. No protocol was tested
against a Microsoft Windows server: the Active Directory results come from a Samba AD domain
controller, which implements the same protocols with different software.

No operation takes a user name or a password. Nmap UDP discovery, SNMP queries and NFS export
listing are disabled. The test descriptions below include historical results from before those blocks.

| Protocol | Information collected | Operation | Possible side effects | Limits | Tested |
| --- | --- | --- | --- | --- | --- |
| SSH | version banner | greeting read; `NULL` and generic probes | a connection in the server log | no key exchange, so no host keys or algorithms | fictional |
| FTP | greeting, features, certificate | greeting, `FEAT`, `AUTH TLS` | logged connection | no login, anonymous included; nothing listed | real (vsftpd without TLS); `AUTH TLS` unit |
| SMTP | greeting, capabilities, certificate | `EHLO`, `STARTTLS` | logged | no mail transaction, no `VRFY`/`EXPN` | real (Postfix) |
| POP3 / IMAP | greeting, capabilities, certificate | `CAPA`/`CAPABILITY`, upgrade | logged | no login; capabilities offered after login stay unknown | real (Dovecot) |
| DNS | PTR; SOA, NS and optional AD SRV of a named zone | `dig`, no recursion | TCP connections and queries may be logged | no transfer, no name guessing or lookups of returned hosts; the zone must be given | PTR/SOA/NS real (dnsmasq, Samba AD DNS); AD SRV simulated tests, dnsmasq fixture added, real-server run pending |
| SMB / NetBIOS | dialect, signing; names, roles, MAC | `NEGOTIATE`; node status | logged | no session, so no shares or users | real (Samba, also as AD controller) |
| LDAP / LDAPS | rootDSE attributes | anonymous base search | logged anonymous bind | no directory entries | real (OpenLDAP, Samba AD) |
| Kerberos | whether a KDC answers | Nmap `Kerberos` probe: an AS-REQ for a principal that does not exist | a failed request in the KDC log | no user enumeration, no ticket requests for real principals | real (Samba AD KDC) |
| RPC / NFS | registered programs | portmapper `DUMP`; NFS export listing disabled | logged | nothing is mounted or read; MS-RPC endpoints are not queried | RPC real; NFS tests are historical |
| RDP | security layer, certificate | negotiation and handshake | logged connection | no logon; Nmap names xrdp "Microsoft Terminal Service", so that product name is not proof of Windows | real (xrdp) and fictional |
| WinRM | HTTP headers, authentication offered | web queries without enumeration | logged | no request to the WS-Management service itself | unit |
| SNMP | historical engine ID and vendor number | not run after UDP: SNMP queries are disabled | historical data may remain | no community, user or object read | historical (Net-SNMP) |
| Databases | product/version when a probe matches | Nmap probes (for example Redis `INFO`, memcached `stats`, MongoDB status, MS SQL pre-login, Oracle TNS version) | logged connection; these read server status without credentials | no login, no queries | real (MariaDB, PostgreSQL, Redis, memcached); others not tested |
| TLS | protocol, cipher, certificate | one handshake | logged | trust is not verified | real (OpenLDAP, Postfix, Dovecot) and fictional |

Database identification remains descriptive and based on recorded greetings or Nmap's reported
service results. The existing Nmap service-detection profile can send reviewed protocol-specific
probes, including status requests; these may be logged and can expose server metadata or consume
resources. Their use requires review of the configured profile and the rules applicable to the
specific assessment. No new database network operation is added by the greeting-validation fix.
A MySQL-compatible greeting does not by itself prove a particular product; an incomplete or
malformed packet is not identified from its version-like text. Product and version strings
explicitly present in a greeting remain server declarations, not independently verified facts. Other
database products continue to rely on existing imported or probed evidence; no new protocol
decoders or independent version verification are added here.

| Stored evidence | Current local interpretation and limit |
| --- | --- |
| MySQL-compatible or MariaDB greeting | A complete recognized greeting can name the protocol; product and version are server declarations, and an unbranded greeting does not establish a MySQL product. |
| PostgreSQL, Microsoft SQL Server, Redis, MongoDB, Memcached and Oracle Database | No independent decoder for their protocol responses is provided by the local greeting parser. An imported Nmap service/product/version remains a tool report with its recorded method; a port-table name alone is not an identification. |
| Nmap original XML and optional fingerprint | The original is retained, but a fingerprint or service name does not necessarily contain a complete response or independently establish a product or version. |

The correlation views avoid attaching a reported product or version to an independently observed
different protocol. A conflict is presented for review; the original import remains available.
This quality-control change adds no network traffic and does not expand database identification.
If a MySQL-compatible greeting contains both MySQL and MariaDB product markers, the greeting is
retained as declared text without assigning either product or a product-specific version from
that greeting. Other independent tool reports remain separately sourced. This guard adds no
protocol decoder, query or external process. The summary flags these conflicting markers for
manual review and identifies the greeting import; a separate Nmap report is not corroborated by
the ambiguous declaration.

The LDAP rootDSE read uses an anonymous bind. It returns server description attributes and no
directory entries; it is listed in the plan and can be omitted with `--skip ldap`. Review
it against the current rules like every other operation.

`zeroscope dns IP --domain ZONE --ad-srv` adds exactly three TCP SRV queries to the existing
reverse, SOA and NS requests: `_ldap._tcp.dc._msdcs.ZONE`,
`_kerberos._tcp.dc._msdcs.ZONE` and `_ldap._tcp.gc._msdcs.ZONE`. The domain and literal DNS
server IP must be supplied by the operator. Each `dig` invocation uses `@IP`, `+norecurse`,
`+nosearch`, `+tcp`, one try and a five-second DNS timeout, and its command and output are
audited. The names returned are displayed as unverified DNS indications; they are not resolved,
contacted, added to scope or treated as confirmed controllers. There are no transfers,
credential attempts or subdomain guessing. These queries can create server logs and additional
load; DNS data can be stale or controlled by the server. This engineering review does not
establish that OffSec approves the operation or that ZeroScope complies with OSCP+ rules.
The global catalog query uses the supplied zone as the forest name; a child-domain name may not
return forest-wide catalog records.

Path enumeration with a wordlist sends many requests. `scan` uses dirb's `common.txt` when it is
installed unless `--no-wordlist` or `ZEROSCOPE_WORDLIST=none` says otherwise; the plan shows the
list before it runs. It is not vulnerability detection: results are stored without interpretation. HTTP and TLS
certificate trust is not verified: the TLS handshake, curl `--insecure` and Gobuster
`--no-tls-validation` read what the server presents, so a TLS result says nothing about whether the
certificate is valid or belongs to the host. `GET`, `HEAD` and `OPTIONS` may still change state on
a server that implements them incorrectly. The anonymous LDAP rootDSE read, the SMB2 `NEGOTIATE`
and `OPTIONS` are descriptive queries whose admissibility OffSec has not confirmed. In `scan`,
`--skip ldap` and `--skip smb` omit the first two; `--skip starttls`, `netbios`, `rdp` and
`rpc` omit the others added since. `OPTIONS` is part of every web follow-up of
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
| Audit of commands, wordlist hash and captured output; `--dry-run` | Completeness of original output is not guaranteed |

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
| NSE scripts, including the `version` category | selection by ZeroScope is not possible for `version`; none is available to the run |
| Nmap probes outside the fixed list | some ask a server to compile, print, list jobs or log in; the rest were not reviewed |
| Version probes and queries on sensitive ports and services | printers print what they receive; controllers and brokers can be disturbed or disclose messages |
| SNMP queries (discovery and reads) | no datagram is sent; the discovery code is refused at its execution point. Reads would also require a community string or a user |
| SNMP reads (any OID) | require a community string or a user; supplying or guessing one is credential testing |
| SMB shares, users, anonymous sessions; NTLM or CredSSP messages | access through a session, or authentication |
| FTP or other logins, including anonymous | authentication |
| DNS zone transfer | bulk retrieval of zone data |
| Mounting NFS exports or reading their files | access to data |

Disabled means ZeroScope does not run them; it does not state that the rules forbid them.
Previously imported NSE output remains unclassified text. Deterministic rules and highlights only
organize recorded facts. These technical limitations alone do not establish exam compliance.

## UDP clarification

On 11 December 2026 the public guide, FAQ and AI policy were consulted. The guide permits Nmap
generally subject to the exam restrictions, including the restrictions on spoofing, automated
exploitation and mass vulnerability scanners. The FAQ addresses the prohibition on chatbots
during both the exam and preparation of the report. The AI policy sets out the restrictions on
chatbots and LLMs during OffSec exams. The public pages do not provide a UDP-specific approval
for ZeroScope or attest to its payloads.
[Exam guide](https://help.offsec.com/hc/en-us/articles/360040165632-OSCP-Exam-Guide),
[exam FAQ](https://help.offsec.com/hc/en-us/articles/4412170923924-OSCP-Exam-FAQ),
[AI policy](https://help.offsec.com/hc/en-us/articles/35549468971156-AI-Usage-Policy-in-OffSec-Exams).

The user reports a private reply dated 10 December 2026 in ticket 460397. According to the
user, it permits standard Nmap UDP scanning and UDP service/version detection, invocation
of Nmap by custom enumeration tools, and standard descriptive DNS, SNMP and NetBIOS
enumeration under the general exam rules, with no additional UDP-specific restrictions.
Spoofing and poisoning remain prohibited. The private reply was supplied as a summary and
was not independently examined. It is general exam guidance and does not approve ZeroScope.

**What is ZeroScope's own restriction and what is OffSec's.** Per the reported reply, standard
Nmap UDP scanning and service/version detection are not prohibited. ZeroScope therefore runs
`nmap -sU` on the 1,000 most common UDP ports in `scan`, and `-sV` on the UDP ports that answered.
What it still refuses is its own conservative hardening, not an OffSec rule: NSE scripts, SNMP
queries (community strings), NFS export enumeration, any probe that was not reviewed, and version
probes to printing, industrial and broker ports. What OffSec prohibits, and ZeroScope does not do
in any case: spoofing and poisoning, automatic exploitation, credential attacks and brute force,
restricted automatic vulnerability scanners, chatbots and LLMs, and any scope beyond the one
authorized IP. The UDP stage widens neither the target nor the techniques.

Nmap needs raw sockets for `-sU`. ZeroScope does not run as root: only the Nmap process that
needs it is elevated (file capabilities if the installed Nmap has them, otherwise `sudo -n`),
sudo reads the password itself and before any traffic, the credentials are dropped when the last
elevated Nmap has started, and ZeroScope creates no SUID file and no sudoers rule (see
[UDP in the README](../README.md#udp)). The existing NetBIOS node-status query on UDP 137 remains
a separate active operation; its scope and conditions are unchanged. **Do not use ZeroScope
during the OSCP+ exam**; this change does not alter that recommendation.

### Privilegios de Nmap y trabajo con evidencias UDP

En Kali, el escaneo UDP de Nmap requiere acceso a sockets sin procesar. Habitualmente lo
proporciona una cuenta con privilegios o una instalación de Nmap a la que el sistema ya
otorga las capacidades adecuadas. En Windows, el acceso depende de la instalación de Npcap
y de sus permisos. Si Npcap está restringido a administradores, una cuenta ordinaria no
tiene ese acceso sin autorización del sistema. ZeroScope no se eleva a sí mismo: si no es root
ni Nmap tiene `CAP_NET_RAW` con `--privileged`, ejecuta solo ese proceso como `sudo -n -- nmap`;
la contraseña, si hace falta, la pide y la lee sudo antes de cualquier tráfico, y `--no-sudo`
lo evita. Las credenciales de sudo solo existen mientras la etapa UDP las necesita y se
descartan (`sudo -k`) en cuanto arranca el último Nmap elevado; ZeroScope no crea reglas de
sudoers ni archivos SUID, y no mantiene credenciales durante el escaneo TCP. En Windows no hay
elevación: hace falta Npcap instalado y sin restricción a administradores, o una terminal
iniciada como Administrador. Esta revisión no ejecutó Nmap en Kali ni Windows y no verificó
permisos en esos sistemas: `scripts/lab/udp_loopback.sh` valida el comportamiento con Nmap real
contra servicios UDP propios en 127.0.0.1, y hasta que se ejecute en una plataforma esa
plataforma no está validada. La limitación también está descrita en la comprobación local de
privilegios del proyecto.
[Opciones de escaneo de Nmap](https://nmap.org/book/man-port-scanning-techniques.html),
[guía de Npcap](https://npcap.com/guide/npcap-users-guide.html).

La importación del XML, SQLite, la auditoría y los informes se ejecutan como usuario normal.
Los resultados obtenidos independientemente se leen de archivos locales. El XML conserva los
estados `open`, `closed`, `filtered` y `open|filtered`, las declaraciones de identificación y los
resultados auxiliares por puerto. `open|filtered` permanece indeterminado. Una respuesta DNS,
SNMP o NetBIOS almacenada aporta una observación de ese transporte y no acredita una cobertura
UDP completa. Los rangos y recuentos se presentan por importación. Los estados resumidos del XML
se atribuyen a un transporte solo si el documento permite separarlos. No se asignan a puertos
individuales estados que Nmap solo consignó como recuento.

El XML importado puede contener salidas históricas de scripts. ZeroScope las presenta como texto
guardado con su procedencia. El contenido original y su SHA-256 se conservan. El hash comprueba la coincidencia con los
bytes guardados. La identidad del productor y la validez del escaneo requieren evidencia adicional.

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
- Nothing here is approved or certified by OffSec. This historical phase predates the
  user-reported written clarification about prior AI-assisted development described above.

## Exhaustive reconnaissance review

A default of 16 ports missed an open service during real use, so this review **changed network
behaviour** on purpose:

| Change | Traffic | Safeguard |
| --- | --- | --- |
| `tcp-full` is the default | 65,535 connection attempts instead of 16 | rate and parallelism ceilings, blocks, health checks |
| `-sV` after discovery | service probes on open ports (its `version` scripts were removed later, see below) | port exclusions, 200-port limit, `--no-service-detection` |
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

## Advanced reconnaissance review

Historical review; its UDP profile has since been replaced (see the
[UDP clarification](#udp-clarification)). This review **changed network behaviour**:

| Change | Traffic | Safeguard |
| --- | --- | --- |
| Version detection without NSE | fewer packets than before | reduced data directory, preflight |
| New pre-authentication queries (mail upgrade, RDP, RPC, NetBIOS, LDAPS rootDSE) | a few packets per matching port | fixed bytes, `--skip KIND`, sensitive ports excluded |
| Optional UDP profile (replaced) | 22 ports, once, on request | no elevation, 100 probes/s, reviewed payloads |
| Load budget and `--load low` | lower on request | one tool at a time |
| `--resume` | only what was missing | read from the audit record of the earlier run |

The analysis of stored pages, the Windows view and the history comparison send nothing. Nothing
added here exploits, tests credentials, scans for vulnerabilities, spoofs or uses AI, and no
observation is classified as a vulnerability.

## Enumeration depth and precision review

Historical review; NFS exports and SNMP queries are now disabled, and Nmap UDP runs as the
[UDP clarification](#udp-clarification) describes. This review **changed network behaviour**:

| Change | Traffic | Safeguard |
| --- | --- | --- |
| Content files and page resources | a few `GET` per web origin | same origin, no query, bounded, stops on 429 or three failures; `--skip web` |
| `--check-references` | one `GET` per referenced path | only on request; forms, writes and action names never requested |
| NFS export list | one call after `rpc` | `--skip nfs` |
| SNMPv3 engine discovery (since disabled) | one datagram | only after an answered UDP scan; `--skip snmp` |
| `web` uses the load budget | less than before | same ceilings as `scan` |

The resource map, the correlation of services, the capture imports and the coverage verdict send
nothing. Capture imports accept only the origin given by the user. An execution recorded as
failed, partial or interrupted is reported as incomplete even if detailed step records are absent.
The verdict describes recorded evidence and does not prove that unobserved services do not exist.

**To decide before an exam:** the export list and the SNMP discovery are descriptive,
unauthenticated queries that OffSec has not specifically confirmed.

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
`-sV` as active probing and response matching. Without it, service names are port-database labels.

[Nmap's NSE documentation](https://nmap.org/book/nse-vscan.html) states that `-sV` also runs the
applicable `version` scripts, even without `-sC`, and
[its script documentation](https://nmap.org/book/nse-usage.html) exempts that category from the
usual `safe`/`intrusive` meaning. Reading the installed scripts (46 in Nmap 7.94 on Windows, 48 in
7.991 on Kali) showed that excluding port numbers does not control which scripts run: several start
on whatever port a service is recognised, and `skypev2-version` and `rpc-grind` start on **any**
open port. No documented option disables them.

**What ZeroScope does instead.** Nmap reads its data files from `--datadir` first. For `-sV`,
ZeroScope builds a directory in the workspace holding an empty `scripts/script.db`, a
reduced copy of the installed `nmap-service-probes` (its header, including `Exclude`, and only the
probes in a fixed list: 40 TCP, 13 UDP) and unchanged copies of the other data files those runs can
read ([integrity review](#nmap-integrity-and-reproducibility-review)). Before each run it asks `nmap --datadir D --script-help
version`, which sends nothing. **That check passes by failing:** with nothing in the category Nmap
exits 1 with "'version' did not match a category, filename, or directory", and the audit event
records that this is the expected answer. A listed script, or a failure for any other reason, stops
identification. After the run, the result is accepted only if Nmap's own report says it loaded 0
scripts; otherwise it is discarded and the step fails. If the XML nevertheless contains script
output, ZeroScope warns.

The audit records how many probes were kept and which were removed or changed. A probe is used only
when both its name and the SHA-256 of its payload match the reviewed ones (Nmap 7.94 and 7.991).

Identification is narrower than a plain `-sV`: some services stay unidentified. Probes still send
data and can disturb fragile services; `--no-service-detection` sends none.

For externally collected Nmap XML, `table` and `probed` are values reported by the source, not a
guarantee. The stored confidence is Nmap's scale, not a probability. Importing such XML does not
execute its scripts. Do not infer vulnerabilities from versions or labels.

### Nmap integrity and reproducibility review

This review adds no network traffic, probe, payload, profile, script or reconnaissance operation.
It restricts when the two controlled operations may run.

**Why it was needed.** Nmap takes any file missing from `--datadir` from the system without an
error. Tracing Nmap 7.94 showed that the earlier two-file directory left `nmap-services`,
`nmap-protocols`, `nse_main.lua` and NSE libraries (code that runs even with no script loaded) to
the installation.

**Reviewed builds.** Version detection and the Nmap UDP scan run only with one of these builds:

| Build | Provenance checked on 8 December 2026 |
| --- | --- |
| Nmap 7.94, Windows installer from nmap.org | valid Authenticode signature (Insecure.Com LLC) on the programs; data files and libraries, except `nmap.xsl`, identical to the official source archive |
| Nmap 7.991+dfsg-1kali1, Kali amd64 | `nmap` and `nmap-common` packages whose SHA-256 matched the kali-rolling package index |

[`nmapreleases.py`](../src/zeroscope/execution/nmapreleases.py) holds the full SHA-256 of the
executable (on Kali the launcher script and the binary it starts; on Windows `nmap.exe` and its
DLLs), of the data files (`nmap-service-probes` with all its match rules, `nmap-services`,
`nmap-protocols`, `nmap-rpc`, `nmap-mac-prefixes`, `nmap-os-db`, `nmap.xsl`, `nse_main.lua`) and of
every `nselib/*.lua`. **Any other version, build or platform is refused**, a distribution update
included. `zeroscope doctor` says whether the installation matches.

**Checks, in order.**

1. Without running anything: the executable and data files equal one reviewed build. A modified or
   missing file, an unexpected `nmap-*`, `nselib/*.lua` or Windows DLL, or an unknown executable
   refuses the operation.
2. `nmap --version`, a local query, names the version of that build.
3. The private directory, named after its content, holds exactly the expected files with the
   expected SHA-256 and no link. It is never repaired: a difference refuses the run until the user
   deletes it.
4. The script check above, then step 3 again before the process starts.
5. After `-sV`, Nmap's own `Read data files from:` line must name that directory and no other.

A refusal is recorded as a failed `nmap` event with `executed: false`, the reason (expected and
found SHA-256) and the program hashes, and is shown to the user. Discovery results are kept and
follow-ups then rely on port numbers.

**Effective configuration in the audit.** Every Nmap event has the command, arguments and program
hashes. Controlled operations add the build, version, private directory, SHA-256 of each of its
files (one digest for the libraries; the per-file list is in the audited source snapshot) and which
probes were removed. `NMAPDIR`, `LUA_*`, `OPENSSL_CONF`, `OPENSSL_MODULES` and `OPENSSL_ENGINES` are
not passed to Nmap, and removed ones are listed.

**Limits.**

- A hash fixes which bytes are used. It does not mean that every match rule or library was audited,
  nor that a build is free of defects.
- TCP discovery (`tcp-full`, `tcp-common`, `tcp-basic`) is unchanged: it uses the installed data
  files, which are **not** verified. It sends no probe from them; the port names it reports (and the
  port set of `tcp-common`) come from the installed `nmap-services`.
- Shared libraries of the operating system, Npcap, the kernel and, on Kali, the `sh` and `id` the
  launcher finds through `PATH` are not verified.
- A user who can write to the installation or the workspace can change a file between the last check
  and Nmap reading it, or edit ZeroScope and its hash lists. This detects change; it does not
  protect against a compromised machine.
- Nmap's post-run line covers its tables and probe file, not `nse_main.lua` or the libraries, and
  `-sU` runs without that report. There the guarantee is the complete directory checked beforehand.
- The Kali build was checked from its package files on Windows; it has not been run under this
  control yet.
- Nothing here is approved or certified by OffSec.

### Official sources

The [OffSec exam guide](https://help.offsec.com/hc/en-us/articles/360040165632-OSCP-Exam-Guide)
and [exam FAQ](https://help.offsec.com/hc/en-us/articles/4412170923924-OSCP-Exam-FAQ) were
retrieved and reviewed on 8 December 2026. A prior automated attempt received HTTP 403; that
historical failure does not describe the later successful retrieval. The custom-tool response
dated 3 December is reported by the user and is not an official public source or a specific
approval of ZeroScope. The later clarification about AI-assisted development is user-reported
private correspondence, not an independently reviewed public source.

**Read the current official pages and exam instructions yourself** before relying on any
operation or default; they may change. Review future features separately and seek clarification
from OffSec where needed.

### Audit reconciliation review (9 December 2026)

The audit check and append-only reconciliation operate on existing local workspace records only;
they add no network operation, exploitation, credential attack, vulnerability automation or AI.
They identify observable gaps and integrity errors without claiming to reconstruct missing events.
A start without a finish might still be running; a recovery observation records uncertainty rather
than inventing an outcome. See [the security audit](SECURITY_AUDIT.md#audit-reconciliation-and-integrity-9-december-2026)
for verification scope, concurrency and tampering limitations. An audit export reports detected
discrepancies and is not proof of complete documentation.

The [official OSCP+ exam guide](https://help.offsec.com/hc/en-us/articles/360040165632-OSCP-Exam-Guide)
was consulted again on 9 December 2026. Its exam restrictions prohibit automated exploitation,
mass vulnerability scanners and AI chatbots, among other items, and limit Metasploit/Meterpreter.
The candidate must check the current guide and exam instructions; ZeroScope is not approved or
certified by OffSec, and this local change does not establish exam compliance.

### Reproducible release and offline installation review (9 December 2026)

The pinned dependencies, wheelhouse builder, SHA-256 manifest and offline pipx installer affect
packaging and local verification only. They add no reconnaissance traffic, exploitation,
credential attack, vulnerability scanner, spoofing, poisoning or integrated AI, and do not change
existing network operations. Downloading dependencies during preparation requires an authorized
connected build environment; installation can use a verified local wheelhouse without an index.
Hashes detect differences from a separately trusted manifest, not authenticity by themselves.

The [official OSCP+ exam guide](https://help.offsec.com/hc/en-us/articles/360040165632-OSCP-Exam-Guide)
was reviewed on 9 December 2026. Its current restrictions include spoofing, automated exploitation,
mass vulnerability scanners and AI chatbots. The candidate must review the applicable rules and
exam instructions; no OffSec approval or certification of ZeroScope is claimed.

### Advanced loopback lab review (9 December 2026)

The advanced lab uses fictional Python listeners bound exclusively to `127.0.0.1`; its TLS key
and certificate are public test fixtures. The offline evaluator only reads a workspace and load
file. No recognition engine, traffic profile, NSE use, credential attack, exploitation,
vulnerability scanner or integrated AI was added. A full loopback scan can reach unrelated local
services, so the documented run requires a disposable namespace containing only the lab. On the
macOS development host the lab listeners were tested locally, but the ZeroScope scan was not run:
Nmap and an isolated Kali environment were unavailable. See [the lab report](ADVANCED_RECON_LAB.md).

The [official OSCP+ exam guide](https://help.offsec.com/hc/en-us/articles/360040165632-OSCP-Exam-Guide)
was reviewed on 9 December 2026; it prohibits automated exploitation, mass vulnerability scanners,
spoofing and AI chatbots, among other restrictions. This local lab is not an OffSec approval of
ZeroScope or evidence of exam compliance. Check current rules and the exam's instructions.

### Evidence correlation and lab evaluation review (9 December 2026)

The SMTP change reads already stored greeting and STARTTLS observations. A syntactically explicit
product and version in an SMTP greeting are shown as declarations by the server, with the greeting
import as their source; a separate Nmap protocol result does not independently verify them. The
lab evaluator distinguishes compatible tentative indications from confirmed identifications and
presents existing local service load counters. These changes add no network traffic, probe, NSE,
exploitation, credential attack, vulnerability scanner or integrated AI. The
[official OSCP+ exam guide](https://help.offsec.com/hc/en-us/articles/360040165632-OSCP-Exam-Guide)
was consulted on 9 December 2026. This review does not establish exam compliance or OffSec approval.

### Local evidence protection review (9 December 2026)

This change concerns local file creation, permissions inspection, SQLite handling and exports. It
adds no network operation, recognition, exploit, credential attack, vulnerability scanner or AI.
The [official OSCP+ guide](https://help.offsec.com/hc/en-us/articles/360040165632-OSCP-Exam-Guide)
was consulted on 9 December 2026. The user's reported private written clarification about prior
AI-assisted development is described above and does not approve ZeroScope. The guide prohibits
chatbots and LLMs during the exam, among other restrictions. Where a feature's admissibility is
uncertain, do not include it in an exam configuration without clarification; the project does not
provide an OffSec-approved exam configuration. The candidate must document the complete code,
commands and results required by the applicable instructions. Protection and redaction do not
establish admissibility or completeness; see [the security audit](SECURITY_AUDIT.md#local-evidence-privacy-and-permission-inspection-9-december-2026).
