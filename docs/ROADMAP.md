# Roadmap

> This is a history of project phases, not the current feature or validation matrix. Earlier
> phases describe behavior and test counts as they were then. For current NFS/UDP blocks and
> platform validation, see [laboratory release readiness](LAB_RELEASE_READINESS.md).

## 0.1.0: completed for laboratory use

- Local SQLite workspaces, synthetic and user-provided evidence imports, source hashes and
  provenance, analysis, terminal views, Markdown reports and audit exports.
- Audit discrepancy inspection and append-only reconciliation, with explicit limitations on
  completeness, integrity and the confidentiality of exports.
- Existing bounded operations for authorized labs and a synthetic loopback lab. NFS export
  enumeration is disabled; Nmap UDP scanning runs with reviewed payloads and only Nmap elevated; the
  application is not isolated from networks.
- POSIX private creation defaults and inspection of existing permissions, with no automatic repair.
- Documentation, version-pinned dependencies and the user-reported Kali test record linked to
  the commit on which it ran. The later lab harness correction awaits end-to-end validation.

The functional scope is frozen for `0.1.0`. It is intended only for authorized labs and development;
do not use ZeroScope during the OSCP+ exam. No approval by OffSec is claimed.

## Future work — not part of 0.1.0

- Validate clean installations and updates on each platform and Python version actually offered,
  and preserve results tied to an exact revision.
- Evaluate whether Windows ACL inspection can be made reliable, including parent directories,
  without claiming that the current manual check applies to all installations.
- Improve confidence in audit completeness and independent integrity verification while documenting
  their limits; preserve original evidence and avoid promising immutability.
- Review dependencies and external-tool compatibility; validate the updated lab harness in an
  isolated environment when a separate run is authorized.
- Resolve public-release privacy and provenance without changing the existing validation hashes.

These are possible maintenance and validation topics, not implemented features or commitments to
broaden reconnaissance, disable safeguards or introduce prohibited operations.

## Phases 0 and 1: foundation

- Project packaging, local development tooling, CI, and documentation.
- Local workspace initialization, status, help, and version.

## Phase 2: local import and storage

- Import Nmap XML, Gobuster directory output, and saved HTTP responses.
- Store source bytes, hashes, provenance and observations in local SQLite.
- Display targets, services, resources and import history; restore original evidence.

## Phase 3: deterministic processing

- Process stored records into descriptive, traceable observations using independent rules.
- Compare explicit values across imports, flag missing and duplicate information, and support
  manual review without assessing vulnerabilities.

## Phase 4: local terminal presentation

- Workspace dashboard, target detail, review filters and deterministic sorting.
- Fictional offline demonstration data and analysis freshness indication.

## Phase 4.1: compact presentation

- Group historical inventory, web responses, headers and related findings without deleting evidence.
- Present deterministic highlights and preserve access to full source details and prior IDs.

## Phase 5: reporting and audit

- Markdown and linked Obsidian exports, evidence checks, private audit events, captured source
  snapshots and deterministic private or redacted documentation ZIPs.
- Audit starts are persisted before workspace operations, with completion and interruption
  states, captured CLI errors, source change detection and installation type.
- Limitations: external/native output and unassociated commands cannot always be recorded;
  redaction requires manual review. The phase-5 Kali and pipx setup was validated by the user.

## Phases 6.1 and 6.2: controlled execution and basic inventory

- Audited Nmap execution with one explicitly confirmed IP and a closed TCP connect profile.
- Dry-run, local dependency check, timeout handling and import of in-scope XML output.
- No NSE or active version probes; service labels are inferred from port numbers. No real network
  scan has been validated as part of this implementation; validate in an authorized lab.

## Phase 6.2.1: expanded TCP inventory

- Add fixed `tcp-common` and `tcp-full` profiles, with profile-specific timeouts and elapsed-time
  updates. Preserve single-IP confirmation, Nmap audit records and XML evidence.
- Investigate `-sV` and its implicit NSE version scripts; leave version detection disabled
  pending review. Real Nmap scans have not been performed as part of this phase.

## Phase 6.2.2: service provenance and review

- Record optional Nmap-reported service method and confidence on new XML imports, plus reported
  version and command text; expose private import details and preserve existing evidence.
- Active version identification remains disabled: the implicit `version` script set and probes
  are installation-dependent and include components with additional classifications. A future
  profile requires a reviewed, reproducible component set and explicit authorization.

## Phases 6.3–6.6: unified descriptive enumeration (first functional version)

- One-command `scan` with automatic workspace, follow-ups chosen from open ports, partial-result handling, analysis, dashboard and audit.
- curl `HEAD`/`GET`/`robots.txt`/`OPTIONS`, bounded configurable Gobuster, TLS handshake, passive
  greeting, SMB2 negotiation, DNS (dig) and LDAP rootDSE (ldapsearch).
- Fixes from Kali testing: audit completion with confirmation prompts; Gobuster 3.8.2 version
  detection and output format.
- Wordlist validator correction (2026-12-06): Kali's `dirb/common.txt` was rejected at line 28
  (`@`) by an over-strict "safe path" rule. Entries are now validated as URL path text; the origin
  is the boundary; base paths and origin-absolute entries are supported; large lists are streamed;
  per-stage confirmation prompts were removed (the explicit command is the audit-recorded
  authorization). Automated path-traversal attempts remain out of the automatic flow.
- Loopback lab test in `scripts/lab/`. Validation of the new integrations on Kali is pending.

## Phase 8: security, quality and OSCP+ compliance audit (2026-12-06)

- Full review of execution, scope, files, network, untrusted data, secrets and the audit system;
  results, severities, fixes and regression tests are in [the security audit](SECURITY_AUDIT.md).
- Fixed: audit log broken by Unicode separators or a damaged line (High); unbounded child output
  (High); concurrent or unsynced audit appends, unvetted and unrecorded tool binaries, Nmap
  environment, default permissions, unsafe archive output, control characters in reports,
  redaction misses and Gobuster record splitting (Medium); Python 3.14 in CI (Low).
- 39 tests added (365 passing, 3 POSIX-only skipped on Windows); no test removed.
- Per-operation compliance matrix added. Nothing was enabled: `-sV`, NSE, UDP, SNMP, SMB shares,
  NFS/RPC, zone transfers and credential attacks stay disabled.
- Not done in this phase: Kali re-run after the changes, `pip-audit`, real DNS/LDAP/SMB2 services,
  reading of the official OffSec guide (the page refused automated retrieval).

## Phase 9: review, optimization and professional redesign (2026-12-06)

**Output.** `scan` is compact while it runs (one line per step, counters, elapsed time without a
percentage) and ends with an overview: header, target panel, cards, key highlights, port inventory,
web enumeration, other protocols, enumeration coverage, evidence and audit. `scan -v` keeps the
detailed stream; `summary [--all]` and `inventory` show the same data later from the workspace;
the single-purpose commands are unchanged. Layouts adapt from 40 to 200 columns, colour is only
emphasis, redirected output has no escape sequences, and text from servers cannot drive the
terminal. Every value says whether it is confirmed, declared, a port label, tool-reported or
historical; nothing is classified as a vulnerability and there are no scores.

**Enumeration review** (what was examined and decided):

| Topic | Result |
| --- | --- |
| TCP coverage and profiles | Unchanged. The plan and the coverage section state that `tcp-basic` checks 16 ports and that `tcp-common` (1,000) and `tcp-full` exist; the default stays to avoid changing traffic |
| Web enumeration, wordlists, redirects | Results grouped by origin and path; wildcard answers collapsed; HEAD sizes shown as unknown; redirects shown, never followed; wordlist handling unchanged and faster |
| Headers, technologies | `Server`, `X-Powered-By`, `generator`, `Allow`, authentication challenges and `robots.txt` are shown as declared; nothing is requested because of them |
| TLS certificates | Subject, issuer, validity, key, names and SHA-256 from the handshake; no trust verification; names never enter the scope |
| Banners and protocols | Self-describing greetings (SSH, FTP, SMTP, POP3, IMAP, VNC, Telnet, MySQL) give a declared product and version; SMB2, DNS and LDAP values are listed when recorded |
| Versions and correlation | A version is shown only from a banner or an imported probe, with its source; a label is never turned into an identification; differing answers for one path are shown as such |
| Incomplete results | Ports beyond the profile, failed, skipped and interrupted steps and follow-ups without a matching port are listed in the coverage section |
| `-sV` and NSE | Reviewed again; remain disabled (see [OSCP+ compliance](OSCP_COMPLIANCE.md)) |
| Not added | Greeting reads on other open ports, UDP, SNMP, SMB shares, NFS/RPC, new tools: each needs its own review before it is a feature |

**Performance** (`scripts/benchmark.py`, Windows 11, Python 3.13.7, synthetic fictional data,
single run each; rows marked "same code" were not modified and show measurement noise):

| Operation | Before | After | Change |
| --- | --- | --- | --- |
| Wordlist: stream and validate (1,000,000 lines) | 8,915 ms | 3,401 ms | 2.6x faster |
| Wordlist: group for one origin | 10,813 ms | 1,299 ms | 8.3x faster |
| Wordlist: group again for the same origin | 11,196 ms | 0 ms | cached |
| Findings analysis (45,002 stored observations) | 3,390 ms | 2,548 ms | 1.3x faster |
| Read the database snapshot | 905 ms | 495 ms | 1.8x faster |
| Markdown report | 24,794 ms | 2,851 ms | 8.7x faster |
| Private audit export (34 MiB archive) | 62,985 ms | 6,392 ms | 9.9x faster |
| Gobuster parse (20,000 results), SQLite imports, Nmap parse, audit read | 53 to 111 ms | 53 to 111 ms | same code |

The causes were local text processing (redaction, wordlist normalization, repeated grouping), not
the tools or the network. Hashing, `fsync`, scope and origin checks were not touched.

**Tests:** 368 earlier tests unchanged, 176 added (544; 541 pass, 3 POSIX-only skipped on
Windows). `ruff check` and `ruff format --check` pass. Wheel, clean-venv and `pipx` installs were
checked, and the loopback lab was run with real `curl`, the TLS and greeting probes, the report,
the private audit export and `verify_audit.py` (Nmap, Gobuster, dig and ldapsearch are not on the
development machine; their paths are covered by test doubles and must be re-run on Kali).

## Exhaustiveness and reliability review (2026-12-07)

Requested after a default scan missed an open port 3000 on an authorized machine.

- Done: `tcp-full` by default, in blocks with per-block timeout and import; health checks between
  blocks; coverage (examined, pending, unreliable) recorded and shown; `-sV` on open ports after a
  review of the `version` scripts; follow-ups driven by the identified service and tentative on
  unrecognised ports; default web wordlist; Nmap ceilings; 5 Gobuster workers; stop on errors and
  rate limiting; one execution per target; longer curl timeouts; presentation fixes (open ports
  first, incomplete coverage box, history versus latest run, unique path count, page titles).
- Behaviour changed on purpose: default traffic is much larger and a default scan takes minutes.
  `--profile tcp-basic --no-wordlist` is close to the previous default.

## Advanced reconnaissance engine (2026-12-07)

- Done: version detection without NSE and with reviewed probes only; sensitive ports and services
  excluded from probes and follow-ups; coverage ledger and `--resume`; optional UDP profile; load
  budget and `--load low`; STARTTLS, RDP, RPC, NetBIOS and LDAPS metadata; local analysis of stored
  pages; Windows and directory view; history comparison; local lab with known inventory, real
  daemons and measurements.
- Behaviour changed on purpose: fewer probes than before, new follow-up queries, and a 10 ms
  Gobuster delay derived from the shared rate.

## Enumeration depth, precision and load (2026-12-08)

- Done: resource map with states and relations; local reading of more web metadata; opt-in checking
  of references; HAR, Burp, LDAP and DNS imports; reasons for unidentified services and tentative
  names kept apart; proof from Nmap's own log that no script was loaded and probe contents pinned by
  hash; NFS export list and SNMPv3 engine discovery; Windows evidence correlated; one correlation of
  services for every view; coverage reported apart from the run outcome; one load budget for
  standalone commands; load events recorded; `--resume` checks; lab fixes reported from a real Kali.
- Behaviour changed on purpose: web follow-ups request standard content files and the scripts and
  redirect targets of stored pages; `web` now uses a Gobuster delay. *(Superseded on
  10 December 2026: scripts and source maps are never requested, redirect targets use `HEAD`,
  and content files are read only with `--check-references`.)*

## Pending

- NSE scripts, SNMP reads, SMB share listing, mounting NFS exports, virtual hosts and DNS zone
  transfer remain disabled or unimplemented (see
  [OSCP+ compliance](OSCP_COMPLIANCE.md#excluded-and-disabled)).
- Not tested against Microsoft Windows or Microsoft Active Directory; the directory results come
  from a Samba AD domain controller. WinRM has only unit tests.
- Identification is narrower than a plain `-sV`; reviewing more probes is the way to widen it.
- Probe contents are pinned by hash: after an Nmap upgrade a changed probe is left out until it is
  reviewed.
- Ceilings and stop thresholds were measured on local services only; real VPN paths may need a
  lower `--max-rate` or `--load low`.
- Low and informational items P-01 to P-12 of the [security audit](SECURITY_AUDIT.md#5-pending-low-and-informational-items).
- Validation on a real Kali machine (VPN, real targets with authorization, `ldapsearch` and `dig`
  against real servers, terminal rendering).

Further capabilities require explicit authorization and must account for the applicable rules.
OSCP+ compliance and specific approval of ZeroScope remain unconfirmed.
