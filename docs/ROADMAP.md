# Roadmap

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

## Pending

- Review of `-sV` and NSE; UDP, SNMP, SMB share listing, NFS/RPC and virtual-host options remain
  disabled or unimplemented (see [OSCP+ compliance](OSCP_COMPLIANCE.md#excluded-and-disabled)).
- Low and informational items P-01 to P-12 of the [security audit](SECURITY_AUDIT.md#5-pending-low-and-informational-items).
- Redesign of output and presentation.

Further capabilities require explicit authorization and must account for the applicable rules.
OSCP+ compliance and specific approval of ZeroScope remain unconfirmed.
