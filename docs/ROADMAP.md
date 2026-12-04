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
  redaction requires manual review. Kali and pipx installation remain to be validated there.

## Phases 6.1 and 6.2: controlled execution and basic inventory

- Audited Nmap execution with one explicitly confirmed IP and a closed TCP connect profile.
- Dry-run, local dependency check, timeout handling and import of in-scope XML output.
- No NSE or active version probes; service labels are inferred from port numbers. No real network
  scan has been validated as part of this implementation; validate in an authorized lab.

## Later phases

Further capabilities require explicit authorization and must account for the applicable rules.

OSCP+ compliance and specific approval of ZeroScope remain unconfirmed.
