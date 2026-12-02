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

## Later phases

Any reporting or other capabilities require explicit authorization
and a separate design. Do not infer their availability from the package layout. Their scope
must account for the response from OffSec and the applicable rules at the time of use.

OSCP+ compliance remains unconfirmed pending an official response from OffSec.
