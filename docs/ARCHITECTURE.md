# Architecture

ZeroScope uses a `src/` layout with separate packages for command handling (`cli`), shared
models and workspace logic (`core`), future importers (`parsers`), deterministic observation
classification (`findings`), persistence (`storage`), reporting (`reporting`), and terminal
presentation (`ui`). Automated tests live in `tests/`.

The current CLI delegates workspace operations to `core` and presentation to `ui`. A Pydantic
model validates the versioned local JSON workspace marker. Initialization creates only the
marker and three directories; status reads them without modifying them.

The three independent parsers read bytes supplied by the CLI and produce normalized observations.
`storage` records the observations and original bytes in a workspace-local SQLite database,
with a SHA-256, source path, timestamp, importer and context. Each observation refers to its
import; hosts and ports provide parent relationships. HTTP headers and bodies and NSE output
are stored without vulnerability interpretation. Each import is atomic and duplicate identity
is importer, exact content hash and URL context. Conflicts are kept as separate observations.
The database is created lazily, uses schema version 1 and has no implicit migrations.

The 50 MiB input limit bounds input size. Nmap XML uses defusedxml with entities and external
references forbidden. Parsers reject unsupported or incomplete input rather than pretending
to import it successfully. Evidence restoration checks the hash and refuses to overwrite a file.
No findings logic, report generation, network code, or external integrations are implemented.

This architecture makes no claim of OSCP+ compliance: confirmation from OffSec is pending.
