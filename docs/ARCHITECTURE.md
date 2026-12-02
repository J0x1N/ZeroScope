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
The database is created lazily. On first analysis, a transaction upgrades schema version 1
to version 2 by adding a findings table; imports and original evidence are not rewritten.
Existing import and listing commands support both versions.

The 50 MiB input limit bounds input size. Nmap XML uses defusedxml with entities and external
references forbidden. Parsers reject unsupported or incomplete input rather than pretending
to import it successfully. Evidence restoration checks the hash and refuses to overwrite a file.
The `findings` engine reads only normalized records in SQLite. Rules are independent generators
with stable IDs and are registered explicitly. Each finding holds its rule ID, stable SHA-256
identity derived from its rule and grouping key, target (nullable), category, title, description,
original stored values, record/import references, creation date and manual review state.
Detailed evidence references include the source path and import SHA-256. Displayed untrusted
control and formatting characters are escaped; they are not evaluated as Rich markup.
Reanalysis updates active findings atomically, retains their original creation date and review
state if values and sources are unchanged, resets review if they change, and marks obsolete
findings inactive. No network, external tools or imported content are executed.

### Rule definitions

| Rule ID | Objective |
| --- | --- |
| `open_ports` | Explicitly open ports grouped by address and protocol. |
| `identified_services` | Reported service, product and version per address and port. |
| `missing_versions` | Identified services with an absent version. |
| `multiple_web` | Multiple distinct open ports in the same import and address whose reported names match `http`, `https`, `http-alt`, `https-alt` or `ssl/http`. |
| `hostnames` | Hostnames associated with addresses in Nmap data. |
| `web_domains` | Hostname or IP literal present in a web URL. |
| `web_paths` | Imported URL or path. |
| `http_status` | HTTP response status per resource. |
| `redirects` | Recorded redirect location, never followed. |
| `http_headers` | Headers labeled using a fixed common-standard list; all other names are `other/custom`, not necessarily nonstandard. |
| `nse_text` | NSE script ID and output as unclassified text. |
| `incomplete` | Missing service name or URL context. |
| `duplicates` | Identical selected normalized fields in distinct source records. |
| `contradictions` | Different explicitly present host states, port fields or HTTP statuses across imports for the same key. |
| `changes` | Different explicitly present host states, port fields or HTTP statuses in consecutive imports containing that key. |

These are descriptive categories, not vulnerability classifications. Unknown values do not
contradict known values; missing ports, resources or fields are not inferred to have changed.
An observation can differ between imports because time passed, not because either is incorrect.
URLs are compared literally, unknown URLs remain separate, and no DNS correlation is attempted.
Multiple-web grouping is restricted to the same imported host address and import. IP addresses
from the same Nmap host are shown separately. Header classification is deliberately
non-exhaustive. No findings logic infers CVEs, severity, exploits or recommendations.

No report generation, network code, or external integrations are implemented.

This architecture makes no claim of OSCP+ compliance: confirmation from OffSec is pending.
