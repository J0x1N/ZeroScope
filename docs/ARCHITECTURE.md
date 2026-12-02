# Architecture

ZeroScope uses a `src/` layout with separate packages for command handling (`cli`), shared
models and workspace logic (`core`), future importers (`parsers`), deterministic observation
classification (`findings`), persistence (`storage`), reporting (`reporting`), and terminal
presentation (`ui`). Automated tests live in `tests/`.

The current CLI delegates workspace operations to `core` and presentation to `ui`. A Pydantic
model validates the versioned local JSON workspace marker. Initialization creates only the
marker and three directories; status reads them without modifying them. Results, evidence,
and reports are never automatically populated.

SQLite is reserved for a future, explicitly authorized phase. No database or database schema,
parsers, findings logic, reports, network code, or integrations are implemented in this phase.
The placeholder packages express responsibility boundaries, not available functionality.

This architecture makes no claim of OSCP+ compliance: confirmation from OffSec is pending.
