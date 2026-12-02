# Development

## Setup

Use Python 3.11 or newer. Create a virtual environment and install the project with its
development dependencies as shown in the [README](../README.md). Package installation may
access a package index; the installed ZeroScope application itself operates locally.

## Checks

```sh
python -m pytest
python -m ruff check .
python -m ruff format --check .
```

The test suite blocks common Python socket connection and DNS entry points while exercising
the CLI. This is a regression check, not a proof about arbitrary native libraries or future
code. CI runs these checks on Linux, Windows, and macOS.

The example inputs in `tests/fixtures/` are fictional. Tests cover parsers, source hashes,
duplicate identity, transactional rollback, evidence restoration, and invalid inputs.
Rule tests cover classification, comparisons and traceability. Database version-1 workspaces
and version-2 workspaces are migrated to version 3 on `analyze`; keep backups of sensitive
workspaces before using new versions. Dashboard tests exercise empty workspaces, stale
checkpoints, review filters, narrow and plain output, malformed state, and terminal controls.
Compact-view tests additionally cover grouping, historical port states, retained legacy
findings, unchanged evidence, and 80/120/200-column output.
The [README](../README.md#fictional-demo) describes an entirely offline fictional demo.

Workspaces and their contents may contain sensitive information. Do not commit them, databases,
credentials, or lab output; inspect staged changes even with `.gitignore` in place.
OSCP+ compliance remains pending official confirmation from OffSec.
