# ZeroScope

**Discover. Enumerate. Understand.**

ZeroScope is a local-first foundation for organizing security assessment work. The current
release imports previously collected local Nmap XML, Gobuster text, and HTTP responses into
workspace-local SQLite storage and organizes those records using deterministic descriptive rules.
Rich dashboards present the locally stored results. It performs no network connections, scanning, enumeration,
exploitation, vulnerability detection, credential attacks, or AI/API integration.

> **OSCP+ compliance is not confirmed.** An official response from OffSec is pending. Do not
> assume this tool is permitted in an exam; verify the current rules and obtain confirmation.

## Requirements and installation

Python 3.11 or newer is required. Kali Linux is the primary target; Windows and macOS are
development platforms. From the project root:

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev]"
```

On Windows PowerShell, use `py -3.13 -m venv .venv` (or another installed Python 3.11+)
and activate it with `.\.venv\Scripts\Activate.ps1`. The executable can also be run directly
as `.\.venv\Scripts\zeroscope.exe` without activation.

## Usage

```sh
zeroscope --help
zeroscope --version
zeroscope init /path/to/workspace
zeroscope status /path/to/workspace
zeroscope import nmap /path/to/nmap.xml --workspace /path/to/workspace
zeroscope import gobuster /path/to/gobuster.txt --base-url https://example.test --workspace /path/to/workspace
zeroscope import curl /path/to/response.http --url https://example.test --workspace /path/to/workspace
zeroscope targets --workspace /path/to/workspace
zeroscope services --workspace /path/to/workspace
zeroscope resources --workspace /path/to/workspace
zeroscope imports --workspace /path/to/workspace
zeroscope evidence 1 --output /path/to/restored-file --workspace /path/to/workspace
zeroscope analyze --workspace /path/to/workspace
zeroscope findings --workspace /path/to/workspace --target 192.0.2.10 --category observed
zeroscope findings --workspace /path/to/workspace --service https --source 1
zeroscope findings show FINDING_ID --workspace /path/to/workspace
zeroscope findings review FINDING_ID --state reviewed --workspace /path/to/workspace
zeroscope dashboard --workspace /path/to/workspace
zeroscope dashboard --target 192.0.2.10 --workspace /path/to/workspace
zeroscope target show 192.0.2.10 --workspace /path/to/workspace
zeroscope target show 192.0.2.10 --verbose --workspace /path/to/workspace
zeroscope findings --pending --sort category --workspace /path/to/workspace
zeroscope findings --include-inactive --verbose --workspace /path/to/workspace
```

The path is optional and defaults to the current directory. Initialization creates
`.zeroscope/workspace.json` and the `results/`, `evidence/`, and `reports/` directories.
Existing files are not overwritten. A workspace already containing the marker is not
reinitialized. Status is read-only and returns a nonzero exit code when the workspace is
invalid or required directories are missing.

Import commands read local files only. `--workspace` defaults to the current directory and
`--url` for curl is optional; no URL is contacted. Nmap inputs must contain a successful
finished run; NSE output is stored as text, never interpreted. Gobuster directory-mode output
must include status and size for each result; the supplied base URL is prepended to its paths.
Curl inputs must include HTTP response headers and a blank line followed by the body (including
an empty body). Bodyless informational/redirect header blocks followed immediately by another
HTTP status block are supported. HTTP response formats that interleave redirect bodies with
subsequent headers are not supported. Capture the full response, not `curl -I` output with a
nonzero Content-Length. Inputs must be at most 50 MiB.

The database `.zeroscope/zeroscope.sqlite3` is created on the first successful import. Each
import stores the exact original bytes, source path, UTC timestamp and SHA-256; parsed facts
retain their import ID. A duplicate means identical bytes, importer and URL context, regardless
of filename. Different contexts are retained independently. Contradictory observations are
preserved, not merged. `evidence` verifies the stored hash and restores bytes to a new file
without overwriting. HTTP headers, bodies and NSE text are also available in the SQLite database.
SHA-256 detects changes to stored bytes but is not a signature or protection against an attacker
modifying both the bytes and hash.

`analyze` processes stored records only, without modifying original evidence. It upgrades
version-1 and version-2 databases transactionally and recomputes active observations idempotently; run it
again after each import. Finding IDs are stable for the same rule and grouping key. Review
status defaults to `unreviewed`; use `reviewed` or `unreviewed` with `findings review`. If
the values or sources of a reviewed observation change, it becomes unreviewed again. The
`findings` list displays ID prefixes; `show` and `review` accept a unique prefix of at least
eight characters. `--target` and `--service` match substrings; `--category` is exact;
`--source` matches an import ID or a source-path/hash substring. Service filters apply only
to observations with a reported service. `--pending` hides reviewed observations; `--sort`
accepts `rule`, `target`, `category`, `review`, or `date`, and `--reverse` reverses the order.
The compact list groups related HTTP resource findings and comparison findings while preserving
each finding ID and review state. It shows value excerpts, import numbers and source filenames.
`findings --verbose` lists active findings separately. Use `findings show ID` for complete
stored values, full source paths, hashes and record references. `--include-inactive` includes
retained inactive findings, whose details remain accessible by ID.

Categories are `observed`, `incomplete`, `contradictory`, `changed`, and `duplicate`. Different
values across imports are not proof of a simultaneous conflict: imports can reflect different
times. Different HTTP responses are displayed as variants, not contradictions; request conditions
may differ. Legacy HTTP contradiction findings are retained as inactive after reanalysis, with
their IDs, evidence and review states intact. Changes compare consecutive imports that contain
the same key; order means import ID, not scan time, and absent values are not interpreted as
changes. URLs are grouped by their
literal recorded URL, and URL hosts are not correlated with IP addresses through DNS. Findings
are descriptive and do not classify vulnerability severity or recommend attacks. See the
[architecture](docs/ARCHITECTURE.md) for rule definitions and limitations.

The dashboard counts distinct observed target identifiers, open endpoints, named services and
web resources. Port state and service counters use the latest record per target, protocol and
port by import order, breaking ties by record order within an import. These are historical
observations, not live state. An omitted port is not assumed closed. Target identifiers are
recorded IP addresses and URL hosts, not inferred DNS associations. Target selection is an
exact address or URL host (case-insensitive for names); hostnames recorded by Nmap are shown
under their associated IP, but are not automatically merged with URL hosts. Resources with no
URL are included in global resource counts but cannot be assigned to a target. Findings counts
reflect the last analysis and may be stale. The last import and analysis freshness are always
workspace-wide, even when a target is selected. Version-2 workspaces show unknown freshness
until `analyze` runs. `NO_COLOR=1` disables terminal colors.

The target view groups ports and web resources and highlights differences, incomplete data,
versions, redirects and other/custom headers. `target show TARGET --verbose` includes every
stored target record, finding ID, full source path and hash; original file bytes remain available
with `evidence`. Displayed terminal control characters from imported data are escaped.

## Fictional demo

The files in [`examples/demo/`](examples/demo/) contain only fictional documentation addresses
and `.test` names. From the project root, create a **new** local workspace:

```sh
zeroscope init ./demo-workspace
zeroscope import nmap examples/demo/nmap-initial.xml -w ./demo-workspace
zeroscope import nmap examples/demo/nmap-followup.xml -w ./demo-workspace
zeroscope import gobuster examples/demo/gobuster.txt --base-url http://192.0.2.10 -w ./demo-workspace
zeroscope import curl examples/demo/curl.http --url http://192.0.2.10/admin -w ./demo-workspace
zeroscope import curl examples/demo/second.http --url http://192.0.2.20:8080 -w ./demo-workspace
zeroscope analyze -w ./demo-workspace
zeroscope dashboard -w ./demo-workspace
zeroscope target show 192.0.2.10 -w ./demo-workspace
zeroscope findings --pending --sort category -w ./demo-workspace
```

URLs are identifiers only; ZeroScope does not contact them. Use a fresh workspace for repeated
demonstrations because identical imports are rejected.

Workspaces may contain sensitive material. Keep them private and outside version control.
The supplied `.gitignore` is a safeguard, not a guarantee: review all changes before sharing.

## Development and design

- [Architecture](docs/ARCHITECTURE.md)
- [Roadmap](docs/ROADMAP.md)
- [OSCP+ compliance](docs/OSCP_COMPLIANCE.md)
- [Development guide](docs/DEVELOPMENT.md)
