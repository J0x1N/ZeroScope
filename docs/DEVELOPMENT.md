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

On Windows, `./scripts/test-windows.ps1` runs pytest with a uniquely named temporary
directory inside the project and removes that exact directory afterward. The name is ignored
by Git. This avoids reusing an OS temporary directory owned by a different isolated Windows
identity. The script does not change ACLs; if cleanup fails, inspect the named directory and
its owner before removing it.

The test suite blocks common Python socket connection and DNS entry points and process creation
while exercising the CLI. Execution tests explicitly replace process creation with test doubles.
This is a regression check, not a proof about arbitrary native libraries or future code. CI runs
these checks on Linux, Windows, and macOS.

`tests/test_security_audit.py` (phase 8) covers the audit reader and writer under hostile input,
the output limits, binary vetting, environment cleaning, permissions, archive output, redaction
and sanitization. Its runner tests use the `real_processes` fixture from `tests/conftest.py`,
which restores the real `subprocess.Popen` so that actual child processes (the Python
interpreter acting as a noisy or slow tool) exercise the timeout, overflow and exit-code paths.
Fake tools in other tests must have absolute paths (`fake_binary`), because relative tool paths
are refused. Three tests check POSIX file modes and are skipped on Windows; run them on Kali or
Linux. CI also runs Python 3.14.

The suite simulates external tools and sockets. `tests/test_wordlist.py` covers the entry rules
with Kali-style (`dirb/common.txt` with `@` on line 28) and SecLists-style lists, traversal
variants, origin changes, large and streamed lists; `tests/test_web_enumeration.py` covers the
base-path groups, Gobuster 3.8.2 `HEAD`/`GET` output, 403 and wildcard responses and the absence
of interactive prompts. To check the real tools, run the loopback lab test
on Kali (see the [README](../README.md#lab-test)): `bash scripts/lab/run-lab-test.sh`.
`scripts/lab/services.py` starts only the fictional services, and
`scripts/lab/verify_audit.py AUDIT.zip [TOOL ...]` checks a private audit archive.

Phase 9 added 176 tests (544 in total; 541 pass and 3 POSIX-only skip on Windows) and changed
none of the earlier 368:

| File | What it covers |
| --- | --- |
| `tests/test_overview_parsers.py` | Greeting interpreter, DER certificate reader (hostile and truncated input, size and depth limits), Nmap `extraports`/`scaninfo`, web body facts |
| `tests/test_overview_build.py` | What the overview derives from a workspace: provenance, highlight order, grouping, coverage, integrity, determinism |
| `tests/test_overview_ui.py` | Layout at 40 to 200 columns, colour as emphasis only, ASCII output, hostile text, `summary` and `inventory`, live lines |
| `tests/test_scan_experience.py` | Compact and verbose `scan`, dry run, `run-summary` audit event, partial, interrupted and failed runs |
| `tests/test_performance_equivalence.py` | Every speed-up against a verbatim copy of the code it replaced |
| `tests/overview_data.py` | Shared fictional workspace builder (`populate`) used by the overview tests |

The equivalence tests are the guard for performance work: a faster path is accepted only if it
returns the same value as the reference, or raises the same error, for fixed cases and for
thousands of generated inputs. Add the old behaviour to that file before replacing it.

The exhaustiveness review added `tests/test_exhaustive_scan.py` (blocks, coverage, timeouts,
interruption, silent target, version detection, tentative follow-ups, load limits, rate limiting,
per-target lock, default wordlist and the new presentation rules), 584 tests in total. Earlier tests that relied on the
old default now name `--profile tcp-basic` (`tests/test_integrated.invoke` adds it, together with
`--no-service-detection`); three expectations changed with the behaviour: 32 instead of 8 outstanding
probes, 32 instead of 8 follow-ups per kind, and a TLS handshake after HTTPS answers on an unusual
port. `tests/conftest.py` keeps tests independent of wordlists installed on the machine, of the
user's lock directory and of the health-check pause.

The advanced reconnaissance engine added `tests/test_engine.py` (reduced probe file and
preflight, sensitive services, UDP states and privileges, protocol parsers, ledger, budget, resume,
history, page analysis and the Windows view). `tests/conftest.py` supplies a fictional
`nmap-service-probes`, so no test depends on an installed Nmap. Three expectations of earlier tests
changed with the behaviour: the NetBIOS query joins SMB follow-ups, four new kinds are listed as
not applicable, and the UDP hint now names `zeroscope udp`.

The lab has these parts: `scripts/lab/services.py` (fictional services and the expected
inventories), `scripts/lab/real-services.sh` and `scripts/lab/real-services-extra.sh` (the
distribution's daemons; disposable system only) and `scripts/lab/measure.py`, which prints an
expected-versus-recorded matrix per port and web path with identification, coverage, load and
evidence figures. `scripts/lab/syn_meter.py` counts connection attempts packet by packet. Fictional
lab ports stay below Linux's ephemeral range so that a client connection cannot occupy one.

`overview.correlate` is the only place that decides what a port is: a new view reads it instead of
interpreting port records itself.

`python scripts/benchmark.py [--scale 0.1]` prints the time of the local data paths on synthetic
fictional data (wordlist, parsing, SQLite imports, analysis, views, report and audit export). Run
it before and after touching those paths and keep the comparison in the pull request. It sends
no traffic.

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
Reporting is incomplete: do not treat its output as a complete audit package. OSCP+ compliance
and specific approval of ZeroScope remain unconfirmed.
