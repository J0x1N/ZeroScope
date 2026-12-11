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
This is a regression check, not a proof about arbitrary native libraries or future code. CI is
configured to run these checks on Linux, Windows, and macOS; configuration alone does not establish
that a particular commit passed. See [laboratory release readiness](LAB_RELEASE_READINESS.md).

`tests/test_security_audit.py` (phase 8) covers the audit reader and writer under hostile input,
the output limits, binary vetting, environment cleaning, permissions, archive output, redaction
and sanitization. Its runner tests use the `real_processes` fixture from `tests/conftest.py`,
which restores the real `subprocess.Popen` so that actual child processes (the Python
interpreter acting as a noisy or slow tool) exercise the timeout, overflow and exit-code paths.
Fake tools in other tests must have absolute paths (`fake_binary`), because relative tool paths
are refused. POSIX-specific file-mode tests are skipped on Windows; run them on Kali or Linux.
CI is also configured for Python 3.14.

The suite simulates external tools and sockets. `tests/test_wordlist.py` covers the entry rules
with Kali-style (`dirb/common.txt` with `@` on line 28) and SecLists-style lists, traversal
variants, origin changes, large and streamed lists; `tests/test_web_enumeration.py` covers the
base-path groups, Gobuster 3.8.2 `HEAD`/`GET` output, 403 and wildcard responses and the absence
of interactive prompts. To check the real tools, run the loopback lab test
on Kali (see the [README](../README.md#lab-test)): `bash scripts/lab/run-lab-test.sh`.
The script has been updated to expect rejection of `--ports-only --resume`; its complete execution
after that edit has not been validated. It no longer tests successful resume in that step.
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

Historically, the advanced reconnaissance engine added `tests/test_engine.py` (reduced probe file and
preflight, sensitive services, UDP states and privileges, protocol parsers, ledger, budget, resume,
history, page analysis and the Windows view). `tests/conftest.py` supplies a fictional
`nmap-service-probes`, so no test depends on an installed Nmap. Three expectations of earlier tests
changed with the behaviour at the time. NFS export enumeration is now disabled. Nmap UDP scanning
is part of `scan`; `tests/test_udp_scan.py` covers its privileges (root, capabilities, sudo with
process doubles), credential lifetime, integrity checks before the run, captured evidence,
refusals, timeouts, cancellation and the final report. `tests/conftest.py` switches the UDP stage
off by default (`enumeration.UDP_BY_DEFAULT`) so other tests need no raw-socket privileges.
`scripts/lab/udp_loopback.sh` repeats the essential checks with real Nmap and real sudo against
fictional UDP services on 127.0.0.1 (`udp_services.py`, `udp_check.py`); run it on Kali and on
each platform you want to call validated.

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

## Release and offline installation

ZeroScope supports Python 3.11 and newer in its package metadata. Exact direct runtime and development
versions are in `pyproject.toml`; `uv.lock` records resolved transitive dependencies and their
artifact hashes, including platform markers. The separately generated `requirements/runtime.txt`,
`requirements/development.txt` and `requirements/build.txt` contain exact versions and hashes;
the build requirements are separate from both app and test dependencies. Do not edit the exports
by hand. `uv` is a build-time tool, not an installed ZeroScope dependency.

This procedure has been exercised on **macOS ARM64, CPython 3.14** only. **Kali/Linux and Windows,
other architectures and other Python versions remain unvalidated for this release process.**
Create and test a separate bundle on each target OS, architecture and CPython minor version. A
`py3-none-any` ZeroScope wheel does not make its native transitive dependency wheels portable.
Support declared by package metadata is not evidence that a specific combination has been tested.

### Prepare on a connected build machine

Install Python (including `venv`/`ensurepip`), Git and uv. Use a reviewed, clean checkout of the
intended commit, with the intended Python interpreter. The build downloads the pinned build backend
and binary runtime wheels, checking their locked SHA-256 hashes. It refuses to overwrite a bundle,
refuses a dirty checkout by default, sets `SOURCE_DATE_EPOCH` from the commit, and verifies that
source files did not change during the build. Dependency downloads require an available index;
the final installation does not. uv must be on PATH; `uv export --locked --offline` checks the
committed lock exports before building. If updating dependencies intentionally, review the new lock
and regenerate all three exports, then test on every intended platform:

```sh
uv lock
uv export --locked --no-header --no-emit-project --no-dev -o requirements/runtime.txt
uv export --locked --no-header --no-emit-project --extra dev -o requirements/development.txt
uv export --locked --no-header --only-group release -o requirements/build.txt
python scripts/release.py build dist/zeroscope-offline
```

The build prints the SHA-256 of `SHA256SUMS`. The bundle contains the application wheel, only the
runtime wheels selected for the build platform, a pinned runtime requirements export,
`release.json`, and a copy of the release script. The manifest covers every file in the bundle
except itself. The metadata records the ZeroScope version, Git commit, dirty state, source tree
fingerprint, Python version and tag, OS and architecture, build backend and wheel filenames (which
identify the chosen dependency versions). A dirty build requires `--allow-dirty` and is a
**candidate**, not a stable clean-commit release. It records both the commit and a source tree
fingerprint; it does not pretend the commit alone identifies the dirty source. Build from a clean
commit before calling the result stable. A new approved release needs a distinct version and its
own clean build, independently retained manifest and bundle; never silently replace an existing
bundle. Pinning inputs and `SOURCE_DATE_EPOCH` improve repeatability, but cross-machine bit-for-bit
reproducibility is not guaranteed: independently rebuild and compare to establish it.

### Independently verify and install

Retain the complete manifest or its SHA-256 **outside the bundle** through a trusted independent
channel, for example signed and stored separately on protected media. Verify that signature or
compare the digest with a separately trusted value before installation. If an attacker can replace
both bundle and manifest, their hashes alone cannot establish provenance or authenticity. Use a
trusted copy of `scripts/release.py` to perform the check; do not execute the copy in an untrusted
bundle before verifying it independently. Protect the bundle from modifications between verification
and installation; the check and pip installation are separate operations and do not prevent races.

Preinstall Python and **pipx 1.19.4** on the destination; this bundle does not bootstrap pipx,
Python, OS packages, or external tools. Python must have a functional `venv` with bundled pip.
The following uses the trusted digest obtained separately and a trusted script:

```sh
python /trusted/zeroscope/scripts/release.py verify /media/zeroscope-offline --expected-manifest-sha256 TRUSTED_SHA256
python /trusted/zeroscope/scripts/release.py install /media/zeroscope-offline --expected-manifest-sha256 TRUSTED_SHA256
zeroscope --help
zeroscope --version
zeroscope init /path/to/test-workspace
zeroscope audit check -w /path/to/test-workspace
```

The verifier refuses absent, changed, unexpected, duplicate or unsafe files and symlinks. `install`
repeats verification **before** invoking pipx, checks OS, architecture and Python implementation
and minor version, and uses pipx's pip backend, `--skip-maintenance`, `--fetch-python never`,
`PIP_NO_INDEX`, no cache and the verified local wheelhouse. No package index is contacted by this
installation. Paths are passed without invoking a shell. `verify` without a trusted digest is only
a consistency check. `--pipx /path/to/pipx` selects a non-PATH installation. Configure
`pipx ensurepath` separately if the executable is not on PATH. On Windows PowerShell, replace
`python` and paths with the installed Python and Windows paths, for example
`py -3.14 C:\trusted\zeroscope\scripts\release.py verify C:\offline\zeroscope --expected-manifest-sha256 TRUSTED_SHA256`;
this command has not yet been validated on Windows.

### Update and recover

Keep the previous independently verified bundle and its independently retained manifest digest.
Back up workspaces before updates, especially before commands that can migrate a database. Prepare
and verify the new bundle on each target platform first. Once ready, remove the old pipx app with
`pipx uninstall zeroscope`, then run the verified `install` command above for the new bundle and
repeat the local smoke checks. This creates a brief gap; it is not an atomic upgrade. If installation
or validation fails, uninstall any partial app and repeat the same verified installation using the
previous bundle and its original trusted digest. Restoring an older executable does not reverse a
workspace migration: restore the appropriate workspace backup if required. Do not use pipx's
network upgrade command for an offline rollback. The verifier and hashes do not defend against a
compromised OS, Python, pipx, build environment or signing key.
