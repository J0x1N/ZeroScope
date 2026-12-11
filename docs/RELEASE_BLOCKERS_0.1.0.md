# 0.1.0 release blockers

Assessment of the checkout based on `bc06bfb`, 11 December 2026. This is not a release approval.
The earlier audit is historical and does not establish that the current implementation is safe.

## Distribution and privilege

The CLI still registers active network commands in `src/zeroscope/cli/enumeration.py` and the
Python distribution includes their implementation, including `execution/privilege.py`. Nmap UDP
execution and sudo authorization and renewal are disabled in this checkout, but the code remains.
Removing
commands from help alone would not exclude the executable code from a wheel or source archive.
The privileged Nmap flow and sudo credential renewal have not been independently validated for
this release. Do not publish this checkout as the requested local-only distribution. Preserve the
experimental work separately when the distribution is isolated; verify both wheel and source
archive contents and test installation from those artifacts.

The executable check in `execution/runtime.py` rejects world-writable files but does not establish
that a file, its parent directories or group permissions are trusted. A failed `stat` is accepted,
and checking or hashing a path does not bind later execution to the same file. `sudo_problem`
checks ownership and mode but does not make path lookup and execution atomic. These checks do not
prove that privileged code or data cannot be substituted. Sudo timestamp renewal and cleanup also
depend on a background thread and external sudo behavior; cleanup does not guarantee that a
timestamp cannot be renewed concurrently or shared with another process. These are unresolved
risks, not verified fixes.

## Evidence and notes

`reporting/reports.py` checks the metadata of an existing managed note before replacing it. The
check and `os.replace` are separate operations: an editor or another process can change the file
between them, and those changes can be lost. Locks used by ZeroScope cannot force an external
editor to cooperate. This race is unresolved; back up vaults and avoid concurrent edits and
exports. Hashes of imported evidence do not prove authenticity or complete capture.

## Test isolation

`tests/conftest.py` replaces Nmap output collection
when a double does not produce a file. This protects test isolation but also means those tests do
not verify real Nmap output collection. The global fixture also
replaces installed Nmap data, disables network calls and child processes unless individual tests
override it. Distinguish those tests from real processes and platform tests. Removing a test
override does not by itself validate a privileged operation.

## Privacy and publication

Git history contains a personal author email and a historical fictional lab private key at
`scripts/lab/advanced-fixtures/key.txt`. Publishing the existing history exposes both even if
the current tree no longer contains that key. The historical key should not be distributed;
whether it was ever used outside the fictional lab has not been independently established. The
owner requested that history not be rewritten. Resolve this conflict before making any repository
or history public. This review does not certify that all secrets or private data have been found.
Do not attach historical `dist/` artifacts, workspaces, databases, logs or private evidence.

## Platform validation

On macOS with CPython 3.14.10, one full run of the current code returned 1,104 passed,
5 failed and 1 skipped. All five failures were in terminal colour tests, with `NO_COLOR=1` and
`TERM=dumb` in the environment. A separate run of `tests/test_overview_ui.py` with `NO_COLOR`
unset and `TERM=xterm-256color` passed all 38 tests. This targeted diagnosis does not replace
the failed full run or establish whether all environment-sensitive behavior is correct. The
skipped test requires real `dnsmasq` and `dig`. Most tests use the isolation fixtures described
above; some tests explicitly use real child processes. No full release-artifact test was run.

No new Kali or Windows execution is implied by results on macOS. Windows ACLs are not verified
automatically. Clean installation, artifact contents, real platform behavior and the final full
test battery must be verified for the actual release revision before publication.
