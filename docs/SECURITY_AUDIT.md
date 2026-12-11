# Security, quality and OSCP+ compliance audit (phase 8)

> Conservative hardening: NFS export enumeration and SNMP queries are disabled; Nmap UDP runs
> with reviewed payloads and only Nmap elevated (this audit predates that change). The
> [UDP clarification](OSCP_COMPLIANCE.md#udp-clarification) records the project's
> restrictions and the user's account of the OffSec reply. Other network operations remain
> available and an isolated local-only variant has yet to be verified. Do not use ZeroScope during the exam. Audit integrity does not prove that all
> original outputs were captured. Historical findings below describe earlier states.

Date: 2026-12-06. Baseline: commit `1f01117`, 326 tests passing on Kali (Python 3.14.10), loopback
lab passing (DIRB list of 4,613 entries, 45 audit records, 131 hashed files). This document is the
record of that audit: method, limits, findings, fixes, pending items and the per-operation
compliance matrix. Section 7 is the phase 9 addendum (one more finding, F-13).

**ZeroScope is not certified, approved or endorsed by OffSec, and this audit does not establish
that it is.** Nothing here replaces reading the current official exam rules.

## 1. Scope, method and limits

Reviewed: `src/zeroscope/` (all packages), `tests/`, `scripts/`, `pyproject.toml`,
`.github/workflows/ci.yml`, the documentation, packaging and declared dependencies.

Method: reading of every execution, parsing, storage and reporting module; hostile-input
reproductions against the real code (not only test doubles); real child processes for the runner
tests; a loopback HTTP server with a real `curl`; wheel build, clean-venv install and `pipx`
install; full `pytest`, `ruff check`, `ruff format --check`.

What was **not** verified, and why (stated so nothing is overstated):

| Not verified | Reason |
| --- | --- |
| Text of the official OffSec OSCP exam guide | The page answered HTTP 403 to automated retrieval. The matrix relies on the user-reported OffSec reply of 3 December 2026, the existing documentation and secondary search excerpts (Nmap and its scripting engine allowed; automated exploitation tools and mass vulnerability scanners prohibited). Re-read the current guide yourself. |
| Real `nmap`, `gobuster`, `dig`, `ldapsearch`, `openssl` runs after this audit's changes | Not installed in the audit environment (Windows 11, Python 3.13.7). They were exercised on Kali before this audit (baseline above); they must be re-run on Kali after it. |
| Real DNS, LDAP and SMB2 services | The lab test has no such services; those operations are verified by simulation only, in this audit and before it. |
| The three POSIX-only tests (file modes) | Skipped on Windows. They run on Kali/Linux/macOS CI. |
| Dependency vulnerabilities (`pip-audit`) | Needs Internet access and an extra tool. Not run; no dependency was introduced for it. See P-05. |
| Python 3.14 behavior of the new code | Local interpreter is 3.13.7. CI now includes 3.14 and the Kali run must confirm it. |

## 2. Summary of findings

| ID | Severity | Area | Title | Status |
| --- | --- | --- | --- | --- |
| F-01 | High | Audit | Tool output containing Unicode line separators made the audit log unreadable and blocked every later command | Fixed |
| F-02 | High | Audit | One damaged or truncated audit line made the whole log unreadable; the next record was glued to it | Fixed |
| F-03 | High | Execution | Child output captured without limit (memory, evidence and archive growth) | Fixed |
| F-04 | Medium | Audit | Concurrent appends could interleave or lose records; no flush to disk | Fixed |
| F-05 | Medium | Execution | Tool binary taken from `PATH` unchecked and not recorded | Fixed |
| F-06 | Medium | Execution | Nmap inherited the full environment | Fixed |
| F-07 | Medium | Files | Workspace, audit and evidence created with default permissions | Fixed |
| F-08 | Medium | Files | Archive and evidence export wrote through symlinks, over files, and left partial files | Fixed |
| F-09 | Medium | Untrusted data | Invisible and bidirectional control characters passed through Markdown and terminal output | Fixed |
| F-10 | Medium | Secrets | Redaction missed compound secret names | Fixed |
| F-11 | Medium | Parsing | Gobuster importer split records on Unicode separators from target-controlled text | Fixed |
| F-12 | Low | CI | Python 3.14 (the Kali interpreter) was not in the CI matrix | Fixed |
| F-13 | Medium | Reporting | Secret redaction took quadratic time on long runs of name characters (phase 9, section 7) | Fixed |
| P-01 … P-12 | Low / Info | various | See section 5 | Documented, not fixed |

No Critical finding was identified. No finding required blocking `@`, `.svn`, `.git`,
`.well-known`, Unicode or hidden names, and none of those was blocked.

## 3. Findings and fixes

Each fix is covered by tests in [tests/test_security_audit.py](../tests/test_security_audit.py)
unless stated otherwise. The original 326 tests were kept; 39 were added (365 pass, 3 POSIX-only
skipped on Windows).

### F-01 — High — Unicode line separators broke the audit log

- **Location:** `reporting/audit.py` `read_events` (it used `str.splitlines()`).
- **Description:** `splitlines()` also splits on U+2028, U+2029, U+0085, `\x0b`, `\x0c`, `\x1c`…
  `\x1e`. JSON written with `ensure_ascii=False` keeps those characters raw, so a record whose
  tool output (stdout/stderr, target-controlled) contained one was cut into invalid fragments.
- **Impact:** `read_events` raised. `audit`, `audit export` and the start of every later command
  in that workspace failed ("cannot initialize audit; command was not started"). A hostile
  service could therefore disable the tool for a workspace by returning one character.
- **Reproduction:** record an event whose `stdout` contains ` `, then call `read_events`.
  Reproduced before the fix (JSON decode error), also through the package export.
- **Fix:** the file is split on bytes at `\n` only; undecodable or non-object lines become an
  explicit `malformed-audit-line` event instead of an exception.
- **Tests:** `test_unicode_line_separators_in_tool_output_do_not_break_the_audit` (six separators,
  also through `export_package`).

### F-02 — High — A damaged audit line destroyed the log

- **Location:** `reporting/audit.py` `read_events`, `record_event`.
- **Description:** a crash, full disk or power loss can leave a final line without its newline.
  The old reader failed on it, and the next append was written on the same line.
- **Impact:** loss of the whole audit trail from one bad write, and silent corruption of the
  next record.
- **Reproduction:** truncate `events.jsonl` in the middle of a record and run `zeroscope audit`.
- **Fix:** damaged lines are reported (line number, byte count, SHA-256 of the raw bytes) and
  never dropped silently; an append that finds a missing terminator starts on a new line.
  The `audit` command shows them as `malformed-audit-line`.
- **Tests:** `test_truncated_audit_line_is_reported_and_later_records_stay_readable`,
  `test_invalid_utf8_and_non_object_lines_are_reported_not_fatal`.

### F-03 — High — Unbounded capture of child output

- **Location:** `execution/process.py`, `execution/nmap.py` (communicate without a limit).
- **Description:** stdout/stderr were read entirely into memory and then stored as evidence,
  hashed, and put in the audit event and the private ZIP. curl's `--max-filesize` does not stop a
  chunked response of unknown length.
- **Impact:** a hostile or buggy service can exhaust memory and disk. In a local test, an endless
  chunked body produced 150 MB of evidence and a 314 MB private archive from three requests.
- **Reproduction:** a loopback server that sends an endless chunked body, queried with
  `zeroscope web … --get` before the fix.
- **Fix:** the new `execution/runtime.py` wraps every child in `Bounded`: reader threads cap
  each stream, the child is stopped when the cap is reached, the result is marked `failed`
  ("<tool> output exceeded N bytes; the process was stopped and the truncated output was
  retained.") and the truncated bytes are kept as evidence. Limits: Nmap and default 50 MiB;
  curl 2 MiB body limit + 256 KiB (2,359,296 bytes); dig and ldapsearch 8 MiB. After the fix the
  same hostile test ended in about 2 s with 6.8 MB of evidence and a 14 MB archive.
- **Tests:** `test_runaway_stdout_is_cut_at_the_limit_and_the_child_is_stopped`,
  `test_runaway_stderr_is_cut_too`, `test_output_below_the_limit_is_kept_exactly`,
  `test_curl_and_protocol_tools_get_small_output_limits`,
  `test_per_call_output_limit_applies_to_real_children` (real child processes).
- **Residual:** a very large wordlist run can still legitimately produce large Gobuster output
  within the 50 MiB cap; that is a configured, audited operation.

### F-04 — Medium — Concurrent or interrupted audit writes

- **Location:** `reporting/audit.py` `record_event`/`_append`, `execution/lock.py`.
- **Description:** appends were not serialized across threads and processes (on Windows,
  `O_APPEND` is not atomic) and were not flushed to disk.
- **Impact:** interleaved or lost records under concurrent commands; the last records could be
  lost on a crash.
- **Fix:** one in-process lock plus a cross-process file lock (`core/filelock.py`: `flock` or
  `msvcrt.locking`), a single serialized `write` loop and `os.fsync` per record. The network
  execution lock now uses the same helper.
- **Tests:** `test_concurrent_writers_never_interleave_records` (6 threads × 10 records of
  200 KB), `test_each_record_is_forced_to_disk`.
- **Completion guarantee unchanged and re-verified:** the start event is written before any tool
  or socket query runs; if the completion event cannot be written the command reports it and
  exits with code 3 instead of success.

### F-05 — Medium — Tool binary not vetted or recorded

- **Location:** `execution/nmap.py`, `execution/process.py` (`shutil.which`), new
  `execution/runtime.py` `vet`/`locate`/`identify`.
- **Description:** the first match in `PATH` was executed, including relative entries (`.`,
  empty), and the audit recorded the tool name and version text but not which file ran.
- **Impact:** a planted executable in the current directory or a world-writable location could
  substitute a tool; the audit could not show which binary produced the output.
- **Fix:** the path must be absolute; on Windows it must be an `.exe`; on POSIX a world-writable
  file is refused; the start event records `binary_realpath` and `binary_sha256`.
- **Tests:** `test_relative_or_missing_binaries_are_refused`,
  `test_world_writable_binary_is_refused` (POSIX), `test_relative_path_entry_cannot_substitute_a_tool`,
  `test_audit_start_names_the_exact_binary`, `test_scan_events_name_the_exact_binaries`.
- **Not claimed:** the check and the execution are not atomic (P-08).

### F-06 — Medium — Environment hygiene

- **Location:** `execution/nmap.py` (the other runners already removed proxy and `LDAP*`
  variables, but not the loader and tool-configuration ones).
- **Description:** Nmap inherited the whole environment, including `NMAPDIR` (data directory),
  `LD_PRELOAD`/`LD_AUDIT`/`DYLD_INSERT_LIBRARIES`, `CURL_HOME`, `HOSTALIASES` and proxy variables.
- **Impact:** configuration outside the audited argument vector could change what a tool loads or
  where it connects.
- **Fix:** `runtime.clean_environment()` removes proxy, loader-injection and tool-configuration
  variables and `LDAP*`; ldapsearch additionally gets `LDAPNOINIT=1`. All five tool runners use it.
- **Tests:** `test_environment_cannot_reconfigure_tools`, `test_nmap_runs_with_the_cleaned_environment`,
  `test_child_never_runs_through_a_shell_or_reads_stdin` (arguments stay data).

### F-07 — Medium — Default permissions on sensitive directories

- **Location:** `core/workspace.py`, `storage/database.py`, `reporting/audit.py`.
- **Description:** the workspace, `.zeroscope`, `evidence/`, `results/`, `reports/` and the audit
  directory were created with the umask. They hold unredacted tool output, certificates and
  possibly secrets.
- **Impact:** readable by other local users on a shared host.
- **Current fix:** new directories and files are created with at most `0o700` and `0o600` on
  POSIX. Older permissions are inspected and reported, never silently tightened. Windows ACLs
  are not inspected or changed by ZeroScope and have not been independently verified here.
- **Tests:** `test_workspace_directories_are_private_and_old_modes_are_unchanged` (updated for
  inspection without automatic changes), `tests/test_privacy.py`, and
  `test_audit_archive_and_restored_evidence_are_owner_only` (POSIX only; skipped on Windows).

### F-08 — Medium — Unsafe archive and evidence output

- **Location:** `reporting/package.py` `export_package`, `cli/main.py` `evidence` command.
- **Description:** the output was opened with the default mode and followed symbolic links; an
  error mid-write left a truncated ZIP that looked like an audit package.
- **Impact:** overwriting an unintended file through a link; a partial archive mistaken for a
  complete one.
- **Fix:** created with `O_EXCL` and mode `0o600`, never over an existing file or symlink, and
  removed if writing fails.
- **Tests:** `test_audit_archive_never_overwrites_and_leaves_no_partial_file`.
- **Checked and already safe:** archive member names are generated by ZeroScope (digests and
  integers), so ZIP Slip does not apply to export; evidence restoration refuses to overwrite.

### F-09 — Medium — Control characters in reports and terminal

- **Location:** `reporting/reports.py` `md()`, `ui/terminal.py` `safe()`.
- **Description:** bidirectional overrides, zero-width and format characters, and line/paragraph
  separators in server-controlled values reached Markdown unchanged and could reorder or hide
  text in a report or Obsidian note. The terminal sanitizer already neutralized ANSI and control
  characters but not U+2028/U+2029.
- **Fix:** categories `Cc`, `Cf`, `Cs`, `Zl`, `Zp` become a space in Markdown; the terminal shows
  separators visibly.
- **Tests:** `test_markdown_neutralizes_bidi_and_separator_characters`,
  `test_terminal_text_shows_separators_visibly`.
- **Unchanged and deliberate:** the original bytes in evidence are never altered; neutralization
  applies only to presentation.

### F-10 — Medium — Redaction misses

- **Location:** `reporting/reports.py` `redact`.
- **Description:** only exact names such as `password=` were matched; `db_password`, `access_token`,
  `X-Api-Key`, `client_secret`, `PHPSESSID` and similar shapes were not.
- **Fix:** the pattern accepts a secret keyword inside a longer name (`[a-z0-9_-]*keyword[a-z0-9_-]*`).
- **Tests:** `test_common_secret_shapes_are_redacted`, `test_redaction_does_not_touch_plain_text`.
- **Limit (unchanged, documented):** redaction is best-effort pattern matching. The redacted
  package states it may miss secrets and is not a complete record. The private package and the
  original evidence stay intact and unredacted by design.

### F-11 — Medium — Gobuster importer record splitting

- **Location:** `parsers/gobuster.py`.
- **Description:** output was split with `splitlines()`. A redirect target or path containing
  U+2028 could split one line into two, including a forged `/path (Status: 200)` fragment.
- **Impact:** altered or invented findings from target-controlled text; import failure.
- **Fix:** split on `\n` only (comment in the code explains why).
- **Test:** `test_gobuster_redirect_with_line_separator_does_not_fail_the_import`.

### F-12 — Low — CI matrix

`.github/workflows/ci.yml` tested 3.11 and 3.13 only; Kali runs 3.14. Added `"3.14"`.
Not verifiable locally; first CI run will tell.

## 4. Areas reviewed with no finding

| Area | Result |
| --- | --- |
| Shell and injection | No `shell=True`, no `os.system`, no string-built commands. Arguments are fixed vectors from a closed catalogue; `--` precedes the curl URL; stdin is closed. Test with hostile argument text confirms it stays data. |
| Target and origin scope | One literal IP (no hostname, range, zone, multicast, unspecified, broadcast). Web: origin (scheme, host, port) proven on every built URL, again on the stored copy; no redirects followed; `@`, `.svn`, `.git`, `.well-known`, Unicode and hidden names are requested normally. Dot-only segments are rejected as traversal syntax, not names. |
| Wordlists | Read-only, streamed, SHA-256 of the file and of the normalized copy; content never reaches a command line; unusable entries listed and skipped. |
| XML | Nmap XML through `defusedxml`; entities and external references forbidden. |
| SQLite | Parameterized statements; transactions per import; evidence restoration verifies hashes and refuses to overwrite. |
| ZIP | Names generated internally; deterministic timestamps; `SHA256SUMS`; `scripts/lab/verify_audit.py` re-checks records and hashes. |
| Lab scripts | Services bind only to `127.0.0.1`; certificate temporary; no `eval`, remote download or `sudo`. |
| Supply chain | Four runtime dependencies with upper bounds; `pip check` clean; no network call at import or runtime (the application uses no external service or API). |

## 5. Pending, Low and Informational items

These were documented, not fixed, either because they are by design, need a decision, or would be
disproportionate for a personal tool. None blocks the fixes above.

| ID | Level | Item | Recommendation |
| --- | --- | --- | --- |
| P-01 | Info | TLS and HTTPS queries do **not** verify certificate trust (`CERT_NONE`, no SNI, curl `--insecure`, Gobuster `--no-tls-validation`). By design: targets are literal IPs and the goal is to read what the server presents. The result says nothing about certificate validity or identity. | Keep documented; never present TLS results as validated. |
| P-02 | Low | The audit log is not tamper-evident (no hash chain or signature). SHA-256 values detect accidental change and mismatches between evidence and recorded hashes, not a user who edits both. | Out of scope for a single-user tool; optionally keep the private ZIP out of the working directory after the exam. |
| P-03 | Info | Source fingerprints identify captured `.py` files and `pyproject.toml`, not loaded bytecode (deliberately no bytecode verification). | Use a stable release; do not edit sources during use. |
| P-04 | Info | Redaction is best-effort (F-10). | Review the redacted package manually before sharing. |
| P-05 | Low | No dependency vulnerability scan was run (`pip-audit` or similar needs Internet and a new tool). Installed versions at audit time: defusedxml 0.7.1, pydantic 2.14.4, pydantic_core 2.50.5, rich 14.3.4, typer 0.29.3, markdown-it-py 4.3.0, Pygments 2.21.0, shellingham 1.5.4; `pip check` clean. | Decide whether to run `pip-audit` yourself on a connected machine. |
| P-06 | Low | CI actions are pinned to major tags (`actions/checkout@v4`, `actions/setup-python@v5`), not commit SHAs; no automated dependency updates; no `LICENSE` file in the repository. | Pin SHAs and add a license if the repository will be shared or public. |
| P-07 | Low | Three permission tests need POSIX; the whole POSIX branch of `harden()`/`vet()` was exercised by tests only on CI/Kali, not on the audit machine. | Run `pytest` on Kali and confirm the three tests pass (not skipped). |
| P-08 | Low | Time-of-check/time-of-use between binary vetting and `Popen`, and no vetting of parent directories. An attacker able to swap a binary already controls the user account. | Accepted risk; install tools from the distribution. |
| P-09 | Low | `doctor` and `nmap.executable()` still display `shutil.which` output; only execution uses the vetted path. | Cosmetic; no security effect. |
| P-10 | Info | Windows: no ACL hardening (POSIX modes have no equivalent). | Use the user profile or an encrypted volume for workspaces. |
| P-11 | Low | Evidence of an interrupted write-heavy command is kept partial by design; there is no automatic resume. | Re-run the command; earlier evidence remains. |
| P-12 | Info | Official OffSec guide not read verbatim in this audit (HTTP 403). | See section 1. |

## 6. Compliance matrix

Columns: **Impl.** = implemented in the code; **Real** = exercised against a real tool or socket;
**Sim.** = tested with test doubles or simulators only; **Pending** = real run still to do;
**Admissibility** = whether the exam rules permit it is *not confirmed by OffSec* for any row.
"Real" evidence is named: *Kali baseline* = the user's loopback lab run before this audit
(not re-run after it); *this audit* = run in the Windows audit environment.

| Operation | Tool | Executed arguments (target `T`, port `P`) | Applicable restriction | Impl. | Real | Sim. | Pending |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Nmap `tcp-basic` | `nmap` | `[-6] -n -Pn --disable-arp-ping -sT --max-parallelism 8 -p 21,22,25,53,80,110,139,143,443,445,3306,3389,5432,5900,8080,8443 -oX - T`; 300 s | Nmap allowed; no `-sV`, no NSE, no UDP, no OS detection; one authorized IP | yes | Kali baseline | yes | re-run on Kali |
| Nmap `tcp-common` | `nmap` | same, with `--top-ports 1000`; 1,800 s | same | yes | — | yes | real run on Kali |
| Nmap `tcp-full` | `nmap` | same, with `-p 1-65535`; 7,200 s | same; long, noisy scan | yes | — | yes | real run on Kali |
| Tool version queries | `nmap --version`, `curl --version`, `gobuster --version` (or `version`), `dig -v`, `ldapsearch -VV` | as shown; 10 s | local only, no traffic | yes | Kali baseline (nmap, curl, gobuster); curl 7.75.0 this audit | yes | dig, ldapsearch real |
| HTTP headers | `curl` | `-q --silent --show-error --head --globoff --noproxy * --proto =http,https [--insecure] --connect-timeout 5 --max-time 20 -- URL` | one `HEAD`; no redirects; no proxy; output cap 2,359,296 bytes | yes | Kali baseline; this audit (loopback) | yes | — |
| HTTP root / robots | `curl` | as above with `--include --max-filesize 2097152` instead of `--head`; `robots` requests `/robots.txt` on the origin root | one `GET` each; no redirects | yes | Kali baseline; this audit (loopback, plus hostile server) | yes | — |
| HTTP methods | `curl` | as above with `--include --request OPTIONS --max-filesize 2097152` | one `OPTIONS`; may change state on a faulty server | yes | Kali baseline (`scan` web follow-up sends it); this audit (loopback, curl 7.75.0) | yes | re-run on Kali |
| Directory enumeration | `gobuster dir` | `--url BASE --wordlist COPY --threads N --timeout 10s --no-progress --no-color --method HEAD\|GET [--extensions …] [--status-codes-blacklist …] [--exclude-length …] [--delay Nms] [--no-tls-validation]` | enumeration of the wordlist on the authorized origin only; no redirects; threads 1–100; request cap default 1,000,000; **not** traversal exploitation; request volume is the operator's responsibility | yes | Kali baseline (4,613-entry DIRB run, HEAD and GET) | yes | re-run on Kali |
| TLS handshake | Python `ssl` | one `socket` connection to `T:P`, `CERT_NONE`, hostname checking and SNI off, 10 s; stores the DER certificate | one handshake; certificate trust **not** verified | yes | Kali baseline (loopback HTTPS) | yes | — |
| Greeting read | Python `socket` | connect `T:P`, send nothing, read up to 4,096 bytes, 10 s | passive read | yes | Kali baseline | yes | — |
| SMB2 negotiate | Python `socket` | connect `T:P`, send one `NEGOTIATE` (dialect offer, 10 s), read ≤ 64 KiB | no session, authentication or share access | yes | — | yes | real SMB host in a lab |
| DNS | `dig` | `-r @T -p P +norecurse +nosearch +tcp +time=5 +tries=1 -x T` or `ZONE SOA`/`ZONE NS`; 20 s | no recursion, no transfer (`AXFR`/`IXFR` never built); only the authorized server is asked | yes | — | yes | real DNS server in a lab |
| LDAP rootDSE | `ldapsearch` | `-x -LLL -H ldap://T:P -s base -b "" -o nettimeout=5 -l 10 (objectClass=*) namingContexts defaultNamingContext dnsHostName supportedLDAPVersion supportedSASLMechanisms vendorName vendorVersion`; `LDAPNOINIT=1`; 20 s | anonymous bind; no entries read; no credentials; omit with `--skip ldap` | yes | — | yes | real LDAP server in a lab; review of anonymous bind |
| Import of external files | none | local parsing of Nmap XML, curl, Gobuster, certificates | offline | yes | yes | yes | — |

Disabled and not implemented (unchanged, not enabled by this audit): Nmap `-sV` and NSE, UDP,
SNMP, SMB shares/users/sessions, FTP or any login, DNS zone transfer, NFS, RPC, credential
attacks, exploitation, vulnerability detection, CVE lookup, payload generation. They are disabled
for lack of review, not because they are known to be forbidden.

### Compliance assessment

- **Matches the stated rules as understood:** all operations are reconnaissance or enumeration of
  one authorized address with a closed set of arguments; nothing exploits, brute-forces
  credentials, generates payloads, uses AI or scans a network range; every command, output and
  hash is recorded.
- **Not confirmed (OffSec has not approved ZeroScope):** whether OffSec accepts this specific
  tool as a custom script; whether the anonymous LDAP rootDSE read, the SMB2 `NEGOTIATE`, `HTTP
  OPTIONS`, Gobuster volumes or TLS handshakes fall inside what the current guide permits; and
  the independently unverified user-reported clarification about prior AI-assisted development
  described in the current OSCP+ document.
- **Student obligations that the tool cannot discharge:** knowing every function and external
  tool it uses, documenting the full code, commands and outputs in the exam report in the
  required format, and not changing the software during the exam.

## 7. Phase 9 addendum (2026-12-06)

Phase 9 (output redesign, enumeration review and performance) reviewed the code it added and the
paths it optimized. Baseline: commit `346952a`, 368 tests passing on Kali.

### F-13 — Medium — Quadratic time in secret redaction

- **Location:** `reporting/reports.py` `redact`, used by the Markdown report, the Obsidian export
  and the redacted audit archive.
- **Description:** the pattern for `name=value` secrets began with a repeated name-character class
  followed by a keyword, so a long run of name characters made the engine retry from every
  position. While writing the equivalence tests, a 100,000-character run of letters did not
  finish in over ten minutes.
- **Impact:** availability of the local export. Text such as headers, banners or page bodies comes
  from the target, so a hostile service could make `report export` or `audit export` stall on the
  assessor's machine. No data was exposed and no integrity property changed.
- **Fix:** a trigger-word check skips text that cannot contain a secret name; named values are
  found with a single left-to-right scan whose cost grows with the length of the text. The other
  patterns are precompiled.
- **Tests:** `tests/test_performance_equivalence.py` compares the new `redact` and `md` with
  copies of the previous functions on fixed cases and about 9,000 generated strings, and
  `test_redaction_time_grows_with_the_length_of_the_text_not_with_its_square` guards the cost.
- **Measured effect:** report 24.8 s to 2.9 s, private audit export 63.0 s to 6.4 s on the
  benchmark data (see the [roadmap](ROADMAP.md)).

### Other review results

| Area | Result |
| --- | --- |
| Terminal output of target text | All values pass one sanitizer (control, bidirectional and C1 characters become visible escapes); tests build a hostile string and check that no control code reaches the terminal at 50 and 120 columns, with and without colour |
| TLS certificate reader | Bounded by size, nesting depth and element count; raises instead of guessing; descriptive only (no chain, signature, date or name validation); names are never added to the scope |
| Banner and web facts | Pure text interpretation of bytes already stored; no request, no `robots.txt` fetch, no redirect following |
| `summary`, `inventory` | Read-only SQLite connections; no network; no tool |
| New audit event | `run-summary` carries step names and short details (300 characters); it travels through the same reader (F-01, F-02) and the same redaction as every other event |
| Console tee | `AuditedGroup` copies console output into the audit; the compact output is plain lines (no spinners or live widgets), so the copy stays readable |
| Performance changes | Fast paths keep the validator for anything unusual; scope, origin, limits, hashing and `fsync` untouched; equivalence tests |
| Integrity | A damaged import turns the evidence line red and names the import; covered by a test |

Verification record, phase 9 (Windows 11, Python 3.13.7):

| Check | Result |
| --- | --- |
| `pytest` | 541 passed, 3 skipped (POSIX-only); 544 tests, 368 of them from before the phase, none modified |
| `ruff check .`, `ruff format --check .` | passed |
| Wheel build, clean-venv install | success; `pip check` clean; the new packages are in the wheel and `tests/` is not |
| `pipx install` (isolated directories) | success; `--version`; `scan 127.0.0.1 --dry-run` created nothing |
| Loopback lab with real `curl` 7.75.0 and the TLS and greeting probes | `web`, `tls`, `banner`, `summary`, `inventory`, `report export`, private `audit export`; `verify_audit.py`: 18 records, 125 hashed files, archive verification OK |
| Network scope of the checks | `127.0.0.1` services started from `scripts/lab/services.py` only; no public system was contacted |

Not verified in phase 9: real `nmap`, `gobuster`, `dig` and `ldapsearch` runs (not available on
the Windows development machine), the three POSIX-only tests, Python 3.14, Kali terminal
rendering and `pip-audit`. They must be run on Kali (commands at the end of this document).

## 8. Exhaustiveness review addendum (2026-12-07)

The compliance matrix above describes the phase 8 operations. These changed afterwards:

| Operation | Tool | Executed arguments | Restriction considered | Verification |
| --- | --- | --- | --- | --- |
| Discovery block | `nmap` | `[-6] -n -Pn --disable-arp-ping -sT --max-parallelism 32 --max-rate 500 -p A-B -oX - T`; 7,200 s | TCP connect only; ceilings, no minimum rate | real, loopback (Kali container) |
| Service identification (superseded in section 10) | `nmap` | same prefix with `-sT -sV`, `-p` open ports; 3,600 s | open ports only; ports 102, 1883, 8883, 9100-9107 excluded; at most 200 | real, loopback; script review in [OSCP+ compliance](OSCP_COMPLIANCE.md#nmap-version-detection-review) |
| HTTP queries | `curl` | as before with `--connect-timeout 10 --max-time 30` | one request at a time; stop on 429 | real, loopback |
| Path enumeration | `gobuster` | as before with `--threads 5` | stopped on errors, 429 or 503 | real, loopback |
| Health check | Python socket | connect to up to three open ports; 5 s | nothing sent; audited | simulated; real, loopback |

Security properties reviewed for the new code: scope is still one validated literal IP and every
port list is generated by ZeroScope from validated integers; no free-form argument reaches a tool;
service names reported by `-sV` only choose among the closed follow-ups; XML is parsed with
defusedxml and rejected outside the requested ports; unknown script names are reported; the
per-target lock file name derives from the normalized address.

Observed on Kali: `/usr/bin/nmap` is a shell launcher that adds `--privileged` when the user is not
root, and `/usr/lib/nmap/nmap` has `cap_net_raw` and related capabilities. ZeroScope still requests
TCP connect scans only; the audit records ZeroScope's arguments, not the launcher's addition.

Residual risks: `-sV` runs scripts of the installed Nmap that ZeroScope cannot restrict, and the
warning about unreviewed names comes after they ran; version probes and path enumeration can
disturb fragile services; the stop thresholds are heuristics and do not guarantee that a target
stays healthy; lock files only coordinate ZeroScope processes of the same user and
`ZEROSCOPE_HOME`.

Verification record of this review (loopback only; no public system was contacted):

| Check | Result |
| --- | --- |
| `pytest`, Windows 11, Python 3.13.7 | 581 passed, 3 skipped (POSIX-only) |
| `pytest`, Kali container, Python 3.14.10 | 584 passed |
| `ruff check .`, `ruff format --check .` | passed |
| `scripts/lab/run-lab-test.sh` in the container (Nmap 7.991, Gobuster 3.8.2) | all steps OK; services on 2121, 2222, 3000, 8080, 8443 and 61234 found; slow, rate limiting and silent servers and Ctrl+C behaved as described |
| Services stopped during a full scan | two finished blocks kept, third marked unreliable, rest not attempted |
| Firewall dropping all other ports | ports reported filtered; blocks took 56 s and 1,007 s; interrupted during the third, finished blocks kept |

Not verified: network latency and packet loss (`netem` is not available in the kernel used), a
complete run against a filtered host, a VPN or any remote target, `dig` and `ldapsearch` against
real servers, and `pip-audit`.

## 9. Verification record (audit environment)

| Check | Result |
| --- | --- |
| `pytest` | 365 passed, 3 skipped (POSIX-only) |
| `ruff check .` | all checks passed |
| `ruff format --check .` | 62 files already formatted |
| Wheel build (`pip wheel . --no-deps`) | success; all modules present |
| Clean-venv install | `pip check` clean; `zeroscope --version` → `ZeroScope 0.1.0` |
| `pipx install` (isolated directories) | success on Python 3.13.7; `--version` and `web … --dry-run` (no workspace created) |
| Loopback lab with real `curl` 7.75.0 | 4 curl imports from `web … --get` |
| Hostile-server test (endless chunked body, Unicode separators in headers) | requests failed with "curl output exceeded 2359296 bytes" in about 2 s; `audit` stayed readable; private ZIP 14 MB; `verify_audit.py … curl`: 9 records, 60 hashed files, OK |

On Kali, after installing, run: `pipx install --force .`, `python -m pytest` (the three POSIX tests
must pass, not skip), `ruff check .`, `ruff format --check .`, and `bash scripts/lab/run-lab-test.sh`.

## 10. Advanced reconnaissance engine addendum (2026-12-07)

| Operation | Executed form | Restriction considered | Verification |
| --- | --- | --- | --- |
| Service identification | `nmap [-6] -n -Pn --disable-arp-ping -sT -sV --datadir D --max-parallelism 32 --max-rate 500 -p open -oX - T` | no NSE script available; probes limited to a fixed list; preflight without traffic | real (Kali container and Windows loopback) |
| UDP profile | same prefix with `-sU --datadir D`, 22 fixed ports, rate at most 100 | reviewed payloads; no `-sV`; no elevation | real (dnsmasq, rpcbind, Samba) |
| Mail/FTP upgrade, RDP, RPC, NetBIOS | Python socket, fixed bytes | before authentication; response size and time bounded; evidence kept | real (rpcbind, Samba); fictional (SMTP, RDP); POP3, IMAP, FTP unit only |
| LDAPS rootDSE | `ldapsearch -x -H ldaps://T:P -o TLS_REQCERT=never ...` | anonymous base read; trust not verified | real (OpenLDAP) |

Properties reviewed: the data directory is written only inside the workspace from the installed
probe file; port lists come from fixed constants or validated integers; parsers of network input
are length-bounded; page analysis uses the standard HTML parser on at most 256 KiB, executes
nothing and keeps no cookie value; host names found in pages or certificates are displayed and
never resolved, contacted or added to the scope.

Residual risks: the control over `-sV` depends on Nmap honouring `--datadir` (a later
[integrity review](OSCP_COMPLIANCE.md#nmap-integrity-and-reproducibility-review) completes that
directory and pins the Nmap builds); probes with reviewed names could change in a later Nmap; Nmap's rate ceiling is an average and was exceeded once for
about a second during a full run; `ldapsearch` and the TLS handshake accept any certificate.

Verification record of this review (local environments only; no public system was contacted):

| Check | Result |
| --- | --- |
| `pytest`, Windows 11, Python 3.13.7 | 613 passed, 3 skipped (POSIX-only) |
| `pytest`, Kali container, Python 3.14.10 | 616 passed |
| `ruff check .`, `ruff format --check .` | passed |
| Wheel build and clean install (Kali) | `pip check` clean; version and `scan --udp --dry-run` run |
| Controlled `-sV` on Windows loopback (Nmap 7.94) | SSH stand-in identified in 1.1 s |
| `scripts/lab/run-lab-test.sh` (Nmap 7.991, Gobuster 3.8.2) | all steps OK |
| Fictional inventory, main mode | 6/6 ports; none identified wrongly; 4/5 known web paths observed; 222 s; at most 6 connections open and 38 per second at the services |
| Fictional inventory, protocol mode | 6/6 ports; 3 identified and 3 rightly left unidentified; 245 s; at most 6 open and 39 per second |
| Real dnsmasq, slapd, Samba, rpcbind | 6/6 TCP services identified; UDP 53, 111, 137 open; 152 s; all stored imports verified |
| Connection attempts (packet capture) | one block: at most 501 in a second with ceiling 500, 101 with 100; full run: one second with 1,001, 550/s over the busiest 10 s |

Found by testing against real daemons and fixed: SMB was not queried when Nmap named Samba on port
445 `netbios-ssn` (present since the exhaustiveness review); the Windows view denied directory
metadata that a plain LDAP server had returned; UDP ports were mixed into TCP counts.

Not verified: Windows or Active Directory targets, a Kerberos KDC, SNMP agents, real databases,
real mail or RDP servers, POP3, IMAP and FTP upgrades against any server, latency, packet loss, a
VPN or any remote target, and `pip-audit`.

## 11. Enumeration depth, precision and load addendum (2026-12-08)

| Operation | Executed form | Restriction considered | Verification |
| --- | --- | --- | --- |
| Content files, scripts and redirect targets | `curl` `GET`, same origin only | no JavaScript executed, no form sent, no parameter changed | unit; fictional lab |
| Referenced pages (`--check-references`, off by default) | `curl` `GET`, bounded by `--max-references` | forms, actions and other origins left alone | unit; new lab step not yet run |
| NFS export list | one MOUNT `EXPORT` call | nothing mounted | real (NFS-Ganesha) |
| SNMP engine discovery | one SNMPv3 discovery datagram | no community, user or object read | real (Net-SNMP) |
| HAR, Burp, LDAP and DNS imports | local files only | no traffic; XML through defusedxml | unit |
| Script check before `-sV` | `nmap --script-help version` | exit 1 with "did not match a category" is the expected negative result | real (Nmap 7.991) |

Verification record (local environments only; no public system was contacted):

| Check | Result |
| --- | --- |
| `pytest`, Windows 11, Python 3.13.7 | 699 passed, 6 skipped, before the last correlation and coverage fixes; only the affected test files were run after them |
| `ruff check`, `ruff format --check` | passed |
| `scripts/lab/run-lab-test.sh`, pipx install, Kali container | all steps OK, before the two reference-checking steps were added |
| Fictional inventory, main mode | 6/6 ports; 6 identified rightly, none wrongly; 5/5 web paths; 223 s; 51/51 evidence verified |
| Real daemons (mail, FTP, RDP, SNMP, NFS, databases) | 14/14 ports; 14 rightly, none wrongly; 160 s; 28/28 evidence verified |
| Samba AD domain controller | 10/10 ports; 9 identified, 464 rightly left unidentified; 204 s; 21/21 evidence verified |
| Connection attempts, ceiling 500, complete scan | at most 505 in one second |
| Connection attempts, ceiling 500, 600 dropped ports | 1,070 in one second; with `--scan-delay 2ms` 501, 19 s instead of 18 s |
| Every port dropped, ceiling 500 | Nmap slows itself down: 1,000 ports in 202 s, at most 20 attempts in one second |

`--scan-delay` is not part of the plans: how it behaves with network latency has not been measured
(the container kernel has no `netem`).

Not verified: Microsoft Windows or Active Directory, WinRM against any server, `AUTH TLS` against an
FTP server, latency, packet loss, a VPN or any remote target, a wheel build of these changes, the
test suite on Linux, and `pip-audit`.


## Audit reconciliation and integrity (9 December 2026)

`zeroscope audit check -w WORKSPACE` checks the current local record and returns a nonzero exit
when discrepancies or unverifiable omissions are found. It reports malformed JSONL lines with
line numbers and byte hashes; SQLite integrity and foreign-key errors; missing import references;
import evidence and recorded import hash mismatches; missing or changed source snapshots; and
missing or changed generated files directly in the workspace evidence directory. Evidence
intentionally omitted by the retention policy is explicitly unverifiable. Other generated files,
including exports both inside and outside the workspace, are reported as unverified by default;
this does not mean they are missing or corrupt. Source and file hashes compare against values
stored locally, not an independent authority.

To inspect an exact recorded file, use `zeroscope audit check -w WORKSPACE --verify-file PATH`;
repeat `--verify-file` for additional files. The check reports each reference as internal evidence,
workspace-generated or external-generated and as verified, unverified, missing, hash-mismatch,
unsafe or unreadable. An unrecorded requested path is reported. A match is a snapshot of the file
at verification time; it does not prove authenticity or that an export is still present later.
Verification is not persisted as an audit event, and a later check without the option again reports
the reference as unverified. `audit reconcile` does not verify external files or record them as
lost and does not change original events.

Explicitly selecting a path authorizes checking only that exact recorded path; it does not authorize
reading arbitrary paths in the audit log. On supported POSIX systems the reader checks each path
component without following symbolic links, opens through directory descriptors with `O_NOFOLLOW`,
requires a regular file, and checks for changes while reading. On platforms without those primitives,
including Windows, it reports the reference as unverified rather than following an unsafe path.
These checks do not protect against a malicious operating system, hard links to other files, or a
file changed after verification. Concurrent mutation remains a limitation.

An import needs an explicit `import_id` or `import_ids` link; an inventory of all imports attached
to an unrelated command does not prove that the import was audited. A start without a terminal
record is `unfinished-operation`: it may be interrupted, still running, or its completion write may
have failed. Explicitly recorded completed, failed and interrupted outcomes retain their own
status. `audit reconcile` appends a separate `pending-reconciliation` observation for each
unlinked import and unfinished operation, without rewriting the original records or inventing a
result. The historical gap remains a discrepancy after this observation. Repeating reconciliation
is idempotent for each observed gap, including after a partial write failure. A later actual
completion or import link is respected. Reconciliation is serialized with other reconciliation
runs, but not with ordinary operations: use it on a quiescent workspace for a stable view. Even
then a missing finish cannot prove what happened. Audit inspection and reconciliation themselves
are not recorded as command executions; reconciliation observations are recorded explicitly.

The audit listing shows the check's status. Archives include `audit/integrity.json` with the status
and counts, including in the redacted variant. A clean result means only that these checks found
no discrepancies at that instant; it does not certify complete auditing. Export can still fail on
invalid evidence or snapshots, and a successful export is not proof of completeness. The check is
not a transaction spanning SQLite and JSONL, so concurrent writes can produce transient results.

The log and database are writable local files, not immutable or cryptographically authenticated.
Truncation causing malformed JSON, broken references and changes to bytes without corresponding
hash updates can be detected; deletion of whole valid records or the entire log/database, coordinated
changes to evidence and all local hashes, valid-looking forged events, reordered records, and
changes to both code and checks cannot reliably be detected. There is no trusted external anchor,
signature, secure clock or guarantee against a compromised host. Keep independent protected backups
and compare against externally retained checksums when stronger assurance is required. Recovery
cannot reconstruct missing commands, output, or the outcome of an interrupted execution.

## Local evidence privacy and permission inspection (9 December 2026)

New workspace directories and application-created directories use mode `0700`, and new evidence,
SQLite database files, audit records, lock files, source snapshots, restored evidence, reports and
private or redacted archives use mode `0600` on POSIX, subject to a more restrictive umask and
filesystem behaviour. Nmap's temporary XML output is reserved with mode `0600` before the child
starts. The sanitized workspace is created separately, with a private staging directory and an
empty private SQLite destination before `VACUUM INTO`. Exports do not overwrite existing archive or
evidence files; an existing report is updated only when it already contains the expected managed
markers. Private and redacted archives are separate outputs. A failed archive write removes the
partial output created by that attempt.

`zeroscope audit permissions -w WORKSPACE` reports group/other permission bits, symbolic links and
inspection errors recursively in the workspace, including SQLite `-journal`, `-wal` and `-shm`
files when present. It neither writes audit events nor changes old files or modes. New directories
are private; old directories are not silently chmodded. On POSIX, writes to an existing SQLite
database or existing SQLite sidecar with group/other bits set are refused; SQLite reads are also
refused for these files because a read may create a WAL shared-memory sidecar. Appends to an
insecure existing audit/lock file and updates to an insecure existing managed report. Review the
reported paths and repair permissions manually before retrying. This check is not a complete ACL,
ownership, remote-mount, backup or access-control audit.

Write paths reject symbolic links, including in parent components, and new files are created
exclusively; these measures do not make a hostile shared filesystem race-free. SQLite opens its own
path and sidecars after application checks, and Nmap opens its pre-created XML path, so a process
that can modify the containing directory can race those checks. Hard links, a compromised account,
privileged processes, a malicious OS, snapshots and backups remain outside this protection. Use
trusted private parent directories and operating-system access controls. This does not encrypt data
or make the audit trail immutable.

Each application SQLite write connection requests `temp_store=MEMORY`; the database is created
owner-only before SQLite opens it, and existing database, journal, WAL and shared-memory paths are
checked before writes. In the macOS ARM64 POSIX tests, rollback journal, WAL and shared-memory
files created during transactions were observed as `0600` under umask `000`. Behaviour can depend
on SQLite's VFS, platform and filesystem; `temp_store=MEMORY` is not a guarantee about every
possible SQLite or OS temporary file, and crashes can leave sidecars. Inspect them and the underlying
storage. Other tools and the OS can create caches outside the workspace.

Windows permissions are controlled by ACLs and inheritance; Python mode arguments are not proof
of a private ACL. ZeroScope does not set or verify Windows ACLs, and POSIX permission tests do not
validate them. `audit permissions` reports `unverified` on Windows. The link checks there do not
claim race-free reparse-point protection. Review the workspace and export ACLs with Windows tools
and test the intended filesystem before relying on them.

Original evidence, unredacted stdout/stderr, HTTP headers and bodies, cookies, authorization tokens,
file paths, usernames, hostnames, arguments, URLs, source snapshots and reports can contain sensitive
information. The private audit ZIP deliberately contains originals, source and raw output. The
redacted ZIP omits some material and uses best-effort redaction; it can still disclose secrets in
unrecognized formats or metadata. Inspect each export before sharing and keep private and redacted
outputs distinct. Automatic redaction must not be presented as complete documentation for an exam;
follow the current rules for acquisition, retention and submission of complete required evidence.

## Final corrections addendum (10 December 2026)

Rows of the operation tables above that mention scripts, source maps, `sitemap.xml`,
`security.txt`, the not-found probe or the SNMP discovery datagram describe earlier states. The
current behaviour, reviewed by reading the code and running only local synthetic tests (no scan,
no traffic to any system):

| Item | Current state |
| --- | --- |
| Scripts and source maps | never requested, with or without `--check-references`; listed as `skipped` with the referencing page |
| Redirect targets | `HEAD` only |
| `sitemap.xml`, `security.txt`, not-found probe | `GET` only with `--check-references` |
| Default bodies kept | `GET /`, `GET /robots.txt` (2 MiB each); none with `--metadata-only` |
| SNMP discovery datagram | refused in `probes.run` before any workspace, audit or socket; the sending code is kept and unreachable |
| Nmap UDP (at the time of this audit) | refused at the only place that starts Nmap; since replaced, see the UDP clarification |
| NetBIOS UDP 137 | unchanged |
| `--tee FILE` | new file only, owner-only, symbolic links refused, path and SHA-256 audited; derived copy outside retention, sanitizing and export |

Existing evidence, the audit format and the exports are unchanged. The audit remains append-only
JSONL without tamper evidence; `--tee` copies and files written by the user are outside it.
