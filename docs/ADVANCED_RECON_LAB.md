# Advanced reconnaissance lab: execution status and known inventory

## Kali run and later reevaluation reported by the user

On 9 December 2026 the user ran the synthetic lab in an isolated local Kali environment. The
original scan used repository commit `368a53f`; its existing evidence was reevaluated with commit
`dd8d8e0` without repeating the scan. The user reports the following results from the revised
evaluation:

| Measure | Reported result |
| --- | --- |
| TCP ports examined | 65,535 |
| Expected open ports found | 10/10 |
| Correct confirmed protocol identifications | 5 |
| Compatible tentative indications | 1 |
| Unknown due to insufficient evidence | 4 |
| Incorrect identifications | 0 |
| Correct versions | 5 of the applicable versions |
| Imports verified with SHA-256 | 27/27 |
| Audit records | 69 |
| Duration | 705.6 seconds |

The results, statistics, console output and workspace are retained privately on the user's Kali VM.
The listed artifacts
are `workspace/`, `scan-console.txt`, `load.json`, `results.json`, `results.md`, `results-v2.json`
and `results-v2.md`. They were not available for independent inspection on this Mac. Individual
load measurements and environment details cannot be reconstructed from the aggregate figures.
The test demonstrates behavior of those earlier commits under those lab conditions; it is **not**
a scan or performance validation of candidate commit `f2be382` or a claim of OffSec approval.

## Status on this machine

**No ZeroScope scan was run on this Mac in the original implementation session.** On 9 December 2026 this workspace was on macOS ARM64;
`nmap` was absent from PATH and no local executable was found under the checked installation
locations. Docker's daemon was also unavailable. ZeroScope's controlled service detection requires
an explicitly reviewed Nmap build, and the reviewed builds listed by the project are for Windows
and Kali, not this macOS host. Installing or downloading a replacement would require external
access and would not by itself provide the reviewed Kali build. The current sandbox denies loopback
sockets by default; a narrowly scoped elevated check did permit the fictional listeners and local
service tests. No other host was contacted by the lab.

The fictional services were tested directly once each on `127.0.0.1`, including an HTTPS handshake,
to check that the scenario works. These connections were **test fixtures, not a ZeroScope scan**.
The 10 listeners responded or closed as designed; the immediate-close service produced EOF in this
macOS check rather than a reset. They do not measure ZeroScope's recall, accuracy, run time, or
scan load. No real identification or false-positive result can be concluded from this preflight.

The direct preflight observed the intended HTTP response on 2525, SMTP greeting on 8443, SSH
greeting on 18222 and HTTP response after a TLS handshake on 18777. It also observed `220 Ready`
on 19001, the malformed response on 19002, no bytes on 19003, the delayed SSH greeting on 19004,
EOF on 19005 and the partial HTTP response on 19006. Each listener counted one accepted
connection and a peak of one active handler during this preflight; these are not scan-load figures.

| TCP | Ground truth and synthetic version | Difficult condition | Result in Mac preflight |
| --- | --- | --- | --- |
| 2525 | HTTP, AsterHTTP 9.3 | HTTP on SMTP-alternative port | Not run |
| 8443 | SMTP, QuillMail 4.2 | SMTP on HTTPS-alternative port | Not run |
| 18222 | SSH, LumenSSH 7.4 | Unusual port and product | Not run |
| 18777 | HTTPS, NovaTLS 3.2 | TLS on nonstandard port | Not run |
| 19001 | No unambiguous protocol | `220 Ready` fits multiple protocols | Not run |
| 19002 | No valid protocol response | Malformed HTTP-like response | Not run |
| 19003 | No identifiable protocol | Silent service | Not run |
| 19004 | SSH, Delayed 0.4 | Greeting delayed two seconds | Not run |
| 19005 | No identifiable protocol | Immediate close; reset where supported | Not run |
| 19006 | Partial HTTP, no reliable version | Truncated response | Not run |

**In this Mac preflight**, ports omitted, false positives, incorrect identifications, unrecognized
services, scan duration and scan load were not measured. The expected inventory alone is not
evidence that a scanner found or missed any service. The user's separate Kali run and its later
reevaluation are reported above.

## Run once in an isolated environment

Use a disposable Kali environment whose **network namespace contains only loopback** and no
unrelated listening services. A full TCP scan of a shared host's `127.0.0.1` could contact other
local applications even though it never reaches another address. Install the project and its
reviewed Nmap build beforehand; verify `nmap` is on PATH. The advanced lab also requires the
OpenSSL executable on PATH. This is an existing requirement of other lab scripts, but is newly
required by this scenario; it is not a requirement of ZeroScope generally and adds no Python
dependency. At startup the lab generates a new self-signed certificate and private key in a
temporary directory, loads them into the TLS context, and removes both files before opening the
listeners. On POSIX, the directory is created with mode at most `700` and both files at most `600`;
the generated files are checked again before loading.
On Windows, POSIX modes do not establish ACL privacy; review the temporary directory's effective
ACLs. An abrupt termination or filesystem failure can leave temporary files behind: inspect the
temporary directory, protect any leftovers and remove them when safe. Removing files is not a
guarantee of secure erasure from storage or backups. The certificate is fictional and must never
be used for real services. The former fixed test key is removed from the current
source tree but remains in the unchanged historical commits; do not make that history public if
the intent is to distribute no private key. The exact restrictions and tool admissibility remain
the candidate's responsibility.

### Validate temporary TLS generation without opening listeners

From the project root, with the development dependencies installed, on Kali:

```sh
command -v openssl
openssl version
PYTHONPATH="$PWD/src" .venv/bin/python -m pytest -q -rs tests/test_advanced_lab.py
```

On Windows PowerShell, with OpenSSL available as an executable on `PATH`:

```powershell
Get-Command openssl -CommandType Application -ErrorAction Stop
openssl version
$env:PYTHONPATH = (Resolve-Path .\src).Path
.\.venv\Scripts\python.exe -m pytest -q -rs tests/test_advanced_lab.py
```

Stop if OpenSSL is unavailable. Confirm that the real TLS-generation test did not skip: it creates
and loads two different certificates and checks cleanup, without opening a socket. The separate
POSIX-mode rejection test is expected to skip on Windows; that skip does not verify Windows ACLs.
These tests do not validate a TLS handshake or a complete advanced lab run. The temporary directory
and its parent must be protected using the platform's effective permissions.

### Run the isolated scenario

Create a fresh output directory and start the services. Wait for `READY`; if a port is busy the
program exits without stopping or replacing any process. In another terminal in the **same isolated
namespace**, make exactly one invocation with the complete TCP profile and a conservative budget:

```sh
python3 scripts/lab/advanced_services.py --stats /path/to/NEW-output/load.json
```

```sh
zeroscope scan 127.0.0.1 --profile tcp-full --load low --max-connections 4 --no-wordlist -w /path/to/NEW-output/workspace
```

After the scan finishes or fails, stop the lab process with Ctrl+C in its own terminal. It writes
`load.json` on graceful exit. Do not mix its load file with another run. Then use the Python in the
ZeroScope environment to read the workspace and generate new files:

```sh
python scripts/lab/advanced_evaluate.py /path/to/NEW-output/workspace \
  --stats /path/to/NEW-output/load.json --json /path/to/NEW-output/results.json \
  --markdown /path/to/NEW-output/results.md
```

Keep the ZeroScope workspace, the service load JSON, console output and both evaluation files
together. The evaluator reports the scan outcome, coverage, evidence state, per-port matrix,
protocol and version outcomes, and per-service connection/byte counts and peaks. A missing row is
only an unobserved port; do not conclude that it was missed if coverage is incomplete. An unknown
identity is not an incorrect identity. An unsupported protocol claim on a deliberately ambiguous
service is separated from a confirmed wrong protocol. A reported HTTP service on a TLS listener is
only a partial result until TLS is identified. Open ports outside the inventory may be unrelated
local processes and cannot automatically be called false positives.

The counters measure accepted connections and application bytes at the fictional listeners, peak
active handlers, and the busiest one-second interval. They do not count packets to closed ports,
TLS handshake bytes, kernel retransmissions, or work on other processes. Time and load are not
representative of a remote network. The evaluator relies on the workspace and load file supplied;
it cannot prove they are from the same run or that the environment was isolated. Compare the raw
evidence before filing any separate presentation or interpretation correction.

### Interpreting the evaluator

A compatible tentative indication, such as `http?` for the partial response on tcp/19006, is
reported separately from both confirmed identifications and cases with no indication. It remains
tentative and is not included in the correct-confirmed count. A tentative indication that does
not match the known service is inconclusive, not a confirmed false identification. A product and
version read from an SMTP greeting are server declarations, not independent confirmation by Nmap;
the recorded import remains the source.

The Markdown report lists accepted connections, peak active handlers, peak connections per second,
and application bytes received and sent for each service. Concurrency and connection rate are
different measurements; missing counters are shown as not recorded. The limitations of the
counters and of the source data described above still apply.
