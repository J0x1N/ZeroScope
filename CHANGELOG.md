# Changelog

## 0.1.0 — pending publication

- `scan` includes Nmap UDP by default: `-sU --top-ports 1000` with reviewed payloads, then
  `-sU -sV` on the UDP ports that answered or stayed silent (reviewed probes, no NSE). `--no-udp`
  and the `tcp-basic` profile leave it out, `--udp-ports` widens it, `zeroscope udp` runs it
  alone. The UDP stage runs first; both phases are separate imports with their own evidence and
  hashes, and `open|filtered` is never reported as open.
- Privileges are the least that works and only for Nmap: root, verified file capabilities
  (`--privileged`), or `sudo -n -- nmap` for that process; ZeroScope never runs as root. sudo asks
  for the password once, before any traffic. The earlier keep-alive that held credentials through
  the whole scan is gone: they are renewed only while the first elevated Nmap runs and dropped
  when the last has started. Without privileges UDP is skipped with the reason and TCP goes on.
- Nmap's data selection is restricted before the run, not inferred from its output: the private
  data directory must hold every file Nmap can request, `NMAPDIR` is removed, and an unprivileged
  run is refused if `~/.nmap` holds a data table that directory does not replace. An unreviewed
  build never runs UDP, and no password is asked for it. `-v`'s report is still checked after.
- UDP has its own time limits (3,600 s for the scan, 1,800 s for identification) and Nmap gets
  `--host-timeout` 60 s earlier, so an Nmap that cannot be signalled ends by itself; a host that
  timed out is never imported. A stopped elevated Nmap gets SIGTERM before SIGKILL, and a
  possibly orphaned root process is reported. `scripts/lab/udp_loopback.sh` validates this with
  real Nmap on loopback.
- Imported UDP port states, source-reported services, descriptive results and verified XML ranges
  are visible in terminal views and exports. Manual DNS imports distinguish an explicitly
  recorded transport from an unknown one.
- Reports distinguish port states by transport and show coverage per verified Nmap import.
  Historical UDP query responses keep their evidence references. Web reports distinguish observed
  404/410 responses and show configured Gobuster extensions and entries for manual review.

First planned release for authorized laboratories and development. The package metadata, lock and
current CLI identify themselves as `0.1.0`. This entry is prepared for publication; no tag or
release has been created as part of this review. OSCP+ approval is not claimed.

- Obsidian exports are organized by address: `ZeroScope/Workspaces/192.0.2.10/`, then
  `192.0.2.10 (2)` for another *distinct* workspace of the same address (the number belongs to
  the workspace, not to each export: exporting the same workspace again updates its own folder
  and keeps the user's notes). A workspace with exactly one recorded target is named after it,
  with a Windows-safe alphabet (IPv6 `::1` becomes `__1`); a workspace with several targets uses
  the neutral name `multi-target` (`multi-target (2)`, …), never a "main" address picked by
  port counts. The folder is claimed atomically under a vault lock and carries a hidden marker
  with the unchanged internal workspace identifier. Folders from earlier versions are kept as
  they are; `report export --migrate-legacy` is strictly opt-in and renames one reversibly.
  SQLite, audit and evidence hashes are not touched.
- Reports follow one order (scope and coverage, ports and services, products and versions with
  provenance, key findings, web enumeration, evidence, incomplete operations, limitations), group
  repeated HTTP answers, omit empty rows, columns and chapters, and translate presentation states
  to Spanish while keeping technical names. In Obsidian the body links to `Evidence/manifest.md`
  instead of listing SHA-256 digests; a single `warning` callout covers incomplete coverage.
  Grouped rows never hide anything: a group holds records with the same outcome *and* the same
  source imports, long groups are split into rows of eight values instead of being cut, and
  paths that differ only in an omitted query are counted (`/item ×2`).
- Adds `--tee FILE`, which copies console text without color codes to a **new** file while the
  screen keeps its color. The file is created owner-only with the workspace's private-file
  mechanism; an existing file or a symbolic link is refused (nothing is overwritten or appended
  to). For workspace commands the audit records its path and, at completion, its size and
  SHA-256. It is a derived copy, outside retention, sanitizing and export. `zeroscope report` now
  prints the exact Markdown instead of wrapping table rows to the terminal width.
- Web acquisition is narrower: scripts and source maps are never downloaded (they are listed as
  `skipped`), redirect targets are asked with `HEAD` only, and `sitemap.xml`, `security.txt`
  and the not-found probe are read only with `--check-references`. Existing evidence is not
  touched. The README now lists where data lives and that deleting it is manual.
- UDP: messages no longer suggest that Nmap UDP scanning can be requested; they say it is a
  conservative restriction of ZeroScope itself, not an OffSec rule. The SNMP datagram code is
  refused at its execution point like NFS. The existing NetBIOS UDP 137 query remains available
  under its existing conditions. The private UDP clarification reported by the user is documented
  in [OSCP compliance](docs/OSCP_COMPLIANCE.md#udp-clarification).
- Organizes imported evidence in SQLite with hashes, local reports, provenance, private and
  redacted exports, audit reconciliation, and integrity checks. Hashes alone do not authenticate
  records or prove that all original output was captured.
- Provides terminal views that distinguish observed, declared, tentative and unknown information,
  retain source attribution, and safely render control characters.
- Retains the existing lab-oriented TCP and protocol operations and isolated synthetic lab. NFS
  export enumeration and Nmap UDP scanning are disabled. `--ports-only` rejects incompatible
  options, including `--resume`; other active operations remain available.
- The advanced lab creates a temporary self-signed TLS certificate and private key with the
  existing OpenSSL executable, then removes the files after loading them. OpenSSL is required for
  that lab, not for ZeroScope generally; no Python dependency is added. The former fictional key
  is removed from the current source tree but remains in the unchanged Git history.
- Uses private POSIX modes for new workspace data and reports existing unsafe modes without
  automatic repair. Windows ACL privacy is not automatically verified.
- Updates the lab harness to check the rejection of `--ports-only --resume`; its complete lab run
  remains pending after this adjustment.
- The user reports 937 tests passed on Kali amd64 at commit `f2be382`, without reported skips;
  this does not establish a Windows test run or validate later changes. See
  [release readiness](docs/LAB_RELEASE_READINESS.md) for precise provenance and outstanding checks.
- The advanced synthetic lab was run on an earlier commit and reevaluated without another scan;
  its results and commit identities are documented separately.

The recommendation is **not to use ZeroScope during the OSCP+ exam**. The private ticket 460397
contains general, conditional clarifications reported by the user, not approval of this project.
