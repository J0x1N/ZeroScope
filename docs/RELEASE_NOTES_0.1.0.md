# ZeroScope 0.1.0 — Laboratory Release

> Draft only: the present checkout is not ready to publish. The requested exclusion of active
> and privileged mechanisms has not been completed. See [release blockers](RELEASE_BLOCKERS_0.1.0.md).
> Nmap UDP execution and sudo authorization/renewal have since been disabled; the older description
> of these operations below is historical and does not describe the current behavior.

ZeroScope 0.1.0 is prepared for **authorized laboratories and development**. It organizes local
evidence, reports and audit records alongside its existing bounded lab operations. This is the
first planned release; these notes do not mean it has been published.

**Do not use ZeroScope during the OSCP+ exam.** A separately isolated local-only variant has not
been verified, compliance is not confirmed, and OffSec has not approved ZeroScope. The private
OffSec ticket shared by the user provides general conditional guidance, not project approval.

## Included

- Local SQLite workspaces, imports, original-evidence hashes, provenance and descriptive views.
- Markdown reports, private and redacted audit exports, integrity checks and reconciliation of
  observed discrepancies; interrupted and incomplete operations remain visible.
- Terminal output that distinguishes confirmed observations, declarations, tentative indications,
  unknowns and errors, with safe display of control characters.
- Existing lab operations with explicit scope, conservative blocks, and a synthetic loopback lab.

## Known limitations

- NFS export enumeration and SNMP queries are disabled. Nmap UDP scanning is part of `scan` (the
  1,000 common UDP ports with reviewed payloads, then `-sV` on the ports that answered); only that
  Nmap process is elevated, through file capabilities or `sudo -n`, never ZeroScope itself.
  `scripts/lab/udp_loopback.sh` validates it with real Nmap; a platform where it has not been
  run is not validated. `--ports-only` rejects incompatible options including `--resume`. Other operations can contact a target, including a separate
  NetBIOS UDP query (UDP 137), so the application is not a network-isolated evidence organizer.
- Scripts and source maps are never downloaded. Some web bodies are still kept (`GET /` and
  `GET /robots.txt` by default; none with `--metadata-only`). ZeroScope has no deletion command:
  the README lists where data lives so it can be removed by hand.
- `--tee FILE` writes only to a new file (an existing file or a symbolic link is refused) and is a
  derived copy outside the audit's retention, sanitizing and export.
- OffSec's exam guide, FAQ and AI policy could not be read during the final review (the guide
  answered HTTP 403); none of them was consulted. OffSec has not approved ZeroScope, and it must
  not be used during the exam.
- HTTPS and TLS inspection does not validate certificate trust or prove server identity. Nmap
  service detection accepts only specifically reviewed Nmap builds; other versions can be refused.
- Audit checks cannot guarantee that all original output was captured. Hashes alone do not prove
  authenticity or immutability, and redacted exports may still contain sensitive information.
- New POSIX workspace files use restrictive permissions where supported. Existing permissions are
  reported rather than silently repaired. Windows ACLs are not automatically verified; the user
  must review effective permissions, including parent directories and exports.
- The user reports 937 tests passed on Kali amd64 for commit `f2be382` with no reported skips.
  Python 3.14.10 was confirmed for the pipx installation, not separately for that pytest environment.
  The lab results were obtained and reevaluated on earlier commits, and the updated lab harness has
  not been run end to end. Clean installation of the final release on Windows and Kali remains
  unverified. Consult the release-readiness document for the precise scope and provenance.
- The advanced lab requires the OpenSSL executable to generate a temporary self-signed certificate
  and private key; it removes both files after loading them. OpenSSL is not required for ZeroScope
  generally. Local generation and cleanup were tested on macOS, not yet in a complete lab run or
  on Kali or Windows. The old fictional private key remains in historical Git commits and must not
  be distributed. Do not attach private workspaces, audit logs, lab output, or historical artifacts.

Before public publication, the repository owner's preferred privacy treatment for the historical
commit-author email must be resolved without rewriting the existing validation history. Release
instructions and outstanding checks are in `docs/LAB_RELEASE_READINESS.md` and
`docs/GITHUB_RELEASE_0.1.0.md`.
