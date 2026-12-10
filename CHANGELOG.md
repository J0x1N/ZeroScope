# Changelog

## Unreleased — proposed laboratory candidate `0.1.0rc1`

This is a release-readiness draft, not a published release or a claim of OSCP+ approval. The
package metadata and current CLI still identify themselves as `0.1.0`. The proposed candidate
version has not been applied to the package, built, tagged or published.

- Organizes imported evidence in SQLite with hashes, local reports, provenance, private and
  redacted exports, audit reconciliation, and integrity checks. Hashes alone do not authenticate
  records or prove that all original output was captured.
- Provides terminal views that distinguish observed, declared, tentative and unknown information,
  retain source attribution, and safely render control characters.
- Retains the existing lab-oriented TCP and protocol operations and isolated synthetic lab. NFS
  export enumeration and Nmap UDP scanning are disabled. `--ports-only` rejects incompatible
  options, including `--resume`; other active operations remain available.
- Uses private POSIX modes for new workspace data and reports existing unsafe modes without
  automatic repair. Windows ACL privacy is not automatically verified.
- Updates the lab harness to check the rejection of `--ports-only --resume`; its complete lab run
  remains pending after this adjustment.
- The user reports 937 tests passed on Kali amd64 at commit `f2be382`, without reported skips;
  this does not establish a Windows test run or validate later changes. See
  [release readiness](docs/LAB_RELEASE_READINESS.md) for precise provenance and outstanding checks.

The recommendation is **not to use ZeroScope during the OSCP+ exam**. The private ticket 460397
contains general, conditional clarifications reported by the user, not approval of this project.
