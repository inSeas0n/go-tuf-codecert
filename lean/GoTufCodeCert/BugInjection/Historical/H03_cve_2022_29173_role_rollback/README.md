# H03: CVE-2022-29173 (`GHSA-66x3-6cw3-v5gj`) — Non-Root Version Rollback & Freeze/Expiry Bypass

- **Advisory:** `CVE-2022-29173` / `GHSA-66x3-6cw3-v5gj` (`go-tuf v0.2.0`, fixed in `>= v0.3.0` and enforced in `v2.6.0`)
- **Upstream Anchor:** `metadata/trustedmetadata/trustedmetadata.go` (`UpdateTimestamp`, `checkFinalTimestamp`, `UpdateSnapshot`, `checkFinalSnapshot`, `UpdateDelegatedTargets`)
- **Sub-Mechanisms:**
  - `03a`: Timestamp/Snapshot/Targets version rollback checks (`patches/03a_cve_2022_29173_version_rollback.diff`, `WITNESS_TUF_03A_VERSION_ROLLBACK_BYPASS`)
  - `03b`: Metadata expiration freeze checks (`patches/03b_cve_2022_29173_expiry_freeze_bypass.diff`, `WITNESS_TUF_03B_EXPIRY_FREEZE_BYPASS`)
- **Lean Disproofs:** `h03a_reverted_rollback_violates_spec`, `h03a_reverted_transsys_reaches_unsafe`, `h03b_reverted_expiry_violates_spec`, `h03_reverted_violates_spec` (all `[]` zero axioms).
