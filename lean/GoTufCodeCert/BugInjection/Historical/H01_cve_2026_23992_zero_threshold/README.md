# H01: CVE-2026-23992 (`GHSA-fphv-w9fq-2525`) — Zero & Negative Threshold Bypass

- **Advisory:** `CVE-2026-23992` / `GHSA-fphv-w9fq-2525` (`go-tuf/v2 < v2.3.1`, fixed in `v2.3.1`, verified in `v2.6.0`)
- **Upstream Anchor:** `metadata/metadata.go:VerifyDelegate` (`if roleThreshold < 1 { return &ErrValue{...} }`)
- **Sub-Mechanisms:**
  - `01a`: Zero threshold (`roleThreshold == 0`) on Root-delegated `timestamp` role (`patches/01a_cve_2026_23992_zero_threshold.diff`, `WITNESS_TUF_01A_ZERO_THRESHOLD_BYPASS`)
  - `01b`: Negative threshold (`roleThreshold == -1`) on Targets-delegated role (`patches/01b_cve_2026_23992_neg_threshold_delegation.diff`, `WITNESS_TUF_01B_NEG_THRESHOLD_DELEGATION_BYPASS`)
- **Lean Disproofs:** `h01a_reverted_zero_violates_spec`, `h01b_reverted_neg_violates_spec`, `h01_reverted_violates_spec` (all `[]` zero axioms).
