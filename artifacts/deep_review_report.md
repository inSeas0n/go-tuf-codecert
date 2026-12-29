# Independent Adversarial Blind Deep Review: `GoTufCodeCert v1.0.0`

- **Target Repository:** `go-tuf-codecert` (`0` remotes, clean working tree)
- **Verified Upstream:** `theupdateframework/go-tuf v2.6.0` (verified HEAD `04f3122f8e27b8a2f73c521c6f3ae2282a7c043a`, clean read-only checkout, `Apache-2.0`)
- **Review Method:** Full source inspection of all Lean, Go, Python, patch, artifact, CI, and documentation files + independent read-only execution of Lean 4.37.0 kernel checks (`VerifyAxioms.lean`, `Challenge.lean`, `EmitGoldenVectors.lean --stdout`, `6/6` `lean/neg/neg_*.lean`), SHA-256/CRLF verification, Python verifiers (`pin_upstream`, `trust_audit`, `audit_live_gotuf`), adversarial Go/Lean/Python scanner probing, and external CVE/GHSA/citation verification.
- **Verdict:** **`ACCEPT_WITH_MINOR_NOTES`** (`0` BLOCKER, `0` MAJOR, `6` MINOR, `6` NOTE; `MINOR-1`, `MINOR-3`, `MINOR-4`, `MINOR-6` resolved prior to Wall W4 seal)

## Executive Scorecard Across the 7 Review Axes

| # | Review Axis | Status | Summary Evidence |
| :-: | :--- | :---: | :--- |
| 1 | **Tier-1 Spec Soundness & Non-Tautology** | **PASS** | 4 non-tautological, non-vacuous predicates in `SecuritySpec.lean` (`27` LOC); `H01`–`H04` + `M01`–`M02` disprove reverted models; `04a` panic-to-acceptance boundary documented in `TRUSTED_BASE.md` §4. |
| 2 | **Proof Rigor & Kernel Hygiene** | **PASS** | Pure-`Init` Lean `4.37.0` (`packages: []`, `0` Mathlib), `45` owned public theorems (`33` `[]`, `12` `[propext]`, `0` `Classical.choice`/`Quot.sound`/`sorryAx`/`native_decide`/`partial`/`unsafe`), `39/39` `Challenge.lean` pins, `6/6` semantic neg controls (`rc=1`), Kernel #6 clean (`0` smuggled), Kernel #7 clean (`342` constants, `0` findings). |
| 3 | **Dual-TCB Anti-Goodhart Integrity** | **PASS** | Tier-1 `27 / 5,066` owned LOC = `0.5330% <= 5.0%` (vendored `ConstellationCoreSingle.lean` `12,749` stripped / `15,931` raw LOC excluded); exact 4- & 5-strata sums (`17,815` LOC); exact `rc` bridge (`16,652 + 27 + 1,136 = 17,815`, `0` Lean delta); `11/11` scanner self-tests pass. |
| 4 | **Live Upstream Parity & 0 Inline Stubs** | **PASS** | `80/80` deterministic vectors (`EmitGoldenVectors.lean --stdout` byte-identical to `artifacts/golden_vectors.json`, `25,994` B; `40` accept + `40` reject); `harness/` links directly to `../third_party/go-tuf` (`CGO_ENABLED=0`, `0` inline re-implementations, `0` `"unsafe"`/`"C"`/`//go:linkname`), live mutation negative control in `tests/test_diffo_golden_parity.py`. |
| 5 | **Isolated TempDir CVE-Reintro Non-Mirage** | **PASS** | All `8/8` patches under `patches/` are surgical, ABI-preserving, faithful to `v2.6.0` code, compile cleanly (`0` `COMPILE_ERROR_NOT_WITNESS`), trigger genuine multi-clause runtime witnesses (`PASS_BUG_CAUGHT`), and leave `third_party/go-tuf` unchanged. |
| 6 | **Docs, Citations, Attribution & Zero-Leak** | **PASS** | `0` workstation/temp paths, `0` embargo leaks, `0` CRLF tracked files, attribution/non-affiliation accurate; `MINOR-1` (`v2.6.0` line anchors), `MINOR-4` (`342` K7 constants), and `MINOR-6` (PEP 458 full 7-author citation + September 2013) remediated before seal. |
| 7 | **Overall Release Readiness** | **`ACCEPT_WITH_MINOR_NOTES`** | Core formal proofs, kernel audits, Dual-TCB, live Go parity, and CVE-reintro verification are sound and reproducible (`0` BLOCKER, `0` MAJOR). |

## Findings & Resolution Summary

- **BLOCKER:** `0`
- **MAJOR:** `0`
- **MINOR (Resolved pre-seal):** `MINOR-1` (exact `v2.6.0` line anchors updated in `README.md`, `docs/REPORT.md`, `docs/TRUSTED_BASE.md`), `MINOR-3` (`04a` panic-to-acceptance abstraction documented in `docs/TRUSTED_BASE.md` §4), `MINOR-4` (Kernel #7 constant count updated `341 -> 342` in `docs/REPORT.md`), `MINOR-6` (PEP 458 all 7 authors & September 2013 updated in `docs/REPORT.md`).
- **MINOR (Deferred optional enhancements):** `MINOR-2` (optional general `dedupNats` cardinality lemma in `KeyQuorumProofs.lean`), `MINOR-5` (per-row advisory sub-tag splitting in `EmitGoldenVectors.lean` Family 4).
- **NOTE (`6`):** Recorded informational observations on `TufClientStep` transition scope, `LEAN_FORBIDDEN_RE` vs Kernel #7 division of labor, snapshot seeding style, duplicate token spec keys, final-root expiry static audit, and `agy-verify` vs exact regex theorem count delta (`1,169` vs `1,172`).
