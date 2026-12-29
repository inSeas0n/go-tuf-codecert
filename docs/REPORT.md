# GoTufCodeCert: Pure-Init Lean 4.37.0 Real-Code Formal Verification of go-tuf v2.6.0

- **Author:** Jordan D. Endres (`Independent Researcher`, ORCID `0009-0007-1081-324X`, [jordanendres.com](https://jordanendres.com))
- **Date:** `2026-12-29` · **Version:** `1.0.0` · **License:** `MIT`
- **Target Software:** `theupdateframework/go-tuf` tag **`v2.6.0`** (commit `04f3122f8e27b8a2f73c521c6f3ae2282a7c043a`, `Apache-2.0`)
- **Shared Proof Canon:** `ConstellationCore v2.10.0` (`lean/Vendor/ConstellationCoreSingle.lean`, verbatim `15,931` raw lines / `12,749` stripped LOC, SHA-256 `b9877e00382c81ca097945ea56baa6586d7295593c84e319533959b1c12d3c14`)

---

## 1. Executive Summary

`GoTufCodeCert` formally verifies four foundational security families (`8` surgical sub-mechanisms `01a`–`04b`) in `theupdateframework/go-tuf v2.6.0`, the CNCF Graduated Go client implementation of The Update Framework (TUF) [2, 3, 4, 5]. Every specification, soundness theorem, non-vacuity check, and historical disproof is formalized in Pure-`Init` Lean `4.37.0` [1] with zero Mathlib dependencies, zero `sorryAx`, zero `native_decide`, zero `Classical.choice`, zero `Quot.sound`, and zero `partial`/`unsafe`/`@[implemented_by]`/`@[extern]` definitions across all `45` project-owned public theorems (`33` literally `[]` zero axioms, `12` `[propext]`).

To bridge formal models to live unmodified Go code without inline re-implementations or silent-pass mirages, `GoTufCodeCert` drives the pinned `v2.6.0` packages (`metadata`, `metadata/trustedmetadata`, `metadata/multirepo`, `metadata/updater`) under `CGO_ENABLED=0`, `GOWORK=off`, and `GOPROXY=off`:

- **Live Lean-vs-Go Golden-Vector Parity:** `80/80` exact agreement (`20` unique vectors per family: `40` accept + `40` reject; `0` inline stubs), live measured Pearson `r = 1.0`, integer gate `20 * 80 >= 17 * 80` (`100.0%`), verified with live mutation negative control (`tests/test_diffo_golden_parity.py`).
- **Isolated `TemporaryDirectory()` CVE-Reintroduction:** `8/8 PASS_BUG_CAUGHT` (`0` silent-pass mirages, `0` compile-error mirages, `live_repo_unchanged: true`, confirmed by both `scripts/run_cve_reintro.py` and `rc trust-audit cve-reintro`).
- **Palomar Multi-Kernel + Kernel #6 / Kernel #7 Certification:** `5/5` external Lean 4 kernels passed (`lean-kernel-challenge`, `leanchecker-paranoid`, `nanoda_bin`, `con-leche`, `con-ron`) over all `39` `Challenge.lean` headlines (`comparator_hash: 9b5354ebc959cd01...`), Kernel #6 `PASS_TRUSTED_CLOSURE` (`0` smuggled constants outside Tier-1 `Spec/`), Kernel #7 `QED_LEAF` (`342` compiled constants inspected, `0` `partial`/`unsafe`/`initialize` findings), and `6/6` kernel-refuted negative controls (`lean/neg/neg_01..neg_06.lean`, `rc = 1`).
- **Anti-Goodhart Dual-TCB:** Tier-1 human-audited security specification (`lean/GoTufCodeCert/Spec/SecuritySpec.lean`) comprises `27 / 5,066` project-owned LOC (**`0.5330% <= 5.0%`**, strictly excluding the vendored `12,749` stripped / `15,931` raw LOC `ConstellationCoreSingle.lean` canon), reconciling with `rc trust-audit boundary` (`16,652 + 27 + 1,136 = 17,815`, `0` Lean LOC delta).
- **Defensive Offline `v2.6.0` Live Audit:** `13/13` defensive checks pass with `0` unpatched defects (`status: CLEAR_PUBLIC_PATCHED_UPSTREAM`, `auto_embargo_latched: false`, `0` Go `"unsafe"`/`"C"` imports).

---

## 2. Protocol Grounding & 4-Family / 8-Case Verification Matrix

TUF was introduced by Samuel et al. [2] to preserve repository integrity under partial key compromise via separation of duties across `root`, `timestamp`, `snapshot`, and `targets` roles, later extended with hierarchical delegations in Diplomat [3], rollback-resilient metadata verification in Mercury [4], and real-world package-index deployment designs such as PEP 458 [5]. The four verified families cover eight distinct real-code mechanisms in `go-tuf v2.6.0`:

| Case | Advisory / CVE | Family | `go-tuf v2.6.0` Source Anchor | Lean Disproof (`[]` Axioms) | Witness Token |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `01a` | `CVE-2026-23992` (`GHSA-fphv-w9fq-2525`) | Threshold | `metadata/metadata.go:L429` (`roleThreshold < 1`, `= 0`) | `h01a_reverted_zero_violates_spec` | `WITNESS_TUF_01A_ZERO_THRESHOLD_BYPASS` |
| `01b` | `CVE-2026-23992` (`GHSA-fphv-w9fq-2525`) | Threshold | `metadata/metadata.go:L429` (`TargetsType` `< 0`) | `h01b_reverted_neg_violates_spec` | `WITNESS_TUF_01B_NEG_THRESHOLD_DELEGATION_BYPASS` |
| `02a` | `GHSA-3633-5h82-39pq` | Key Quorum | `metadata/metadata.go:L499-L517` (`signingKeys[fingerprint]`) | `h02a_reverted_keyid_double_count_violates_spec` | `WITNESS_TUF_02A_PKIX_KEYID_DOUBLE_COUNT` |
| `02b` | `GHSA-3633-5h82-39pq` | Key Quorum | `metadata/metadata.go:L1053-L1062` (`checkUniqueSignatures`) | `h02b_reverted_dup_sig_keyid_violates_spec` | `WITNESS_TUF_02B_DUP_KEYID_SIG_BYPASS` |
| `03a` | `CVE-2022-29173` (`GHSA-66x3-6cw3-v5gj`) | Rollback | `metadata/trustedmetadata/trustedmetadata.go:L133,L138,L147,L236` | `h03a_reverted_rollback_violates_spec` | `WITNESS_TUF_03A_VERSION_ROLLBACK_BYPASS` |
| `03b` | `CVE-2022-29173` (`GHSA-66x3-6cw3-v5gj`) | Freshness | `metadata/trustedmetadata/trustedmetadata.go:L168,L258,L345` | `h03b_reverted_expiry_violates_spec` | `WITNESS_TUF_03B_EXPIRY_FREEZE_BYPASS` |
| `04a` | `CVE-2026-23991` (`GHSA-846p-jg2w-w324`) | Pre-Verify | `metadata/metadata.go:L1086-L1093` (`checkType` comma-ok) | `h04a_reverted_checktype_violates_spec` | `WITNESS_TUF_04A_CHECKTYPE_PANIC_DOS` |
| `04b` | `CVE-2026-24686` (`GHSA-jqc5-w2xx-5vq4`) | Cache Path | `metadata/multirepo/multirepo.go:L511-L516` & `updater.go:L861` | `h04b_reverted_traversal_violates_spec` | `WITNESS_TUF_04B_CACHE_PATH_TRAVERSAL` |

---

## 3. Pure-Init Lean 4.37.0 Proof Architecture & Per-Module Axiom Audit

All formal artifacts reside under `lean/` (`lake_dir: "lean"`) built with `-DwarningAsError=true -Dwarn.sorry=true` in Lean `4.37.0` [1], reusing three pillars from verbatim vendored `ConstellationCore v2.10.0`:

- **`ConstellationCore.CertComb`:** `checkAll_sound`, `bool_and_left`, `bool_and_right`, and `bool_or_cases` certify batch delegation policies (`GoTufCodeCert.Proofs.f1_checkAllDelegatePolicies_sound`) and byte-level repository-name character validation (`GoTufCodeCert.Proofs.f4_validateRepoName_implies_confined`).
- **`ConstellationCore.Protocol`:** `TransSys`, `Reachable`, `inv_holds_all_reachable`, and `epoch_mono_reachable` certify global safety (`GoTufCodeCert.Proofs.f3_tufClient_all_reachable_safe`) and monotonic epoch progression (`GoTufCodeCert.Proofs.f3_tufClient_epoch_no_rollback`) across the TUF client update workflow, paired with operational reverted reachability disproofs (`GoTufCodeCert.BugInjection.Historical.H03.h03a_reverted_transsys_reaches_unsafe` and `GoTufCodeCert.BugInjection.Mutants.M01.m01_expiry_mutant_reaches_unsafe`).
- **`ConstellationCore.ByteSec`:** `isByte` and `allBytes` certify ASCII byte confinement for multirepo names and URL-path-escaped target cache filenames (`GoTufCodeCert.Proofs.f4_escapeSepBytes_has_no_sep`).

Every project-owned theorem is pinned in `lean/VerifyAxioms.lean` (`45` public theorems: `33` literally `[]` zero axioms, `12` `[propext]`, `0` `Classical.choice`, `0` `Quot.sound`, `0` `sorryAx`):

| Module | Public Theorems | `[]` Zero Axioms | `[propext]` Only | Key Headline Theorem |
| :--- | :---: | :---: | :---: | :--- |
| `Proofs/ThresholdProofs.lean` | `5` | `2` | `3` | `GoTufCodeCert.Proofs.f1_verifyDelegateThreshold_sound` |
| `Proofs/KeyQuorumProofs.lean` | `3` | `1` | `2` | `GoTufCodeCert.Proofs.f2_verifyKeyQuorum_sound` |
| `Proofs/FreshnessRollbackProofs.lean` | `7` | `6` | `1` | `GoTufCodeCert.Proofs.f3_tufClient_all_reachable_safe` |
| `Proofs/ParseAndCacheProofs.lean` | `7` | `4` | `3` | `GoTufCodeCert.Proofs.f4_parseAndCacheAccept_sound` |
| `Proofs/CompositionProofs.lean` | `1` | `0` | `1` | `GoTufCodeCert.Proofs.master_tuf_pipeline_crown_safe` |
| `BugInjection/Historical/H01..H04` | `17` | `16` | `1` | `GoTufCodeCert.BugInjection.Historical.H01.h01_reverted_violates_spec` |
| `BugInjection/Mutants/M01..M02` + `Crown` | `5` | `4` | `1` | `GoTufCodeCert.BugInjection.bug_injection_all_four_families_and_mutants_caught` |
| **Project-Owned Total** | **`45`** | **`33`** | **`12`** | **`0` `Classical.choice`, `0` `Quot.sound`, `0` `sorryAx`** |

---

## 4. Live Pure-Go Parity, Isolated CVE-Reintroduction & Dual-TCB Summary

`lean/EmitGoldenVectors.lean` deterministically emits `80` unique golden vectors (`20` per family; `40` accept + `40` reject) verified byte-for-byte via `--stdout`. `harness/golden_vectors_parity_test.go` links directly against `../third_party/go-tuf` via `replace github.com/theupdateframework/go-tuf/v2 => ../third_party/go-tuf` under `CGO_ENABLED=0`, `GOWORK=off`, and `GOPROXY=off`, driving live `VerifyDelegate`, `FromBytes`, `ValidateDelegatedRoleName`, `TrustedMetadata.{UpdateRoot,UpdateTimestamp,UpdateSnapshot,UpdateTargets}`, `multirepo.NewConfig`, and `updater.DownloadTarget` with ephemeral stdlib Ed25519/ECDSA P-256 keys (`0` checked-in keys, `0` inline stubs).

Across all `80` vectors, live parity is `80/80` (`r = 1.0`, `20 * 80 >= 17 * 80`), and all `8/8` isolated `TemporaryDirectory()` CVE-reintroduction patches trigger their exact canonical `WITNESS_TUF_*` tokens (`PASS_BUG_CAUGHT`, `0` `FAIL_SILENT_PASS_MIRAGE`, `0` `COMPILE_ERROR_NOT_WITNESS`, `live_repo_unchanged == true`). Full Anti-Goodhart Dual-TCB tables (`27 / 5,066 = 0.5330% <= 5.0%`), exact zero-residual `rc` reconciliation (`16,652 + 27 + 1,136 = 17,815`), and explicit modeling boundaries are documented in [TRUSTED_BASE.md](TRUSTED_BASE.md).

---

## References

1. Leonardo de Moura and Sebastian Ullrich. *The Lean 4 Theorem Prover and Programming Language*. In Automated Deduction – CADE 28, Lecture Notes in Computer Science, vol. 12699, pp. 625–635, Springer, 2021. DOI: [10.1007/978-3-030-79876-5_37](https://doi.org/10.1007/978-3-030-79876-5_37)
2. Justin Samuel, Nick Mathewson, Justin Cappos, and Roger Dingledine. *Survivable Key Compromise in Software Update Systems*. In Proceedings of the 17th ACM Conference on Computer and Communications Security (CCS '10), pp. 61–72, ACM, October 2010. DOI: [10.1145/1866307.1866315](https://doi.org/10.1145/1866307.1866315)
3. Trishank Karthik Kuppusamy, Santiago Torres-Arias, Vladimir Diaz, and Justin Cappos. *Diplomat: Using Delegations to Protect Community Repositories*. In 13th USENIX Symposium on Networked Systems Design and Implementation (NSDI '16), pp. 567–581, USENIX Association, March 2016.
4. Trishank Karthik Kuppusamy, Vladimir Diaz, and Justin Cappos. *Mercury: Bandwidth-Effective Prevention of Rollback Attacks Against Community Repositories*. In 2017 USENIX Annual Technical Conference (USENIX ATC '17), pp. 673–688, USENIX Association, July 2017.
5. Trishank Karthik Kuppusamy, Vladimir Diaz, Marina Moore, Lukas Puehringer, Joshua Lock, Lois Anne DeLong, and Justin Cappos. *PEP 458 – Secure PyPI downloads with signed repository metadata*. Python Enhancement Proposal 458, Python Software Foundation, September 2013. URL: [https://peps.python.org/pep-0458/](https://peps.python.org/pep-0458/)
