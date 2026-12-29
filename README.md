# GoTufCodeCert

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/hero-dark.svg">
  <img alt="GoTufCodeCert v1.0.0 Verification Hero" src="assets/hero-light.svg" width="900">
</picture>

[![Lean 4.37.0](https://img.shields.io/badge/Lean-4.37.0_Pure--Init-7C3AED)](lean/lean-toolchain)
[![Palomar 5/5](https://img.shields.io/badge/Palomar-5%2F5_Kernels_+_K6/K7-1A73E8)](comparator.json)
[![Go Parity](https://img.shields.io/badge/Go_Parity-80%2F80_(r%3D1.0)-137333)](artifacts/go_parity_report.json)
[![CVE Reintro](https://img.shields.io/badge/CVE--Reintro-8%2F8_Caught-D93025)](artifacts/rc_cve_reintro_receipt.json)
[![License: MIT](https://img.shields.io/badge/License-MIT-374151)](LICENSE)

Machine-checked Pure-`Init` Lean `4.37.0` real-code formal verification of **`theupdateframework/go-tuf v2.6.0`** (`04f3122f8e27b8a2f73c521c6f3ae2282a7c043a`, CNCF Graduated The Update Framework Go client, `Apache-2.0`) across `4` core CVE/GHSA security families (`8` surgical sub-mechanisms `01a`–`04b`), paired with `80/80` live Pure-Go (`CGO_ENABLED=0`) parity vectors, `8/8` isolated `TemporaryDirectory()` CVE-reintroduction checks, vendored `ConstellationCore v2.10.0`, Palomar `5/5` multi-kernel replay, and Kernel #6 (`#trusted_closure`) / Kernel #7 (`QED_LEAF`) audits.

## Verified Security Surface (`01a`–`04b`)

| Case | Advisory / CVE | Family | `go-tuf v2.6.0` Source Anchor | Lean Disproof (`[]` Axioms) | Go Reintro |
| :--- | :--- | :--- | :--- | :--- | :---: |
| `01a` | `CVE-2026-23992` | Threshold | `metadata/metadata.go:L429` (`roleThreshold < 1`, `= 0`) | `h01a_reverted_zero_violates_spec` | `PASS_BUG_CAUGHT` |
| `01b` | `CVE-2026-23992` | Threshold | `metadata/metadata.go:L429` (`TargetsType` `< 0`) | `h01b_reverted_neg_violates_spec` | `PASS_BUG_CAUGHT` |
| `02a` | `GHSA-3633-5h82-39pq` | Key Quorum | `metadata/metadata.go:L499-L517` (`signingKeys[fingerprint]`) | `h02a_reverted_keyid_double_count_violates_spec` | `PASS_BUG_CAUGHT` |
| `02b` | `GHSA-3633-5h82-39pq` | Key Quorum | `metadata/metadata.go:L1053-L1062` (`checkUniqueSignatures`) | `h02b_reverted_dup_sig_keyid_violates_spec` | `PASS_BUG_CAUGHT` |
| `03a` | `CVE-2022-29173` | Rollback | `metadata/trustedmetadata/trustedmetadata.go:L133,L138,L147,L236` | `h03a_reverted_rollback_violates_spec` | `PASS_BUG_CAUGHT` |
| `03b` | `CVE-2022-29173` | Freshness | `metadata/trustedmetadata/trustedmetadata.go:L168,L258,L345` | `h03b_reverted_expiry_violates_spec` | `PASS_BUG_CAUGHT` |
| `04a` | `CVE-2026-23991` | Pre-Verify | `metadata/metadata.go:L1086-L1093` (`checkType` comma-ok) | `h04a_reverted_checktype_violates_spec` | `PASS_BUG_CAUGHT` |
| `04b` | `CVE-2026-24686` | Cache Path | `metadata/multirepo/multirepo.go:L511-L516` & `updater.go:L861` | `h04b_reverted_traversal_violates_spec` | `PASS_BUG_CAUGHT` |

Offline defensive audit of pinned `v2.6.0` reports **`CLEAR_PUBLIC_PATCHED_UPSTREAM`** (`13/13` checks passing across all core advisories plus `GHSA-h95j-g597-frvp`, `GHSA-x8f5-9qx3-7q7m`, `GHSA-p9vg-j8w2-32cq`, and `CVE-2024-47534`, `0` unpatched defects, `0` Go `"unsafe"`/`"C"`/`//go:linkname` imports).

## Anti-Goodhart Dual-TCB & Proof Footprint

The `<= 5.0%` Tier-1 human-audit budget is strictly enforced over the **4-strata project-owned denominator (`5,066` LOC)**, excluding vendored `ConstellationCoreSingle.lean` (`v2.10.0`, `12,749` stripped / `15,931` raw LOC):

| Stratum | Scope | Stripped LOC | Owned % | Repo % |
| :--- | :--- | :---: | :---: | :---: |
| **1. Tier-1 Security Spec** | `Spec/SecuritySpec.lean` (human-audited) | `27` | **`0.5330%`** | `0.1516%` |
| **2. Tier-2 Models** | `Spec/{Threshold,KeyQuorum,FreshnessRollback,ParseAndCache}.lean` | `246` | `4.8559%` | `1.3809%` |
| **3. Disjoint Lean Proofs** | `Proofs/`, `BugInjection/`, `GoTufCodeCert`, `Challenge`, `VerifyAxioms`, `EmitGoldenVectors` | `1,512` | `29.8460%` | `8.4872%` |
| **4. Safe Host Harness** | Pure-Go `harness/` (`1,136` LOC, `0 unsafe`) + Python (`2,145` LOC) | `3,281` | `64.7651%` | `18.4171%` |
| **Project-Owned Total** | **4-Strata Tier-1 Denominator (Vendor Excluded)** | **`5,066`** | **`100.0000%`** | `28.4367%` |
| **5. Vendored Canon** | `Vendor/ConstellationCoreSingle.lean` (`v2.10.0`, verbatim) | `12,749` | *(excluded)* | `71.5633%` |
| **Full-Repo Total** | **5-Strata Sum (`rc` bridge: `16,652 + 27 + 1,136 = 17,815`)** | **`17,815`** | — | **`100.0000%`** |

All **`45`** public project-owned theorems (`57` owned declarations, `1,172` repo-wide with vendored canon) sit strictly within `<= {propext}` (`33` literally `[]` zero axioms, `12` `[propext]`, `0` `Classical.choice`, `0` `Quot.sound`, `0` `sorryAx`, `0` `partial`/`unsafe`). Full proofs, `rc` bridge reconciliation, and modeling boundaries live in [TRUSTED_BASE.md](docs/TRUSTED_BASE.md) and [REPORT.md](docs/REPORT.md).

## Quickstart Reproduction

```bash
# Run from the repository root (go-tuf-codecert/)

# 1. Build Pure-Init Lean 4.37.0 proof tower, verify axioms & 80 deterministic golden vectors
(cd lean && lake build && lake env lean -D warningAsError=true -D warn.sorry=true VerifyAxioms.lean && lake env lean -D warningAsError=true -D warn.sorry=true Challenge.lean)
(cd lean && lake env lean -D warningAsError=true -D warn.sorry=true --run EmitGoldenVectors.lean --stdout | diff -u ../artifacts/golden_vectors.json -)

# 2. Shallow-clone immutable go-tuf v2.6.0 pin into gitignored third_party/go-tuf
git clone --depth 1 --branch v2.6.0 https://github.com/theupdateframework/go-tuf.git third_party/go-tuf
(cd third_party/go-tuf && go mod download)
python3 -B -m scripts.pin_upstream . --verify --pretty

# 3. Run 80/80 live Pure-Go parity, 8/8 isolated TempDir CVE-reintro, Dual-TCB, and pytest
(cd harness && CGO_ENABLED=0 GOWORK=off GOTOOLCHAIN=local GOPROXY=off go test -mod=readonly -v -count=1 ./...)
python3 -B -m scripts.run_cve_reintro . --spec artifacts/cve_reintro_spec.json --pretty
python3 -B -m scripts.trust_audit self-test --pretty
python3 -B -m scripts.trust_audit boundary . --pretty
uv run --no-project --with pytest --with pyyaml pytest tests/ -v -p no:cacheprovider
```

<!-- fleet:constellation:start -->
Part of the [Jordan D. Endres](https://jordanendres.com) Formal Verification Constellation (`ConstellationCore v2.10.0` · Palomar 5-kernel + Kernel #6/#7 certified · CNCF Pure-Go fleet alongside `coredns-codecert`, `traefik-codecert`, `argocd-codecert`, and `nats-codecert`).
<!-- fleet:constellation:end -->

## Attribution & Non-Affiliation

Authored by **Jordan D. Endres** (`ORCID 0009-0007-1081-324X`, [jordanendres.com](https://jordanendres.com), `MIT` License) with verification engineering assistance from **Gemini 4 Neon xHigh**.

> **Affiliation Disclaimer:** This work is independent research by Jordan D. Endres and is not affiliated with, endorsed by, sponsored by, or officially connected to Google LLC, Google DeepMind, Alphabet Inc., Springer Nature / Nature Portfolio, the Cloud Native Computing Foundation (CNCF), or The Update Framework (TUF). Technical reports are self-published independent artifacts; any references to Gemini or Google products denote third-party tools used or evaluated, and all trademarks belong to their respective owners.
