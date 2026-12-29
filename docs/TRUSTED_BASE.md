# Trusted Computing Base (TCB) & Modeling Boundaries

This document records the frozen **Anti-Goodhart Dual-TCB** accounting for `GoTufCodeCert v1.0.0` (`theupdateframework/go-tuf v2.6.0`, commit `04f3122f8e27b8a2f73c521c6f3ae2282a7c043a`), its exact zero-residual reconciliation against `rc trust-audit boundary`, Kernel #6 (`#trusted_closure`) and Kernel #7 (`QED_LEAF`) compliance, literal-aware scanner self-tests, and explicit modeling boundaries.

---

## 1. Anti-Goodhart Dual-TCB Accounting (Frozen Code)

All counts below are computed programmatically by [trust_audit.py](../scripts/trust_audit.py) over comment-stripped non-empty lines (`artifacts/trust_boundary_report.json`, `46` total files scanned: `35` positive Lean files, `1` Pure-Go harness file, `10` Python scripts/tests).

### 4-Strata Project-Owned Partition (Tier-1 Denominator, Vendored Canon Excluded)

Per Anti-Goodhart discipline, `lean/Vendor/ConstellationCoreSingle.lean` (`15,931` raw lines / `12,749` stripped LOC) is **strictly excluded** from the `<= 5.0%` Tier-1 denominator so vendoring a shared proof library can never dilute human-audit ratios:

| Stratum | Files | Stripped LOC | Share of Project-Owned |
| :--- | :---: | :---: | :---: |
| **Stratum 1: Tier-1 Human-Audited Security Spec** (`lean/GoTufCodeCert/Spec/SecuritySpec.lean`) | `1` | `27` | **`0.5330%`** (`<= 5.0%` PASS) |
| **Stratum 2: Tier-2 Executable Models** (`lean/GoTufCodeCert/Spec/{Threshold,KeyQuorum,FreshnessRollback,ParseAndCache}.lean`) | `4` | `246` | `4.8559%` |
| **Stratum 3: Disjoint Machine-Checked Lean Proofs** (`Proofs/`, `BugInjection/`, `GoTufCodeCert`, `Challenge`, `VerifyAxioms`, `EmitGoldenVectors`) | `29` | `1,512` | `29.8460%` |
| **Stratum 4: Safe Host Verification Harness & Tooling** (`harness/golden_vectors_parity_test.go` `1,136` LOC + `scripts/*.py` & `tests/*.py` `2,145` LOC) | `11` | `3,281` | `64.7651%` |
| **Project-Owned Total (`partition_sum_exact: true`)** | **`45`** | **`5,066`** | **`100.0000%`** |

### 5-Strata Full-Repository Sum (Informational)

| Stratum | Files | Stripped LOC | Share of Full Repo |
| :--- | :---: | :---: | :---: |
| **Project-Owned 4-Strata Total** | `45` | `5,066` | `28.4367%` |
| **Stratum 5: Vendored Shared Proof Canon** (`lean/Vendor/ConstellationCoreSingle.lean`, `v2.10.0`, SHA-256 `b9877e00382c81ca097945ea56baa6586d7295593c84e319533959b1c12d3c14`) | `1` | `12,749` *(15,931 raw)* | `71.5633%` |
| **Full-Repo 5-Strata Total** | **`46`** | **`17,815`** | **`100.0000%`** |

### Per-Module Tier-2 Breakdown (`artifacts/trust_boundary_report.json["per_file"]`)

| Tier-2 Module | Stripped LOC | Covered Families & `ConstellationCore` Pillars |
| :--- | :---: | :--- |
| `lean/GoTufCodeCert/Spec/Threshold.lean` | `36` | Family 1 (`CVE-2026-23992`, `01a`/`01b`, `ConstellationCore.CertComb`) |
| `lean/GoTufCodeCert/Spec/KeyQuorum.lean` | `59` | Family 2 (`GHSA-3633-5h82-39pq`, `02a`/`02b`) |
| `lean/GoTufCodeCert/Spec/FreshnessRollback.lean` | `88` | Family 3 (`CVE-2022-29173`, `03a`/`03b`, `ConstellationCore.Protocol`) |
| `lean/GoTufCodeCert/Spec/ParseAndCache.lean` | `63` | Family 4 (`CVE-2026-23991`/`CVE-2026-24686`, `04a`/`04b`, `ByteSec`/`CertComb`) |
| **Total Tier-2 Models** | **`246`** | **4/4 Core CVE/GHSA Families (8/8 Sub-Mechanisms)** |

### Theorem Inventory Reconciliation (Comment- and String-Stripped)

| Scope | Public Theorems | Private Theorems | Total Declarations | Axiom Ceiling |
| :--- | :---: | :---: | :---: | :--- |
| Project-Owned (`34` Lean files) | `45` | `12` | `57` | `33` `[]`, `12` `[propext]` (`0` `Classical.choice`, `0` `Quot.sound`) |
| Vendored `ConstellationCoreSingle.lean` (`1` file) | `895` | `220` | `1,115` | `<= {propext}` (`0` `Classical.choice`, `0` `Quot.sound`) |
| **Repository Positive Total (`35` files)** | **`940`** | **`232`** | **`1,172`** | **`0 sorryAx`, `0 native_decide`, `0 partial`/`unsafe`** |

---

## 2. Exact Zero-Residual `rc trust-audit boundary` Go & Docstring Bridge

`rc trust-audit boundary . --exclude-dir third_party --exclude-dir neg --pretty` scans Lean and Python source code (excluding `.go` files and non-blank triple-quoted Python docstring lines), while `scripts/trust_audit.py` additionally audits `harness/golden_vectors_parity_test.go` (`1,136` LOC) and counts full non-comment Python lines (`2,145` LOC). Their totals reconcile with **zero residual**:

| Metric | `rc trust-audit boundary` | `scripts/trust_audit.py` | Exact Delta / Bridge |
| :--- | :---: | :---: | :--- |
| Lean LOC (`35` files) | `14,534` | `14,534` | **`0` Lean LOC delta** |
| Python LOC (`10` files) | `2,118` | `2,145` | `+27` non-blank triple-quoted Python docstring lines excluded by `rc` |
| Pure-Go Safe Host LOC (`1` file) | *(not scanned by `rc`)* | `1,136` | `+1,136` Go harness LOC (`0` `"unsafe"`, `0` `"C"`, `0` `//go:linkname`) |
| **Reconciled Total** | **`16,652`** | **`17,815`** | **`16,652 + 27 + 1,136 = 17,815` (`0` residual)** |

---

## 3. Kernel #6 (`#trusted_closure`), Kernel #7 (`QED_LEAF`) & Scanner Self-Tests

- **Palomar Kernel #6 (`trusted_closure_audit --strict-spec-only`):** `PASS_TRUSTED_CLOSURE` across `39/39` `Challenge.lean` theorems (`0` missing, `0` sorry, `0` forbidden axioms, `0` smuggled constants outside Tier-1 `Spec/`). `Proofs/*.lean` contains strictly theorems (`0` `def`/`structure`/`inductive`, `0` `BugInjection` imports), and `BugInjection/Crown.lean` isolates BugInjection compositional crowns under `BugInjection/`.
- **Palomar Kernel #7 (`QED_LEAF` compiled `.olean` execution ledger):** `0` `partial`, `0` `unsafe`, `0` `@[implemented_by]`, `0` `@[extern]`, `0` `initialize`/`builtin_initialize` across compiled project `.olean` modules (no `deriving Repr`/`BEq` on nested inductives).
- **Hard-Negative TCB Lexer Self-Tests (`11/11` passing in `scripts/trust_audit.py self-test`):** Covers Go `/*` inside strings, compact/backtick/escaped (`\x75nsafe`, `\u0075nsafe`, `\x43`) `"unsafe"`/`"C"` imports, `//go:linkname`, `COMPILE_ERROR_NOT_WITNESS` token scrubbing, Lean `--` inside strings, `'\"'` char literals, primed identifiers (`s'`), nested `<ident>!"{...}"` interpolations (`s!"`, `m!"`, `f!"`, `s!"a {s!"b {sorry}"}"`), multi-hop Python AST alias propagation (`a = eval; b = a; b(...)`), and `anti_goodhart_vendor_excluded`.

---

## 4. Modeling Boundaries & Explicit Assumptions

1. **Cryptographic Signature Verification Abstraction (`01a`–`02b`):**
   - Ed25519 and ECDSA P-256 signature verification (`github.com/sigstore/sigstore/pkg/signature`) and SHA-256 PKIX public-key fingerprinting (`x509.MarshalPKIXPublicKey` + `sha256.Sum256`) are executed live with ephemeral stdlib keys (`crypto/ecdsa`, `crypto/ed25519`, `CGO_ENABLED=0`) in `harness/golden_vectors_parity_test.go`, while Lean models cryptographic verification outcomes (`sigValid : Bool`) and public-key identity equivalence (`pubKeyFp : Nat`).
2. **ABI-Preserving Reverse Patches Under Anti-Mirage Build Guards (`01a`–`04b`):**
   - All `8` patches under `patches/` preserve Go exported types, struct fields, and function signatures so untouched upstream packages compile cleanly (`0` `COMPILE_ERROR_NOT_WITNESS`). Specifically, `01a` (`roleThreshold < 0`) and `01b` (`roleThreshold == 0`) isolate the zero and negative halves of `if roleThreshold < 1` in `metadata/metadata.go:L429`; `02a` preserves the `fingerprint` local via `_ = fingerprint` while reverting the map key to `signingKeys[keyID]` (`metadata/metadata.go:L516`); `03a` and `03b` gate the rollback/expiry `if` branches with `false &&` (`trustedmetadata.go:L133,L147,L236` and `L168,L258,L345`) so untouched error types and control flow remain compilable.
3. **Deterministic Integer-Second Time Anchor (`03a`, `03b`):**
   - `TrustedMetadata.RefTime` and metadata `Expires` timestamps use whole-second UTC anchors (`time.Date(2030, ...)` + integer-second offsets), faithfully matching `Signed.IsExpired(refTime) := refTime.After(signed.Expires)` (strict `expires < refTime`, accepting the exact equality boundary `refTime == expires`, verified live in `T3-06` and `T3-10`).
4. **Pre-Verify Panic-to-Acceptance Abstraction (`04a`) & Offline Target Path Scope (`04b`):**
   - For `CVE-2026-23991` (`04a`), Lean models `checkType` (`metadata/metadata.go:L1086-L1093`) via an abstract 4-flag boolean record (`CheckTypeInput`) and abstracts the reverted Go `interface conversion` runtime panic as unsafe boolean acceptance (`checkTypeReverted := inp.jsonValid`), while actual Go panic-freedom and `recover()` detection are enforced live across malformed JSON inputs in `evalFamily4Live` and `TestWitness04a_CheckTypePanicDoS`.
   - `updater.DownloadTarget` parity rows (`T4-09`, `T4-10`) and `TestWitness04b_CachePathTraversal` execute live against an in-process `memFetcher` over `t.TempDir()` (`0` external network calls). In `metadata/updater/updater.go:L861`, `url.PathEscape(tf.Path)` percent-encodes `/` (`%2F`) and `\` (`%5C`), confining any path containing directory separators (such as `"../../escaped.txt"`) to a single file inside `LocalTargetsDir`; literal `"."` or `".."` target names (which contain no separator because `.` is RFC 3986 unreserved) resolve to directory paths rather than regular files (`os.WriteFile` fails with a directory error) and are noted explicitly as an edge boundary alongside `multirepo.validateRepoName` (`metadata/multirepo/multirepo.go:L511-L516`, `^[a-zA-Z0-9][a-zA-Z0-9._-]*$`), which rejects leading `.` outright.
5. **External Verification Kernels:**
   - Palomar replay certifies all `39` `Challenge.lean` headlines across `5` independent kernels (`lean-kernel-challenge`, `leanchecker-paranoid`, `nanoda_bin`, `con-leche`, `con-ron`), plus Kernel #6 (`#trusted_closure`) and Kernel #7 (`QED_LEAF`); `lean4lean` is explicitly reported in `kernels_skipped` (`incompatible_olean_header_v4.37.0`).
