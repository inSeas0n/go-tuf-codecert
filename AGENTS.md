# AGENTS.md — GoTufCodeCert

Repo: `go-tuf-codecert` (`v1.0.0`, Pure-Init Lean `4.37.0` + Pure-Go `CGO_ENABLED=0` verification of `theupdateframework/go-tuf v2.6.0`, `04f3122f8e27b8a2f73c521c6f3ae2282a7c043a`).

## Invariants

- **Read-Only Upstream:** Never edit `third_party/go-tuf/`. Apply `patches/01a..04b*.diff` strictly inside disposable `TemporaryDirectory()` copies.
- **Zero-Choice Lean & Kernel #6/#7:** Build under `lean/` (`-DwarningAsError=true -Dwarn.sorry=true`); keep `0` Mathlib/`sorryAx`/`native_decide`/`Classical.choice`/`Quot.sound`/`partial`/`unsafe` across all `45` public theorems (`39` Palomar pins), `0` defs in `Proofs/`, `0` `BugInjection` imports in `Proofs/`. Never edit `lean/Vendor/ConstellationCoreSingle.lean` (`v2.10.0`).
- **Dual-TCB & Safe Go:** Keep Tier-1 (`SecuritySpec.lean`) `<= 5.0%` of project-owned LOC (excluding `Vendor/`). Keep `0` Go `"unsafe"`, `"C"`, or `//go:linkname`.
- **Embargo Wall:** If `scripts/audit_live_gotuf.py` latches `auto_embargo_latched: true`, keep `0` remotes/pushes and follow `SECURITY.md`.

## Verification Commands (Run from Repository Root)

```bash
(cd lean && lake build && lake env lean -D warningAsError=true -D warn.sorry=true VerifyAxioms.lean && lake env lean -D warningAsError=true -D warn.sorry=true Challenge.lean)
(cd lean && lake env lean -D warningAsError=true -D warn.sorry=true --run EmitGoldenVectors.lean --stdout | diff -u ../artifacts/golden_vectors.json -)
(cd harness && CGO_ENABLED=0 GOWORK=off GOTOOLCHAIN=local GOPROXY=off go test -mod=readonly -v -count=1 ./...)
python3 -B -m scripts.pin_upstream . --verify --pretty
python3 -B -m scripts.run_cve_reintro . --spec artifacts/cve_reintro_spec.json --pretty
python3 -B -m scripts.trust_audit self-test --pretty
python3 -B -m scripts.trust_audit boundary . --pretty
python3 -B -m scripts.audit_live_gotuf . --pretty
uv run --no-project --with pytest --with pyyaml pytest tests/ -v -p no:cacheprovider
uv run --no-project --with ruff ruff check --no-cache scripts/ tests/
```
