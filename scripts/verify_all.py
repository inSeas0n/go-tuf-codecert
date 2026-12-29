#!/usr/bin/env python3
"""Clone-safe end-to-end deterministic verifier for GoTufCodeCert (zero volatile timestamps)."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import subprocess
import sys

_REPO_ROOT_STR = str(pathlib.Path(__file__).resolve().parent.parent)
if _REPO_ROOT_STR not in sys.path:
    sys.path.insert(0, _REPO_ROOT_STR)

from scripts.audit_live_gotuf import run_live_audit  # noqa: E402
from scripts.pin_upstream import verify_pins  # noqa: E402
from scripts.run_cve_reintro import run_live_parity, run_single_cve_reintro, snapshot_tree  # noqa: E402
from scripts.trust_audit import audit_boundary, run_self_test  # noqa: E402

SEMANTIC_NEG_MARKERS = (
    "Tactic 'rfl' failed",
    "Tactic `rfl` failed",
    "type mismatch",
    "unsolved goals",
    "proved that the proposition",
)
FORBIDDEN_NEG_MARKERS = (
    "unknown module prefix",
    "expected token",
    "invalid -D",
    "file not found",
)


def _lean_env() -> dict[str, str]:
    env = os.environ.copy()
    env.update(
        {
            "CUDA_VISIBLE_DEVICES": "-1",
            "ELAN_NO_UPDATE": "1",
            "CONNECTOME_DISABLE_LEDGER": "1",
            "HIPPO_TELEMETRY": "0",
            "PYTHONUTF8": "1",
        }
    )
    return env


def verify_all(repo_root: pathlib.Path, strict: bool = False, require_no_remotes: bool = False) -> dict:
    checks: dict[str, dict] = {}
    env = _lean_env()

    # 1. Lean build + VerifyAxioms + Challenge
    p_build = subprocess.run(["lake", "build"], cwd=repo_root / "lean", env=env, capture_output=True, text=True, check=False)
    p_va = subprocess.run(
        ["lake", "env", "lean", "-DwarningAsError=true", "-Dwarn.sorry=true", "VerifyAxioms.lean"],
        cwd=repo_root / "lean", env=env, capture_output=True, text=True, check=False,
    )
    p_ch = subprocess.run(
        ["lake", "env", "lean", "-DwarningAsError=true", "-Dwarn.sorry=true", "Challenge.lean"],
        cwd=repo_root / "lean", env=env, capture_output=True, text=True, check=False,
    )
    checks["lean_build"] = {
        "ok": p_build.returncode == 0 and p_va.returncode == 0 and p_ch.returncode == 0,
        "build_rc": p_build.returncode,
        "verify_axioms_rc": p_va.returncode,
        "challenge_rc": p_ch.returncode,
    }

    # 2. EmitGoldenVectors --stdout parity against artifacts/golden_vectors.json
    p_gv = subprocess.run(
        ["lake", "env", "lean", "-DwarningAsError=true", "-Dwarn.sorry=true", "--run", "EmitGoldenVectors.lean", "--stdout"],
        cwd=repo_root / "lean", env=env, capture_output=True, check=False,
    )
    gv_disk = (repo_root / "artifacts" / "golden_vectors.json").read_bytes()
    gv_match = p_gv.returncode == 0 and p_gv.stdout.replace(b"\r\n", b"\n") == gv_disk
    checks["golden_vectors_deterministic"] = {"ok": gv_match, "bytes": len(gv_disk)}

    # 3. Semantic negative controls
    neg_dir = repo_root / "lean" / "neg"
    neg_files = sorted(neg_dir.glob("neg_*.lean"))
    neg_passed = 0
    neg_errors: list[str] = []
    for nf in neg_files:
        pn = subprocess.run(
            ["lake", "env", "lean", "-DwarningAsError=true", "-Dwarn.sorry=true", str(nf.relative_to(repo_root / "lean"))],
            cwd=repo_root / "lean", env=env, capture_output=True, text=True, check=False,
        )
        comb = (pn.stdout or "") + (pn.stderr or "")
        bad_env = any(m in comb for m in FORBIDDEN_NEG_MARKERS)
        good_refute = any(m in comb for m in SEMANTIC_NEG_MARKERS)
        if pn.returncode != 0 and good_refute and not bad_env:
            neg_passed += 1
        else:
            neg_errors.append(f"{nf.name}: rc={pn.returncode} bad_env={bad_env} good_refute={good_refute}")
    checks["lean_neg_controls"] = {
        "ok": len(neg_files) >= 4 and neg_passed == len(neg_files),
        "refuted": neg_passed,
        "total": len(neg_files),
        "errors": neg_errors,
    }

    # 4. Upstream & ConstellationCore pins
    pin_res = verify_pins(repo_root)
    pin_ok = pin_res["ok"] and (not strict or pin_res["upstream_present"])
    checks["pins"] = {"ok": pin_ok, **pin_res}

    # 5. Dual-TCB self-test + boundary + disk parity
    st = run_self_test()
    bnd = audit_boundary(repo_root, tier1_max_pct=5.0)
    disk_bnd_path = repo_root / "artifacts" / "trust_boundary_report.json"
    bnd_disk_match = True
    if disk_bnd_path.is_file():
        disk_bnd = json.loads(disk_bnd_path.read_text(encoding="utf-8"))
        bnd_disk_match = (
            bnd["strata_4_project_owned"] == disk_bnd.get("strata_4_project_owned")
            and bnd["strata_5_full_repo"] == disk_bnd.get("strata_5_full_repo")
        )
    checks["trust_boundary"] = {
        "ok": bool(st["ok"] and bnd["ok"] and bnd_disk_match),
        "self_test_passed": st["checks_passed"],
        "tier1_owned_pct": bnd["strata_4_project_owned"]["tier1_owned_pct"],
        "disk_parity": bnd_disk_match,
    }

    # 6. Comparator mirror + file_sha256 parity
    comp_a = json.loads((repo_root / "comparator.json").read_text(encoding="utf-8"))
    comp_b = json.loads((repo_root / "comparator" / "go-tuf.json").read_text(encoding="utf-8"))
    comp_hashes_ok = comp_a == comp_b and all(
        hashlib.sha256((repo_root / rel).read_bytes().replace(b"\r\n", b"\n")).hexdigest() == digest
        for rel, digest in comp_a.get("file_sha256", {}).items()
    )
    checks["comparator"] = {"ok": comp_hashes_ok, "theorems": len(comp_a.get("theorem_names", []))}

    # 7. Live upstream audit & live Go parity + 8/8 CVE-reintro (when third_party/go-tuf present)
    if (repo_root / "third_party" / "go-tuf").is_dir():
        live = run_live_audit(repo_root)
        disk_live_path = repo_root / "artifacts" / "live_audit_report.json"
        live_match = True
        if disk_live_path.is_file():
            disk_live = json.loads(disk_live_path.read_text(encoding="utf-8"))
            live_match = live["checks"] == disk_live.get("checks") and live["status"] == disk_live.get("status")
        checks["live_audit"] = {"ok": bool(live["ok"] and live_match), "status": live["status"], "checks_passed": live["checks_passed"]}

        before = snapshot_tree(repo_root / "third_party" / "go-tuf")
        parity = run_live_parity(repo_root)
        spec = json.loads((repo_root / "artifacts" / "cve_reintro_spec.json").read_text(encoding="utf-8"))
        cases = [run_single_cve_reintro(repo_root, c) for c in spec["cases"]]
        after = snapshot_tree(repo_root / "third_party" / "go-tuf")
        caught = sum(1 for c in cases if c["verdict"] == "PASS_BUG_CAUGHT")
        checks["go_parity_and_reintro"] = {
            "ok": bool(parity["ok"] and caught == len(cases) and before == after),
            "agreed_vectors": parity["agreed_vectors"],
            "total_vectors": parity["total_vectors"],
            "pearson_r": parity["pearson_r"],
            "cve_reintro_caught": caught,
            "cve_reintro_total": len(cases),
            "live_repo_unchanged": before == after,
        }
    elif strict:
        checks["live_audit"] = {"ok": False, "error": "missing third_party/go-tuf under --strict"}

    if require_no_remotes:
        pr = subprocess.run(["git", "remote"], cwd=repo_root, capture_output=True, text=True, check=False)
        remotes = [ln.strip() for ln in pr.stdout.splitlines() if ln.strip()]
        checks["no_remotes"] = {"ok": len(remotes) == 0, "remotes": remotes}

    ok = all(bool(v.get("ok")) for v in checks.values())
    return {"schema_version": "1.0.0", "repo_root": ".", "ok": ok, "checks": checks}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="GoTufCodeCert deterministic end-to-end verifier")
    parser.add_argument("repo_root", nargs="?", default=".")
    parser.add_argument("--strict", action="store_true")
    parser.add_argument("--require-no-remotes", action="store_true")
    parser.add_argument("--write", default="", help="Optional output JSON report path (default: stdout only)")
    parser.add_argument("--pretty", action="store_true")
    args = parser.parse_args(argv)

    repo_root = pathlib.Path(args.repo_root).resolve()
    rep = verify_all(repo_root, strict=args.strict, require_no_remotes=args.require_no_remotes)
    text = json.dumps(rep, indent=2 if args.pretty else None) + "\n"
    if args.write:
        wp = pathlib.Path(args.write)
        if not wp.is_absolute():
            wp = repo_root / wp
        wp.write_text(text, encoding="utf-8", newline="\n")
    sys.stdout.write(text)
    return 0 if rep["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
