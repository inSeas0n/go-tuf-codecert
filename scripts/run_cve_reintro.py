#!/usr/bin/env python3
"""Isolated TemporaryDirectory() Live Go Parity & 8/8 CVE-Reintroduction Runner."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

_REPO_ROOT_STR = str(pathlib.Path(__file__).resolve().parent.parent)
if _REPO_ROOT_STR not in sys.path:
    sys.path.insert(0, _REPO_ROOT_STR)

from scripts.run_go_witness import run_witness  # noqa: E402


def snapshot_tree(root: pathlib.Path) -> dict[str, tuple[int, int]]:
    """Snapshot (mtime_ns, size) across a tree without following symlinks."""
    snap: dict[str, tuple[int, int]] = {}
    if not root.exists():
        return snap
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d != ".git")
        for fn in sorted(filenames):
            p = pathlib.Path(dirpath) / fn
            st = p.lstat()
            rel = p.relative_to(root).as_posix()
            snap[rel] = (st.st_mtime_ns, st.st_size)
    return snap


def compute_pearson_r(xs: list[int], ys: list[int]) -> float:
    n = len(xs)
    if n == 0 or n != len(ys):
        return 0.0
    mx = sum(xs) / n
    my = sum(ys) / n
    num = sum((x - mx) * (y - my) for x, y in zip(xs, ys))
    dx = sum((x - mx) ** 2 for x in xs)
    dy = sum((y - my) ** 2 for y in ys)
    if dx == 0.0 or dy == 0.0:
        return 0.0
    return round(num / math.sqrt(dx * dy), 6)


def copy_sandbox(repo_root: pathlib.Path, tmp_root: pathlib.Path) -> None:
    """Copy immutable verification slices into a fresh TemporaryDirectory (excluding .git)."""
    shutil.copytree(
        repo_root / "third_party" / "go-tuf",
        tmp_root / "third_party" / "go-tuf",
        symlinks=True,
        ignore_dangling_symlinks=True,
        ignore=shutil.ignore_patterns(".git"),
    )
    shutil.copytree(
        repo_root / "harness",
        tmp_root / "harness",
        symlinks=True,
        ignore_dangling_symlinks=True,
    )
    shutil.copytree(
        repo_root / "scripts",
        tmp_root / "scripts",
        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
    )
    (tmp_root / "artifacts").mkdir(parents=True, exist_ok=True)
    shutil.copy2(
        repo_root / "artifacts" / "golden_vectors.json",
        tmp_root / "artifacts" / "golden_vectors.json",
    )
    shutil.copytree(repo_root / "patches", tmp_root / "patches")


def verify_lean_surrogate_compiled(repo_root: pathlib.Path, case: dict) -> tuple[bool, str]:
    """Bind lean_surrogate strictly to compiled .olean presence AND VerifyAxioms.lean #guard_msgs pin."""
    lean_rel = str(case.get("lean_file", ""))
    theorem = str(case.get("lean_disproof_theorem", ""))
    if not lean_rel.startswith("lean/") or not lean_rel.endswith(".lean"):
        return False, f"invalid lean_file path: {lean_rel}"
    mod_rel = lean_rel[len("lean/") : -len(".lean")] + ".olean"
    olean = repo_root / "lean" / ".lake" / "build" / "lib" / "lean" / mod_rel
    if not olean.is_file():
        return False, f"missing compiled olean: {olean.relative_to(repo_root).as_posix()}"
    va = repo_root / "lean" / "VerifyAxioms.lean"
    if not va.is_file():
        return False, "missing lean/VerifyAxioms.lean"
    va_txt = va.read_text(encoding="utf-8")
    pin_pat = re.compile(rf"#print axioms\s+{re.escape(theorem)}\b")
    if not pin_pat.search(va_txt):
        return False, f"theorem {theorem} not pinned in VerifyAxioms.lean"
    return True, "compiled_olean_and_verify_axioms_pinned"


def run_live_parity(repo_root: pathlib.Path, timeout: int = 600) -> dict:
    """Execute live unmodified go-tuf v2.6.0 parity across all 80 golden vectors inside TempDir."""
    golden = json.loads((repo_root / "artifacts" / "golden_vectors.json").read_text(encoding="utf-8"))
    total_expected = int(golden["total_vectors"])

    with tempfile.TemporaryDirectory(prefix="gotuf_parity_") as td:
        tmp_root = pathlib.Path(td)
        copy_sandbox(repo_root, tmp_root)
        out_path = tmp_root / "parity_1a.json"
        rc, log, bf = run_witness(
            repo_root=tmp_root,
            test_regex="^TestLayer1A_GoldenVectorsParity$",
            golden_json=str(tmp_root / "artifacts" / "golden_vectors.json"),
            parity_out=str(out_path),
            timeout=timeout,
        )
        if rc != 0 or bf or not out_path.is_file():
            raise RuntimeError(f"Live Go parity failed (rc={rc}, build_fail={bf}):\n{log[-1200:]}")
        rep = json.loads(out_path.read_text(encoding="utf-8"))

    rows_by_id = {r["id"]: r for r in rep["rows"]}
    ordered_ids = [v["id"] for v in golden["vectors"]]
    missing = [vid for vid in ordered_ids if vid not in rows_by_id]
    if missing:
        raise RuntimeError(f"Missing live Go parity rows: {missing[:10]}")

    xs = [int(rows_by_id[vid]["lean_bit"]) for vid in ordered_ids]
    ys = [int(rows_by_id[vid]["go_bit"]) for vid in ordered_ids]
    tot = len(ordered_ids)
    agr = sum(1 for x, y in zip(xs, ys) if x == y)
    r_val = compute_pearson_r(xs, ys)
    gate_ok = tot >= 64 and tot == total_expected and (20 * agr >= 17 * tot)

    per_family: dict[str, dict[str, int]] = {}
    for vid in ordered_ids:
        row = rows_by_id[vid]
        fam = row["family"]
        per_family.setdefault(fam, {"total": 0, "agreed": 0})
        per_family[fam]["total"] += 1
        if row["agreed"]:
            per_family[fam]["agreed"] += 1

    return {
        "ok": gate_ok and agr == tot and r_val == 1.0,
        "layer": "layer_1a_exported",
        "total_vectors": tot,
        "checked_vectors": tot,
        "agreed_vectors": agr,
        "agreement_rate": round(agr / tot, 6) if tot else 0.0,
        "integer_gate_20agr_ge_17tot": (20 * agr >= 17 * tot),
        "pearson_r": r_val,
        "epistemic_null_n_ge_5": tot >= 5,
        "per_family": per_family,
    }


def run_single_cve_reintro(repo_root: pathlib.Path, case: dict, timeout: int = 600) -> dict:
    case_id = str(case["case_id"])
    advisory_id = str(case["advisory_id"])
    patch_rel = str(case["patch"])
    expected_token = str(case["expected_witness_token"])
    test_regex = str(case["test_regex"])

    patch_path = repo_root / patch_rel
    patch_bytes = patch_path.read_bytes().replace(b"\r\n", b"\n")
    patch_sha256 = hashlib.sha256(patch_bytes).hexdigest()

    lean_ok, lean_detail = verify_lean_surrogate_compiled(repo_root, case)

    with tempfile.TemporaryDirectory(prefix=f"gotuf_reintro_{case_id}_") as td:
        tmp_root = pathlib.Path(td)
        copy_sandbox(repo_root, tmp_root)

        base_rc, base_out, base_bf = run_witness(
            repo_root=tmp_root,
            test_regex=test_regex,
            timeout=timeout,
        )
        if base_rc != 0 or base_bf:
            return {
                "case_id": case_id,
                "advisory_id": advisory_id,
                "patch": patch_rel,
                "patch_sha256": patch_sha256,
                "expected_witness_token": expected_token,
                "lean_surrogate_verified": lean_ok,
                "lean_surrogate_detail": lean_detail,
                "baseline_rc": base_rc,
                "reverted_rc": None,
                "verdict": "FAIL_CLEAN_BASELINE",
                "output_tail": base_out[-500:],
            }

        apply_proc = subprocess.run(
            ["git", "apply", "--whitespace=nowarn", str((tmp_root / patch_rel).resolve())],
            cwd=tmp_root / "third_party" / "go-tuf",
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        if apply_proc.returncode != 0:
            return {
                "case_id": case_id,
                "advisory_id": advisory_id,
                "patch": patch_rel,
                "patch_sha256": patch_sha256,
                "expected_witness_token": expected_token,
                "lean_surrogate_verified": lean_ok,
                "lean_surrogate_detail": lean_detail,
                "baseline_rc": base_rc,
                "reverted_rc": None,
                "verdict": "FAIL_PATCH_APPLY",
                "output_tail": (apply_proc.stdout + apply_proc.stderr)[-500:],
            }

        rev_rc, rev_out, rev_bf = run_witness(
            repo_root=tmp_root,
            test_regex=test_regex,
            timeout=timeout,
        )

    if rev_bf or "COMPILE_ERROR_NOT_WITNESS" in rev_out or rev_rc == 2:
        verdict = "COMPILE_ERROR_NOT_WITNESS"
    elif rev_rc == 0:
        verdict = "FAIL_SILENT_PASS_MIRAGE"
    elif expected_token in rev_out and lean_ok:
        verdict = "PASS_BUG_CAUGHT"
    elif not lean_ok:
        verdict = "FAIL_LEAN_SURROGATE_UNCOMPILED"
    else:
        verdict = "FAIL_MISSING_WITNESS_TOKEN"

    sanitized_tail = re.sub(
        r"(?:[A-Za-z]:\\+|/(?:tmp|var/folders|private/var/folders)/)[^\s'\"]*gotuf_reintro_[^\s'\"]*",
        "<TempDir>",
        rev_out[-400:],
    )
    sanitized_tail = re.sub(
        r"[A-Za-z]:\\+Users\\+[^\\\"\s]+\\+AppData\\+Local\\+Temp\\+[^\\\"\s]+",
        "<TempDir>",
        sanitized_tail,
    )
    return {
        "case_id": case_id,
        "advisory_id": advisory_id,
        "patch": patch_rel,
        "patch_sha256": patch_sha256,
        "expected_witness_token": expected_token,
        "lean_surrogate_verified": lean_ok,
        "lean_surrogate_detail": lean_detail,
        "baseline_rc": base_rc,
        "reverted_rc": rev_rc,
        "witness_token_matched": expected_token in rev_out and not rev_bf,
        "verdict": verdict,
        "output_tail": sanitized_tail,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Live Go parity + 8/8 isolated TempDir CVE-reintro runner")
    parser.add_argument("repo_root", nargs="?", default=".")
    parser.add_argument("--spec", default="artifacts/cve_reintro_spec.json")
    parser.add_argument("--timeout", type=int, default=600)
    parser.add_argument("--skip-parity", action="store_true")
    parser.add_argument("--write", default="", help="Optional output JSON path (default: stdout only)")
    parser.add_argument("--write-parity", default="", help="Optional parity report JSON path")
    parser.add_argument("--pretty", action="store_true")
    args = parser.parse_args(argv)

    repo_root = pathlib.Path(args.repo_root).resolve()
    spec_path = pathlib.Path(args.spec)
    if not spec_path.is_absolute():
        spec_path = repo_root / spec_path
    spec = json.loads(spec_path.read_text(encoding="utf-8"))

    before_snap = snapshot_tree(repo_root / "third_party" / "go-tuf")

    parity = None
    if not args.skip_parity:
        parity = run_live_parity(repo_root, timeout=args.timeout)

    cases_out = [run_single_cve_reintro(repo_root, c, timeout=args.timeout) for c in spec["cases"]]

    after_snap = snapshot_tree(repo_root / "third_party" / "go-tuf")
    live_unchanged = before_snap == after_snap

    caught = sum(1 for c in cases_out if c["verdict"] == "PASS_BUG_CAUGHT")
    silent_mirages = sum(1 for c in cases_out if c["verdict"] == "FAIL_SILENT_PASS_MIRAGE")
    compile_mirages = sum(1 for c in cases_out if c["verdict"] == "COMPILE_ERROR_NOT_WITNESS")
    total_cases = len(cases_out)
    u_curve_abort = bool(parity and parity["ok"] and caught < total_cases)

    report = {
        "schema_version": "1.0.0",
        "repo_root": ".",
        "target_root": "third_party/go-tuf",
        "cgo_enabled": 0,
        "goproxy": "off",
        "total_cases": total_cases,
        "passed_cases": caught,
        "silent_pass_mirages": silent_mirages,
        "compile_error_mirages": compile_mirages,
        "live_repo_unchanged": live_unchanged,
        "upstream_files_snapshotted": len(before_snap),
        "u_curve_divergence_detected": u_curve_abort,
        "parity": parity,
        "cases": cases_out,
        "ok": bool(
            live_unchanged
            and caught == total_cases
            and silent_mirages == 0
            and compile_mirages == 0
            and (parity is None or parity["ok"])
            and not u_curve_abort
        ),
    }

    indent = 2 if args.pretty else None
    text = json.dumps(report, indent=indent) + "\n"
    if args.write:
        wp = pathlib.Path(args.write)
        if not wp.is_absolute():
            wp = repo_root / wp
        wp.write_text(text, encoding="utf-8", newline="\n")
    if args.write_parity and parity is not None:
        pp = pathlib.Path(args.write_parity)
        if not pp.is_absolute():
            pp = repo_root / pp
        pp.write_text(json.dumps(parity, indent=2) + "\n", encoding="utf-8", newline="\n")

    sys.stdout.write(text)
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
