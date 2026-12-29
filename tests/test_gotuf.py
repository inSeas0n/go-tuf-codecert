#!/usr/bin/env python3
"""End-to-end verification test suite for GoTufCodeCert (theupdateframework/go-tuf v2.6.0)."""

from __future__ import annotations

import hashlib
import json
import pathlib
import re
import subprocess
import tempfile

import yaml

from scripts.audit_live_gotuf import run_live_audit
from scripts.pin_upstream import CONSTELLATION_CORE_SHA256, verify_pins
from scripts.trust_audit import (
    audit_boundary,
    run_self_test,
    scan_go_forbidden,
    scan_lean_forbidden,
    scan_python_ast_forbidden,
    strip_lean_comments_and_strings,
)

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent

ALLOWED_PUBLIC_CODECERT_SLUGS = {
    "go-tuf-codecert",
    "coredns-codecert",
    "traefik-codecert",
    "argocd-codecert",
    "nats-codecert",
    "caddy-codecert",
    "libcrux-codecert",
    "wasmtime-codecert",
}

WORKSTATION_PATH_RE = re.compile(
    r"(?:[A-Za-z]:[/\\]+(?:Us"
    + r"ers|Anti"
    + r"gravity)|App"
    + r"Data[/\\]+Local[/\\]+Temp|\bj"
    + r"dend\b)",
    re.IGNORECASE,
)
CODECERT_SLUG_RE = re.compile(r"\b[a-z0-9_-]+-codecert\b")


def _load_yaml(text: str) -> dict:
    return yaml.safe_load(text)


def test_upstream_pin_and_live_sha256() -> None:
    pin = json.loads((REPO_ROOT / "artifacts" / "upstream_pin.json").read_text(encoding="utf-8"))
    assert pin["upstream_repo"] == "https://github.com/theupdateframework/go-tuf"
    assert pin["upstream_module"] == "github.com/theupdateframework/go-tuf/v2"
    assert pin["tag"] == "v2.6.0"
    assert pin["commit"] == "04f3122f8e27b8a2f73c521c6f3ae2282a7c043a"
    assert pin["license"] == "Apache-2.0"
    assert len(pin["core_files"]) >= 12

    res = verify_pins(REPO_ROOT)
    assert res["ok"] is True, f"Pin verification failed: {res}"
    up = REPO_ROOT / "third_party" / "go-tuf"
    for rel, meta in pin["core_files"].items():
        assert re.fullmatch(r"[0-9a-f]{64}", meta["sha256"])
        if up.is_dir():
            lf_bytes = (up / rel).read_bytes().replace(b"\r\n", b"\n")
            assert hashlib.sha256(lf_bytes).hexdigest() == meta["sha256"], f"SHA-256 drift on {rel}"


def test_constellation_core_vendor_pin_verbatim() -> None:
    pin = json.loads((REPO_ROOT / "artifacts" / "constellation_core_pin.json").read_text(encoding="utf-8"))
    vendor_path = REPO_ROOT / pin["vendored_path"]
    assert vendor_path.is_file()
    raw_lf = vendor_path.read_bytes().replace(b"\r\n", b"\n")
    assert hashlib.sha256(raw_lf).hexdigest() == CONSTELLATION_CORE_SHA256
    assert hashlib.sha256(raw_lf).hexdigest() == pin["sha256"]
    assert pin["excluded_from_tier1_denominator"] is True
    assert pin["verbatim_unmodified"] is True


def test_lean_zero_choice_and_palomar_pins() -> None:
    comp = json.loads((REPO_ROOT / "comparator.json").read_text(encoding="utf-8"))
    comp_sub = json.loads((REPO_ROOT / "comparator" / "go-tuf.json").read_text(encoding="utf-8"))
    assert comp == comp_sub
    assert comp["lake_dir"] == "lean"
    assert comp["solution_module"] == "GoTufCodeCert"
    assert comp["lean_toolchain"] == "leanprover/lean4:v4.37.0"
    assert comp["permitted_axioms"] == ["propext"]
    assert len(comp["theorem_names"]) == 39
    assert len(comp["paranoid_kernel_receipt"]["kernels_passed"]) == 5

    chal_txt = (REPO_ROOT / "lean" / "Challenge.lean").read_text(encoding="utf-8")
    assert chal_txt.splitlines()[0].strip() == "import GoTufCodeCert"
    chal_thms = re.findall(r"^#print axioms\s+([A-Za-z0-9_.']+)", chal_txt, flags=re.MULTILINE)
    assert chal_thms == comp["theorem_names"]
    chal_info = [ln for ln in chal_txt.splitlines() if ln.strip().startswith("/-- info:")]
    assert len(chal_info) == 39
    for line in chal_info:
        assert "Classical.choice" not in line
        assert "Quot.sound" not in line
        assert "sorryAx" not in line
        assert ("does not depend on any axioms" in line) or ("depends on axioms: [propext]" in line)

    va_txt = (REPO_ROOT / "lean" / "VerifyAxioms.lean").read_text(encoding="utf-8")
    va_info = [ln for ln in va_txt.splitlines() if ln.strip().startswith("/-- info:")]
    assert len(va_info) == 45
    zero_ax = sum(1 for ln in va_info if "does not depend on any axioms" in ln)
    propext_only = sum(1 for ln in va_info if "depends on axioms: [propext]" in ln)
    assert zero_ax == 33 and propext_only == 12
    for line in va_info:
        assert "Classical.choice" not in line
        assert "Quot.sound" not in line
        assert "sorryAx" not in line


def test_lean_neg_controls_case_safe_and_count() -> None:
    neg_dir = REPO_ROOT / "lean" / "neg"
    assert neg_dir.is_dir()
    files = sorted(p.name for p in neg_dir.glob("*.lean"))
    assert len(files) == 6
    assert [name for name in files if name.startswith("Neg")] == []
    assert all(name.startswith("neg_") for name in files)


def test_golden_vectors_and_go_parity_locks() -> None:
    gv = json.loads((REPO_ROOT / "artifacts" / "golden_vectors.json").read_text(encoding="utf-8"))
    assert gv["total_vectors"] == 80
    assert len(gv["vectors"]) == 80
    assert gv["family_count"] == 4
    assert gv["vectors_per_family"] == 20

    seen_ids: set[str] = set()
    per_fam: dict[str, dict[str, int]] = {}
    for v in gv["vectors"]:
        assert v["id"] not in seen_ids
        seen_ids.add(v["id"])
        bucket = per_fam.setdefault(v["family"], {"total": 0, "accept": 0, "reject": 0})
        bucket["total"] += 1
        bucket["accept" if v["expected"] else "reject"] += 1
    assert len(per_fam) == 4
    assert all(b["total"] == 20 and b["accept"] == 10 and b["reject"] == 10 for b in per_fam.values())

    parity = json.loads((REPO_ROOT / "artifacts" / "go_parity_report.json").read_text(encoding="utf-8"))
    assert parity["ok"] is True
    assert parity["total_vectors"] == 80
    assert parity["agreed_vectors"] == 80
    assert parity["pearson_r"] == 1.0
    assert parity["integer_gate_20agr_ge_17tot"] is True
    assert 20 * parity["agreed_vectors"] >= 17 * parity["total_vectors"]

    for rel in ("README.md", "llms.txt", "docs/REPORT.md", "formalization.yaml"):
        txt = (REPO_ROOT / rel).read_text(encoding="utf-8")
        assert "80" in txt, f"total_vectors 80 missing in {rel}"


def test_cve_reintro_and_rc_receipt_consistency() -> None:
    spec = json.loads((REPO_ROOT / "artifacts" / "cve_reintro_spec.json").read_text(encoding="utf-8"))
    rep = json.loads((REPO_ROOT / "artifacts" / "cve_reintro_report.json").read_text(encoding="utf-8"))
    rc_rec = json.loads((REPO_ROOT / "artifacts" / "rc_cve_reintro_receipt.json").read_text(encoding="utf-8"))

    assert len(spec["cases"]) == 8
    assert rep["ok"] is True
    assert rep["passed_cases"] == 8
    assert rep["total_cases"] == 8
    assert rep["silent_pass_mirages"] == 0
    assert rep["compile_error_mirages"] == 0
    assert rep["live_repo_unchanged"] is True
    assert rep["u_curve_divergence_detected"] is False

    assert rc_rec["live_repo_unchanged"] is True
    assert len(rc_rec["cases"]) == 8
    assert all(c["verdict"] == "PASS_BUG_CAUGHT" for c in rc_rec["cases"])

    seen_tokens: set[str] = set()
    for c in spec["cases"]:
        tok = c["expected_witness_token"]
        assert tok.startswith("WITNESS_TUF_") and tok not in seen_tokens
        seen_tokens.add(tok)
        pbytes = (REPO_ROOT / c["patch"]).read_bytes().replace(b"\r\n", b"\n")
        assert hashlib.sha256(pbytes).hexdigest() == c["patch_sha256"]

    # Check BugInjection witness.json consistency
    hist_dir = REPO_ROOT / "lean" / "GoTufCodeCert" / "BugInjection" / "Historical"
    spec_by_id = {c["case_id"]: c for c in spec["cases"]}
    for slot_dir in sorted(p for p in hist_dir.iterdir() if p.is_dir()):
        wmeta = json.loads((slot_dir / "witness.json").read_text(encoding="utf-8"))
        for sub in wmeta["sub_cases"]:
            sc = spec_by_id[sub["case_id"]]
            assert sub["patch_sha256"] == sc["patch_sha256"]
            assert sub["witness_token"] == sc["expected_witness_token"]


def test_trust_audit_self_test_and_dual_tcb_boundary() -> None:
    st = run_self_test()
    assert st["ok"] is True
    assert st["passed"] is True
    assert st["checks_passed"] == st["checks_total"] >= 10

    live = audit_boundary(REPO_ROOT, tier1_max_pct=5.0)
    saved = json.loads((REPO_ROOT / "artifacts" / "trust_boundary_report.json").read_text(encoding="utf-8"))
    assert live["ok"] is True
    assert live["tier1_gate_pass"] is True
    assert live["strata_4_project_owned"]["tier1_owned_pct"] <= 5.0
    assert live["strata_4_project_owned"]["partition_sum_exact"] is True
    assert live["violations"] == []
    assert live["strata_4_project_owned"] == saved["strata_4_project_owned"]
    assert live["strata_5_full_repo"] == saved["strata_5_full_repo"]
    assert live["theorems"] == saved["theorems"]

    # Hard-negative scanner unit assertions
    assert scan_go_forbidden('package p\nimport "\\x75nsafe"\n')
    assert scan_lean_forbidden('def bad : String := s!"val = {sorry}"\n')
    assert scan_lean_forbidden('def bad2 : String := s!"a {s!"b {sorry}"}"\n')
    assert scan_lean_forbidden('def ok : String := s!"a \\{sorry}"\n') == []
    assert any("builtins.eval" in detail for _, detail in scan_python_ast_forbidden('a = eval\nb = a\nb("1")\n'))


def test_live_audit_and_fail_closed_embargo_wall() -> None:
    saved = json.loads((REPO_ROOT / "artifacts" / "live_audit_report.json").read_text(encoding="utf-8"))
    assert saved["status"] == "CLEAR_PUBLIC_PATCHED_UPSTREAM"
    assert saved["auto_embargo_latched"] is False
    assert saved["unpatched_defects_found"] == 0
    assert saved["audited_files_go_unsafe_hits"] == 0

    if (REPO_ROOT / "third_party" / "go-tuf").is_dir():
        live = run_live_audit(REPO_ROOT)
        assert live["status"] == "CLEAR_PUBLIC_PATCHED_UPSTREAM"
        assert live["auto_embargo_latched"] is False
        assert live["checks"] == saved["checks"]

    # Unmocked fail-closed embargo test on empty TemporaryDirectory
    with tempfile.TemporaryDirectory(prefix="gotuf_embargo_") as td:
        rep = run_live_audit(pathlib.Path(td))
        assert rep["ok"] is False
        assert rep["auto_embargo_latched"] is True
        assert rep["status"] == "EMBARGO_LOCAL_DISCLOSURE_PENDING"
        assert rep["unpatched_defects_found"] > 0


def test_formalization_yaml_report_theorems_and_ux_budgets() -> None:
    fy = _load_yaml((REPO_ROOT / "formalization.yaml").read_text(encoding="utf-8"))
    assert fy["version"] == "v0.4"
    assert fy["automation"]["lake_dir"] == "lean"
    assert fy["automation"]["golden_vectors"] == 80
    assert fy["automation"]["lean_neg_files"] == 6
    for mr in fy["status"]["main_results"]:
        decl = mr["declaration"]
        f_txt = strip_lean_comments_and_strings((REPO_ROOT / mr["file"]).read_text(encoding="utf-8"))
        short_name = decl.rsplit(".", 1)[-1]
        assert re.search(rf"\btheorem\s+{re.escape(short_name)}\b", f_txt), f"{decl} missing in {mr['file']}"

    # Every backticked GoTufCodeCert theorem identifier in docs/REPORT.md must appear in VerifyAxioms.lean
    va_txt = (REPO_ROOT / "lean" / "VerifyAxioms.lean").read_text(encoding="utf-8")
    va_thms = set(re.findall(r"^#print axioms\s+([A-Za-z0-9_.']+)", va_txt, flags=re.MULTILINE))
    va_short = {t.rsplit(".", 1)[-1] for t in va_thms}
    rep_txt = (REPO_ROOT / "docs" / "REPORT.md").read_text(encoding="utf-8")
    for ident in re.findall(r"`(GoTufCodeCert\.[A-Za-z0-9_.']+)`", rep_txt):
        leaf = ident.rsplit(".", 1)[-1]
        if leaf != "lean" and not leaf[0].isupper():
            assert ident in va_thms or leaf in va_short, f"Stale theorem ref in docs/REPORT.md: {ident}"

    assert len((REPO_ROOT / "llms.txt").read_bytes()) <= 2560
    assert len((REPO_ROOT / "AGENTS.md").read_bytes()) <= 2048
    assert len((REPO_ROOT / "README.md").read_bytes()) <= 12288
    assert (REPO_ROOT / "assets" / "hero-light.svg").is_file()
    assert (REPO_ROOT / "assets" / "hero-dark.svg").is_file()
    sec_txt = (REPO_ROOT / "SECURITY.md").read_text(encoding="utf-8")
    assert "https://github.com/theupdateframework/go-tuf/security/advisories/new" in sec_txt
    assert "third_party/" not in sec_txt

    zen = json.loads((REPO_ROOT / ".zenodo.json").read_text(encoding="utf-8"))
    cm = json.loads((REPO_ROOT / "codemeta.json").read_text(encoding="utf-8"))
    cff = _load_yaml((REPO_ROOT / "CITATION.cff").read_text(encoding="utf-8"))
    assert zen["version"] == cm["version"] == cff["version"] == "1.0.0"
    assert zen["title"] == cff["title"]
    assert cm["datePublished"] == cm["dateModified"] == str(cff["date-released"])


def test_zero_workstation_path_or_embargo_slug_leaks() -> None:
    # Negative self-check on JSON-escaped workstation path
    synthetic_leak = json.dumps({"repo_root": "C:\\Anti" + "gravity\\secret"})
    assert WORKSTATION_PATH_RE.search(synthetic_leak) is not None

    proc = subprocess.run(
        ["git", "ls-files"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    tracked = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
    assert tracked, "git ls-files returned empty list"
    for rel in tracked:
        p = REPO_ROOT / rel
        if not p.is_file() or p.suffix in {".png", ".jpg", ".webp", ".pdf"}:
            continue
        txt = p.read_text(encoding="utf-8", errors="replace")
        assert WORKSTATION_PATH_RE.search(txt) is None, f"Workstation path leak in {rel}"
        assert ("analyt" + "ica.gg") not in txt.lower(), f"Forbidden domain in {rel}"
        for m in CODECERT_SLUG_RE.finditer(txt):
            slug = m.group(0)
            assert slug in ALLOWED_PUBLIC_CODECERT_SLUGS, f"Unallowlisted codecert slug {slug!r} in {rel}"
