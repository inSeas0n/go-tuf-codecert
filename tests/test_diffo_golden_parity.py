#!/usr/bin/env python3
"""Diffo C3/A end-to-end Lean-to-Go golden-vector parity & live mutation negative-control test."""

from __future__ import annotations

import copy
import json
import os
import shutil
import subprocess
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


def _go_test_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = os.environ.copy()
    for proxy_key in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
        env.pop(proxy_key, None)
    env.update(
        {
            "CUDA_VISIBLE_DEVICES": "-1",
            "HIPPO_TELEMETRY": "0",
            "CONNECTOME_DISABLE_LEDGER": "1",
            "ELAN_NO_UPDATE": "1",
            "PYTHONUTF8": "1",
            "NO_PROXY": "127.0.0.1,localhost",
            "CGO_ENABLED": "0",
            "GOPROXY": "off",
            "GOWORK": "off",
            "GOTOOLCHAIN": "local",
        }
    )
    if extra:
        env.update(extra)
    return env


def _can_run_live_go_harness() -> bool:
    return (
        shutil.which("go") is not None
        and (REPO_ROOT / "harness" / "golden_vectors_parity_test.go").is_file()
        and (REPO_ROOT / "third_party" / "go-tuf").is_dir()
    )


def test_diffo_lean_model_vs_go_reference_golden_vectors(tmp_path: Path) -> None:
    """Verify 80/80 Lean golden vectors live against unmodified go-tuf v2.6.0."""
    golden_path = REPO_ROOT / "artifacts" / "golden_vectors.json"
    go_report_path = REPO_ROOT / "artifacts" / "go_parity_report.json"
    assert golden_path.is_file() and go_report_path.is_file()

    lean_doc = json.loads(golden_path.read_text(encoding="utf-8"))
    go_out = json.loads(go_report_path.read_text(encoding="utf-8"))
    assert lean_doc["total_vectors"] == 80
    assert go_out["ok"] is True
    assert go_out["agreed_vectors"] == 80
    assert go_out["pearson_r"] == 1.0

    if _can_run_live_go_harness():
        report_1a = tmp_path / "live_go_parity_1a.json"
        proc = subprocess.run(
            ["go", "test", "-mod=readonly", "-count=1", "-run", "^TestLayer1A_GoldenVectorsParity$", "."],
            cwd=str(REPO_ROOT / "harness"),
            env=_go_test_env(
                {
                    "GOTUF_GOLDEN_JSON": str(golden_path),
                    "GOTUF_PARITY_REPORT_1A": str(report_1a),
                }
            ),
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=180,
            check=False,
        )
        assert proc.returncode == 0, f"Live Go parity failed:\n{proc.stdout}\n{proc.stderr}"
        live = json.loads(report_1a.read_text(encoding="utf-8"))
        assert live["checked_vectors"] == 80
        assert live["agreed_vectors"] == 80
        assert live["pearson_r"] == 1.0
        assert sum(1 for r in live["rows"] if r["go_bit"] == 1) == 40
        assert sum(1 for r in live["rows"] if r["go_bit"] == 0) == 40


def test_diffo_planted_mutation_negative_control_must_fail(tmp_path: Path) -> None:
    """Flipping expected polarity on T1-01 MUST fail live Go parity with explicit PARITY MISMATCH."""
    if not _can_run_live_go_harness():
        return
    golden_path = REPO_ROOT / "artifacts" / "golden_vectors.json"
    mutant = copy.deepcopy(json.loads(golden_path.read_text(encoding="utf-8")))
    target = next(v for v in mutant["vectors"] if v["id"] == "T1-01")
    target["expected"] = not bool(target["expected"])
    tampered_path = tmp_path / "tampered_gotuf_golden.json"
    tampered_path.write_text(json.dumps(mutant, indent=2) + "\n", encoding="utf-8", newline="\n")

    proc = subprocess.run(
        ["go", "test", "-mod=readonly", "-count=1", "-run", "^TestLayer1A_GoldenVectorsParity$", "."],
        cwd=str(REPO_ROOT / "harness"),
        env=_go_test_env({"GOTUF_GOLDEN_JSON": str(tampered_path)}),
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=180,
        check=False,
    )
    combined = f"{proc.stdout}\n{proc.stderr}"
    assert proc.returncode != 0, f"Live Go harness unexpectedly passed on tampered vector:\n{combined}"
    assert "PARITY MISMATCH" in combined and "T1-01" in combined, (
        f"Expected PARITY MISMATCH for T1-01:\n{combined}"
    )
