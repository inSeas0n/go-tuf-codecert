#!/usr/bin/env python3
"""Programmatic LF-canonical upstream pin & ConstellationCoreSingle.lean SHA-256 verifier."""

from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import sys

UPSTREAM_REPO = "https://github.com/theupdateframework/go-tuf"
UPSTREAM_MODULE = "github.com/theupdateframework/go-tuf/v2"
UPSTREAM_TAG = "v2.6.0"
UPSTREAM_COMMIT = "04f3122f8e27b8a2f73c521c6f3ae2282a7c043a"
UPSTREAM_LICENSE = "Apache-2.0"

AUDITED_UPSTREAM_FILES = [
    "metadata/metadata.go",
    "metadata/keys.go",
    "metadata/marshal.go",
    "metadata/types.go",
    "metadata/errors.go",
    "metadata/trustedmetadata/trustedmetadata.go",
    "metadata/updater/updater.go",
    "metadata/multirepo/multirepo.go",
    "metadata/config/config.go",
    "metadata/fetcher/fetcher.go",
    "go.mod",
    "go.sum",
    "LICENSE",
    "NOTICE",
    "SECURITY.md",
]

CONSTELLATION_CORE_SHA256 = "b9877e00382c81ca097945ea56baa6586d7295593c84e319533959b1c12d3c14"
CONSTELLATION_CORE_VERSION = "2.10.0"
CONSTELLATION_CORE_COMMIT = "22b9658b22cd99035c4888946ba5dae80d890b73"


def lf_sha256(path: pathlib.Path) -> tuple[str, int, int]:
    lf = path.read_bytes().replace(b"\r\n", b"\n")
    return hashlib.sha256(lf).hexdigest(), len(lf), len(lf.decode("utf-8").splitlines())


def build_upstream_pin(repo_root: pathlib.Path) -> dict:
    up = repo_root / "third_party" / "go-tuf"
    if not up.is_dir():
        raise FileNotFoundError(f"Missing read-only upstream pin directory: {up}")
    core_files: dict[str, dict] = {}
    for rel in AUDITED_UPSTREAM_FILES:
        fp = up / rel
        if not fp.is_file():
            raise FileNotFoundError(f"Missing upstream file: {rel}")
        sha, nbytes, nlines = lf_sha256(fp)
        core_files[rel] = {"sha256": sha, "bytes_lf": nbytes, "lines": nlines}
    return {
        "schema_version": "1.0.0",
        "upstream_repo": UPSTREAM_REPO,
        "upstream_module": UPSTREAM_MODULE,
        "tag": UPSTREAM_TAG,
        "commit": UPSTREAM_COMMIT,
        "license": UPSTREAM_LICENSE,
        "license_note": "go-tuf/v2 v2.6.0 ships Apache-2.0 (LICENSE + NOTICE); legacy go-tuf v1 used BSD/MIT.",
        "go_version_declared": "1.27",
        "local_path": "third_party/go-tuf",
        "hash_normalization": "LF (\\r\\n -> \\n)",
        "core_files": core_files,
    }


def build_constellation_pin(repo_root: pathlib.Path) -> dict:
    vp = repo_root / "lean" / "Vendor" / "ConstellationCoreSingle.lean"
    if not vp.is_file():
        raise FileNotFoundError(f"Missing vendored canon: {vp}")
    sha, nbytes, nlines = lf_sha256(vp)
    if sha != CONSTELLATION_CORE_SHA256:
        raise ValueError(f"ConstellationCoreSingle.lean SHA mismatch: got {sha}, expected {CONSTELLATION_CORE_SHA256}")
    return {
        "canon_name": "ConstellationCore",
        "version": CONSTELLATION_CORE_VERSION,
        "source_repo": "https://github.com/inSeas0n/constellation-core",
        "source_commit": CONSTELLATION_CORE_COMMIT,
        "source_path": "dist/ConstellationCoreSingle.lean",
        "vendored_path": "lean/Vendor/ConstellationCoreSingle.lean",
        "sha256": sha,
        "byte_length": nbytes,
        "loc": nlines,
        "pillars_consumed": [
            "ConstellationCore.ByteSec",
            "ConstellationCore.Protocol",
            "ConstellationCore.CertComb",
        ],
        "excluded_from_tier1_denominator": True,
        "verbatim_unmodified": True,
    }


def verify_pins(repo_root: pathlib.Path) -> dict:
    errors: list[str] = []
    up_pin_path = repo_root / "artifacts" / "upstream_pin.json"
    cc_pin_path = repo_root / "artifacts" / "constellation_core_pin.json"
    if not up_pin_path.is_file():
        errors.append("missing artifacts/upstream_pin.json")
    if not cc_pin_path.is_file():
        errors.append("missing artifacts/constellation_core_pin.json")
    if errors:
        return {"ok": False, "errors": errors}

    up_pin = json.loads(up_pin_path.read_text(encoding="utf-8"))
    cc_pin = json.loads(cc_pin_path.read_text(encoding="utf-8"))

    # Verify ConstellationCoreSingle.lean verbatim
    vp = repo_root / cc_pin["vendored_path"]
    if not vp.is_file():
        errors.append(f"missing {cc_pin['vendored_path']}")
    else:
        sha, nbytes, _ = lf_sha256(vp)
        if sha != CONSTELLATION_CORE_SHA256 or sha != cc_pin.get("sha256"):
            errors.append(f"constellation_core sha256 mismatch: {sha}")
        if nbytes != cc_pin.get("byte_length"):
            errors.append(f"constellation_core byte_length mismatch: {nbytes}")

    # Verify upstream files if third_party/go-tuf is present
    up = repo_root / "third_party" / "go-tuf"
    upstream_present = up.is_dir()
    files_verified = 0
    if upstream_present:
        for rel, meta in up_pin.get("core_files", {}).items():
            fp = up / rel
            if not fp.is_file():
                errors.append(f"missing upstream file {rel}")
                continue
            sha, nbytes, _ = lf_sha256(fp)
            if sha != meta["sha256"]:
                errors.append(f"upstream sha256 drift on {rel}: {sha} != {meta['sha256']}")
            if nbytes != meta["bytes_lf"]:
                errors.append(f"upstream bytes_lf drift on {rel}: {nbytes} != {meta['bytes_lf']}")
            files_verified += 1

    return {
        "ok": len(errors) == 0,
        "upstream_present": upstream_present,
        "upstream_files_verified": files_verified,
        "constellation_core_sha256": CONSTELLATION_CORE_SHA256,
        "errors": errors,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Pin and verify go-tuf v2.6.0 & ConstellationCoreSingle.lean")
    parser.add_argument("repo_root", nargs="?", default=".")
    parser.add_argument("--write", action="store_true", help="Write artifacts/upstream_pin.json and constellation_core_pin.json")
    parser.add_argument("--verify", action="store_true", help="Verify pinned digests on disk")
    parser.add_argument("--pretty", action="store_true")
    args = parser.parse_args(argv)

    repo_root = pathlib.Path(args.repo_root).resolve()
    if args.write:
        up_pin = build_upstream_pin(repo_root)
        cc_pin = build_constellation_pin(repo_root)
        (repo_root / "artifacts").mkdir(parents=True, exist_ok=True)
        (repo_root / "artifacts" / "upstream_pin.json").write_text(
            json.dumps(up_pin, indent=2) + "\n", encoding="utf-8", newline="\n"
        )
        (repo_root / "artifacts" / "constellation_core_pin.json").write_text(
            json.dumps(cc_pin, indent=2) + "\n", encoding="utf-8", newline="\n"
        )
        res = {"ok": True, "wrote": ["artifacts/upstream_pin.json", "artifacts/constellation_core_pin.json"], "upstream_files": len(up_pin["core_files"])}
        sys.stdout.write(json.dumps(res, indent=2 if args.pretty else None) + "\n")
        return 0

    res = verify_pins(repo_root)
    sys.stdout.write(json.dumps(res, indent=2 if args.pretty else None) + "\n")
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
