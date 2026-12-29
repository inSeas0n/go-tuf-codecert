#!/usr/bin/env python3
"""Defensive-only offline live audit of pinned theupdateframework/go-tuf v2.6.0 with dynamic embargo latch."""

from __future__ import annotations

import argparse
import json
import pathlib
import sys

_REPO_ROOT_STR = str(pathlib.Path(__file__).resolve().parent.parent)
if _REPO_ROOT_STR not in sys.path:
    sys.path.insert(0, _REPO_ROOT_STR)

from scripts.trust_audit import scan_go_forbidden  # noqa: E402

UPSTREAM_SECURITY_URL = "https://github.com/theupdateframework/go-tuf/security/advisories/new"
UPSTREAM_ADVISORIES_URL = "https://github.com/theupdateframework/go-tuf/security/advisories"

AUDIT_CHECKS = [
    ("01_cve_2026_23992_threshold_lt_1", "metadata/metadata.go", [
        "if roleThreshold < 1 {",
        "if len(roleKeyIDs) == 0 {",
    ]),
    ("02a_ghsa_3633_pkix_fingerprint_dedup", "metadata/metadata.go", [
        "pubBytes, err := x509.MarshalPKIXPublicKey(publicKey)",
        "pubFingerprint := sha256.Sum256(pubBytes)",
        "signingKeys[fingerprint] = true",
    ]),
    ("02b_ghsa_3633_unique_sig_keyids", "metadata/metadata.go", [
        "func checkUniqueSignatures(sigs []Signature) error",
        "if err := checkUniqueSignatures(allSignatures); err != nil {",
        "if err := checkUniqueSignatures(meta.Signatures); err != nil {",
    ]),
    ("03a_cve_2022_29173_timestamp_rollback", "metadata/trustedmetadata/trustedmetadata.go", [
        "if newTimestamp.Signed.Version < trusted.Timestamp.Signed.Version {",
        "if newTimestamp.Signed.Version == trusted.Timestamp.Signed.Version {",
        "if newSnapshotMeta.Version < snapshotMeta.Version {",
    ]),
    ("03a_cve_2022_29173_snapshot_targets_rollback", "metadata/trustedmetadata/trustedmetadata.go", [
        "if newFileInfo.Version < info.Version {",
        "if trusted.Snapshot.Signed.Version != snapshotMeta.Version {",
        "if newDelegate.Signed.Version != meta.Version {",
    ]),
    ("03b_cve_2022_29173_expiry_checks", "metadata/trustedmetadata/trustedmetadata.go", [
        "if trusted.Root.Signed.IsExpired(trusted.RefTime) {",
        "if trusted.Timestamp.Signed.IsExpired(trusted.RefTime) {",
        "if trusted.Snapshot.Signed.IsExpired(trusted.RefTime) {",
        "if newDelegate.Signed.IsExpired(trusted.RefTime) {",
    ]),
    ("04a_cve_2026_23991_checktype_safe_assert", "metadata/metadata.go", [
        'signed, ok := m["signed"].(map[string]any)',
        'signedType, ok := signed["_type"].(string)',
    ]),
    ("04b_cve_2026_24686_multirepo_reponame", "metadata/multirepo/multirepo.go", [
        "var validRepoNamePattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]*$`)",
        "func validateRepoName(name string) error",
    ]),
    ("04b_updater_cache_path_escape", "metadata/updater/updater.go", [
        'filepath.Join(update.cfg.LocalMetadataDir, fmt.Sprintf("%s.json", url.PathEscape(roleName)))',
        "filepath.Join(update.cfg.LocalTargetsDir, url.PathEscape(tf.Path))",
    ]),
    ("S1_ghsa_h95j_delegated_role_name_guard", "metadata/metadata.go", [
        "func ValidateDelegatedRoleName(name string) error",
        "if strings.EqualFold(name, top) {",
    ]),
    ("S2_ghsa_x8f5_unmarshal_exact_case", "metadata/marshal.go", [
        "func unmarshalExact(data []byte, v any) error",
        "if name != field && strings.EqualFold(name, field) {",
    ]),
    ("S3_ghsa_p9vg_cross_delegation_verified_pair", "metadata/updater/updater.go", [
        "func (update *Updater) cachedTargets(roleName, parentName string)",
        "if update.verified[pair] != current {",
    ]),
    ("S4_cve_2024_47534_ordered_delegation_roles", "metadata/metadata.go", [
        "func (role *Delegations) GetRolesForTarget(targetFilepath string) []RoleResult",
        "res = append(res, RoleResult{Name: r.Name, Terminating: r.Terminating})",
    ]),
]

AUDITED_GO_FILES = sorted({rel for _, rel, _ in AUDIT_CHECKS})


def run_live_audit(repo_root: pathlib.Path) -> dict:
    up = repo_root / "third_party" / "go-tuf"
    upstream_present = up.is_dir()
    findings: list[dict] = []
    checks_out: list[dict] = []

    if not upstream_present:
        findings.append({"id": "upstream_checkout", "file": "third_party/go-tuf", "reason": "missing_upstream_checkout"})

    for check_id, rel, required_snips in AUDIT_CHECKS:
        fpath = up / rel
        if not fpath.is_file():
            findings.append({"id": check_id, "file": rel, "reason": "missing_upstream_file"})
            checks_out.append({"id": check_id, "file": rel, "passed": False})
            continue
        text = fpath.read_bytes().replace(b"\r\n", b"\n").decode("utf-8")
        missing = [s for s in required_snips if s not in text]
        passed = len(missing) == 0
        checks_out.append({"id": check_id, "file": rel, "passed": passed, "missing": missing})
        if not passed:
            findings.append({"id": check_id, "file": rel, "reason": "missing_security_guard", "missing": missing})

    unsafe_hits: list[dict] = []
    for rel in AUDITED_GO_FILES:
        fpath = up / rel
        if fpath.is_file():
            src = fpath.read_bytes().replace(b"\r\n", b"\n").decode("utf-8")
            viols = scan_go_forbidden(src)
            if viols:
                unsafe_hits.append({"file": rel, "violations": viols})

    unpatched_count = len(findings)
    embargo = (not upstream_present) or (unpatched_count > 0)
    status = "EMBARGO_LOCAL_DISCLOSURE_PENDING" if embargo else "CLEAR_PUBLIC_PATCHED_UPSTREAM"

    return {
        "schema_version": "1.0.0",
        "mode": "defensive_offline_static_and_unit_audit",
        "target_repo": "https://github.com/theupdateframework/go-tuf",
        "target_version": "v2.6.0",
        "target_commit": "04f3122f8e27b8a2f73c521c6f3ae2282a7c043a",
        "ok": not embargo,
        "upstream_checkout_present": upstream_present,
        "status": status,
        "auto_embargo_latched": embargo,
        "unpatched_defects_found": unpatched_count,
        "ghsa_patched_verified": not embargo,
        "hf_export_allowed": not embargo,
        "upstream_security_reporting_url": UPSTREAM_SECURITY_URL,
        "upstream_advisories_url": UPSTREAM_ADVISORIES_URL,
        "checks_passed": sum(1 for c in checks_out if c["passed"]),
        "checks_total": len(checks_out),
        "audited_files_count": len(AUDITED_GO_FILES),
        "audited_files_go_unsafe_hits": len(unsafe_hits),
        "findings": findings,
        "checks": checks_out,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Defensive offline audit of pinned go-tuf v2.6.0")
    parser.add_argument("repo_root", nargs="?", default=".")
    parser.add_argument("--write", default="", help="Optional output path (default: stdout only)")
    parser.add_argument("--pretty", action="store_true")
    args = parser.parse_args(argv)

    repo_root = pathlib.Path(args.repo_root).resolve()
    rep = run_live_audit(repo_root)
    text = json.dumps(rep, indent=2 if args.pretty else None) + "\n"
    if args.write:
        wp = pathlib.Path(args.write)
        if not wp.is_absolute():
            wp = repo_root / wp
        wp.write_text(text, encoding="utf-8", newline="\n")
    sys.stdout.write(text)
    return 0 if not rep["auto_embargo_latched"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
