import GoTufCodeCert

/-
  EmitGoldenVectors.lean — Deterministic Lean 4.37.0 Golden Vector Emitter (80 Unique Rows = 20/Family)
  Supports `--stdout` (emitting exact JSON with single trailing LF to stdout) or writing
  `../artifacts/golden_vectors.json` directly. Zero `partial`, zero Mathlib, zero sorryAx.
-/

open GoTufCodeCert.Spec.Threshold
open GoTufCodeCert.Spec.KeyQuorum
open GoTufCodeCert.Spec.FreshnessRollback
open GoTufCodeCert.Spec.ParseAndCache

private def bstr (b : Bool) : String :=
  if b then "true" else "false"

private def escapeJsonChar (c : Char) : String :=
  if c == '"' then "\\\""
  else if c == '\\' then "\\\\"
  else String.singleton c

private def escapeJsonStr (s : String) : String :=
  String.join (s.toList.map escapeJsonChar)

private def qstr (s : String) : String :=
  "\"" ++ escapeJsonStr s ++ "\""

private def strBytes (s : String) : List Nat :=
  s.toList.map (fun c => c.toNat)

private def delegatorStr : DelegatorKind → String
  | .root => "root"
  | .targetsStandard => "targets_standard"
  | .targetsSuccinct => "targets_succinct"

private def intJson (z : Int) : String :=
  toString z

private def mkRow (id family advisory label : String) (expected : Bool) (paramsJson : String) : String :=
  "    {" ++
    "\"id\": " ++ qstr id ++ ", " ++
    "\"family\": " ++ qstr family ++ ", " ++
    "\"advisory\": " ++ qstr advisory ++ ", " ++
    "\"label\": " ++ qstr label ++ ", " ++
    "\"expected\": " ++ bstr expected ++ ", " ++
    "\"params\": {" ++ paramsJson ++ "}" ++
  "}"

private def f1Rows : List String :=
  let cases : List (String × String × String × DelegatePolicy) := [
    ("T1-01", "root_timestamp_t1_1of1", "timestamp",
      { delegator := .root, roleExists := true, roleNameValid := true, roleKeyIds := [1], threshold := 1, verifiedDistinctPubKeys := 1, uniqueSigKeyIds := true }),
    ("T1-02", "root_snapshot_t1_1of2", "snapshot",
      { delegator := .root, roleExists := true, roleNameValid := true, roleKeyIds := [1, 2], threshold := 1, verifiedDistinctPubKeys := 1, uniqueSigKeyIds := true }),
    ("T1-03", "root_targets_t2_2of2", "targets",
      { delegator := .root, roleExists := true, roleNameValid := true, roleKeyIds := [1, 2], threshold := 2, verifiedDistinctPubKeys := 2, uniqueSigKeyIds := true }),
    ("T1-04", "root_self_t2_2of3", "root",
      { delegator := .root, roleExists := true, roleNameValid := true, roleKeyIds := [1, 2, 3], threshold := 2, verifiedDistinctPubKeys := 2, uniqueSigKeyIds := true }),
    ("T1-05", "root_targets_t3_3of3", "targets",
      { delegator := .root, roleExists := true, roleNameValid := true, roleKeyIds := [1, 2, 3], threshold := 3, verifiedDistinctPubKeys := 3, uniqueSigKeyIds := true }),
    ("T1-06", "deleg_role_a_t1_1of1", "role-a",
      { delegator := .targetsStandard, roleExists := true, roleNameValid := true, roleKeyIds := [1], threshold := 1, verifiedDistinctPubKeys := 1, uniqueSigKeyIds := true }),
    ("T1-07", "deleg_role_b_t2_2of2", "role-b",
      { delegator := .targetsStandard, roleExists := true, roleNameValid := true, roleKeyIds := [1, 2], threshold := 2, verifiedDistinctPubKeys := 2, uniqueSigKeyIds := true }),
    ("T1-08", "deleg_role_c_t2_3of3", "role-c",
      { delegator := .targetsStandard, roleExists := true, roleNameValid := true, roleKeyIds := [1, 2, 3], threshold := 2, verifiedDistinctPubKeys := 3, uniqueSigKeyIds := true }),
    ("T1-09", "succinct_bin0_t1_1of1", "bin-0",
      { delegator := .targetsSuccinct, roleExists := true, roleNameValid := true, roleKeyIds := [1], threshold := 1, verifiedDistinctPubKeys := 1, uniqueSigKeyIds := true }),
    ("T1-10", "succinct_bin1_t2_2of2", "bin-1",
      { delegator := .targetsSuccinct, roleExists := true, roleNameValid := true, roleKeyIds := [1, 2], threshold := 2, verifiedDistinctPubKeys := 2, uniqueSigKeyIds := true }),
    ("T1-11", "reject_root_timestamp_threshold_0_unsigned", "timestamp",
      { delegator := .root, roleExists := true, roleNameValid := true, roleKeyIds := [1], threshold := 0, verifiedDistinctPubKeys := 0, uniqueSigKeyIds := true }),
    ("T1-12", "reject_root_targets_threshold_0_with_1sig", "targets",
      { delegator := .root, roleExists := true, roleNameValid := true, roleKeyIds := [1, 2], threshold := 0, verifiedDistinctPubKeys := 1, uniqueSigKeyIds := true }),
    ("T1-13", "reject_root_snapshot_threshold_neg1", "snapshot",
      { delegator := .root, roleExists := true, roleNameValid := true, roleKeyIds := [1], threshold := -1, verifiedDistinctPubKeys := 0, uniqueSigKeyIds := true }),
    ("T1-14", "reject_root_targets_threshold_neg5_with_2sigs", "targets",
      { delegator := .root, roleExists := true, roleNameValid := true, roleKeyIds := [1, 2], threshold := -5, verifiedDistinctPubKeys := 2, uniqueSigKeyIds := true }),
    ("T1-15", "reject_deleg_role_a_threshold_0", "role-a",
      { delegator := .targetsStandard, roleExists := true, roleNameValid := true, roleKeyIds := [1], threshold := 0, verifiedDistinctPubKeys := 0, uniqueSigKeyIds := true }),
    ("T1-16", "reject_deleg_role_b_threshold_neg1", "role-b",
      { delegator := .targetsStandard, roleExists := true, roleNameValid := true, roleKeyIds := [1], threshold := -1, verifiedDistinctPubKeys := 0, uniqueSigKeyIds := true }),
    ("T1-17", "reject_deleg_role_c_threshold_neg2_1sig", "role-c",
      { delegator := .targetsStandard, roleExists := true, roleNameValid := true, roleKeyIds := [1, 2], threshold := -2, verifiedDistinctPubKeys := 1, uniqueSigKeyIds := true }),
    ("T1-18", "reject_succinct_bin0_threshold_0", "bin-0",
      { delegator := .targetsSuccinct, roleExists := true, roleNameValid := true, roleKeyIds := [1], threshold := 0, verifiedDistinctPubKeys := 0, uniqueSigKeyIds := true }),
    ("T1-19", "reject_root_timestamp_empty_keyids", "timestamp",
      { delegator := .root, roleExists := true, roleNameValid := true, roleKeyIds := [], threshold := 1, verifiedDistinctPubKeys := 0, uniqueSigKeyIds := true }),
    ("T1-20", "reject_deleg_missing_role", "missing-role",
      { delegator := .targetsStandard, roleExists := false, roleNameValid := true, roleKeyIds := [1], threshold := 1, verifiedDistinctPubKeys := 1, uniqueSigKeyIds := true })
  ]
  cases.map fun (id, lbl, rname, p) =>
    let exp := verifyDelegateThreshold p
    let params :=
      "\"delegator\": " ++ qstr (delegatorStr p.delegator) ++ ", " ++
      "\"role_name\": " ++ qstr rname ++ ", " ++
      "\"role_exists\": " ++ bstr p.roleExists ++ ", " ++
      "\"key_count\": " ++ toString p.roleKeyIds.length ++ ", " ++
      "\"threshold\": " ++ intJson p.threshold ++ ", " ++
      "\"valid_sigs\": " ++ toString p.verifiedDistinctPubKeys
    mkRow id "01_cve_2026_23992_zero_threshold" "CVE-2026-23992" lbl exp params

private def f2Rows : List String :=
  let cases : List (String × String × List KeyBinding × List SigEntry × List Nat × Int × String) := [
    ("T2-01", "valid_1of1_ed25519", [{ keyId := 1, pubKeyFp := 1 }], [{ keyId := 1, sigValid := true }], [1], 1, "ed25519_1of1"),
    ("T2-02", "valid_1of1_ecdsa_p256", [{ keyId := 1, pubKeyFp := 1 }], [{ keyId := 1, sigValid := true }], [1], 1, "ecdsa_1of1"),
    ("T2-03", "valid_1of2_distinct_ecdsa", [{ keyId := 1, pubKeyFp := 1 }, { keyId := 2, pubKeyFp := 2 }], [{ keyId := 1, sigValid := true }], [1, 2], 1, "ecdsa_1of2"),
    ("T2-04", "valid_2of2_distinct_ecdsa", [{ keyId := 1, pubKeyFp := 1 }, { keyId := 2, pubKeyFp := 2 }], [{ keyId := 1, sigValid := true }, { keyId := 2, sigValid := true }], [1, 2], 2, "ecdsa_2of2"),
    ("T2-05", "valid_2of2_mixed_ed25519_ecdsa", [{ keyId := 1, pubKeyFp := 1 }, { keyId := 2, pubKeyFp := 2 }], [{ keyId := 1, sigValid := true }, { keyId := 2, sigValid := true }], [1, 2], 2, "mixed_2of2"),
    ("T2-06", "valid_2of3_distinct_keys", [{ keyId := 1, pubKeyFp := 1 }, { keyId := 2, pubKeyFp := 2 }, { keyId := 3, pubKeyFp := 3 }], [{ keyId := 1, sigValid := true }, { keyId := 3, sigValid := true }], [1, 2, 3], 2, "ecdsa_2of3"),
    ("T2-07", "valid_3of3_distinct_keys", [{ keyId := 1, pubKeyFp := 1 }, { keyId := 2, pubKeyFp := 2 }, { keyId := 3, pubKeyFp := 3 }], [{ keyId := 1, sigValid := true }, { keyId := 2, sigValid := true }, { keyId := 3, sigValid := true }], [1, 2, 3], 3, "ecdsa_3of3"),
    ("T2-08", "valid_2of2_with_extra_distinct_alias", [{ keyId := 1, pubKeyFp := 1 }, { keyId := 2, pubKeyFp := 1 }, { keyId := 3, pubKeyFp := 2 }], [{ keyId := 1, sigValid := true }, { keyId := 2, sigValid := true }, { keyId := 3, sigValid := true }], [1, 2, 3], 2, "alias_plus_second_key"),
    ("T2-09", "valid_1of2_first_bad_second_good", [{ keyId := 1, pubKeyFp := 1 }, { keyId := 2, pubKeyFp := 2 }], [{ keyId := 1, sigValid := false }, { keyId := 2, sigValid := true }], [1, 2], 1, "bad_plus_good_t1"),
    ("T2-10", "valid_2of3_one_bad_two_good", [{ keyId := 1, pubKeyFp := 1 }, { keyId := 2, pubKeyFp := 2 }, { keyId := 3, pubKeyFp := 3 }], [{ keyId := 1, sigValid := false }, { keyId := 2, sigValid := true }, { keyId := 3, sigValid := true }], [1, 2, 3], 2, "one_bad_two_good_t2"),
    ("T2-11", "reject_same_ecdsa_two_keyids_t2", [{ keyId := 1, pubKeyFp := 1 }, { keyId := 2, pubKeyFp := 1 }], [{ keyId := 1, sigValid := true }, { keyId := 2, sigValid := true }], [1, 2], 2, "same_ecdsa_2keyids_t2"),
    ("T2-12", "reject_same_ecdsa_three_keyids_t2", [{ keyId := 1, pubKeyFp := 1 }, { keyId := 2, pubKeyFp := 1 }, { keyId := 3, pubKeyFp := 1 }], [{ keyId := 1, sigValid := true }, { keyId := 2, sigValid := true }, { keyId := 3, sigValid := true }], [1, 2, 3], 2, "same_ecdsa_3keyids_t2"),
    ("T2-13", "reject_two_pubkeys_three_keyids_t3", [{ keyId := 1, pubKeyFp := 1 }, { keyId := 2, pubKeyFp := 1 }, { keyId := 3, pubKeyFp := 2 }], [{ keyId := 1, sigValid := true }, { keyId := 2, sigValid := true }, { keyId := 3, sigValid := true }], [1, 2, 3], 3, "two_pub_three_id_t3"),
    ("T2-14", "reject_same_ed25519_two_keyids_t2", [{ keyId := 1, pubKeyFp := 1 }, { keyId := 2, pubKeyFp := 1 }], [{ keyId := 1, sigValid := true }, { keyId := 2, sigValid := true }], [1, 2], 2, "same_ed25519_2keyids_t2"),
    ("T2-15", "reject_single_distinct_key_short_t2", [{ keyId := 1, pubKeyFp := 1 }, { keyId := 2, pubKeyFp := 2 }], [{ keyId := 1, sigValid := true }], [1, 2], 2, "short_quorum_1of2_t2"),
    ("T2-16", "reject_dup_sig_keyid_twice_t1", [{ keyId := 1, pubKeyFp := 1 }], [{ keyId := 1, sigValid := true }, { keyId := 1, sigValid := true }], [1], 1, "dup_sig_keyid_2x_t1"),
    ("T2-17", "reject_dup_sig_keyid_thrice_t2", [{ keyId := 1, pubKeyFp := 1 }], [{ keyId := 1, sigValid := true }, { keyId := 1, sigValid := true }, { keyId := 1, sigValid := true }], [1], 2, "dup_sig_keyid_3x_t2"),
    ("T2-18", "reject_two_distinct_plus_dup_sig_keyid", [{ keyId := 1, pubKeyFp := 1 }, { keyId := 2, pubKeyFp := 2 }], [{ keyId := 1, sigValid := true }, { keyId := 2, sigValid := true }, { keyId := 1, sigValid := true }], [1, 2], 2, "distinct_plus_dup_sig"),
    ("T2-19", "reject_two_distinct_one_forged_t2", [{ keyId := 1, pubKeyFp := 1 }, { keyId := 2, pubKeyFp := 2 }], [{ keyId := 1, sigValid := true }, { keyId := 2, sigValid := false }], [1, 2], 2, "one_forged_t2"),
    ("T2-20", "reject_missing_key_in_keys_map", [{ keyId := 1, pubKeyFp := 1 }], [{ keyId := 1, sigValid := true }], [1, 99], 1, "unknown_role_keyid")
  ]
  cases.map fun (id, lbl, keys, sigs, rids, thr, scen) =>
    let exp := verifyKeyQuorum keys sigs rids thr
    let distinctCount := distinctVerifiedPubKeyCount keys sigs rids
    let dupSig := hasDupNat (sigKeyIds sigs)
    let params :=
      "\"scenario\": " ++ qstr scen ++ ", " ++
      "\"threshold\": " ++ intJson thr ++ ", " ++
      "\"role_key_count\": " ++ toString rids.length ++ ", " ++
      "\"distinct_verified_pubkeys\": " ++ toString distinctCount ++ ", " ++
      "\"has_dup_sig_keyid\": " ++ bstr dupSig
    mkRow id "02_ghsa_3633_keyid_double_count" "GHSA-3633-5h82-39pq" lbl exp params

private def f3Rows : List String :=
  let cases : List (String × String × String × Bool × Nat × Nat × Nat × Nat × Nat × Nat) := [
    -- (id, label, op, hasPrev, prevRoleVer, newRoleVer, prevMetaVer, newMetaVer, refOffsetSec, expOffsetSec)
    ("T3-01", "root_valid_v1_to_v2", "update_root", true, 1, 2, 1, 2, 1000, 4600),
    ("T3-02", "root_valid_v2_to_v3", "update_root", true, 2, 3, 2, 3, 1000, 4600),
    ("T3-03", "timestamp_initial_v1_fresh", "update_timestamp", false, 0, 1, 0, 1, 1000, 4600),
    ("T3-04", "timestamp_v1_to_v2_same_snap_v1", "update_timestamp", true, 1, 2, 1, 1, 1000, 4600),
    ("T3-05", "timestamp_v2_to_v5_snap_v1_to_v3", "update_timestamp", true, 2, 5, 1, 3, 1000, 1060),
    ("T3-06", "timestamp_v1_to_v2_exact_boundary_now_eq_exp", "update_timestamp", true, 1, 2, 1, 2, 1000, 1000),
    ("T3-07", "snapshot_initial_v1_matching_ts", "update_snapshot", false, 0, 1, 1, 1, 1000, 4600),
    ("T3-08", "snapshot_v1_to_v2_targets_v1_to_v2", "update_snapshot", true, 1, 2, 1, 2, 1000, 4600),
    ("T3-09", "snapshot_v2_to_v3_targets_equal_v2", "update_snapshot", true, 2, 3, 2, 2, 1000, 4600),
    ("T3-10", "targets_v2_matching_snap_exact_boundary", "update_targets", true, 2, 2, 2, 2, 1000, 1000),
    ("T3-11", "reject_timestamp_rollback_v2_to_v1", "update_timestamp", true, 2, 1, 2, 2, 1000, 4600),
    ("T3-12", "reject_timestamp_equal_v2_to_v2", "update_timestamp", true, 2, 2, 2, 2, 1000, 4600),
    ("T3-13", "reject_timestamp_snap_meta_rollback_v2_to_v1", "update_timestamp", true, 2, 3, 2, 1, 1000, 4600),
    ("T3-14", "reject_snapshot_targets_meta_rollback_v2_to_v1", "update_snapshot", true, 1, 2, 2, 1, 1000, 4600),
    ("T3-15", "reject_snapshot_ver_mismatch_vs_timestamp", "update_snapshot", false, 2, 3, 1, 1, 1000, 4600),
    ("T3-16", "reject_targets_ver_mismatch_vs_snapshot", "update_targets", true, 2, 1, 2, 1, 1000, 4600),
    ("T3-17", "reject_root_skip_v1_to_v3", "update_root", true, 1, 3, 1, 3, 1000, 4600),
    ("T3-18", "reject_timestamp_expired_1s", "update_timestamp", false, 0, 1, 0, 1, 1000, 999),
    ("T3-19", "reject_snapshot_expired_60s", "update_snapshot", false, 1, 1, 1, 1, 1000, 940),
    ("T3-20", "reject_targets_expired_3600s", "update_targets", true, 1, 1, 1, 1, 5000, 1400)
  ]
  cases.map fun (id, lbl, op, hasPrev, prevR, newR, prevM, newM, refT, expT) =>
    let exp :=
      if op == "update_root" then
        updateRootAccept true prevR newR
      else if op == "update_timestamp" then
        updateTimestampAccept true hasPrev prevR newR prevM newM refT expT
      else if op == "update_snapshot" then
        let tsSnap := if id == "T3-15" then 2 else newR
        updateSnapshotAccept true hasPrev prevM newM tsSnap newR refT expT
      else
        updateTargetsAccept true prevR newR refT expT
    let tsSnapParam := if id == "T3-15" then 2 else newR
    let params :=
      "\"op\": " ++ qstr op ++ ", " ++
      "\"has_prev\": " ++ bstr hasPrev ++ ", " ++
      "\"prev_role_ver\": " ++ toString prevR ++ ", " ++
      "\"new_role_ver\": " ++ toString newR ++ ", " ++
      "\"prev_meta_ver\": " ++ toString prevM ++ ", " ++
      "\"new_meta_ver\": " ++ toString newM ++ ", " ++
      "\"ts_snap_ver\": " ++ toString tsSnapParam ++ ", " ++
      "\"ref_time\": " ++ toString refT ++ ", " ++
      "\"expires\": " ++ toString expT
    mkRow id "03_cve_2022_29173_role_rollback" "CVE-2022-29173" lbl exp params

private def f4Rows : List String :=
  let okCt : CheckTypeInput := { jsonValid := true, signedIsObj := true, hasTypeStr := true, typeMatches := true }
  let cases : List (String × String × String × CheckTypeInput × String × String) := [
    -- (id, label, kind, ct, rawJsonOrRole, repoOrTargetPath)
    ("T4-01", "valid_root_json_and_repo_sigstore", "parse_and_repo", okCt, "root", "sigstore-tuf-root"),
    ("T4-02", "valid_timestamp_json_and_repo_staging", "parse_and_repo", okCt, "timestamp", "staging"),
    ("T4-03", "valid_snapshot_json_and_repo_v2", "parse_and_repo", okCt, "snapshot", "repo.v2"),
    ("T4-04", "valid_targets_json_and_repo_under", "parse_and_repo", okCt, "targets", "my_repo_1"),
    ("T4-05", "valid_root_json_and_repo_mixed_case", "parse_and_repo", okCt, "root", "A1.b-c_2"),
    ("T4-06", "valid_root_json_and_repo_digit_start", "parse_and_repo", okCt, "root", "0-numeric-start"),
    ("T4-07", "valid_delegated_role_role1", "deleg_role", okCt, "role1", "prod-eu"),
    ("T4-08", "valid_delegated_role_release_2026", "deleg_role", okCt, "release-2026", "mirror_01"),
    ("T4-09", "valid_target_cache_plain_file", "target_cache", okCt, "file1.txt", "file1.txt"),
    ("T4-10", "valid_target_cache_nested_escaped", "target_cache", okCt, "sub/dir/pkg.tgz", "sub/dir/pkg.tgz"),
    ("T4-11", "reject_checktype_signed_string_dos", "parse_and_repo",
      { jsonValid := true, signedIsObj := false, hasTypeStr := false, typeMatches := false },
      "{\"signed\":\"not-an-object\"}", "sigstore-tuf-root"),
    ("T4-12", "reject_checktype_empty_object_dos", "parse_and_repo",
      { jsonValid := true, signedIsObj := false, hasTypeStr := false, typeMatches := false },
      "{}", "sigstore-tuf-root"),
    ("T4-13", "reject_checktype_nonstring_type_dos", "parse_and_repo",
      { jsonValid := true, signedIsObj := true, hasTypeStr := false, typeMatches := false },
      "{\"signed\":{\"_type\":123}}", "sigstore-tuf-root"),
    ("T4-14", "reject_checktype_role_mismatch", "parse_and_repo",
      { jsonValid := true, signedIsObj := true, hasTypeStr := true, typeMatches := false },
      "{\"signed\":{\"_type\":\"targets\"}}", "sigstore-tuf-root"),
    ("T4-15", "reject_checktype_invalid_json_syntax", "parse_and_repo",
      { jsonValid := false, signedIsObj := false, hasTypeStr := false, typeMatches := false },
      "{invalid-json", "sigstore-tuf-root"),
    ("T4-16", "reject_multirepo_dotdot_slash_traversal", "parse_and_repo", okCt, "root", "../escaped-repo"),
    ("T4-17", "reject_multirepo_double_dotdot_traversal", "parse_and_repo", okCt, "root", "../../etc"),
    ("T4-18", "reject_multirepo_absolute_slash_path", "parse_and_repo", okCt, "root", "/abs/path"),
    ("T4-19", "reject_multirepo_backslash_path", "parse_and_repo", okCt, "root", "repo\\sub"),
    ("T4-20", "reject_delegated_role_top_level_ROOT", "deleg_role", okCt, "ROOT", "prod-eu")
  ]
  cases.map fun (id, lbl, kind, ct, rawOrRole, pathStr) =>
    let exp :=
      if kind == "parse_and_repo" then
        parseAndCacheAccept ct (strBytes pathStr)
      else if kind == "deleg_role" then
        validateDelegatedRoleNameBytes (strBytes rawOrRole) && validateRepoNameBytes (strBytes pathStr)
      else
        cacheSegmentConfined (escapeSepBytes (strBytes pathStr))
    let params :=
      "\"kind\": " ++ qstr kind ++ ", " ++
      "\"payload\": " ++ qstr rawOrRole ++ ", " ++
      "\"path_value\": " ++ qstr pathStr ++ ", " ++
      "\"json_valid\": " ++ bstr ct.jsonValid ++ ", " ++
      "\"signed_is_obj\": " ++ bstr ct.signedIsObj ++ ", " ++
      "\"has_type_str\": " ++ bstr ct.hasTypeStr ++ ", " ++
      "\"type_matches\": " ++ bstr ct.typeMatches
    mkRow id "04_cve_2026_23991_parse_and_traversal" "CVE-2026-23991" lbl exp params

private def renderGoldenJson : String :=
  let allRows := f1Rows ++ f2Rows ++ f3Rows ++ f4Rows
  "{\n" ++
  "  \"schema_version\": \"1.0.0\",\n" ++
  "  \"target_repo\": \"https://github.com/theupdateframework/go-tuf\",\n" ++
  "  \"target_version\": \"v2.6.0\",\n" ++
  "  \"target_commit\": \"04f3122f8e27b8a2f73c521c6f3ae2282a7c043a\",\n" ++
  "  \"family_count\": 4,\n" ++
  "  \"vectors_per_family\": 20,\n" ++
  "  \"total_vectors\": " ++ toString allRows.length ++ ",\n" ++
  "  \"vectors\": [\n" ++
  String.intercalate ",\n" allRows ++ "\n" ++
  "  ]\n" ++
  "}\n"

def main (args : List String) : IO Unit := do
  let payload := renderGoldenJson
  if args.contains "--stdout" then
    IO.print payload
  else
    IO.FS.writeFile "../artifacts/golden_vectors.json" payload
    IO.println "Wrote ../artifacts/golden_vectors.json (80 vectors)"
