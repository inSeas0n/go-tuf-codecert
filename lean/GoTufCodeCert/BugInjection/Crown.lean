/-
  GoTufCodeCert.BugInjection.Crown — Compositional Non-Vacuity & Disproof Crown
  Lives under `BugInjection/` (never `Proofs/`) so `Proofs/*` remains 100% free of `BugInjection`
  imports under Palomar Kernel #6 (`#trusted_closure --strict-spec-only`).
-/
import GoTufCodeCert.BugInjection.Historical.H01_cve_2026_23992_zero_threshold.Disproof
import GoTufCodeCert.BugInjection.Historical.H02_ghsa_3633_keyid_double_count.Disproof
import GoTufCodeCert.BugInjection.Historical.H03_cve_2022_29173_role_rollback.Disproof
import GoTufCodeCert.BugInjection.Historical.H04_cve_2026_23991_parse_and_traversal.Disproof
import GoTufCodeCert.BugInjection.Mutants.M01_expiry_freeze_bypass.Disproof
import GoTufCodeCert.BugInjection.Mutants.M02_target_unescaped_path.Disproof

namespace GoTufCodeCert.BugInjection

open GoTufCodeCert.BugInjection.Historical.H01
open GoTufCodeCert.BugInjection.Historical.H02
open GoTufCodeCert.BugInjection.Historical.H03
open GoTufCodeCert.BugInjection.Historical.H04
open GoTufCodeCert.BugInjection.Mutants.M01
open GoTufCodeCert.BugInjection.Mutants.M02

theorem bug_injection_all_four_families_and_mutants_caught :
    (¬ GoTufCodeCert.Spec.DelegateThresholdPositive
        witnessZeroThreshold.roleKeyIds.length witnessZeroThreshold.threshold
        (verifyDelegateZeroReverted witnessZeroThreshold)) ∧
    (¬ GoTufCodeCert.Spec.DelegateThresholdPositive
        witnessNegThreshold.roleKeyIds.length witnessNegThreshold.threshold
        (verifyDelegateNegReverted witnessNegThreshold)) ∧
    (¬ GoTufCodeCert.Spec.DistinctPubKeyQuorumSafe (Int.ofNat 2)
        (GoTufCodeCert.Spec.KeyQuorum.distinctVerifiedPubKeyCount dupPubKeyBindings dupPubKeySigs dupPubKeyRoleIds)
        (GoTufCodeCert.Spec.KeyQuorum.hasDupNat (GoTufCodeCert.Spec.KeyQuorum.sigKeyIds dupPubKeySigs))
        (verifyKeyQuorumBuggy02a dupPubKeyBindings dupPubKeySigs dupPubKeyRoleIds (Int.ofNat 2))) ∧
    (¬ GoTufCodeCert.Spec.DistinctPubKeyQuorumSafe (Int.ofNat 1)
        (GoTufCodeCert.Spec.KeyQuorum.distinctVerifiedPubKeyCount singleKeyBinding dupKeyIdSigs [11])
        (GoTufCodeCert.Spec.KeyQuorum.hasDupNat (GoTufCodeCert.Spec.KeyQuorum.sigKeyIds dupKeyIdSigs))
        (verifyKeyQuorumBuggy02b singleKeyBinding dupKeyIdSigs [11] (Int.ofNat 1))) ∧
    (¬ GoTufCodeCert.Spec.RoleFreshAndMonotonic true 2 1 1000 2000 (roleRollbackReverted true 1000 2000)) ∧
    (¬ GoTufCodeCert.Spec.RoleFreshAndMonotonic true 2 3 2500 2000 (roleExpiryReverted true true 2 3)) ∧
    (¬ GoTufCodeCert.Spec.TargetCachePathAndParseSafe
        malformedSignedJson.jsonValid malformedSignedJson.signedIsObj
        malformedSignedJson.hasTypeStr malformedSignedJson.typeMatches
        (GoTufCodeCert.Spec.ParseAndCache.cacheSegmentConfined benignRepoBytes)
        (parseAndCacheBuggy04a malformedSignedJson benignRepoBytes)) ∧
    (¬ GoTufCodeCert.Spec.TargetCachePathAndParseSafe
        validMetadataHeader.jsonValid validMetadataHeader.signedIsObj
        validMetadataHeader.hasTypeStr validMetadataHeader.typeMatches
        (GoTufCodeCert.Spec.ParseAndCache.cacheSegmentConfined traversalRepoBytes)
        (parseAndCacheBuggy04b validMetadataHeader traversalRepoBytes)) ∧
    (∃ s, ConstellationCore.Protocol.Reachable (tufClientSysExpiryMutant 1 1 1 1 2500) s ∧
        ¬ GoTufCodeCert.Spec.FreshnessRollback.tufClientSafeInv s) ∧
    (GoTufCodeCert.Spec.ParseAndCache.cacheSegmentConfined (targetPathRawMutant traversalTargetPath) = false) :=
  ⟨h01a_reverted_zero_violates_spec,
   h01b_reverted_neg_violates_spec,
   h02a_reverted_keyid_double_count_violates_spec,
   h02b_reverted_dup_sig_keyid_violates_spec,
   h03a_reverted_rollback_violates_spec,
   h03b_reverted_expiry_violates_spec,
   h04a_reverted_checktype_violates_spec,
   h04b_reverted_traversal_violates_spec,
   m01_expiry_mutant_reaches_unsafe,
   m02_unescaped_target_path_violates_confinement.1⟩

end GoTufCodeCert.BugInjection
