import GoTufCodeCert

/-
  Challenge.lean — Palomar 5-Kernel Challenge & Axiom-Pin Specification
  Target: theupdateframework/go-tuf v2.6.0 (commit 04f3122f8e27b8a2f73c521c6f3ae2282a7c043a)
  All 4 security families are restated as 12 anonymous `example`s, and all 39 headline theorems
  (23 soundness/composition proofs + 16 historical/mutant disproofs & crown) are axiom-pinned
  1:1 with `comparator.json`. Axiom ceiling: <= {propext} (29 zero-axiom [], 10 [propext], 0 Classical.choice, 0 Quot.sound, 0 sorryAx).
-/

open ConstellationCore.Protocol
open GoTufCodeCert.Spec
open GoTufCodeCert.Spec.Threshold
open GoTufCodeCert.Spec.KeyQuorum
open GoTufCodeCert.Spec.FreshnessRollback
open GoTufCodeCert.Spec.ParseAndCache
open GoTufCodeCert.Proofs

/-! ### Anonymous Headline Restatements (Palomar Convention) -/

example (p : DelegatePolicy) :
    DelegateThresholdPositive p.roleKeyIds.length p.threshold (verifyDelegateThreshold p) :=
  f1_verifyDelegateThreshold_sound p

example (p : DelegatePolicy) (hz : p.threshold = Int.ofNat 0) :
    verifyDelegateThreshold p = false :=
  f1_verifyDelegateThreshold_rejects_zero p hz

example (p : DelegatePolicy) (n : Nat) (hn : p.threshold = Int.negSucc n) :
    verifyDelegateThreshold p = false :=
  f1_verifyDelegateThreshold_rejects_negative p n hn

example (keys : List KeyBinding) (sigs : List SigEntry) (roleKeyIds : List Nat) (threshold : Int) :
    DistinctPubKeyQuorumSafe threshold
      (distinctVerifiedPubKeyCount keys sigs roleKeyIds)
      (hasDupNat (sigKeyIds sigs))
      (verifyKeyQuorum keys sigs roleKeyIds threshold) :=
  f2_verifyKeyQuorum_sound keys sigs roleKeyIds threshold

example (k1 k2 fp : Nat) (hne : k1 ≠ k2) :
    let keys := [{ keyId := k1, pubKeyFp := fp }, { keyId := k2, pubKeyFp := fp }]
    let sigs := [{ keyId := k1, sigValid := true }, { keyId := k2, sigValid := true }]
    distinctVerifiedPubKeyCount keys sigs [k1, k2] = 1 ∧
    verifyKeyQuorum keys sigs [k1, k2] (Int.ofNat 2) = false :=
  f2_same_pubkey_two_keyids_counts_once k1 k2 fp hne

example (requireStrict sigVerified : Bool) (prevVer newVer refTime expires : Nat) :
    RoleFreshAndMonotonic requireStrict prevVer newVer refTime expires
      (roleFreshMonotonicAccept requireStrict sigVerified prevVer newVer refTime expires) :=
  f3_roleFreshMonotonic_sound requireStrict sigVerified prevVer newVer refTime expires

example (rVer tVer sVer tgVer now : Nat) :
    ∀ s, Reachable (tufClientSys rVer tVer sVer tgVer now) s → tufClientSafeInv s :=
  f3_tufClient_all_reachable_safe rVer tVer sVer tgVer now

example (rVer tVer sVer tgVer now : Nat) :
    ∀ s1 s2, ReachableFrom (tufClientSys rVer tVer sVer tgVer now) s1 s2 →
      tufClientEpoch s1 ≤ tufClientEpoch s2 :=
  f3_tufClient_epoch_no_rollback rVer tVer sVer tgVer now

example (bs : List Nat) (h : validateRepoNameBytes bs = true) :
    cacheSegmentConfined bs = true :=
  f4_validateRepoName_implies_confined bs h

example (pfx sfx : List Nat) :
    validateRepoNameBytes (pfx ++ (47 :: sfx)) = false :=
  f4_validateRepoName_rejects_slash_anywhere pfx sfx

example (ct : CheckTypeInput) (repoBytes : List Nat) :
    TargetCachePathAndParseSafe
      ct.jsonValid ct.signedIsObj ct.hasTypeStr ct.typeMatches
      (cacheSegmentConfined repoBytes)
      (parseAndCacheAccept ct repoBytes) :=
  f4_parseAndCacheAccept_sound ct repoBytes

example
    (p : DelegatePolicy)
    (keys : List KeyBinding) (sigs : List SigEntry) (roleKeyIds : List Nat)
    (requireStrict sigVerified : Bool) (prevVer newVer refTime expires : Nat)
    (ct : CheckTypeInput) (repoBytes : List Nat) :
    TufPipelineCrownSafe
      p.roleKeyIds.length p.threshold
      (distinctVerifiedPubKeyCount keys sigs roleKeyIds) (hasDupNat (sigKeyIds sigs))
      requireStrict prevVer newVer refTime expires
      ct.jsonValid ct.signedIsObj ct.hasTypeStr ct.typeMatches (cacheSegmentConfined repoBytes)
      (verifyDelegateThreshold p)
      (verifyKeyQuorum keys sigs roleKeyIds p.threshold)
      (roleFreshMonotonicAccept requireStrict sigVerified prevVer newVer refTime expires)
      (parseAndCacheAccept ct repoBytes) :=
  master_tuf_pipeline_crown_safe p keys sigs roleKeyIds requireStrict sigVerified prevVer newVer refTime expires ct repoBytes

/-! ### Exact Palomar `#print axioms` Pins (39 Theorems, 1:1 with `comparator.json`) -/

/-- info: 'GoTufCodeCert.Proofs.f1_verifyDelegateThreshold_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GoTufCodeCert.Proofs.f1_verifyDelegateThreshold_sound

/-- info: 'GoTufCodeCert.Proofs.f1_verifyDelegateThreshold_rejects_zero' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms GoTufCodeCert.Proofs.f1_verifyDelegateThreshold_rejects_zero

/-- info: 'GoTufCodeCert.Proofs.f1_verifyDelegateThreshold_rejects_negative' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms GoTufCodeCert.Proofs.f1_verifyDelegateThreshold_rejects_negative

/-- info: 'GoTufCodeCert.Proofs.f1_verifyDelegateThreshold_rejects_empty_keys' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms GoTufCodeCert.Proofs.f1_verifyDelegateThreshold_rejects_empty_keys

/-- info: 'GoTufCodeCert.Proofs.f1_checkAllDelegatePolicies_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GoTufCodeCert.Proofs.f1_checkAllDelegatePolicies_sound

/-- info: 'GoTufCodeCert.Proofs.f2_verifyKeyQuorum_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GoTufCodeCert.Proofs.f2_verifyKeyQuorum_sound

/-- info: 'GoTufCodeCert.Proofs.f2_same_pubkey_two_keyids_counts_once' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms GoTufCodeCert.Proofs.f2_same_pubkey_two_keyids_counts_once

/-- info: 'GoTufCodeCert.Proofs.f2_duplicate_sig_keyid_rejected' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms GoTufCodeCert.Proofs.f2_duplicate_sig_keyid_rejected

/-- info: 'GoTufCodeCert.Proofs.f3_roleFreshMonotonic_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GoTufCodeCert.Proofs.f3_roleFreshMonotonic_sound

/-- info: 'GoTufCodeCert.Proofs.f3_updateRoot_strict_next_version' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GoTufCodeCert.Proofs.f3_updateRoot_strict_next_version

/-- info: 'GoTufCodeCert.Proofs.f3_updateTimestamp_no_rollback_and_fresh' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GoTufCodeCert.Proofs.f3_updateTimestamp_no_rollback_and_fresh

/-- info: 'GoTufCodeCert.Proofs.f3_updateSnapshot_no_rollback_and_fresh' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GoTufCodeCert.Proofs.f3_updateSnapshot_no_rollback_and_fresh

/-- info: 'GoTufCodeCert.Proofs.f3_updateTargets_version_and_fresh' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GoTufCodeCert.Proofs.f3_updateTargets_version_and_fresh

/-- info: 'GoTufCodeCert.Proofs.f3_tufClient_all_reachable_safe' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms GoTufCodeCert.Proofs.f3_tufClient_all_reachable_safe

/-- info: 'GoTufCodeCert.Proofs.f3_tufClient_epoch_no_rollback' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GoTufCodeCert.Proofs.f3_tufClient_epoch_no_rollback

/-- info: 'GoTufCodeCert.Proofs.f4_validateRepoName_implies_confined' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms GoTufCodeCert.Proofs.f4_validateRepoName_implies_confined

/-- info: 'GoTufCodeCert.Proofs.f4_validateRepoName_rejects_slash_anywhere' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GoTufCodeCert.Proofs.f4_validateRepoName_rejects_slash_anywhere

/-- info: 'GoTufCodeCert.Proofs.f4_validateRepoName_rejects_backslash_anywhere' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GoTufCodeCert.Proofs.f4_validateRepoName_rejects_backslash_anywhere

/-- info: 'GoTufCodeCert.Proofs.f4_validateRepoName_rejects_leading_dot' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GoTufCodeCert.Proofs.f4_validateRepoName_rejects_leading_dot

/-- info: 'GoTufCodeCert.Proofs.f4_escapeSepBytes_has_no_sep' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms GoTufCodeCert.Proofs.f4_escapeSepBytes_has_no_sep

/-- info: 'GoTufCodeCert.Proofs.f4_parseAndCacheAccept_sound' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms GoTufCodeCert.Proofs.f4_parseAndCacheAccept_sound

/-- info: 'GoTufCodeCert.Proofs.f4_validateDelegatedRoleName_rejects_top_level' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GoTufCodeCert.Proofs.f4_validateDelegatedRoleName_rejects_top_level

/-- info: 'GoTufCodeCert.Proofs.master_tuf_pipeline_crown_safe' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms GoTufCodeCert.Proofs.master_tuf_pipeline_crown_safe

/-- info: 'GoTufCodeCert.BugInjection.Historical.H01.h01a_reverted_zero_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GoTufCodeCert.BugInjection.Historical.H01.h01a_reverted_zero_violates_spec

/-- info: 'GoTufCodeCert.BugInjection.Historical.H01.h01b_reverted_neg_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GoTufCodeCert.BugInjection.Historical.H01.h01b_reverted_neg_violates_spec

/-- info: 'GoTufCodeCert.BugInjection.Historical.H01.h01_reverted_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GoTufCodeCert.BugInjection.Historical.H01.h01_reverted_violates_spec

/-- info: 'GoTufCodeCert.BugInjection.Historical.H02.h02a_reverted_keyid_double_count_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GoTufCodeCert.BugInjection.Historical.H02.h02a_reverted_keyid_double_count_violates_spec

/-- info: 'GoTufCodeCert.BugInjection.Historical.H02.h02b_reverted_dup_sig_keyid_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GoTufCodeCert.BugInjection.Historical.H02.h02b_reverted_dup_sig_keyid_violates_spec

/-- info: 'GoTufCodeCert.BugInjection.Historical.H02.h02_reverted_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GoTufCodeCert.BugInjection.Historical.H02.h02_reverted_violates_spec

/-- info: 'GoTufCodeCert.BugInjection.Historical.H03.h03a_reverted_rollback_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GoTufCodeCert.BugInjection.Historical.H03.h03a_reverted_rollback_violates_spec

/-- info: 'GoTufCodeCert.BugInjection.Historical.H03.h03a_reverted_transsys_reaches_unsafe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GoTufCodeCert.BugInjection.Historical.H03.h03a_reverted_transsys_reaches_unsafe

/-- info: 'GoTufCodeCert.BugInjection.Historical.H03.h03b_reverted_expiry_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GoTufCodeCert.BugInjection.Historical.H03.h03b_reverted_expiry_violates_spec

/-- info: 'GoTufCodeCert.BugInjection.Historical.H03.h03_reverted_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GoTufCodeCert.BugInjection.Historical.H03.h03_reverted_violates_spec

/-- info: 'GoTufCodeCert.BugInjection.Historical.H04.h04a_reverted_checktype_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GoTufCodeCert.BugInjection.Historical.H04.h04a_reverted_checktype_violates_spec

/-- info: 'GoTufCodeCert.BugInjection.Historical.H04.h04b_reverted_traversal_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GoTufCodeCert.BugInjection.Historical.H04.h04b_reverted_traversal_violates_spec

/-- info: 'GoTufCodeCert.BugInjection.Historical.H04.h04_reverted_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GoTufCodeCert.BugInjection.Historical.H04.h04_reverted_violates_spec

/-- info: 'GoTufCodeCert.BugInjection.Mutants.M01.m01_expiry_mutant_reaches_unsafe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GoTufCodeCert.BugInjection.Mutants.M01.m01_expiry_mutant_reaches_unsafe

/-- info: 'GoTufCodeCert.BugInjection.Mutants.M02.m02_unescaped_target_path_violates_confinement' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GoTufCodeCert.BugInjection.Mutants.M02.m02_unescaped_target_path_violates_confinement

/-- info: 'GoTufCodeCert.BugInjection.bug_injection_all_four_families_and_mutants_caught' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GoTufCodeCert.BugInjection.bug_injection_all_four_families_and_mutants_caught
