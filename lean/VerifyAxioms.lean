import GoTufCodeCert

/-
  VerifyAxioms.lean — Pure-Init Lean 4.37.0 `#guard_msgs` Axiom Audit over all 45 Project-Owned Public Theorems
  Axiom ceiling: <= {propext} (33 zero-axiom [], 12 [propext], 0 Classical.choice, 0 Quot.sound, 0 sorryAx).
-/

/-! ### Family 1: Threshold Proofs (5) -/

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

/-! ### Family 2: Key Quorum Proofs (3) -/

/-- info: 'GoTufCodeCert.Proofs.f2_verifyKeyQuorum_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GoTufCodeCert.Proofs.f2_verifyKeyQuorum_sound

/-- info: 'GoTufCodeCert.Proofs.f2_same_pubkey_two_keyids_counts_once' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms GoTufCodeCert.Proofs.f2_same_pubkey_two_keyids_counts_once

/-- info: 'GoTufCodeCert.Proofs.f2_duplicate_sig_keyid_rejected' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms GoTufCodeCert.Proofs.f2_duplicate_sig_keyid_rejected

/-! ### Family 3: Freshness & Rollback Proofs (7) -/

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

/-! ### Family 4: Parse & Cache Path Confinement Proofs (7) -/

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

/-! ### Compositional Crown (1) -/

/-- info: 'GoTufCodeCert.Proofs.master_tuf_pipeline_crown_safe' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms GoTufCodeCert.Proofs.master_tuf_pipeline_crown_safe

/-! ### BugInjection Historical H01..H04 (17) -/

/-- info: 'GoTufCodeCert.BugInjection.Historical.H01.h01_non_vacuity' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GoTufCodeCert.BugInjection.Historical.H01.h01_non_vacuity

/-- info: 'GoTufCodeCert.BugInjection.Historical.H01.h01a_reverted_zero_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GoTufCodeCert.BugInjection.Historical.H01.h01a_reverted_zero_violates_spec

/-- info: 'GoTufCodeCert.BugInjection.Historical.H01.h01b_reverted_neg_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GoTufCodeCert.BugInjection.Historical.H01.h01b_reverted_neg_violates_spec

/-- info: 'GoTufCodeCert.BugInjection.Historical.H01.h01_reverted_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GoTufCodeCert.BugInjection.Historical.H01.h01_reverted_violates_spec

/-- info: 'GoTufCodeCert.BugInjection.Historical.H02.h02_non_vacuity' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GoTufCodeCert.BugInjection.Historical.H02.h02_non_vacuity

/-- info: 'GoTufCodeCert.BugInjection.Historical.H02.h02a_reverted_keyid_double_count_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GoTufCodeCert.BugInjection.Historical.H02.h02a_reverted_keyid_double_count_violates_spec

/-- info: 'GoTufCodeCert.BugInjection.Historical.H02.h02b_reverted_dup_sig_keyid_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GoTufCodeCert.BugInjection.Historical.H02.h02b_reverted_dup_sig_keyid_violates_spec

/-- info: 'GoTufCodeCert.BugInjection.Historical.H02.h02_reverted_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GoTufCodeCert.BugInjection.Historical.H02.h02_reverted_violates_spec

/-- info: 'GoTufCodeCert.BugInjection.Historical.H03.h03_non_vacuity' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GoTufCodeCert.BugInjection.Historical.H03.h03_non_vacuity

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

/-- info: 'GoTufCodeCert.BugInjection.Historical.H04.h04_non_vacuity' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms GoTufCodeCert.BugInjection.Historical.H04.h04_non_vacuity

/-- info: 'GoTufCodeCert.BugInjection.Historical.H04.h04a_reverted_checktype_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GoTufCodeCert.BugInjection.Historical.H04.h04a_reverted_checktype_violates_spec

/-- info: 'GoTufCodeCert.BugInjection.Historical.H04.h04b_reverted_traversal_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GoTufCodeCert.BugInjection.Historical.H04.h04b_reverted_traversal_violates_spec

/-- info: 'GoTufCodeCert.BugInjection.Historical.H04.h04_reverted_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GoTufCodeCert.BugInjection.Historical.H04.h04_reverted_violates_spec

/-! ### BugInjection Mutants M01..M02 & Crown (5) -/

/-- info: 'GoTufCodeCert.BugInjection.Mutants.M01.m01_non_vacuity' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GoTufCodeCert.BugInjection.Mutants.M01.m01_non_vacuity

/-- info: 'GoTufCodeCert.BugInjection.Mutants.M01.m01_expiry_mutant_reaches_unsafe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GoTufCodeCert.BugInjection.Mutants.M01.m01_expiry_mutant_reaches_unsafe

/-- info: 'GoTufCodeCert.BugInjection.Mutants.M02.m02_non_vacuity' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms GoTufCodeCert.BugInjection.Mutants.M02.m02_non_vacuity

/-- info: 'GoTufCodeCert.BugInjection.Mutants.M02.m02_unescaped_target_path_violates_confinement' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GoTufCodeCert.BugInjection.Mutants.M02.m02_unescaped_target_path_violates_confinement

/-- info: 'GoTufCodeCert.BugInjection.bug_injection_all_four_families_and_mutants_caught' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms GoTufCodeCert.BugInjection.bug_injection_all_four_families_and_mutants_caught
