/-
  H02 Disproof (GHSA-3633-5h82-39pq):
  Proves both reverted models (02a keyID-keyed counting & 02b disabled checkUniqueSignatures)
  violate Tier-1 `DistinctPubKeyQuorumSafe`.
-/
import GoTufCodeCert.Spec.SecuritySpec
import GoTufCodeCert.Spec.KeyQuorum
import GoTufCodeCert.BugInjection.Historical.H02_ghsa_3633_keyid_double_count.Witness
import GoTufCodeCert.BugInjection.Historical.H02_ghsa_3633_keyid_double_count.NonVacuity

namespace GoTufCodeCert.BugInjection.Historical.H02

open GoTufCodeCert.Spec
open GoTufCodeCert.Spec.KeyQuorum

theorem h02a_reverted_keyid_double_count_violates_spec :
    ¬ DistinctPubKeyQuorumSafe (Int.ofNat 2)
        (distinctVerifiedPubKeyCount dupPubKeyBindings dupPubKeySigs dupPubKeyRoleIds)
        (hasDupNat (sigKeyIds dupPubKeySigs))
        (verifyKeyQuorumBuggy02a dupPubKeyBindings dupPubKeySigs dupPubKeyRoleIds (Int.ofNat 2)) := by
  intro hspec
  have hres := hspec rfl
  rcases hres.2 with ⟨k, hkEq, _, hkLe⟩
  cases hkEq
  exact absurd hkLe (by decide)

theorem h02b_reverted_dup_sig_keyid_violates_spec :
    ¬ DistinctPubKeyQuorumSafe (Int.ofNat 1)
        (distinctVerifiedPubKeyCount singleKeyBinding dupKeyIdSigs [11])
        (hasDupNat (sigKeyIds dupKeyIdSigs))
        (verifyKeyQuorumBuggy02b singleKeyBinding dupKeyIdSigs [11] (Int.ofNat 1)) := by
  intro hspec
  have hres := hspec rfl
  exact absurd hres.1 (by decide)

theorem h02_reverted_violates_spec :
    (¬ DistinctPubKeyQuorumSafe (Int.ofNat 2)
        (distinctVerifiedPubKeyCount dupPubKeyBindings dupPubKeySigs dupPubKeyRoleIds)
        (hasDupNat (sigKeyIds dupPubKeySigs))
        (verifyKeyQuorumBuggy02a dupPubKeyBindings dupPubKeySigs dupPubKeyRoleIds (Int.ofNat 2))) ∧
    (¬ DistinctPubKeyQuorumSafe (Int.ofNat 1)
        (distinctVerifiedPubKeyCount singleKeyBinding dupKeyIdSigs [11])
        (hasDupNat (sigKeyIds dupKeyIdSigs))
        (verifyKeyQuorumBuggy02b singleKeyBinding dupKeyIdSigs [11] (Int.ofNat 1))) :=
  ⟨h02a_reverted_keyid_double_count_violates_spec, h02b_reverted_dup_sig_keyid_violates_spec⟩

end GoTufCodeCert.BugInjection.Historical.H02
