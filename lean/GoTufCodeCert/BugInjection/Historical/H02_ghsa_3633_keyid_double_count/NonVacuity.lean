/-
  H02 Non-Vacuity: Fixed v2.6.0 accepts 2 genuinely distinct public keys and rejects both 02a & 02b attacks.
-/
import GoTufCodeCert.Spec.SecuritySpec
import GoTufCodeCert.Spec.KeyQuorum
import GoTufCodeCert.Proofs.KeyQuorumProofs
import GoTufCodeCert.BugInjection.Historical.H02_ghsa_3633_keyid_double_count.Witness

namespace GoTufCodeCert.BugInjection.Historical.H02

open GoTufCodeCert.Spec
open GoTufCodeCert.Spec.KeyQuorum
open GoTufCodeCert.Proofs

theorem h02_non_vacuity :
    verifyKeyQuorum benignDistinctKeys dupPubKeySigs dupPubKeyRoleIds (Int.ofNat 2) = true ∧
    verifyKeyQuorum dupPubKeyBindings dupPubKeySigs dupPubKeyRoleIds (Int.ofNat 2) = false ∧
    verifyKeyQuorum singleKeyBinding dupKeyIdSigs [11] (Int.ofNat 1) = false ∧
    DistinctPubKeyQuorumSafe (Int.ofNat 2)
      (distinctVerifiedPubKeyCount benignDistinctKeys dupPubKeySigs dupPubKeyRoleIds)
      (hasDupNat (sigKeyIds dupPubKeySigs))
      (verifyKeyQuorum benignDistinctKeys dupPubKeySigs dupPubKeyRoleIds (Int.ofNat 2)) :=
  ⟨rfl, rfl, rfl, f2_verifyKeyQuorum_sound benignDistinctKeys dupPubKeySigs dupPubKeyRoleIds (Int.ofNat 2)⟩

end GoTufCodeCert.BugInjection.Historical.H02
