/-
  GoTufCodeCert.Proofs.KeyQuorumProofs — Soundness Proofs for Family 2 (GHSA-3633-5h82-39pq)
  Strictly theorems only (zero defs/structs/inductives, zero BugInjection imports).
-/
import Vendor.ConstellationCoreSingle
import GoTufCodeCert.Spec.SecuritySpec
import GoTufCodeCert.Spec.Threshold
import GoTufCodeCert.Spec.KeyQuorum

namespace GoTufCodeCert.Proofs

open ConstellationCore.CertComb
open GoTufCodeCert.Spec
open GoTufCodeCert.Spec.Threshold
open GoTufCodeCert.Spec.KeyQuorum

private theorem intAtLeastOne_and_le_sound (t : Int) (n : Nat)
    (hpos : intAtLeastOne t = true) (hle : intLeNat t n = true) :
    ∃ k : Nat, t = Int.ofNat k ∧ 1 ≤ k ∧ k ≤ n := by
  cases t with
  | ofNat m =>
    cases m with
    | zero => cases hpos
    | succ r =>
      exact ⟨r + 1, rfl, Nat.succ_le_succ (Nat.zero_le r), of_decide_eq_true hle⟩
  | negSucc _ => cases hpos

private theorem bool_not_eq_true_implies_false (b : Bool) (h : (!b) = true) : b = false := by
  cases b with
  | false => rfl
  | true => cases h

theorem f2_verifyKeyQuorum_sound
    (keys : List KeyBinding) (sigs : List SigEntry) (roleKeyIds : List Nat) (threshold : Int) :
    DistinctPubKeyQuorumSafe threshold
      (distinctVerifiedPubKeyCount keys sigs roleKeyIds)
      (hasDupNat (sigKeyIds sigs))
      (verifyKeyQuorum keys sigs roleKeyIds threshold) := by
  intro hacc
  unfold verifyKeyQuorum at hacc
  have hle := bool_and_right hacc
  have h1 := bool_and_left hacc
  have h2 := bool_and_left h1
  have huniq := bool_and_right h2
  have h3 := bool_and_left h2
  have hpos := bool_and_right h3
  unfold checkUniqueSignaturesModel at huniq
  exact ⟨bool_not_eq_true_implies_false _ huniq, intAtLeastOne_and_le_sound threshold _ hpos hle⟩

theorem f2_same_pubkey_two_keyids_counts_once
    (k1 k2 fp : Nat) (hne : k1 ≠ k2) :
    let keys := [{ keyId := k1, pubKeyFp := fp }, { keyId := k2, pubKeyFp := fp }]
    let sigs := [{ keyId := k1, sigValid := true }, { keyId := k2, sigValid := true }]
    distinctVerifiedPubKeyCount keys sigs [k1, k2] = 1 ∧
    verifyKeyQuorum keys sigs [k1, k2] (Int.ofNat 2) = false := by
  have hk12 : decide (k1 = k2) = false := decide_eq_false hne
  have hcount :
      distinctVerifiedPubKeyCount
        [{ keyId := k1, pubKeyFp := fp }, { keyId := k2, pubKeyFp := fp }]
        [{ keyId := k1, sigValid := true }, { keyId := k2, sigValid := true }]
        [k1, k2] = 1 := by
    simp [distinctVerifiedPubKeyCount, collectVerifiedPubKeyFps, lookupKeyFp, findFirstSig,
          dedupNats, natInList, hk12]
  refine ⟨hcount, ?_⟩
  unfold verifyKeyQuorum
  rw [hcount]
  simp [intLeNat]

theorem f2_duplicate_sig_keyid_rejected
    (keys : List KeyBinding) (roleKeyIds : List Nat) (threshold : Int)
    (kid : Nat) (b1 b2 : Bool) (rest : List SigEntry) :
    let sigs := { keyId := kid, sigValid := b1 } :: { keyId := kid, sigValid := b2 } :: rest
    checkUniqueSignaturesModel sigs = false ∧
    verifyKeyQuorum keys sigs roleKeyIds threshold = false := by
  have hchk :
      checkUniqueSignaturesModel
        ({ keyId := kid, sigValid := b1 } :: { keyId := kid, sigValid := b2 } :: rest) = false := by
    simp [checkUniqueSignaturesModel, sigKeyIds, hasDupNat, natInList]
  refine ⟨hchk, ?_⟩
  unfold verifyKeyQuorum
  rw [hchk]
  simp

end GoTufCodeCert.Proofs
