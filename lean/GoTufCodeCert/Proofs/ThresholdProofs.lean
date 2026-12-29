/-
  GoTufCodeCert.Proofs.ThresholdProofs — Soundness Proofs for Family 1 (CVE-2026-23992)
  Strictly theorems only (zero defs/structs/inductives, zero BugInjection imports).
-/
import Vendor.ConstellationCoreSingle
import GoTufCodeCert.Spec.SecuritySpec
import GoTufCodeCert.Spec.Threshold

namespace GoTufCodeCert.Proofs

open ConstellationCore.CertComb
open GoTufCodeCert.Spec
open GoTufCodeCert.Spec.Threshold

private theorem intAtLeastOne_sound (t : Int) (h : intAtLeastOne t = true) :
    ∃ k : Nat, t = Int.ofNat k ∧ 1 ≤ k := by
  cases t with
  | ofNat n =>
    cases n with
    | zero => cases h
    | succ m => exact ⟨m + 1, rfl, Nat.succ_le_succ (Nat.zero_le m)⟩
  | negSucc _ => cases h

theorem f1_verifyDelegateThreshold_sound (p : DelegatePolicy) :
    DelegateThresholdPositive p.roleKeyIds.length p.threshold (verifyDelegateThreshold p) := by
  intro hacc
  unfold verifyDelegateThreshold at hacc
  have h1 := bool_and_left hacc
  have h2 := bool_and_left h1
  have h3 := bool_and_left h2
  have hthresh := bool_and_right h2
  have hlen := bool_and_right h3
  exact ⟨of_decide_eq_true hlen, intAtLeastOne_sound p.threshold hthresh⟩

theorem f1_verifyDelegateThreshold_rejects_zero (p : DelegatePolicy)
    (hz : p.threshold = Int.ofNat 0) :
    verifyDelegateThreshold p = false := by
  unfold verifyDelegateThreshold
  rw [hz]
  simp [intAtLeastOne]

theorem f1_verifyDelegateThreshold_rejects_negative (p : DelegatePolicy) (n : Nat)
    (hn : p.threshold = Int.negSucc n) :
    verifyDelegateThreshold p = false := by
  unfold verifyDelegateThreshold
  rw [hn]
  simp [intAtLeastOne]

theorem f1_verifyDelegateThreshold_rejects_empty_keys (p : DelegatePolicy)
    (he : p.roleKeyIds = []) :
    verifyDelegateThreshold p = false := by
  unfold verifyDelegateThreshold
  rw [he]
  simp

theorem f1_checkAllDelegatePolicies_sound (ps : List DelegatePolicy)
    (hall : checkAllDelegatePolicies ps = true) :
    ∀ p, p ∈ ps → DelegateThresholdPositive p.roleKeyIds.length p.threshold true := by
  intro p hmem
  have hp : verifyDelegateThreshold p = true :=
    checkAll_sound verifyDelegateThreshold ps hall p hmem
  intro _
  exact f1_verifyDelegateThreshold_sound p hp

end GoTufCodeCert.Proofs
