/-
  GoTufCodeCert.Proofs.FreshnessRollbackProofs — Soundness & TransSys Reachability Proofs
  for Family 3 (CVE-2022-29173). Strictly theorems only (0 defs, 0 BugInjection imports).
-/
import Vendor.ConstellationCoreSingle
import GoTufCodeCert.Spec.SecuritySpec
import GoTufCodeCert.Spec.FreshnessRollback

namespace GoTufCodeCert.Proofs

open ConstellationCore.CertComb
open ConstellationCore.Protocol
open GoTufCodeCert.Spec
open GoTufCodeCert.Spec.FreshnessRollback

private theorem not_isExpired_implies_le (refTime expires : Nat)
    (h : (!(isExpiredModel refTime expires)) = true) : refTime ≤ expires := by
  unfold isExpiredModel at h
  cases hlt : decide (expires < refTime) with
  | true =>
    rw [hlt] at h
    cases h
  | false =>
    have hnot : ¬(expires < refTime) := of_decide_eq_false hlt
    exact Nat.le_of_not_lt hnot

private theorem not_lt_of_le_decide (a b : Nat) (h : b ≤ a) : decide (a < b) = false :=
  decide_eq_false (Nat.not_lt_of_le h)

theorem f3_roleFreshMonotonic_sound
    (requireStrict sigVerified : Bool) (prevVer newVer refTime expires : Nat) :
    RoleFreshAndMonotonic requireStrict prevVer newVer refTime expires
      (roleFreshMonotonicAccept requireStrict sigVerified prevVer newVer refTime expires) := by
  intro hacc
  unfold roleFreshMonotonicAccept at hacc
  have hfresh := not_isExpired_implies_le refTime expires (bool_and_right hacc)
  have hleft := bool_and_left hacc
  have hver := bool_and_right hleft
  cases requireStrict with
  | true =>
    exact ⟨Or.inl ⟨rfl, of_decide_eq_true hver⟩, hfresh⟩
  | false =>
    exact ⟨Or.inr ⟨rfl, of_decide_eq_true hver⟩, hfresh⟩

theorem f3_updateRoot_strict_next_version (sigVerified : Bool) (prevVer newVer : Nat)
    (h : updateRootAccept sigVerified prevVer newVer = true) :
    newVer = prevVer + 1 := by
  unfold updateRootAccept at h
  exact of_decide_eq_true (bool_and_right h)

theorem f3_updateTimestamp_no_rollback_and_fresh
    (sigVerified : Bool) (prevTs newTs prevSnap newSnap refTime expires : Nat)
    (h : updateTimestampAccept sigVerified true prevTs newTs prevSnap newSnap refTime expires = true) :
    prevTs < newTs ∧ prevSnap ≤ newSnap ∧ refTime ≤ expires := by
  unfold updateTimestampAccept at h
  have hfresh := not_isExpired_implies_le refTime expires (bool_and_right h)
  have h1 := bool_and_left h
  have hvers := bool_and_right h1
  exact ⟨of_decide_eq_true (bool_and_left hvers), of_decide_eq_true (bool_and_right hvers), hfresh⟩

theorem f3_updateSnapshot_no_rollback_and_fresh
    (sigVerified : Bool) (prevTg newTg tsSnap newSnap refTime expires : Nat)
    (h : updateSnapshotAccept sigVerified true prevTg newTg tsSnap newSnap refTime expires = true) :
    prevTg ≤ newTg ∧ newSnap = tsSnap ∧ refTime ≤ expires := by
  unfold updateSnapshotAccept at h
  have hfresh := not_isExpired_implies_le refTime expires (bool_and_right h)
  have h1 := bool_and_left h
  have heq := of_decide_eq_true (bool_and_right h1)
  have h2 := bool_and_left h1
  have hle := of_decide_eq_true (bool_and_right h2)
  exact ⟨hle, heq, hfresh⟩

theorem f3_updateTargets_version_and_fresh
    (sigVerified : Bool) (snapTg newTg refTime expires : Nat)
    (h : updateTargetsAccept sigVerified snapTg newTg refTime expires = true) :
    newTg = snapTg ∧ refTime ≤ expires := by
  unfold updateTargetsAccept at h
  have hfresh := not_isExpired_implies_le refTime expires (bool_and_right h)
  have h1 := bool_and_left h
  have heq := of_decide_eq_true (bool_and_right h1)
  exact ⟨heq, hfresh⟩

theorem f3_tufClient_all_reachable_safe (rVer tVer sVer tgVer now : Nat) :
    ∀ s, Reachable (tufClientSys rVer tVer sVer tgVer now) s → tufClientSafeInv s := by
  apply inv_holds_all_reachable
  constructor
  · intro s hinit
    rw [hinit]
    exact ⟨rfl, rfl⟩
  · intro s s' hinv hstep
    cases hstep with
    | advanceTimestamp newTs newSnap expires hguard =>
      have hts := f3_updateTimestamp_no_rollback_and_fresh true s.tsVer newTs s.snapVer newSnap s.refTime expires hguard
      have h1 : decide (newTs < s.tsVer) = false := not_lt_of_le_decide newTs s.tsVer (Nat.le_of_lt hts.1)
      have h2 : decide (newSnap < s.snapVer) = false := not_lt_of_le_decide newSnap s.snapVer hts.2.1
      have h3 : isExpiredModel s.refTime expires = false := not_lt_of_le_decide expires s.refTime hts.2.2
      exact ⟨by simp [hinv.1, h1, h2], by simp [hinv.2, h3]⟩
    | advanceSnapshot newTg expires hguard =>
      have hsn := f3_updateSnapshot_no_rollback_and_fresh true s.targetsVer newTg s.snapVer s.snapVer s.refTime expires hguard
      have h1 : decide (newTg < s.targetsVer) = false := not_lt_of_le_decide newTg s.targetsVer hsn.1
      have h2 : isExpiredModel s.refTime expires = false := not_lt_of_le_decide expires s.refTime hsn.2.2
      exact ⟨by simp [hinv.1, h1], by simp [hinv.2, h2]⟩

theorem f3_tufClient_epoch_no_rollback (rVer tVer sVer tgVer now : Nat) :
    ∀ s1 s2, ReachableFrom (tufClientSys rVer tVer sVer tgVer now) s1 s2 →
      tufClientEpoch s1 ≤ tufClientEpoch s2 := by
  intro s1 s2 hreach
  apply epoch_mono_reachable (tufClientSys rVer tVer sVer tgVer now) tufClientEpoch _ hreach
  intro s s' hstep
  cases hstep with
  | advanceTimestamp newTs newSnap expires hguard =>
    have hts := f3_updateTimestamp_no_rollback_and_fresh true s.tsVer newTs s.snapVer newSnap s.refTime expires hguard
    have hsum1 : s.tsVer + s.snapVer ≤ newTs + newSnap :=
      Nat.add_le_add (Nat.le_of_lt hts.1) hts.2.1
    exact Nat.add_le_add_right hsum1 s.targetsVer
  | advanceSnapshot newTg expires hguard =>
    have hsn := f3_updateSnapshot_no_rollback_and_fresh true s.targetsVer newTg s.snapVer s.snapVer s.refTime expires hguard
    exact Nat.add_le_add_left hsn.1 (s.tsVer + s.snapVer)

end GoTufCodeCert.Proofs
