/-
  M01 Disproof: Dropping the expiry check lets `tufClientSysExpiryMutant` reach an unsafe frozen state.
-/
import Vendor.ConstellationCoreSingle
import GoTufCodeCert.Spec.FreshnessRollback
import GoTufCodeCert.BugInjection.Mutants.M01_expiry_freeze_bypass.Witness
import GoTufCodeCert.BugInjection.Mutants.M01_expiry_freeze_bypass.NonVacuity

namespace GoTufCodeCert.BugInjection.Mutants.M01

open ConstellationCore.Protocol
open GoTufCodeCert.Spec.FreshnessRollback

theorem m01_expiry_mutant_reaches_unsafe :
    ∃ s, Reachable (tufClientSysExpiryMutant 1 1 1 1 2500) s ∧ ¬ tufClientSafeInv s := by
  let s0 := tufClientInit 1 1 1 1 2500
  let s1 : TufClientState :=
    { rootVer := 1
      tsVer := 2
      snapVer := 2
      targetsVer := 1
      refTime := 2500
      rollbackObserved := false || decide (2 < 1) || decide (2 < 1)
      expiredObserved := false || isExpiredModel 2500 2000 }
  have hstep : TufClientStepExpiryMutant s0 s1 :=
    TufClientStepExpiryMutant.advanceTimestampNoExpiryCheck s0 2 2 2000 rfl
  have hreach : Reachable (tufClientSysExpiryMutant 1 1 1 1 2500) s1 :=
    Reachable.step (Reachable.init rfl) hstep
  refine ⟨s1, hreach, ?_⟩
  intro hinv
  exact absurd hinv.2 (by decide)

end GoTufCodeCert.BugInjection.Mutants.M01
