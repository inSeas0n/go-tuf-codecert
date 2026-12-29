/-
  H01 Non-Vacuity: Fixed v2.6.0 accepts benign valid delegations while rejecting zero/negative thresholds.
-/
import GoTufCodeCert.Spec.SecuritySpec
import GoTufCodeCert.Spec.Threshold
import GoTufCodeCert.Proofs.ThresholdProofs
import GoTufCodeCert.BugInjection.Historical.H01_cve_2026_23992_zero_threshold.Witness

namespace GoTufCodeCert.BugInjection.Historical.H01

open GoTufCodeCert.Spec
open GoTufCodeCert.Spec.Threshold
open GoTufCodeCert.Proofs

theorem h01_non_vacuity :
    verifyDelegateThreshold benignValidDelegation = true ∧
    verifyDelegateThreshold witnessZeroThreshold = false ∧
    verifyDelegateThreshold witnessNegThreshold = false ∧
    DelegateThresholdPositive benignValidDelegation.roleKeyIds.length benignValidDelegation.threshold
      (verifyDelegateThreshold benignValidDelegation) :=
  ⟨rfl, rfl, rfl, f1_verifyDelegateThreshold_sound benignValidDelegation⟩

end GoTufCodeCert.BugInjection.Historical.H01
