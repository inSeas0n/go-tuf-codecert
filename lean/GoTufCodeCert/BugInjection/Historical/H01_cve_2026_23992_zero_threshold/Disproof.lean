/-
  H01 Disproof (CVE-2026-23992 / GHSA-fphv-w9fq-2525):
  Proves both reverted models (01a zero threshold & 01b negative threshold) violate Tier-1
  `DelegateThresholdPositive`.
-/
import GoTufCodeCert.Spec.SecuritySpec
import GoTufCodeCert.BugInjection.Historical.H01_cve_2026_23992_zero_threshold.Witness
import GoTufCodeCert.BugInjection.Historical.H01_cve_2026_23992_zero_threshold.NonVacuity

namespace GoTufCodeCert.BugInjection.Historical.H01

open GoTufCodeCert.Spec

theorem h01a_reverted_zero_violates_spec :
    ¬ DelegateThresholdPositive
        witnessZeroThreshold.roleKeyIds.length
        witnessZeroThreshold.threshold
        (verifyDelegateZeroReverted witnessZeroThreshold) := by
  intro hspec
  have hres := hspec rfl
  rcases hres.2 with ⟨k, hkEq, hkGe⟩
  cases hkEq
  exact absurd hkGe (by decide)

theorem h01b_reverted_neg_violates_spec :
    ¬ DelegateThresholdPositive
        witnessNegThreshold.roleKeyIds.length
        witnessNegThreshold.threshold
        (verifyDelegateNegReverted witnessNegThreshold) := by
  intro hspec
  have hres := hspec rfl
  rcases hres.2 with ⟨k, hkEq, _⟩
  cases hkEq

theorem h01_reverted_violates_spec :
    (¬ DelegateThresholdPositive
        witnessZeroThreshold.roleKeyIds.length
        witnessZeroThreshold.threshold
        (verifyDelegateZeroReverted witnessZeroThreshold)) ∧
    (¬ DelegateThresholdPositive
        witnessNegThreshold.roleKeyIds.length
        witnessNegThreshold.threshold
        (verifyDelegateNegReverted witnessNegThreshold)) :=
  ⟨h01a_reverted_zero_violates_spec, h01b_reverted_neg_violates_spec⟩

end GoTufCodeCert.BugInjection.Historical.H01
