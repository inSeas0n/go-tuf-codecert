/-
  M01 Non-Vacuity: Clean `tufClientSys` preserves `tufClientSafeInv` across fresh steps while rejecting expired metadata.
-/
import Vendor.ConstellationCoreSingle
import GoTufCodeCert.Spec.FreshnessRollback
import GoTufCodeCert.Proofs.FreshnessRollbackProofs
import GoTufCodeCert.BugInjection.Mutants.M01_expiry_freeze_bypass.Witness

namespace GoTufCodeCert.BugInjection.Mutants.M01

open ConstellationCore.Protocol
open GoTufCodeCert.Spec.FreshnessRollback
open GoTufCodeCert.Proofs

theorem m01_non_vacuity :
    updateTimestampAccept true true 1 2 1 2 1000 2000 = true ∧
    updateTimestampAccept true true 1 2 1 2 2500 2000 = false ∧
    tufClientSafeInv (tufClientInit 1 1 1 1 1000) :=
  ⟨rfl, rfl, ⟨rfl, rfl⟩⟩

end GoTufCodeCert.BugInjection.Mutants.M01
