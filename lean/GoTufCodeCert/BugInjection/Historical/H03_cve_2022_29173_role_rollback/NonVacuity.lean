/-
  H03 Non-Vacuity: Fixed v2.6.0 accepts fresh monotonic updates and rejects both rollback and expiry.
-/
import GoTufCodeCert.Spec.SecuritySpec
import GoTufCodeCert.Spec.FreshnessRollback
import GoTufCodeCert.Proofs.FreshnessRollbackProofs
import GoTufCodeCert.BugInjection.Historical.H03_cve_2022_29173_role_rollback.Witness

namespace GoTufCodeCert.BugInjection.Historical.H03

open GoTufCodeCert.Spec
open GoTufCodeCert.Spec.FreshnessRollback
open GoTufCodeCert.Proofs

theorem h03_non_vacuity :
    roleFreshMonotonicAccept true true 2 3 1000 2000 = true ∧
    roleFreshMonotonicAccept true true 2 1 1000 2000 = false ∧
    roleFreshMonotonicAccept true true 2 3 2500 2000 = false ∧
    RoleFreshAndMonotonic true 2 3 1000 2000 (roleFreshMonotonicAccept true true 2 3 1000 2000) :=
  ⟨rfl, rfl, rfl, f3_roleFreshMonotonic_sound true true 2 3 1000 2000⟩

end GoTufCodeCert.BugInjection.Historical.H03
