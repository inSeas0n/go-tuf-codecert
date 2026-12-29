/-
  H03 Disproof (CVE-2022-29173 / GHSA-66x3-6cw3-v5gj):
  Proves both reverted models (03a rollback + operational TransSys reachability, 03b expiry freeze)
  violate Tier-1 `RoleFreshAndMonotonic` and `tufClientSafeInv`.
-/
import Vendor.ConstellationCoreSingle
import GoTufCodeCert.Spec.SecuritySpec
import GoTufCodeCert.Spec.FreshnessRollback
import GoTufCodeCert.BugInjection.Historical.H03_cve_2022_29173_role_rollback.Witness
import GoTufCodeCert.BugInjection.Historical.H03_cve_2022_29173_role_rollback.NonVacuity

namespace GoTufCodeCert.BugInjection.Historical.H03

open ConstellationCore.Protocol
open GoTufCodeCert.Spec
open GoTufCodeCert.Spec.FreshnessRollback

theorem h03a_reverted_rollback_violates_spec :
    ¬ RoleFreshAndMonotonic true 2 1 1000 2000 (roleRollbackReverted true 1000 2000) := by
  intro hspec
  have hres := hspec rfl
  cases hres.1 with
  | inl hlt => exact absurd hlt.2 (by decide)
  | inr hfalse => cases hfalse.1

theorem h03a_reverted_transsys_reaches_unsafe :
    ∃ s, Reachable (tufClientSysRollbackReverted 1 2 2 2 1000) s ∧ ¬ tufClientSafeInv s := by
  let s0 := tufClientInit 1 2 2 2 1000
  let s1 : TufClientState :=
    { rootVer := 1
      tsVer := 1
      snapVer := 1
      targetsVer := 2
      refTime := 1000
      rollbackObserved := false || decide (1 < 2) || decide (1 < 2)
      expiredObserved := false || isExpiredModel 1000 2000 }
  have hstep : TufClientStepRollbackReverted s0 s1 :=
    TufClientStepRollbackReverted.advanceTimestampNoRollbackCheck s0 1 1 2000 rfl
  have hreach : Reachable (tufClientSysRollbackReverted 1 2 2 2 1000) s1 :=
    Reachable.step (Reachable.init rfl) hstep
  refine ⟨s1, hreach, ?_⟩
  intro hinv
  exact absurd hinv.1 (by decide)

theorem h03b_reverted_expiry_violates_spec :
    ¬ RoleFreshAndMonotonic true 2 3 2500 2000 (roleExpiryReverted true true 2 3) := by
  intro hspec
  have hres := hspec rfl
  exact absurd hres.2 (by decide)

theorem h03_reverted_violates_spec :
    (¬ RoleFreshAndMonotonic true 2 1 1000 2000 (roleRollbackReverted true 1000 2000)) ∧
    (¬ RoleFreshAndMonotonic true 2 3 2500 2000 (roleExpiryReverted true true 2 3)) :=
  ⟨h03a_reverted_rollback_violates_spec, h03b_reverted_expiry_violates_spec⟩

end GoTufCodeCert.BugInjection.Historical.H03
