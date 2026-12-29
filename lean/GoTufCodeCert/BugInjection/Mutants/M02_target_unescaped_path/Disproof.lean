/-
  M02 Disproof: Omitting `url.PathEscape` leaves path separators in `targetPathRawMutant`, breaking confinement.
-/
import GoTufCodeCert.Spec.ParseAndCache
import GoTufCodeCert.BugInjection.Mutants.M02_target_unescaped_path.Witness
import GoTufCodeCert.BugInjection.Mutants.M02_target_unescaped_path.NonVacuity

namespace GoTufCodeCert.BugInjection.Mutants.M02

open GoTufCodeCert.Spec.ParseAndCache

theorem m02_unescaped_target_path_violates_confinement :
    cacheSegmentConfined (targetPathRawMutant traversalTargetPath) = false ∧
    hasPathSep (targetPathRawMutant traversalTargetPath) = true :=
  ⟨rfl, rfl⟩

end GoTufCodeCert.BugInjection.Mutants.M02
