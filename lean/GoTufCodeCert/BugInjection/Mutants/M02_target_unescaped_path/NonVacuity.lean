/-
  M02 Non-Vacuity: Clean `escapeSepBytes` confines both benign and traversal target paths to a single segment.
-/
import GoTufCodeCert.Spec.ParseAndCache
import GoTufCodeCert.Proofs.ParseAndCacheProofs
import GoTufCodeCert.BugInjection.Mutants.M02_target_unescaped_path.Witness

namespace GoTufCodeCert.BugInjection.Mutants.M02

open GoTufCodeCert.Spec.ParseAndCache
open GoTufCodeCert.Proofs

theorem m02_non_vacuity :
    cacheSegmentConfined (escapeSepBytes benignTargetPath) = true ∧
    cacheSegmentConfined (escapeSepBytes traversalTargetPath) = true ∧
    hasPathSep (escapeSepBytes traversalTargetPath) = false :=
  ⟨rfl, rfl, f4_escapeSepBytes_has_no_sep traversalTargetPath⟩

end GoTufCodeCert.BugInjection.Mutants.M02
