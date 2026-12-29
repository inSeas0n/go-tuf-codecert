/-
  M02 Mutant: Target Cache Unescaped Path Separator Mutant (`generateTargetFilePath` without `url.PathEscape`).
-/
import GoTufCodeCert.Spec.ParseAndCache

namespace GoTufCodeCert.BugInjection.Mutants.M02

open GoTufCodeCert.Spec.ParseAndCache

/-- Mutant target path formatter: passes raw target path directly without escaping `/` or `\`. -/
def targetPathRawMutant (rawPath : List Nat) : List Nat :=
  rawPath

/-- Attack target path `"../../escaped.txt"` as ASCII bytes. -/
def traversalTargetPath : List Nat :=
  [46, 46, 47, 46, 46, 47, 101, 115, 99, 97, 112, 101, 100, 46, 116, 120, 116]

/-- Benign target path `"releases/app.tar.gz"` as ASCII bytes. -/
def benignTargetPath : List Nat :=
  [114, 101, 108, 101, 97, 115, 101, 115, 47, 97, 112, 112]

end GoTufCodeCert.BugInjection.Mutants.M02
