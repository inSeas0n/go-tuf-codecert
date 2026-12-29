import GoTufCodeCert

/-
  Negative Control 06: Attempting to prove `validateRepoNameBytes` accepts `"../escaped"`
  (CVE-2026-24686) MUST be refuted (`rc = 1`).
-/
open GoTufCodeCert.Spec.ParseAndCache

example :
    validateRepoNameBytes [46, 46, 47, 101, 115, 99, 97, 112, 101, 100] = true := by
  rfl
