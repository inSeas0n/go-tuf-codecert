import GoTufCodeCert

/-
  Negative Control 05: Attempting to prove `checkTypeSafe` accepts malformed JSON where
  `signedIsObj = false` (CVE-2026-23991) MUST be refuted (`rc = 1`).
-/
open GoTufCodeCert.Spec.ParseAndCache

example :
    checkTypeSafe
      { jsonValid := true
        signedIsObj := false
        hasTypeStr := false
        typeMatches := false } = true := by
  rfl
