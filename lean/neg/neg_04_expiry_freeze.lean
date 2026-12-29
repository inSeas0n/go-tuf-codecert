import GoTufCodeCert

/-
  Negative Control 04: Attempting to prove `updateSnapshotAccept` accepts expired snapshot metadata
  (`refTime = 2500 > expires = 2000`) MUST be refuted (`rc = 1`).
-/
open GoTufCodeCert.Spec.FreshnessRollback

example :
    updateSnapshotAccept true true 1 2 2 2 2500 2000 = true := by
  rfl
