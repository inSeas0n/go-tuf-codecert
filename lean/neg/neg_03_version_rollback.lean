import GoTufCodeCert

/-
  Negative Control 03: Attempting to prove `updateTimestampAccept` accepts rolled-back version
  `newTsVer = 1 < prevTsVer = 2` MUST be refuted (`rc = 1`).
-/
open GoTufCodeCert.Spec.FreshnessRollback

example :
    updateTimestampAccept true true 2 1 2 2 1000 4600 = true := by
  rfl
