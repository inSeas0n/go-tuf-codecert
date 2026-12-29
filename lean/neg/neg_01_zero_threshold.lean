import GoTufCodeCert

/-
  Negative Control 01: Attempting to prove `verifyDelegateThreshold` accepts `threshold = 0`
  MUST be refuted by the Lean 4.37.0 kernel (`rc = 1`).
-/
open GoTufCodeCert.Spec.Threshold

example :
    verifyDelegateThreshold
      { delegator := .root
        roleExists := true
        roleNameValid := true
        roleKeyIds := [1]
        threshold := Int.ofNat 0
        verifiedDistinctPubKeys := 0
        uniqueSigKeyIds := true } = true := by
  rfl
