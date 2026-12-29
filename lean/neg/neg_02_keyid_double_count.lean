import GoTufCodeCert

/-
  Negative Control 02: Attempting to prove one public key registered under two distinct keyIDs
  satisfies `threshold = 2` in `verifyKeyQuorum` MUST be refuted (`rc = 1`).
-/
open GoTufCodeCert.Spec.KeyQuorum

example :
    verifyKeyQuorum
      [{ keyId := 11, pubKeyFp := 777 }, { keyId := 12, pubKeyFp := 777 }]
      [{ keyId := 11, sigValid := true }, { keyId := 12, sigValid := true }]
      [11, 12]
      (Int.ofNat 2) = true := by
  rfl
