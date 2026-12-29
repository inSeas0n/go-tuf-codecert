/-
  H02 (GHSA-3633-5h82-39pq): Key-ID vs PKIX Public-Key Deduplication & Duplicate Sig KeyID Bypass
  Reverted historical models for 02a (keying `signingKeys[keyID]` instead of PKIX fingerprint)
  and 02b (disabling `checkUniqueSignatures`).
-/
import GoTufCodeCert.Spec.Threshold
import GoTufCodeCert.Spec.KeyQuorum

namespace GoTufCodeCert.BugInjection.Historical.H02

open GoTufCodeCert.Spec.Threshold
open GoTufCodeCert.Spec.KeyQuorum

/-- Reverted 02a: counts verified `keyID` strings (`signingKeys[keyID] = true`) instead of PKIX pubkey fingerprints. -/
def collectVerifiedKeyIdsBuggy (keys : List KeyBinding) (sigs : List SigEntry) : List Nat → List Nat
  | [] => []
  | kid :: kids =>
    match lookupKeyFp kid keys with
    | none => collectVerifiedKeyIdsBuggy keys sigs kids
    | some _ =>
      match findFirstSig kid sigs with
      | none => collectVerifiedKeyIdsBuggy keys sigs kids
      | some s =>
        if s.sigValid then kid :: collectVerifiedKeyIdsBuggy keys sigs kids
        else collectVerifiedKeyIdsBuggy keys sigs kids

def verifyKeyQuorumBuggy02a
    (keys : List KeyBinding) (sigs : List SigEntry) (roleKeyIds : List Nat) (threshold : Int) : Bool :=
  decide (0 < roleKeyIds.length) &&
  intAtLeastOne threshold &&
  checkUniqueSignaturesModel sigs &&
  allRoleKeysPresent keys roleKeyIds &&
  intLeNat threshold (dedupNats (collectVerifiedKeyIdsBuggy keys sigs roleKeyIds)).length

/-- Reverted 02b: disables `checkUniqueSignatures`, allowing duplicate keyID entries in `Signatures[]`. -/
def verifyKeyQuorumBuggy02b
    (keys : List KeyBinding) (sigs : List SigEntry) (roleKeyIds : List Nat) (threshold : Int) : Bool :=
  decide (0 < roleKeyIds.length) &&
  intAtLeastOne threshold &&
  allRoleKeysPresent keys roleKeyIds &&
  intLeNat threshold (distinctVerifiedPubKeyCount keys sigs roleKeyIds)

/-- Attack 02a: one ECDSA public key (fp=777) registered under two distinct keyIDs (11 and 12), threshold = 2. -/
def dupPubKeyBindings : List KeyBinding :=
  [{ keyId := 11, pubKeyFp := 777 }, { keyId := 12, pubKeyFp := 777 }]

def dupPubKeySigs : List SigEntry :=
  [{ keyId := 11, sigValid := true }, { keyId := 12, sigValid := true }]

def dupPubKeyRoleIds : List Nat := [11, 12]

/-- Attack 02b: duplicate keyID (11) repeated in Signatures[] with threshold = 1. -/
def singleKeyBinding : List KeyBinding :=
  [{ keyId := 11, pubKeyFp := 777 }]

def dupKeyIdSigs : List SigEntry :=
  [{ keyId := 11, sigValid := true }, { keyId := 11, sigValid := true }]

/-- Benign distinct-pubkey quorum: two genuinely distinct public keys (fp=777, fp=888), threshold = 2. -/
def benignDistinctKeys : List KeyBinding :=
  [{ keyId := 11, pubKeyFp := 777 }, { keyId := 12, pubKeyFp := 888 }]

end GoTufCodeCert.BugInjection.Historical.H02
