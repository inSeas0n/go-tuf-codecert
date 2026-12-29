/-
  GoTufCodeCert.Spec.KeyQuorum — Tier-2 Executable Model for Family 2 (GHSA-3633-5h82-39pq)
  Mirrors metadata/metadata.go:VerifyDelegate (L326-L468) PKIX public-key fingerprint dedup
  and checkUniqueSignatures (L1055-L1064) duplicate keyID rejection.
-/
import Vendor.ConstellationCoreSingle
import GoTufCodeCert.Spec.Threshold

namespace GoTufCodeCert.Spec.KeyQuorum

open GoTufCodeCert.Spec.Threshold

structure KeyBinding where
  keyId : Nat
  pubKeyFp : Nat

structure SigEntry where
  keyId : Nat
  sigValid : Bool

def natInList (x : Nat) : List Nat → Bool
  | [] => false
  | y :: ys => if decide (x = y) then true else natInList x ys

def dedupNats : List Nat → List Nat
  | [] => []
  | x :: xs =>
    let rest := dedupNats xs
    if natInList x rest then rest else x :: rest

def hasDupNat : List Nat → Bool
  | [] => false
  | x :: xs => if natInList x xs then true else hasDupNat xs

def sigKeyIds : List SigEntry → List Nat
  | [] => []
  | s :: ss => s.keyId :: sigKeyIds ss

/-- Exact mirror of `metadata.checkUniqueSignatures` (`metadata/metadata.go:L1055-L1064`). -/
def checkUniqueSignaturesModel (sigs : List SigEntry) : Bool :=
  !(hasDupNat (sigKeyIds sigs))

def lookupKeyFp (kid : Nat) : List KeyBinding → Option Nat
  | [] => none
  | kb :: kbs => if decide (kb.keyId = kid) then some kb.pubKeyFp else lookupKeyFp kid kbs

def findFirstSig (kid : Nat) : List SigEntry → Option SigEntry
  | [] => none
  | s :: ss => if decide (s.keyId = kid) then some s else findFirstSig kid ss

/-- Collect verified PKIX public-key fingerprints over `roleKeyIds`, mirroring `signingKeys[fingerprint] = true`. -/
def collectVerifiedPubKeyFps (keys : List KeyBinding) (sigs : List SigEntry) : List Nat → List Nat
  | [] => []
  | kid :: kids =>
    match lookupKeyFp kid keys with
    | none => collectVerifiedPubKeyFps keys sigs kids
    | some fp =>
      match findFirstSig kid sigs with
      | none => collectVerifiedPubKeyFps keys sigs kids
      | some s =>
        if s.sigValid then fp :: collectVerifiedPubKeyFps keys sigs kids
        else collectVerifiedPubKeyFps keys sigs kids

def allRoleKeysPresent (keys : List KeyBinding) : List Nat → Bool
  | [] => true
  | kid :: kids =>
    match lookupKeyFp kid keys with
    | none => false
    | some _ => allRoleKeysPresent keys kids

def distinctVerifiedPubKeyCount (keys : List KeyBinding) (sigs : List SigEntry) (roleKeyIds : List Nat) : Nat :=
  (dedupNats (collectVerifiedPubKeyFps keys sigs roleKeyIds)).length

/-- Executable mirror of `VerifyDelegate` distinct-public-key quorum + unique-signature-keyID gate. -/
def verifyKeyQuorum
    (keys : List KeyBinding) (sigs : List SigEntry) (roleKeyIds : List Nat) (threshold : Int) : Bool :=
  decide (0 < roleKeyIds.length) &&
  intAtLeastOne threshold &&
  checkUniqueSignaturesModel sigs &&
  allRoleKeysPresent keys roleKeyIds &&
  intLeNat threshold (distinctVerifiedPubKeyCount keys sigs roleKeyIds)

end GoTufCodeCert.Spec.KeyQuorum
