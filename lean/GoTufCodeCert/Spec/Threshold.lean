/-
  GoTufCodeCert.Spec.Threshold — Tier-2 Executable Model for Family 1 (CVE-2026-23992)
  Mirrors metadata/metadata.go:VerifyDelegate (L322-L472) threshold & keyID validation.
-/
import Vendor.ConstellationCoreSingle

namespace GoTufCodeCert.Spec.Threshold

open ConstellationCore.CertComb

inductive DelegatorKind where
  | root
  | targetsStandard
  | targetsSuccinct

structure DelegatePolicy where
  delegator : DelegatorKind
  roleExists : Bool
  roleNameValid : Bool
  roleKeyIds : List Nat
  threshold : Int
  verifiedDistinctPubKeys : Nat
  uniqueSigKeyIds : Bool

def intAtLeastOne : Int → Bool
  | Int.ofNat 0 => false
  | Int.ofNat (_ + 1) => true
  | Int.negSucc _ => false

def intLeNat : Int → Nat → Bool
  | Int.ofNat k, n => decide (k ≤ n)
  | Int.negSucc _, _ => true

def delegatorNameGuard : DelegatorKind → Bool → Bool
  | .root, _ => true
  | .targetsStandard, valid => valid
  | .targetsSuccinct, _ => true

/-- Executable mirror of `(*Metadata[T]).VerifyDelegate` threshold/keyID/quorum checks. -/
def verifyDelegateThreshold (p : DelegatePolicy) : Bool :=
  p.roleExists &&
  delegatorNameGuard p.delegator p.roleNameValid &&
  decide (0 < p.roleKeyIds.length) &&
  intAtLeastOne p.threshold &&
  p.uniqueSigKeyIds &&
  intLeNat p.threshold p.verifiedDistinctPubKeys

/-- Batch certificate lifting `verifyDelegateThreshold` via `ConstellationCore.CertComb.checkAll`. -/
def checkAllDelegatePolicies (ps : List DelegatePolicy) : Bool :=
  checkAll verifyDelegateThreshold ps

end GoTufCodeCert.Spec.Threshold
