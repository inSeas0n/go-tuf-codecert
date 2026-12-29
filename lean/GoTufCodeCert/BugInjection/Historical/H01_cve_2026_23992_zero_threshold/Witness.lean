/-
  H01 (CVE-2026-23992 / GHSA-fphv-w9fq-2525): Zero & Negative Threshold Bypass in VerifyDelegate
  Reverted historical models for both 01a (threshold = 0) and 01b (threshold = -1).
-/
import GoTufCodeCert.Spec.Threshold

namespace GoTufCodeCert.BugInjection.Historical.H01

open GoTufCodeCert.Spec.Threshold

/-- Reverted 01a model: omits `roleThreshold < 1` guard on `threshold = 0` (`if roleThreshold < 0`). -/
def verifyDelegateZeroReverted (p : DelegatePolicy) : Bool :=
  p.roleExists &&
  delegatorNameGuard p.delegator p.roleNameValid &&
  decide (0 < p.roleKeyIds.length) &&
  (match p.threshold with
   | Int.ofNat _ => true
   | Int.negSucc _ => false) &&
  p.uniqueSigKeyIds &&
  intLeNat p.threshold p.verifiedDistinctPubKeys

/-- Reverted 01b model: checks only `roleThreshold == 0`, allowing negative threshold `-1`. -/
def verifyDelegateNegReverted (p : DelegatePolicy) : Bool :=
  p.roleExists &&
  delegatorNameGuard p.delegator p.roleNameValid &&
  decide (0 < p.roleKeyIds.length) &&
  (match p.threshold with
   | Int.ofNat 0 => false
   | Int.ofNat (_ + 1) => true
   | Int.negSucc _ => true) &&
  p.uniqueSigKeyIds &&
  intLeNat p.threshold p.verifiedDistinctPubKeys

/-- Concrete 01a attack input: root-delegated timestamp role with `threshold = 0` and 0 valid signatures. -/
def witnessZeroThreshold : DelegatePolicy :=
  { delegator := .root
    roleExists := true
    roleNameValid := true
    roleKeyIds := [101]
    threshold := Int.ofNat 0
    verifiedDistinctPubKeys := 0
    uniqueSigKeyIds := true }

/-- Concrete 01b attack input: targets-delegated role with `threshold = -1` and 0 valid signatures. -/
def witnessNegThreshold : DelegatePolicy :=
  { delegator := .targetsStandard
    roleExists := true
    roleNameValid := true
    roleKeyIds := [201]
    threshold := Int.negSucc 0
    verifiedDistinctPubKeys := 0
    uniqueSigKeyIds := true }

/-- Benign positive-threshold delegation policy accepted by fixed v2.6.0. -/
def benignValidDelegation : DelegatePolicy :=
  { delegator := .root
    roleExists := true
    roleNameValid := true
    roleKeyIds := [101, 102]
    threshold := Int.ofNat 2
    verifiedDistinctPubKeys := 2
    uniqueSigKeyIds := true }

end GoTufCodeCert.BugInjection.Historical.H01
