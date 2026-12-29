/-
  GoTufCodeCert.Spec.FreshnessRollback — Tier-2 Executable Model for Family 3 (CVE-2022-29173)
  Mirrors metadata/trustedmetadata/trustedmetadata.go (UpdateRoot, UpdateTimestamp,
  checkFinalTimestamp, UpdateSnapshot, checkFinalSnapshot, UpdateDelegatedTargets)
  and embeds the client update workflow as a `ConstellationCore.Protocol.TransSys`.
-/
import Vendor.ConstellationCoreSingle

namespace GoTufCodeCert.Spec.FreshnessRollback

open ConstellationCore.Protocol

inductive TufRole where
  | root
  | timestamp
  | snapshot
  | targets

/-- Exact mirror of `Signed.IsExpired(refTime)`: `referenceTime.After(signed.Expires)`. -/
def isExpiredModel (refTime expires : Nat) : Bool :=
  decide (expires < refTime)

/-- Mirror of `TrustedMetadata.UpdateRoot` (L55-L86): requires `newVer = prevVer + 1` and signature. -/
def updateRootAccept (sigVerified : Bool) (prevVer newVer : Nat) : Bool :=
  sigVerified && decide (newVer = prevVer + 1)

/-- Mirror of `TrustedMetadata.UpdateTimestamp` + `checkFinalTimestamp` (L95-L162). -/
def updateTimestampAccept
    (sigVerified hasPrev : Bool)
    (prevTsVer newTsVer prevSnapVer newSnapVer refTime expires : Nat) : Bool :=
  sigVerified &&
  (match hasPrev with
   | false => true
   | true => decide (prevTsVer < newTsVer) && decide (prevSnapVer ≤ newSnapVer)) &&
  !(isExpiredModel refTime expires)

/-- Mirror of `TrustedMetadata.UpdateSnapshot` + `checkFinalSnapshot` (L172-L257). -/
def updateSnapshotAccept
    (sigVerified hasPrev : Bool)
    (prevTargetsVer newTargetsVer tsSnapVer newSnapVer refTime expires : Nat) : Bool :=
  sigVerified &&
  (match hasPrev with
   | false => true
   | true => decide (prevTargetsVer ≤ newTargetsVer)) &&
  decide (newSnapVer = tsSnapVer) &&
  !(isExpiredModel refTime expires)

/-- Mirror of `TrustedMetadata.UpdateDelegatedTargets` (L265-L348). -/
def updateTargetsAccept
    (sigVerified : Bool)
    (snapTargetsVer newTargetsVer refTime expires : Nat) : Bool :=
  sigVerified &&
  decide (newTargetsVer = snapTargetsVer) &&
  !(isExpiredModel refTime expires)

/-- Unified freshness & monotonicity step decision across all TUF roles. -/
def roleFreshMonotonicAccept
    (requireStrict sigVerified : Bool)
    (prevVer newVer refTime expires : Nat) : Bool :=
  sigVerified &&
  (match requireStrict with
   | true => decide (prevVer < newVer)
   | false => decide (prevVer ≤ newVer)) &&
  !(isExpiredModel refTime expires)

/-- Operational client state for `ConstellationCore.Protocol.TransSys` reachability proofs. -/
structure TufClientState where
  rootVer : Nat
  tsVer : Nat
  snapVer : Nat
  targetsVer : Nat
  refTime : Nat
  rollbackObserved : Bool
  expiredObserved : Bool

def tufClientInit (rVer tVer sVer tgVer now : Nat) : TufClientState :=
  { rootVer := rVer
    tsVer := tVer
    snapVer := sVer
    targetsVer := tgVer
    refTime := now
    rollbackObserved := false
    expiredObserved := false }

/-- Operational step relation with symmetric violation observers (clean guard enforces monotonicity & freshness). -/
inductive TufClientStep : TufClientState → TufClientState → Prop where
  | advanceTimestamp (s : TufClientState) (newTsVer newSnapVer expires : Nat)
      (hguard : updateTimestampAccept true true s.tsVer newTsVer s.snapVer newSnapVer s.refTime expires = true) :
      TufClientStep s
        { rootVer := s.rootVer
          tsVer := newTsVer
          snapVer := newSnapVer
          targetsVer := s.targetsVer
          refTime := s.refTime
          rollbackObserved := s.rollbackObserved || decide (newTsVer < s.tsVer) || decide (newSnapVer < s.snapVer)
          expiredObserved := s.expiredObserved || isExpiredModel s.refTime expires }
  | advanceSnapshot (s : TufClientState) (newTargetsVer expires : Nat)
      (hguard : updateSnapshotAccept true true s.targetsVer newTargetsVer s.snapVer s.snapVer s.refTime expires = true) :
      TufClientStep s
        { rootVer := s.rootVer
          tsVer := s.tsVer
          snapVer := s.snapVer
          targetsVer := newTargetsVer
          refTime := s.refTime
          rollbackObserved := s.rollbackObserved || decide (newTargetsVer < s.targetsVer)
          expiredObserved := s.expiredObserved || isExpiredModel s.refTime expires }

def tufClientSys (rVer tVer sVer tgVer now : Nat) : TransSys TufClientState :=
  { init := fun s => s = tufClientInit rVer tVer sVer tgVer now
    step := TufClientStep }

def tufClientSafeInv (s : TufClientState) : Prop :=
  s.rollbackObserved = false ∧ s.expiredObserved = false

def tufClientEpoch (s : TufClientState) : Nat :=
  s.tsVer + s.snapVer + s.targetsVer

end GoTufCodeCert.Spec.FreshnessRollback
