/-
  H03 (CVE-2022-29173 / GHSA-66x3-6cw3-v5gj): Role Version Rollback & Freeze/Expiry Bypass
  Reverted historical models for 03a (omitted rollback checks, plus operational TransSys step)
  and 03b (bypassed metadata expiry check).
-/
import Vendor.ConstellationCoreSingle
import GoTufCodeCert.Spec.FreshnessRollback

namespace GoTufCodeCert.BugInjection.Historical.H03

open ConstellationCore.Protocol
open GoTufCodeCert.Spec.FreshnessRollback

/-- Reverted 03a: omits prior-trusted version rollback check (compares against 0 instead of prevVer). -/
def roleRollbackReverted
    (sigVerified : Bool) (refTime expires : Nat) : Bool :=
  sigVerified && !(isExpiredModel refTime expires)

/-- Reverted 03b: omits metadata expiration check (`IsExpired` bypassed, enabling freeze attacks). -/
def roleExpiryReverted
    (requireStrict sigVerified : Bool) (prevVer newVer : Nat) : Bool :=
  sigVerified &&
  (match requireStrict with
   | true => decide (prevVer < newVer)
   | false => decide (prevVer ≤ newVer))

/-- Operational reverted TransSys step relation with identical violation observers as clean `TufClientStep`. -/
inductive TufClientStepRollbackReverted : TufClientState → TufClientState → Prop where
  | advanceTimestampNoRollbackCheck (s : TufClientState) (newTsVer newSnapVer expires : Nat)
      (hguard : roleRollbackReverted true s.refTime expires = true) :
      TufClientStepRollbackReverted s
        { rootVer := s.rootVer
          tsVer := newTsVer
          snapVer := newSnapVer
          targetsVer := s.targetsVer
          refTime := s.refTime
          rollbackObserved := s.rollbackObserved || decide (newTsVer < s.tsVer) || decide (newSnapVer < s.snapVer)
          expiredObserved := s.expiredObserved || isExpiredModel s.refTime expires }

def tufClientSysRollbackReverted (rVer tVer sVer tgVer now : Nat) : TransSys TufClientState :=
  { init := fun s => s = tufClientInit rVer tVer sVer tgVer now
    step := TufClientStepRollbackReverted }

end GoTufCodeCert.BugInjection.Historical.H03
