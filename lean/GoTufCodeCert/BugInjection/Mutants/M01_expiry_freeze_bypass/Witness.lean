/-
  M01 Mutant: Operational TransSys Expiry-Freeze Guard Omission (`checkFinalTimestamp` bypass).
-/
import Vendor.ConstellationCoreSingle
import GoTufCodeCert.Spec.FreshnessRollback

namespace GoTufCodeCert.BugInjection.Mutants.M01

open ConstellationCore.Protocol
open GoTufCodeCert.Spec.FreshnessRollback

/-- Mutant step relation: keeps monotonic version check but drops `!(isExpiredModel refTime expires)`. -/
inductive TufClientStepExpiryMutant : TufClientState → TufClientState → Prop where
  | advanceTimestampNoExpiryCheck (s : TufClientState) (newTsVer newSnapVer expires : Nat)
      (hver : decide (s.tsVer < newTsVer) && decide (s.snapVer ≤ newSnapVer) = true) :
      TufClientStepExpiryMutant s
        { rootVer := s.rootVer
          tsVer := newTsVer
          snapVer := newSnapVer
          targetsVer := s.targetsVer
          refTime := s.refTime
          rollbackObserved := s.rollbackObserved || decide (newTsVer < s.tsVer) || decide (newSnapVer < s.snapVer)
          expiredObserved := s.expiredObserved || isExpiredModel s.refTime expires }

def tufClientSysExpiryMutant (rVer tVer sVer tgVer now : Nat) : TransSys TufClientState :=
  { init := fun s => s = tufClientInit rVer tVer sVer tgVer now
    step := TufClientStepExpiryMutant }

end GoTufCodeCert.BugInjection.Mutants.M01
