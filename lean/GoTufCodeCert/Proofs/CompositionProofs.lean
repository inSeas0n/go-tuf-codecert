/-
  GoTufCodeCert.Proofs.CompositionProofs — Compositional Crown Theorem over all 4 Security Families
  Strictly theorems only (0 defs, 0 BugInjection imports — Kernel #6 compliant on Day 0).
-/
import GoTufCodeCert.Spec.SecuritySpec
import GoTufCodeCert.Spec.Threshold
import GoTufCodeCert.Spec.KeyQuorum
import GoTufCodeCert.Spec.FreshnessRollback
import GoTufCodeCert.Spec.ParseAndCache
import GoTufCodeCert.Proofs.ThresholdProofs
import GoTufCodeCert.Proofs.KeyQuorumProofs
import GoTufCodeCert.Proofs.FreshnessRollbackProofs
import GoTufCodeCert.Proofs.ParseAndCacheProofs

namespace GoTufCodeCert.Proofs

open GoTufCodeCert.Spec
open GoTufCodeCert.Spec.Threshold
open GoTufCodeCert.Spec.KeyQuorum
open GoTufCodeCert.Spec.FreshnessRollback
open GoTufCodeCert.Spec.ParseAndCache

theorem master_tuf_pipeline_crown_safe
    (p : DelegatePolicy)
    (keys : List KeyBinding) (sigs : List SigEntry) (roleKeyIds : List Nat)
    (requireStrict sigVerified : Bool) (prevVer newVer refTime expires : Nat)
    (ct : CheckTypeInput) (repoBytes : List Nat) :
    TufPipelineCrownSafe
      p.roleKeyIds.length p.threshold
      (distinctVerifiedPubKeyCount keys sigs roleKeyIds) (hasDupNat (sigKeyIds sigs))
      requireStrict prevVer newVer refTime expires
      ct.jsonValid ct.signedIsObj ct.hasTypeStr ct.typeMatches (cacheSegmentConfined repoBytes)
      (verifyDelegateThreshold p)
      (verifyKeyQuorum keys sigs roleKeyIds p.threshold)
      (roleFreshMonotonicAccept requireStrict sigVerified prevVer newVer refTime expires)
      (parseAndCacheAccept ct repoBytes) :=
  ⟨f1_verifyDelegateThreshold_sound p,
   f2_verifyKeyQuorum_sound keys sigs roleKeyIds p.threshold,
   f3_roleFreshMonotonic_sound requireStrict sigVerified prevVer newVer refTime expires,
   f4_parseAndCacheAccept_sound ct repoBytes⟩

end GoTufCodeCert.Proofs
