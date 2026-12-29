/-
  GoTufCodeCert.Spec.SecuritySpec — Tier-1 Human-Audited Security Specification (<= 5% owned LOC)
  Target: theupdateframework/go-tuf v2.6.0 (commit 04f3122f8e27b8a2f73c521c6f3ae2282a7c043a)
  Pure Init-only Lean 4.37.0 (zero Mathlib, zero sorryAx, zero Classical.choice, zero Quot.sound).
-/
namespace GoTufCodeCert.Spec

/-- Family 1 (CVE-2026-23992): Delegation verification requires non-empty keyIDs and threshold >= 1. -/
def DelegateThresholdPositive (keyCount : Nat) (threshold : Int) (accepted : Bool) : Prop :=
  accepted = true → 0 < keyCount ∧ ∃ k : Nat, threshold = Int.ofNat k ∧ 1 ≤ k

/-- Family 2 (GHSA-3633-5h82-39pq): Quorum requires unique signature keyIDs and >= threshold distinct verified public keys. -/
def DistinctPubKeyQuorumSafe
    (threshold : Int) (distinctVerifiedPubKeys : Nat) (hasDupSigKeyId : Bool) (accepted : Bool) : Prop :=
  accepted = true →
    hasDupSigKeyId = false ∧
    ∃ k : Nat, threshold = Int.ofNat k ∧ 1 ≤ k ∧ k ≤ distinctVerifiedPubKeys

/-- Family 3 (CVE-2022-29173): Accepted metadata is non-expired (refTime <= expires) and version-monotonic. -/
def RoleFreshAndMonotonic
    (requireStrict : Bool) (prevVer newVer refTime expires : Nat) (accepted : Bool) : Prop :=
  accepted = true →
    ((requireStrict = true ∧ prevVer < newVer) ∨ (requireStrict = false ∧ prevVer ≤ newVer)) ∧
    refTime ≤ expires

/-- Family 4 (CVE-2026-23991 / CVE-2026-24686): Pre-verify JSON type check is panic-free and cache paths stay confined. -/
def TargetCachePathAndParseSafe
    (jsonValid signedIsObj hasTypeStr typeMatches pathSafe : Bool) (accepted : Bool) : Prop :=
  accepted = true →
    jsonValid = true ∧ signedIsObj = true ∧ hasTypeStr = true ∧ typeMatches = true ∧ pathSafe = true

/-- Compositional Crown Specification uniting all four TUF client security invariants. -/
def TufPipelineCrownSafe
    (keyCount : Nat) (threshold : Int) (distinctPubKeys : Nat) (hasDupSig : Bool)
    (requireStrict : Bool) (prevVer newVer refTime expires : Nat)
    (jsonValid signedIsObj hasTypeStr typeMatches pathSafe : Bool)
    (accThresh accQuorum accFresh accParse : Bool) : Prop :=
  DelegateThresholdPositive keyCount threshold accThresh ∧
  DistinctPubKeyQuorumSafe threshold distinctPubKeys hasDupSig accQuorum ∧
  RoleFreshAndMonotonic requireStrict prevVer newVer refTime expires accFresh ∧
  TargetCachePathAndParseSafe jsonValid signedIsObj hasTypeStr typeMatches pathSafe accParse

end GoTufCodeCert.Spec
