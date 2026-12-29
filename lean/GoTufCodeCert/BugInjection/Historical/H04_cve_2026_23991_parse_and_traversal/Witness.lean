/-
  H04 (CVE-2026-23991 / GHSA-846p-jg2w-w324 + CVE-2026-24686 / GHSA-jqc5-w2xx-5vq4):
  Pre-verify `checkType` unchecked type-assertion panic DoS (04a) and multirepo / target cache
  path traversal bypass (04b).
-/
import GoTufCodeCert.Spec.ParseAndCache

namespace GoTufCodeCert.BugInjection.Historical.H04

open GoTufCodeCert.Spec.ParseAndCache

/-- Reverted 04a: accepts JSON without verifying `signed` is an object or `_type` is a string (pre-v2.3.1 panic site). -/
def checkTypeReverted (inp : CheckTypeInput) : Bool :=
  inp.jsonValid

def parseAndCacheBuggy04a (ct : CheckTypeInput) (repoBytes : List Nat) : Bool :=
  checkTypeReverted ct && validateRepoNameBytes repoBytes

/-- Reverted 04b: disables `validateRepoNameBytes` / path-escape confinement on cache paths. -/
def parseAndCacheBuggy04b (ct : CheckTypeInput) (_repoBytes : List Nat) : Bool :=
  checkTypeSafe ct

/-- Attack 04a: valid JSON `{"signed":"not-an-object"}` where `signedIsObj = false`. -/
def malformedSignedJson : CheckTypeInput :=
  { jsonValid := true, signedIsObj := false, hasTypeStr := false, typeMatches := false }

/-- Benign well-formed JSON metadata header. -/
def validMetadataHeader : CheckTypeInput :=
  { jsonValid := true, signedIsObj := true, hasTypeStr := true, typeMatches := true }

/-- Benign repo name `"sigstore-tuf-root"` as ASCII bytes. -/
def benignRepoBytes : List Nat :=
  [115, 105, 103, 115, 116, 111, 114, 101]

/-- Attack 04b: traversal repo name `"../escaped"` as ASCII bytes. -/
def traversalRepoBytes : List Nat :=
  [46, 46, 47, 101, 115, 99, 97, 112, 101, 100]

end GoTufCodeCert.BugInjection.Historical.H04
