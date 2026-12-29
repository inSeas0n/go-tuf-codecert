/-
  GoTufCodeCert.Spec.ParseAndCache — Tier-2 Executable Model for Family 4
  (CVE-2026-23991 checkType pre-verify panic DoS, CVE-2026-24686 multirepo repoName traversal,
   GHSA-h95j-g597-frvp delegated role name collision, and updater.go target cache path confinement).
-/
import Vendor.ConstellationCoreSingle

namespace GoTufCodeCert.Spec.ParseAndCache

open ConstellationCore.CertComb
open ConstellationCore.ByteSec

structure CheckTypeInput where
  jsonValid : Bool
  signedIsObj : Bool
  hasTypeStr : Bool
  typeMatches : Bool

/-- Mirror of `metadata.checkType[T]` (`metadata/metadata.go:L1078-L1116`) safe comma-ok checks. -/
def checkTypeSafe (inp : CheckTypeInput) : Bool :=
  inp.jsonValid && inp.signedIsObj && inp.hasTypeStr && inp.typeMatches

def tufAsciiDigit (b : Nat) : Bool :=
  decide (48 ≤ b) && decide (b ≤ 57)

def tufAsciiUpper (b : Nat) : Bool :=
  decide (65 ≤ b) && decide (b ≤ 90)

def tufAsciiLower (b : Nat) : Bool :=
  decide (97 ≤ b) && decide (b ≤ 122)

def tufAsciiAlphaNum (b : Nat) : Bool :=
  tufAsciiDigit b || tufAsciiUpper b || tufAsciiLower b

def isRepoNameRestChar (b : Nat) : Bool :=
  tufAsciiAlphaNum b || decide (b = 46) || decide (b = 45) || decide (b = 95)

/-- Exact byte-level mirror of `multirepo.validateRepoName` (`^[a-zA-Z0-9][a-zA-Z0-9._-]*$`). -/
def validateRepoNameBytes : List Nat → Bool
  | [] => false
  | b :: rest => tufAsciiAlphaNum b && checkAll isRepoNameRestChar rest

def tufPathSep (b : Nat) : Bool :=
  decide (b = 47) || decide (b = 92)

def hasPathSep : List Nat → Bool
  | [] => false
  | b :: rest => tufPathSep b || hasPathSep rest

def isDotOrDotDotClean (bs : List Nat) : Bool :=
  match bs with
  | [] => false
  | b0 :: r0 =>
    match r0 with
    | [] => decide (b0 = 46)
    | b1 :: r1 =>
      match r1 with
      | [] => decide (b0 = 46) && decide (b1 = 46)
      | _ :: _ => false

/-- Cache path segment confinement predicate: non-empty, no `/` or `\`, not `.` or `..`, all valid ASCII bytes. -/
def cacheSegmentConfined (bs : List Nat) : Bool :=
  decide (0 < bs.length) && !(hasPathSep bs) && !(isDotOrDotDotClean bs) && allBytes bs

/-- URL-path-escaped target filename (mirrors `updater.generateTargetFilePath` using `url.PathEscape`). -/
def escapeSepBytes : List Nat → List Nat
  | [] => []
  | b :: rest =>
    if decide (b = 47) then 37 :: 50 :: 70 :: escapeSepBytes rest
    else if decide (b = 92) then 37 :: 53 :: 67 :: escapeSepBytes rest
    else b :: escapeSepBytes rest

def toLowerAscii (b : Nat) : Nat :=
  if tufAsciiUpper b then b + 32 else b

def eqLowerBytes : List Nat → List Nat → Bool
  | [], [] => true
  | [], _ :: _ => false
  | _ :: _, [] => false
  | a :: as, b :: bs => decide (toLowerAscii a = toLowerAscii b) && eqLowerBytes as bs

/-- Mirror of `metadata.ValidateDelegatedRoleName` (`metadata/metadata.go:L1068-L1079`). -/
def validateDelegatedRoleNameBytes (bs : List Nat) : Bool :=
  decide (0 < bs.length) &&
  !(eqLowerBytes bs [114, 111, 111, 116]) &&
  !(eqLowerBytes bs [116, 105, 109, 101, 115, 116, 97, 109, 112]) &&
  !(eqLowerBytes bs [115, 110, 97, 112, 115, 104, 111, 116]) &&
  !(eqLowerBytes bs [116, 97, 114, 103, 101, 116, 115])

/-- Combined parse + cache-path acceptance predicate for Family 4. -/
def parseAndCacheAccept (ct : CheckTypeInput) (repoBytes : List Nat) : Bool :=
  checkTypeSafe ct && validateRepoNameBytes repoBytes

end GoTufCodeCert.Spec.ParseAndCache
