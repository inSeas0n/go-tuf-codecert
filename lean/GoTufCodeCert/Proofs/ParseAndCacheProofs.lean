/-
  GoTufCodeCert.Proofs.ParseAndCacheProofs — Soundness Proofs for Family 4
  (CVE-2026-23991 checkType pre-verify panic DoS, CVE-2026-24686 multirepo repoName traversal,
   GHSA-h95j-g597-frvp delegated role name collision, and updater target path confinement).
  Strictly theorems only (0 defs, 0 BugInjection imports).
-/
import Vendor.ConstellationCoreSingle
import GoTufCodeCert.Spec.SecuritySpec
import GoTufCodeCert.Spec.ParseAndCache

namespace GoTufCodeCert.Proofs

open ConstellationCore.CertComb
open ConstellationCore.ByteSec
open GoTufCodeCert.Spec
open GoTufCodeCert.Spec.ParseAndCache

private theorem alphaNum_not_dot (b : Nat) (h : tufAsciiAlphaNum b = true) :
    decide (b = 46) = false := by
  unfold tufAsciiAlphaNum tufAsciiDigit tufAsciiUpper tufAsciiLower at h
  cases bool_or_cases h with
  | inl h1 =>
    cases bool_or_cases h1 with
    | inl hd =>
      have hge : 48 ≤ b := of_decide_eq_true (bool_and_left hd)
      exact decide_eq_false (fun heq => by rw [heq] at hge; exact absurd hge (by decide))
    | inr hu =>
      have hge : 65 ≤ b := of_decide_eq_true (bool_and_left hu)
      exact decide_eq_false (fun heq => by rw [heq] at hge; exact absurd hge (by decide))
  | inr hl =>
    have hge : 97 ≤ b := of_decide_eq_true (bool_and_left hl)
    exact decide_eq_false (fun heq => by rw [heq] at hge; exact absurd hge (by decide))

private theorem alphaNum_is_rest (b : Nat) (h : tufAsciiAlphaNum b = true) :
    isRepoNameRestChar b = true := by
  unfold isRepoNameRestChar
  simp [h]

private theorem restChar_not_sep (b : Nat) (h : isRepoNameRestChar b = true) :
    tufPathSep b = false := by
  unfold isRepoNameRestChar at h
  unfold tufPathSep
  cases bool_or_cases h with
  | inl h1 =>
    cases bool_or_cases h1 with
    | inl h2 =>
      cases bool_or_cases h2 with
      | inl han =>
        unfold tufAsciiAlphaNum tufAsciiDigit tufAsciiUpper tufAsciiLower at han
        cases bool_or_cases han with
        | inl hdu =>
          cases bool_or_cases hdu with
          | inl hd =>
            have hge : 48 ≤ b := of_decide_eq_true (bool_and_left hd)
            have hle : b ≤ 57 := of_decide_eq_true (bool_and_right hd)
            have hne1 : decide (b = 47) = false := decide_eq_false (fun heq => by rw [heq] at hge; exact absurd hge (by decide))
            have hne2 : decide (b = 92) = false := decide_eq_false (fun heq => by rw [heq] at hle; exact absurd hle (by decide))
            simp [hne1, hne2]
          | inr hu =>
            have hge : 65 ≤ b := of_decide_eq_true (bool_and_left hu)
            have hle : b ≤ 90 := of_decide_eq_true (bool_and_right hu)
            have hne1 : decide (b = 47) = false := decide_eq_false (fun heq => by rw [heq] at hge; exact absurd hge (by decide))
            have hne2 : decide (b = 92) = false := decide_eq_false (fun heq => by rw [heq] at hle; exact absurd hle (by decide))
            simp [hne1, hne2]
        | inr hl =>
          have hge : 97 ≤ b := of_decide_eq_true (bool_and_left hl)
          have hne1 : decide (b = 47) = false := decide_eq_false (fun heq => by rw [heq] at hge; exact absurd hge (by decide))
          have hne2 : decide (b = 92) = false := decide_eq_false (fun heq => by rw [heq] at hge; exact absurd hge (by decide))
          simp [hne1, hne2]
      | inr hdot =>
        have heq : b = 46 := of_decide_eq_true hdot
        rw [heq]; decide
    | inr hdash =>
      have heq : b = 45 := of_decide_eq_true hdash
      rw [heq]; decide
  | inr hund =>
    have heq : b = 95 := of_decide_eq_true hund
    rw [heq]; decide

private theorem restChar_is_byte (b : Nat) (h : isRepoNameRestChar b = true) :
    isByte b = true := by
  unfold isRepoNameRestChar at h
  unfold isByte
  cases bool_or_cases h with
  | inl h1 =>
    cases bool_or_cases h1 with
    | inl h2 =>
      cases bool_or_cases h2 with
      | inl han =>
        unfold tufAsciiAlphaNum tufAsciiDigit tufAsciiUpper tufAsciiLower at han
        cases bool_or_cases han with
        | inl hdu =>
          cases bool_or_cases hdu with
          | inl hd =>
            have hle : b ≤ 57 := of_decide_eq_true (bool_and_right hd)
            exact decide_eq_true (Nat.le_trans hle (show 57 ≤ 255 by decide))
          | inr hu =>
            have hle : b ≤ 90 := of_decide_eq_true (bool_and_right hu)
            exact decide_eq_true (Nat.le_trans hle (show 90 ≤ 255 by decide))
        | inr hl =>
          have hle : b ≤ 122 := of_decide_eq_true (bool_and_right hl)
          exact decide_eq_true (Nat.le_trans hle (show 122 ≤ 255 by decide))
      | inr hdot =>
        have heq : b = 46 := of_decide_eq_true hdot
        rw [heq]; decide
    | inr hdash =>
      have heq : b = 45 := of_decide_eq_true hdash
      rw [heq]; decide
  | inr hund =>
    have heq : b = 95 := of_decide_eq_true hund
    rw [heq]; decide

private theorem checkAll_rest_no_sep (bs : List Nat) (h : checkAll isRepoNameRestChar bs = true) :
    hasPathSep bs = false := by
  induction bs with
  | nil => rfl
  | cons x xs ih =>
    simp only [checkAll] at h
    simp only [hasPathSep]
    rw [restChar_not_sep x (bool_and_left h), ih (bool_and_right h)]
    rfl

private theorem checkAll_rest_allBytes (bs : List Nat) (h : checkAll isRepoNameRestChar bs = true) :
    allBytes bs = true := by
  induction bs with
  | nil => rfl
  | cons x xs ih =>
    simp only [checkAll] at h
    simp only [allBytes]
    rw [restChar_is_byte x (bool_and_left h), ih (bool_and_right h)]
    rfl

private theorem checkAll_append_false_of_mem_false (p : Nat → Bool) (pfx : List Nat) (bad : Nat) (sfx : List Nat)
    (hbad : p bad = false) :
    checkAll p (pfx ++ (bad :: sfx)) = false := by
  induction pfx with
  | nil =>
    simp only [List.nil_append, checkAll]
    rw [hbad]
    rfl
  | cons x xs ih =>
    simp only [List.cons_append, checkAll]
    rw [ih]
    cases p x with
    | false => rfl
    | true => rfl

theorem f4_validateRepoName_implies_confined (bs : List Nat)
    (h : validateRepoNameBytes bs = true) :
    cacheSegmentConfined bs = true := by
  cases bs with
  | nil => cases h
  | cons b rest =>
    simp only [validateRepoNameBytes] at h
    have hb := bool_and_left h
    have hrest := bool_and_right h
    have hnotdot := alphaNum_not_dot b hb
    have hnotsep_b := restChar_not_sep b (alphaNum_is_rest b hb)
    have hnotsep_rest := checkAll_rest_no_sep rest hrest
    have hbyte_b := restChar_is_byte b (alphaNum_is_rest b hb)
    have hbyte_rest := checkAll_rest_allBytes rest hrest
    unfold cacheSegmentConfined
    have hlen : decide (0 < (b :: rest).length) = true :=
      decide_eq_true (Nat.zero_lt_succ rest.length)
    have hsep : hasPathSep (b :: rest) = false := by
      simp only [hasPathSep]
      rw [hnotsep_b, hnotsep_rest]
      rfl
    have hdot : isDotOrDotDotClean (b :: rest) = false := by
      cases rest with
      | nil =>
        simp only [isDotOrDotDotClean]
        exact hnotdot
      | cons b1 r1 =>
        cases r1 with
        | nil =>
          simp only [isDotOrDotDotClean]
          rw [hnotdot]
          rfl
        | cons _ _ => rfl
    have hbytes : allBytes (b :: rest) = true := by
      simp only [allBytes]
      rw [hbyte_b, hbyte_rest]
      rfl
    rw [hlen, hsep, hdot, hbytes]
    rfl

theorem f4_validateRepoName_rejects_slash_anywhere (pfx sfx : List Nat) :
    validateRepoNameBytes (pfx ++ (47 :: sfx)) = false := by
  cases pfx with
  | nil =>
    simp only [List.nil_append, validateRepoNameBytes]
    have h47 : tufAsciiAlphaNum 47 = false := by decide
    rw [h47]
    rfl
  | cons b rest =>
    simp only [List.cons_append, validateRepoNameBytes]
    have hbad : isRepoNameRestChar 47 = false := by decide
    rw [checkAll_append_false_of_mem_false isRepoNameRestChar rest 47 sfx hbad]
    cases tufAsciiAlphaNum b with
    | false => rfl
    | true => rfl

theorem f4_validateRepoName_rejects_backslash_anywhere (pfx sfx : List Nat) :
    validateRepoNameBytes (pfx ++ (92 :: sfx)) = false := by
  cases pfx with
  | nil =>
    simp only [List.nil_append, validateRepoNameBytes]
    have h92 : tufAsciiAlphaNum 92 = false := by decide
    rw [h92]
    rfl
  | cons b rest =>
    simp only [List.cons_append, validateRepoNameBytes]
    have hbad : isRepoNameRestChar 92 = false := by decide
    rw [checkAll_append_false_of_mem_false isRepoNameRestChar rest 92 sfx hbad]
    cases tufAsciiAlphaNum b with
    | false => rfl
    | true => rfl

theorem f4_validateRepoName_rejects_leading_dot (rest : List Nat) :
    validateRepoNameBytes (46 :: rest) = false := by
  simp only [validateRepoNameBytes]
  have hdot : tufAsciiAlphaNum 46 = false := by decide
  rw [hdot]
  rfl

theorem f4_escapeSepBytes_has_no_sep (bs : List Nat) :
    hasPathSep (escapeSepBytes bs) = false := by
  induction bs with
  | nil => rfl
  | cons b rest ih =>
    simp only [escapeSepBytes]
    cases h47 : decide (b = 47) with
    | true =>
      simp [hasPathSep, tufPathSep, ih]
    | false =>
      cases h92 : decide (b = 92) with
      | true =>
        simp [hasPathSep, tufPathSep, ih]
      | false =>
        simp [hasPathSep, tufPathSep, h47, h92, ih]

theorem f4_parseAndCacheAccept_sound (ct : CheckTypeInput) (repoBytes : List Nat) :
    TargetCachePathAndParseSafe
      ct.jsonValid ct.signedIsObj ct.hasTypeStr ct.typeMatches
      (cacheSegmentConfined repoBytes)
      (parseAndCacheAccept ct repoBytes) := by
  intro hacc
  unfold parseAndCacheAccept at hacc
  have hct := bool_and_left hacc
  have hrepo := bool_and_right hacc
  unfold checkTypeSafe at hct
  have h1 := bool_and_left hct
  have h2 := bool_and_left h1
  exact ⟨bool_and_left h2, bool_and_right h2, bool_and_right h1, bool_and_right hct,
         f4_validateRepoName_implies_confined repoBytes hrepo⟩

theorem f4_validateDelegatedRoleName_rejects_top_level :
    validateDelegatedRoleNameBytes [] = false ∧
    validateDelegatedRoleNameBytes [114, 111, 111, 116] = false ∧
    validateDelegatedRoleNameBytes [82, 79, 79, 84] = false ∧
    validateDelegatedRoleNameBytes [116, 105, 109, 101, 115, 116, 97, 109, 112] = false ∧
    validateDelegatedRoleNameBytes [115, 110, 97, 112, 115, 104, 111, 116] = false ∧
    validateDelegatedRoleNameBytes [116, 97, 114, 103, 101, 116, 115] = false := by
  refine ⟨rfl, rfl, rfl, rfl, rfl, rfl⟩

end GoTufCodeCert.Proofs
