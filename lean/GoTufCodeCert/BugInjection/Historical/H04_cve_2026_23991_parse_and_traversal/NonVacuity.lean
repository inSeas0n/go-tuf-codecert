/-
  H04 Non-Vacuity: Fixed v2.6.0 accepts well-formed metadata + confined repo names while rejecting
  malformed JSON and `../` traversal names.
-/
import GoTufCodeCert.Spec.SecuritySpec
import GoTufCodeCert.Spec.ParseAndCache
import GoTufCodeCert.Proofs.ParseAndCacheProofs
import GoTufCodeCert.BugInjection.Historical.H04_cve_2026_23991_parse_and_traversal.Witness

namespace GoTufCodeCert.BugInjection.Historical.H04

open GoTufCodeCert.Spec
open GoTufCodeCert.Spec.ParseAndCache
open GoTufCodeCert.Proofs

theorem h04_non_vacuity :
    parseAndCacheAccept validMetadataHeader benignRepoBytes = true ∧
    parseAndCacheAccept malformedSignedJson benignRepoBytes = false ∧
    parseAndCacheAccept validMetadataHeader traversalRepoBytes = false ∧
    TargetCachePathAndParseSafe
      validMetadataHeader.jsonValid validMetadataHeader.signedIsObj
      validMetadataHeader.hasTypeStr validMetadataHeader.typeMatches
      (cacheSegmentConfined benignRepoBytes)
      (parseAndCacheAccept validMetadataHeader benignRepoBytes) :=
  ⟨rfl, rfl, rfl, f4_parseAndCacheAccept_sound validMetadataHeader benignRepoBytes⟩

end GoTufCodeCert.BugInjection.Historical.H04
