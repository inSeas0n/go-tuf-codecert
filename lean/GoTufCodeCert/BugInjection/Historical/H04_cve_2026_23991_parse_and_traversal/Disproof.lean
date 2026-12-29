/-
  H04 Disproof (CVE-2026-23991 / CVE-2026-24686):
  Proves both reverted models (04a unchecked JSON type assertion & 04b traversal path bypass)
  violate Tier-1 `TargetCachePathAndParseSafe`.
-/
import GoTufCodeCert.Spec.SecuritySpec
import GoTufCodeCert.Spec.ParseAndCache
import GoTufCodeCert.BugInjection.Historical.H04_cve_2026_23991_parse_and_traversal.Witness
import GoTufCodeCert.BugInjection.Historical.H04_cve_2026_23991_parse_and_traversal.NonVacuity

namespace GoTufCodeCert.BugInjection.Historical.H04

open GoTufCodeCert.Spec
open GoTufCodeCert.Spec.ParseAndCache

theorem h04a_reverted_checktype_violates_spec :
    ¬ TargetCachePathAndParseSafe
        malformedSignedJson.jsonValid malformedSignedJson.signedIsObj
        malformedSignedJson.hasTypeStr malformedSignedJson.typeMatches
        (cacheSegmentConfined benignRepoBytes)
        (parseAndCacheBuggy04a malformedSignedJson benignRepoBytes) := by
  intro hspec
  have hres := hspec rfl
  exact absurd hres.2.1 (by decide)

theorem h04b_reverted_traversal_violates_spec :
    ¬ TargetCachePathAndParseSafe
        validMetadataHeader.jsonValid validMetadataHeader.signedIsObj
        validMetadataHeader.hasTypeStr validMetadataHeader.typeMatches
        (cacheSegmentConfined traversalRepoBytes)
        (parseAndCacheBuggy04b validMetadataHeader traversalRepoBytes) := by
  intro hspec
  have hres := hspec rfl
  exact absurd hres.2.2.2.2 (by decide)

theorem h04_reverted_violates_spec :
    (¬ TargetCachePathAndParseSafe
        malformedSignedJson.jsonValid malformedSignedJson.signedIsObj
        malformedSignedJson.hasTypeStr malformedSignedJson.typeMatches
        (cacheSegmentConfined benignRepoBytes)
        (parseAndCacheBuggy04a malformedSignedJson benignRepoBytes)) ∧
    (¬ TargetCachePathAndParseSafe
        validMetadataHeader.jsonValid validMetadataHeader.signedIsObj
        validMetadataHeader.hasTypeStr validMetadataHeader.typeMatches
        (cacheSegmentConfined traversalRepoBytes)
        (parseAndCacheBuggy04b validMetadataHeader traversalRepoBytes)) :=
  ⟨h04a_reverted_checktype_violates_spec, h04b_reverted_traversal_violates_spec⟩

end GoTufCodeCert.BugInjection.Historical.H04
