# H02: `GHSA-3633-5h82-39pq` — Key-ID vs PKIX Public-Key Deduplication & Duplicate Sig KeyIDs

- **Advisory:** `GHSA-3633-5h82-39pq` (`go-tuf < v0.3.2` and `go-tuf/v2 < v2.4.2`, verified in `v2.6.0`)
- **Upstream Anchor:** `metadata/metadata.go:VerifyDelegate` (`signingKeys[fingerprint] = true` over SHA-256 of PKIX public-key bytes) & `metadata/metadata.go:checkUniqueSignatures`
- **Sub-Mechanisms:**
  - `02a`: Same ECDSA P-256 public key registered under both `"ecdsa"` and `"ecdsa-sha2-nistp256"` keyIDs (`patches/02a_ghsa_3633_pkix_key_dedup.diff`, `WITNESS_TUF_02A_PKIX_KEYID_DOUBLE_COUNT`)
  - `02b`: Duplicate `keyid` entries inside `Signatures[]` (`patches/02b_ghsa_3633_dup_keyid_signatures.diff`, `WITNESS_TUF_02B_DUP_KEYID_SIG_BYPASS`)
- **Lean Disproofs:** `h02a_reverted_keyid_double_count_violates_spec`, `h02b_reverted_dup_sig_keyid_violates_spec`, `h02_reverted_violates_spec` (all `[]` zero axioms).
