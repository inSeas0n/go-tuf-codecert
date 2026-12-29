# H04: CVE-2026-23991 (`GHSA-846p-jg2w-w324`) & CVE-2026-24686 (`GHSA-jqc5-w2xx-5vq4`) — Pre-Verify Parse Panic & Cache Path Traversal

- **Advisories:** `CVE-2026-23991` (`GHSA-846p-jg2w-w324`, fixed in `v2.3.1`) and `CVE-2026-24686` (`GHSA-jqc5-w2xx-5vq4`, fixed in `> v2.4.0`, verified in `v2.6.0`)
- **Upstream Anchors:** `metadata/metadata.go:checkType`, `metadata/multirepo/multirepo.go:validateRepoName`, `metadata/updater/updater.go:generateTargetFilePath`
- **Sub-Mechanisms:**
  - `04a`: Unchecked type assertions in `checkType[T]` causing pre-signature panic DoS on malformed JSON (`patches/04a_cve_2026_23991_checktype_panic.diff`, `WITNESS_TUF_04A_CHECKTYPE_PANIC_DOS`)
  - `04b`: TAP 4 multirepo `../escaped-repo` traversal + updater unescaped `../../escaped.txt` target cache escape (`patches/04b_cve_2026_24686_cache_path_traversal.diff`, `WITNESS_TUF_04B_CACHE_PATH_TRAVERSAL`)
- **Lean Disproofs:** `h04a_reverted_checktype_violates_spec`, `h04b_reverted_traversal_violates_spec`, `h04_reverted_violates_spec` (all `[]` zero axioms).
