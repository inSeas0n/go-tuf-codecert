# M02 Mutant: Unescaped Target Cache Filename Path Separator

Exercises `ParseAndCache.cacheSegmentConfined` non-vacuity by omitting `url.PathEscape` (`escapeSepBytes`) on target path `"../../escaped.txt"`. Proves `m02_unescaped_target_path_violates_confinement` (`[]` zero axioms), paired with live Go case `04b` (`WITNESS_TUF_04B_CACHE_PATH_TRAVERSAL`).
