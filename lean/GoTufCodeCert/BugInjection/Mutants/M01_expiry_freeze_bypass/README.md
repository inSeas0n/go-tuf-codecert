# M01 Mutant: Operational `TransSys` Expiry-Freeze Bypass

Exercises `ConstellationCore.Protocol.TransSys` reachability non-vacuity by dropping `!(isExpiredModel refTime expires)` in `TufClientStepExpiryMutant` while keeping identical violation observers (`expiredObserved`). Proves `m01_expiry_mutant_reaches_unsafe` (`[]` zero axioms), paired with live Go case `03b` (`WITNESS_TUF_03B_EXPIRY_FREEZE_BYPASS`).
