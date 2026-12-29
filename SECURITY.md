# Security Policy

## Scope & Defensive Verification Stance

`GoTufCodeCert` is a defensive formal-verification and regression-testing repository targeting `theupdateframework/go-tuf` tag **`v2.6.0`** (commit `04f3122f8e27b8a2f73c521c6f3ae2282a7c043a`, `Apache-2.0`). All `BugInjection/` suites and `patches/*.diff` files exclusively re-verify already-patched historical CVEs and GHSAs (`CVE-2026-23992`, `GHSA-3633-5h82-39pq`, `CVE-2022-29173`, `CVE-2026-23991`, `CVE-2026-24686`) inside isolated ephemeral temporary directories. No weaponized crash or denial-of-service exploit payloads against live deployments are authored or distributed here.

## Offline `v2.6.0` Live Audit Status

- **Audit Status:** `CLEAR_PUBLIC_PATCHED_UPSTREAM` (`artifacts/live_audit_report.json`)
- **Unpatched Live `v2.6.0` Defects Found:** `0` (`auto_embargo_latched: false`)
- **Defensive Checks Verified:** `13/13` across all 4 core security families (`01a`–`04b`) and 4 companion advisories (`GHSA-h95j-g597-frvp`, `GHSA-x8f5-9qx3-7q7m`, `GHSA-p9vg-j8w2-32cq`, `CVE-2024-47534`), with `0` Go `"unsafe"`/`"C"`/`//go:linkname` imports.

## Coordinated Vulnerability Disclosure (Verbatim Upstream `go-tuf` Policy)

If you discover a potential security issue in **`go-tuf`** itself, **do not** create a public GitHub issue or pull request. Notify the `go-tuf` maintainers via GitHub's official private vulnerability reporting workflow:

- **go-tuf Private Security Reporting:** https://github.com/theupdateframework/go-tuf/security/advisories/new
- **go-tuf Security Advisories:** https://github.com/theupdateframework/go-tuf/security/advisories
- **Disclosure Timeline:** `go-tuf` follows a 90-day coordinated disclosure timeline and supports reporting against the most recent release; include a description of the issue, the exact `go-tuf` version or commit SHA, and minimal reproduction steps.

If you discover a soundness bug or verification harness defect specific to `GoTufCodeCert`, contact `jdendres93@gmail.com`. Should any future offline audit detect an unpatched live upstream `go-tuf` defect, this repository automatically latches a local embargo (`auto_embargo_latched: true`, `0` public export rows, `0` remote pushes) until coordinated disclosure concludes.
