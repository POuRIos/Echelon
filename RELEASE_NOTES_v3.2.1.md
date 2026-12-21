# Echelon `v3.2.1` — Final Security Audit Remediation & Verified Release Pipeline

**Release Assets:** `Echelon-v3.2.1-win64.zip`, `SHA256SUMS.txt`, `PROVENANCE.json`  
**Test Suite:** `25 / 25` test targets passing (`0` warnings, `0` failures)  
**Previous Releases Preserved:** `v3.2.0`, `v3.1.0`, `v3.0.0`, `v2.2.0`, `v2.1.0-pre`, `v2.0.0`, `v1.5.0`

---

## P0 — Release & CI/CD Pipeline Fixes
- **Health Smoke Test Fixed (`.github/workflows/ci.yml`):** Validates the actual `/health` schema (`HTTP 200`, `ok == true`, `app == "Echelon"`, `version == Cargo.toml`), captures full stdout/stderr logs on failure, adds a negative mismatched `Host` port check (`HTTP 403`), and enforces an exact `#[ignore]` gate (`bench_echelon_suite` only).
- **Robust `WebView2Loader.dll` Discovery & PE x64 Validation (`.github/workflows/release.yml`):** Uses non-wildcard recursive discovery across `target\release\build`, `target`, and Cargo registry `src`, checks PE x64 (`0x8664`) headers on `Echelon.exe`, `WebView2Loader.dll`, and SHA-256-pinned `wintun.dll` (`wintun-0.14.1.zip`), and documents MSVC `WebView2LoaderStatic.lib` vs GNU/gnullvm dynamic DLL linkage in `PROVENANCE.json`.
- **Clean-Directory Packaging & Post-Upload Verification:** Extracts `Echelon-v3.2.1-win64.zip` into a clean temp directory, validates every shipped file & hash, launches `Echelon.exe --headless` to verify `/health` and `/api/security/posture`, generates GitHub build provenance attestations (`actions/attest-build-provenance@v2`), publishes `v3.2.1` without touching `v3.2.0`, and re-downloads the published archive to verify SHA-256 integrity.

## P1 — Critical Security & Reliability Fixes
- **Fail-Closed DNS & Client-Pinned Proxy Fetch (`src/lantern/mod.rs`, `src/vpn.rs`, `src/server.rs`):** Eliminated fail-open DNS pre-flight handling; timeouts, errors, empty answers, and forbidden IPs fail closed on every hop. Explicitly rejects `socks5h://` (remote DNS bypasses pinning). Client-pinned `socks5://` sends resolved numeric IPv4/IPv6 (`ATYP=0x01`/`0x04`); `http://` proxy rewrites `http://` targets to pinned numeric IPs with preserved `Host` headers and fails closed on `https://hostname` CONNECT.
- **Mandatory Win32 DACL Enforcement & Verification (`src/win_native.rs`, `src/storage.rs`, `src/vpn.rs`):** Added `verify_path_restricted_to_current_user` (`GetNamedSecurityInfoW` + `SE_DACL_PROTECTED` + `GetAce` SID inspection) and `restrict_and_verify_path_to_current_user`. Removed ignored `let _ =` DACL calls across `save_proxy_guard_with_applied`, `write_json_atomic_unlocked`, `save_runtime_token`, `save_audit_keyring_unlocked`, and VPN runtime config creation.
- **Independent Proxy Field Recovery (`ProxyGuardRecord` v3):** Tracks `applied_proxy_enable`, `applied_proxy_server`, and `applied_proxy_override` independently via `compute_proxy_restore_plan` and `apply_proxy_restore_plan` so user edits to `ProxyOverride`, `ProxyServer`, or `ProxyEnable` are never overwritten on disconnect or crash recovery.
- **Unambiguous Process Recovery States (`src/win_native.rs`):** Split `NotRunningOrInaccessible` into `ProcessNotFound`, `AccessDenied`, `OpenFailed`, `InspectFailed`, `TerminationTimedOut`, and `TerminationUnverified`. Validates both `WaitForSingleObject` and `GetExitCodeProcess` (`!= STILL_ACTIVE`). Preserves `proxy_guard.json` and runtime configs whenever process status is unresolved.
- **Zero Audit HMAC Downgrade (`src/storage.rs`):** Added `inspect_audit_keyring_unlocked` and `try_append_audit`. Refuses to auto-replace corrupted/unreadable `audit_hmac.key` or auto-create a key when HMAC history exists, never writes downgraded hash-only entries on key-ring errors, and rejects unsigned entries appearing after HMAC-authenticated entries in `verify_audit_chain()`.

## P2 — Audited Cryptography & Behavioral Regression Tests
- **Audited RustCrypto & `subtle`:** Replaced custom SHA-256 and HMAC-SHA256 implementations in `src/security.rs` with `sha2 = "0.10"`, `hmac = "0.12"`, and `subtle = "2"` (`ConstantTimeEq`), and enabled `reqwest`'s `"socks"` feature.
- **New Behavioral Regression Suite (`tests/v3_2_1_security_and_packaging_tests.rs`):** Tests FIPS 180-4 & all 7 RFC 4231 vectors, real Win32 DACL ACE inspection (+ `S-1-1-0` rejection), independent proxy field recovery, PID `4` `AccessDenied` guard preservation, HMAC anti-downgrade on append/corrupt/directory/missing key rings, fail-closed DNS + real local SOCKS5 `ATYP=0x01` pinning verification, clean install/upgrade/cleanup, and `WebView2Loader.dll` PE x64 + `LoadLibraryW`.

## Known Limitations
- **Authenticode Signing:** Unsigned (`authenticode_signed: false`) until `WINDOWS_CERT_PFX` / `WINDOWS_CERT_PASSWORD` secrets are configured in GitHub repository settings; verify via `SHA256SUMS.txt` and `gh attestation verify`.
- **HTTP Proxy HTTPS Targets:** `http://` proxy URLs cannot enforce client-side DNS pinning for `https://hostname` CONNECT requests and therefore fail closed; use client-pinned `socks5://` instead.
