# Echelon `v3.2.0` — Security, Resilience, Supply-Chain & Documentation Consistency

**Release Assets:** `Echelon-v3.2.0-win64.zip`, `SHA256SUMS.txt`, `PROVENANCE.json`  
**Test Suite:** `24 / 24` test targets passing (`0` warnings, `0` failures)  
**Previous Releases Preserved:** `v3.1.0`, `v3.0.0`, `v2.2.0`, `v2.1.0-pre`, `v2.0.0`, `v1.5.0`

---

## Highlights (Ordered by Priority)

### 1. Local API Security & External Subscription SSRF Hardening
- **Per-Session CSRF Token (`X-Echelon-Token`):** Generated randomly (256-bit) on every startup, injected into `index.html` (`<meta name="echelon-csrf">`, served with `Cache-Control: no-store, private`), and verified via constant-time `ct_eq_hmac` on browser-context mutating requests, live sensitive control endpoints, and browser-context sensitive `GET` reads (`/api/vault`, `/api/backup/export`, `/api/settings`, `/api/identities`, `/api/diagnostics`).
- **Exact-Port `Host`, `Origin`, `Referer` & CORS Enforcement:** Rejects missing `Host` on live sockets, mismatched `:port` values in `Host`, cross-origin `Referer` headers, and non-matching CORS origins.
- **Internal Focus Auth & API Rate Limiting:** Single-instance focus handoff now requires `X-Echelon-Focus-Token` (`data/runtime.token`); unauthorized sensitive API bursts return `429 Too Many Requests` (`Retry-After`).
- **External Subscription SSRF Hardening:** Blocks embedded credentials, dangerous internal service ports (`22`, `23`, `25`, `53`, `135–139`, `143`, `445`, `1433`, `1521`, `2049`, `2375–2376`, `3306`, `3389`, `5432`, `5900`, `6379`, `9200`, `11211`, `27017`), metadata/internal hostnames, documentation/benchmark CIDRs (`192.0.2.0/24`, `198.18.0.0/15`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`), non-loopback fetch proxies, binary MIME/magic payloads (`MZ`, `\x7fELF`, `%PDF`, `\x89PNG`, `PK\x03\x04`, `\x1f\x8b`), and bare HTML error pages, with `6s` connect / `12s` hop / `30s` total timeouts and DNS-pinned redirects.
- **New Security Posture Endpoint:** `GET /api/security/posture`.

### 2. Crash-Safe Network Recovery
- **`proxy_guard.json` Written Before Mutation:** Records pre-change `ProxyEnable`/`ProxyServer`/`ProxyOverride`, `pid`, `engine_name`, `exe_path`, `mode`, `listen_port`, and `created_at_unix`.
- **PID-Verified Image Matching (`QueryFullProcessImageNameW`):** Never kills recycled unrelated PIDs during crash recovery.
- **Clean `ProxyOverride` Restoration:** Clears Echelon's bypass list when the user originally had no `ProxyOverride`.
- **Manual Recovery Endpoint:** `POST /api/vpn/recover-network` returns a structured `NetworkRecoveryReport`.

### 3. Engine Process Lifecycle & OS-Truth Sync
- **Win32 Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`):** Every spawned `mihomo.exe` and `xray.exe` engine is assigned to a `ChildJobObject` so the kernel terminates children automatically if Echelon crashes.
- **Serialized Connect (`connect_lock`):** Prevents concurrent connect calls from spawning duplicate engines.
- **Direct OS Liveness (`child.try_wait()`):** `VpnManager::status()` exposes `engine_pid` / `engine_alive` and automatically restores Windows proxy state if an engine exits unexpectedly.
- **Dedicated Xray-core v26 Supervisor Task:** Monitors `xray.exe` every 2s for crashes and cleans up network state immediately.

### 4. Release Integrity & Supply Chain
- Published alongside **`SHA256SUMS.txt`** and **`PROVENANCE.json`** (git commit SHA, `Cargo.lock` SHA-256, `rustc`/`cargo` versions, target triple, release profile flags, artifact sizes & hashes, and explicit `authenticode_signed: false` disclosure).
- Added `.github/workflows/ci.yml` and `.github/workflows/release.yml` (locked builds, optional Authenticode signing via `WINDOWS_CERT_PFX`, and `actions/attest-build-provenance@v2`).

### 5. Complete Documentation, English UI Parity & Version Consistency
- Updated `SECURITY.md`, `README.md`, `ARCHITECTURE.md` (all **23** Rust source files accurately documented), `BENCHMARKS.md`, `CONTRIBUTING.md`, and `CHANGELOG.md` to **`v3.2.0`** with a full **Feature Provenance & Version Matrix** (`v1.0` → `v3.2.0`), reconciled `46.81×` `CompiledRouteEngine` performance table, and **device-agnostic cross-hardware documentation**.
- Completed **100% English UI Parity across all 8 tabs** (including Settings dropdowns, R7 Security Integrity & Self-Test, Routing/AdBlock/SNI Spoofing, Lantern Nodes, Users & Profiles, and Result Modal) with zero Persian strings leaking in English (`LTR`) mode.

### 6. Strict Engineering Audit Remediation (`v3.2.0` Hardening Update)
- **Portable Build & CI/CD:** Removed hardcoded developer paths from `.cargo/config.toml`, `build.rs`, `src/win_native.rs`, and `src/core_check.rs`. Added MSVC `rc.exe`/Windows Kits/`llvm-rc` support and sibling `windres` discovery in `build.rs`. Added `windows-msvc` locked build/test + headless `/health` smoke test and `ubuntu-latest` static portability/doc audit to `.github/workflows/ci.yml`. Updated `.github/workflows/release.yml` to bundle `WebView2Loader.dll` + SHA-256-pinned `wintun-0.14.1.zip`, verify `signtool verify /pa /v` before reporting signed, compute post-sign hashes, and update existing releases via `gh release upload --clobber`.
- **Mandatory Job Object, Race-Free PID & Fail-Closed Proxy Guard:** `ChildJobObject::new_kill_on_close()`/`assign_child()` fail closed on Windows for `mihomo.exe`, `xray.exe`, and `psiphon` children. Replaced substring PID matching and `taskkill` TOCTOU with single-handle `verify_and_terminate_engine_process` + exact `image_path_matches_expected`. `proxy_guard.json` v2 records `applied_proxy_server`, writes atomically with `sync_all()` and Win32 user-only DACLs, quarantines corrupt JSON, skips restoring user-modified proxy settings, and keeps the guard file if Registry restore fails. Added real HTTP `204` health check for Xray, `child.try_wait()` inside startup readiness loops, WebView2 navigation/new-window guards, panic/console-ctrl/`ctrl_c()` cleanup, and non-blocking proxy restoration outside the `VpnRuntime` Mutex.
- **Strict API, CSRF Rotation & Keyed HMAC Audit:** Rejects port-less `Host` headers when `runtime_port != 80`, requires `X-Echelon-Token` on all mutating browser/live requests (except `/api/internal/focus`), adds `POST /api/security/rotate-csrf`, sets `Cache-Control: no-store, private` on all `/api/*` responses, validates `custom_lantern_url` against SSRF in `POST /api/settings`, extends `redact_secrets`, applies Win32 DACLs to sensitive files, and upgrades the audit log to a DPAPI-protected keyed HMAC-SHA256 key ring (`rotate_audit_key()`).
- **SSRF, Strict TLS `ServerHello` & Validator:** Blocks IPv4-compat IPv6, 6to4, Teredo, trailing dots, `%` zone IDs, and DNS rebinding wildcards; adds `5s` DNS timeout, global `SUB_FETCH_SEMAPHORE` (max 6), and pre-flight DNS checks on proxy-based fetches. Replaced the 6-byte TLS check with strict RFC 8446 `parse_tls_server_hello`, scoped `DNS_CACHE` by `(direct_bypass, egress_ip, host)` cleared by `invalidate_physical_egress_cache()`, distinguished `connection_refused` from `timeout`, added scan expiration metadata, and added Clash YAML empty-SNI TLS validation.
- **New Audit Test Suite:** Added `tests/v3_2_strict_audit_remediation_tests.rs` verifying portability, API/CSRF/Host hardening, SSRF & redaction, real Win32 `ChildJobObject` kill-on-close, exact PID matching, corrupt/user-modified Proxy Guard recovery, HMAC audit rotation/tamper/quarantine, strict TLS parsing, DNS invalidation, and `CompiledRouteEngine` parity.
