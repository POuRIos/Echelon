# Changelog

All notable changes to **Echelon** are documented in this file. Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [3.2.1] - 2026-12-21

### Fixed (P0 — Release Blocking)
- **CI Health Smoke Test (`.github/workflows/ci.yml`):** Validates actual `/health` schema (`HTTP 200`, `ok == true`, `app == "Echelon"`, `version == Cargo.toml`), captures stdout/stderr logs, adds a negative mismatched `Host` port test (`HTTP 403`), and enforces an exact `#[ignore]` gate (`bench_echelon_suite` only).
- **Release Packaging & `WebView2Loader.dll` Discovery (`.github/workflows/release.yml`):** Replaced wildcard `Get-ChildItem` discovery with non-wildcard multi-root lookup (`target\release\build`, `target`, Cargo registry `src`), added PE x64 header checks, clean-directory archive extraction & runtime `/health` + `/api/security/posture` smoke test, `actions/attest-build-provenance@v2`, non-destructive `v3.2.1` release publishing, and post-upload SHA-256 verification.

### Security (P1)
- **Fail-Closed DNS & Client-Pinned Proxy Fetch (`src/lantern/mod.rs`, `src/vpn.rs`, `src/server.rs`):** DNS timeout/error/empty results now fail closed on every hop (direct and proxied). Explicitly rejects `socks5h://`; `socks5://` sends client-pinned numeric IPs (`ATYP=0x01`/`0x04`); `http://` proxy pins `http://` targets to numeric IPs with preserved `Host` header and fails closed for `https://hostname` CONNECT.
- **Mandatory Win32 DACL Enforcement (`src/win_native.rs`, `src/storage.rs`, `src/vpn.rs`):** Added `verify_path_restricted_to_current_user` (checks `SE_DACL_PROTECTED` and every ACE SID) and `restrict_and_verify_path_to_current_user`; removed all ignored `let _ =` DACL calls on sensitive files/temps.
- **Independent Proxy Field Recovery (`ProxyGuardRecord` v3):** Tracks `applied_proxy_enable`, `applied_proxy_server`, and `applied_proxy_override` independently via `compute_proxy_restore_plan` / `apply_proxy_restore_plan` so user edits to `ProxyOverride` are never overwritten.
- **Unambiguous Process Recovery States (`src/win_native.rs`):** Splits `ProcessNotFound` from `AccessDenied` / `OpenFailed` / `InspectFailed` / `TerminationTimedOut` / `TerminationUnverified`, validates `WaitForSingleObject` + `GetExitCodeProcess`, and preserves `proxy_guard.json` and runtime configs when process status is unresolved.
- **Eliminated Audit HMAC Downgrade (`src/storage.rs`):** `try_append_audit` fails closed without writing hash-only entries when `audit_hmac.key` is corrupted/unreadable/missing-with-history; invalid key rings are never auto-replaced; unsigned entries after HMAC entries fail verification.

### Changed & Tested (P2)
- Replaced custom SHA-256/HMAC-SHA256 in `src/security.rs` with audited RustCrypto `sha2 = "0.10"`, `hmac = "0.12"`, and `subtle = "2"` (`ConstantTimeEq`).
- Added comprehensive behavioral regression suite `tests/v3_2_1_security_and_packaging_tests.rs` (`25 / 25` targets).

---

## [3.2.0] - 2026-12-20

### Security
- **Per-Session CSRF Token (`X-Echelon-Token`):** 256-bit random token injected into `index.html` (`<meta name="echelon-csrf">`, `Cache-Control: no-store, private`) and validated via `ct_eq_hmac` on browser-context mutating requests, live sensitive control endpoints, and sensitive browser-context `GET` reads.
- **Exact-Port `Host` / `Origin` / `Referer` / CORS Enforcement:** Live sockets require a `Host` header matching the active runtime port; `CorsLayer` echoes only exact-port loopback origins; single-instance focus handoff requires `X-Echelon-Focus-Token` (`data/runtime.token`).
- **Dedicated Unauthorized API Rate Limiter (`429`)** and **`GET /api/security/posture`**.
- **Hardened External Subscription SSRF Defense:** Blocks embedded URL credentials, sensitive internal service ports, metadata/internal hostnames, documentation/benchmark/NAT64 CIDRs, non-loopback fetch proxies, disallowed MIME types, binary magic bytes, and bare HTML pages, with `6s` connect / `12s` per-hop / `30s` total fetch timeouts and DNS-pinned redirects.

### Reliability & Supply Chain
- **Win32 `ChildJobObject` (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`):** Guarantees supervised `mihomo.exe` and `xray.exe` engines terminate on crash or abrupt exit.
- **PID-Verified Recovery (`QueryFullProcessImageNameW`) & `POST /api/vpn/recover-network`:** Saves extended `proxy_guard.json` before mutating Windows Registry, clears `ProxyOverride` when originally empty, serializes `connect()` with `connect_lock`, syncs `VpnManager::status()` with `child.try_wait()`, and supervises `xray.exe` every 2s.
- **Supply-Chain Provenance & CI/Release Workflows:** Added `.github/workflows/ci.yml`, `.github/workflows/release.yml`, `SHA256SUMS.txt`, and `PROVENANCE.json` (explicit `authenticode_signed: false` disclosure).

### Documentation
- Reconciled `SECURITY.md`, `README.md`, `ARCHITECTURE.md` (all **23** `.rs` files), `BENCHMARKS.md`, and `CHANGELOG.md` to **`v3.2.0`**, adding a Feature Provenance & Version Matrix and Release Integrity verification guide.

---

## [3.1.0] - 2026-12-20

### Added
- **Full `Xray-core v26.x` Protocol & Schema Parity:**
  - **VLESS XHTTP (`xhttpSettings`) & `raw` Transport:** Full URI parsing (`path`, `host`, `mode`, JSON `extra`) and Xray JSON compilation.
  - **VLESS Encryption & Post-Quantum REALITY (`mldsa65Verify`):** Preserves non-`none` VLESS `encryption` values and parses/emits `pqv` / `mldsa65Verify` inside `realitySettings`.
  - **Native Xray v26 Hysteria2 (`protocol: "hysteria"`):** Emits `settings.version: 2`, `streamSettings.network: "hysteria"`, `hysteriaSettings`, `finalmask.udp` (Salamander), and `finalmask.quicParams` (`congestion`, `brutalUp`/`brutalDown`, `udpHop`), with full validator checks in `src/validator.rs`.
  - **TLS ECH (`echConfigList`) & Native `streamSettings.finalmask`:** `apply_sni_spoof_xray` now supports `echConfigList` (`cloudflare-ech.com+https://1.1.1.1/dns-query` default or custom) and an optional **Xray v26 Native Finalmask** toggle (`#sniXrayFinalmask`).
  - **UDP Builder `Xray v26 JSON` Tab:** `BuilderOutput.xray_json` adds direct Xray v26 JSON export right alongside Share URI, Clash YAML, and sing-box JSON.
- **Dual-Engine Built-in VPN (`Mihomo` | `Xray-core v26`):** Added `#vpnEngineSeg` on `#tab-vpn`, `core_engine` / `xray_available` fields in `VpnConnectRequest` / `VpnStatus`, and `build_vpn_xray_config` supporting `system_proxy`, `tun` (`protocol: "tun"`), `local_only`, Stealth AdBlock, and 2-hop `dialerProxy` chaining.
- **100% English Repository Preview Screenshots:** Replaced `docs/preview-vpn.png` and `docs/preview-diagnostics.png` with crisp, untruncated English `1280×800` captures.

### Fixed
- **Responsive English Sidebar Labels (`@media (max-width: 1180px)`):** Widened `.app-shell:not(.sidebar-collapsed)` to `260px 1fr` and hid `.nav-btn kbd` on narrower desktop widths so **8 / 8** English sidebar labels render cleanly with zero ellipsis truncation.
- **Complete English Diagnostics Localization:** Added `auditUseVpnBtn` (`"VPN Port"` / `"پورت VPN"`) to `I18N.en` / `I18N.fa`.

---

## [3.0.0] - 2026-12-20

### Added
- **Per-Workspace Adaptive Depth (`Simple | Guided | Expert`):** Independent `.depth-switcher` controls inside `#tab-vpn`, `#tab-mixed`, `#tab-builder`, and `#tab-latency` persisted per workspace (`localStorage`), backed by a non-destructive `.depth-hidden` CSS layer that never clobbers dynamic `[hidden]` state.
- **Goal-Based Intent Studio (`#goalWizardCard` & `POST /api/wizard/synthesize`):** Non-technical composer with 5 selectable goal cards (`Gaming`, `AI & Dev`, `Streaming`, `Privacy`, `Share to Phone`) with Liquid Heart favorites, clean regional city selectors (`AE · Dubai`, `QA · Doha`, `OM · Muscat`, `SA · Riyadh`, `DE · Frankfurt`, `NL · Amsterdam`, `GB · London`, `US · New York`, `CH · Zurich`, `JP · Tokyo`, `SG · Singapore`), 4 squash toggles, one-click synthesis/connect, Hold-to-Confirm reset, and live `Score 100/100` synthesis summary.
- **`CompiledRouteEngine` (`src/mixed/exit_pin.rs`):** Pre-compiled `HashMap`/`HashSet`/bitwise-CIDR batch simulator with **exact parity** to legacy `simulate_route` and a verified **46.81× (`+4,581%`) `--release` speedup** (`266,891 µs → 5,701 µs`).
- **One-Click Connection Health Card (`#latencySimpleCard`):** Clean `Simple`-mode health check in Diagnostics.

### Changed
- **Spatial Liquid Glass 3.0 & Rebuilt 10-Physics Motion System:**
  - Removed conflicting `:hover { transform }` overrides on `.kpi-card`, `.btn`, `.vpn-orb`, and `.srv-card` so `rAF` spring integrators for Magnetic Buttons and Velocity Tilt operate unimpeded.
  - Decoupled interactive physics from Windows OS `prefers-reduced-motion` (now controlled cleanly by `data-appearance="static"` while ambient backdrop motion continues respecting OS reduced-motion).
  - Upgraded **Search Expand** (`40px → 260px` = **650%**), **Liquid Heart** (`1` `.lh-ring` shockwave + `10` radial `.lh-spark` particles), **Hold to Confirm** (`.holding-hot` + live `%`), **Button to Progress** (`.btn-prog-pct` + SVG `.btn-prog-check` draw), and **Origin-Aware Menu** (`Ctrl+K` fallback to `#cmdPaletteBtn`).
  - Widened `.app-shell` sidebar to `292px` so **0 / 8** Persian and English `.nav-lbl` labels truncate with ellipses at `1280×800`.

---

## [2.2.0] - 2026-12-20

### Added
- **Next-Gen Anti-DPI Protocols & Mihomo Tuning:**
  - **AnyTLS (`anytls://`):** Full URI parsing, Clash YAML compilation, and Protocol Builder support with uTLS fingerprint selection.
  - **AmneziaWG (`amneziawg://` / `awg://`):** Full DPI-resistant WireGuard obfuscation (`Jc`, `Jmin`, `Jmax`, `S1`, `S2`, `H1`–`H4`), Clash `amnezia-wg-option` YAML, native `.conf` export, and 1-click **Randomize Safe AWG**.
  - **VLESS XHTTP / SplitHTTP:** Full URI parsing and Clash `xhttp-opts` compilation (`path`, `host`, `mode`).
  - **Encrypted Client Hello (`ECH`):** Optional `ech-opts` (Clash YAML) and `tls.ech` (sing-box JSON) controls in `#sniSpoofCard`.
  - **Mihomo Super-Tuning:** Enabled `tcp-concurrent: true` and `unified-delay: true` across VPN Clash configs.
- **ISP Censorship Forensics & Offline HTML Report:**
  - Added `POST /api/network/isp-forensics` and `GET /api/network/forensics-report` contrasting domestic (`aparat.com`, `digikala.com`, `arvancloud.ir`) vs. international (`cloudflare.com`, `1.1.1.1`, `github.com`, `google.com`) TCP RTT plus QUIC (UDP 443), DoT (TCP 853), DNS sinkhole, and IPv6 checks.
  - Produces **3-Way Fault Attribution Cards**, recommended bypass strategy, and a self-contained offline HTML report with embedded SVG chart, optional IP redaction (`[REDACTED]`), and pure-Rust SHA-256 digest.
- **10 Tactile Physics Micro-Interactions (GPU-Composited & `prefers-reduced-motion` Safe):**
  - Toggle Squash, Hold to Confirm (`#vpnConnCloseAllBtn`, `#clearAuditBtn`, `#mVaultDeleteBtn`, `#profileDeleteBtn`), Magnetic Buttons, Tap Pill Glide (RTL/LTR-aware `.glide-indicator`), Skeleton Handoff, Button to Progress, Origin-Aware Menus, Search Expand, Velocity Tilt, and Liquid Heart Favorites (`♥ Favorites` filter with live counter & burst animation).

### Fixed
- **Single-Line Sidebar Labels:** Added `white-space: nowrap; overflow: hidden; text-overflow: ellipsis;` on `.nav-btn .nav-lbl` so all 5 `.rail-actions` fit cleanly inside `1280×800` in both English and Persian.
- **Instant `♥ Favorites` Counter Sync & Glide Repositioning:** Updated filter chip count immediately on heart toggle and synced `.glide-indicator` positions on `fa ↔ en` language switches.

---

## [2.1.0-pre] - 2026-12-15 (Pre-Release)

### Added
- **Progressive Disclosure on Connection Tab (`#vpnSubNav`):** Organized `#tab-vpn` into three clean, keyboard-accessible sub-views (`Connect & Servers`, `Chains, Bypass & Regions`, `Connections, Logs & Tuning`) so the primary screen remains calm and scannable while keeping every advanced feature one click away.
- **Actionable Empty State & Latency Quality Dots:** Added color-coded latency indicators (`.ping-dot.good` / `mid` / `bad`) on server chips and an empty-state panel with one-click **Reset Filters** and **Sync Pool** recovery actions.
- **Async Loading Feedback:** Added `.btn.is-loading` spinner states to Ping All, Pool Sync, and Regional Discovery actions.
- **Expanded `Ctrl+K` Command Palette:** Added direct VPN actions (`Connect / Disconnect VPN`, `Ping All VPN Servers`, `Sync VPN Server Pool`, sub-tab navigation, and `Add Custom VPN Server`) plus automatic `scrollIntoView` during `ArrowUp`/`ArrowDown` keyboard navigation.
- **Repository Documentation Suite:** Added [ARCHITECTURE.md](ARCHITECTURE.md), [SECURITY.md](SECURITY.md), [CONTRIBUTING.md](CONTRIBUTING.md), [CHANGELOG.md](CHANGELOG.md), and refreshed `docs/preview-vpn.png` + `docs/preview-diagnostics.png`.
- **Automated UX & A11y Regression Suite (`tests/v2_1_ux_a11y_and_polish_tests.rs`):** Enforces 100% `I18N.fa` / `I18N.en` key parity, `aria-label` / `aria-live` coverage, CSS token hygiene, and version alignment across Cargo, Win32 RC, and manifest.

### Changed
- **WCAG 2.2 AA Contrast & Keyboard Focus:** Boosted `--muted` contrast in Dark (`#9aaac2`) and AMOLED (`#9ca8bd`) themes, added `:focus-visible` focus rings across all interactive controls, and extended `@media (prefers-reduced-motion: reduce)` coverage.
- **Compact Sidebar & Button Hierarchy:** Tightened sidebar vertical spacing so all 5 utility actions fit cleanly inside `1280×800` viewports without clipping; prevented `.ver-pill` (`v2.1.0-pre`) from wrapping; introduced `.btn.ghost` and `.badge.subtle` tiers.

### Fixed
- **Root-Cause `[hidden]` CSS Override:** Added `[hidden] { display: none !important; }` so flex/grid utility classes can no longer force hidden controls (such as `#vpnElevateBtn`, `#vpnTunOptsBar`, and `#navBackdrop`) to render when `[hidden]` is set.
- **Broken CSS Variable References:** Replaced 3 invalid `var(--text)` references with `var(--fg)`.
- **5-Button `.rail-actions` Grid:** Updated `.rail-actions` from `repeat(4, 1fr)` to `repeat(5, 1fr)` so all 5 footer icons align on a single horizontal row.
- **Mobile Drawer Backdrop Geometry:** Added explicit `display: block; width: 100vw; height: 100vh;` to `.nav-backdrop` when open at narrow viewports.
- **Missing English Translations:** Added `data-i18n` bindings for `↻ Ping` and `↻ Scan IPs` on the Network & IP Tests tab.

---

## [2.0.0] - 2026-12-14

### Added
- Compiled subscription caching (60s TTL with mutation invalidation), hedged DoH DNS resolver with 300s unpoisoned cache, and concurrent 4-CDN mirror racing.
- Pre-gzipped static UI delivery with `ETag` / `304` revalidation (77.65% smaller wire payload).
- Full benchmark suite (`BENCHMARKS.md`) and `v2_0_performance_and_upgrade_bench.rs`.

### Changed
- Optimized physical-NIC egress detection (`99.97%` faster), Win32 proxy registry reads (`99.85%` faster), Clash rule validation (`94.19%` faster), VPN auto-failover (`84.97%` faster), and Clean-IP TLS/QUIC scanning (`56.95%` faster).
- Unified 100% first-party Echelon branding across UI and documentation.

---

## [1.5.0] - 2026-12-10

### Added
- Rebranded to **Echelon** (`Echelon.exe`) with native `Win32` System Proxy, `wintun.dll` TUN Mode, multi-hop `dialer-proxy` chains, `IP_UNICAST_IF` physical-NIC probe bypass, and harsh-network DoH resilience.
