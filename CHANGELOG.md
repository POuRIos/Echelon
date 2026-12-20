# Changelog

All notable changes to **Echelon** are documented in this file. Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
