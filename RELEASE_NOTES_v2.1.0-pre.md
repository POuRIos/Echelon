# Echelon v2.1.0 (Pre-Release)

> **Windows 10 / 11 (x64) Pre-Release** focused on **progressive-disclosure UX, WCAG 2.2 AA accessibility, CSS/layout bug fixes, and principal-level repository documentation**.

---

## Highlights

### 1. Calm, User-Friendly Connection Cockpit (`#vpnSubNav`)
- Reorganized the primary **Connection** workspace into three clean sub-tabs:
  1. **Connect & Servers** *(Default)* — Spacious Connection Orb, Tunnel & Routing controls, 4-card Telemetry Strip, and Searchable Server Pool.
  2. **Chains, Bypass & Regions** — Regional country discovery (`AE`, `QA`, `OM`, `SA`, `BH`, `TR`, EU, US, APAC), 2-Hop / 3-Hop Chain Builder, Psiphon Bridge, and Adaptive H2-Stealth SNI Matrix.
  3. **Connections, Logs & Tuning** — Loopback port / Allow LAN settings, Active Connections Inspector, and Live Core Logs.
- Added **color-coded latency dots** (`good` / `mid` / `bad`) on server chips, an actionable **empty-state** with one-click **Reset Filters** and **Sync Pool** buttons, and inline loading spinners (`.btn.is-loading`) on async operations.

### 2. Root-Cause Bug Fixes & Accessibility (WCAG 2.2 AA)
- **Fixed `[hidden]` Override Bug:** Added `[hidden] { display: none !important; }` in `styles.css` so hidden elements (`#vpnElevateBtn`, `#vpnTunOptsBar`, `#navBackdrop`) never leak visually.
- **Fixed 3 Broken `var(--text)` Tokens:** Replaced with `var(--fg)` for consistent contrast across Dark, AMOLED, and Light themes.
- **Fixed 5-Icon Sidebar Footer Grid:** Updated `.rail-actions` to `repeat(5, 1fr)` and tightened sidebar vertical spacing so all 5 utility icons fit cleanly inside `1280×800` viewports without clipping, while `.ver-pill` (`v2.1.0-pre`) stays on a single line.
- **Full Keyboard & Screen-Reader Polish:** Added `:focus-visible` focus rings, `aria-label` on all icon-only buttons, `aria-live="polite"` on toast and connection state badges, `prefers-reduced-motion` support, and keyboard-navigable `Ctrl+K` Command Palette scrolling.
- **Complete `EN` / `FA` Parity:** Fixed missing English translations (`↻ Ping`, `↻ Scan IPs`) and enforced 100% `I18N.fa` / `I18N.en` key parity via automated tests.

### 3. Repository & Engineering Documentation
- Added [ARCHITECTURE.md](ARCHITECTURE.md), [SECURITY.md](SECURITY.md), [CONTRIBUTING.md](CONTRIBUTING.md), [CHANGELOG.md](CHANGELOG.md), and refreshed `docs/preview-vpn.png` + `docs/preview-diagnostics.png`.

---

## Verification Summary
- **Cargo Test Suite:** `tests/v2_1_ux_a11y_and_polish_tests.rs` (4/4 passing) + all 18 prior Rust test targets passing with **0 warnings**.
- **Release Binary:** `cargo build --release --bin Echelon` compiled cleanly (`10,561,024` bytes, 0 warnings).
- **Live Browser & Responsive QA (`1280×800`, `1024×640`, `640×540`):** `0` console errors, `0` HTTP 4xx/5xx errors, `0` horizontal overflow, verified `Ctrl+K` keyboard navigation, verified `#navBackdrop` drawer close, and visually inspected screenshots.
- **Win32 `WM_CLOSE` Shutdown:** Verified clean window close (`hasExited=True`, `leftProcs=0`, `ProxyEnable=0`).

---

## Installation (Windows 10 / 11 x64)
1. Download **`Echelon-v2.1.0-pre-win64.zip`** below.
2. Extract all files into a folder (keep `Echelon.exe`, `WebView2Loader.dll`, and `wintun.dll` together).
3. Launch **`Echelon.exe`**.

> Note: Previous stable release **[`v2.0.0`](https://github.com/POuRIos/Echelon/releases/tag/v2.0.0)** remains available on the Releases page.
