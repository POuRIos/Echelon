# AetherGlass v1.3.0 — Real Regional Server Discovery, Per-Monitor DPI v2, Fluid Responsive Layout & Complete Clean Exit

## Highlights & Architectural Upgrades

### 1. Real Multi-Source Regional Server Discovery & GeoIP Verification (`src/region_discovery.rs`)
Replaced static/display-only country lists with a real-time discovery, probing, and GeoIP verification pipeline:
- **Multi-Source Parallel Fetching:** Aggregates live candidates from `SoliSpirit/v2ray-configs`, `rzashakeri/v2ray-configs`, `silentshsh/free-v2ray-configs-by-country`, `barry-far/V2ray-Config`, `Proxifly`, `Geonode`, and `ProxyScrape v4` (strictly filtering out `socks4` and non-routable/loopback IPs).
- **Live Protocol-Aware Probing:** Tests `SOCKS5` and `HTTP/HTTPS` proxies via real `cp.cloudflare.com/generate_204`, `Hysteria/Hysteria2/TUIC` via QUIC, and `VLESS/VMess/Trojan/Shadowsocks` via TCP RTT (`tokio::sync::Semaphore(24)`).
- **Batch GeoIP Confirmation (`ip-api.com/batch`):** Verifies the actual exit country, city, and ISP of every alive candidate and strictly filters mismatches on single-country queries so a server in another country never pretends to be UAE/Qatar/etc.
- **Unified Wiring:** Persists verified nodes in `data/regional_nodes.json`, tags them as `Regional` in the VPN Cockpit, feeds them into `Exit Pin` (`matched_exact`), `Mixed Studio`, and `/sub`, and surfaces live per-country server count badges (`🇦🇪 AE`, `🇶🇦 QA`, `🇴🇲 OM`, `🇸🇦 SA`, `🇧🇭 BH`, `🇹🇷 TR`, `🇩🇪 DE`, `🇳🇱 NL`, `🇬🇧 GB`, `🇺🇸 US`, `🇸🇬 SG`, `🇯🇵 JP`).

### 2. Windows Per-Monitor DPI v2 & Fluid Responsive UI (`assets/app.manifest`, `src/win_native.rs`)
- **Embedded Win32 `PerMonitorV2` Manifest (`assets/app.manifest`, `assets/app.rc`):** Declares `PerMonitorV2, PerMonitor`, `dpiAware=true/pm`, `longPathAware=true`, and Windows 10/11 compatibility inside the compiled PE binary.
- **DPI-Aware Work-Area Geometry:** Calls `SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2)` on startup, queries `GetDpiForSystem` + `SPI_GETWORKAREA` in logical pixels, and clamps saved/initial window dimensions cleanly across 100%–200% DPI displays.
- **3-Tier Adaptive Layout & Settings UI Scale:**
  - `wide` (`>= 980px`), `compact` (`861px–979px`, collapsible `96px` icon rail via `#sidebarToggleBtn`), and `narrow` (`<= 860px`, full-width `.mobile-topbar` + slide-over `.nav-rail` drawer preserving `.nav-footer` and exit controls).
  - `ResizeObserver` on `.workspace` & `#vpnTrafficCanvas` + Settings `#sUiScale` (`Auto DPI`, `90%`, `100%`, `110%`, `125%`).

### 3. Complete Clean Exit (`X` / Tray `Quit` / UI `Exit`)
- Clicking the window **`X`** (`WindowEvent::CloseRequested`), Tray `Quit Completely`, or the crisp SVG Power **Exit** button (`POST /api/app/exit`) disconnects VPN & Psiphon synchronously, flushes state, removes the runtime port & tray icon, hides the window, and terminates the process completely (`std::process::exit(0)` — zero lingering background processes).
- `AppSettings::default().close_to_tray` is now `false` by default (system tray hiding remains available explicitly via the tray menu).

## Verification
- **Rust Test Suite (`cargo test --no-fail-fast`):** All **15 test targets** passed with **0 warnings** and **0 failures**, including 5 new `v1_3_regional_dpi_exit_tests` (`PerMonitorV2` manifest check, `AppSettings::default().close_to_tray == false`, `RegionalNode` conversion + `matched_exact` + real `mihomo.exe -t -f` validation, `/api/regions/status` + `/api/app/exit` + Anti-CSRF 403, and responsive UI hooks).
- **Live Regional Discovery & VPN Connect (`127.0.0.1:18787`):**
  - `AE`: probed `40`, alive `27`, **6 GeoIP-verified UAE servers** (`Abu Dhabi` & `Dubai`, `13ms`) -> VPN `exit_pin_status == "matched_exact"`.
  - `TR`: probed `40`, alive `12`, **8 Turkish servers** (`Istanbul`, `8–15ms`).
  - `SA` / `QA`: honestly reported `0` when free public feeds returned no live verified nodes.
- **Multi-Viewport Browser QA (`1440×900`, `1024×640`, `640×540`):** **0 console JS errors**, zero horizontal overflow (`scrollWidth <= innerWidth`), crisp SVG Exit icon, and live `Regional` count badges.
- **Real Win32 `WM_CLOSE` Termination Test:** Sending `WM_CLOSE` directly to `AetherGlass v1.3.0` (`HWND 34672652`) exited cleanly (`hasExited=True`, `exitCode=0`, `0` background `masque-lantern-studio` or `mihomo` processes, `ProxyEnable=0`).
