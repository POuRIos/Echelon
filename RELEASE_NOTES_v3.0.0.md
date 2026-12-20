# Echelon `v3.0.0` — Spatial Liquid Glass 3.0, Per-Workspace Adaptive Depth & Intent Studio

**Release Asset:** `Echelon-v3.0.0-win64.zip` (Windows 10/11 x64)  
**Test Suite:** `21 / 21` test targets passing (`0` warnings, `0` failures)  
**Previous Releases Preserved:** `v2.2.0`, `v2.1.0-pre`, `v2.0.0`, `v1.5.0`

---

## Highlights

### 1. Per-Workspace Adaptive Depth (`Simple | Guided | Expert`)
Not a single blunt global toggle — every core workspace has its **own independent depth switcher** persisted via `localStorage`:
- **Connection (`#vpnDepthSeg`):** `Simple` shows only the Intent Studio + Power Orb; `Guided` adds telemetry & Bypass/Regions; `Expert` unlocks live Connections, Logs & Tunnel Tuning.
- **Routing & Chains (`#mixedDepthSeg`):** Independently switch between overview presets, exit pinning/adblock, and full SNI Spoofing / ECH / raw config compilation.
- **UDP Config Builder (`#builderDepthSeg`):** Progressive disclosure from basic host/port/auth to ALPN, Port Hopping, Salamander Obfs, uTLS Fingerprint, and AmneziaWG obfuscation matrices.
- **Diagnostics (`#latencyDepthSeg`):** `Simple` presents a clean one-click Connection Health Check; `Guided` adds direct-NIC controls & Audit; `Expert` reveals deep 204/QUIC/IP-leak/SNI suites and ISP Forensics.

### 2. Goal-Based Intent Studio (`POST /api/wizard/synthesize`)
Built for both beginners and power users: pick one or more goals (**Gaming**, **AI & Dev Tools**, **Streaming & Downloads**, **Privacy & AdBlock**, **Share to Phone**), choose an exit city (`AE · Dubai`, `QA · Doha`, `OM · Muscat`, `SA · Riyadh`, `DE · Frankfurt`, `NL · Amsterdam`, `GB · London`, `US · New York`, `CH · Zurich`, `JP · Tokyo`, `SG · Singapore`), toggle plain-language protections (**Stealth AdBlock**, **Bypass Domestic Sites**, **Whole-System TUN**, **Smart Anti-DPI Shield**), and synthesize a validated config (`Score 100/100`) in one click.

### 3. Spatial Liquid Glass 3.0 & All 10 Rebuilt Physics Patterns
Fixed the root causes that previously blunted micro-interactions on Windows:
- Decoupled interactive physics from Windows OS animation flags (controlled cleanly by the in-app **Liquid Glass / Static** toggle).
- Removed conflicting `:hover { transform }` overrides on `.kpi-card`, `.btn`, `.vpn-orb`, and `.srv-card`.
- Added `rAF` spring integrators for **Magnetic Buttons** and **Velocity Tilt**.
- **Search Expand:** `40px → 260px` (**650%** expansion, live-measured).
- **Liquid Heart:** `1` `.lh-ring` shockwave + `10` radial `.lh-spark` particles (DOM-verified on Goal Cards & Server Cards).
- **Origin-Aware Menu:** `Ctrl+K` animates directly from `#cmdPaletteBtn` (`.origin-aware-panel`, verified `count === 1`).
- **Hold to Confirm:** live `%` counter + `.holding-hot` tension micro-shake.
- **Button to Progress:** live `.btn-prog-pct` badge + animated SVG `.btn-prog-check` draw.
- **Tap Pill Glide:** pixel-accurate `.glide-indicator` synced across both FA (`RTL`) and EN (`LTR`).

### 4. High-Throughput `CompiledRouteEngine` (`46.81×` / `+4,581%` Faster)
Pre-compiled `HashMap` / `HashSet` / bitwise-CIDR batch route simulator in `src/mixed/exit_pin.rs` verified for **100% exact parity** with legacy `simulate_route`:

| Benchmark (`200` targets × `400` rules × `5` passes) | Legacy | `CompiledRouteEngine` | Speedup |
| --- | ---: | ---: | ---: |
| `--release` (`opt-level = 3, lto = thin`) | `266,891 µs` | **`5,701 µs`** | **`46.81×` (+4,581%)** |
| `debug` parity run | `721,288 µs` | **`10,441 µs`** | **`69.08×` (+6,808%)** |

---

## Live Verification Summary (Windows 11 x64)
- **Binary:** `Echelon.exe` — `10,834,944 bytes` (`0` compiler warnings)
- **Console / Network:** `0` console errors, `0` HTTP 4xx/5xx across 30 requests
- **Sidebar Integrity:** `0 / 8` truncated Persian labels at `1280×800`
- **Responsive Layouts:** `0` horizontal overflow at `1280×800`, `1024×640`, and `640×540`
- **Clean Shutdown:** Win32 `WM_CLOSE` → `hasExited=True`, `leftProcs=0`, `ProxyEnable=0`
