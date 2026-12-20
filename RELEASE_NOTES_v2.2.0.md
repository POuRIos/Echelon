# Echelon v2.2.0

> **Windows 10 / 11 (x64) Release** introducing **next-generation anti-DPI protocols (`AnyTLS`, `AmneziaWG`, `VLESS XHTTP`, `ECH`)**, **ISP Censorship Forensics with offline SHA-256 HTML reports**, **Mihomo `tcp-concurrent`/`unified-delay` tuning**, and **10 tactile physics micro-interactions**.

---

## What's New

### 1. Next-Gen Anti-DPI Protocols & Core Tuning
- **AnyTLS (`anytls://`):** Full URI parsing, Clash YAML compilation, and Protocol Builder UI with uTLS fingerprint options (`chrome`, `firefox`, `safari`, `randomized`).
- **AmneziaWG / AWG (`amneziawg://` / `awg://`):** DPI-resistant WireGuard obfuscation (`Jc`, `Jmin`, `Jmax`, `S1`, `S2`, `H1`–`H4`), Clash `amnezia-wg-option` YAML, native `.conf` export, and 1-click **Randomize Safe AWG**.
- **VLESS XHTTP / SplitHTTP:** Full transport parsing and Clash `xhttp-opts` compilation (`path`, `host`, `mode`).
- **ECH (Encrypted Client Hello):** Optional `ech-opts` (Clash YAML) and `tls.ech` (sing-box JSON) controls inside the SNI Spoofing panel.
- **Mihomo Super-Tuning:** Added `tcp-concurrent: true` and `unified-delay: true` to generated VPN configs for parallel IP racing and normalized RTT scoring.

### 2. ISP Censorship Forensics & Offline HTML Report
- New **ISP Censorship Forensics** card (`Network & IP Tests → IP Leak & 204 Check`) backed by `POST /api/network/isp-forensics` and `GET /api/network/forensics-report`.
- Compares domestic vs. international TCP RTT alongside **QUIC (UDP 443)**, **DoT (TCP 853)**, DNS sinkhole, and IPv6 probes.
- Generates **3-Way Fault Attribution Cards** (*Local Link*, *Domestic Infrastructure*, *ISP Filtering & DPI*), recommends the optimal Echelon preset, and exports a **self-contained offline HTML report** with embedded SVG chart, optional public-IP redaction (`[REDACTED]`), and pure-Rust **SHA-256** digest.

### 3. 10 Tactile Physics Micro-Interactions
GPU-composited, RTL-safe, and `prefers-reduced-motion` compliant:
1. **Toggle Squash** — Elastic squash-and-stretch checkbox knob physics
2. **Hold to Confirm** — Progress-filled press-and-hold guard for destructive buttons (`Close All`, `Clear Log`, `Delete Key`, `Delete Profile`)
3. **Magnetic Buttons** — Subtle cursor-attraction pull on primary CTAs & Connection Orb
4. **Tap Pill Glide** — Spring-animated sliding pill indicator across `.sub-nav` & `.seg-tabs` (syncs on `FA ↔ EN` switch)
5. **Skeleton Handoff** — Shimmer placeholders cross-fading smoothly into live server/forensics DOM
6. **Button to Progress** — Inline percentage progress bar with completion/error states on async actions
7. **Origin-Aware Menus** — Modals & drawers scale from the triggering button's coordinates
8. **Search Expand** — Compact pill search bars expanding smoothly on focus with spring clear buttons
9. **Velocity Tilt** — Pointer-velocity-reactive 3D tilt & sheen on KPI and forensics cards
10. **Liquid Heart Favorites** — Animated SVG liquid wave + droplet burst favoriting servers with live `♥ Favorites` count

---

## Verification Summary
- **Cargo Test Suite:** **20/20** test targets passed with **0 warnings and 0 failures** (including new `tests/v2_2_protocols_forensics_and_motion_tests.rs`).
- **Release Binary:** `cargo build --release --bin Echelon` compiled cleanly (`10,734,080` bytes, **0 warnings**).
- **Live Browser & Responsive QA (`1280×800`, `1024×640`, `640×540`):** `0` console errors, `0` HTTP 4xx/5xx, `0` horizontal overflow, verified single-line `v2.2.0` pill and all 5 `.rail-actions` visible inside `800px`.
- **Win32 `WM_CLOSE` Shutdown:** `hwnd=1185912 closeSent=True hasExited=True leftProcs=0 ProxyEnable=0`.

---

## Installation (Windows 10 / 11 x64)
1. Download **`Echelon-v2.2.0-win64.zip`** below.
2. Extract all files into a folder (keep `Echelon.exe`, `WebView2Loader.dll`, and `wintun.dll` together).
3. Launch **`Echelon.exe`**.

> Previous releases **[`v2.1.0-pre`](https://github.com/POuRIos/Echelon/releases/tag/v2.1.0-pre)**, **[`v2.0.0`](https://github.com/POuRIos/Echelon/releases/tag/v2.0.0)**, and **[`v1.5.0`](https://github.com/POuRIos/Echelon/releases/tag/v1.5.0)** remain intact on the Releases page.
