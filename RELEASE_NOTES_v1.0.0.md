# MasqueLantern Studio v1.0.0 — International Flagship Release

**Release Date:** 2026-12-07  
**Tag:** `v1.0.0`

## Highlights

### 1. Built-In Native VPN Client (`#tab-vpn`)
- **Direct Multi-Protocol Execution:** Connect directly inside MasqueLantern Studio using any available **MASQUE**, **Lantern**, **VLESS**, **VMess**, **Trojan**, **Shadowsocks**, **Hysteria2**, **TUIC**, or **Psiphon** server.
- **Three Windows Tunnel Modes:**
  - **System Proxy Mode** with automatic HKCU Internet Settings snapshot and guaranteed restoration on disconnect/exit.
  - **Full-System TUN Mode** powered by `wintun.dll` with automatic admin detection and one-click UAC elevation (`Relaunch as Admin`).
  - **Local Port Only Mode** (`mixed-port` SOCKS5 + HTTP).
- **Chain VPN (Double-Hop):** Visually select `Hop 1 (Entry / Front)` and `Hop 2 (Exit)` to tunnel traffic over `dialer-proxy` in one click.
- **Live Telemetry & Control:** 176px 3D Glass Power Orb, real-time upload/download throughput, total bandwidth, `generate_204` ping, exit IP + country + Cloudflare WARP trace, uptime counter, live `Rule / Global / Direct` routing switch, and live Mihomo core logs.

### 2. SNI Spoofing & Anti-DPI Engine
- Added `SniSpoofSettings` across **Clash/Mihomo**, **sing-box / Hiddify**, and **Xray** (`xray_pc` & `xray_mobile`):
  - Force-replace or preserve SNI (`spoof_sni` / `replace_sni`)
  - **uTLS Browser Fingerprint** (`chrome`, `firefox`, `safari`, `edge`, `ios`, `android`, `random`)
  - **TLS ClientHello Fragmentation** & **TLS Record Fragmentation** with customizable length/interval
  - **Anti-DPI Random UDP Noise Padding**
  - Automatic Xray `sni-fragment` freedom outbound + `dialerProxy` wiring (preserving existing Chain VPN `dialerProxy`).

### 3. Apple macOS 26 Tahoe Liquid Glass 2.0 UI
- Organic luminous wallpaper stage (`#lgWallpaper`) tailored for **Dark**, **AMOLED**, and **Light** themes.
- Real Chromium SVG `<feDisplacementMap>` convex-bezel optical refraction (`#lg-panel-refract` & `#lg-pill-refract`).
- Invisible-when-idle cursor droplet that springs smoothly around hovered controls with harmonic physics and multi-stop Fresnel specular rims.

### 4. Custom Flagship Brand Identity & Embedded Windows PE Icon
- Custom 1024×1024 macOS-style squircle emblem rendered via Skia, bundled as:
  - Embedded Windows PE `.exe` icon & version metadata (`assets/app.rc` + `build.rs`)
  - Native 64×64 taskbar, titlebar, and system tray icon
  - Served dynamically at `/logo.png` and `/favicon.ico`

### 5. Verification
- All Rust unit & integration test suites pass with **0 compiler warnings**.
- Headless Microsoft Edge visual verification and live Mihomo `local_only` VPN connect/disconnect tested cleanly.
