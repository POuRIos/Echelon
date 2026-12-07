# MasqueLantern Studio v1.0.0

<p align="center">
  <img src="assets/logo.png" alt="MasqueLantern Studio Logo" width="140" />
</p>

<p align="center">
  <strong>Flagship Multi-Protocol Windows VPN Client, MASQUE/WARP Generator, Anti-DPI SNI Spoofer &amp; Unified Subscription Studio</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Version-1.0.0-blue.svg" alt="Version 1.0.0" />
  <img src="https://img.shields.io/badge/Platform-Windows%2011%20%2F%2010%20x64-0078D6.svg" alt="Windows x64" />
  <img src="https://img.shields.io/badge/Built%20With-Rust%20%2B%20WebView2-orange.svg" alt="Rust + WebView2" />
  <img src="https://img.shields.io/badge/UI-Liquid%20Glass%202.0-22d3ee.svg" alt="Liquid Glass 2.0" />
</p>

---

## Overview

**MasqueLantern Studio** is a high-performance, native Windows desktop application (Rust + Axum + Wry/WebView2) that unifies:

1. **Built-In Native VPN Client (`#tab-vpn`)** — Connect directly inside the app across **MASQUE**, **Lantern**, **VLESS**, **VMess**, **Trojan**, **Shadowsocks**, **Hysteria2**, **TUIC**, and **Psiphon** with:
   - **System Proxy Mode** (atomic HKCU snapshot & clean restore on disconnect/quit)
   - **Full-System TUN Mode** (`wintun.dll` + one-click UAC elevation)
   - **Local Port Only Mode** (`mixed-port` SOCKS5/HTTP)
   - **Chain VPN (Double-Hop)** (`Hop 1 Entry -> Hop 2 Exit` via `dialer-proxy`)
   - **Live Telemetry**: Download/Upload throughput, total traffic, real `generate_204` ping, exit IP + country + WARP trace, uptime, and live `Rule / Global / Direct` switching.
2. **SNI Spoofing & Anti-DPI Engine** — Configurable `SniSpoofSettings` applied uniformly across **Clash/Mihomo**, **sing-box / Hiddify**, and **Xray** (`sni-fragment` freedom outbound + `dialerProxy` chaining, uTLS browser fingerprints, TLS ClientHello & Record fragmentation, and random UDP noise padding).
3. **Cloudflare White SNI & Clean-Port Scanner** — Live TLS `ServerHello` & QUIC probe against verified Iranian/global white SNIs and Cloudflare white HTTPS ports (`443`, `8443`, `4443`, CDN ports).
4. **Universal Multi-Client Subscription Engine** — Auto-detects User-Agent (`Clash/Mihomo`, `Hiddify`, `sing-box 1.12+`, `v2rayNG`, `Happ`, `MahsaNG`, `Xray`), supports per-user identities, LAN sharing, QR codes, and Stealth AdBlock without breaking website detection.
5. **macOS 26 Tahoe Liquid Glass 2.0 UI** — Luminous organic wallpaper stage, real Chromium SVG `<feDisplacementMap>` convex-bezel optical refraction, sculpted 3D glassmorphic squircle icons, Dark / AMOLED / Light themes, and Static / Liquid Glass appearance toggle.

---

## Architecture

```text
masque-lantern-studio/
├── assets/                 # 1024x1024 logo, multi-size icon.ico, 64x64 RGBA, app.rc
├── scripts/                # Skia/PIL brand asset generator
├── src/
│   ├── vpn.rs              # Built-in Mihomo VPN engine, Chain VPN, TUN & telemetry
│   ├── masque/             # WARP MASQUE registration, IP/SNI/port scanners & generators
│   ├── lantern/            # Live Lantern server fetcher & link parsers
│   ├── mixed/              # Clash, sing-box, Xray compilers, Exit Pin, AdBlock & SNI Spoof
│   ├── latency/            # 204 connectivity suite, IP leak audit & deep network trace
│   ├── win_native.rs       # Single-instance mutex, DPAPI encryption, HKCU proxy, UAC, DWM
│   ├── server.rs           # Axum REST & subscription server + security middleware
│   └── ui/                 # Embedded Liquid Glass 2.0 HTML/CSS/JS desktop frontend
└── tests/                  # Full unit + integration test suites
```

---

## Building from Source (Windows x64)

### Prerequisites
- Rust toolchain (`x86_64-pc-windows-gnullvm`)
- MinGW / `llvm-mingw` `windres` (for embedding `assets/app.rc` PE icon)
- Optional runtime cores for live VPN / core verification: `mihomo.exe`, `sing-box.exe`, `xray.exe`, and `wintun.dll` (for TUN mode)

### Build & Test
```powershell
cargo test --target x86_64-pc-windows-gnullvm
cargo build --release --target x86_64-pc-windows-gnullvm
```

The compiled executable (`target\x86_64-pc-windows-gnullvm\release\masque-lantern-studio.exe`) embeds the full web UI and flagship Windows PE icon in a single self-contained binary.

---

## Security & Privacy

- Loopback-bound API by default (`127.0.0.1:8787`) with optional token-gated LAN subscription sharing.
- Sensitive MASQUE private keys encrypted at rest with **Windows DPAPI**.
- Hash-chained audit log and atomic `.bak` storage recovery.
- Clean HKCU Windows System Proxy snapshot & automatic restoration on disconnect, tray exit, or process shutdown.
