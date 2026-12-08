# AetherGlass v1.0.0 — Flagship International Release

**Release Date:** 2026-12-08  
**Tag:** `v1.0.0`

## Highlights

### 1. Rebrand to **AetherGlass** & Refractive Emblem
- Rebranded across the native Windows shell, tray, PE `VERSIONINFO` (`ProductName=AetherGlass`), HTTP `/health`, subscription headers, and Liquid Glass UI.
- Upgraded 1024×1024 Skia squircle emblem with diagonal refractive prism ray and micro-specular bevels (`assets/logo-1024.png`, `assets/icon.ico`, `/logo.png`, `/favicon.ico`).

### 2. Maximum Security Hardening
- **Bearer-Authenticated Mihomo Controller:** Ephemeral 32-byte (64-hex) random secret generated per VPN session, verified via `Authorization: Bearer`, zeroized in memory, and `vpn_runtime/config.yaml` wiped on disconnect.
- **Crash-Resilient Proxy Guard:** Atomic `proxy_guard.json` persists the pre-VPN HKCU Windows System Proxy snapshot + Mihomo PID and automatically recovers orphaned sessions on startup.
- **Anti-CSRF & Hardened Headers:** Mutating endpoints enforce `Sec-Fetch-Site` (`same-origin`/`none`) and exact-port loopback `Origin` checks, plus `Permissions-Policy`, `Cross-Origin-Resource-Policy: same-origin`, and `Cross-Origin-Opener-Policy: same-origin`.
- **Zero-Leak VPN DNS:** Encrypted DoH/DoT nameservers (`1.1.1.1`, `dns.google`, `tls://1.1.1.1:853`), `sniffer` enabled, and `strict-route: true` in TUN mode.

### 3. Self-Healing Built-In VPN Engine (`#tab-vpn`)
- Added **Auto-Best** (`url-test`) and **Auto-Fallback** (`fallback`) Mihomo groups.
- Added post-connect `generate_204` verification and an automatic **Self-Healing Watchdog** that detects stalled connections and fails over to the fastest healthy server.
- Added `POST /api/vpn/ping-all` live server benchmarking, rolling 30-sample traffic sparkline canvas, and live health grades (`A+`–`Degraded`).

### 4. Multi-Stage Clean IP Discovery Engine
- Stratified sampling of **64 / 96 / 128 / 256** Cloudflare candidates across `162.159.192..199.0/24`, `188.114.96..99.0/24`, and IPv6.
- **Stage 1:** Real TLS `ServerHello` (H2) or RFC 9000 QUIC (H3) handshake filtering.
- **Stage 2:** 4-sample jitter, P95 latency, packet-loss, and `0–100` Clean Score (`S`/`A+`/`A`/`B`/`C`/`F`) qualification.

### 5. Clean Sub-Navigation Menus & Liquid Glass 3.0
- Added clean sub-navigation bars in **Studio** (`#mixedSubNav`) and **Clean IP Lab** (`#latencySubNav`), 100% FA/EN bilingual parity, and chromatic SVG optical refraction (`#lg-pill-refract`) for Apple macOS 26 Tahoe Liquid Glass 3.0.
