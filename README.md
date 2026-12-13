# AetherGlass v1.5.0

<p align="center">
  <img src="assets/logo.png" alt="AetherGlass Logo" width="140" />
</p>

<p align="center">
  <strong>Flagship Multi-Protocol Anti-DPI Windows VPN Client, MASQUE/WARP Studio &amp; Clean IP Discovery Engine</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Version-1.5.0-blue.svg" alt="Version 1.5.0" />
  <img src="https://img.shields.io/badge/Platform-Windows%2011%20%2F%2010%20x64-0078D6.svg" alt="Windows x64" />
  <img src="https://img.shields.io/badge/Built%20With-Rust%20%2B%20WebView2-orange.svg" alt="Rust + WebView2" />
  <img src="https://img.shields.io/badge/UI-Liquid%20Glass%203.0-22d3ee.svg" alt="Liquid Glass 3.0" />
</p>

---

## Overview

**AetherGlass** is a native Windows desktop VPN and anti-censorship engineering suite (Rust + Axum + Wry/WebView2) built for maximum security, self-healing connectivity, and world-class macOS 26 Tahoe Liquid Glass 3.0 aesthetics:

1. **Built-In Native VPN Cockpit (`#tab-vpn`)** — Connect directly inside AetherGlass across **MASQUE**, **Lantern** (persistent multi-country cache), **VLESS**, **VMess**, **Trojan**, **Shadowsocks**, **Hysteria / Hysteria2**, **TUIC**, **WireGuard**, **SOCKS5**, **HTTP/HTTPS**, and **Psiphon**:
   - **Auto-Best & Auto-Fallback Groups** (`url-test` + `fallback`, `GLOBAL -> PROXY` synchronized) + **Post-Connect 204 Verification** & **Self-Healing Watchdog**.
   - **Unified Regional Discovery & Exit-Pin Sync** — Automatic country/region tagging (`🇦🇪 Arab Gulf/MENA`, `🇪🇺 Europe`, `🇺🇸 Americas`, `🌏 Asia-Pacific`) across English, Persian, ISO codes, and city names, plus live Pinned-Exit, Stealth AdBlock (`REJECT-DROP`), and protocol-safe SNI Spoof integration.
   - **System Proxy Mode** with crash-resilient `proxy_guard.json` snapshot & automatic orphan recovery on startup.
   - **Full-System TUN Mode** (`wintun.dll`, configurable `tun_stack` `system`/`gvisor`/`mixed`, `tun_mtu`, `strict_route`, encrypted DoH/DoT DNS with dynamic port + `fake-ip-filter`, `sniffer` enabled, one-click UAC elevation).
   - **Pro Chain VPN & Live Connections Inspector** (`pre_chain`, `post_chain`, `custom_2hop`, and 3-Hop `custom_3hop` `dialer-proxy` chains with same-server & loopback-exit guards), live throughput sparkline graph, real `generate_204` ping, Active Connections Inspector (search, per-row/all close, Flush Fake-IP DNS, Recheck), Quick-Add drawer, Local Proxy Copy Bar, and Reload (`↻`) / Ping-Sort (`⇅`) controls across every panel.
   - **Psiphon Auto-Discovery & Dual-Protocol Bridge** — Automatic Windows process/port/registry discovery (`psiphon3.exe`, `psiphon-tunnel-core.exe`, `warp-plus.exe`), dual `SOCKS5`/`HTTP` 204 prober, managed bridge lifecycle (`start`/`stop`/`status`), and 1-click auto-sync into the VPN Cockpit.
   - **Real Multi-Source Regional Server Discovery & GeoIP Verification (`src/region_discovery.rs`):** Live parallel discovery across `SoliSpirit`, `rzashakeri`, `silentshsh`, `barry-far`, `Proxifly`, `Geonode`, and `ProxyScrape` for Arab Gulf/MENA (`AE`, `QA`, `OM`, `SA`, `BH`, `KW`, `JO`, `TR`), Europe, Americas, and Asia-Pacific — verified with live `generate_204`/QUIC/TCP probes and `ip-api.com/batch` GeoIP confirmation, synced directly into the VPN Cockpit (`Regional` group) and Mixed Exit Pin (`matched_exact`).
   - **Windows Per-Monitor DPI v2 & Fluid Responsive UI (`assets/app.manifest`):** Embedded `PerMonitorV2` Win32 manifest + runtime `SetProcessDpiAwarenessContext` + DPI-aware work-area sizing, 3-tier responsive layout (`wide` / `compact` collapsible icon rail / `narrow` mobile drawer + `.mobile-topbar`), `ResizeObserver` sparklines, and Settings UI Scale (`Auto DPI`, `90%`–`125%`).
   - **Complete Clean Exit (`X` / `Exit`):** Clicking the window `X` (`WM_CLOSE`), Tray `Quit`, or the UI Power Exit button (`POST /api/app/exit`) disconnects VPN/Psiphon cleanly, flushes state, removes the tray icon, and terminates the process completely (`exitCode=0`, `0` background processes).
   - **PattNG MASQUE/H2 Anti-Filtering & FreeSocks Pre-Chain (`#vpnPattngCard`):** 30 verified PattNG bypass SNIs (`chatgpt.com`, `openai.com`, `ws.chatgpt.com`, `grok.com`, `chess.com`, `cloudflareinsights.com`, etc.) with `auto:pattng_bypass` rotation, `client-fingerprint: firefox` (uTLS), full `aether://` URI import & export, live IPv6 availability detection (`GET /api/network/ipv6-check`), and a **FreeSocks / SubChain** manager (`AUTO:MASQUE-H2` `dialer-proxy` chaining, mirror URL fallback, and automatic ephemeral `local_only` MASQUE-H2 tunnel fetch for filtered subscriptions).
   - **Direct-Socket Probe Bypass (`direct_probe_bypass`):** Bypasses Windows System Proxy, proxy environment variables (`.no_proxy()`), and active virtual TUN/VPN interfaces by resolving the real physical Ethernet/Wi-Fi adapter IPv4 + Win32 `GetBestInterface` index and binding outbound TCP/UDP probe sockets via `IP_UNICAST_IF`.
   - **Harsh-Network Discovery & Probing (`harsh_network_mode`):** Filters Iranian ISP DNS sinkholes (`10.10.34.34–36` & private/loopback hijacks), falls back to direct DoH JSON (`1.1.1.1`, `1.0.0.1`, `9.9.9.9:5053`), rotates across 4 GitHub/jsDelivr CDN mirrors + `mahdibland` aggregator, runs Stage-1B rescue Cloudflare IP/white-port scans, and bootstraps blocked regional feeds over an ephemeral `local_only` MASQUE-H2 tunnel.
   - **Graphite-Obsidian + Ice-Cyan UI Overhaul:** Crisp technical palette across Dark, AMOLED, Light, and Liquid Glass modes, refined geometric radii, zero decorative emoji clutter, and natural bilingual FA/EN copywriting.
   - **Official Open-Source Lantern Radiance Multi-Source Feed** — Direct native `getlantern/radiance` device provisioning & `config-new` fetching with DPAPI-encrypted `pro_token`, 1-click account rotation, and deduplicated merging with Edge Worker mirrors.
2. **Multi-Stage Clean IP Discovery Engine** — Stratified sampling across 10 Cloudflare MASQUE/Anycast `/24` ranges (`162.159.*` & `188.114.*`) + IPv6:
   - **Stage 1 (32 concurrent workers):** Real TLS `ServerHello` (H2) or RFC 9000 QUIC (H3) handshake filter — eliminates TCP-only DPI false positives.
   - **Stage 2 (Top 24 survivors):** 4-sample stability, jitter, and packet-loss scoring (`0–100`, Grades `S`/`A+`/`A`/`B`/`C`/`F`).
3. **SNI Spoofing & Anti-DPI Engine** — Unified `SniSpoofSettings` across **Clash/Mihomo**, **sing-box / Hiddify**, and **Xray** (`sni-fragment` freedom outbound + `dialerProxy`, uTLS browser fingerprints, TLS ClientHello & Record fragmentation, UDP noise padding).
4. **Hardened Security Architecture** — Per-session 256-bit Bearer-authenticated Mihomo controller (wiped & zeroized on disconnect), strict Anti-CSRF (`Sec-Fetch-Site` + exact-port `Origin` enforcement), Windows DPAPI at-rest key encryption, and hash-chained audit logs.
5. **Apple macOS 26 Tahoe Liquid Glass 3.0 UI** — Luminous depth wallpaper, chromatic optical refraction SVG filters (`#lg-pill-refract`), clean sub-navigation pill bars, 100% FA/EN bilingual parity, Dark / AMOLED / Light themes, and Static / Liquid Glass toggle.

---

## Building from Source (Windows x64)

```powershell
cargo test --target x86_64-pc-windows-gnullvm
cargo build --release --target x86_64-pc-windows-gnullvm
```
