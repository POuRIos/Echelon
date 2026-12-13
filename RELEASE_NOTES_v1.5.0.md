# AetherGlass v1.5.0 Release Notes

**Release Date:** December 13, 2026  
**Platform:** Windows 10 / 11 (x64)

AetherGlass **v1.5.0** introduces **Direct-Socket Proxy/TUN Bypass**, **Harsh-Network Censorship Discovery**, a **Graphite-Obsidian + Ice-Cyan UI Overhaul**, and a complete **Persian & English Copywriting Rewrite**.

---

## Highlights & Changes

### 1. Direct-Socket Server Probing (`direct_probe_bypass`)
- Added **Direct Physical Egress Detection** in `src/win_native.rs` (`detect_physical_egress`, `query_best_if_index_for_ipv4`, `bind_socket_to_physical_if`) to identify the real physical Ethernet/Wi-Fi adapter IPv4 and Win32 interface index while ignoring virtual TUN/VPN adapters (`WinTun`, `mihomo`, `warp`, `cloudflare`, `psiphon`, `v2ray`, `hiddify`, `nekobox`, `outline`, `sing`).
- Updated TCP, UDP/QUIC, TLS SNI, SOCKS5, HTTP proxy, and `reqwest` HTTP probes (`src/latency.rs`, `src/vpn.rs`, `src/region_discovery.rs`) to bind outbound sockets directly to the physical adapter (`IP_UNICAST_IF`) and bypass Windows System Proxy / `HTTP(S)_PROXY` (`.no_proxy()`), ensuring accurate latency and server discovery even while a system-wide TUN VPN is active.
- Added `/api/network/egress-info` (`GET`) and `/api/network/probe-mode` (`POST`), plus synchronized **Direct Probe** and **Harsh Network** controls across the VPN Cockpit (`#vpnProbeStrip`), Diagnostics (`#latProbeStrip`), and Settings (`#sDirectProbe`, `#sHarshMode`).

### 2. Harsh-Network Discovery & Probing (`harsh_network_mode`)
- **DNS Sinkhole Defense:** Added `is_iran_dns_sinkhole()` and `resolve_host_unpoisoned()` with automatic DoH JSON fallback over numeric endpoints (`1.1.1.1`, `1.0.0.1`, `9.9.9.9:5053`) whenever ISP DNS returns `10.10.34.34–36` or poisoned local addresses.
- **Multi-CDN Failover & Aggregators:** Added 4-mirror CDN failover (`cdn.jsdelivr.net`, `fastly.jsdelivr.net`, `testingcf.jsdelivr.net`, `raw.githubusercontent.com`) across regional proxy feeds (`SoliSpirit`, `rzashakeri`, `silentshsh`, `proxifly`, `barry-far`, and `mahdibland`), plus `ipwho.is` GeoIP fallback when `ip-api.com` is blocked.
- **Stage-1B Rescue & Ephemeral Tunnel Bootstrap:** Added adaptive Stage-1B rescue probing for clean Cloudflare IPs & white ports (`443, 8443, 2053, 2083, 2087, 2096, 4443, 8095`) with fallback SNIs (`chatgpt.com`, `varzesh3.com`), and automatic ephemeral `local_only` MASQUE-H2 tunnel bootstrap when direct regional feeds are completely blackholed.

### 3. Heavy UI Design Overhaul & Human Copywriting
- **Graphite-Obsidian + Ice-Cyan Design:** Replaced loud indigo/purple/pink neon gradients in `src/ui/styles.css` with a crisp Graphite-Obsidian surface hierarchy and Ice-Cyan/Cobalt accents across Dark, AMOLED, Light, and Liquid Glass themes, paired with refined geometric card/button/badge radii.
- **Clean Iconography & Natural FA/EN Copy:** Stripped decorative emoji clutter from `src/ui/index.html` and `src/ui/app.js` and rewrote Persian and English labels, descriptions, and controls with clear, natural technical phrasing and 100% `I18N` key parity.

---

## Verification Summary
- **Rust Test Suite:** All 17 test targets passed (`cargo test --no-fail-fast`, 0 warnings).
- **Live Verification:** Confirmed `/health` (`v1.5.0`), `/api/network/egress-info` (`Wi-Fi`), live `local_only` VPN connection alongside direct-bypass `ping-all` and `scan-sni-ports`, and clean Win32 `WM_CLOSE` shutdown (`leftProcs=0`, `ProxyEnable=0`).
- **Browser Visual QA:** Verified Dark/Light themes, FA/EN layouts, `1280x800`, `1024x640` collapsed rail, and `640x540` narrow drawer with `0` console errors and `0` horizontal overflow.
