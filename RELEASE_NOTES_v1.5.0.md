# Echelon v1.5.0 (Pre-Release) — Windows 64-bit

**Release Type:** Pre-Release (`v1.5.0`)  
**Platform:** Windows 10 / 11 (`x86_64`)  
**Language & Stack:** Built natively in **Rust (Edition 2021)** + **Axum/Tokio** + **Wry/WebView2** + **Win32 FFI (`windows-sys`)** + **Mihomo** + **WinTun**

---

## What's New in v1.5.0

### 1. Rebrand to `Echelon` (`Echelon.exe`) & MIT License
- Renamed the desktop application, Windows executable (`Echelon.exe`), Win32 version resources (`assets/app.rc`), DPI manifest (`assets/app.manifest`), HTTP User-Agent, and UI headers from legacy names to **Echelon**.
- Preserved backward compatibility with existing DPAPI-encrypted vaults (`MasqueLanternStudio-DPAPI-v4` entropy) and user data directories.
- Added an official **MIT License** (`LICENSE`).

### 2. Direct-Socket Server Probing (`direct_probe_bypass`)
- Implemented physical network interface detection (`detect_physical_egress`, `query_best_if_index_for_ipv4`, `bind_socket_to_physical_if`) in `src/win_native.rs` to locate the real physical Ethernet/Wi-Fi adapter IPv4 and Win32 interface index while excluding virtual TUN/VPN adapters (`WinTun`, `mihomo`, `warp`, `cloudflare`, `psiphon`, `v2ray`, `hiddify`, `nekobox`, `outline`, `sing`).
- Updated TCP, UDP/QUIC, TLS SNI, SOCKS5, HTTP proxy, and `reqwest` HTTP probes (`src/latency.rs`, `src/vpn.rs`, `src/region_discovery.rs`) to bind outbound sockets directly to the physical adapter via `IP_UNICAST_IF` and `.no_proxy()`.
- Server pings, Clean-IP scans, SNI/white-port scans, and regional discovery now run directly over the physical connection even while a system-wide TUN VPN or Windows System Proxy is active.
- Added `/api/network/egress-info` (`GET`), `/api/network/probe-mode` (`POST`), and synchronized **Direct Probe** + **Harsh Network** controls across the Connection Cockpit (`#vpnProbeStrip`), Network & IP Tests (`#latProbeStrip`), and Settings (`#sDirectProbe`, `#sHarshMode`).

### 3. Harsh-Network Censorship Discovery & Probing (`harsh_network_mode`)
- **DNS Sinkhole Defense:** Added `is_iran_dns_sinkhole()` and `resolve_host_unpoisoned()` with automatic numeric **DoH JSON** fallback (`1.1.1.1`, `1.0.0.1`, `9.9.9.9:5053`) whenever ISP DNS returns `10.10.34.34–36`, loopback, or private hijack addresses.
- **4-CDN Mirror Failover & Aggregators:** Added failover across `cdn.jsdelivr.net`, `fastly.jsdelivr.net`, `testingcf.jsdelivr.net`, and `raw.githubusercontent.com` for regional proxy feeds (`SoliSpirit`, `rzashakeri`, `silentshsh`, `proxifly`, `barry-far`, `mahdibland`), plus `ipwho.is` GeoIP fallback.
- **Stage-1B Rescue & Ephemeral Tunnel Bootstrap:** Added adaptive Stage-1B rescue probing for Cloudflare Clean IPs and white ports (`443, 8443, 2053, 2083, 2087, 2096, 4443, 8095`) with fallback SNIs (`chatgpt.com`, `varzesh3.com`), and automatic ephemeral `local_only` MASQUE-H2 tunnel bootstrap when direct regional feeds are blocked.

### 4. Heavy UI Overhaul & Human Copywriting (EN / FA)
- Replaced loud purple/indigo/pink gradients in `src/ui/styles.css` with a crisp **Graphite-Obsidian + Ice-Cyan** visual system across Dark, AMOLED, Light, and Liquid Glass themes, paired with refined geometric card, button, and badge radii.
- Stripped decorative emoji clutter from `src/ui/index.html` and `src/ui/app.js` and rewrote Persian & English UI labels with natural technical phrasing and 100% `I18N` key parity.

---

## Full Application Capabilities Included

- **Built-In Native VPN Cockpit:** System Proxy (crash-safe `proxy_guard.json`), Full-System TUN (`wintun.dll`, `mixed`/`gvisor`/`system` stacks, configurable MTU, `strict_route`, encrypted DoH/DoT DNS + `fake-ip-filter`, 1-click UAC elevation), and Local Port Only (`HTTP`/`SOCKS5` + PowerShell ENV copy bar).
- **Multi-Protocol Support:** MASQUE (H2/H3), Lantern (`getlantern/radiance` + Edge Worker mirrors), VLESS (Reality/WS/gRPC), VMess, Trojan, Shadowsocks, Hysteria v1/v2 (with port hopping), TUIC v5, WireGuard, SOCKS5, HTTP(S), and Psiphon Bridge.
- **Pro Multi-Hop Chaining & Watchdog:** `pre_chain`, `post_chain`, `custom_2hop`, `custom_3hop` (`dialer-proxy`), `Auto-Best` & `Auto-Fallback` groups, post-connect `204` verification, Auto-Failover Watchdog, Live Traffic Sparkline, and Active Connections Inspector.
- **PattNG Anti-Filtering & FreeSocks SubChain:** 30 verified bypass SNIs (`chatgpt.com`, `openai.com`, `ws.chatgpt.com`, `grok.com`, `chess.com`, etc.), `aether://` URI import/export, IPv6 check, and `AUTO:MASQUE-H2` chained subscription fetcher.
- **Mixed & Chained Subscription Studio:** Outputs Clash/Mihomo YAML, `sing-box 1.12+` (Hiddify/Karing/NekoBox), Xray JSON, Share Links & Base64 subscriptions with Smart User-Agent detection, Stealth AdBlock (`REJECT-DROP` + DNS NoError), Pinned-Exit routing, Route Simulator, LCS Diff Viewer, and Multi-User DPAPI-encrypted `/u/<token>/sub` endpoints.
- **Diagnostics & Security:** Multi-stage Clean-IP & White-Port Scanner, Multi-Checker IP-Leak Audit, 204 Suite, Deep TLS/QUIC Check, Windows DPAPI at-rest encryption, ephemeral 256-bit Bearer controller auth, and clean `WM_CLOSE` exit (`0` background processes).

---

## Windows 64-bit Archive (`Echelon-v1.5.0-win64.zip`)

| File | Description |
| --- | --- |
| `Echelon.exe` | Native Rust x64 Windows desktop executable (SHA-256: `CC64985B8242D409C2B2CB01F544EB254230215CD46044D5C3C6EBAE9D815A5E`) |
| `WebView2Loader.dll` | Microsoft Edge WebView2 native loader |
| `wintun.dll` | WinTun Layer 3 TUN driver for System-Wide TUN mode |
| `README.md` | Full architecture & feature documentation |
| `RELEASE_NOTES_v1.5.0.md` | Pre-release notes & verification summary |
| `LICENSE` | MIT License |

### Installation
1. Download `Echelon-v1.5.0-win64.zip`.
2. Extract all 6 files into the same folder.
3. Launch `Echelon.exe` (use **Relaunch as Admin (TUN)** in the Connection Cockpit if you want System-Wide TUN mode).
