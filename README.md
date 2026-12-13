# Echelon

<p align="center">
  <img src="assets/logo.png" alt="Echelon Logo" width="136" />
</p>

<p align="center">
  <strong>Native Rust Windows Multi-Protocol VPN Client, Anti-DPI Tunnel Engine, Direct-Socket Prober &amp; Clean-IP Discovery Suite</strong>
</p>

<p align="center">
  <a href="https://github.com/POuRIos/Echelon/releases/tag/v1.5.0"><img src="https://img.shields.io/badge/Release-v1.5.0--prerelease-0ea5e9.svg?style=flat-square" alt="v1.5.0 Pre-Release" /></a>
  <img src="https://img.shields.io/badge/Built%20With-Rust%202021%20%2B%20WebView2-f97316.svg?style=flat-square" alt="Built With Rust 2021 + WebView2" />
  <img src="https://img.shields.io/badge/Platform-Windows%2010%20%2F%2011%20x64-0284c7.svg?style=flat-square" alt="Windows 10/11 x64" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-10b981.svg?style=flat-square" alt="MIT License" /></a>
</p>

<p align="center">
  <img src="docs/preview-vpn.png" alt="Echelon v1.5.0 Connection Cockpit" width="880" />
</p>

---

## Overview

**Echelon** is a native **Rust** desktop VPN client, anti-censorship routing engine, and multi-format subscription compiler engineered for **Windows 10 / 11 (x64)**. Built around a single ~10 MB native executable (`Echelon.exe`) with zero Electron or Node.js runtime overhead, it pairs low-level Win32 networking (`WinTun`, `iphlpapi`, `ws2_32`, `DPAPI`) with an embedded **Axum + Tokio** local engine, a managed **Mihomo** routing core, and a hardware-accelerated **WebView2** desktop interface.

Whether you need a standalone **System-Wide TUN / System Proxy** VPN client, a **multi-hop chained tunnel** under severe DPI filtering, **direct physical-NIC server probing** while another VPN is active, or **isolated multi-user subscription endpoints** for external clients (**Clash/Mihomo**, **sing-box 1.12+**, **Hiddify**, **Karing**, **v2rayNG**, **Xray**), Echelon unifies the entire workflow into one self-contained instrument.

---

## Native Rust Architecture

Echelon is written in **Rust (Edition 2021)** with strict memory safety, `LTO = "thin"`, `opt-level = 3`, and stripped release symbols:

| Layer | Technology / Crate | Responsibility |
| --- | --- | --- |
| **Async Runtime & HTTP API** | `tokio` (`full`), `axum 0.7`, `tower-http`, `reqwest` (`rustls-tls`) | Concurrent probing, subscription compilation, REST/SSE endpoints, anti-CSRF & Bearer auth |
| **Desktop Shell & Optics** | `wry 0.47`, `tao 0.30`, `tray-icon`, `muda`, `rfd`, `WebView2Loader.dll` | Native Windows WebView2 container, system tray lifecycle, native file dialogs, clean `WM_CLOSE` exit |
| **Direct Win32 FFI** | `windows-sys 0.59` (`Win32_UI_HiDpi`, `Win32_System_Registry`, `Win32_Graphics_Dwm`) | Per-Monitor DPI v2 scaling, Windows System Proxy guard (`proxy_guard.json`), DPAPI encryption at rest, UAC elevation |
| **Physical-NIC Bypass** | `iphlpapi` (`GetBestInterface`) + `ws2_32` (`IP_UNICAST_IF`) | Binds probe TCP/UDP sockets directly to the physical Ethernet/Wi-Fi adapter, bypassing active TUN/VPN & proxy layers |
| **Routing & TUN Core** | Managed `mihomo` binary + `wintun.dll` | System Proxy, Full-System TUN (`system` / `gvisor` / `mixed`), multi-hop `dialer-proxy` chains, DNS & `REJECT-DROP` |
| **Frontend UI** | Zero-dependency Vanilla ES6 + CSS3 + SVG | Graphite-Obsidian + Ice-Cyan UI, Dark / AMOLED / Light themes, Liquid Glass & Static modes, 100% EN / FA (`RTL`) parity |

---

## Complete Feature Matrix (All 8 Modules)

### 1. Connection Cockpit (`#tab-vpn`)
- **3 Tunnel Modes:**
  - **System Proxy:** Configures Windows Internet Settings safely with a crash-resilient `proxy_guard.json` snapshot and automatic orphan recovery on startup.
  - **TUN Mode (System-Wide):** Full-system virtual adapter via `wintun.dll` with selectable stack (`mixed`, `gvisor`, `system`), configurable `MTU` (default `1500`), `Strict Route`, encrypted DoH/DoT DNS with dynamic port + `fake-ip-filter`, protocol sniffer, and 1-click UAC elevation.
  - **Local Port Only:** Exposes local `HTTP` & `SOCKS5` mixed port (`17890` default) with 1-click **Copy HTTP**, **Copy SOCKS5**, and **PowerShell ENV** commands.
- **Live Routing & Self-Healing:**
  - Instant switching between **Rule**, **Global**, and **Direct** routing modes.
  - **Auto-Best (`url-test`)** & **Auto-Fallback** groups synchronized across `GLOBAL -> PROXY`.
  - **Auto-Failover Watchdog** with post-connect HTTP `204` verification and live failover counter.
  - **Pinned Exit Country:** Pin outbound traffic to a specific country or server while preserving local/direct bypass rules.
  - **Live Throughput Sparkline & Active Connections Inspector:** Real-time upload/download bytes-per-second canvas, active connection search, per-connection or bulk close, Fake-IP DNS flush, and quick-add server drawer.
- **Multi-Hop Chain VPN (`#vpnChainPanel`):**
  - Supports `pre_chain`, `post_chain`, `custom_2hop`, and `custom_3hop` (`dialer-proxy`) configurations with built-in same-server and loopback-exit guards, hop swapping, and chain connectivity testing.
- **PattNG MASQUE/H2 Anti-Filtering & FreeSocks SubChain (`#vpnPattngCard`):**
  - 30 curated bypass SNIs (`chatgpt.com`, `openai.com`, `ws.chatgpt.com`, `grok.com`, `chess.com`, `cloudflareinsights.com`, `github.com`, `elsevier.com`, etc.) with `auto:pattng_bypass` rotation and `firefox` uTLS fingerprinting.
  - Full `aether://` URI import & export, live IPv6 availability probe (`GET /api/network/ipv6-check`), and **FreeSocks / SubChain** external subscription manager (`AUTO:MASQUE-H2` entry proxy chaining, mirror URL fallback, and automatic ephemeral `local_only` tunnel fetch when subscription URLs are blocked).

### 2. Direct-Socket Probe Bypass & Harsh-Network Mode (`v1.5.0`)
- **Direct Probe Bypass (`direct_probe_bypass`):**
  - Resolves the real physical Ethernet/Wi-Fi adapter IPv4 and Win32 interface index while filtering out virtual adapters (`WinTun`, `mihomo`, `warp`, `cloudflare`, `psiphon`, `v2ray`, `hiddify`, `nekobox`, `outline`, `sing`).
  - Binds outbound TCP, UDP/QUIC, TLS SNI, SOCKS5, HTTP proxy, and `reqwest` HTTP probes directly to the physical NIC via `IP_UNICAST_IF` and `.no_proxy()`, allowing accurate latency, clean-IP, and regional discovery **even while a system-wide TUN VPN or Windows Proxy is active**.
- **Harsh-Network Censorship Mode (`harsh_network_mode`):**
  - Detects and discards Iranian ISP DNS sinkholes (`10.10.34.34–36`, loopback, and private hijacks) and automatically falls back to direct numeric **DoH JSON** (`1.1.1.1`, `1.0.0.1`, `9.9.9.9:5053`).
  - Rotates across **4 CDN mirrors** (`cdn.jsdelivr.net`, `fastly.jsdelivr.net`, `testingcf.jsdelivr.net`, `raw.githubusercontent.com`) across `SoliSpirit`, `rzashakeri`, `silentshsh`, `proxifly`, `barry-far`, and `mahdibland`, with `ipwho.is` GeoIP fallback.
  - Runs **Stage-1B rescue probing** on Cloudflare white ports (`443, 8443, 2053, 2083, 2087, 2096, 4443, 8095`) with fallback SNIs (`chatgpt.com`, `varzesh3.com`), and automatically spins up an ephemeral `local_only` MASQUE-H2 tunnel to bootstrap blocked regional feeds when direct feeds are blackholed.

### 3. Routing & Chains Studio (`#tab-mixed`)
- Compiles unified profiles combining **MASQUE**, **Lantern**, **Custom Nodes**, **Regional Nodes**, and **Psiphon** into:
  - **Clash / Mihomo YAML**
  - **sing-box Standard JSON (`v1.12+` / Hiddify / Karing / NekoBox)**
  - **Xray / V2Ray JSON**
  - **Share Links (`vless://`, `vmess://`, `trojan://`, `ss://`, `hy2://`, `tuic://`, `aether://`) & Base64 Subscriptions**
- **Smart User-Agent Subscription Endpoint (`/sub`):** Automatically detects client User-Agent (`Clash`, `sing-box`, `Hiddify`, `Karing`, `v2rayNG`, `Happ`) and serves the optimal format.
- **Stealth Anti-Detection AdBlock:** Uses `REJECT-DROP` + DNS `NoError` + Anti-AdBlock bait bypass rules (with Persian & global filter lists) so websites cannot detect active ad blocking.
- **Route Simulator, LCS Diff Viewer, Profiles & Snapshots:** Test any domain/IP against active rules, inspect line-by-line LCS diffs between generations, and save/restore named profiles and content-hashed snapshots.

### 4. Users & Isolated Subscriptions (`#tab-identities`)
- Create isolated per-user subscription tokens (`/u/<token>/sub`) encrypted at rest with Windows **DPAPI**, supporting expiration dates, token rotation, enable/disable toggles, LAN Share QR codes, and live verification.

### 5. Cloudflare MASQUE / WARP Engine (`#tab-masque`)
- Automated Cloudflare WARP / MASQUE device registration and JSON/URI key import into a DPAPI-encrypted key vault.
- **SNI Spoofing & Anti-DPI:** Unified `SniSpoofSettings` across Mihomo, sing-box, and Xray (`sni-fragment`, uTLS browser fingerprints, TLS ClientHello & Record fragmentation, UDP noise padding).
- **Multi-Stage Clean IP & White-Port Discovery:** Stratified sampling across 10 Cloudflare Anycast/MASQUE `/24` ranges (`162.159.*` & `188.114.*`) + IPv6, verifying real TLS `ServerHello` (H2) or RFC 9000 QUIC (H3) handshakes (Stage 1) and scoring 4-sample jitter & packet loss (`S` / `A+` / `A` / `B` / `C` / `F` grades, Stage 2).

### 6. Official Lantern Radiance Live Feed (`#tab-lantern`)
- Native integration with open-source **`getlantern/radiance`** device provisioning & `config-new` fetching, storing `pro_token` with DPAPI encryption, 1-click identity rotation, persistent multi-country cache, and deduplicated merging with Edge Worker mirrors.

### 7. Manual UDP / Protocol Builder (`#tab-builder`)
- Interactive builder & importer for **Hysteria v1**, **Hysteria2** (including **Port Hopping** ranges and `salamander` obfuscation), and **TUIC v5** (`bbr` / `cubic` congestion control, `native` / `quic` UDP relay mode, `0-RTT`), exporting directly into Mixed Studio or raw share links.

### 8. Network & IP Tests (`#tab-latency`)
- **Multi-Protocol Latency & Ping Matrix:** Concurrent TCP, QUIC, and real HTTP `204` latency probes with CSV export.
- **Psiphon Auto-Discovery & Bridge:** Automatically detects local `psiphon3.exe`, `psiphon-tunnel-core.exe`, or `warp-plus.exe` processes/ports, probes SOCKS5/HTTP `204`, and manages a live local bridge synced into the VPN Cockpit.
- **Multi-Checker IP-Leak & Dual-Hop Hygiene Audit:** Cross-checks Hop 1 vs Hop 2 exit IPs across multiple independent checkers to guarantee zero IP leaks or split-tunnel anomalies.
- **204 Connectivity Suite, Deep TLS/QUIC Check & Trace:** Diagnose proxy handshakes, SNI reachability, and IPv6/DNS behavior in one click.

---

## Supported Protocols & Export Formats

| Protocol | Native VPN Cockpit | Mixed / Chained Compiler | Import / Builder |
| --- | --- | --- | --- |
| **Cloudflare MASQUE (H2 / H3)** | Yes | Clash, sing-box, `aether://` | Auto-Register / JSON / `aether://` |
| **Lantern (VLESS / Hy2 / SS)** | Yes | Clash, sing-box, Xray, Links | Live Radiance + Mirror Feed |
| **VLESS (Reality / WS / gRPC / TLS)** | Yes | Clash, sing-box, Xray, Links | Share Link / Subscription |
| **VMess / Trojan / Shadowsocks** | Yes | Clash, sing-box, Xray, Links | Share Link / Subscription |
| **Hysteria v1 & Hysteria2 (+ Port Hop)** | Yes | Clash, sing-box, Links | Dedicated Builder + URI |
| **TUIC v5** | Yes | Clash, sing-box, Links | Dedicated Builder + URI |
| **WireGuard / SOCKS5 / HTTP(S)** | Yes | Clash, sing-box, Xray | Share Link / YAML |
| **Psiphon Bridge** | Yes | Chained Exit Hop | Auto-Discovery + Managed Bridge |

---

## Security Architecture

- **Windows DPAPI At-Rest Encryption:** Vault private keys, access tokens, Lantern `pro_token`, and per-user subscription tokens are encrypted with Windows `CryptProtectData` + application entropy.
- **Ephemeral Mihomo Controller Auth:** Every VPN session generates a fresh 256-bit random Bearer secret for the local Clash API controller, zeroized on disconnect.
- **Anti-CSRF & LAN Isolation:** Strict `Sec-Fetch-Site` and exact-port `Origin` validation on mutating routes; LAN clients are restricted strictly to `/sub` and `/u/<token>/sub` while admin routes remain loopback-only.
- **Hash-Chained Audit Log:** Tamper-evident local audit trail for security-sensitive operations.

---

## Quick Start (Windows 10 / 11 x64 Pre-Release)

1. Download **[`Echelon-v1.5.0-win64.zip`](https://github.com/POuRIos/Echelon/releases/download/v1.5.0/Echelon-v1.5.0-win64.zip)** from the **[Releases (Pre-Release `v1.5.0`)](https://github.com/POuRIos/Echelon/releases/tag/v1.5.0)** page.
2. Extract all files into a dedicated folder (keep `Echelon.exe`, `WebView2Loader.dll`, and `wintun.dll` together in the same directory).
3. Run **`Echelon.exe`**:
   - Standard user launch supports **System Proxy** and **Local Port Only** modes immediately.
   - To use **TUN Mode (System-Wide)**, click **Relaunch as Admin (TUN)** inside the Connection Cockpit (or run `Echelon.exe` as Administrator).
4. Optional CLI / Headless mode:
   ```powershell
   .\Echelon.exe --headless --port 8787
   ```

---

## Building from Source (Rust)

### Prerequisites
- **Rust** (stable toolchain, Edition 2021; `x86_64-pc-windows-gnu` / `x86_64-pc-windows-gnullvm` or MSVC target on Windows x64)
- **Microsoft Edge WebView2 Runtime** (pre-installed on Windows 11 and modern Windows 10)

### Test & Build
```powershell
git clone https://github.com/POuRIos/Echelon.git
cd Echelon

# Run all 17 integration & unit test suites
cargo test --no-fail-fast

# Build optimized release binary (target\...\release\Echelon.exe)
cargo build --release --bin Echelon
```

---

## Repository Structure

```text
├── assets/                 # App icon (.ico), logo PNGs, Win32 manifest (PerMonitorV2) & .rc
├── docs/                   # UI preview screenshots for documentation
├── src/
│   ├── main.rs             # Wry/WebView2 desktop shell, system tray & clean WM_CLOSE lifecycle
│   ├── server.rs           # Axum HTTP API, subscription endpoints, anti-CSRF & auth
│   ├── vpn.rs              # Native VPN cockpit controller, Mihomo YAML compiler & WinTun/proxy guard
│   ├── win_native.rs       # Win32 FFI: physical NIC egress detection, IP_UNICAST_IF, DPAPI, DPI v2
│   ├── latency.rs          # Direct-socket TCP/UDP/QUIC/TLS prober, DoH fallback & Clean-IP scanner
│   ├── region_discovery.rs # Multi-CDN regional proxy discovery & GeoIP verification
│   ├── psiphon_mgr.rs      # Psiphon process/port discovery & managed dual-protocol bridge
│   ├── lantern/            # Native Lantern Radiance provisioning & feed cache
│   ├── masque/             # Cloudflare MASQUE/WARP key generator & aether:// URI codec
│   ├── mixed/              # Multi-format compiler (Clash/sing-box/Xray), AdBlock & Exit-Pin
│   ├── builder.rs          # Hysteria v1/v2 & TUIC v5 protocol builder
│   ├── validator.rs        # Structural, security & reachability validator
│   └── ui/                 # Graphite-Obsidian + Ice-Cyan WebView2 frontend (HTML/CSS/JS)
└── tests/                  # 17 integration & regression test suites
```

---

## License

This project is licensed under the **MIT License** — see [LICENSE](LICENSE) for full details.
