# Echelon

<p align="center">
  <img src="assets/logo.png" alt="Echelon Logo" width="128" />
</p>

<p align="center">
  <strong>Native Rust Windows VPN Engine, Multi-Protocol Anti-DPI Studio, Direct-Socket Prober &amp; Subscription Compiler</strong>
</p>

<p align="center">
  <a href="https://github.com/POuRIos/Echelon/releases/tag/v3.2.1"><img src="https://img.shields.io/badge/Release-v3.2.1-0ea5e9.svg?style=flat-square" alt="Echelon v3.2.1" /></a>
  <a href="https://github.com/POuRIos/Echelon/releases/tag/v3.2.0"><img src="https://img.shields.io/badge/Previous-v3.2.0-38bdf8.svg?style=flat-square" alt="Echelon v3.2.0" /></a>
  <a href="https://github.com/POuRIos/Echelon/releases/tag/v3.0.0"><img src="https://img.shields.io/badge/Archive-v3.0.0-6366f1.svg?style=flat-square" alt="Echelon v3.0.0" /></a>
  <img src="https://img.shields.io/badge/Rust-Edition%202021-f97316.svg?style=flat-square" alt="Rust Edition 2021" />
  <img src="https://img.shields.io/badge/Platform-Windows%2010%20%2F%2011%20x64-0284c7.svg?style=flat-square" alt="Windows x64" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-10b981.svg?style=flat-square" alt="MIT License" /></a>
</p>

<p align="center">
  <img src="docs/preview-vpn.png" alt="Echelon v3.2.0 English Connection Workspace & Intent Studio" width="880" />
</p>

<p align="center">
  <img src="docs/preview-diagnostics.png" alt="Echelon v3.2.0 English Network Diagnostics & ISP Forensics" width="880" />
</p>

---

## Table of Contents

- [Why Echelon](#why-echelon)
- [Architecture Overview](#architecture-overview)
- [Verified Performance](#verified-performance---release-thin-lto)
- [Complete Feature Reference](#complete-feature-reference)
  - [1. Native VPN Cockpit (`Connection`, `Ctrl+1`)](#1-native-vpn-cockpit-connection-ctrl1)
  - [2. Routing & Mixed Subscription Studio (`Routing & Chains`, `Ctrl+2`)](#2-routing--mixed-subscription-studio-routing--chains-ctrl2)
  - [3. Multi-User Identities & Private Subscriptions (`Users & Profiles`, `Ctrl+3`)](#3-multi-user-identities--private-subscriptions-users--profiles-ctrl3)
  - [4. WARP MASQUE Key Vault & Cross-Platform Studio (`MASQUE Tunnel`, `Ctrl+4`)](#4-warp-masque-key-vault--cross-platform-studio-masque-tunnel-ctrl4)
  - [5. Lantern Live Node Engine (`Lantern Nodes`, `Ctrl+5`)](#5-lantern-live-node-engine-lantern-nodes-ctrl5)
  - [6. UDP Protocol Builder Studio (`UDP Configs`, `Ctrl+6`)](#6-udp-protocol-builder-studio-udp-configs-ctrl6)
  - [7. Network Diagnostics, Clean-IP Scanner & Leak Audit (`Network & IP Tests`, `Ctrl+7`)](#7-network-diagnostics-clean-ip-scanner--leak-audit-network--ip-tests-ctrl7)
  - [8. Windows Native Shell, Visual Engine, Settings & R7 Self-Test (`Settings`, `Ctrl+8`)](#8-windows-native-shell-visual-engine-settings--r7-self-test-settings-ctrl8)
- [Security Model](#security-model)
- [Quick Start (Windows 10 / 11 x64)](#quick-start-windows-10--11-x64)
- [Build from Source](#build-from-source)
- [Documentation](#documentation)

---

## Why Echelon

Most desktop proxy and VPN tools either bundle heavyweight browser runtimes around thin config templates or expose raw developer knobs without daily ergonomics, physical-NIC probe isolation, or Windows security hygiene.

**Echelon** is engineered in **Rust (Edition 2021)** as a ~10 MB native Windows executable (`Echelon.exe`) powered by `tokio`, `axum`, `wry`/`WebView2`, `windows-sys`, and a supervised `mihomo` + `WinTun` data plane:

- **Zero Electron / Node.js Overhead:** Compiles with Thin LTO and `windows_subsystem = "windows"` into a compact native binary with Per-Monitor DPI v2 scaling, system-tray integration, single-instance focus handoff, and clean `WM_CLOSE` teardown (`0` orphaned background processes).
- **Calm, Progressive-Disclosure UX (`v2.1.0-pre`):** Separates daily connection controls (`Connect & Servers`) from advanced multi-hop/anti-DPI workflows (`Chains, Bypass & Regions`) and live diagnostics (`Connections, Logs & Tuning`) with WCAG 2.2 AA contrast, `:focus-visible` keyboard navigation, `aria-live` status regions, and bilingual **English (LTR) / Persian (RTL)** parity.
- **Physical-NIC Probe Isolation (`IP_UNICAST_IF`):** Binds diagnostic sockets directly to the physical Ethernet/Wi-Fi adapter so active TUN adapters or system proxies never skew latency scans, Clean-IP discovery, or regional server probing.

---

## Architecture Overview

```text
+-------------------------------------------------------------------------+
|                    WebView2 Desktop Shell (wry + tao)                   |
|   Progressive Disclosure UI  |  EN / FA (RTL)  |  Pre-Gzipped + ETag    |
+------------------------------------+------------------------------------+
                                     | Loopback HTTP/JSON + Anti-CSRF
+------------------------------------v------------------------------------+
|                   Echelon Core (Rust 2021 / Tokio / Axum)               |
|  - Compiled Subscription Cache (60s TTL, mutation invalidation)         |
|  - Hedged DoH Resolver + 300s Unpoisoned DNS Cache (1.1.1.1 / 9.9.9.9)  |
|  - O(N) Clash / sing-box / Xray Graph & Rule Validator                  |
|  - Concurrent Mirror Racing + 2-Stage TLS/QUIC Clean-IP Scanner         |
+-----------------+-----------------------------------+-------------------+
                  | Win32 Native FFI (windows-sys)    | Child Supervision
+-----------------v-----------------+ +---------------v-------------------+
| Win32 Registry API (System Proxy) | | Supervised mihomo + wintun.dll    |
| IP_UNICAST_IF Physical NIC Bind   | | System Proxy / Full TUN / Local   |
| DPAPI At-Rest Key & Token Vault   | | 256-bit Ephemeral Bearer Secret   |
| Per-Monitor DPI v2 + Clean Exit   | | Multi-Hop dialer-proxy + Watchdog |
+-----------------------------------+ +-----------------------------------+
```

For module-level responsibilities across all 23 Rust source files, concurrency primitives, security guards, and lifecycle invariants, see [ARCHITECTURE.md](ARCHITECTURE.md) and [SECURITY.md](SECURITY.md).

---

## Feature Provenance & Version Matrix

| Feature | Introduced | Current Status (`v3.2.0`) |
| --- | :---: | --- |
| Dual-Engine VPN (`Mihomo` \| `Xray-core v26`), `VLESS XHTTP`, `mldsa65Verify`, `ECH`, Native `Hysteria2` | `v3.1.0` | Active & tested |
| Spatial Liquid Glass 3.0, Per-Workspace Adaptive Depth (`Simple \| Guided \| Expert`), Intent Studio, `CompiledRouteEngine` (`46.81×`) | `v3.0.0` | Active & tested |
| `AnyTLS`, `AmneziaWG`, `ISP Censorship Forensics` + Offline HTML Report, 10 Physics Micro-Interactions | `v2.2.0` | Active & tested |
| Progressive Disclosure, WCAG 2.2 AA Contrast, `:focus-visible`, Automated UX/A11y Tests | `v2.1.0-pre` | Active & superseded in depth by `v3.0.0` |
| Win32 Registry FFI, 15s NIC Cache, Hedged DoH, Concurrent Mirror Racing, Gzip/`ETag` Assets | `v2.0.0` | Active & tested |
| `IP_UNICAST_IF` Direct-Socket Probe Bypass & Restricted Network Mode | `v1.5.0` | Active & tested |
| Audited RustCrypto (`sha2`/`hmac`/`subtle`), Mandatory Verified Win32 DACLs, Independent Proxy Field Recovery (`ProxyGuardRecord` v3), Unambiguous Process Recovery States, Zero Audit HMAC Downgrade, Fail-Closed DNS & Client-Pinned `socks5://` Proxy Fetch, Verified CI/Release Pipeline (`25/25` tests) | **`v3.2.1`** | **Active & tested** |
| Per-Session Rotatable CSRF (`X-Echelon-Token`), Strict Exact-Port Host/CORS, `Cache-Control: no-store` on `/api/*`, Strict RFC 8446 TLS `ServerHello` Parser, `SHA256SUMS.txt` + `PROVENANCE.json` | `v3.2.0` | Active & tested |

---

## Verify Release Integrity (`v3.2.1`)

Every release ships with `SHA256SUMS.txt`, `PROVENANCE.json`, and GitHub build provenance attestation:

```powershell
# Verify archive hash against SHA256SUMS.txt
Get-FileHash .\Echelon-v3.2.1-win64.zip -Algorithm SHA256
Get-Content .\SHA256SUMS.txt
Get-Content .\PROVENANCE.json
```

> **Note:** Local Windows builds are currently **unsigned (`authenticode_signed: false`)**. Automated Authenticode signing and `actions/attest-build-provenance@v2` are wired in `.github/workflows/release.yml` when `WINDOWS_CERT_PFX` is configured.

---

## Verified Performance (`--release`, Thin LTO)

All measurements were recorded in `--release` builds and against the live headless server. Echelon is engineered to run smoothly across standard Windows x64 PCs and laptops regardless of hardware tier. Full methodology and reproducible benchmark commands are published in [BENCHMARKS.md](BENCHMARKS.md).

| Benchmark | Baseline | Current (`v3.2.0`) | Measured Gain |
| --- | ---: | ---: | --- |
| **`CompiledRouteEngine` Batch Simulator** (`200` targets × `400` rules × `5` passes, `--release`) | `266.89 ms` | **`5.70 ms`** | **+4,581% faster** (`46.81×`) |
| **Physical NIC Egress Detection** (`200` calls, `v2.0.0+`) | `687.01 ms` | **`0.22 ms`** | **99.97% faster** (`3,122×`) |
| **Windows System Proxy Registry Read** (`20` reads, `v2.0.0+`) | `607.73 ms` | **`0.90 ms`** | **99.85% faster** (`675×`) |
| **Unpoisoned DNS Resolution** (`50` cached lookups, `v2.0.0+`) | `50.47 ms` | **`0.03 ms`** | **99.94% faster** (`1,682×`) |
| **Mirror Failover** (`2× 450ms` stall + `15ms` fast, `v2.0.0+`) | `1,005.51 ms` | **`26.63 ms`** | **97.35% faster** (`37.8×`) |
| **Clash Config Validator** (`500` suffix rules × `20`, `v2.0.0+`) | `733.77 ms` | **`42.66 ms`** | **94.19% faster** (`17.2×`) |
| **VPN Auto-Failover Probe** (`8` proxies, `v2.0.0+`) | `1,341.55 ms` | **`201.62 ms`** | **84.97% faster** (`6.65×`) |
| **Latency Probe Batch** (`48` TCP mocks, `v2.0.0+`) | `278.88 ms` | **`80.68 ms`** | **71.07% faster** (`3.46×`) |
| **Clean IP Handshake Scan** (`48` TLS mocks, `v2.0.0+`) | `373.72 ms` | **`160.90 ms`** | **56.95% faster** (`2.32×`) |
| **UI Wire Payload** (`/`, `/styles.css`, `/app.js`, `v2.0.0+`) | `449,212 B` | **`100,419 B`** | **77.65% smaller** (`gzip` + `ETag`) |
| **`GET /sub?mode=mixed&format=clash`** (`v2.0.0+`) | `19.215 ms` | **`3.65 ms`** | **81.00% faster** |

---

## Complete Feature Reference

### 1. Native VPN Cockpit (`Connection`, `Ctrl+1`)

Organized into three progressive-disclosure sub-views (**Connect & Servers**, **Chains, Bypass & Regions**, **Connections, Logs & Tuning**):

- **Three Windows Tunnel Modes:**
  - **System Proxy:** Native Win32 Registry configuration backed by a crash-resilient `proxy_guard.json` snapshot and automatic orphan cleanup on startup.
  - **TUN Mode (System-Wide):** Full-system Layer 3 tunneling via `wintun.dll` with selectable `mixed` / `gvisor` / `system` stacks, configurable `MTU` (`1280–9000`), `Strict Route`, encrypted DoH/DoT DNS (`fake-ip-filter`), traffic sniffing, and 1-click UAC elevation (`Relaunch as Admin (TUN)`).
  - **Local Port Only:** Loopback `HTTP` & `SOCKS5` mixed listener (`17890` default) with 1-click `Copy HTTP`, `Copy SOCKS5`, and `PowerShell ENV` export.
- **Live Routing & Self-Healing Watchdog:**
  - Instant switching between `Rule`, `Global`, and `Direct` routing modes.
  - `Auto-Best` (`url-test`) and `Auto-Fallback` groups, post-connect HTTP `204` verification, parallel **Auto-Failover Watchdog** with live failover counter, and connection health grade badge (`S`–`F`).
  - **Pinned Exit Country** selector (`QA`, `OM`, `AE`, `SA`, `DE`, `NL`, `GB`, `US`, `CH`, `JP`, `SG`) with automatic regional discovery fallback prompt if no matching node is cached.
  - Real-time download/upload throughput sparkline and 4-card KPI strip (Rates + Totals, live `204` Ping + re-check, Exit IP/Country/WARP + re-check, Uptime & Port).
- **Unified 6-Source Server Pool & Quick-Add:**
  - Aggregates `MASQUE`, `Lantern`, `Regional`, `Custom`, `SubChain`, and `Psiphon` nodes with source-type chips, regional filter chips (`Middle East`, `Europe`, `Americas`, `Asia-Pacific`), instant search, sort-by-ping, color-coded latency quality dots (`good` / `mid` / `bad`), batch `Ping All`, and an actionable empty state (`Reset Filters` + `Sync Pool`).
  - **Quick-Add Drawer:** Paste raw node URIs (`vless://`, `vmess://`, `trojan://`, `ss://`, `hy2://`, `tuic://`, `http://`) or external subscription URLs directly into the pool.
- **Multi-Hop Chain Builder & Managed Psiphon Bridge:**
  - Build **2-Hop Custom**, **Pre-Chain (`MASQUE → Exit`)**, **Post-Chain (`Entry → MASQUE`)**, or **3-Hop Onion (`Hop 1 → Relay → Exit`)** `dialer-proxy` chains with a live path visualizer, Hop Swap, Chain Ping, cycle/loopback prevention, and 1-click **Apply Chain & Reconnect**.
  - Integrated **Psiphon Bridge** controller (`Auto-Detect`, `Probe 204`, `Start Bridge`, `Stop`).
- **Live Regional Server Discovery:**
  - Discover and GeoIP-verify live servers across **12 countries** (`AE`, `QA`, `OM`, `SA`, `BH`, `TR`, `DE`, `NL`, `GB`, `US`, `SG`, `JP`) plus a 1-click **Scan Gulf / MENA** sweep using concurrent 4-CDN mirror racing, TCP/QUIC probing, batch GeoIP verification (`ip-api.com/batch` + `ipwho.is`), and ephemeral `local_only` tunnel bootstrapping when direct feeds are blackholed.
- **Adaptive H2-Stealth Bypass & Chained Upstream Subscriptions:**
  - Live IPv6 connectivity check, 1-click `chatgpt.com + Firefox` preset, 30+ curated bypass SNIs, and `AUTO:MASQUE-H2` chained external subscription manager with comma-separated mirror failover.
- **Active Connections Inspector & Live Core Logs:**
  - Real-time connection table with count badge, host/proxy search filter, per-row or bulk `Close All`, `Flush DNS` (Fake-IP cache), and copyable live `mihomo` engine logs.

---

### 2. Routing & Mixed Subscription Studio (`Routing & Chains`, `Ctrl+2`)

Four sub-views (**Overview & Share**, **SNI & Anti-DPI**, **Exit Pin & AdBlock**, **Rules, Tunnel & Output**) for compiling multi-protocol routing profiles:

- **Live Topology, Auto-Optimize & Scenario Presets:**
  - Animated SVG traffic topology diagram, **Auto-Optimize for My ISP**, **1-Click Auto Setup (Key + Lantern + Mix)**, **5 Scenario Presets** (`Iran Anti-DPI`, `Google & Antigravity`, `Low-Latency Gaming H3-L4`, `Universal Mobile`, `Double-Hop Privacy`), and **Named Profiles** (Save / Load / Delete + per-profile subscription URL).
- **Multi-Format Compiler & Smart `/sub` Endpoint:**
  - Compiles **MASQUE**, **Lantern**, **Regional**, **Custom**, and **Psiphon** sources into **Clash/Mihomo YAML**, **sing-box Standard JSON (`v1.12+`)**, **Xray/V2Ray JSON**, **Share Links**, and **Base64** subscriptions, plus **Export All Formats Bundle**.
  - Smart User-Agent auto-routing on `/sub`, Client Compatibility Strip, LAN QR code + 1-click LAN sharing toggle, **Live Subscription Verification**, **Local Core Verification (`mihomo` / `sing-box` / `xray`)**, and **Live Tunnel `204` Test**.
- **SNI Spoofing, ECH & Anti-DPI Engine:**
  - Unified uTLS fingerprint selector (`firefox`, `chrome`, `safari`, `randomized`), **Encrypted Client Hello (`ECH` / `ech-opts`)** across Clash YAML & sing-box JSON, `tls-fragment`, `record-fragment`, UDP noise padding, and a **Live Cloudflare White-SNI & White-Port Scanner** (`443, 8443, 2053, 2083, 2087, 2096, 4443, 8095`) with TLS `ServerHello` + QUIC verification.
  - Native **Mihomo Super-Tuning:** Top-level `tcp-concurrent: true` (parallel IP racing) and `unified-delay: true` (normalized RTT scoring) in every generated VPN profile.
- **Pinned Static Exit IP & Strict Exit DNS:**
  - Pin traffic to a dedicated exit node or country with **Strict Exit DNS** so Google, Gemini, Antigravity, and geo-sensitive services resolve cleanly through the pinned exit.
- **Stealth Anti-AdBlock Shield (`100/100`):**
  - Combines **9 filter engines** (`MetaCubeX Ads`, `AdGuard DNS`, `OISD Big`, `HaGeZi PRO`, `Iran/Persian Ads`, `Telemetry / Spy`, `Malware & Phishing`, `Cryptominers`, `Loyalsoldier`) with **Silent Drop (`REJECT-DROP`)**, **Anti-AdBlock Trap Bypass**, **DNS `NOERROR` Masking**, custom Whitelist/Blacklist/HTTPS Blocklists, and a built-in AdBlock Rule Tester.
- **Core Tuning, Custom Rules, Route Simulator, Snapshots & Diff:**
  - Configure TUN stack, Clash/sing-box ports, DNS strategy, URL-test intervals, and Clash Dashboard UI (`MetaCubeXD`, `Zashboard`, `Yacd-Meta`).
  - Add custom `DOMAIN-SUFFIX`, `DOMAIN-KEYWORD`, `DOMAIN`, and `IP-CIDR` rules (`Pinned Exit`, `Proxy Pool`, `DIRECT`, `BLOCK`), test them in the **Bitwise IPv4/IPv6 CIDR Route Simulator** (with a 1-click Google & Antigravity Suite), inspect changes in the **LCS Diff Viewer**, and restore **Content-Hashed Snapshots** with 1-click rollback.
  - Integrated **O(N) Config Validator** scoring every generated config `0–100` with rule-shadowing and reachability checks.

---

### 3. Multi-User Identities & Private Subscriptions (`Users & Profiles`, `Ctrl+3`)

- Create isolated per-user profiles with optional dedicated WARP MASQUE keys, notes, and configurable expiration (days or unlimited).
- Generates unique DPAPI-encrypted `/u/<slug>` and `/u/<slug>/download` subscription URLs with **Token Rotation**, **Enable/Disable Toggle**, **Live Recompile**, LAN QR codes, and direct 1-click assignment from Mixed Studio.

---

### 4. WARP MASQUE Key Vault & Cross-Platform Studio (`MASQUE Tunnel`, `Ctrl+4`)

- **Key Acquisition & DPAPI Vault:** 4-API automated WARP/MASQUE registration pool, public list import, `usque` JSON import/export, paste-JSON import, and **DPAPI-Encrypted Key Vault** (save, rename, switch, export, delete).
- **Cross-Platform Client Generator:** Tailored outputs for **Windows**, **Android**, and **iOS** (Clash/Mihomo with `H3-L4` & 6 GeoIP/MRS sources, Hiddify `H3+H2 Auto`, MahsaNG `masque://` links or JSON with `wnoise`, Shadowrocket, sing-box, and `aether://` URI export).
- **Fine-Grained Transport Controls:** `H2` (TCP + TLS 1.2) / `H3` (QUIC + TLS 1.3), 1–10 endpoint generation, IPv6 toggle, Fragment Masking, MTU & Keep-Alive, Clean-IP pinning + Random Reroll, and a Recommended Clients Directory.

---

### 5. Lantern Live Node Engine (`Lantern Nodes`, `Ctrl+5`)

- Native Lantern Radiance device provisioning with DPAPI-encrypted `pro_token`, 1-click identity/account rotation, **Multi-Source Merging** (`Official Radiance` + `Worker Mirror` + custom Worker URL), and configurable auto-refresh interval.
- Reconstructs **VLESS Reality**, **Shadowsocks 2022**, and **Hysteria2** nodes with 12 quick country chips + city search, selective inclusion checkboxes for Mixed Studio, live latency testing, and 1-click export/deep-links for **v2rayNG, Hiddify, Happ, Karing, and sing-box**.

---

### 6. Protocol Builder Studio (`UDP Configs`, `Ctrl+6`)

- Precision builder, parser, and URI importer (`hysteria2://`, `hysteria://`, `tuic://`, `anytls://`, `amneziawg://` / `awg://`, `vless://...type=xhttp`) supporting:
  - **Hysteria2 (QUIC):** Port Hopping (`mport`), `salamander` obfuscation, Up/Down bandwidth shaping.
  - **Hysteria v1 (UDP):** Legacy obfs and fast-open tuning.
  - **TUIC v5 (QUIC):** Congestion control (`bbr`, `cubic`, `new_reno`), UDP relay mode (`native` / `quic`), and **Zero-RTT Handshake**.
  - **AnyTLS:** Modern TLS-disguised transport with customizable uTLS fingerprint (`chrome`, `firefox`, `safari`, `randomized`) and ALPN.
  - **AmneziaWG (AWG):** DPI-resistant WireGuard extension with junk packets (`Jc`, `Jmin`, `Jmax`), header padding (`S1`, `S2`), randomized magic headers (`H1`–`H4`), 1-click **Randomize Safe AWG**, and native `.conf` export.
  - **VLESS XHTTP / SplitHTTP:** Full parsing & Clash `xhttp-opts` compilation (`path`, `host`, `mode`).
- Cloudflare White-Port quick chips (`443, 2053, 2083, 2087, 2096, 8443`), ALPN/SNI controls, simultaneous 4-format output (**Share URI**, **Clash YAML**, **sing-box JSON**, **Native Client YAML/CONF**), QR code, and 1-click **Add & Enable in Studio**.

---

### 7. Network Diagnostics, Clean-IP Scanner & Leak Audit (`Network & IP Tests`, `Ctrl+7`)

- **Global Probe Modes:** Synced **Direct Test (`IP_UNICAST_IF` physical NIC bypass)** and **Restricted Network Mode (Sinkhole-Resistant Hedged DoH)** toggles with live physical NIC indicator.
- **2-Stage Cloudflare Clean-IP Scanner:** Stage 1 TLS `ServerHello` / RFC 9000 QUIC handshake across configurable pool sizes, followed by Stage 2 4-sample jitter/loss grading (`S`–`F`), protocol filters (`All`, `Reachable`, `UDP/QUIC`, `MASQUE`, `Lantern`, `Psiphon`), CSV export, and 1-click **Pin Top 3 IPs to MASQUE**.
- **48-Worker Latency Matrix & HTTP `204` Suite:** Concurrent TCP/UDP/QUIC RTT matrix and real HTTP `204` delay check via `Direct ISP`, `Active Echelon VPN`, or `Psiphon Bridge`.
- **ISP Censorship Forensics & Offline HTML Report (`v2.2.0`):**
  - Concurrent domestic (`aparat.com`, `digikala.com`, `arvancloud.ir`) vs. international (`cloudflare.com`, `1.1.1.1`, `github.com`, `google.com`) TCP RTT comparison, plus **QUIC (UDP 443)**, **DoT (TCP 853)**, DNS sinkhole, and IPv6 probes.
  - Generates **3-Way Fault Attribution Cards** (*Local Link / Adapter*, *Domestic Infrastructure*, *ISP Filtering & DPI*) with confidence scores, an actionable preset recommendation, and a self-contained **offline HTML report** featuring an embedded SVG chart, optional public-IP redaction (`[REDACTED]`), and a pure-Rust **SHA-256** integrity digest.
- **Dual-Hop IP-Leak & IPv6 Audit:** Multi-checker consensus (`Direct vs Hop-1 vs Hop-2`) detecting DNS, IPv6, and WebRTC/egress leaks.
- **Cloudflare Trace & Deep Check:** Live ISP / Google / QUIC / Antigravity reachability diagnostics.
- **Custom Nodes & External Subscription Importer:** Import `VLESS`, `VMess`, `Trojan`, `Shadowsocks`, `Hysteria2`, `TUIC`, `WireGuard`, Clash YAML, or Base64 subscriptions (with optional **Fetch via Active VPN** toggle) plus a local subscription endpoint directory.

---

### 8. Windows Native Shell, Visual Engine, Settings & R7 Self-Test (`Settings`, `Ctrl+8`)

- **Visual, Tactile Motion & Accessibility Engine (`v2.2.0`):**
  - **Liquid Glass** (SVG optical prism refraction, cursor lens, 3D keycap icons) + crisp **Static** mode.
  - **10 Physics-Driven Micro-Interactions** (all respecting `prefers-reduced-motion`): **Toggle Squash**, **Hold to Confirm** (destructive actions), **Magnetic Buttons**, **Tap Pill Glide** (RTL/LTR-aware spring indicator), **Skeleton Handoff**, **Button to Progress**, **Origin-Aware Menus**, **Search Expand**, **Velocity Tilt**, and **Liquid Heart Favorites** (`♥ Favorites` filter with live count & burst animation).
  - **3 Color Themes** (`Dark`, `AMOLED True Black`, `Light`) + System sync, **Per-Monitor DPI v2** + UI Scale (`Auto`, `90%–125%`), WCAG 2.2 AA contrast, `:focus-visible` outlines, and instant **English (LTR) / Persian (RTL)** switching.
- **Desktop Productivity:**
  - **`Ctrl+K` Command Palette** (27 keyboard-navigable commands), global shortcuts (`Ctrl+1`..`8`, `Ctrl+G`, `Ctrl+R`, `Ctrl+T`, `Ctrl+S`), **Drag-and-Drop** JSON/proxy file import, **System Tray**, **Windows Autostart**, **Single-Instance Focus Handoff**, native Win32 file save/open dialogs, and clean `WM_CLOSE` exit (`0` leftover processes).
- **Backup, Audit & R7 Engineering Self-Test:**
  - Atomic Full Backup Export/Import, Diagnostics Bundle Export, **SHA-256 Hash-Chained Audit Log** with integrity verification, Local Core Auto-Detection (`mihomo` / `sing-box` / `xray`), and a live **10-Point R7 Engineering Self-Test** suite.

---

## Security Model

- **Windows DPAPI At-Rest Encryption:** Private keys, access tokens, Lantern `pro_token`, and user subscription tokens are encrypted via `CryptProtectData` with application-scoped entropy.
- **Ephemeral Controller Secret:** Every VPN session generates a fresh 256-bit random Bearer secret for the local Clash API controller and zeroizes it on disconnect.
- **Anti-CSRF & LAN Isolation:** Strict `Sec-Fetch-Site`, `Host`, and exact-port `Origin` checks protect all mutating routes; LAN access is restricted strictly to `/sub` and `/u/<slug>`.
- **Hash-Chained Audit Log:** Tamper-evident local audit trail with SHA-256 chain verification.

Full threat model and disclosure policy: [SECURITY.md](SECURITY.md).

---

## Quick Start (Windows 10 / 11 x64)

1. Download **`Echelon-v3.2.0-win64.zip`** from **[Releases (`v3.2.0`)](https://github.com/POuRIos/Echelon/releases/tag/v3.2.0)** (all previous releases remain available on the Releases page).
2. Extract all files into a folder (keep `Echelon.exe`, `WebView2Loader.dll`, and `wintun.dll` side by side).
3. Run **`Echelon.exe`** (click **Relaunch as Admin (TUN)** inside the Connection tab when using System-Wide TUN mode).
4. Optional headless server mode:
   ```powershell
   .\Echelon.exe --headless --port 8787
   ```

---

## Build from Source

Prerequisites: **Rust (Edition 2021)** (`x86_64-pc-windows-gnullvm` or MSVC toolchain) and Microsoft Edge **WebView2 Runtime**.

```powershell
git clone https://github.com/POuRIos/Echelon.git
cd Echelon
cargo test --no-fail-fast
cargo build --release --bin Echelon
```

---

## Documentation

- [ARCHITECTURE.md](ARCHITECTURE.md) — Module topology, concurrency model, Win32 FFI, and process supervision
- [BENCHMARKS.md](BENCHMARKS.md) — Reproducible latency, throughput, and payload benchmarks
- [SECURITY.md](SECURITY.md) — Threat model, DPAPI vault, loopback isolation, and reporting policy
- [CONTRIBUTING.md](CONTRIBUTING.md) — Development setup, test suites, and UI/a11y conventions
- [CHANGELOG.md](CHANGELOG.md) — Release history across versions
- [LICENSE](LICENSE) — MIT License
