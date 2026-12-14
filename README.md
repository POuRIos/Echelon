# Echelon

<p align="center">
  <img src="assets/logo.png" alt="Echelon Logo" width="128" />
</p>

<p align="center">
  <strong>Native Rust Windows VPN Engine, Direct-Socket Prober &amp; Multi-Protocol Anti-DPI Studio</strong>
</p>

<p align="center">
  <a href="https://github.com/POuRIos/Echelon/releases/tag/v2.1.0-pre"><img src="https://img.shields.io/badge/Pre--Release-v2.1.0--pre-38bdf8.svg?style=flat-square" alt="Echelon v2.1.0-pre" /></a>
  <a href="https://github.com/POuRIos/Echelon/releases/tag/v2.0.0"><img src="https://img.shields.io/badge/Stable-v2.0.0-10b981.svg?style=flat-square" alt="Echelon v2.0.0" /></a>
  <img src="https://img.shields.io/badge/Rust-Edition%202021-f97316.svg?style=flat-square" alt="Rust Edition 2021" />
  <img src="https://img.shields.io/badge/Platform-Windows%2010%20%2F%2011%20x64-0284c7.svg?style=flat-square" alt="Windows x64" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-10b981.svg?style=flat-square" alt="MIT License" /></a>
</p>

<p align="center">
  <img src="docs/preview-vpn.png" alt="Echelon v2.1.0-pre Connection Workspace" width="880" />
</p>

<p align="center">
  <img src="docs/preview-diagnostics.png" alt="Echelon v2.1.0-pre Network Tests & Clean-IP Scanner" width="880" />
</p>

---

## Why Echelon

Most desktop proxy and VPN clients either wrap heavyweight browser runtimes around thin config files or expose raw developer knobs with little regard for daily usability, physical-NIC probe accuracy, or Windows security hygiene.

**Echelon** is engineered in **Rust (Edition 2021)** as a single ~10 MB native Windows binary (`Echelon.exe`) powered by `tokio`, `axum`, `wry`/`WebView2`, `windows-sys`, and a supervised `mihomo` + `WinTun` data plane:

- **Zero Electron / Node.js Overhead:** Compiles with Thin LTO and `windows_subsystem = "windows"` into a compact native executable with Per-Monitor DPI v2 support and clean `WM_CLOSE` teardown (`0` orphaned background processes).
- **Calm, Progressive-Disclosure UX (`v2.1.0-pre`):** Separates daily connection controls (`Connect & Servers`) from advanced multi-hop/anti-DPI workflows (`Chains, Bypass & Regions`) and live diagnostics (`Connections, Logs & Tuning`) with WCAG 2.2 AA contrast, `:focus-visible` keyboard navigation, `aria-live` status regions, and bilingual English / Persian (RTL) parity.
- **Physical-NIC Probe Isolation:** Binds diagnostic sockets directly to the physical Ethernet/Wi-Fi interface via `IP_UNICAST_IF`, preventing active TUN adapters or system proxies from skewing latency scans or regional server discovery.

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

For module-level responsibilities, concurrency primitives, and lifecycle invariants, see [ARCHITECTURE.md](ARCHITECTURE.md).

---

## Verified Performance (`--release`, Thin LTO)

All measurements were recorded in `--release` builds and against the live headless server. Full methodology, hardware specs, and variance notes are published in [BENCHMARKS.md](BENCHMARKS.md).

| Benchmark | Baseline (`v1.5.0`) | Current (`v2.0.0+`) | Measured Gain |
| --- | ---: | ---: | --- |
| **Physical NIC Egress Detection** (`200` calls) | `687.01 ms` | **`0.22 ms`** | **99.97% faster** (`3,122×`) |
| **Windows System Proxy Registry Read** (`20` reads) | `607.73 ms` | **`0.90 ms`** | **99.85% faster** (`675×`) |
| **Unpoisoned DNS Resolution** (`50` cached lookups) | `50.47 ms` | **`0.03 ms`** | **99.94% faster** (`1,682×`) |
| **Mirror Failover** (`2× 450ms` stall + `15ms` fast) | `1,005.51 ms` | **`26.63 ms`** | **97.35% faster** (`37.8×`) |
| **Clash Config Validator** (`500` suffix rules × `20`) | `733.77 ms` | **`42.66 ms`** | **94.19% faster** (`17.2×`) |
| **VPN Auto-Failover Probe** (`8` proxies) | `1,341.55 ms` | **`201.62 ms`** | **84.97% faster** (`6.65×`) |
| **Latency Probe Batch** (`48` TCP mocks) | `278.88 ms` | **`80.68 ms`** | **71.07% faster** (`3.46×`) |
| **Clean IP Handshake Scan** (`48` TLS mocks) | `373.72 ms` | **`160.90 ms`** | **56.95% faster** (`2.32×`) |
| **UI Wire Payload** (`/`, `/styles.css`, `/app.js`) | `449,212 B` | **`100,419 B`** | **77.65% smaller** (`gzip` + `ETag`) |
| **`GET /sub?mode=mixed&format=clash`** | `19.215 ms` | **`3.65 ms`** | **81.00% faster** |

---

## Core Capabilities

### 1. Native VPN Cockpit (`Connection`)
- **Three Isolation Modes:**
  - **System Proxy:** Native Win32 Registry configuration backed by a crash-resilient `proxy_guard.json` snapshot and automatic orphan cleanup on startup.
  - **TUN Mode (System-Wide):** Full-system Layer 3 tunneling via `wintun.dll` with selectable `mixed` / `gvisor` / `system` stacks, configurable `MTU`, `Strict Route`, encrypted DoH/DoT DNS (`fake-ip-filter`), traffic sniffing, and 1-click UAC elevation.
  - **Local Port Only:** Loopback `HTTP` & `SOCKS5` mixed listener (`17890` default) with 1-click HTTP, SOCKS5, and PowerShell environment export.
- **Self-Healing & Multi-Hop Chaining:**
  - `Rule`, `Global`, and `Direct` live routing modes; `Auto-Best` (`url-test`) and `Auto-Fallback` groups; post-connect HTTP `204` verification; parallel **Auto-Failover Watchdog**; **Pinned Exit Country** isolation; and `pre_chain` / `post_chain` / `custom_2hop` / `custom_3hop` `dialer-proxy` chains with cycle & loopback guards.
  - Real-time throughput sparkline, latency quality indicators, Active Connections Inspector (search, per-row/bulk close, Fake-IP DNS flush), Quick-Add node drawer, and `Ctrl+K` keyboard-navigable Command Palette.

### 2. Direct Physical-NIC Probe Bypass (`direct_probe_bypass`)
- Enumerates Windows interfaces, filters out virtual TUN/VPN adapters (`WinTun`, `mihomo`, `warp`, `cloudflare`, `psiphon`, `v2ray`, `hiddify`, `nekobox`, `outline`, `sing`), and resolves the physical Ethernet/Wi-Fi adapter IPv4 + `GetBestInterface` index.
- Binds outbound TCP, UDP/QUIC, TLS SNI, SOCKS5, HTTP proxy, and `reqwest` probes directly to the physical interface via `IP_UNICAST_IF` and `.no_proxy()`.

### 3. Harsh-Network Resilience (`harsh_network_mode`)
- **Sinkhole-Resistant DNS:** Automatically rejects ISP DNS sinkholes (`10.10.34.34–36`, loopback, and private hijacks) and races numeric **DoH JSON** resolvers (`1.1.1.1`, `1.0.0.1`, `9.9.9.9:5053`) concurrently via `JoinSet`.
- **Multi-CDN Regional Discovery:** Fetches and verifies regional servers across `AE`, `QA`, `OM`, `SA`, `BH`, `KW`, `JO`, `TR`, Europe, Americas, and Asia-Pacific using concurrent 4-CDN mirror racing, GeoIP confirmation (`ip-api.com/batch` + `ipwho.is`), and ephemeral `local_only` tunnel bootstrapping when direct feeds are blackholed.
- **Adaptive H2-Stealth SNI Matrix & Chained Upstream Subscriptions:** Curated bypass SNIs (`chatgpt.com`, `openai.com`, `ws.chatgpt.com`, `grok.com`, `chess.com`, `cloudflareinsights.com`, `github.com`, `elsevier.com`, etc.), `firefox` uTLS fingerprinting, `aether://` URI import/export, live IPv6 detection, and `AUTO:MASQUE-H2` chained external subscription fetching with mirror failover.

### 4. Routing & Subscription Compiler (`Routing & Chains`)
- Compiles **MASQUE**, **Lantern**, **Custom**, **Regional**, and **Psiphon** nodes into **Clash/Mihomo YAML**, **sing-box Standard JSON (`v1.12+`)**, **Xray/V2Ray JSON**, **Share Links**, and **Base64** subscriptions.
- Includes Smart User-Agent auto-routing (`/sub`), **Stealth Anti-Detection AdBlock** (`REJECT-DROP` + DNS `NoError` + anti-adblock bait bypass), Custom Rules, Interactive Route Simulator, LCS Diff Viewer, Named Profiles, and Content-Hashed Snapshots.

### 5. Multi-User Profiles, MASQUE Engine, Lantern Feed, Builder & Diagnostics
- **Users & Profiles:** DPAPI-encrypted `/u/<token>/sub` endpoints with expiration, rotation, LAN QR codes, and live verification.
- **MASQUE Tunnel:** Automated WARP/MASQUE registration, DPAPI key vault, **2-stage Clean-IP Discovery** (TLS `ServerHello` / RFC 9000 QUIC Stage 1 + 4-sample jitter/loss grading `S`–`F` Stage 2), White-Port (`443, 8443, 2053, 2083, 2087, 2096, 4443, 8095`) scanner, and unified **SNI Spoofing** (`tls-fragment`, `record-fragment`, `dialerProxy`, UDP noise padding).
- **Lantern Radiance Feed:** Native device provisioning with DPAPI-encrypted `pro_token`, 1-click identity rotation, persistent multi-country cache, and Edge Worker mirror merging.
- **UDP Config Builder:** Hysteria v1, Hysteria2 (Port Hopping + `salamander`), and TUIC v5 (`bbr`/`cubic`, `0-RTT`).
- **Network & IP Tests:** Concurrent 48-worker TCP/QUIC/204 latency matrix, Psiphon auto-discovery & managed dual-protocol bridge, Multi-Checker IP-Leak & Dual-Hop Hygiene Audit, 204 Connectivity Suite, Deep TLS/QUIC Check, and Trace.

---

## Security Model

- **Windows DPAPI At-Rest Encryption:** Private keys, access tokens, Lantern `pro_token`, and user subscription tokens are encrypted via `CryptProtectData` with application-scoped entropy.
- **Ephemeral Controller Secret:** Every VPN session generates a fresh 256-bit random Bearer secret for the local Clash API controller and zeroizes it on disconnect.
- **Anti-CSRF & LAN Isolation:** Strict `Sec-Fetch-Site` and exact-port `Origin` checks protect all mutating routes; LAN access is restricted strictly to `/sub` and `/u/<token>/sub`.
- **Hash-Chained Audit Log:** Tamper-evident local audit trail with SHA-256 chain verification.

Full threat model and disclosure policy: [SECURITY.md](SECURITY.md).

---

## Quick Start (Windows 10 / 11 x64)

1. Download **`Echelon-v2.1.0-pre-win64.zip`** from **[Releases (`v2.1.0-pre`)](https://github.com/POuRIos/Echelon/releases/tag/v2.1.0-pre)** (or stable **[`v2.0.0`](https://github.com/POuRIos/Echelon/releases/tag/v2.0.0)**).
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
