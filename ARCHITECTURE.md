# Echelon Architecture

This document describes the internal architecture of **Echelon**, its Rust module boundaries, asynchronous concurrency model, Win32 native integration, and supervised data-plane lifecycle.

---

## 1. High-Level Design

Echelon splits cleanly into three planes:

1. **Presentation Plane (`src/ui/` + `src/main.rs`)**
   - Embedded `WebView2` window managed by `tao` and `wry`, plus system-tray integration (`tray-icon` / `muda`).
   - Pre-gzipped static asset serving with `ETag` / `304 Not Modified` caching and progressive-disclosure tabs (`Connect & Servers`, `Chains, Bypass & Regions`, `Connections, Logs & Tuning`).
   - Deterministic `WM_CLOSE` handling cleans up active system proxy mutations, terminates supervised child processes, and exits with zero orphaned processes.

2. **Control Plane (`src/server.rs` + domain modules)**
   - `tokio` multi-threaded async runtime + `axum` HTTP/JSON router bound strictly to `127.0.0.1` (with optional opt-in LAN subscription exposure).
   - Compiled subscription cache (60s TTL, invalidated automatically on any node/profile/rule mutation).
   - Concurrent `JoinSet`-backed network probing, clean-IP discovery, and DoH DNS racing.

3. **Data Plane (`src/vpn.rs` + `mihomo` + `wintun.dll`)**
   - Supervised `mihomo` core process configured via ephemeral YAML profiles and authenticated with a per-session 256-bit Bearer secret.
   - Supports three Windows isolation modes: **System Proxy** (Win32 Registry), **TUN Mode** (`wintun.dll` Layer 3), and **Local Port Only** (`127.0.0.1:17890`).

---

## 2. Module Map (`src/`)

| Module | Responsibility |
| --- | --- |
| `main.rs` | Single-instance guard, Per-Monitor DPI v2 initialization, `tao`/`wry` desktop window, tray menu, `--headless` / `--minimized` / `--port` CLI flags |
| `server.rs` | `axum` HTTP/JSON API, anti-CSRF/Origin/Host middleware, pre-gzipped UI delivery, `/sub` smart User-Agent routing, `/u/<token>/sub` user endpoints |
| `vpn.rs` | Native VPN lifecycle, `mihomo` supervision, 256-bit controller auth, multi-hop `dialer-proxy` builder, HTTP `204` verification, Auto-Failover Watchdog |
| `win_native.rs` | Direct Win32 FFI (`windows-sys`): Registry System Proxy + `proxy_guard.json` recovery, `IP_UNICAST_IF` physical NIC binding, DPAPI `CryptProtectData`/`CryptUnprotectData`, DWM dark frame, process elevation |
| `storage.rs` | Atomic JSON persistence, corruption recovery, encrypted token/key storage, SHA-256 hash-chained audit log |
| `masque.rs` | WARP/MASQUE key registration, 2-stage TLS/QUIC Clean-IP Scanner (`S`–`F` grading), White-Port probing, SNI Spoofing & `aether://` URI support |
| `lantern.rs` | Lantern Radiance native device provisioning, DPAPI `pro_token` management, multi-country node reconstruction, Edge Worker mirror merging |
| `regions.rs` | Multi-CDN regional server discovery (`AE`, `QA`, `OM`, `SA`, `BH`, `TR`, EU, US, APAC), concurrent GeoIP batch verification, local tunnel bootstrap |
| `generator.rs` | Subscription compiler for Clash/Mihomo YAML, sing-box Standard JSON (`v1.12+`), Xray/V2Ray JSON, Share Links, Base64, and Stealth AdBlock rules |
| `validator.rs` | O(N) Clash/sing-box/Xray configuration validator, CIDR route simulator, conflict/shadowing checks |
| `latency.rs` | 48-worker TCP/QUIC/HTTP `204` latency matrix, multi-checker IP-leak audit, Cloudflare trace, Deep TLS/QUIC diagnostics |
| `psiphon.rs` | Local Psiphon discovery, `204` reachability probing, managed local bridge orchestration |
| `models.rs` | Strongly-typed serde schemas shared across storage, API, and compilers |

---

## 3. Physical-NIC Probe Isolation (`IP_UNICAST_IF`)

When a system-wide TUN VPN or System Proxy is active, standard OS sockets route through the virtual adapter, corrupting latency scans and clean-IP discovery. Echelon avoids this at the socket level:

1. Enumerates active Windows network adapters and excludes virtual interfaces (`WinTun`, `mihomo`, `warp`, `cloudflare`, `psiphon`, `v2ray`, `hiddify`, `nekobox`, `outline`, `sing`).
2. Resolves the physical Ethernet/Wi-Fi adapter IPv4 and interface index via `GetBestInterface`.
3. Binds outbound TCP/UDP/TLS/QUIC probe sockets with `IP_UNICAST_IF` and configures `reqwest` clients with `.no_proxy()` and interface-bound connectors, ensuring probes hit the physical ISP link directly when `direct_probe_bypass` is enabled.

---

## 4. Resilience & Performance Patterns

- **Hedged DoH Resolution:** Rejects known ISP sinkholes (`10.10.34.34–36`, private/loopback hijacks) and races numeric DoH JSON endpoints (`1.1.1.1`, `1.0.0.1`, `9.9.9.9:5053`) with a 300s TTL cache.
- **Concurrent Mirror Racing:** Fires mirror fetches in parallel and returns the fastest valid payload instead of waiting sequentially on stalled CDNs.
- **Zero-Lock Hot Paths:** `sync_util::lock_unpoison` prevents mutex poisoning cascades; heavy network scans run on bounded `tokio::task::JoinSet` pools with explicit per-probe timeouts.
