# Echelon Architecture

This document describes the internal architecture of **Echelon**, its 15 Rust modules in `src/`, asynchronous concurrency model, Win32 native integration, and supervised data-plane lifecycle.

---

## 1. High-Level Design

Echelon splits cleanly into three planes:

1. **Presentation Plane (`src/ui/` + `src/main.rs`)**
   - Embedded `WebView2` window managed by `tao` and `wry`, plus system-tray integration (`tray-icon` / `muda`).
   - Pre-gzipped static asset serving with `ETag` / `304 Not Modified` caching and progressive-disclosure views across 8 workspaces.
   - Deterministic `WM_CLOSE` handling restores any active Windows System Proxy mutations, terminates supervised child processes, and exits with zero orphaned processes.

2. **Control Plane (`src/server.rs` + domain modules)**
   - `tokio` multi-threaded async runtime + `axum` HTTP/JSON router (~95 routes across 8 workspaces) bound strictly to `127.0.0.1` (with opt-in read-only LAN subscription exposure).
   - Compiled subscription cache (60s TTL, invalidated automatically on any node, profile, rule, or setting mutation).
   - Concurrent `JoinSet`-backed network probing, 2-stage Clean-IP discovery, and hedged DoH DNS racing.

3. **Data Plane (`src/vpn.rs` + `mihomo` + `wintun.dll`)**
   - Supervised `mihomo` core process configured via ephemeral YAML profiles and authenticated with a per-session 256-bit Bearer secret.
   - Supports three Windows isolation modes: **System Proxy** (Win32 Registry), **TUN Mode** (`wintun.dll` Layer 3), and **Local Port Only** (`127.0.0.1:17890`).

---

## 2. Module Map (`src/`)

| Module | Responsibility |
| --- | --- |
| `main.rs` | Single-instance guard, Per-Monitor DPI v2 initialization, `tao`/`wry` desktop window, tray menu, `--headless` / `--minimized` / `--port` CLI flags |
| `lib.rs` | Public library crate exports shared by `Echelon.exe` and integration test targets |
| `server.rs` | `axum` HTTP/JSON API (~95 routes), anti-CSRF/Origin/Host middleware, pre-gzipped UI delivery, `/sub` smart User-Agent routing, `/u/<slug>` user endpoints, MASQUE/Lantern/Mixed/Subscription compilers |
| `vpn.rs` | Native VPN lifecycle, `mihomo` supervision, 256-bit controller auth, multi-hop `dialer-proxy` builder (`2-Hop`, `Pre-Chain`, `Post-Chain`, `3-Hop Onion`), HTTP `204` verification, Auto-Failover Watchdog |
| `win_native.rs` | Direct Win32 FFI (`windows-sys`): Registry System Proxy + `proxy_guard.json` recovery, `IP_UNICAST_IF` physical NIC binding, DPAPI `CryptProtectData`/`CryptUnprotectData`, DWM dark frame, UAC elevation, native file dialogs |
| `storage.rs` | Atomic JSON persistence, corruption recovery, encrypted token/key vault, named profiles, content-hashed snapshots, SHA-256 hash-chained audit log |
| `security.rs` | Loopback `Host` / `Origin` / `Sec-Fetch-Site` anti-CSRF guards, SSRF/DNS-pinning protections, secret redaction |
| `models.rs` | Strongly-typed `serde` schemas shared across storage, API routes, VPN state, and config compilers |
| `latency.rs` | 48-worker TCP/UDP/QUIC/HTTP `204` latency matrix, 2-stage Clean-IP scanner (`S`–`F` grading), White-SNI/White-Port scanner, multi-checker dual-hop IP-leak audit, Cloudflare trace, hedged DoH resolver |
| `validator.rs` | O(N) Clash/sing-box/Xray configuration validator (0–100 score), bitwise IPv4/IPv6 CIDR & domain route simulator, LCS diff, conflict/shadowing checks |
| `region_discovery.rs` | Multi-CDN regional server discovery (`AE`, `QA`, `OM`, `SA`, `BH`, `TR`, EU, US, APAC), concurrent GeoIP batch verification, ephemeral `local_only` tunnel bootstrap |
| `core_check.rs` | Local core binary auto-detection (`mihomo` / `sing-box` / `xray`), live config syntax verification, and RAII-guarded live tunnel `204` checks |
| `builder.rs` | Precision UDP protocol config builder & URI parser/exporter for Hysteria2, Hysteria v1, and TUIC v5 |
| `psiphon_mgr.rs` | Local Psiphon binary discovery, HTTP `204` reachability probing, and managed local bridge supervision |
| `sync_util.rs` | Lock-unpoisoning helpers (`lock_unpoison`) preventing mutex poisoning cascades across async/sync boundaries |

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
