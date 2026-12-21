# Echelon Architecture (`v3.2.1`)

This document describes the internal architecture of **Echelon `v3.2.1`**, all **23 Rust source files** in `src/`, asynchronous concurrency model, Win32 native integration, security controls, and dual-engine data-plane lifecycle.

---

## 1. High-Level Design

Echelon splits cleanly into three planes:

1. **Presentation Plane (`src/ui/` + `src/main.rs`)**
   - Embedded `WebView2` window managed by `tao` and `wry`, plus system-tray integration (`tray-icon` / `muda`).
   - Spatial Liquid Glass 3.0 UI with independent per-workspace adaptive depth (`Simple | Guided | Expert`), 10 GPU-composited motion physics patterns, Intent Studio, and bilingual **English (LTR) / Persian (RTL)** parity.
   - Pre-gzipped CSS/JS assets with `ETag` / `304 Not Modified`; `index.html` is served with `Cache-Control: no-store, private` to inject the per-session CSRF token (`<meta name="echelon-csrf">`).
   - Deterministic `WM_CLOSE` handling terminates supervised child processes via Win32 Job Objects, restores Windows System Proxy settings, clears `proxy_guard.json`, and exits with zero orphaned processes.

2. **Control Plane (`src/server.rs` + domain modules)**
   - `tokio` multi-threaded async runtime + `axum` HTTP/JSON router bound to `127.0.0.1` by default (opt-in read-only LAN subscription exposure).
   - Enforces per-session `X-Echelon-Token` CSRF validation, exact-port `Host`/`Origin`/`Referer`/CORS checks, `X-Echelon-Focus-Token` internal handoff auth, and dedicated unauthorized API rate limiting (`429`).
   - `CompiledRouteEngine` (`O(labels)`/`O(1)`) batch simulator (`46.81×` faster than legacy `simulate_route`), compiled subscription cache (60s TTL, mutation-invalidated), and hedged DoH DNS racing.

3. **Data Plane (`src/vpn.rs` + Dual-Engine `Mihomo` / `Xray-core v26` + `wintun.dll`)**
   - **Mihomo (default):** Full multi-protocol stack (`MASQUE`, `VLESS XHTTP`, `Hysteria2`, `Hysteria v1`, `TUIC v5`, `AnyTLS`, `AmneziaWG`, `TUN`, multi-hop `dialer-proxy`), authenticated with an ephemeral 256-bit Bearer secret.
   - **Xray-core v26:** Native `xhttpSettings`, `raw`, VLESS `encryption`, REALITY `mldsa65Verify`, TLS `echConfigList`, native `hysteria` v2 (`hysteriaSettings` + `finalmask.quicParams` / `udpHop` / `salamander`), `streamSettings.finalmask`, `protocol: "tun"`, and 2-hop `dialerProxy` chaining.
   - Every engine process is serialized by `connect_lock`, assigned to a Win32 `ChildJobObject` (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`), guarded by PID-verified `proxy_guard.json`, and continuously reconciled via `child.try_wait()`.

---

## 2. Complete Module Map (`23` Rust Source Files in `src/`)

| Module | Responsibility |
| --- | --- |
| `src/main.rs` | Single-instance mutex guard, `X-Echelon-Focus-Token` handoff, Per-Monitor DPI v2, `tao`/`wry` window, tray menu, `--headless` / `--minimized` / `--port` |
| `src/lib.rs` | Public library crate exports shared by `Echelon.exe` and all 25 integration test targets |
| `src/server.rs` | `axum` HTTP/JSON API, per-session CSRF & exact-port Host/Origin/CORS middleware, `GET /api/security/posture`, `POST /api/vpn/recover-network`, `POST /api/wizard/synthesize`, pre-gzipped asset serving |
| `src/vpn.rs` | Dual-engine VPN manager (`Mihomo` & `Xray-core v26`), `connect_lock`, `ChildJobObject` assignment, `child.try_wait()` truth sync, Xray crash supervisor, multi-hop chains, Auto-Failover Watchdog |
| `src/win_native.rs` | Direct Win32 FFI (`windows-sys`): mandatory `ChildJobObject` (`Result`), single-handle race-free `verify_and_terminate_engine_process`, exact `image_path_matches_expected`, `restrict_path_to_current_user` DACLs, `install_console_ctrl_handler`, fail-closed `proxy_guard.json` v2, `recover_network_state`, Registry System Proxy, `IP_UNICAST_IF`, DPAPI, DWM dark frame, UAC elevation |
| `src/storage.rs` | Atomic JSON persistence, corruption recovery, DPAPI vault + Win32 DACLs, `runtime.port` / `runtime.token`, named profiles, snapshots, keyed HMAC-SHA256 hash-chained audit log (`audit_hmac.key` key ring + rotation) |
| `src/security.rs` | Audited RustCrypto `sha2` / `hmac` + `subtle::ConstantTimeEq`, `ct_eq_hmac`, `zeroize_bytes`, extended secret redaction (URIs, headers, JSON keys), `AuthRateLimiter`, runtime metrics |
| `src/models.rs` | Strongly-typed `serde` schemas shared across API routes, storage, VPN state, Goal Composer, and config compilers |
| `src/latency.rs` | 48-worker TCP/UDP/QUIC/HTTP `204` latency matrix, 2-stage Clean-IP scanner, White-SNI/White-Port scanner, ISP Censorship Forensics + offline HTML report, hedged DoH resolver |
| `src/validator.rs` | `O(N)` Clash/sing-box/Xray v26 configuration validator (0–100 score, including Hysteria2 v2 checks), cycle/shadowing checks |
| `src/region_discovery.rs` | Multi-CDN regional server discovery (`AE`, `QA`, `OM`, `SA`, EU, US, APAC), SSRF-checked streaming mirror racing, GeoIP verification |
| `src/core_check.rs` | Local core binary auto-detection (`mihomo` / `sing-box` / `xray`), live config syntax verification, RAII-guarded live tunnel `204` checks |
| `src/builder.rs` | Multi-protocol config builder exporting Share URI, Clash YAML, sing-box JSON, `Xray v26 JSON`, and native configs (Hysteria2, Hysteria v1, TUIC v5, AnyTLS, AmneziaWG) |
| `src/psiphon_mgr.rs` | Local Psiphon binary discovery, HTTP `204` reachability probing, managed local bridge supervision |
| `src/sync_util.rs` | `lock_unpoison`, `ct_eq`, `fnv1a_128_hex` concurrency and comparison helpers |
| `src/lantern/mod.rs` | Lantern live node engine, custom URI/Clash YAML parser (VLESS `XHTTP`/`encryption`/`mldsa65Verify`/`ech`), hardened SSRF/DNS-pinning/MIME/magic external subscription fetcher |
| `src/masque/mod.rs` | MASQUE client registration, key import, and orchestration |
| `src/masque/data.rs` | Endpoint catalogs, White-SNI / White-Port lists, and Clean-IP candidate generators |
| `src/masque/generator.rs` | MASQUE config generation for Clash, sing-box, Xray (`finalmask`), and share URIs |
| `src/masque/templates.rs` | Reusable Clash/Mihomo routing templates and proxy-group builders |
| `src/mixed/mod.rs` | Mixed subscription compiler across Clash/Mihomo, sing-box, Xray v26 (`xhttpSettings`, native `hysteria` v2, `finalmask`, `echConfigList`), and universal URI formats |
| `src/mixed/adblock.rs` | Stealth AdBlock rule compiler (`REJECT-DROP`, `NOERROR`, anti-adblock bait bypass, regional Persian/international lists) |
| `src/mixed/exit_pin.rs` | `CompiledRouteEngine` (`46.81×` faster batch simulator), `synthesize_goal_profile` Intent Studio engine, exit pinning & compatibility helpers |

---

## 3. Physical-NIC Probe Isolation (`IP_UNICAST_IF`)

When a system-wide TUN VPN or System Proxy is active, standard OS sockets route through the virtual adapter. Echelon binds diagnostic TCP/UDP/TLS/QUIC sockets directly to the physical Ethernet/Wi-Fi interface via `GetBestInterface` + `IP_UNICAST_IF` and `.no_proxy()`.
