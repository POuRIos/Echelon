# AetherGlass v1.2.0 — Pro VPN Chains, Psiphon Auto-Discovery & Bridge, Official Lantern Radiance & Exhaustive Audit

## Highlights & New Capabilities

### 1. Open-Source VPN Architecture Inspiration (Hiddify / v2rayN / Clash Verge Rev)
Preserving AetherGlass's **Liquid Glass 3.0** aesthetic while adopting battle-tested multi-hop and diagnostics workflows:
- **Multi-Preset Chain VPN Engine:** Supports `custom_2hop`, `pre_chain` (Hiddify Proxy Unblocker: Entry -> Exit), `post_chain` (Hiddify Extra Security: Entry -> Exit), and `custom_3hop` (Clash Verge Rev 3-Hop `dialer-proxy`: `Entry -> Relay -> Exit`) with duplicate-hop & loopback guards and live visual pipeline + Swap & Test Chain controls.
- **TUN Stack, MTU & Strict-Route Controls (v2rayN-style):** Configurable `tun_stack` (`system` / `gvisor` / `mixed`), `tun_mtu` (`1280–9000`), and `strict_route` toggle passed directly into the Mihomo TUN engine, plus 1-click Local Proxy URI copy bar (`SOCKS5` / `HTTP`) and Ping-Sort (`⇅`).
- **Live Active Connections Inspector (Clash Verge Rev-style):** Real-time connection table via Mihomo REST API with search filtering, per-connection close, `Close All`, `Flush Fake-IP DNS`, and `Recheck` (`POST /api/vpn/recheck`).

### 2. Psiphon Connection, Ping & Auto-Discovery Overhaul
- **Dynamic Windows Discovery (`discover_windows_psiphon_ports`):** Inspects running processes (`psiphon3.exe`, `psiphon-tunnel-core.exe`, `warp-plus.exe`), `netstat` listening TCP sockets, and `HKCU\Software\Psiphon3` registry entries.
- **Dual-Protocol Prober (`probe_psiphon_endpoint`):** Fast 1200ms TCP pre-check followed by `SOCKS5` and `HTTP Proxy` fallback against a 3-URL `generate_204` suite with 4500ms timeout and trace IP/location resolution.
- **Managed Psiphon Bridge & Auto-Sync (`PsiphonManager`):** Start/stop/status lifecycle management (`POST /api/psiphon/start`, `/stop`, `GET /api/psiphon/status`), HTTP/SOCKS5 Mihomo outbound parity (`type: http` vs `type: socks`), and `auto_enable: true` auto-sync into the VPN Cockpit server pool.

### 3. Official Open-Source Lantern Radiance Multi-Source Feed
- **Native Radiance Direct API (`src/lantern/mod.rs`):** Direct account provisioning (`POST https://api.getiantem.org/user-create`) and config fetching (`POST https://df.iantem.io/api/v1/config-new` with mirror fallbacks), DPAPI-encrypted `pro_token` storage, and 1-click account rotation (`POST /api/lantern/renew-account`).
- **Deduplicated Multi-Source Merge:** Combines Official Radiance (`radiance`), Cloudflare Worker (`worker`), or custom Worker URL (`all` / `radiance` / `worker`) with per-source counts (`sources_used`, `source_counts`).

### 4. Reload / Re-Test Controls & Exhaustive UI/Backend Audit
- Dedicated `↻` Reload / Re-test buttons on VPN KPIs (Ping & Exit IP), Server Pool, Live Connections, Network Trace, Deep Check, 204 Suite, IP Leak Audit, SNI Scan, Latency Results, and Settings Diagnostics.
- Wired all 12 `spoof*` inputs with debounced MASQUE->Mixed sync, automatic sub-pane switching on actions/Command Palette, `selectedLanternTags` fix, and 100% FA/EN bilingual parity.

## Verification
- Full Rust test suite (`cargo test --target x86_64-pc-windows-gnullvm`) across all 14 test targets (108+ tests, 0 warnings), including real `mihomo.exe -t -f` validation for `pre_chain`, `post_chain`, `custom_3hop`, TUN `gvisor`+`mtu: 1400`, and Psiphon HTTP/SOCKS5 outbounds.
- Exhaustive live API & VPN matrix verification (`local_only` tunnel mode, Official Lantern Radiance, mock SOCKS5/HTTP Psiphon probe & auto-sync, 2-hop/3-hop chains, Connections Inspector, Mixed/Builder/Latency/Diagnostics).
- Interactive browser visual & functional QA across all 8 tabs in Dark/Light Liquid Glass and FA/EN modes.
