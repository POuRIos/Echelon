# AetherGlass v1.1.0 — Total VPN Modes Matrix, Regional Pool Sync & Bug-Crush Release

## Highlights & Architectural Fixes

### 1. Unified Regional Server Discovery & Persistent Multi-Country Lantern Cache
- **Problem Solved:** Servers added or fetched for regional endpoints (such as UAE/Dubai, Qatar, Oman, Saudi Arabia, Europe, Americas, Asia-Pacific) previously disappeared from the main VPN Cockpit when only `"default"` Lantern cache was read, when `masque` was truncated to 6 nodes, or when custom nodes lacked country/region metadata.
- **Persistent Multi-Country Merge:** Added `LanternClient::cached_all_merged()`, `seed_cache()`, and atomic `lantern_cache.json` persistence in `AppStorage`. Fetching any country in the Lantern tab merges seamlessly into the live VPN server pool and survives app restarts.
- **English + Persian + Flag Country Inference:** Added `infer_country_from_text()` with word-boundary-safe matching across ISO codes (`AE`, `QA`, `OM`, `SA`, `DE`, `NL`, `GB`, `US`, etc.), city names (`Dubai`, `Doha`, `Muscat`, `Riyadh`, `Frankfurt`, etc.), flags, and Persian names (`امارات`, `دبی`, `قطر`, `عمان`, `عربستان`).
- **Regional Filtering & One-Click Connect:** Added Source filter counts (`All`, `MASQUE`, `Lantern`, `Custom`, `Psiphon`), Region filter chips (`🌍 All`, `🌴 Arab Gulf/MENA`, `🇪🇺 Europe`, `🇺🇸 Americas`, `🌏 Asia-Pacific`), scrollable full server grid, a collapsible **Quick-Add Server / Subscription Drawer**, and 1-click `⚡ VPN` connect buttons across Lantern, Custom Nodes, Builder, and Clean IP Scan results.

### 2. Built-In VPN Engine Overhaul & Mihomo Schema Hardening
- **`GLOBAL -> PROXY` Mode Synchronization:** Fixed `GLOBAL` routing mode so Mihomo binds `GLOBAL` to `PROXY` on connect and live mode switches — ensuring selected servers, `⚡ Auto-Best`, `🛡️ Auto-Fallback`, Chain VPN, hot-switching, and Watchdog failover all work in `global` mode as well as `rule` mode.
- **Dynamic DNS Port, `fake-ip-filter` & Mixed Port Collision Guard:** Eliminated hardcoded `0.0.0.0:1053` DNS port conflicts by allocating a dynamic free DNS port per session (`dns_port`), adding `fake-ip-filter` for local/Windows/Apple/Iran domains, replacing China DNS entries with clean global DoH (`1.1.1.1` / `8.8.8.8`), and auto-shifting busy `mixed_port` ports cleanly.
- **Protocol-Safe SNI Spoofing:** Updated `apply_sni_spoof_clash()` so `tls-fragment`, `record-fragment`, and `client-fingerprint` are only injected on TCP TLS proxies (`vless`, `vmess`, `trojan`), never on QUIC/UDP (`hysteria`, `hysteria2`, `tuic`, `masque`) or plaintext/SOCKS5/HTTP nodes.
- **HTTP/HTTPS Proxy Parity:** Added full `http://` and `https://` share link parsing (`parse_custom_link`), Clash YAML `type: http` import (`parse_clash_yaml_proxies`), and Clash outbound generation (`outbound_to_clash_yaml`).
- **Full Stealth AdBlock, Custom Rules, Block-QUIC & Regional `Pinned-Exit`:** The built-in VPN engine now enforces `ANTI_ADBLOCK_BAIT_DOMAINS` bypass, `REJECT-DROP` stealth blocking, Persian/telemetry rules, `custom_rules`, `block_quic`, and regional `Pinned-Exit` resolution with transparent status & fallback notices (`matched_exact` / `matched_region` / `fallback`) on the main VPN Cockpit.
- **Strict Chain Validation:** Rejects invalid same-server chains (`CHAIN_SAME_SERVER`) and remote-to-loopback chains (`CHAIN_LOOPBACK_EXIT`).
- **Protocol-Aware Disconnected Benchmarking:** `POST /api/vpn/ping-all` now probes Hysteria/Hysteria2/TUIC/MASQUE-H3 via QUIC, MASQUE-H2 via TLS SNI handshake, Psiphon via SOCKS5 `generate_204`, and TCP proxies (`vless`/`vmess`/`trojan`/`ss`/`http`) via direct TCP RTT.

### 3. UI Reliability & Bug Fixes
- Fixed 2-second telemetry polling wiping open `<select>` dropdowns (`lastServerSig` + `document.activeElement` guard).
- Fixed `exit_pin.server_tag` -> `exit_pin.lantern_tag` initialization bug and stale Command Palette labels.
- Added `#vpnResolvedServerLbl`, `#vpnFeatureStrip` (`Exit Pin`, `AdBlock`, `SNI Spoof`), `#vpnExitPinNotice`, and `#vpnChainApplyBtn`.

## Verification
- Full Rust test suite (`cargo test --target x86_64-pc-windows-gnullvm`) including real `mihomo.exe -t -f` schema validation across all tunnel modes, routing modes, and protocols.
- Live 10-case Windows daemon connection matrix (`local_only`, `system_proxy` with Registry restore & `proxy_guard.json` cleanup, `tun` UAC guard, `rule`/`global`/`direct` switches, hot-switching, Chain VPN, regional UAE discovery, `ping-all`, and subscription verification).
- Interactive browser visual QA across Dark and Light Liquid Glass themes (FA & EN).
