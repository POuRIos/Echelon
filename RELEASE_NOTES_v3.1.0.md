# Echelon `v3.1.0` — Full `Xray-core v26.x` Parity, Dual-Engine VPN & English Previews

**Release Asset:** `Echelon-v3.1.0-win64.zip` (Windows 10/11 x64)  
**Test Suite:** `22 / 22` test targets passing (`0` warnings, `0` failures)  
**Previous Releases Preserved:** `v3.0.0`, `v2.2.0`, `v2.1.0-pre`, `v2.0.0`, `v1.5.0`

---

## What's New in `v3.1.0`

### 1. Full `Xray-core v26.x` Parity
- **VLESS `XHTTP` (`xhttpSettings`) & `raw` Transport:** Parses and compiles `path`, `host`, `mode`, and JSON `extra` parameters directly into Xray JSON outbounds.
- **VLESS Encryption & Post-Quantum REALITY (`mldsa65Verify`):** Preserves modern `encryption` parameters (no longer hardcoded to `"none"`) and parses/emits `pqv` / `mldsa65Verify` in `realitySettings`.
- **Native Xray v26 Hysteria2 (`protocol: "hysteria"`):** Compiles `settings.version: 2`, `streamSettings.network: "hysteria"`, `hysteriaSettings`, `finalmask.udp` (Salamander), and `finalmask.quicParams` (`congestion`, `brutalUp`/`brutalDown`, `udpHop`). Verified directly by `src/validator.rs`.
- **TLS ECH (`echConfigList`) & Native `streamSettings.finalmask`:** `apply_sni_spoof_xray` injects `echConfigList` (defaults to `cloudflare-ech.com+https://1.1.1.1/dns-query` when empty) and supports native `streamSettings.finalmask` via the new **Xray v26 Native Finalmask** toggle (`#sniXrayFinalmask`).
- **UDP Builder `Xray v26 JSON` Tab:** Generates validated Xray v26 JSON alongside Share URI, Clash YAML, and sing-box JSON.

### 2. Dual-Engine Built-in VPN (`Mihomo` | `Xray-core v26`)
Switch engines right inside the **Connection** cockpit (`#vpnEngineSeg`):
- **Mihomo (default):** Full multi-protocol stack including Hysteria v1, TUIC v5, AnyTLS, AmneziaWG, MASQUE, VLESS XHTTP, and TUN.
- **Xray-core v26:** Uses `build_vpn_xray_config` supporting `system_proxy`, `tun` (`protocol: "tun"`), `local_only`, Stealth AdBlock, native `finalmask`, and 2-hop `dialerProxy` chains.

### 3. 100% English Repository Previews & Sidebar Polish
- Both `docs/preview-vpn.png` and `docs/preview-diagnostics.png` are now clean **100% English (`lang="en"`, `dir="ltr"`)** `1280×800` screenshots.
- Fixed `@media (max-width: 1180px)` sidebar width (`260px 1fr`, hiding compact `kbd` hints) so **8 / 8** English sidebar labels render cleanly with zero ellipsis truncation.
- Localized the remaining `VPN Port` (`auditUseVpnBtn`) button for complete English/Persian parity.

---

## Live Verification Summary (Windows 11 x64)
- **Binary:** `Echelon.exe` — `10,914,304 bytes` (`0` compiler warnings)
- **Tests:** `22 / 22` targets passing (including new `tests/v3_1_xray_v26_and_dual_engine_tests.rs`)
- **Sidebar Integrity:** `8 / 8` English labels untruncated (`0` ellipsis)
- **Xray v26 UI Controls:** `#vpnEngineSeg`, `#sniXrayFinalmask`, and `Xray v26 JSON` verified live
- **Clean Shutdown:** Win32 `WM_CLOSE` → `hasExited=True`, `leftProcs=0`, `ProxyEnable=0`
