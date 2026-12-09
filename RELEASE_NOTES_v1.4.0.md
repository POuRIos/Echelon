# AetherGlass v1.4.0 — PattNG MASQUE/H2 Anti-Filtering & FreeSocks Pre-Chain

**Release Date:** 2026-12-09  
**Platform:** Windows 10 / 11 (x64, PerMonitorV2 DPI-Aware, Native WebView2 + Liquid Glass 3.0)

---

## What's New in v1.4.0

### 1. PattNG MASQUE/H2 Anti-Filtering Bypass Suite
- **30 Verified PattNG Bypass SNIs (`PATTNG_BYPASS_SNIS`):** Added `chatgpt.com`, `www.chatgpt.com`, `chat.openai.com`, `ws.chatgpt.com`, `android.chat.openai.com`, `tcr9i.chat.openai.com`, `openai.com`, `grok.com`, `cloudflareinsights.com`, `chess.com`, `hcaptcha.com`, `ilovepdf.com`, `app.hubspot.com`, `qaraati.ir`, `iranva.ir`, `masterwow.ir`, `tgju.org`, `elsevier.com`, `sciencedirect.com`, `researchgate.net`, `scopus.com`, `tandfonline.com`, `github.com`, `npmjs.com`, `sourceforge.net`, `speedtest.net`, `speedtest.org`, `hyundai.com`, `verizon.com`, and `yahoo.com`.
- **Auto-Rotation & New Endpoint:** Added `auto:pattng_bypass` SNI rotation and `162.159.198.75` endpoint support, plus 16 PattNG bypass SNIs in the Cloudflare SNI & White-Port Scanner (`Semaphore(8)`).
- **uTLS Firefox Fingerprint (`fingerprint: "firefox"`):** Configurable across MASQUE Studio (`#mFingerprint`), Mihomo YAML (`client-fingerprint`), Xray (`tlsSettings.fingerprint`), and 1-click preset application (`POST /api/masque/apply-bypass-preset`).

### 2. Full `aether://` URI Support (Import & Export)
- **Parser (`parse_custom_link`):** Supports both hostless PattNG links (`aether://?protocol=masque&scan=balanced&ip=v4&transport=h2&sni=openai.com&fingerprint=firefox#...`) and explicit `host:port` links (`aether://162.159.198.75:443?...&masque_sni=chatgpt.com#...`).
- **Generator & UI:** Added `"aether"` client output in MASQUE Studio alongside **`Copy aether://`** (`#mCopyAetherBtn`), and integrated `aether_masque` nodes directly into the VPN Cockpit (`MASQUE` group) with real Mihomo `type: masque` YAML emission.

### 3. Live IPv6 Availability Detection
- Added `GET /api/network/ipv6-check` and `#vpnIpv6Badge` in the VPN Cockpit (`#vpnPattngCard`) to detect whether native IPv6 is available or whether MASQUE H2 + Bypass SNI + Firefox uTLS is recommended.

### 4. FreeSocks / Filtered Subscription Pre-Chain (`SubChain`)
- Added **Chained Subscriptions Manager** (`#vpnChainedSubForm`, `GET/POST/DELETE /api/subscriptions`, `POST /api/subscriptions/:id/update`) with:
  - 1-click **FreeSocks Template** (`entry_proxy = AUTO:MASQUE-H2`, `preferred_sni = chatgpt.com`).
  - **Mirror URL Fallback** + **Via Active VPN** toggle (`#extSubViaVpnChk` in Latency/Custom subs).
  - **Automatic Ephemeral `local_only` MASQUE-H2 Fetch:** When a subscription URL is filtered directly, AetherGlass spins up a temporary local MASQUE-H2 tunnel to fetch the subscription, saves & chains nodes into the **`SubChain`** group (`dialer-proxy` -> MASQUE-H2), and tears down cleanly.
  - **Security Hardening:** Full SSRF URL syntax validation (`validate_external_url_syntax`) blocking loopback/private IPs and internal hostnames even on proxied fetches, plus Anti-CSRF `Origin` / `Sec-Fetch-Site` enforcement.

---

## Verification Summary
- **`cargo test --no-fail-fast`:** 16/16 test targets passed with **0 warnings**, including `tests/v1_4_pattng_bypass_and_chained_subs_tests.rs` and real `mihomo.exe -t -f` YAML validation on `aether_masque` + `SubChain` configs.
- **`cargo build --release`:** Built cleanly with **0 warnings** (`10,189,312` bytes).
- **Live Server & VPN Test (`127.0.0.1:18787`):** Verified `/health` (`1.4.0`), `/api/meta` (30 PattNG SNIs), `/api/network/ipv6-check`, `/api/masque/apply-bypass-preset`, `aether://` URI import (`added=2`), `/api/subscriptions` CRUD, and live `local_only` VPN connect/disconnect (`mihomo_left=0`).
- **Browser Visual QA (`1280x800`, `1024x640`, `640x540`):** **0** JS console/page errors, **0** failed network requests, 30 PattNG SNI chips rendered, FreeSocks template verified, responsive layouts verified with zero horizontal overflow.
- **Win32 `WM_CLOSE` Exit Check:** Real `WM_CLOSE` (`0x0010`) on `AetherGlass v1.4.0` HWND exited cleanly (`hasExited=True`, `leftProcs=0`, `ProxyEnable=0`).
