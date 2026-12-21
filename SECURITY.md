# Security Policy

## Supported Versions

| Version | Status | Security Fixes |
| --- | --- | --- |
| **`v3.2.x`** | **Active Stable (Current: `v3.2.1`)** | **Yes** |
| `v3.1.x` | Previous Release (Maintenance) | Critical only |
| `v3.0.x` | Previous Release (Maintenance) | Critical only |
| `< v3.0.0` | End of Life | No |

---

## Security Architecture (`v3.2.1` — Audited Crypto, Mandatory DACLs & Verified Release)

Echelon is engineered as a **local-first, least-privilege** Windows network tool. Core defenses are enforced inside the Rust control plane before any UI action or external input reaches the data plane:

### 1. Local API Security (Anti-CSRF, Exact-Port Host, Rotation & Cache Policy)
- **Per-Session Rotatable CSRF Token (`X-Echelon-Token`):** On every startup, `AppState` generates a cryptographically random 256-bit CSRF token stored behind `RwLock<String>` and injected into `index.html` (`<meta name="echelon-csrf">`, served with `Cache-Control: no-store, private`). It can be rotated at runtime via `POST /api/security/rotate-csrf` (immediately invalidating the prior token).
- **Mandatory CSRF on All Mutating Endpoints:** Every mutating request (`POST`/`PUT`/`PATCH`/`DELETE`) from a browser context **or** a live socket requires a valid `X-Echelon-Token` verified with constant-time keyed HMAC equality (`ct_eq_hmac`). The sole exception is `POST /api/internal/focus`, which requires `X-Echelon-Focus-Token` on live sockets.
- **Strict Exact-Port `Host`, `Origin`, `Referer` & CORS:** Live sockets must supply a `Host` header whose hostname **and explicit port** match the active runtime loopback listener (`127.0.0.1:<port>`, `localhost:<port>`, `[::1]:<port>`). Port-less `Host` headers are rejected when `runtime_port != 80`. `CorsLayer` echoes only exact-port loopback origins.
- **Sensitive Read Protection & No-Store Caching:** Browser-context `GET` reads on sensitive routes require `X-Echelon-Token`, and **all** `/api/*` responses include `Cache-Control: no-store, private`.
- **Internal Focus Authentication:** Single-instance focus handoff (`POST /api/internal/focus`) requires a per-session 256-bit `X-Echelon-Focus-Token` persisted to `data/runtime.token` (ACL-restricted to current user + SYSTEM) and removed cleanly on exit/panic/elevate.
- **API Rate Limiting & LAN Isolation:** Repeated unauthorized API calls return `429 Too Many Requests` (`Retry-After`). Non-loopback LAN clients may only reach read-only subscription endpoints (`/sub`, `/u/:slug`, `/config`, `/health`, `/api/download/mixed`) authenticated with `ct_eq_hmac`.

### 2. Local API Endpoint Inventory

| Route Pattern | Methods | Auth / Token | CSRF Required | Host / Origin | LAN Allowed | Cache Policy |
| --- | --- | --- | --- | --- | --- | --- |
| `/`, `/styles.css`, `/app.js` | `GET` | None | No | Exact-port loopback | No | `no-store` (`/`), `ETag` (assets) |
| `/health` | `GET` | None (`data_dir` redacted on LAN) | No | Loopback / LAN | Yes | `no-store` |
| `/sub`, `/u/:slug`, `/config`, `/api/download/mixed` | `GET` | Optional/per-user `sub_token` (`ct_eq_hmac`) | No | Loopback / LAN | Yes (read-only) | `no-store` (`/api/*`) |
| `/api/internal/focus` | `POST` | `X-Echelon-Focus-Token` (live sockets) | No (uses focus token) | Exact-port loopback | No | `no-store, private` |
| `/api/security/rotate-csrf` | `POST` | `X-Echelon-Token` | Yes | Exact-port loopback | No | `no-store, private` |
| `/api/security/posture` | `GET` | `X-Echelon-Token` (browser ctx) | Browser ctx | Exact-port loopback | No | `no-store, private` |
| `/api/vault`, `/api/settings`, `/api/identities`, `/api/backup/export`, `/api/diagnostics`, `/api/audit/verify`, `/api/metrics`, `/api/vpn/logs`, `/api/vpn/connections` | `GET` | `X-Echelon-Token` (browser ctx) | Browser ctx | Exact-port loopback | No | `no-store, private` |
| All other `/api/*` mutations (`/api/vpn/*`, `/api/masque/*`, `/api/wizard/*`, `/api/settings`, `/api/custom*`, `/api/subscriptions*`, `/api/backup/import`, `/api/audit/clear`, `/api/app/exit`, `/api/native/*`, `/api/psiphon/*`, `/api/identities*`) | `POST`/`PUT`/`PATCH`/`DELETE` | `X-Echelon-Token` | Yes (browser ctx & live sockets) | Exact-port loopback | No | `no-store, private` |

### 3. External Subscription & URL SSRF Defense (Direct vs Proxy Boundary)
- **Strict Syntax, Alternate-IP & Port Filtering:** Rejects non-HTTP(S) schemes, embedded credentials, trailing-dot loopback bypasses (`localhost.`), IPv6 zone identifiers (`%`), DNS rebinding domains (`nip.io`, `sslip.io`, `xip.io`, `localtest.me`, `lvh.me`, `vcap.me`, `.corp`, `.intranet`), internal hostnames (`.local`, `.internal`, `.lan`, `.home.arpa`, cloud metadata hosts), and sensitive service ports (`22, 23, 25, 53, 110, 135–139, 143, 445, 587, 1433, 1521, 2049, 2375–2376, 3306, 3389, 5432, 5900, 6379, 9200, 11211, 27017`). Decimal/hex/octal IPv4 notations are canonicalized by `reqwest::Url::parse` and checked via `is_forbidden_ip`.
- **Forbidden Address Ranges:** Blocks loopback, private, link-local, unspecified, multicast, broadcast, CGNAT (`100.64.0.0/10`), documentation (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`), benchmark (`198.18.0.0/15`), IPv4-mapped IPv6, deprecated IPv4-compatible IPv6 (`::a.b.c.d`), 6to4 (`2002::/16`), Teredo (`2001:0000::/32`), and NAT64 (`64:ff9b::/96`).
- **Direct Fetch vs Proxy-Based Fetch:**
  - *Direct fetches* (`fetch_single_external_sub`, `fetch_remote`, `fetch_first_working_text`) enforce a `5s` DNS lookup timeout, fail closed on timeout/error/empty results, reject forbidden IPs on **every** redirect hop (max 5), and pin resolved `SocketAddr`s via `reqwest::ClientBuilder::resolve_to_addrs`.
  - *Proxy-based fetches* allow only loopback `http://` and `socks5://` via `validate_local_proxy_url` (`socks5h://` is **explicitly rejected** because remote DNS bypasses SSRF pinning). Every hop runs fail-closed DNS validation. Client-pinned `socks5://` transmits numeric IPv4/IPv6 (`ATYP=0x01`/`0x04`); `http://` proxies rewrite `http://` targets to validated numeric IPs with preserved `Host` headers and **fail closed** on `https://hostname` CONNECT.
- **Bounds & Payload Validation:** Global `SUB_FETCH_SEMAPHORE` (max 6 concurrent fetches), `6s` connect / `12s` per-hop / `30s` total timeouts, `5 MB` streaming body cap, disallowed MIME rejection, binary magic-byte rejection (`MZ`, `\x7fELF`, `%PDF`, `\x89PNG`, `PK\x03\x04`, `\x1f\x8b`), and bare HTML error-page rejection. `POST /api/settings` validates `custom_lantern_url` before accepting it.

### 4. WebView2 Navigation & Shutdown Guard
- **Navigation Restriction:** `wry::WebViewBuilder::with_navigation_handler` and `with_new_window_req_handler` restrict WebView2 navigation exclusively to the local loopback origin (`127.0.0.1:<port>` / `localhost:<port>`) and `about:blank`. External `http(s)://` links open in the OS default browser without passing any session token; `file:`, `javascript:`, and `data:` navigations are blocked.
- **Signal & Panic Hygiene:** Registers `std::panic::set_hook`, Win32 `SetConsoleCtrlHandler`, headless `tokio::signal::ctrl_c()`, and `tokio::sync::watch` background-loop cancellation to disconnect engines, remove `runtime.port` and `runtime.token`, and restore system state.

### 5. Crash-Resilient Network Recovery & Process Lifecycle
- **Mandatory Win32 Job Object Supervision:** `ChildJobObject::new_kill_on_close()` and `assign_child()` return `Result<_, String>` and fail closed on Windows for both `mihomo.exe` and `xray.exe` (and supervise `psiphon` children). `disconnect_sync()` calls `TerminateJobObject` explicitly before closing the handle.
- **Race-Free Single-Handle PID Verification:** `verify_and_terminate_engine_process` opens a single `OpenProcess` handle, queries `QueryFullProcessImageNameW`, performs **exact** executable filename/path matching (never substring matching), calls `TerminateProcess` + `WaitForSingleObject`, and closes the handle — eliminating the PID-reuse TOCTOU race.
- **Fail-Closed `proxy_guard.json` (Schema v3):** Atomically written with `sync_all()` and verified Win32 user-only DACL **before** modifying Windows System Proxy. Tracks `applied_proxy_enable`, `applied_proxy_server`, and `applied_proxy_override` independently via `compute_proxy_restore_plan` / `apply_proxy_restore_plan` so user edits to `ProxyOverride` or other fields are preserved on disconnect and crash recovery. Preserves `proxy_guard.json` and runtime configs whenever process exit status is unresolved (`AccessDenied`, `TerminationTimedOut`, `TerminationUnverified`).
- **Engine Health Truth:** `VpnStatus` separates `health_state` (`disconnected|connecting|active|degraded|recovering|failed`), `job_object_active`, `engine_pid`, and `engine_alive`. Startup readiness loops check `child.try_wait()` and run a real HTTP `204` check for Xray. Blocking proxy restoration in telemetry runs **outside** the `VpnRuntime` Mutex.

### 6. At-Rest Protection, DACLs & Keyed HMAC Audit Log
- **Windows DPAPI + Mandatory Verified DACLs:** MASQUE private keys, WARP tokens, Lantern `pro_token`, subscription tokens, and `audit_hmac.key` are encrypted at rest via Windows DPAPI (`CryptProtectData` / `CryptUnprotectData`). Sensitive files (`runtime.token`, `audit_hmac.key`, `audit_log.json`, `key_vault.json`, `identities.json`, `settings.json`, `subscriptions.json`, `lantern_account.json`, `vpn_runtime/*`) enforce `restrict_and_verify_path_to_current_user` (protecting and reading back the live NTFS security descriptor via `GetNamedSecurityInfoW` + `GetAce`).
- **Audited Cryptography:** SHA-256 and HMAC-SHA256 use RustCrypto `sha2 = "0.10"` and `hmac = "0.12"`; MAC comparisons use `subtle::ConstantTimeEq`.
- **Anti-Downgrade Keyed HMAC Audit Log:** `try_append_audit` fails closed without writing hash-only entries when `audit_hmac.key` is corrupted, unreadable, or missing while HMAC-authenticated history exists. Existing invalid key rings are never auto-replaced. `verify_audit_chain()` distinguishes pre-HMAC legacy entries from authenticated entries and rejects any unsigned entry appearing after an HMAC entry.

### 7. Release Integrity, Packaging & Supply Chain
- Every `v3.2.0+` release archive bundles `Echelon.exe`, `WebView2Loader.dll` (x64), and `wintun.dll` (SHA-256-pinned `wintun-0.14.1.zip` in CI), alongside **`SHA256SUMS.txt`** and **`PROVENANCE.json`**.
- **Authenticode Status:** Locally built releases are currently **unsigned (`authenticode_signed: false`)**. The CI release workflow (`.github/workflows/release.yml`) signs when `WINDOWS_CERT_PFX` is configured, verifies with `signtool verify /pa /v` before setting `signed=true`, computes post-sign hashes, and attaches `actions/attest-build-provenance@v2`.

---

## Reporting a Vulnerability

If you discover a security issue in Echelon:

1. **Do not** open a public issue with exploit details.
2. Open a private GitHub Security Advisory at **[POuRIos/Echelon/security/advisories](https://github.com/POuRIos/Echelon/security/advisories)** with reproduction steps, affected version, and impact assessment.
3. We aim to acknowledge reports within 48 hours and ship a verified fix before public disclosure.
