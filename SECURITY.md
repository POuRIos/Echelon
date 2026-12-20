# Security Policy

## Supported Versions

| Version | Status | Security Fixes |
| --- | --- | --- |
| **`v3.2.x`** | **Active Stable (Current: `v3.2.0`)** | **Yes** |
| `v3.1.x` | Previous Release (Maintenance) | Critical only |
| `v3.0.x` | Previous Release (Maintenance) | Critical only |
| `< v3.0.0` | End of Life | No |

---

## Security Architecture (`v3.2.0`)

Echelon is engineered as a **local-first, least-privilege** Windows network tool. Core defenses are enforced inside the Rust control plane before any UI action or external input reaches the data plane:

### 1. Local API Security (Anti-CSRF, DNS Rebinding & Access Control)
- **Per-Session CSRF Token (`X-Echelon-Token`):** On every startup, `AppState` generates a cryptographically random 256-bit `session_csrf_token` injected into `index.html` (`<meta name="echelon-csrf">`, served with `Cache-Control: no-store, private`). All browser-context mutating requests, live sensitive control endpoints (`/api/vpn/*`, `/api/settings`, `/api/backup/*`, `/api/vault`, `/api/audit/clear`, `/api/app/exit`, `/api/native/*`, `/api/identities`, `/api/psiphon/*`, `/api/subscriptions`, `/api/custom`), and browser-context sensitive `GET` reads validate `X-Echelon-Token` using constant-time keyed HMAC equality (`ct_eq_hmac`).
- **Exact-Port `Host`, `Origin`, `Referer` & CORS Enforcement:** Live sockets must supply a `Host` header whose hostname and port match the active runtime loopback listener (`127.0.0.1:<port>`, `localhost:<port>`, `[::1]:<port>`). `CorsLayer` echoes only exact-port loopback origins.
- **Internal Focus Authentication:** Single-instance focus handoff (`POST /api/internal/focus`) requires a per-session 256-bit `X-Echelon-Focus-Token` persisted to `data/runtime.token`.
- **Dedicated API Rate Limiter:** Repeated unauthorized API calls are throttled with `429 Too Many Requests` (`Retry-After`).
- **Strict LAN Isolation:** When LAN sharing is enabled, non-loopback clients may only access read-only subscription endpoints (`/sub`, `/u/:slug`, `/config`, `/health`, `/api/download/mixed`).

### 2. External Subscription & URL SSRF Defense
- **Strict Syntax & Port Filtering:** External URL fetches reject non-HTTP(S) schemes, embedded credentials (`user:pass@`), internal hostnames (`localhost`, `.local`, `.internal`, `.lan`, `.home.arpa`, cloud metadata hosts), and sensitive service ports (`22, 23, 25, 53, 135, 137–139, 143, 445, 1433, 1521, 2049, 2375–2376, 3306, 3389, 5432, 5900, 6379, 9200, 11211, 27017`).
- **DNS Resolution & Rebinding Pinning:** Every redirect hop (max 5) resolves DNS, rejects private, loopback, link-local, CGNAT (`100.64.0.0/10`), documentation (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`), benchmark (`198.18.0.0/15`), IPv4-mapped IPv6, and NAT64 (`64:ff9b::/96`) addresses, and pins the resolved `SocketAddr` via `reqwest::ClientBuilder::resolve_to_addrs`.
- **Loopback-Only Fetch Proxy:** Optional subscription fetch proxies must pass `validate_local_proxy_url` (`http` / `socks5` / `socks5h` on loopback only).
- **Bounds & Payload Validation:** Enforces `6s` connect timeout, `12s` per-hop timeout, `30s` total fetch timeout, `5 MB` streaming cap, disallowed MIME rejection, binary magic-byte rejection (`MZ`, `\x7fELF`, `%PDF`, `\x89PNG`, `PK\x03\x04`, `\x1f\x8b`), and bare HTML error-page rejection.

### 3. Crash-Resilient Network Recovery & Process Lifecycle
- **Win32 Job Object Supervision:** Every spawned `mihomo.exe` and `xray.exe` engine process is assigned to a `ChildJobObject` with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, ensuring the Windows kernel terminates orphaned engines immediately on crash or abrupt exit.
- **PID-Verified Recovery (`proxy_guard.json`):** Prior Windows System Proxy state (`ProxyEnable`, `ProxyServer`, `ProxyOverride`) and engine metadata (`engine_name`, `exe_path`, `mode`, `listen_port`, `created_at_unix`) are atomically written **before** mutating Registry settings. Recovery verifies live process image names via `QueryFullProcessImageNameW` before termination so recycled PIDs are never killed.
- **Serialized Connect & Live Truth:** `VpnManager::connect` is serialized by `tokio::sync::Mutex` to prevent duplicate engines, and `VpnManager::status()` checks `child.try_wait()` directly so UI state never diverges from OS reality.
- **Manual Recovery API:** `POST /api/vpn/recover-network` stops active engines, restores Windows proxy state (clearing `ProxyOverride` when originally empty), removes stale runtime configs, and invalidates cached egress data.

### 4. At-Rest Protection & Tamper-Evident Auditing
- **Windows DPAPI Vault:** MASQUE private keys, WARP tokens, Lantern `pro_token`, and subscription tokens are encrypted at rest via `CryptProtectData` / `CryptUnprotectData`.
- **Ephemeral Controller Secret:** Every supervised Mihomo session generates a fresh 256-bit Bearer secret, zeroized on disconnect.
- **SHA-256 Hash-Chained Audit Log:** Security-sensitive operations are recorded with chained digests verifiable via `GET /api/audit/verify`.

### 5. Release Integrity & Supply Chain
- Every `v3.2.0+` release publishes **`SHA256SUMS.txt`** and **`PROVENANCE.json`** (git commit SHA, `Cargo.lock` SHA-256, `rustc`/`cargo` versions, build profile, and artifact digests).
- **Authenticode Status:** Locally built releases are currently **unsigned (`authenticode_signed: false`)** — users should verify SHA-256 digests against `SHA256SUMS.txt` and `PROVENANCE.json`. The GitHub Actions release workflow (`.github/workflows/release.yml`) supports automated Authenticode signing when `WINDOWS_CERT_PFX` is configured and generates SLSA build provenance attestations.

---

## Reporting a Vulnerability

If you discover a security issue in Echelon:

1. **Do not** open a public issue with exploit details.
2. Open a private GitHub Security Advisory at **[POuRIos/Echelon/security/advisories](https://github.com/POuRIos/Echelon/security/advisories)** with reproduction steps, affected version, and impact assessment.
3. We aim to acknowledge reports within 48 hours and ship a verified fix before public disclosure.
