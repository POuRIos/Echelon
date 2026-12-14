# Security Policy

## Security Architecture

Echelon is designed as a **local-first, least-privilege** Windows network tool. Its primary security controls are enforced in Rust before any traffic or UI action reaches the data plane:

### 1. At-Rest Credential Protection (Windows DPAPI)
- MASQUE private keys, WARP access tokens, Lantern `pro_token` credentials, and multi-user subscription tokens are encrypted at rest using Windows **DPAPI** (`CryptProtectData` / `CryptUnprotectData` in `src/win_native.rs`) with application-scoped entropy.
- Plaintext legacy fields are automatically migrated to DPAPI-protected storage on load.

### 2. Ephemeral Controller Authentication
- Every supervised `mihomo` VPN session generates a fresh **256-bit cryptographically random Bearer secret** for its loopback Clash controller API.
- The secret is held in memory only for the active session and zeroized on disconnect.

### 3. Loopback & Anti-CSRF Hardening
- The control plane binds to `127.0.0.1` by default.
- All mutating HTTP endpoints enforce strict `Host`, exact-port `Origin`, and `Sec-Fetch-Site` validation to prevent cross-site request forgery or DNS rebinding from untrusted browser tabs.
- When LAN sharing is explicitly enabled, external LAN clients can access **only** read-only subscription endpoints (`/sub` and `/u/<token>/sub`); administrative and control APIs remain loopback-only.

### 4. Crash-Resilient System Proxy Guard
- Before modifying Windows Internet Settings (`ProxyEnable` / `ProxyServer`), Echelon snapshots the prior state to `proxy_guard.json`.
- On abnormal termination or startup recovery, Echelon restores the original Windows proxy state automatically so users are never stranded without connectivity.

### 5. Tamper-Evident Audit Logging
- Security-sensitive actions (key generation, token rotation, proxy state changes, VPN lifecycle events) are recorded in a **SHA-256 hash-chained audit log** verifiable in the Settings diagnostics panel.

---

## Supported Versions

| Version | Status | Security Fixes |
| --- | --- | --- |
| `v2.1.0-pre` | Active Pre-Release | Yes |
| `v2.0.0` | Supported Stable | Yes |
| `< v2.0.0` | End of Life | No |

---

## Reporting a Vulnerability

If you discover a security issue in Echelon (such as loopback auth bypass, DPAPI handling flaws, SSRF/DNS-pinning issues, or privilege escalation):

1. **Do not** open a public issue with exploit details.
2. Open a private GitHub Security Advisory on **[POuRIos/Echelon/security/advisories](https://github.com/POuRIos/Echelon/security/advisories)** with reproduction steps, affected version, and impact assessment.
3. We aim to acknowledge reports within 48 hours and coordinate a verified fix before public disclosure.
