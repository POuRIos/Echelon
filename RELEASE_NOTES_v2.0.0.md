# Echelon v2.0.0 — Performance & Architecture Release

**Platform:** Windows 10 / 11 (`x86_64`)  
**Tech Stack:** Native **Rust (Edition 2021)** + **Tokio** + **Axum** + **Wry / WebView2** + **Win32 FFI (`windows-sys`)** + **Mihomo** + **WinTun**  
**License:** MIT

---

## Measured Performance Improvements (`v1.5.0` → `v2.0.0`)

Every core subsystem was profiled and upgraded to achieve **50% to 99.97% measured speedups** (verified with `--release` benchmarks and live HTTP measurements against `Echelon.exe`):

| Benchmark | `v1.5.0` | `v2.0.0` | Improvement |
| --- | ---: | ---: | --- |
| **Physical NIC Egress Detection** (`200` calls) | `687.01 ms` | **`0.22 ms`** | **99.97% faster** (`3,122×`) |
| **Windows System Proxy Registry Read** (`20` reads) | `607.73 ms` | **`0.90 ms`** | **99.85% faster** (`675×`) |
| **Unpoisoned DNS Resolution** (`50` repeated lookups) | `50.47 ms` | **`0.03 ms`** | **99.94% faster** (`1,682×`) |
| **Mirror Failover** (`2× 450ms` stall + `15ms` fast) | `1,005.51 ms` | **`26.63 ms`** | **97.35% faster** (`37.8×`) |
| **Clash Config Validator** (`500` suffix rules × `20`) | `733.77 ms` | **`42.66 ms`** | **94.19% faster** (`17.2×`) |
| **VPN Auto-Failover Probe** (`8` proxies) | `1,341.55 ms` | **`201.62 ms`** | **84.97% faster** (`6.65×`) |
| **Latency Probe Batch** (`48` TCP mocks) | `278.88 ms` | **`80.68 ms`** | **71.07% faster** (`3.46×`) |
| **Clean IP Handshake Scan** (`48` TLS mocks) | `373.72 ms` | **`160.90 ms`** | **56.95% faster** (`2.32×`) |
| **UI Wire Payload** (`/`, `/styles.css`, `/app.js`) | `449,212 B` | **`100,419 B`** | **77.65% smaller** (`gzip` + `ETag`) |
| **`GET /sub?mode=mixed&format=clash`** | `19.215 ms` | **`3.65 ms`** | **81.00% faster** |

---

## Key Upgrades in v2.0.0

- **Native Win32 Registry API & TTL Physical-NIC Cache (`src/win_native.rs`):** Replaced `reg.exe` subprocess spawns with direct `RegOpenKeyExW` / `RegQueryValueExW` / `RegSetValueExW` calls and added a 15-second TTL `RwLock` cache for `detect_physical_egress()` with automatic invalidation on VPN state changes.
- **Unpoisoned DNS Cache & Hedged DoH Racing (`src/latency.rs`):** Added a 300-second TTL DNS cache and concurrent `JoinSet` DoH racing across `1.1.1.1`, `1.0.0.1`, and `9.9.9.9:5053`; parallelized `check_dns_poisoning()` and `check_ipv6_availability()`; and scaled concurrency across latency (`48×`), SNI/white-port (`24×`), and Clean-IP Stage 1 (`64×`) / Stage 2 (`24×`).
- **Concurrent Mirror & Country Discovery (`src/region_discovery.rs`):** Converted mirror failover (`fetch_first_working_text`), multi-country feeds (`8×`), DNS batch resolution (`32×`), and GeoIP fallback (`12×`) to concurrent `JoinSet` execution.
- **Parallel VPN Failover & Exit-IP Racing (`src/vpn.rs`):** Converted `find_fastest_live_proxy()` and `fetch_exit_ip_via_proxy()` to concurrent `JoinSet` racing.
- **$O(N)$ Clash Validator, Pre-Gzipped UI & Compiled Subscription Cache (`src/validator.rs`, `src/server.rs`):** Replaced $O(N^2)$ suffix rule checks with `HashMap` parent lookup, added pre-compressed `gzip` + SHA-256 `ETag` + `304 Not Modified` asset serving, and added a 60-second TTL compiled subscription/config cache with mutation invalidation.
- **First-Party Copy & Responsive Drawer Polish (`src/ui/`, `src/masque/data.rs`):** Standardized all user-facing terminology under **Echelon** and added automatic mobile-drawer collapse on desktop resize plus `requestAnimationFrame` sparkline throttling.

---

## Windows 64-bit Package (`Echelon-v2.0.0-win64.zip`)

| File | Description |
| --- | --- |
| `Echelon.exe` | Native Rust x64 Windows executable (`SHA-256: 0A0AD9ABFA9FFA1F99E042BBBEF3535D5F3841C267C7ECF80742433114CF4DB2`) |
| `WebView2Loader.dll` | Microsoft Edge WebView2 loader |
| `wintun.dll` | WinTun Layer 3 TUN driver |
| `README.md` | Full systems architecture & feature reference |
| `BENCHMARKS.md` | Detailed `v1.5.0` → `v2.0.0` benchmark methodology & numbers |
| `RELEASE_NOTES_v2.0.0.md` | Release notes |
| `LICENSE` | MIT License |
