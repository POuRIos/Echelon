# Echelon `v3.2.1` Performance Benchmarks

All measurements below are reproducible across standard Windows x64 devices (Windows 10 / 11) using the `--release` profile (`opt-level = 3`, `lto = "thin"`, `codegen-units = 1`). Absolute timings vary by system hardware and network environment; algorithmic and local integration figures are explicitly separated from real-world network observations.

---

## 1. Algorithmic Microbenchmarks (`--release`, In-Memory)

Pure CPU / data-structure benchmarks with zero network dependency:

| Metric | Legacy / Before | Optimized (`v3.0.0–v3.2.0`) | Improvement | Speedup |
| --- | ---: | ---: | ---: | ---: |
| **`CompiledRouteEngine` Batch Simulator** (`200` targets × `400` rules × `5` passes, `--release`) | `266.89 ms` (`266,891 µs`) | **`5.70 ms` (`5,701 µs`)** | **+4,581% faster** | **46.81×** |
| **`CompiledRouteEngine` Parity Run** (debug) | `721.29 ms` (`721,288 µs`) | **`10.44 ms` (`10,441 µs`)** | **+6,808% faster** | **69.08×** |
| **Clash Config Validator** (`500` suffix rules × `20`) | `733.77 ms` | **`42.66 ms`** | **94.19% faster** | **17.2×** |

---

## 2. Local Integration Benchmarks (Loopback / Mock Listeners, `--release`)

Measured against local loopback sockets and mock servers (not representative of external internet RTT):

| Subsystem / Operation | `v1.5.0` Baseline | `v2.0.0–v3.2.0` Optimized | Improvement | Speedup |
| --- | ---: | ---: | ---: | ---: |
| **Physical NIC Egress Detection** (`200` cached calls) | `687.01 ms` | **`0.22 ms`** | **99.97% faster** | **3,122×** |
| **Windows System Proxy Registry Read** (`20` snapshots) | `607.73 ms` | **`0.90 ms`** | **99.85% faster** | **675×** |
| **Unpoisoned DNS Resolution** (`50` warm-cache lookups) | `50.47 ms` | **`0.03 ms`** | **99.94% faster** | **1,682×** |
| **Mirror Failover** (`2× 450ms` hanging + `15ms` fast mock) | `1,005.51 ms` | **`26.63 ms`** | **97.35% faster** | **37.8×** |
| **VPN Auto-Failover Probe** (`8` local mocks @ `120–190ms`) | `1,341.55 ms` | **`201.62 ms`** | **84.97% faster** | **6.65×** |
| **Latency Probe Batch** (`48` TCP mocks @ `20ms` RTT) | `278.88 ms` | **`80.68 ms`** | **71.07% faster** | **3.46×** |
| **Clean IP Handshake Scan** (`48` TLS mocks @ `20ms` RTT) | `373.72 ms` | **`160.90 ms`** | **56.95% faster** | **2.32×** |

### Live Loopback HTTP Server & Asset Metrics (`Echelon.exe --headless`)

| Endpoint / Metric | `v1.5.0` Baseline | `v2.0.0–v3.2.0` Optimized | Improvement |
| --- | ---: | ---: | ---: |
| **Total UI Asset Wire Size** (`/`, `/styles.css`, `/app.js`) | `449,212 B` | **`100,419 B`** | **77.65% smaller** (pre-compressed Gzip) |
| **UI Conditional Revalidation** (`If-None-Match` → `304`) | N/A (`200` full body) | **`1.17 ms`** (`0 B` body) | **Zero-byte cache hit** |
| **`GET /sub?mode=mixed&format=clash`** (median) | `19.215 ms` | **`3.65 ms`** *(keep-alive)* / `6.106 ms` *(cold TCP)* | **81.00% faster** |
| **`GET /api/network/egress-info`** (median) | `8.419 ms` | **`1.546 ms`** *(keep-alive)* | **81.64% faster** |
| **`POST /api/mixed/generate`** (median) | `27.008 ms` | **`13.433 ms`** *(keep-alive)* | **50.26% faster** |

---

## 3. Real-World Network Benchmarks

Real-world internet throughput, DNS latency, and TLS `ServerHello` scan success rates depend on ISP routing, DPI interference, packet loss, and geographic distance. Echelon does **not** claim fixed real-world internet speeds from mock tests; users should run the built-in **Clean-IP Scanner**, **Latency Matrix**, and **ISP Censorship Forensics** directly on their own connection (with `IP_UNICAST_IF` physical-NIC bypass enabled when a VPN/TUN is active).

---

## Why Each Subsystem Sped Up
1. **Physical NIC Egress Detection (`687.01 ms → 0.22 ms`):** 15-second TTL `RwLock` cache in `src/win_native.rs` invalidated on VPN connect/disconnect and probe-mode changes.
2. **Windows System Proxy Registry Read (`607.73 ms → 0.90 ms`):** Direct `windows-sys` Win32 Registry API (`RegOpenKeyExW`, `RegQueryValueExW`, `RegSetValueExW`, `RegCloseKey`).
3. **Unpoisoned DNS & Hedged DoH (`50.47 ms → 0.03 ms`):** Network-scoped 300-second TTL cache (cleared automatically on `invalidate_physical_egress_cache()`) plus concurrent `JoinSet` racing across `1.1.1.1`, `1.0.0.1`, and `9.9.9.9:5053`.
4. **Mirror Failover (`1,005.51 ms → 26.63 ms`):** Concurrent `JoinSet` racing with immediate abort on first 2xx response and DNS-pinned redirect blocking.
5. **Clash Validator (`733.77 ms → 42.66 ms`):** $O(N \cdot L)$ `HashMap` parent-domain lookup with guarded template placeholder scans.
6. **VPN Auto-Failover & Scanners:** Concurrent `JoinSet` racing (`48` workers latency, `64` Stage 1 / `24` Stage 2 Clean-IP) with strict RFC 8446 `ServerHello` validation.

---

## Ignored Test Documentation & Reproducing Benchmarks

There is exactly **one** `#[ignore]` test in the repository:

- **`bench_echelon_suite`** (`tests/v2_0_performance_and_upgrade_bench.rs:33`) — marked `#[ignore]` because it executes multi-second timing loops intended to be run manually with `--release`, not during routine debug CI unit tests.

```powershell
cargo test --release --test v2_0_performance_and_upgrade_bench bench_echelon_suite -- --ignored --nocapture
```
