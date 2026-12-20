# Echelon `v3.2.0` Performance Benchmarks

All measurements below are reproducible across standard Windows x64 devices (Windows 10 / 11) using the `--release` profile (`opt-level = 3`, `lto = "thin"`, `codegen-units = 1`) and the compiled `Echelon.exe` binary. Absolute timings vary naturally by system hardware, while the algorithmic and architectural speedups hold across all supported devices.

---

## 0. Current Headline Gains (`v3.0.0–v3.2.0`, Verified `--release` & Live Browser QA)

| Metric | Legacy / Before | `v3.0.0` Optimized | Improvement | Speedup |
| --- | ---: | ---: | ---: | ---: |
| **`CompiledRouteEngine` Batch Simulator** (`200` targets × `400` rules × `5` passes, `--release`) | `266.89 ms` (`266,891 µs`) | **`5.70 ms` (`5,701 µs`)** | **+4,581% faster** | **46.81×** |
| **`CompiledRouteEngine` Parity Run** (debug) | `721.29 ms` (`721,288 µs`) | **`10.44 ms` (`10,441 µs`)** | **+6,808% faster** | **69.08×** |
| **Search Expand Width** (`#tab-vpn .search-expand-wrap`, live browser) | `40 px` (orb) | **`260 px`** (pill) | **650% expansion** | **6.50×** |
| **Goal Composer Synthesis** (`POST /api/wizard/synthesize`, live HTTP) | N/A | **`200 OK`, `Score 100/100`, `12` links** | End-to-end automated | — |
| **Liquid Heart Burst Telemetry** (`button[data-goal-fav="gaming"]`) | 6 sparks, no ring | **`1` shockwave ring + `10` radial sparks** | Live DOM verified | — |
| **Sidebar Label Integrity** (`1280×800`, EN & FA) | 5 truncated with `…` | **`0 / 8` truncated** | 100% readable | — |

---

## 1. Rust Engine & Systems Benchmarks (`--release`)

| Subsystem / Operation | `v1.5.0` Baseline | `v2.0.0` Optimized | Improvement | Speedup |
| --- | ---: | ---: | ---: | ---: |
| **Physical NIC Egress Detection** (`200` calls) | `687.01 ms` | **`0.22 ms`** | **99.97% faster** | **3,122×** |
| **Windows System Proxy Registry Read** (`20` snapshots) | `607.73 ms` | **`0.90 ms`** | **99.85% faster** | **675×** |
| **Unpoisoned DNS Resolution** (`50` repeated lookups) | `50.47 ms` | **`0.03 ms`** | **99.94% faster** | **1,682×** |
| **Mirror Failover** (`2× 450ms` hanging + `15ms` fast) | `1,005.51 ms` | **`26.63 ms`** | **97.35% faster** | **37.8×** |
| **Clash Config Validator** (`500` suffix rules × `20`) | `733.77 ms` | **`42.66 ms`** | **94.19% faster** | **17.2×** |
| **VPN Auto-Failover Probe** (`8` proxies @ `120–190ms`) | `1,341.55 ms` | **`201.62 ms`** | **84.97% faster** | **6.65×** |
| **Latency Probe Batch** (`48` TCP mocks @ `20ms` RTT) | `278.88 ms` | **`80.68 ms`** | **71.07% faster** | **3.46×** |
| **Clean IP Handshake Scan** (`48` TLS mocks @ `20ms` RTT) | `373.72 ms` | **`160.90 ms`** | **56.95% faster** | **2.32×** |

### Why Each Subsystem Sped Up
1. **Physical NIC Egress Detection (`687.01 ms → 0.22 ms`):** Added a 15-second TTL `RwLock` cache in `src/win_native.rs` with explicit invalidation on VPN connect/disconnect and probe-mode changes, eliminating repeated Win32 adapter enumeration.
2. **Windows System Proxy Registry Read (`607.73 ms → 0.90 ms`):** Replaced 3× `reg.exe` subprocess spawns per read/write with direct `windows-sys` Win32 Registry API (`RegOpenKeyExW`, `RegQueryValueExW`, `RegSetValueExW`, `RegCloseKey`).
3. **Unpoisoned DNS & Hedged DoH (`50.47 ms → 0.03 ms`):** Added a 300-second TTL cache (max 2,048 entries) in `src/latency.rs` and replaced sequential DoH fallback with concurrent `JoinSet` racing across `1.1.1.1`, `1.0.0.1`, and `9.9.9.9:5053`.
4. **Mirror Failover (`1,005.51 ms → 26.63 ms`):** Converted `fetch_first_working_text` in `src/region_discovery.rs` from sequential loop to concurrent `JoinSet` racing with immediate abort on first 2xx response.
5. **Clash Validator (`733.77 ms → 42.66 ms`):** Replaced the $O(N^2)$ `Vec` suffix scan + `format!(".{b}")` heap allocations in `src/validator.rs` with an $O(N \cdot L)$ `HashMap` parent-domain lookup, plus guarded template placeholder scans.
6. **VPN Auto-Failover (`1,341.55 ms → 201.62 ms`):** Converted `find_fastest_live_proxy` and `fetch_exit_ip_via_proxy` in `src/vpn.rs` to concurrent `JoinSet` racing.
7. **Latency & Clean-IP Scanners (`278.88 ms → 80.68 ms`, `373.72 ms → 160.90 ms`):** Raised concurrency (`16 → 48` for latency, `32 → 64` Stage 1 & `12 → 24` Stage 2 for Clean-IP), parallelized 3-sample Stage 2 stability checks, and cut retry pauses.

---

## 2. Live HTTP Server & Asset Benchmarks (`Echelon.exe --headless`)

| Endpoint / Metric | `v1.5.0` Baseline | `v2.0.0` Optimized | Improvement |
| --- | ---: | ---: | ---: |
| **Total UI Asset Wire Size** (`/`, `/styles.css`, `/app.js`) | `449,212 B` | **`100,419 B`** | **77.65% smaller** (pre-compressed Gzip) |
| **UI Conditional Revalidation** (`If-None-Match` → `304`) | N/A (`200` full body) | **`1.17 ms`** (`0 B` body) | **Zero-byte cache hit** |
| **`GET /sub?mode=mixed&format=clash`** (median) | `19.215 ms` | **`3.65 ms`** *(keep-alive)* / `6.106 ms` *(cold TCP)* | **81.00% faster** |
| **`GET /api/network/egress-info`** (median) | `8.419 ms` | **`1.546 ms`** *(keep-alive)* | **81.64% faster** |
| **`POST /api/mixed/generate`** (median) | `27.008 ms` | **`13.433 ms`** *(keep-alive)* | **50.26% faster** |

---

## Reproducing the Rust Benchmark Suite

```powershell
cargo test --release --test v2_0_performance_and_upgrade_bench bench_echelon_suite -- --ignored --nocapture
```
