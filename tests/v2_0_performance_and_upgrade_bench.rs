use axum::body::{to_bytes, Body};
use axum::http::{header, Request, StatusCode};
use masque_lantern_studio::{
    latency::{clear_dns_cache, resolve_host_unpoisoned, run_latency_probes, scan_clean_cloudflare_ips},
    models::LatencyTarget,
    region_discovery::fetch_first_working_text,
    server::{build_router, AppState},
    storage::AppStorage,
    validator::validate_output,
    vpn::{fetch_exit_ip_from_urls, find_fastest_delay_urls},
    win_native::{
        detect_physical_egress, invalidate_physical_egress_cache, read_windows_system_proxy_snapshot,
    },
};
use serde_json::json;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tower::ServiceExt;

fn build_500_rule_clash_yaml() -> String {
    let mut y = String::from(
        "port: 7890\nmode: rule\nproxies:\n  - name: \"Node-1\"\n    type: socks5\n    server: 1.1.1.1\n    port: 1080\nproxy-groups:\n  - name: \"Proxy-Select\"\n    type: select\n    proxies: [\"Node-1\", \"DIRECT\"]\nrules:\n",
    );
    for i in 0..500 {
        y.push_str(&format!("  - DOMAIN-SUFFIX,site{i}.example.org,Proxy-Select\n"));
    }
    y.push_str("  - DOMAIN-SUFFIX,sub.site42.example.org,DIRECT\n  - MATCH,Proxy-Select\n");
    y
}

#[tokio::test]
#[ignore]
async fn bench_echelon_suite() {
    let mut report = serde_json::Map::new();

    // 1. Physical egress detection (200 calls, warm TTL cache)
    invalidate_physical_egress_cache();
    let _ = detect_physical_egress();
    let t0 = Instant::now();
    for _ in 0..200 {
        let _ = std::hint::black_box(detect_physical_egress());
    }
    let egress_200_ms = t0.elapsed().as_secs_f64() * 1000.0;
    report.insert("egress_detect_200_ms".into(), json!((egress_200_ms * 100.0).round() / 100.0));

    // 2. Native Win32 Registry API proxy snapshot read (20 reads, zero reg.exe spawns)
    let t0 = Instant::now();
    for _ in 0..20 {
        let _ = std::hint::black_box(read_windows_system_proxy_snapshot());
    }
    let win_proxy_20_ms = t0.elapsed().as_secs_f64() * 1000.0;
    report.insert("win_proxy_read_20_ms".into(), json!((win_proxy_20_ms * 100.0).round() / 100.0));

    // 3. Unpoisoned DNS resolution (50 repeated calls across 5 hosts, TTL cached)
    clear_dns_cache();
    let hosts = ["localhost", "one.one.one.one", "cloudflare.com", "github.com", "example.com"];
    for h in hosts {
        let _ = resolve_host_unpoisoned(h, 443, true).await;
    }
    let t0 = Instant::now();
    for i in 0..50 {
        let _ = std::hint::black_box(resolve_host_unpoisoned(hosts[i % hosts.len()], 443, true).await);
    }
    let dns_50_ms = t0.elapsed().as_secs_f64() * 1000.0;
    report.insert("dns_resolve_50_ms".into(), json!((dns_50_ms * 100.0).round() / 100.0));

    // 4. Clash validator on 500-rule config (20 iterations, O(N) suffix map)
    let yaml_500 = build_500_rule_clash_yaml();
    let t0 = Instant::now();
    for _ in 0..20 {
        let r = std::hint::black_box(validate_output("clash", &yaml_500, 1));
        assert!(r.valid);
        assert!(!r.shadowed_rules.is_empty());
    }
    let val_500_20x_ms = t0.elapsed().as_secs_f64() * 1000.0;
    report.insert("validator_500_rules_20x_ms".into(), json!((val_500_20x_ms * 100.0).round() / 100.0));

    // 5. Latency batch against 48 local TCP mocks (20ms simulated RTT each)
    let mut lat_targets = Vec::with_capacity(48);
    for i in 0..48 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            for _ in 0..4 {
                if let Ok((sock, _)) = listener.accept().await {
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                        drop(sock);
                    });
                }
            }
        });
        lat_targets.push(LatencyTarget {
            id: format!("t-{i}"),
            name: format!("Mock-{i}"),
            host: "127.0.0.1".into(),
            port,
            source: "bench".into(),
            protocol: "vless".into(),
            transport: "tcp".into(),
        });
    }
    let t0 = Instant::now();
    let lat_res = run_latency_probes(lat_targets).await;
    let lat_batch_ms = t0.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(lat_res.iter().filter(|r| r.ok).count(), 48);
    report.insert("latency_batch_48_ms".into(), json!((lat_batch_ms * 100.0).round() / 100.0));

    // 6. Clean IP scan against 48 local TLS ServerHello mocks (20ms simulated RTT each)
    let mut cf_targets = Vec::with_capacity(48);
    for i in 0..48 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            for _ in 0..5 {
                if let Ok((mut sock, _)) = listener.accept().await {
                    tokio::spawn(async move {
                        let mut buf = [0u8; 512];
                        let _ = sock.read(&mut buf).await;
                        tokio::time::sleep(Duration::from_millis(20)).await;
                        let _ = sock.write_all(&[0x16, 0x03, 0x03, 0x00, 0x04, 0x02, 0x00, 0x00, 0x00]).await;
                    });
                }
            }
        });
        cf_targets.push(LatencyTarget {
            id: format!("cf-{i}"),
            name: format!("CF-{i}"),
            host: "127.0.0.1".into(),
            port,
            source: "bench".into(),
            protocol: "masque".into(),
            transport: "tcp".into(),
        });
    }
    let t0 = Instant::now();
    let cf_res = scan_clean_cloudflare_ips(cf_targets, "h2", "chatgpt.com").await;
    let clean_scan_ms = t0.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(cf_res["clean_found"].as_u64(), Some(24));
    report.insert("clean_ip_scan_48_ms".into(), json!((clean_scan_ms * 100.0).round() / 100.0));

    // 7. Concurrent Mirror Racing (2 hanging/failing 450ms mirrors + 1 fast 15ms mirror)
    let mut mirror_urls = Vec::new();
    for idx in 0..3 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 512];
                let _ = sock.read(&mut buf).await;
                if idx < 2 {
                    tokio::time::sleep(Duration::from_millis(450)).await;
                    let _ = sock.write_all(b"HTTP/1.1 503 Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
                } else {
                    tokio::time::sleep(Duration::from_millis(15)).await;
                    let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\ntest").await;
                }
            }
        });
        mirror_urls.push(format!("http://127.0.0.1:{port}/sub.txt"));
    }
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let t0 = Instant::now();
    let got = fetch_first_working_text(&client, &mirror_urls).await;
    assert_eq!(got.as_deref(), Some("test"));
    let mirror_ms = t0.elapsed().as_secs_f64() * 1000.0;
    report.insert("mirror_failover_ms".into(), json!((mirror_ms * 100.0).round() / 100.0));

    // 8. Parallel VPN Failover 8-proxy delay race (120ms-190ms)
    let mut proxy_targets = Vec::new();
    for idx in 0..8 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 512];
                let _ = sock.read(&mut buf).await;
                let d = 120 + (idx as u64) * 10;
                tokio::time::sleep(Duration::from_millis(d)).await;
                let body = format!("{{\"delay\":{d}}}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });
        proxy_targets.push((format!("Node-{idx}"), format!("http://127.0.0.1:{port}/delay")));
    }
    let t0 = Instant::now();
    let best = find_fastest_delay_urls(&client, proxy_targets).await;
    assert_eq!(best.as_ref().map(|x| x.1), Some(120));
    let vpn_failover_ms = t0.elapsed().as_secs_f64() * 1000.0;
    report.insert("vpn_failover_8_proxies_ms".into(), json!((vpn_failover_ms * 100.0).round() / 100.0));

    println!("BENCH_JSON:{}", serde_json::Value::Object(report).to_string());
}

#[tokio::test]
async fn test_v2_0_native_egress_cache_dns_cache_and_validator() {
    // 1. Native Win32 proxy snapshot read
    let _snap = read_windows_system_proxy_snapshot();

    // 2. Physical egress TTL cache + invalidation
    invalidate_physical_egress_cache();
    let e1 = detect_physical_egress();
    let e2 = detect_physical_egress();
    assert_eq!(e1.adapter_name, e2.adapter_name);
    assert_eq!(e1.ipv4, e2.ipv4);

    // 3. DNS cache hit + invalidation
    clear_dns_cache();
    let a1 = resolve_host_unpoisoned("localhost", 443, true).await;
    let a2 = resolve_host_unpoisoned("localhost", 443, true).await;
    assert_eq!(a1, a2);
    assert!(!a1.is_empty());

    // 4. O(N) Clash validator preserves shadowed rule detection
    let yaml_500 = build_500_rule_clash_yaml();
    let rep = validate_output("clash", &yaml_500, 1);
    assert!(rep.valid);
    assert!(
        rep.shadowed_rules.iter().any(|s| s.contains("sub.site42.example.org") && s.contains("site42.example.org")),
        "O(N) suffix map must still detect parent suffix shadowing"
    );
}

#[tokio::test]
async fn test_v2_0_gzip_etag_304_and_compiled_sub_cache() {
    let dir = std::env::temp_dir().join(format!("echelon_v20_http_{}", uuid::Uuid::new_v4()));
    let state = AppState::new_with_storage(AppStorage::with_dir(dir.clone()), None, None);
    let app = build_router(state);

    // Uncompressed GET / returns plain HTML with no-store CSRF token injection
    let r_plain = app
        .clone()
        .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(r_plain.status(), StatusCode::OK);
    assert!(r_plain.headers().get(header::CONTENT_ENCODING).is_none());
    let r_css = app
        .clone()
        .oneshot(Request::builder().uri("/styles.css").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(r_css.status(), StatusCode::OK);
    let etag = r_css.headers().get(header::ETAG).expect("ETag header").to_str().unwrap().to_string();

    // Gzip GET /styles.css and /app.js
    let r_gz = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/app.js")
                .header(header::ACCEPT_ENCODING, "gzip, deflate")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_gz.status(), StatusCode::OK);
    assert_eq!(r_gz.headers().get(header::CONTENT_ENCODING).unwrap(), "gzip");
    let gz_bytes = to_bytes(r_gz.into_body(), usize::MAX).await.unwrap();
    assert!(gz_bytes.len() < 90_000, "Gzipped app.js must be much smaller than 263KB raw");

    // Conditional 304 Not Modified on matching ETag
    let r_304 = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/styles.css")
                .header(header::IF_NONE_MATCH, etag.as_str())
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_304.status(), StatusCode::NOT_MODIFIED);

    // Compiled subscription cache returns identical output across repeated /sub calls
    let s1 = app
        .clone()
        .oneshot(Request::builder().uri("/sub?mode=mixed&format=clash").body(Body::empty()).unwrap())
        .await
        .unwrap();
    let s2 = app
        .clone()
        .oneshot(Request::builder().uri("/sub?mode=mixed&format=clash").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(s1.status(), StatusCode::OK);
    assert_eq!(s2.status(), StatusCode::OK);
    let b1 = to_bytes(s1.into_body(), usize::MAX).await.unwrap();
    let b2 = to_bytes(s2.into_body(), usize::MAX).await.unwrap();
    assert_eq!(b1, b2);

    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn test_v2_0_parallel_mirror_and_exit_ip_racing() {
    // Race 3 exit IP endpoints where #1 hangs 400ms and #2 returns valid IP in 10ms
    let mut exit_urls = Vec::new();
    for idx in 0..3 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 512];
                let _ = sock.read(&mut buf).await;
                if idx == 0 {
                    tokio::time::sleep(Duration::from_millis(400)).await;
                    let _ = sock.write_all(b"HTTP/1.1 500 Err\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
                } else {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    let body = "ip=203.0.113.42\nloc=DE\nwarp=plus\n";
                    let resp = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body);
                    let _ = sock.write_all(resp.as_bytes()).await;
                }
            }
        });
        exit_urls.push(format!("http://127.0.0.1:{port}/trace"));
    }
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let t0 = Instant::now();
    let res = fetch_exit_ip_from_urls(&client, &exit_urls).await;
    assert_eq!(res.as_ref().map(|x| x.0.as_str()), Some("203.0.113.42"));
    assert_eq!(res.as_ref().and_then(|x| x.1.as_deref()), Some("DE"));
    assert!(t0.elapsed() < Duration::from_millis(250), "Exit IP race should not wait for slow 400ms endpoint");
}

#[test]
fn test_v2_0_first_party_ownership_copy_clean() {
    let html = include_str!("../src/ui/index.html");
    let js = include_str!("../src/ui/app.js");
    assert!(html.contains("<title>Echelon v3.2.1</title>"));

    // Extract I18N object only to ensure zero third-party brand names appear in user-facing UI strings
    let start = js.find("const I18N = {").expect("I18N start");
    let end = js[start..].find("const OS_CLIENTS").expect("OS_CLIENTS") + start;
    let i18n_block = &js[start..end];
    for third_party in ["PattNG", "FreeSocks"] {
        assert!(
            !i18n_block.contains(third_party),
            "Third-party attribution '{third_party}' must not appear in user-facing I18N strings"
        );
    }
}
