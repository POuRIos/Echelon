use axum::body::Body;
use axum::http::{Request, StatusCode};
use masque_lantern_studio::core_check::detect_single_core;
use masque_lantern_studio::lantern::{
    merge_lantern_payloads, parse_radiance_config_response,
};
use masque_lantern_studio::latency::probe_psiphon_endpoint;
use masque_lantern_studio::models::{
    CustomNode, LanternEntry, LanternPayload, MasqueKey, MixedSettings,
};
use masque_lantern_studio::server::{build_router, AppState};
use masque_lantern_studio::storage::AppStorage;
use masque_lantern_studio::vpn::{build_vpn_clash_config, VpnConnectRequest};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::process::Command;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tower::ServiceExt;

fn sample_key() -> MasqueKey {
    MasqueKey {
        id: "k1".into(),
        label: "Test Key".into(),
        private_key: "MHcCAQEEIEt21YUsVq0QON4KWFfcMOnIO+wVIWk4JXdwkZKLrpPhoAoGCCqGSM49AwEHoUQDQgAEcPkYWU6FKDDJ3p/Tjan0dgNP8mG5NIXc7QwOlJvJFtI/S1n5zaArzb0WQUOSHmXikGCGKnGACo2OTRWqm29Kzg==".into(),
        endpoint_pub_key: "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEIaU7MToJm9NKp8YfGxR6r+/h4mcG7SxI8tsW8OR1A5tv/zCzVbCRRh2t87/kxnP6lAy0lkr7qYwu+ox+k3dr6w==".into(),
        ipv4: "172.16.0.2/32".into(),
        ipv6: "2606:4700:110:87be:9d29:e98f:cbb7:bd1c/128".into(),
        license: None,
        access_token: None,
        created_at: "2026-01-01T00:00:00Z".into(),
        source: "test".into(),
    }
}

fn sample_lantern() -> LanternPayload {
    LanternPayload {
        ok: true,
        source: "radiance-official".into(),
        fetched_at: "2026-01-01T00:00:00Z".into(),
        country: "US".into(),
        entries: vec![
            LanternEntry {
                tag: "de-fra-1".into(),
                kind: "radiance".into(),
                protocol: "vless".into(),
                host: "198.51.100.10".into(),
                port: "443".into(),
                country_code: "DE".into(),
                country_name: "Germany".into(),
                flag: "🇩🇪".into(),
                city: "Frankfurt".into(),
                name: "🇩🇪 Germany · Frankfurt".into(),
                link: "vless://11111111-1111-1111-1111-111111111111@198.51.100.10:443?security=reality#DE".into(),
                raw_outbound: Some(json!({
                    "type": "vless",
                    "tag": "de-fra-1",
                    "server": "198.51.100.10",
                    "server_port": 443,
                    "uuid": "11111111-1111-1111-1111-111111111111",
                    "tls": {
                        "enabled": true,
                        "server_name": "www.microsoft.com",
                        "utls": { "enabled": true, "fingerprint": "chrome" },
                        "reality": { "enabled": true, "public_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "short_id": "abcd" }
                    }
                })),
            },
            LanternEntry {
                tag: "nl-ams-2".into(),
                kind: "radiance".into(),
                protocol: "shadowsocks".into(),
                host: "198.51.100.20".into(),
                port: "443".into(),
                country_code: "NL".into(),
                country_name: "Netherlands".into(),
                flag: "🇳🇱".into(),
                city: "Amsterdam".into(),
                name: "🇳🇱 Netherlands · Amsterdam".into(),
                link: "ss://MjAyMi1ibGFrZTMtY2hhY2hhMjAtcG9seTEzMDU6cGFzcw==@198.51.100.20:443#NL".into(),
                raw_outbound: Some(json!({
                    "type": "shadowsocks",
                    "tag": "nl-ams-2",
                    "server": "198.51.100.20",
                    "server_port": 443,
                    "method": "2022-blake3-chacha20-poly1305",
                    "password": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
                })),
            },
        ],
        links: vec![],
        outbounds_raw: vec![],
        singbox_raw: None,
        account_level: Some("radiance-free".into()),
        stale: false,
        error: None,
        sources_used: vec!["radiance-official".into()],
        source_counts: Default::default(),
    }
}

fn verify_yaml_with_mihomo(bin_path: &str, yaml: &str) {
    let tmp = std::env::temp_dir().join(format!("aetherglass-v12-{}.yaml", uuid::Uuid::new_v4()));
    std::fs::write(&tmp, yaml.as_bytes()).expect("write yaml");
    let out = Command::new(bin_path)
        .args(["-t", "-f", &tmp.display().to_string()])
        .output()
        .expect("run mihomo");
    let _ = std::fs::remove_file(&tmp);
    assert!(
        out.status.success(),
        "mihomo -t -f failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn radiance_config_parser_filters_non_selectable_and_merges_dedup() {
    let raw = json!({
        "country": "US",
        "non_selectable_outbounds": ["download-detour", "direct"],
        "outbound_locations": {
            "vless-de-1": { "country": "Germany", "city": "Frankfurt", "country_code": "DE" },
            "hy2-ca-1": { "country": "Canada", "city": "Toronto", "country_code": "CA" }
        },
        "options": {
            "outbounds": [
                { "type": "direct", "tag": "direct" },
                { "type": "vless", "tag": "download-detour", "server": "1.2.3.4", "server_port": 443, "uuid": "abc" },
                { "type": "samizdat", "tag": "samizdat-1", "server": "5.6.7.8", "server_port": 443 },
                {
                    "type": "vless",
                    "tag": "vless-de-1",
                    "server": "198.51.100.10",
                    "server_port": 443,
                    "uuid": "11111111-1111-1111-1111-111111111111",
                    "tls": { "enabled": true, "server_name": "www.microsoft.com", "reality": { "enabled": true, "public_key": "PUBKEY", "short_id": "01" } }
                },
                {
                    "type": "hysteria2",
                    "tag": "hy2-ca-1",
                    "server": "198.51.100.30",
                    "server_port": 31443,
                    "password": "secret",
                    "tls": { "enabled": true, "server_name": "bing.com", "alpn": ["h3"] }
                }
            ]
        }
    });

    let p1 = parse_radiance_config_response(&raw).expect("parse radiance");
    assert!(p1.ok);
    assert_eq!(p1.entries.len(), 2);
    assert_eq!(p1.entries[0].country_code, "DE");
    assert_eq!(p1.entries[0].city, "Frankfurt");
    assert!(p1.entries[0].link.starts_with("vless://"));
    assert!(p1.entries[1].link.starts_with("hysteria2://"));

    let mut worker = sample_lantern();
    worker.source = "worker-mirror".into();
    // 1 duplicate (198.51.100.10:443 vless) + 1 unique (198.51.100.20:443 shadowsocks)
    let merged = merge_lantern_payloads(vec![p1, worker]);
    assert!(merged.ok);
    assert_eq!(merged.entries.len(), 3);
    assert_eq!(merged.sources_used.len(), 2);
}

#[tokio::test]
async fn psiphon_dual_protocol_probe_detects_socks5_and_http_proxies() {
    // 1. Mock SOCKS5 server returning 204 for generate_204 and ip=203.0.113.55 for trace
    let socks_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socks_port = socks_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = socks_listener.accept().await {
            tokio::spawn(async move {
                let mut g = [0u8; 3];
                if sock.read_exact(&mut g).await.is_err() { return; }
                let _ = sock.write_all(&[0x05, 0x00]).await;
                let mut hdr = [0u8; 4];
                if sock.read_exact(&mut hdr).await.is_err() { return; }
                let mut len_b = [0u8; 1];
                if hdr[3] == 0x03 && sock.read_exact(&mut len_b).await.is_ok() {
                    let mut rest = vec![0u8; len_b[0] as usize + 2];
                    let _ = sock.read_exact(&mut rest).await;
                }
                let _ = sock.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 80]).await;
                let mut req_buf = [0u8; 1024];
                let n = sock.read(&mut req_buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&req_buf[..n]);
                if req.contains("cdn-cgi/trace") {
                    let body = "ip=203.0.113.55\nloc=DE\n";
                    let resp = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}", body.len(), body);
                    let _ = sock.write_all(resp.as_bytes()).await;
                } else {
                    let _ = sock.write_all(b"HTTP/1.1 204 No Content\r\n\r\n").await;
                }
            });
        }
    });

    // 2. Mock HTTP Proxy server returning 204 for generate_204 and ip=203.0.113.77 for trace
    let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_port = http_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = http_listener.accept().await {
            tokio::spawn(async move {
                let mut req_buf = [0u8; 2048];
                let n = sock.read(&mut req_buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&req_buf[..n]);
                if req.contains("cdn-cgi/trace") {
                    let body = "ip=203.0.113.77\nloc=NL\n";
                    let resp = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}", body.len(), body);
                    let _ = sock.write_all(resp.as_bytes()).await;
                } else {
                    let _ = sock.write_all(b"HTTP/1.1 204 No Content\r\n\r\n").await;
                }
            });
        }
    });

    let p_socks = probe_psiphon_endpoint("127.0.0.1", socks_port, "socks5", 4000).await;
    assert!(p_socks.ok, "SOCKS5 probe failed: {}", p_socks.detail);
    assert_eq!(p_socks.protocol, "socks5");
    assert_eq!(p_socks.exit_ip.as_deref(), Some("203.0.113.55"));
    assert_eq!(p_socks.exit_loc.as_deref(), Some("DE"));

    // Probe HTTP proxy starting with socks5 preference -> must auto-fallback to HTTP!
    let p_http = probe_psiphon_endpoint("127.0.0.1", http_port, "socks5", 4000).await;
    assert!(p_http.ok, "HTTP fallback probe failed: {}", p_http.detail);
    assert_eq!(p_http.protocol, "http");
    assert_eq!(p_http.exit_ip.as_deref(), Some("203.0.113.77"));
    assert_eq!(p_http.exit_loc.as_deref(), Some("NL"));

    // Closed port must fail fast
    let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_port = closed_listener.local_addr().unwrap().port();
    drop(closed_listener);
    let p_closed = probe_psiphon_endpoint("127.0.0.1", closed_port, "socks5", 4000).await;
    assert!(!p_closed.ok);
}

#[tokio::test]
async fn pro_vpn_chain_presets_and_tun_configs_validate_with_mihomo() {
    let key = sample_key();
    let lantern = sample_lantern();
    let custom: Vec<CustomNode> = vec![];
    let mut mixed = MixedSettings::default();
    mixed.psiphon.enabled = true;
    mixed.psiphon.mode = "local_http".into();
    mixed.psiphon.socks_host = "127.0.0.1".into();
    mixed.psiphon.socks_port = 10809;

    // Pre-Chain (MASQUE -> Exit)
    let mut req_pre = VpnConnectRequest::default();
    req_pre.chain_enabled = true;
    req_pre.chain_preset = "pre_chain".into();
    let pre = build_vpn_clash_config(
        Some(&key),
        &lantern,
        &custom,
        &mixed,
        &req_pre,
        "tun",
        "rule",
        17890,
        19090,
    )
    .expect("pre_chain");
    assert!(pre.chain_active);
    assert_eq!(pre.chain_hops.len(), 2);
    assert!(pre.yaml.contains("type: http")); // Psiphon HTTP mode
    assert!(pre.yaml.contains("mtu: 1500"));

    // Post-Chain (Entry -> MASQUE)
    let mut req_post = VpnConnectRequest::default();
    req_post.chain_enabled = true;
    req_post.chain_preset = "post_chain".into();
    let post = build_vpn_clash_config(
        Some(&key),
        &lantern,
        &custom,
        &mixed,
        &req_post,
        "system_proxy",
        "rule",
        17890,
        19090,
    )
    .expect("post_chain");
    assert!(post.chain_active);
    assert_eq!(post.chain_hops.len(), 2);

    // 3-Hop Onion Chain with gVisor TUN + custom MTU
    let mut req_3 = VpnConnectRequest::default();
    req_3.chain_enabled = true;
    req_3.chain_preset = "custom_3hop".into();
    req_3.tun_stack = Some("gvisor".into());
    req_3.tun_mtu = Some(1400);
    req_3.strict_route = Some(false);
    let c3 = build_vpn_clash_config(
        Some(&key),
        &lantern,
        &custom,
        &mixed,
        &req_3,
        "tun",
        "rule",
        17890,
        19090,
    )
    .expect("custom_3hop");
    assert!(c3.chain_active);
    assert_eq!(c3.chain_hops.len(), 3);
    assert!(c3.yaml.contains("stack: gvisor"));
    assert!(c3.yaml.contains("mtu: 1400"));
    assert!(c3.yaml.contains("strict-route: false"));
    assert!(c3.yaml.contains("Chain3 | "));
    assert!(c3.yaml.contains("Relay | "));

    // Duplicate hop in 3-hop must fail with CHAIN_SAME_SERVER
    req_3.chain_front_name = Some(c3.chain_hops[0].clone());
    req_3.chain_mid_name = Some(c3.chain_hops[0].clone());
    req_3.chain_exit_name = Some(c3.chain_hops[2].clone());
    let dup_err = build_vpn_clash_config(
        Some(&key),
        &lantern,
        &custom,
        &mixed,
        &req_3,
        "system_proxy",
        "rule",
        17890,
        19090,
    )
    .err()
    .expect("must reject duplicate hop");
    assert_eq!(dup_err.1.as_deref(), Some("CHAIN_SAME_SERVER"));

    // Verify all 3 generated YAML configs with real mihomo.exe if installed on this machine
    if let Some(mihomo) = detect_single_core("mihomo", None).await {
        verify_yaml_with_mihomo(&mihomo.path, &pre.yaml);
        verify_yaml_with_mihomo(&mihomo.path, &post.yaml);
        verify_yaml_with_mihomo(&mihomo.path, &c3.yaml);
    }
}

#[tokio::test]
async fn v1_2_api_routes_lantern_sources_psiphon_probe_and_vpn_connections() {
    let tmp = std::env::temp_dir().join(format!("aetherglass_v12_api_{}", uuid::Uuid::new_v4()));
    let storage = AppStorage::with_dir(tmp.clone());
    let state = AppState::new_with_storage(storage, None, None);
    let app = build_router(state.clone());

    // 1. GET /api/lantern/sources
    let resp = app
        .clone()
        .oneshot(Request::builder().uri("/api/lantern/sources").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    let v: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v["ok"], true);
    assert_eq!(v["sources"].as_array().unwrap().len(), 3);

    // 2. GET /api/vpn/connections when disconnected -> clean 400 error
    let resp_c = app
        .clone()
        .oneshot(Request::builder().uri("/api/vpn/connections").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp_c.status(), StatusCode::BAD_REQUEST);

    // 3. POST /api/psiphon/probe against live local mock HTTP proxy with auto_enable=true
    let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_port = http_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = http_listener.accept().await {
            tokio::spawn(async move {
                let mut req_buf = [0u8; 2048];
                let n = sock.read(&mut req_buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&req_buf[..n]);
                if req.contains("cdn-cgi/trace") {
                    let body = "ip=198.51.100.99\nloc=AE\n";
                    let resp = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}", body.len(), body);
                    let _ = sock.write_all(resp.as_bytes()).await;
                } else {
                    let _ = sock.write_all(b"HTTP/1.1 204 No Content\r\n\r\n").await;
                }
            });
        }
    });

    let probe_body = json!({ "host": "127.0.0.1", "port": http_port, "protocol": "auto", "auto_enable": true });
    let resp_p = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/psiphon/probe")
                .header("content-type", "application/json")
                .body(Body::from(probe_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_p.status(), StatusCode::OK);
    let pb: Value = serde_json::from_slice(&axum::body::to_bytes(resp_p.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert_eq!(pb["ok"], true);
    assert_eq!(pb["synced"], true);
    assert_eq!(pb["probe"]["protocol"], "http");

    // Verify VPN status now exposes the synced Psiphon HTTP server
    let resp_vs = app
        .clone()
        .oneshot(Request::builder().uri("/api/vpn/status").body(Body::empty()).unwrap())
        .await
        .unwrap();
    let vs: Value = serde_json::from_slice(&axum::body::to_bytes(resp_vs.into_body(), usize::MAX).await.unwrap()).unwrap();
    let servers = vs["status"]["available_servers"].as_array().unwrap();
    assert!(servers.iter().any(|s| s["group"] == "Psiphon" && s["protocol"] == "http"));

    let _ = std::fs::remove_dir_all(PathBuf::from(tmp));
}
