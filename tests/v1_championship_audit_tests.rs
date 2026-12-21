use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use masque_lantern_studio::latency::{
    clean_ip_grade, compute_clean_ip_score, scan_clean_cloudflare_ips,
};
use masque_lantern_studio::masque::data::generate_deep_clean_ip_candidates;
use masque_lantern_studio::models::{LatencyTarget, LanternPayload, MasqueKey, MixedSettings};
use masque_lantern_studio::server::{build_router, AppState};
use masque_lantern_studio::storage::AppStorage;
use masque_lantern_studio::vpn::{
    build_vpn_clash_config, VpnConnectRequest, AUTO_BEST_GROUP, AUTO_FALLBACK_GROUP,
};
use masque_lantern_studio::win_native::{
    clear_proxy_guard, save_proxy_guard, SystemProxySnapshot,
};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tower::ServiceExt;

fn sample_key() -> MasqueKey {
    MasqueKey {
        id: "k-champ".into(),
        label: "champ-key".into(),
        private_key: "MHcCAQEEIEt21YUsVq0QON4KWFfcMOnIO+wVIWk4JXdwkZKLrpPhoAoGCCqGSM49AwEHoUQDQgAEcPkYWU6FKDDJ3p/Tjan0dgNP8mG5NIXc7QwOlJvJFtI/S1n5zaArzb0WQUOSHmXikGCGKnGACo2OTRWqm29Kzg==".into(),
        endpoint_pub_key: "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEIaU7MToJm9NKp8YfGxR6r+/h4mcG7SxI8tsW8OR1A5tv/zCzVbCRRh2t87/kxnP6lAy0lkr7qYwu+ox+k3dr6w==".into(),
        ipv4: "172.16.0.2".into(),
        ipv6: "2606:4700:110:87be:9d29:e98f:cbb7:bd1c".into(),
        license: Some("5A8bpf20-H9GNI704-4p8wYy52".into()),
        access_token: None,
        created_at: "2026-12-08T00:00:00Z".into(),
        source: "test".into(),
    }
}

#[test]
fn test_champ_vpn_security_secret_doh_sniffer_and_auto_groups() {
    let key = sample_key();
    let mut ms = MixedSettings::default();
    ms.ad_block = true;
    let req = VpnConnectRequest {
        server_name: None,
        mode: "tun".into(),
        routing_mode: "rule".into(),
        chain_enabled: false,
        chain_front_name: None,
        chain_exit_name: None,
        mixed_port: 17899,
        allow_lan: false,
        auto_failover: true,
        exit_pin_country: None,
        ..Default::default()
    };
    let built = build_vpn_clash_config(
        Some(&key),
        &LanternPayload::default(),
        &[],
        &ms,
        &req,
        "tun",
        "rule",
        17899,
        19099,
    )
    .unwrap();

    assert_eq!(built.controller_secret.len(), 64);
    assert!(built.yaml.contains(&format!("secret: \"{}\"", built.controller_secret)));
    assert!(built.yaml.contains("https://1.1.1.1/dns-query"));
    assert!(built.yaml.contains("tls://1.1.1.1:853"));
    assert!(built.yaml.contains("sniffer:\n  enable: true"));
    assert!(built.yaml.contains("strict-route: true"));
    assert!(built.yaml.contains(AUTO_BEST_GROUP));
    assert!(built.yaml.contains(AUTO_FALLBACK_GROUP));
    assert!(built.yaml.contains("type: url-test"));
    assert!(built.yaml.contains("type: fallback"));
    assert_eq!(built.selected_server, AUTO_BEST_GROUP);
}

#[test]
fn test_champ_proxy_guard_file_roundtrip() {
    let dir = std::env::temp_dir().join(format!("ag_guard_{}", uuid::Uuid::new_v4()));
    let snap = SystemProxySnapshot {
        proxy_enable: 0,
        proxy_server: String::new(),
        proxy_override: "<local>".into(),
    };
    save_proxy_guard(&dir, &snap, 0).unwrap();
    let guard_path = dir.join("vpn_runtime").join("proxy_guard.json");
    assert!(guard_path.is_file());
    clear_proxy_guard(&dir);
    assert!(!guard_path.exists());
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn test_champ_anti_csrf_origin_and_security_headers() {
    let dir = std::env::temp_dir().join(format!("ag_csrf_{}", uuid::Uuid::new_v4()));
    let state = AppState::new_with_storage(AppStorage::with_dir(dir.clone()), None, None);
    let app = build_router(state);

    // 1. Cross-site Sec-Fetch-Site blocked on mutating POST
    let r_sfs = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/vpn/disconnect")
                .header("Sec-Fetch-Site", "cross-site")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_sfs.status(), StatusCode::FORBIDDEN);

    // 2. Cross-port Origin blocked on mutating POST
    let r_orig = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/vpn/disconnect")
                .header(header::ORIGIN, "http://localhost:3000")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_orig.status(), StatusCode::FORBIDDEN);

    // 3. Hardened response headers present on /health
    let r_ok = app
        .clone()
        .oneshot(Request::builder().uri("/health").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(r_ok.status(), StatusCode::OK);
    assert_eq!(
        r_ok.headers().get("Cross-Origin-Resource-Policy").unwrap(),
        "same-origin"
    );
    assert!(r_ok.headers().get("Permissions-Policy").is_some());
    let body = axum::body::to_bytes(r_ok.into_body(), usize::MAX).await.unwrap();
    let j: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(j["app"], "Echelon");
    assert_eq!(j["version"], env!("CARGO_PKG_VERSION"));

    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn test_champ_deep_clean_ip_candidates_and_two_stage_scanner() {
    let cands = generate_deep_clean_ip_candidates(128, true, "h2", true);
    assert_eq!(cands.len(), 128);
    assert!(cands.iter().any(|c| c.host.starts_with("162.159.")));
    assert!(cands.iter().any(|c| c.host.starts_with("188.114.")));
    assert!(cands.iter().any(|c| c.host.contains(':')));

    // Mock clean TLS ServerHello server
    let listener_ok = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port_ok = listener_ok.local_addr().unwrap().port();
    tokio::spawn(async move {
        for _ in 0..6 {
            if let Ok((mut sock, _)) = listener_ok.accept().await {
                let mut buf = [0u8; 512];
                let _ = sock.read(&mut buf).await;
                // Valid RFC 8446 TLS 1.3 ServerHello frame
                let mut sh = vec![0x16, 0x03, 0x03, 0x00, 0x36, 0x02, 0x00, 0x00, 0x32, 0x03, 0x03];
                sh.extend_from_slice(&[0x42; 32]);
                sh.extend_from_slice(&[0x04, 0xaa, 0xaa, 0xaa, 0xaa, 0x13, 0x01, 0x00, 0x00, 0x06, 0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]);
                let _ = sock.write_all(&sh).await;
            }
        }
    });

    // Mock DPI TLS Alert server
    let listener_bad = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port_bad = listener_bad.local_addr().unwrap().port();
    tokio::spawn(async move {
        for _ in 0..4 {
            if let Ok((mut sock, _)) = listener_bad.accept().await {
                let mut buf = [0u8; 512];
                let _ = sock.read(&mut buf).await;
                let _ = sock.write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 40]).await;
            }
        }
    });

    let targets = vec![
        LatencyTarget {
            id: "clean-1".into(),
            name: "Clean Mock".into(),
            host: "127.0.0.1".into(),
            port: port_ok,
            source: "masque-scan".into(),
            protocol: "masque-h2".into(),
            transport: "tcp".into(),
        },
        LatencyTarget {
            id: "dpi-1".into(),
            name: "DPI Alert Mock".into(),
            host: "127.0.0.1".into(),
            port: port_bad,
            source: "masque-scan".into(),
            protocol: "masque-h2".into(),
            transport: "tcp".into(),
        },
    ];

    let report = scan_clean_cloudflare_ips(targets, "h2", "consumer-masque.cloudflareclient.com").await;
    assert_eq!(report["ok"], true);
    assert_eq!(report["scanned_total"], 2);
    assert_eq!(report["stage1_passed"], 1);
    assert_eq!(report["clean_found"], 1);
    assert_eq!(report["best_port"], port_ok);
    assert!(report["best_score"].as_u64().unwrap() >= 80);

    assert_eq!(clean_ip_grade(compute_clean_ip_score(50, 4, 0)), "S");
    assert_eq!(clean_ip_grade(compute_clean_ip_score(800, 200, 50)), "F");
}

#[test]
fn test_champ_ui_aetherglass_menus_and_optics() {
    let html = include_str!("../src/ui/index.html");
    let css = include_str!("../src/ui/styles.css");
    let js = include_str!("../src/ui/app.js");

    assert!(html.contains("<title>Echelon v3.2.1</title>"));
    assert!(html.contains("id=\"mixedSubNav\""));
    assert!(html.contains("id=\"latencySubNav\""));
    assert!(html.contains("id=\"vpnTrafficCanvas\""));
    assert!(html.contains("id=\"vpnPingAllBtn\""));
    assert!(html.contains("id=\"scanCountSelect\""));
    assert!(html.contains("id=\"lg-lens-refract\""));
    assert!(html.contains("id=\"lg-pill-refract\""));
    assert!(css.contains(".sub-nav"));
    assert!(css.contains(".vpn-traffic-canvas"));
    assert!(js.contains("initSubNav"));
    assert!(js.contains("drawTrafficSparkline"));
    assert!(js.contains("/api/vpn/ping-all"));
}
