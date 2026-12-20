use axum::body::Body;
use axum::http::{Request, StatusCode};
use masque_lantern_studio::core_check::{prepare_clash_live_test, prepare_singbox_live_test};
use masque_lantern_studio::latency::{build_tls_client_hello, probe_tls_sni_handshake};
use masque_lantern_studio::masque::data::{
    is_verified_white_sni, resolve_nodes, sni_catalog, sni_for_index, AUTO_IRAN_WHITE_SNI,
    AUTO_OFFICIAL_SNI, AUTO_WHITELIST_SNI, CF_CDN_WHITE_HTTPS_PORTS, WHITE_HTTPS_PORTS,
};
use masque_lantern_studio::mixed::generate_mixed_config;
use masque_lantern_studio::models::{
    LanternPayload, MasqueKey, MasqueSettings, MixedSettings,
};
use masque_lantern_studio::server::{build_router, AppState};
use masque_lantern_studio::storage::AppStorage;
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tower::ServiceExt;

fn sample_key() -> MasqueKey {
    MasqueKey {
        id: "k-v10".into(),
        label: "v10-key".into(),
        private_key: "MHcCAQEEIEt21YUsVq0QON4KWFfcMOnIO+wVIWk4JXdwkZKLrpPhoAoGCCqGSM49AwEHoUQDQgAEcPkYWU6FKDDJ3p/Tjan0dgNP8mG5NIXc7QwOlJvJFtI/S1n5zaArzb0WQUOSHmXikGCGKnGACo2OTRWqm29Kzg==".into(),
        endpoint_pub_key: "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEIaU7MToJm9NKp8YfGxR6r+/h4mcG7SxI8tsW8OR1A5tv/zCzVbCRRh2t87/kxnP6lAy0lkr7qYwu+ox+k3dr6w==".into(),
        ipv4: "172.16.0.2".into(),
        ipv6: "2606:4700:110:87be:9d29:e98f:cbb7:bd1c".into(),
        license: Some("5A8bpf20-H9GNI704-4p8wYy52".into()),
        access_token: None,
        created_at: "2026-12-07T00:00:00Z".into(),
        source: "test".into(),
    }
}

#[test]
fn test_v10_sni_catalog_auto_rotation_and_white_ports() {
    let cat = sni_catalog();
    assert!(cat.iter().any(|c| c.tier == "official" && c.domain == "consumer-masque.cloudflareclient.com"));
    assert!(cat.iter().any(|c| c.tier == "iran_white" && c.domain == "varzesh3.com"));
    assert!(cat.iter().any(|c| c.tier == "iran_white" && c.domain == "digikala.com"));
    assert!(cat.iter().any(|c| c.tier == "global_white" && c.domain == "www.nvidia.com"));

    assert!(is_verified_white_sni("digikala.com"));
    assert!(is_verified_white_sni("varzesh3.com"));
    assert!(is_verified_white_sni("www.deepseek.com"));
    assert!(is_verified_white_sni(AUTO_WHITELIST_SNI));
    assert!(!is_verified_white_sni("tgju.org"));
    assert!(!is_verified_white_sni("www.amd.com"));
    assert!(!is_verified_white_sni("evil.workers.dev"));

    let mut rot_all = Vec::new();
    for i in 0..5 {
        rot_all.push(sni_for_index(AUTO_WHITELIST_SNI, i, 5));
    }
    assert!(rot_all.iter().any(|s| s == "varzesh3.com"));
    assert!(rot_all.iter().any(|s| s == "consumer-masque.cloudflareclient.com"));

    let ir0 = sni_for_index(AUTO_IRAN_WHITE_SNI, 0, 3);
    let ir1 = sni_for_index(AUTO_IRAN_WHITE_SNI, 1, 3);
    assert_ne!(ir0, ir1);
    assert!(is_verified_white_sni(&ir0));

    let off0 = sni_for_index(AUTO_OFFICIAL_SNI, 0, 3);
    assert_eq!(off0, "consumer-masque.cloudflareclient.com");

    // White HTTPS ports mode
    assert_eq!(WHITE_HTTPS_PORTS, &["443", "8443", "4443"]);
    assert!(CF_CDN_WHITE_HTTPS_PORTS.contains(&"2083"));
    let mut ms = MasqueSettings::default();
    ms.endpoint = "all3".into();
    ms.port = "white".into();
    ms.count = 6;
    let nodes = resolve_nodes(&ms);
    assert_eq!(nodes.len(), 6);
    assert!(nodes.iter().all(|n| WHITE_HTTPS_PORTS.contains(&n.port.as_str())));
}

#[tokio::test]
async fn test_v10_tls_client_hello_and_mock_sni_probe() {
    let hello = build_tls_client_hello("digikala.com");
    assert_eq!(hello[0], 0x16);
    assert_eq!(hello[5], 0x01);
    assert!(hello.windows(12).any(|w| w == b"digikala.com"));
    assert!(hello.windows(2).any(|w| w == b"h2"));

    // Mock TLS ServerHello server
    let listener_ok = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port_ok = listener_ok.local_addr().unwrap().port();
    tokio::spawn(async move {
        if let Ok((mut sock, _)) = listener_ok.accept().await {
            let mut buf = [0u8; 512];
            let _ = sock.read(&mut buf).await;
            // Valid RFC 8446 TLS 1.3 ServerHello frame
            let mut sh = vec![0x16, 0x03, 0x03, 0x00, 0x36, 0x02, 0x00, 0x00, 0x32, 0x03, 0x03];
            sh.extend_from_slice(&[0x42; 32]);
            sh.extend_from_slice(&[0x04, 0xaa, 0xaa, 0xaa, 0xaa, 0x13, 0x01, 0x00, 0x00, 0x06, 0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]);
            let _ = sock.write_all(&sh).await;
        }
    });
    let res_ok = probe_tls_sni_handshake("127.0.0.1", port_ok, "digikala.com", 2000).await;
    assert_eq!(res_ok["ok"], true);
    assert!(res_ok["status"].as_str().unwrap().contains("ServerHello OK"));

    // Mock TLS Alert server
    let listener_alert = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port_alert = listener_alert.local_addr().unwrap().port();
    tokio::spawn(async move {
        if let Ok((mut sock, _)) = listener_alert.accept().await {
            let mut buf = [0u8; 512];
            let _ = sock.read(&mut buf).await;
            let _ = sock.write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 40]).await;
        }
    });
    let res_alert = probe_tls_sni_handshake("127.0.0.1", port_alert, "www.amd.com", 2000).await;
    assert_eq!(res_alert["ok"], false);
    assert!(res_alert["status"].as_str().unwrap().contains("TLS Alert"));
}

#[test]
fn test_v10_validator_white_sni_and_core_live_test_prep() {
    let key = sample_key();
    for white_sni in ["digikala.com", "varzesh3.com", "shaparak.ir", "www.deepseek.com"] {
        let mut ms = MixedSettings::default();
        ms.include_masque = true;
        ms.include_lantern = false;
        ms.output_format = "clash".into();
        ms.masque.sni = white_sni.into();
        let out = generate_mixed_config(Some(&key), &LanternPayload::default(), &[], &ms);
        assert!(out.validation.valid);
        assert!(
            !out.validation.warnings.iter().any(|w| w.contains("SNI")),
            "White SNI {white_sni} should not trigger SNI warning: {:?}",
            out.validation.warnings
        );

        let prepared = prepare_clash_live_test(&out.text, 19450).unwrap();
        assert!(prepared.contains("mode: rule"));
        assert!(prepared.contains("mixed-port: 19450"));
        assert!(!prepared.contains("geodata-mode"));
        assert!(!prepared.contains("rule-providers"));
        assert!(!prepared.contains("fakeip-filter"));
        assert!(!prepared.contains("nameserver-policy"));
        assert!(prepared.contains("MATCH,"));
    }

    // singbox_std with 0 non-MASQUE nodes uses selector instead of empty urltest
    let mut ms_sb = MixedSettings::default();
    ms_sb.include_masque = true;
    ms_sb.include_lantern = false;
    ms_sb.output_format = "singbox_std".into();
    let out_sb = generate_mixed_config(Some(&key), &LanternPayload::default(), &[], &ms_sb);
    let doc_sb: Value = serde_json::from_str(&out_sb.text).unwrap();
    let auto_ob = doc_sb["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["tag"] == "auto")
        .unwrap();
    assert_eq!(auto_ob["type"], "selector");
    let prep_sb = prepare_singbox_live_test(&out_sb.text, 19451).unwrap();
    let prep_doc: Value = serde_json::from_str(&prep_sb).unwrap();
    assert!(prep_doc["route"].get("rule_set").is_none());
}

#[tokio::test]
async fn test_v10_meta_catalog_and_ui_spatial_assets() {
    let dir = std::env::temp_dir().join(format!("mls_v10_meta_{}", uuid::Uuid::new_v4()));
    let state = AppState::new_with_storage(AppStorage::with_dir(dir.clone()), None, None);
    let app = build_router(state);

    let resp = app
        .oneshot(Request::builder().uri("/api/meta").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    let j: Value = serde_json::from_slice(&body).unwrap();
    assert!(j["sni_catalog"].as_array().unwrap().len() >= 30);
    assert_eq!(j["white_https_ports"].as_array().unwrap().len(), 3);
    assert!(j["cf_cdn_https_ports"].as_array().unwrap().len() >= 6);

    let html = include_str!("../src/ui/index.html");
    let css = include_str!("../src/ui/styles.css");
    let js = include_str!("../src/ui/app.js");

    assert!(html.contains("Echelon"));
    assert!(html.contains("spatial3dCanvas"));
    assert!(html.contains("scanSniPortsBtn"));
    assert!(css.contains(".spatial-3d-canvas"));
    assert!(css.contains("--card-rx"));
    assert!(js.contains("/api/masque/scan-sni-ports"));
    assert!(js.contains("/api/route/simulate"));
    assert!(!js.contains("/api/mixed/simulate"), "Legacy /api/mixed/simulate bug must stay removed");

    let _ = std::fs::remove_dir_all(dir);
}
