use axum::body::{to_bytes, Body};
use axum::http::{header, Method, Request, StatusCode};
use masque_lantern_studio::{
    latency::{
        build_probe_http_client, connect_tcp_probe, is_direct_probe_bypass, is_iran_dns_sinkhole,
        probe_tls_sni_handshake, set_direct_probe_bypass, set_harsh_network_mode,
    },
    server::{build_router, AppState},
    storage::AppStorage,
    win_native::detect_physical_egress,
};
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tower::ServiceExt;

async fn body_json(resp: axum::response::Response) -> Value {
    let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    serde_json::from_slice(&bytes).unwrap_or_else(|_| json!({}))
}

#[test]
fn test_v1_5_dns_sinkhole_and_physical_egress() {
    assert!(is_iran_dns_sinkhole("10.10.34.34".parse::<IpAddr>().unwrap()));
    assert!(is_iran_dns_sinkhole("10.10.34.35".parse::<IpAddr>().unwrap()));
    assert!(is_iran_dns_sinkhole("10.10.34.36".parse::<IpAddr>().unwrap()));
    assert!(is_iran_dns_sinkhole("127.0.0.1".parse::<IpAddr>().unwrap()));
    assert!(is_iran_dns_sinkhole("0.0.0.0".parse::<IpAddr>().unwrap()));
    assert!(is_iran_dns_sinkhole("192.168.1.1".parse::<IpAddr>().unwrap()));
    assert!(!is_iran_dns_sinkhole("1.1.1.1".parse::<IpAddr>().unwrap()));
    assert!(!is_iran_dns_sinkhole("162.159.198.2".parse::<IpAddr>().unwrap()));

    let egress = detect_physical_egress();
    // Should never pick a known virtual TUN adapter name
    let lower = egress.adapter_name.to_ascii_lowercase();
    assert!(!lower.contains("wintun") && !lower.contains("mihomo"));
    let _c = build_probe_http_client(2500, true);
}

#[tokio::test]
async fn test_v1_5_direct_tcp_probe_and_tls_fallback() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        if let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = [0u8; 512];
            let _ = sock.read(&mut buf).await;
            // TLS ServerHello minimal record: 0x16 0x03 0x03 len(2) 0x02
            let _ = sock.write_all(&[0x16, 0x03, 0x03, 0x00, 0x02, 0x02, 0x00]).await;
        }
    });

    let target = format!("127.0.0.1:{port}");
    let stream = connect_tcp_probe(&target, 2000, true)
        .await
        .expect("direct tcp probe to loopback mock");
    drop(stream);

    // Also verify TLS SNI probe works against mock ServerHello
    let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port2 = listener2.local_addr().unwrap().port();
    tokio::spawn(async move {
        if let Ok((mut sock, _)) = listener2.accept().await {
            let mut buf = [0u8; 512];
            let _ = sock.read(&mut buf).await;
            // Valid RFC 8446 TLS 1.3 ServerHello frame
            let mut sh = vec![0x16, 0x03, 0x03, 0x00, 0x36, 0x02, 0x00, 0x00, 0x32, 0x03, 0x03];
            sh.extend_from_slice(&[0x42; 32]);
            sh.extend_from_slice(&[0x04, 0xaa, 0xaa, 0xaa, 0xaa, 0x13, 0x01, 0x00, 0x00, 0x06, 0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]);
            let _ = sock.write_all(&sh).await;
        }
    });
    let tls_res = probe_tls_sni_handshake("127.0.0.1", port2, "chatgpt.com", 2000).await;
    assert_eq!(tls_res["ok"], true);
}

#[tokio::test]
async fn test_v1_5_api_egress_info_and_probe_mode_persistence() {
    let dir = std::env::temp_dir().join(format!("ag_v15_probe_{}", uuid::Uuid::new_v4()));
    let state = AppState::new_with_storage(AppStorage::with_dir(dir.clone()), None, None);
    let app = build_router(state);

    let r_info = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/network/egress-info")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_info.status(), StatusCode::OK);
    let j_info = body_json(r_info).await;
    assert_eq!(j_info["ok"], true);
    assert!(j_info.get("direct_probe_bypass").is_some());
    assert!(j_info.get("harsh_network_mode").is_some());

    let r_set = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/network/probe-mode")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "direct_probe_bypass": false, "harsh_mode": false, "harsh_network_mode": false }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_set.status(), StatusCode::OK);
    let j_set = body_json(r_set).await;
    assert_eq!(j_set["direct_probe_bypass"], false);
    assert_eq!(j_set["harsh_network_mode"], false);
    assert!(!is_direct_probe_bypass());

    // Restore defaults
    set_direct_probe_bypass(true);
    set_harsh_network_mode(true);
    let _ = std::fs::remove_dir_all(dir);
}

fn parse_i18n_keys(block: &str) -> (Vec<String>, HashMap<String, usize>) {
    let mut keys = Vec::new();
    let mut counts = HashMap::new();
    for line in block.lines() {
        let trimmed = line.trim();
        if let Some((k, _)) = trimmed.split_once(':') {
            let key = k.trim();
            if !key.is_empty() && key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                keys.push(key.to_string());
                *counts.entry(key.to_string()).or_insert(0) += 1;
            }
        }
    }
    (keys, counts)
}

#[test]
fn test_v1_5_ui_overhaul_and_human_copywriting_audit() {
    let html = include_str!("../src/ui/index.html");
    let css = include_str!("../src/ui/styles.css");
    let js = include_str!("../src/ui/app.js");

    assert!(html.contains("<title>Echelon v3.2.0</title>"));
    assert!(html.contains("id=\"vpnDirectProbeChk\""));
    assert!(html.contains("id=\"vpnHarshModeChk\""));
    assert!(html.contains("id=\"vpnEgressBadge\""));
    assert!(html.contains("id=\"latDirectProbeChk\""));
    assert!(html.contains("id=\"latHarshModeChk\""));
    assert!(html.contains("id=\"latEgressBadge\""));
    assert!(html.contains("id=\"sDirectProbe\""));
    assert!(html.contains("id=\"sHarshMode\""));
    assert!(css.contains(".probe-mode-strip"));
    assert!(js.contains("/api/network/egress-info"));
    assert!(js.contains("/api/network/probe-mode"));

    // Banned AI-cliché phrases must not appear anywhere in UI
    for banned in ["استودیو ضدتحریم", "فوق‌حرفه‌ای", "زنجیره دودانه", "خزانه کلیدهای"] {
        assert!(!html.contains(banned), "Banned cliché in HTML: {banned}");
        assert!(!js.contains(banned), "Banned cliché in JS: {banned}");
    }

    // Verify zero duplicate keys and 100% FA/EN parity
    let start_fa = js.find("const I18N = {").expect("I18N start");
    let start_en = js[start_fa..].find("en: {").expect("en start") + start_fa;
    let end_i18n = js[start_en..].find("const OS_CLIENTS").expect("OS_CLIENTS") + start_en;
    let fa_body_start = js[start_fa..start_en].find("fa: {").expect("fa start") + start_fa + 5;
    let en_body_start = start_en + 5;
    let fa_block = &js[fa_body_start..start_en];
    let en_block = &js[en_body_start..end_i18n];

    let (fa_keys, fa_counts) = parse_i18n_keys(fa_block);
    let (en_keys, en_counts) = parse_i18n_keys(en_block);

    for (k, c) in &fa_counts {
        assert_eq!(*c, 1, "Duplicate FA I18N key: {k}");
    }
    for (k, c) in &en_counts {
        assert_eq!(*c, 1, "Duplicate EN I18N key: {k}");
    }
    let fa_set: BTreeSet<String> = fa_keys.into_iter().collect();
    let en_set: BTreeSet<String> = en_keys.into_iter().collect();
    assert_eq!(fa_set, en_set, "FA/EN I18N keys must have 100% parity");
}
