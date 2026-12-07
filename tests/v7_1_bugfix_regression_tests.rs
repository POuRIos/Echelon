use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use base64::{engine::general_purpose, Engine as _};
use masque_lantern_studio::lantern::{parse_clash_yaml_proxies, parse_custom_link};
use masque_lantern_studio::latency::{
    evaluate_ip_leak_verdict, probe_hop_via_socks, run_connectivity_suite, socks5_fetch_trace,
    socks5_http_get,
};
use masque_lantern_studio::masque::generator::generate_masque_config;
use masque_lantern_studio::mixed::exit_pin::simulate_route;
use masque_lantern_studio::models::{
    CustomRule, HopIpCheck, LanternPayload, MasqueKey, MasqueSettings, MixedSettings,
    PinnedEndpoint,
};
use masque_lantern_studio::security::redact_secrets;
use masque_lantern_studio::server::{build_router, AppState};
use masque_lantern_studio::storage::AppStorage;
use serde_json::{json, Value};
use std::time::Instant;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tower::ServiceExt;

fn sample_key() -> MasqueKey {
    MasqueKey {
        id: "k-v71".into(),
        label: "v7.0.1-Key".into(),
        private_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
        endpoint_pub_key: "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=".into(),
        ipv4: "172.16.0.2".into(),
        ipv6: "2606:4700:110:8::2".into(),
        license: None,
        access_token: None,
        created_at: "2026-12-03T00:00:00Z".into(),
        source: "test".into(),
    }
}

#[test]
fn test_v7_1_redact_multiple_bearer_tokens_and_extra_schemes() {
    let raw = r#"
        Authorization: Bearer first_secret_tok123
        X-Backup: bearer second_secret_tok456
        uri1=hysteria://my_auth_pass@198.51.100.2:443#hy1
        uri2=socks://user:pass99@203.0.113.5:1080#s5
        {"secretKey": "top_secret_val", "private-key": "priv_abc_123"}
    "#;
    let red = redact_secrets(raw);
    assert!(!red.contains("first_secret_tok123"));
    assert!(!red.contains("second_secret_tok456"));
    assert!(!red.contains("my_auth_pass"));
    assert!(!red.contains("pass99"));
    assert!(!red.contains("top_secret_val"));
    assert!(!red.contains("priv_abc_123"));
    assert_eq!(red.matches("Bearer [REDACTED]").count() + red.matches("bearer [REDACTED]").count(), 2);
}

#[test]
fn test_v7_1_clash_yaml_import_preserves_reality_ws_grpc_hy2_socks5_wg_and_rejects_bad_ports() {
    let yaml = r#"
proxies:
  - name: vless-reality
    type: vless
    server: 203.0.113.10
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    tls: true
    servername: www.cloudflare.com
    client-fingerprint: firefox
    skip-cert-verify: true
    alpn: [h2, http/1.1]
    network: ws
    ws-opts:
      path: /ws
      headers:
        Host: ws.example.com
    reality-opts:
      public-key: PUBKEY123
      short-id: abcd
  - name: hy2-full
    type: hysteria2
    server: 198.51.100.9
    port: 443
    password: secret
    obfs: salamander
    obfs-password: obfspw
    ports: 20000-30000
    hop-interval: 20
    up: 50 Mbps
    down: 100 Mbps
    alpn: [h3]
  - name: socks-auth
    type: socks5
    server: 127.0.0.1
    port: 1080
    username: alice
    password: bob
  - name: wg-v6
    type: wireguard
    server: 162.159.192.1
    port: 2408
    private-key: priv
    public-key: pub
    ip: 172.16.0.2/32
    ipv6: 2606:4700:110::2
    reserved: [1, 2, 3]
  - name: bad-port-overflow
    type: socks5
    server: 127.0.0.1
    port: 70000
  - name: bad-port-zero
    type: socks5
    server: 127.0.0.1
    port: 0
"#;
    let nodes = parse_clash_yaml_proxies(yaml).unwrap();
    assert_eq!(nodes.len(), 4);

    let vless_ob = nodes[0].parsed_outbound.as_ref().unwrap();
    assert_eq!(vless_ob["tls"]["reality"]["public_key"], "PUBKEY123");
    assert_eq!(vless_ob["tls"]["reality"]["short_id"], "abcd");
    assert_eq!(vless_ob["tls"]["utls"]["fingerprint"], "firefox");
    assert_eq!(vless_ob["tls"]["insecure"], true);
    assert_eq!(vless_ob["transport"]["type"], "ws");
    assert_eq!(vless_ob["transport"]["path"], "/ws");

    let hy2_ob = nodes[1].parsed_outbound.as_ref().unwrap();
    assert_eq!(hy2_ob["obfs"]["type"], "salamander");
    assert_eq!(hy2_ob["obfs"]["password"], "obfspw");
    assert_eq!(hy2_ob["up_mbps"], 50);
    assert_eq!(hy2_ob["down_mbps"], 100);
    assert_eq!(hy2_ob["server_ports"][0], "20000:30000");

    let s5_ob = nodes[2].parsed_outbound.as_ref().unwrap();
    assert_eq!(s5_ob["username"], "alice");
    assert_eq!(s5_ob["password"], "bob");

    let wg_ob = nodes[3].parsed_outbound.as_ref().unwrap();
    assert_eq!(wg_ob["local_address"][0], "172.16.0.2/32");
    assert_eq!(wg_ob["local_address"][1], "2606:4700:110::2/128");
    assert_eq!(wg_ob["reserved"], json!([1, 2, 3]));
}

#[test]
fn test_v7_1_custom_link_legacy_ss_encoded_trojan_and_zero_port_rejection() {
    let legacy_b64 = general_purpose::STANDARD.encode("aes-256-gcm:my_pass@203.0.113.55:8388");
    let ss_node = parse_custom_link(&format!("ss://{legacy_b64}#LegacySS")).unwrap();
    assert_eq!(ss_node.host, "203.0.113.55");
    assert_eq!(ss_node.port, 8388);
    let ss_ob = ss_node.parsed_outbound.unwrap();
    assert_eq!(ss_ob["method"], "aes-256-gcm");
    assert_eq!(ss_ob["password"], "my_pass");

    let trojan = parse_custom_link("trojan://p%40ss%3Aword@example.com:443?sni=example.com#Trj").unwrap();
    assert_eq!(trojan.parsed_outbound.unwrap()["password"], "p@ss:word");

    assert!(parse_custom_link("vless://uuid@example.com:0#ZeroPort").is_err());
    assert!(parse_custom_link("trojan://pass@:443#EmptyHost").is_err());
    let zero_vmess = general_purpose::STANDARD.encode(r#"{"add":"example.com","port":0,"id":"111"}"#);
    assert!(parse_custom_link(&format!("vmess://{zero_vmess}")).is_err());
}

#[test]
fn test_v7_1_masque_standalone_deduplicates_names_across_formats() {
    let key = sample_key();
    let mut ms = MasqueSettings::default();
    ms.pinned_endpoints = vec![
        PinnedEndpoint {
            server: "162.159.192.1".into(),
            port: "443".into(),
            prefix: "SameNode".into(),
            latency_ms: Some(25),
        },
        PinnedEndpoint {
            server: "162.159.192.1".into(),
            port: "443".into(),
            prefix: "SameNode".into(),
            latency_ms: Some(30),
        },
    ];

    for client in ["clash", "hiddify", "pc"] {
        ms.client = client.into();
        let out = generate_masque_config(&key, &ms);
        assert!(out.validation.valid, "client {client} invalid: {:?}", out.validation.errors);
        assert!(out.text.contains("#2"), "client {client} missing deduplicated #2 suffix");
    }
}

async fn spawn_custom_socks5_http(
    mode: &'static str,
) -> (u16, tokio::task::JoinHandle<()>) {
    let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_port = http_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = http_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                match mode {
                    "keepalive_200_and_204_no_reason" => {
                        if req.contains("/generate_204") {
                            let _ = s.write_all(b"HTTP/1.1 204\r\nConnection: keep-alive\r\n\r\n").await;
                        } else {
                            let body = "ok_body_12";
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{}",
                                body.len(),
                                body
                            );
                            let _ = s.write_all(resp.as_bytes()).await;
                        }
                        // Deliberately keep socket open to verify Content-Length/204 early exit
                        tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                    }
                    "trace_301_then_ipapi" => {
                        if req.contains("Host: ip-api.com") {
                            let body = if req.contains("/json/") {
                                r#"{"status":"success","countryCode":"NL","query":"203.0.113.77"}"#.to_string()
                            } else {
                                "203.0.113.77\nNL\n".to_string()
                            };
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                body.len(),
                                body
                            );
                            let _ = s.write_all(resp.as_bytes()).await;
                        } else if req.contains("/cdn-cgi/trace") {
                            let _ = s
                                .write_all(b"HTTP/1.1 301 Moved Permanently\r\nLocation: https://1.1.1.1/\r\nContent-Length: 0\r\n\r\n")
                                .await;
                        } else {
                            let _ = s
                                .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                                .await;
                        }
                    }
                    _ => {}
                }
            });
        }
    });

    let socks_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socks_port = socks_listener.local_addr().unwrap().port();
    let h = tokio::spawn(async move {
        loop {
            let Ok((mut c, _)) = socks_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut greet = [0u8; 3];
                if c.read_exact(&mut greet).await.is_err() {
                    return;
                }
                let _ = c.write_all(&[0x05, 0x00]).await;
                let mut hdr = [0u8; 4];
                if c.read_exact(&mut hdr).await.is_err() {
                    return;
                }
                match hdr[3] {
                    0x01 => {
                        let mut skip = [0u8; 6];
                        let _ = c.read_exact(&mut skip).await;
                    }
                    0x03 => {
                        let mut len = [0u8; 1];
                        let _ = c.read_exact(&mut len).await;
                        let mut skip = vec![0u8; len[0] as usize + 2];
                        let _ = c.read_exact(&mut skip).await;
                    }
                    0x04 => {
                        let mut skip = [0u8; 18];
                        let _ = c.read_exact(&mut skip).await;
                    }
                    _ => return,
                }
                let _ = c.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]).await;
                if let Ok(mut up) = tokio::net::TcpStream::connect(("127.0.0.1", http_port)).await {
                    let _ = tokio::io::copy_bidirectional(&mut c, &mut up).await;
                }
            });
        }
    });
    (socks_port, h)
}

#[tokio::test]
async fn test_v7_1_socks5_http_get_keepalive_content_length_rfc9112_204_and_crlf_rejection() {
    let (socks_port, _h) = spawn_custom_socks5_http("keepalive_200_and_204_no_reason").await;

    // CRLF injection must fail immediately
    assert!(socks5_http_get("127.0.0.1", socks_port, "bad\r\nhost", 80, "/", 1000).await.is_err());
    assert!(socks5_http_get("127.0.0.1", socks_port, "example.com", 80, "/\r\nInject: 1", 1000).await.is_err());

    // Keep-alive 200 with Content-Length must return promptly (< 1000ms, not 2500ms timeout)
    let t0 = Instant::now();
    let (code, body, _) = socks5_http_get("127.0.0.1", socks_port, "example.com", 8080, "/data", 2500)
        .await
        .unwrap();
    assert_eq!(code, 200);
    assert_eq!(body, "ok_body_12");
    assert!(t0.elapsed().as_millis() < 1000);

    // RFC 9112 "HTTP/1.1 204\r\n" (empty reason phrase) must return promptly
    let t1 = Instant::now();
    let (c204, _, _) = socks5_http_get("127.0.0.1", socks_port, "connectivitycheck.gstatic.com", 80, "/generate_204", 2500)
        .await
        .unwrap();
    assert_eq!(c204, 204);
    assert!(t1.elapsed().as_millis() < 1000);
}

#[tokio::test]
async fn test_v7_1_socks5_fetch_trace_fallback_on_301_redirect() {
    let (socks_port, _h) = spawn_custom_socks5_http("trace_301_then_ipapi").await;
    let kv = socks5_fetch_trace("127.0.0.1", socks_port, 2500).await.unwrap();
    assert_eq!(kv.get("ip").map(String::as_str), Some("203.0.113.77"));
    assert_eq!(kv.get("loc").map(String::as_str), Some("NL"));

    // probe_hop_via_socks should detect IPv6 leak regardless of hex case
    let hop = probe_hop_via_socks("Hop", "127.0.0.1", socks_port, Some("203.0.113.77"), None).await;
    assert!(hop.leaks_direct_ip);
}

#[tokio::test]
async fn test_v7_1_connectivity_suite_socks5_honesty_and_ipv6_leak_detection() {
    let (socks_port, _h) = spawn_custom_socks5_http("trace_301_then_ipapi").await;
    let suite = run_connectivity_suite(Some("https://example.com/generate_204"), Some(("127.0.0.1", socks_port))).await;
    // Custom https:// URL cannot be falsely marked ok=true when skipped
    let custom = suite.iter().find(|r| r.url == "https://example.com/generate_204").unwrap();
    assert!(!custom.ok);
    // All 7 default probes (including Google Static HTTP fallback) should actually execute
    assert_eq!(suite.len(), 8);
    assert!(suite.iter().filter(|r| r.url != "https://example.com/generate_204").all(|r| r.status_code.is_some()));

    // Route simulator preserves bare IPv6 target
    let mut ms = MixedSettings::default();
    ms.custom_rules.push(CustomRule {
        id: "r1".into(),
        enabled: true,
        match_type: "ip_cidr".into(),
        value: "2001:4860:4860::8888/128".into(),
        action: "direct".into(),
    });
    let sim = simulate_route("2001:4860:4860::8888", &ms, &LanternPayload::default(), false);
    assert_eq!(sim.target, "2001:4860:4860::8888");
    assert_eq!(sim.action, "direct");

    // evaluate_ip_leak_verdict does not claim ok=true when direct baseline failed
    let unreachable_direct = HopIpCheck {
        label: "Direct".into(),
        via: "direct".into(),
        reachable: false,
        ip: None,
        loc: None,
        colo: None,
        warp: None,
        generate_204_ok: false,
        generate_204_ms: None,
        generate_204_status: None,
        google_clean: false,
        leaks_direct_ip: false,
        same_as_hop1: false,
        detail: "Timeout".into(),
        ..Default::default()
    };
    let rep = evaluate_ip_leak_verdict(unreachable_direct, None, None, &ms);
    assert!(!rep.ok);
    assert_eq!(rep.verdict, "DIRECT_UNREACHABLE");
}

#[tokio::test]
async fn test_v7_1_server_sub_masque_xray_b64_vault_404_and_settings_validation() {
    let dir = std::env::temp_dir().join(format!("mls_v71_{}", uuid::Uuid::new_v4()));
    let state = AppState::new_with_storage(AppStorage::with_dir(dir.clone()), None, None);
    state.add_or_activate_key(sample_key());
    let app = build_router(state);

    // /sub?mode=masque&format=xray must return Xray JSON (outbounds), not links
    let r_xray = app
        .clone()
        .oneshot(Request::builder().uri("/sub?mode=masque&format=xray").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(r_xray.status(), StatusCode::OK);
    let j_xray: Value = serde_json::from_slice(&axum::body::to_bytes(r_xray.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert!(j_xray.get("outbounds").is_some());

    // /sub?mode=masque&format=links_b64 must return valid Base64
    let r_b64 = app
        .clone()
        .oneshot(Request::builder().uri("/sub?mode=masque&format=links_b64").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(r_b64.status(), StatusCode::OK);
    let b64_str = String::from_utf8(axum::body::to_bytes(r_b64.into_body(), usize::MAX).await.unwrap().to_vec()).unwrap();
    let dec = general_purpose::STANDARD.decode(b64_str.trim()).unwrap();
    assert!(String::from_utf8_lossy(&dec).contains("masque://"));

    // POST /api/vault/select with unknown ID -> 404
    let r_404 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/vault/select")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"id":"does-not-exist"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_404.status(), StatusCode::NOT_FOUND);

    // POST /api/settings with port 0 -> 400
    let r_bad_port = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/settings")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"port":0}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_bad_port.status(), StatusCode::BAD_REQUEST);

    // POST /api/settings with whitespace sub_token normalizes to null
    let r_tok = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/settings")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"port":8787,"sub_token":"   ","appearance":"static","theme":"amoled"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_tok.status(), StatusCode::OK);
    let j_tok: Value = serde_json::from_slice(&axum::body::to_bytes(r_tok.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert!(j_tok["settings"]["sub_token"].is_null());
    assert_eq!(j_tok["settings"]["appearance"], "static");
    assert_eq!(j_tok["settings"]["theme"], "amoled");

    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn test_v7_1_ui_assets_regression_checks() {
    let app_js = include_str!("../src/ui/app.js");
    let styles_css = include_str!("../src/ui/styles.css");

    assert!(app_js.contains("if (showPopup === true)"));
    assert!(app_js.contains("() => generateMixed(false)"));
    assert!(app_js.contains("\"psiphonEnabled\", \"psiphonUseExit\""));
    assert!(app_js.contains("stripAtHandle(e.name || e.tag)"));
    assert!(app_js.contains("\"grade\", \"latency_ms\", \"real_delay_ms\""));
    assert!(app_js.contains("/sub?mode=lantern&format=singbox\" + subTokenParam()"));
    assert!(app_js.contains("onViewportShift"));
    assert!(app_js.contains("clearDock()"));
    assert!(styles_css.contains("z-index: 92;"));
}
