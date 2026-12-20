use axum::{body::Body, http::Request};
use masque_lantern_studio::lantern::{parse_custom_link, parse_lantern_config_json};
use masque_lantern_studio::latency::probe_quic;
use masque_lantern_studio::mixed::generate_mixed_config;
use masque_lantern_studio::models::{
    ChainMode, ExitPinSettings, LanternPayload, MasqueKey, MixedSettings,
};
use masque_lantern_studio::server::{build_router, AppState};
use masque_lantern_studio::storage::AppStorage;
use masque_lantern_studio::validator::validate_output;
use serde_json::{json, Value};
use tokio::net::UdpSocket;
use tower::ServiceExt;

fn sample_key() -> MasqueKey {
    MasqueKey {
        id: "test-key-v21".into(),
        label: "Test Key v2.1".into(),
        private_key: "MHcCAQEEICid+1yCiyC/rIURNREIfLw/GB6bcO37NRaoUAlxxUyeoAoGCCqGSM49AwEHoUQDQgAEtest==".into(),
        endpoint_pub_key: "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEtestpub==".into(),
        ipv4: "172.16.0.2".into(),
        ipv6: "2606:4700:110::2".into(),
        license: Some("TEST-LIC".into()),
        access_token: None,
        created_at: "2026-11-30T00:00:00Z".into(),
        source: "test".into(),
    }
}

fn sample_lantern() -> LanternPayload {
    let raw = json!({
        "ok": true,
        "source": "https://df.iantem.io/api/v1/config-new",
        "fetched_at": "2026-11-30T07:12:15Z",
        "detected": { "country": "IR" },
        "entries": [
            {
                "tag": "vless-1",
                "kind": "outbound",
                "protocol": "vless",
                "host": "34.246.223.141",
                "port": "443",
                "country_code": "DE",
                "country_name": "Germany",
                "flag": "🇩🇪",
                "city": "Frankfurt",
                "name": "🇩🇪 Germany · Frankfurt",
                "link": "vless://fad6c240-14d0-47ce-9264-21c5f18689c1@34.246.223.141:443?encryption=none&type=tcp&flow=xtls-rprx-vision#Germany"
            },
            {
                "tag": "hy2-1",
                "kind": "outbound",
                "protocol": "hysteria2x",
                "host": "172.234.98.27",
                "port": "31443",
                "country_code": "SE",
                "country_name": "Sweden",
                "flag": "🇸🇪",
                "city": "Stockholm",
                "name": "🇸🇪 Sweden · Stockholm",
                "link": "hysteria2://secret@172.234.98.27:31443?#Sweden"
            }
        ],
        "links": [
            "vless://fad6c240-14d0-47ce-9264-21c5f18689c1@34.246.223.141:443?encryption=none&type=tcp&flow=xtls-rprx-vision#Germany",
            "hysteria2://secret@172.234.98.27:31443?#Sweden"
        ],
        "singbox": {
            "options": {
                "outbounds": [
                    {
                        "type": "vless",
                        "tag": "vless-1",
                        "server": "34.246.223.141",
                        "server_port": 443,
                        "uuid": "fad6c240-14d0-47ce-9264-21c5f18689c1",
                        "flow": "xtls-rprx-vision",
                        "tls": {
                            "enabled": true,
                            "server_name": "www.amazon.com",
                            "utls": { "enabled": true, "fingerprint": "chrome" },
                            "reality": { "enabled": true, "public_key": "ZODw0ijKEfbSpHjvQqTyYzsbLpnlnA3j9Io5PfmZ-Ts" }
                        }
                    },
                    {
                        "type": "hysteria2x",
                        "tag": "hy2-1",
                        "server": "172.234.98.27",
                        "server_port": 31443,
                        "password": "secret",
                        "obfs": { "type": "salamander", "password": "obfspw" },
                        "tls": { "enabled": true, "server_name": "api.push.apple.com" }
                    }
                ]
            }
        }
    });
    parse_lantern_config_json(&raw).expect("parse sample lantern")
}

#[test]
fn test_1_parse_hysteria_v1() {
    let node = parse_custom_link(
        "hysteria://1.2.3.4:443?protocol=udp&auth=abc&peer=sni.example.com&upmbps=30&downmbps=80&obfs=xplus&obfsParam=pw#H1",
    )
    .expect("parse hysteria v1");
    assert_eq!(node.protocol, "hysteria");
    assert_eq!(node.host, "1.2.3.4");
    assert_eq!(node.port, 443);
    let ob = node.parsed_outbound.expect("outbound");
    assert_eq!(ob["type"], "hysteria");
    assert_eq!(ob["up_mbps"], 30);
    assert_eq!(ob["down_mbps"], 80);
    assert_eq!(ob["auth_str"], "abc");
    assert_eq!(ob["obfs"], "pw");
    assert_eq!(ob["tls"]["server_name"], "sni.example.com");
    assert_eq!(ob["tls"]["alpn"][0], "hysteria");

    let bad = parse_custom_link("hysteria://1.2.3.4:443?protocol=faketcp&auth=abc#Bad");
    assert!(bad.is_err());
}

#[test]
fn test_2_parse_hysteria2_and_port_hopping() {
    let n1 = parse_custom_link(
        "hysteria2://p%40ss@[2001:db8::1]:443/?sni=a.com&obfs=salamander&obfs-password=x&mport=20000-30000&up=50%20Mbps#H2",
    )
    .expect("parse hy2 v6");
    assert_eq!(n1.protocol, "hysteria2");
    assert_eq!(n1.host, "2001:db8::1");
    assert_eq!(n1.port, 443);
    let ob1 = n1.parsed_outbound.expect("ob1");
    assert_eq!(ob1["password"], "p@ss");
    assert_eq!(ob1["server_ports"], json!(["20000:30000"]));
    assert_eq!(ob1["up_mbps"], 50);
    assert_eq!(ob1["tls"]["insecure"], false);

    let n2 = parse_custom_link("hy2://pw@h.com:443,20000-30000?insecure=1").expect("parse hy2 hop");
    let ob2 = n2.parsed_outbound.expect("ob2");
    assert_eq!(ob2["server_ports"], json!(["443:443", "20000:30000"]));
    assert_eq!(ob2["tls"]["insecure"], true);
}

#[test]
fn test_3_and_4_and_5_hysteria_clash_singbox_xray() {
    let key = sample_key();
    let lantern = sample_lantern();
    let h1 = parse_custom_link(
        "hysteria://1.2.3.4:443?protocol=udp&auth=abc&peer=sni.example.com&upmbps=30&downmbps=80&obfs=xplus&obfsParam=pw#H1",
    )
    .unwrap();
    let h2 = parse_custom_link(
        "hysteria2://p%40ss@[2001:db8::1]:443/?sni=a.com&obfs=salamander&obfs-password=x&mport=20000-30000&up=50%20Mbps#H2",
    )
    .unwrap();

    // 3. Clash
    let mut ms_clash = MixedSettings::default();
    ms_clash.output_format = "clash".into();
    let out_clash = generate_mixed_config(Some(&key), &lantern, &[h1.clone(), h2.clone()], &ms_clash);
    assert!(out_clash.validation.valid, "Clash errors: {:?}", out_clash.validation.errors);
    let doc: serde_yaml::Value = serde_yaml::from_str(&out_clash.text).unwrap();
    let proxies = doc["proxies"].as_sequence().unwrap();
    let p_h1 = proxies.iter().find(|p| p["type"] == "hysteria").expect("hysteria v1 in clash");
    assert_eq!(p_h1["auth-str"], "abc");
    assert_eq!(p_h1["protocol"], "udp");
    assert_eq!(p_h1["up"], "30 Mbps");
    assert_eq!(p_h1["udp"], true);
    let p_h2 = proxies.iter().find(|p| p["name"] == "H2").expect("H2 in clash");
    assert_eq!(p_h2["type"], "hysteria2");
    assert_eq!(p_h2["ports"], "20000-30000");
    assert_eq!(p_h2["udp"], true);

    // 4. sing-box
    let mut ms_sb = MixedSettings::default();
    ms_sb.output_format = "singbox".into();
    let out_sb = generate_mixed_config(Some(&key), &lantern, &[h1.clone(), h2.clone()], &ms_sb);
    assert!(out_sb.validation.valid, "singbox errors: {:?}", out_sb.validation.errors);
    let sb_doc: Value = serde_json::from_str(&out_sb.text).unwrap();
    let obs = sb_doc["outbounds"].as_array().unwrap();
    assert!(obs.iter().any(|o| o["type"] == "hysteria" && o["up_mbps"] == 30));
    assert!(obs.iter().any(|o| o["type"] == "hysteria2" && o["tag"] == "H2"));
    assert_eq!(sb_doc["route"]["rules"][0]["action"], "sniff");
    assert_eq!(sb_doc["route"]["rules"][1]["action"], "hijack-dns");

    // 5. Xray v26 natively carries Hysteria2 while skipping Hysteria v1 with a warning
    for fmt in ["xray_pc", "xray_mobile"] {
        let mut ms_x = MixedSettings::default();
        ms_x.output_format = fmt.into();
        let out_x = generate_mixed_config(Some(&key), &lantern, &[h1.clone(), h2.clone()], &ms_x);
        assert!(out_x.validation.valid, "{fmt} errors: {:?}", out_x.validation.errors);
        assert!(
            out_x.text.contains("\"protocol\": \"hysteria\""),
            "expected native Xray v26 hysteria2 in {fmt}"
        );
        assert!(
            out_x.text.contains("\"hysteriaSettings\""),
            "expected hysteriaSettings in {fmt}"
        );
        assert!(
            out_x.validation.warnings.iter().any(|w| w.contains("Hysteria")),
            "expected Hysteria v1 skip warning in {fmt}: {:?}",
            out_x.validation.warnings
        );
    }
}

#[test]
fn test_6_exit_pin_across_formats() {
    let key = sample_key();
    let lantern = sample_lantern();

    // Clash by tag
    let mut ms = MixedSettings::default();
    ms.output_format = "clash".into();
    ms.exit_pin = ExitPinSettings {
        enabled: true,
        lantern_tag: Some("vless-1".into()),
        via_masque: true,
        strict: false,
        ..Default::default()
    };
    let out = generate_mixed_config(Some(&key), &lantern, &[], &ms);
    assert!(out.validation.valid, "Clash exit pin: {:?}", out.validation.errors);
    assert!(out.text.contains("Pinned-Exit"));
    assert!(out.text.contains("DOMAIN-SUFFIX,antigravity.google,Pinned-Exit"));
    assert!(out.text.contains("RULE-SET,google_domain,Pinned-Exit"));
    let doc: serde_yaml::Value = serde_yaml::from_str(&out.text).unwrap();
    let pinned_proxy = doc["proxies"]
        .as_sequence()
        .unwrap()
        .iter()
        .find(|p| p["name"].as_str().unwrap_or("").starts_with("📌 Exit |"))
        .expect("pinned proxy");
    assert_eq!(pinned_proxy["dialer-proxy"], "Front-Endpoint");

    // Clash strict
    ms.exit_pin.strict = true;
    let out_strict = generate_mixed_config(Some(&key), &lantern, &[], &ms);
    assert!(out_strict.validation.valid);
    let doc_s: serde_yaml::Value = serde_yaml::from_str(&out_strict.text).unwrap();
    let pe_group = doc_s["proxy-groups"]
        .as_sequence()
        .unwrap()
        .iter()
        .find(|g| g["name"] == "Pinned-Exit")
        .unwrap();
    let pe_members: Vec<&str> = pe_group["proxies"]
        .as_sequence()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(pe_members.contains(&"REJECT"));
    assert!(!pe_members.contains(&"Proxy-Select"));

    // By lantern_host "172.234.98.27" in Clash picks Sweden hy2, in Xray falls back to vless-1
    let mut ms_host = MixedSettings::default();
    ms_host.output_format = "clash".into();
    ms_host.exit_pin = ExitPinSettings {
        enabled: true,
        lantern_host: Some("172.234.98.27".into()),
        ..Default::default()
    };
    let out_host_clash = generate_mixed_config(Some(&key), &lantern, &[], &ms_host);
    assert!(out_host_clash.validation.valid);
    assert!(out_host_clash.text.contains("Sweden"));

    ms_host.output_format = "xray_pc".into();
    let out_host_xray = generate_mixed_config(Some(&key), &lantern, &[], &ms_host);
    assert!(out_host_xray.validation.valid, "xray host fallback: {:?}", out_host_xray.validation.errors);
    let xdoc: Value = serde_json::from_str(&out_host_xray.text).unwrap();
    assert_eq!(xdoc["routing"]["rules"][0]["outboundTag"], "pinned-exit");
    let pin_ob = xdoc["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["tag"] == "pinned-exit")
        .unwrap();
    // Xray v26 natively supports Hysteria2, so pinned-exit uses the Sweden Hysteria2 node directly
    assert_eq!(pin_ob["protocol"], "hysteria");

    // sing-box
    let mut ms_sb = MixedSettings::default();
    ms_sb.output_format = "singbox".into();
    ms_sb.exit_pin = ExitPinSettings {
        enabled: true,
        lantern_tag: Some("vless-1".into()),
        via_masque: true,
        strict: false,
        ..Default::default()
    };
    let out_sb = generate_mixed_config(Some(&key), &lantern, &[], &ms_sb);
    assert!(out_sb.validation.valid, "sb exit pin: {:?}", out_sb.validation.errors);
    let sb: Value = serde_json::from_str(&out_sb.text).unwrap();
    assert!(sb["route"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["domain_suffix"]
            .as_array()
            .map(|a| a.iter().any(|d| d == "antigravity.google"))
            .unwrap_or(false)));
    let sb_pin = sb["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["tag"].as_str().unwrap_or("").starts_with("📌 Exit |"))
        .unwrap();
    assert_eq!(sb_pin["detour"], "masque-auto");

    // xray_mobile
    let mut ms_xm = MixedSettings::default();
    ms_xm.output_format = "xray_mobile".into();
    ms_xm.exit_pin = ExitPinSettings {
        enabled: true,
        lantern_tag: Some("vless-1".into()),
        via_masque: true,
        ..Default::default()
    };
    let out_xm = generate_mixed_config(Some(&key), &lantern, &[], &ms_xm);
    assert!(out_xm.validation.valid, "xm exit pin: {:?}", out_xm.validation.errors);
    let xm_arr: Value = serde_json::from_str(&out_xm.text).unwrap();
    for item in xm_arr.as_array().unwrap() {
        assert!(item["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .any(|o| o["tag"] == "pinned-exit"));
        assert_eq!(item["routing"]["rules"][0]["outboundTag"], "pinned-exit");
    }
}

#[test]
fn test_7_exhaustive_matrix() {
    let key = sample_key();
    let lantern = sample_lantern();
    let vmess_payload = json!({
        "v": "2", "ps": "VM", "add": "8.8.8.8", "port": "443",
        "id": "11111111-1111-1111-1111-111111111111", "aid": "0",
        "net": "ws", "type": "none", "host": "cdn.example.com", "path": "/ws", "tls": "tls"
    });
    let vmess_b64 = base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        vmess_payload.to_string().as_bytes(),
    );
    let customs = vec![
        parse_custom_link("trojan://pw@1.2.3.4:443?sni=ex.com#TR").unwrap(),
        parse_custom_link(&format!("vmess://{vmess_b64}")).unwrap(),
        parse_custom_link("vless://22222222-2222-2222-2222-222222222222@9.9.9.9:443?security=tls&type=ws&host=ws.ex.com&path=%2Fws#VL").unwrap(),
        parse_custom_link("hysteria://1.2.3.4:443?protocol=udp&auth=a&upmbps=20&downmbps=50#HY1").unwrap(),
        parse_custom_link("hy2://pw@5.6.7.8:443?sni=hy.ex.com#HY2").unwrap(),
    ];

    for fmt in ["clash", "singbox", "xray_pc", "xray_mobile", "links", "links_b64"] {
        for chain in [ChainMode::None, ChainMode::MasqueToLantern, ChainMode::LanternToMasque, ChainMode::Both] {
            for pin_on in [false, true] {
                for block_quic in [false, true] {
                    for region in ["ir", "cn"] {
                        for routing_mode in ["bypass_local", "global"] {
                            let mut ms = MixedSettings::default();
                            ms.output_format = fmt.into();
                            ms.chain_mode = chain;
                            ms.block_quic = block_quic;
                            ms.masque.region = region.into();
                            ms.routing_mode = routing_mode.into();
                            ms.exit_pin.enabled = pin_on;
                            let out = generate_mixed_config(Some(&key), &lantern, &customs, &ms);
                            assert!(
                                out.validation.valid,
                                "Matrix failed ({fmt}/{chain:?}/pin={pin_on}/quic={block_quic}/{region}/{routing_mode}): {:?}",
                                out.validation.errors
                            );
                            assert!(
                                !out.validation.warnings.iter().any(|w| w.contains("Duplicate")),
                                "Duplicate warning in {fmt}: {:?}",
                                out.validation.warnings
                            );
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn test_8_negative_validator() {
    let bad_clash = r#"
proxy-groups:
  - name: Proxy
    type: select
    proxies: [P1]
rules:
  - MATCH,Missing-Group
proxies:
  - name: P1
    type: socks5
    server: 1.2.3.4
    port: 1080
"#;
    let r_clash = validate_output("clash", bad_clash, 1);
    assert!(!r_clash.valid);

    let bad_sb = json!({
        "outbounds": [
            { "type": "vless", "tag": "p1", "server": "1.2.3.4", "server_port": 443, "uuid": "u", "detour": "missing" }
        ],
        "route": { "rules": [], "final": "p1" }
    })
    .to_string();
    let r_sb = validate_output("singbox", &bad_sb, 1);
    assert!(!r_sb.valid);

    let bad_xray = json!({
        "outbounds": [
            { "tag": "p1", "protocol": "vless", "streamSettings": { "sockopt": { "dialerProxy": "missing" } } }
        ]
    })
    .to_string();
    let r_xray = validate_output("xray_pc", &bad_xray, 1);
    assert!(!r_xray.valid);
}

#[tokio::test]
async fn test_9_udp_quic_probe() {
    let srv = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = srv.local_addr().unwrap();
    let srv_handle = tokio::spawn(async move {
        let mut buf = [0u8; 1500];
        if let Ok((_, peer)) = srv.recv_from(&mut buf).await {
            let reply = [0x80u8, 0, 0, 0, 0, 1, 2, 3];
            let _ = srv.send_to(&reply, peer).await;
        }
    });
    let res = probe_quic("127.0.0.1", addr.port(), 1000).await;
    srv_handle.abort();
    assert!(res.is_ok(), "Expected UDP probe Ok, got: {res:?}");

    let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let silent_port = silent.local_addr().unwrap().port();
    let t0 = std::time::Instant::now();
    let res_timeout = probe_quic("127.0.0.1", silent_port, 600).await;
    assert!(res_timeout.is_err());
    assert!(t0.elapsed().as_millis() >= 500);
}

#[tokio::test]
async fn test_10_http_exit_candidates_and_health() {
    let tmp = std::env::temp_dir().join(format!("mls-v21-{}", uuid::Uuid::new_v4()));
    let state = AppState::new_with_storage(AppStorage::with_dir(tmp), None, None);
    let app = build_router(state);

    let resp_h = app
        .clone()
        .oneshot(Request::builder().uri("/health").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp_h.status(), 200);
    let body_h = axum::body::to_bytes(resp_h.into_body(), usize::MAX).await.unwrap();
    let json_h: Value = serde_json::from_slice(&body_h).unwrap();
    assert_eq!(json_h["version"], env!("CARGO_PKG_VERSION"));

    let resp_c = app
        .oneshot(
            Request::builder()
                .uri("/api/exit/candidates")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_c.status(), 200);
}
