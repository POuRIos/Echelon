use axum::{body::Body, http::Request};
use masque_lantern_studio::lantern::{parse_custom_link, parse_lantern_config_json};
use masque_lantern_studio::masque::generator::generate_masque_config;
use masque_lantern_studio::mixed::generate_mixed_config;
use masque_lantern_studio::models::{
    ChainMode, MasqueKey, MasqueSettings, MixedSettings, PinnedEndpoint,
};
use masque_lantern_studio::server::{build_router, AppState};
use masque_lantern_studio::storage::AppStorage;
use serde_json::json;
use tower::ServiceExt;

fn sample_key() -> MasqueKey {
    MasqueKey {
        id: "test-key-1".into(),
        label: "Test Key".into(),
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

fn sample_lantern_json() -> serde_json::Value {
    json!({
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
    })
}

#[test]
fn test_masque_all_clients_valid() {
    let key = sample_key();
    for client in ["pc", "phone", "streisand", "mahsa", "rocket", "hiddify", "clash"] {
        let mut s = MasqueSettings::default();
        s.client = client.into();
        s.count = 3;
        let out = generate_masque_config(&key, &s);
        assert!(
            out.validation.valid,
            "Client {client} failed validation: {:?}",
            out.validation.errors
        );
    }

    // Also test MahsaNG JSON & Clash H3-L4
    let mut s_mahsa = MasqueSettings::default();
    s_mahsa.client = "mahsa".into();
    s_mahsa.mahsa_fmt = "json".into();
    assert!(generate_masque_config(&key, &s_mahsa).validation.valid);

    let mut s_l4 = MasqueSettings::default();
    s_l4.client = "clash".into();
    s_l4.l4 = true;
    assert!(generate_masque_config(&key, &s_l4).validation.valid);
}

#[test]
fn test_mixed_all_formats_and_chains() {
    let key = sample_key();
    let lantern = parse_lantern_config_json(&sample_lantern_json()).expect("parse lantern");
    let custom = parse_custom_link("trojan://pw123@1.2.3.4:443?sni=example.com#MyTrojan").unwrap();

    for fmt in ["clash", "singbox", "xray_pc", "xray_mobile", "links", "links_b64"] {
        for chain in [
            ChainMode::None,
            ChainMode::MasqueToLantern,
            ChainMode::LanternToMasque,
            ChainMode::Both,
        ] {
            let mut ms = MixedSettings::default();
            ms.output_format = fmt.into();
            ms.chain_mode = chain;
            let out = generate_mixed_config(Some(&key), &lantern, &[custom.clone()], &ms);
            assert!(
                out.validation.valid,
                "Mixed {fmt}/{chain:?} failed: {:?}",
                out.validation.errors
            );
            if fmt == "clash" && chain == ChainMode::Both {
                assert!(out.text.contains("dialer-proxy: \"Front-Endpoint\""));
                assert!(out.text.contains("dialer-proxy: \"Lantern-Entry\""));
            }
            if fmt == "singbox" && chain == ChainMode::MasqueToLantern {
                assert!(out.text.contains("\"detour\": \"masque-auto\""));
            }
        }
    }
}

#[tokio::test]
async fn test_http_server_routes() {
    let tmp = std::env::temp_dir().join(format!("mls-int-{}", uuid::Uuid::new_v4()));
    let state = AppState::new_with_storage(AppStorage::with_dir(tmp), None, None);
    state.add_or_activate_key(sample_key());
    let app = build_router(state);

    let resp = app
        .clone()
        .oneshot(Request::builder().uri("/health").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);

    let resp_sub = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/sub?mode=masque&format=links")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_sub.status(), 200);

    let resp_qr = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/qr?text=hello")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_qr.status(), 200);

    let resp_backup = app
        .oneshot(
            Request::builder()
                .uri("/api/backup/export")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_backup.status(), 200);
}

#[test]
fn test_v2_xray_mobile_chaining_and_cn_rules_and_vmess() {
    let key = sample_key();
    let lantern = parse_lantern_config_json(&sample_lantern_json()).expect("parse lantern");

    let vmess_payload = serde_json::json!({
        "v": "2",
        "ps": "MyVMess",
        "add": "8.8.8.8",
        "port": "443",
        "id": "11111111-1111-1111-1111-111111111111",
        "aid": "0",
        "net": "ws",
        "type": "none",
        "host": "cdn.example.com",
        "path": "/ws",
        "tls": "tls",
        "sni": "cdn.example.com"
    });
    let vmess_b64 = base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        vmess_payload.to_string().as_bytes(),
    );
    let vmess_node = parse_custom_link(&format!("vmess://{vmess_b64}")).expect("parse vmess");
    let vless_ws = parse_custom_link(
        "vless://22222222-2222-2222-2222-222222222222@9.9.9.9:443?security=tls&type=ws&host=ws.example.com&path=%2Fstream&sni=ws.example.com#WSVless",
    )
    .expect("parse vless ws");

    // xray_mobile with ChainMode::Both embeds both "proxy" (with dialerProxy) and front-hop outbound
    let mut ms_mobile = MixedSettings::default();
    ms_mobile.output_format = "xray_mobile".into();
    ms_mobile.chain_mode = ChainMode::Both;
    let out_mobile =
        generate_mixed_config(Some(&key), &lantern, &[vmess_node.clone(), vless_ws.clone()], &ms_mobile);
    assert!(
        out_mobile.validation.valid,
        "xray_mobile Both failed: {:?}",
        out_mobile.validation.errors
    );
    let parsed_mobile: serde_json::Value = serde_json::from_str(&out_mobile.text).unwrap();
    let arr = parsed_mobile.as_array().expect("mobile array");
    assert!(!arr.is_empty());
    let has_chained_outbound = arr.iter().any(|item| {
        let outbounds = item["outbounds"].as_array().unwrap();
        let has_proxy_dialer = outbounds
            .iter()
            .any(|o| o["tag"] == "proxy" && o["streamSettings"]["sockopt"]["dialerProxy"].is_string());
        has_proxy_dialer && outbounds.len() >= 2
    });
    assert!(has_chained_outbound, "expected xray_mobile item with dialerProxy + front-hop outbound");

    // singbox with region = "cn" contains geosite-cn & geoip-cn
    let mut ms_cn = MixedSettings::default();
    ms_cn.output_format = "singbox".into();
    ms_cn.masque.region = "cn".into();
    let out_cn = generate_mixed_config(Some(&key), &lantern, &[vmess_node.clone(), vless_ws.clone()], &ms_cn);
    assert!(out_cn.validation.valid, "singbox cn failed: {:?}", out_cn.validation.errors);
    assert!(out_cn.text.contains("geosite-cn"));
    assert!(out_cn.text.contains("geoip-cn"));

    // vmess + vless ws in clash & xray_pc, plus ad_block=false and routing_mode="global"
    for fmt in ["clash", "singbox", "xray_pc"] {
        let mut ms = MixedSettings::default();
        ms.output_format = fmt.into();
        ms.ad_block = false;
        ms.routing_mode = "global".into();
        let out = generate_mixed_config(Some(&key), &lantern, &[vmess_node.clone(), vless_ws.clone()], &ms);
        assert!(
            out.validation.valid,
            "v2 {fmt} global/no-adblock failed: {:?}",
            out.validation.errors
        );
    }

    // pinned_endpoints overrides resolve_nodes deterministically
    let mut s_pinned = MasqueSettings::default();
    s_pinned.client = "pc".into();
    s_pinned.count = 2;
    s_pinned.pinned_endpoints = vec![PinnedEndpoint {
        server: "162.159.192.1".into(),
        port: "443".into(),
        prefix: "Pinned Clean".into(),
        latency_ms: Some(42),
    }];
    let out_pinned = generate_masque_config(&key, &s_pinned);
    assert!(out_pinned.validation.valid);
    assert!(out_pinned.text.contains("162.159.192.1"));
    assert!(out_pinned.text.contains("443"));
}
