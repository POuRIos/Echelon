use axum::{body::Body, http::Request};
use masque_lantern_studio::builder::build_protocol_node;
use masque_lantern_studio::lantern::{parse_custom_link, parse_lantern_config_json};
use masque_lantern_studio::mixed::exit_pin::simulate_route;
use masque_lantern_studio::mixed::generate_mixed_config;
use masque_lantern_studio::models::{
    AppBackup, BuilderSpec, CustomRule, ExitPinSettings, LanternPayload, MasqueKey, MixedSettings,
    TunnelOptions,
};
use masque_lantern_studio::server::{build_router, AppState};
use masque_lantern_studio::storage::AppStorage;
use serde_json::{json, Value};
use tower::ServiceExt;

fn sample_key() -> MasqueKey {
    MasqueKey {
        id: "test-key-v30".into(),
        label: "Test Key v3.0".into(),
        private_key: "MHcCAQEEICid+1yCiyC/rIURNREIfLw/GB6bcO37NRaoUAlxxUyeoAoGCCqGSM49AwEHoUQDQgAEtest==".into(),
        endpoint_pub_key: "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEtestpub==".into(),
        ipv4: "172.16.0.2".into(),
        ipv6: "2606:4700:110::2".into(),
        license: Some("TEST-LIC".into()),
        access_token: None,
        created_at: "2026-12-01T00:00:00Z".into(),
        source: "test".into(),
    }
}

fn sample_lantern() -> LanternPayload {
    let raw = json!({
        "ok": true,
        "source": "https://df.iantem.io/api/v1/config-new",
        "fetched_at": "2026-12-01T00:00:00Z",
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
            }
        ],
        "links": [
            "vless://fad6c240-14d0-47ce-9264-21c5f18689c1@34.246.223.141:443?encryption=none&type=tcp&flow=xtls-rprx-vision#Germany"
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
                    }
                ]
            }
        }
    });
    parse_lantern_config_json(&raw).expect("parse sample lantern")
}

#[test]
fn test_v3_tuic_parse_and_conversions() {
    let tuic = parse_custom_link(
        "tuic://11111111-1111-1111-1111-111111111111:p%40ss@1.2.3.4:443?congestion_control=bbr&udp_relay_mode=native&sni=tuic.ex.com&alpn=h3&allow_insecure=1#MyTUIC",
    )
    .expect("parse tuic");
    assert_eq!(tuic.protocol, "tuic");
    let ob = tuic.parsed_outbound.as_ref().unwrap();
    assert_eq!(ob["type"], "tuic");
    assert_eq!(ob["password"], "p@ss");
    assert_eq!(ob["tls"]["insecure"], true);

    let key = sample_key();
    let lantern = sample_lantern();

    let mut ms_c = MixedSettings::default();
    ms_c.output_format = "clash".into();
    let out_c = generate_mixed_config(Some(&key), &lantern, &[tuic.clone()], &ms_c);
    assert!(out_c.validation.valid, "Clash TUIC errors: {:?}", out_c.validation.errors);
    let yaml_doc: serde_yaml::Value = serde_yaml::from_str(&out_c.text).unwrap();
    let p_tuic = yaml_doc["proxies"]
        .as_sequence()
        .unwrap()
        .iter()
        .find(|p| p["type"] == "tuic")
        .expect("tuic in clash");
    assert_eq!(p_tuic["udp"], true);
    assert_eq!(p_tuic["password"], "p@ss");

    let mut ms_s = MixedSettings::default();
    ms_s.output_format = "singbox".into();
    let out_s = generate_mixed_config(Some(&key), &lantern, &[tuic.clone()], &ms_s);
    assert!(out_s.validation.valid, "sing-box TUIC errors: {:?}", out_s.validation.errors);
    assert!(out_s.text.contains("\"type\": \"tuic\""));

    let mut ms_x = MixedSettings::default();
    ms_x.output_format = "xray_pc".into();
    let out_x = generate_mixed_config(Some(&key), &lantern, &[tuic], &ms_x);
    assert!(out_x.validation.valid);
    assert!(!out_x.text.contains("\"tuic\""));
}

#[test]
fn test_v3_builder_hy2_hy1_tuic_roundtrip() {
    let hy2_out = build_protocol_node(&BuilderSpec {
        protocol: "hysteria2".into(),
        name: "Hy2-Studio".into(),
        host: "1.2.3.4".into(),
        port: 443,
        port_hopping: "20000-30000".into(),
        password: "pw!@".into(),
        obfs: "salamander".into(),
        obfs_password: "obpw".into(),
        sni: "bing.com".into(),
        up_mbps: 40,
        down_mbps: 120,
        ..Default::default()
    })
    .expect("build hy2");
    assert!(hy2_out.validation.valid);
    assert!(hy2_out.share_link.starts_with("hysteria2://"));
    let _: serde_yaml::Value = serde_yaml::from_str(&hy2_out.clash_yaml).unwrap();
    assert!(hy2_out.native_client_yaml.contains("salamander"));

    let hy1_out = build_protocol_node(&BuilderSpec {
        protocol: "hysteria".into(),
        name: "Hy1-Studio".into(),
        host: "5.6.7.8".into(),
        port: 443,
        password: "auth1".into(),
        obfs_password: "xp".into(),
        sni: "apple.com".into(),
        ..Default::default()
    })
    .expect("build hy1");
    assert!(hy1_out.validation.valid);
    assert!(hy1_out.share_link.starts_with("hysteria://"));
    let _: serde_yaml::Value = serde_yaml::from_str(&hy1_out.clash_yaml).unwrap();
    assert!(!hy1_out.native_client_yaml.is_empty());

    let tuic_out = build_protocol_node(&BuilderSpec {
        protocol: "tuic".into(),
        name: "TUIC-Studio".into(),
        host: "9.9.9.9".into(),
        port: 8443,
        uuid: "22222222-2222-2222-2222-222222222222".into(),
        password: "tpw".into(),
        sni: "tuic.example.com".into(),
        ..Default::default()
    })
    .expect("build tuic");
    assert!(tuic_out.validation.valid);
    assert!(tuic_out.share_link.starts_with("tuic://"));
    let _: serde_yaml::Value = serde_yaml::from_str(&tuic_out.clash_yaml).unwrap();
    assert!(tuic_out.native_client_yaml.contains("congestion_control"));
}

#[test]
fn test_v3_custom_rules_and_tunnel_options_and_strict_exit_dns() {
    let key = sample_key();
    let lantern = sample_lantern();
    let mut ms = MixedSettings::default();
    ms.exit_pin = ExitPinSettings {
        enabled: true,
        lantern_tag: Some("vless-1".into()),
        via_masque: true,
        ..Default::default()
    };
    ms.tunnel = TunnelOptions {
        tun_enabled: true,
        tun_stack: "gvisor".into(),
        clash_mixed_port: 17890,
        singbox_mixed_port: 12080,
        allow_lan: false,
        dns_strategy: "ipv4_only".into(),
        clash_dashboard: "zashboard".into(),
        url_test_interval: 120,
        strict_exit_dns: true,
    };
    ms.custom_rules = vec![
        CustomRule {
            id: "r1".into(),
            match_type: "domain_suffix".into(),
            value: "claude.ai".into(),
            action: "pinned_exit".into(),
            enabled: true,
        },
        CustomRule {
            id: "r2".into(),
            match_type: "domain_keyword".into(),
            value: "tracker".into(),
            action: "block".into(),
            enabled: true,
        },
        CustomRule {
            id: "r3".into(),
            match_type: "domain".into(),
            value: "mybank.ir".into(),
            action: "direct".into(),
            enabled: true,
        },
        CustomRule {
            id: "r4".into(),
            match_type: "ip_cidr".into(),
            value: "1.1.1.1/32".into(),
            action: "proxy".into(),
            enabled: true,
        },
    ];

    for fmt in ["clash", "singbox", "xray_pc", "xray_mobile"] {
        ms.output_format = fmt.into();
        let out = generate_mixed_config(Some(&key), &lantern, &[], &ms);
        assert!(
            out.validation.valid,
            "Format {fmt} failed strict v3 validation: {:?}",
            out.validation.errors
        );
        if fmt == "clash" {
            assert!(out.text.contains("mixed-port: 17890"));
            assert!(out.text.contains("enable: true\n  stack: gvisor"));
            assert!(out.text.contains("zashboard"));
            assert!(out.text.contains("#Pinned-Exit"));
            assert!(!out.text.contains("#proxy="));
            assert!(out.text.contains("DOMAIN-SUFFIX,claude.ai,Pinned-Exit"));
        } else if fmt == "singbox" {
            let doc: Value = serde_json::from_str(&out.text).unwrap();
            assert_eq!(doc["inbounds"][1]["listen_port"], 12080);
            assert_eq!(doc["dns"]["strategy"], "ipv4_only");
            assert!(doc["dns"]["servers"]
                .as_array()
                .unwrap()
                .iter()
                .any(|s| s["tag"] == "dns_pinned_exit"));
        }
    }
}

#[test]
fn test_v3_yaml_special_char_escaping() {
    let key = sample_key();
    let lantern = sample_lantern();
    let tricky = parse_custom_link(
        "trojan://p%22w%5C%3Atest@1.2.3.4:443?sni=ex.com#Node%3A%20%22Special%22",
    )
    .expect("parse tricky");
    let mut ms = MixedSettings::default();
    ms.output_format = "clash".into();
    let out = generate_mixed_config(Some(&key), &lantern, &[tricky], &ms);
    assert!(out.validation.valid, "YAML escaping errors: {:?}", out.validation.errors);
    let doc: serde_yaml::Value = serde_yaml::from_str(&out.text).unwrap();
    assert!(!doc["proxies"].as_sequence().unwrap().is_empty());
}

#[test]
fn test_v3_route_simulator_priority() {
    let lantern = sample_lantern();
    let mut ms = MixedSettings::default();
    ms.exit_pin.enabled = true;
    ms.ad_block = true;
    ms.routing_mode = "bypass_local".into();
    ms.custom_rules = vec![CustomRule {
        id: "c1".into(),
        match_type: "domain_suffix".into(),
        value: "google.com".into(),
        action: "direct".into(),
        enabled: true,
    }];

    // Custom rule beats Pinned Exit
    let r_custom = simulate_route("https://www.google.com/search", &ms, &lantern, true);
    assert_eq!(r_custom.rule_source, "custom_rule");
    assert_eq!(r_custom.action, "direct");

    // Pinned Exit catches antigravity.google & generativelanguage.googleapis.com
    let r_ag = simulate_route("antigravity.google", &ms, &lantern, true);
    assert_eq!(r_ag.rule_source, "pinned_exit");
    assert_eq!(r_ag.action, "pinned_exit");
    assert!(r_ag.hop_path.iter().any(|h| h.contains("MASQUE")));

    let r_gem = simulate_route("generativelanguage.googleapis.com", &ms, &lantern, true);
    assert_eq!(r_gem.rule_source, "pinned_exit");

    // AdBlock
    let r_ad = simulate_route("doubleclick.net", &ms, &lantern, true);
    assert_eq!(r_ad.rule_source, "ad_block");
    assert_eq!(r_ad.action, "block");

    // Regional bypass
    let r_ir = simulate_route("digikala.com", &ms, &lantern, true);
    assert_eq!(r_ir.rule_source, "regional_bypass");
    assert_eq!(r_ir.action, "direct");

    // Default proxy
    let r_gh = simulate_route("github.com", &ms, &lantern, true);
    assert_eq!(r_gh.rule_source, "default");
    assert_eq!(r_gh.action, "proxy");
}

#[tokio::test]
async fn test_v3_profiles_and_sub_token_http() {
    let tmp = std::env::temp_dir().join(format!("mls-v30-{}", uuid::Uuid::new_v4()));
    let state = AppState::new_with_storage(AppStorage::with_dir(tmp), None, None);
    state.add_or_activate_key(sample_key());
    let app = build_router(state.clone());

    // 1. Health reports 6.0.0
    let resp_h = app
        .clone()
        .oneshot(Request::builder().uri("/health").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp_h.status(), 200);
    let body_h = axum::body::to_bytes(resp_h.into_body(), usize::MAX).await.unwrap();
    let jh: Value = serde_json::from_slice(&body_h).unwrap();
    assert_eq!(jh["version"], env!("CARGO_PKG_VERSION"));

    // 2. Create a profile & fetch /sub?profile=WorkAG
    let prof_req = json!({
        "name": "WorkAG",
        "mixed": { "output_format": "clash", "block_quic": true }
    });
    let resp_p = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/profiles")
                .header("content-type", "application/json")
                .body(Body::from(prof_req.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_p.status(), 200);

    let resp_sub_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/sub?profile=WorkAG&format=clash")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_sub_ok.status(), 200);

    // 3. Enforce sub_token -> 401 without token, 200 with token
    state.settings.lock().unwrap().sub_token = Some("secret-v3-tok".into());
    let resp_401 = app
        .clone()
        .oneshot(Request::builder().uri("/sub?mode=masque&format=links").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp_401.status(), 401);

    let resp_200 = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/sub?mode=masque&format=links&token=secret-v3-tok")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_200.status(), 200);

    // 4. Builder add + Route simulate + Mixed settings
    let b_body = json!({
        "protocol": "tuic",
        "name": "T1",
        "host": "1.2.3.4",
        "port": 443,
        "uuid": "33333333-3333-3333-3333-333333333333",
        "password": "pw"
    });
    let resp_b = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/builder/add")
                .header("content-type", "application/json")
                .body(Body::from(b_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_b.status(), 200);

    let resp_sim = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/route/simulate")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"targets":["antigravity.google"]}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_sim.status(), 200);

    let resp_ms = app
        .oneshot(Request::builder().uri("/api/mixed/settings").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp_ms.status(), 200);
}

#[test]
fn test_v3_backup_backwards_compat() {
    let v2_backup = json!({
        "version": "2.0.0",
        "exported_at": "2026-11-30T10:00:00Z",
        "settings": { "theme": "dark", "lang": "fa", "port": 8787 },
        "vault": [],
        "custom_nodes": []
    });
    let parsed: AppBackup = serde_json::from_value(v2_backup).expect("deserialize v2 backup");
    assert_eq!(parsed.version, "2.0.0");
    assert!(parsed.mixed_settings.is_none());
    assert!(parsed.profiles.is_empty());
    assert!(parsed.settings.sub_token.is_none());
}
