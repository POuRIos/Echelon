use axum::{
    body::Body,
    extract::ConnectInfo,
    http::{Request, StatusCode},
};
use masque_lantern_studio::lantern::{
    parse_clash_yaml_proxies, parse_custom_link, parse_lantern_config_json, validate_external_url,
};
use masque_lantern_studio::mixed::exit_pin::simulate_route;
use masque_lantern_studio::mixed::generate_mixed_config;
use masque_lantern_studio::models::{
    ChainMode, CustomRule, ExitPinSettings, LanternPayload, MasqueKey, MixedSettings,
};
use masque_lantern_studio::server::{build_router, AppState};
use masque_lantern_studio::storage::AppStorage;
use masque_lantern_studio::sync_util::lock_unpoison;
use masque_lantern_studio::validator::validate_output;
use serde_json::json;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use tower::ServiceExt;

fn sample_key() -> MasqueKey {
    MasqueKey {
        id: "test-key-r5".into(),
        label: "Test Key R5".into(),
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
                        "uuid": "fad6c240-14d0-47ce-9264-21c5f18689c1"
                    }
                ]
            }
        }
    });
    parse_lantern_config_json(&raw).expect("valid sample lantern")
}

#[test]
fn test_r5_cycle_detection_clash_singbox_xray() {
    // 1. Clash dialer-proxy cycle
    let clash_cycle = r#"
proxies:
  - name: "A"
    type: socks5
    server: 1.1.1.1
    port: 1080
    dialer-proxy: "B"
  - name: "B"
    type: socks5
    server: 2.2.2.2
    port: 1080
    dialer-proxy: "A"
proxy-groups:
  - name: "Proxy-Select"
    type: select
    proxies: ["A", "B"]
"#;
    let rep_c = validate_output("clash", clash_cycle, 2);
    assert!(!rep_c.valid, "Clash cycle must fail validation");
    assert!(rep_c.errors.iter().any(|e| e.to_lowercase().contains("cycle")));

    // 2. sing-box detour cycle
    let sb_cycle = json!({
        "dns": { "servers": [{ "tag": "dns-remote", "type": "https", "server": "1.1.1.1" }] },
        "outbounds": [
            { "type": "selector", "tag": "Proxy-Select", "outbounds": ["A"], "default": "A" },
            { "type": "socks", "tag": "A", "server": "1.1.1.1", "server_port": 1080, "detour": "B" },
            { "type": "socks", "tag": "B", "server": "2.2.2.2", "server_port": 1080, "detour": "A" },
            { "type": "direct", "tag": "direct" }
        ],
        "route": { "rules": [], "final": "Proxy-Select", "default_domain_resolver": "dns-remote" }
    });
    let rep_sb = validate_output("singbox", &sb_cycle.to_string(), 2);
    assert!(!rep_sb.valid, "sing-box cycle must fail validation");
    assert!(rep_sb.errors.iter().any(|e| e.to_lowercase().contains("cycle")));

    // 3. Xray dialerProxy cycle
    let xray_cycle = json!({
        "outbounds": [
            { "tag": "A", "protocol": "socks", "streamSettings": { "sockopt": { "dialerProxy": "B" } } },
            { "tag": "B", "protocol": "socks", "streamSettings": { "sockopt": { "dialerProxy": "A" } } }
        ]
    });
    let rep_x = validate_output("xray_pc", &xray_cycle.to_string(), 2);
    assert!(!rep_x.valid, "Xray cycle must fail validation");
    assert!(rep_x.errors.iter().any(|e| e.to_lowercase().contains("cycle")));
}

#[test]
fn test_r5_clash_dns_hash_proxy_validation() {
    let broken_dns = r#"
proxies:
  - name: "Node1"
    type: socks5
    server: 1.1.1.1
    port: 1080
proxy-groups:
  - name: "Proxy-Select"
    type: select
    proxies: ["Node1"]
dns:
  enable: true
  nameserver:
    - https://dns.google/dns-query#proxy=Proxy-Select
"#;
    let rep = validate_output("clash", broken_dns, 1);
    assert!(!rep.valid, "Deprecated #proxy= syntax must fail validation");
    assert!(rep.errors.iter().any(|e| e.contains("#proxy=")));

    // Generated strict_exit_dns Clash config must use #Pinned-Exit and pass
    let mut settings = MixedSettings::default();
    settings.output_format = "clash".into();
    settings.exit_pin.enabled = true;
    settings.exit_pin.lantern_tag = Some("vless-1".into());
    settings.tunnel.strict_exit_dns = true;
    let out = generate_mixed_config(Some(&sample_key()), &sample_lantern(), &[], &settings);
    assert!(!out.text.contains("#proxy="), "Must never emit #proxy=");
    assert!(out.text.contains("#Pinned-Exit"), "Expected #Pinned-Exit in Clash DNS");
    assert!(out.validation.valid, "Errors: {:?}", out.validation.errors);
    assert!(out.validation.score >= 85);
}

#[test]
fn test_r5_singbox_modern_no_block_outbound() {
    let mut settings = MixedSettings::default();
    settings.output_format = "singbox".into();
    settings.ad_block = true;
    settings.block_quic = true;
    let out = generate_mixed_config(Some(&sample_key()), &sample_lantern(), &[], &settings);
    assert!(out.validation.valid, "Errors: {:?}", out.validation.errors);
    let parsed: serde_json::Value = serde_json::from_str(&out.text).unwrap();
    let outbounds = parsed["outbounds"].as_array().unwrap();
    assert!(
        !outbounds.iter().any(|o| o["type"] == "block"),
        "Modern sing-box must not emit deprecated type: block outbound"
    );
    let rules = parsed["route"]["rules"].as_array().unwrap();
    assert!(
        rules.iter().any(|r| r["action"] == "reject"),
        "Modern sing-box must use rule action: reject"
    );

    // Validator should also warn if someone passes legacy block outbound
    let legacy = json!({
        "dns": { "servers": [{ "tag": "d", "type": "https", "server": "1.1.1.1" }] },
        "outbounds": [
            { "type": "selector", "tag": "Proxy-Select", "outbounds": ["direct"], "default": "direct" },
            { "type": "direct", "tag": "direct" },
            { "type": "block", "tag": "block" }
        ],
        "route": { "rules": [], "final": "Proxy-Select", "default_domain_resolver": "d" }
    });
    let rep = validate_output("singbox", &legacy.to_string(), 1);
    assert!(rep.warnings.iter().any(|w| w.contains("block")));
}

#[test]
fn test_r5_custom_rule_sanitization_and_injection_defense() {
    let nasty_rules = vec![CustomRule {
        id: "r1".into(),
        match_type: "domain_suffix".into(),
        value: "example.com\n  - IP-CIDR,0.0.0.0/0,DIRECT\n\"injected\"".into(),
        action: "proxy".into(),
        enabled: true,
    }];
    let mut settings = MixedSettings::default();
    settings.output_format = "clash".into();
    settings.custom_rules = nasty_rules;
    let clash_out = generate_mixed_config(Some(&sample_key()), &sample_lantern(), &[], &settings);
    assert!(!clash_out.text.contains("IP-CIDR,0.0.0.0/0,DIRECT"));
    assert!(clash_out.validation.valid);

    settings.output_format = "singbox".into();
    let sb_out = generate_mixed_config(Some(&sample_key()), &sample_lantern(), &[], &settings);
    assert!(sb_out.validation.valid);
    let parsed: serde_json::Value = serde_json::from_str(&sb_out.text).unwrap();
    assert!(parsed.is_object());
}

#[test]
fn test_r5_wireguard_socks5_and_clash_yaml_import() {
    let wg_link = "wireguard://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=@162.159.192.1:2408?publickey=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=&address=172.16.0.2/32,2606:4700:110::2/128&mtu=1280#CF-WG";
    let socks_link = "socks5://user1:pass1@10.20.30.40:1080#MySocks";
    let wg = parse_custom_link(wg_link).expect("wireguard link should parse");
    let sk = parse_custom_link(socks_link).expect("socks5 link should parse");
    assert_eq!(wg.protocol, "wireguard");
    assert_eq!(sk.protocol, "socks5");

    let clash_yaml = r#"
proxies:
  - name: "YAML-Socks"
    type: socks5
    server: 8.8.4.4
    port: 1080
    username: u
    password: p
  - name: "YAML-Hy2"
    type: hysteria2
    server: hy.example.com
    port: 443
    password: secret
    sni: hy.example.com
"#;
    let imported = parse_clash_yaml_proxies(clash_yaml).unwrap();
    assert_eq!(imported.len(), 2, "Expected 2 Clash YAML proxies, got {:?}", imported);

    let mut settings = MixedSettings::default();
    settings.include_masque = false;
    settings.include_lantern = false;
    settings.include_custom = true;
    settings.chain_mode = ChainMode::None;
    settings.output_format = "clash".into();
    let empty_lantern = LanternPayload::default();
    let clash_out = generate_mixed_config(None, &empty_lantern, &[wg.clone(), sk.clone()], &settings);
    assert!(clash_out.text.contains("type: wireguard"));
    assert!(clash_out.text.contains("type: socks5"));
    assert!(clash_out.validation.valid, "Errors: {:?}", clash_out.validation.errors);

    settings.output_format = "xray_pc".into();
    let xray_out = generate_mixed_config(None, &empty_lantern, &[wg, sk], &settings);
    assert!(xray_out.text.contains("\"protocol\": \"wireguard\""));
    assert!(xray_out.text.contains("\"protocol\": \"socks\""));
    assert!(xray_out.validation.valid, "Errors: {:?}", xray_out.validation.errors);
}

#[tokio::test]
async fn test_r5_security_cors_and_lan_admin_isolation() {
    let dir = std::env::temp_dir().join(format!("mls_r5_sec_{}", uuid::Uuid::new_v4()));
    let state = AppState::new_with_storage(AppStorage::with_dir(dir.clone()), None, None);
    {
        let mut s = state.settings.lock().unwrap();
        s.sub_token = Some("secret-r5-token".into());
    }
    let app = build_router(state);

    // 1. Non-loopback client calling admin endpoint -> 403 Forbidden
    let lan_ip = SocketAddr::from(([192, 168, 1, 50], 55555));
    let mut req = Request::builder()
        .uri("/api/settings")
        .method("GET")
        .header("Origin", "https://evil.example")
        .body(Body::empty())
        .unwrap();
    req.extensions_mut().insert(ConnectInfo(lan_ip));
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert_ne!(
        resp.headers()
            .get("access-control-allow-origin")
            .and_then(|v| v.to_str().ok()),
        Some("*")
    );

    // 2. Non-loopback client calling /sub without token -> 401 Unauthorized
    let mut sub_unauth = Request::builder()
        .uri("/sub?mode=mixed&format=links")
        .header("Host", "192.168.1.50:8787")
        .method("GET")
        .body(Body::empty())
        .unwrap();
    sub_unauth.extensions_mut().insert(ConnectInfo(lan_ip));
    let resp_unauth = app.clone().oneshot(sub_unauth).await.unwrap();
    assert_eq!(resp_unauth.status(), StatusCode::UNAUTHORIZED);

    // 3. Non-loopback client calling /sub with valid token -> 200 OK
    let mut sub_ok = Request::builder()
        .uri("/sub?mode=mixed&format=links&token=secret-r5-token")
        .header("Host", "192.168.1.50:8787")
        .method("GET")
        .body(Body::empty())
        .unwrap();
    sub_ok.extensions_mut().insert(ConnectInfo(lan_ip));
    let resp_ok = app.oneshot(sub_ok).await.unwrap();
    assert_eq!(resp_ok.status(), StatusCode::OK);

    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn test_r5_ssrf_url_validator() {
    assert!(validate_external_url("http://127.0.0.1:8080/sub").await.is_err());
    assert!(validate_external_url("http://169.254.169.254/latest/meta-data/").await.is_err());
    assert!(validate_external_url("http://10.0.0.1/internal").await.is_err());
    assert!(validate_external_url("http://localhost:3000/").await.is_err());
    assert!(validate_external_url("file:///etc/passwd").await.is_err());
    assert!(validate_external_url("https://93.184.216.34/sub.txt").await.is_ok());
    assert!(masque_lantern_studio::lantern::validate_external_url_syntax("https://example.com/sub.txt").is_ok());
}

#[test]
fn test_r5_mutex_poison_resilience() {
    let m = Arc::new(Mutex::new(42u32));
    let m2 = m.clone();
    let _ = std::thread::spawn(move || {
        let mut g = m2.lock().unwrap();
        *g = 99;
        panic!("intentional panic to poison mutex");
    })
    .join();
    assert!(m.is_poisoned());
    let guard = lock_unpoison(&m);
    assert_eq!(*guard, 99);
}

#[test]
fn test_r5_route_simulator_unmet_pin_warning() {
    let mut settings = MixedSettings::default();
    settings.exit_pin = ExitPinSettings {
        enabled: true,
        lantern_tag: Some("missing-tag".into()),
        lantern_host: None,
        country: Some("DE".into()),
        via_masque: true,
        strict: true,
        services: vec!["antigravity".into()],
        custom_domains: vec![],
    };
    let empty_lantern = LanternPayload::default();
    let sim = simulate_route("antigravity.google", &settings, &empty_lantern, true);
    assert_eq!(sim.rule_source, "pinned_exit_unmet");
}

#[test]
fn test_r5_100_config_stress_matrix() {
    let key = sample_key();
    let lantern = sample_lantern();
    let custom = vec![
        parse_custom_link("hy2://secret@hy.example.com:443?sni=hy.example.com#HyNode").unwrap(),
        parse_custom_link("socks5://u:p@1.2.3.4:1080#SocksNode").unwrap(),
    ];
    let formats = ["clash", "singbox", "xray_pc", "links"];
    let chains = [
        ChainMode::MasqueToLantern,
        ChainMode::LanternToMasque,
        ChainMode::Both,
        ChainMode::None,
    ];
    let routings = ["bypass_local", "global"];

    let mut count = 0usize;
    for fmt in formats {
        for chain in chains {
            for routing in routings {
                for pin in [false, true] {
                    let mut s = MixedSettings::default();
                    s.output_format = fmt.into();
                    s.chain_mode = chain;
                    s.routing_mode = routing.into();
                    s.exit_pin.enabled = pin;
                    s.exit_pin.lantern_tag = Some("vless-1".into());
                    s.tunnel.strict_exit_dns = pin;
                    let out = generate_mixed_config(Some(&key), &lantern, &custom, &s);
                    assert!(
                        out.validation.valid,
                        "Matrix failed at fmt={fmt} chain={chain:?} routing={routing} pin={pin}: {:?}",
                        out.validation.errors
                    );
                    assert!(
                        out.validation.score >= 80,
                        "Score too low ({}) at fmt={fmt} chain={chain:?}: {:?}",
                        out.validation.score,
                        out.validation.checks
                    );
                    count += 1;
                }
            }
        }
    }
    assert_eq!(count, 64);
}
