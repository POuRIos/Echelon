use axum::body::Body;
use axum::http::{Request, StatusCode};
use masque_lantern_studio::mixed::{
    apply_sni_spoof_clash, apply_sni_spoof_singbox, apply_sni_spoof_xray,
};
use masque_lantern_studio::models::{
    CustomNode, LanternEntry, LanternPayload, MasqueKey, MixedSettings, SniSpoofSettings,
};
use masque_lantern_studio::server::{build_router, AppState};
use masque_lantern_studio::storage::AppStorage;
use masque_lantern_studio::vpn::{build_vpn_clash_config, VpnConnectRequest};
use masque_lantern_studio::win_native::generate_app_icon_rgba;
use serde_json::{json, Value};
use tower::ServiceExt;

fn sample_key() -> MasqueKey {
    MasqueKey {
        id: "k-v1".into(),
        label: "v1-key".into(),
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
fn test_v1_embedded_app_icon_64x64() {
    let (rgba, w, h) = generate_app_icon_rgba();
    assert_eq!(w, 64);
    assert_eq!(h, 64);
    assert_eq!(rgba.len(), (64 * 64 * 4) as usize);
    assert!(rgba.iter().any(|&b| b > 0));
}

#[test]
fn test_v1_sni_spoof_clash_singbox_and_xray() {
    let spoof = SniSpoofSettings {
        enabled: true,
        spoof_sni: "www.cloudflare.com".into(),
        replace_sni: true,
        tls_fragment: true,
        record_fragment: true,
        padding_noise: true,
        utls_fingerprint: "chrome".into(),
        fragment_length: "24-64".into(),
        fragment_interval: "8-15".into(),
        allow_insecure: true,
        apply_to_masque: true,
        apply_to_proxies: true,
        ..Default::default()
    };

    // 1. Clash YAML
    let clash_in = r#"proxies:
  - name: "vless-test"
    type: vless
    server: 1.2.3.4
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    tls: true
    servername: old.example.com
    sni: old.example.com

proxy-groups:
  - name: "PROXY"
    type: select
    proxies: ["vless-test"]
"#
    .to_string();
    let clash_out = apply_sni_spoof_clash(clash_in, &spoof);
    assert!(clash_out.contains("sni: www.cloudflare.com") || clash_out.contains("sni: \"www.cloudflare.com\""));
    assert!(clash_out.contains("client-fingerprint: chrome") || clash_out.contains("client-fingerprint: \"chrome\""));
    assert!(clash_out.contains("tls-fragment: true"));
    assert!(clash_out.contains("record-fragment: true"));
    assert!(clash_out.contains("skip-cert-verify: true"));

    // 2. sing-box outbounds
    let mut sb_obs = vec![
        json!({ "type": "direct", "tag": "direct" }),
        json!({
            "type": "vless",
            "tag": "node-1",
            "server": "1.2.3.4",
            "server_port": 443,
            "tls": { "enabled": true, "server_name": "old.example.com" }
        }),
    ];
    apply_sni_spoof_singbox(&mut sb_obs, &spoof);
    assert_eq!(sb_obs[1]["tls"]["server_name"], "www.cloudflare.com");
    assert_eq!(sb_obs[1]["tls"]["utls"]["fingerprint"], "chrome");
    assert_eq!(sb_obs[1]["tls"]["fragment"], true);
    assert_eq!(sb_obs[1]["tls"]["record_fragment"], true);
    assert_eq!(sb_obs[1]["tls"]["insecure"], true);

    // 3. Xray outbounds (must preserve existing Chain VPN dialerProxy)
    let mut xray_obs = vec![
        json!({
            "tag": "direct-vless",
            "protocol": "vless",
            "streamSettings": {
                "network": "ws",
                "security": "tls",
                "tlsSettings": { "serverName": "old.example.com" }
            }
        }),
        json!({
            "tag": "chained-vless",
            "protocol": "vless",
            "streamSettings": {
                "network": "tcp",
                "security": "tls",
                "tlsSettings": { "serverName": "exit.example.com" },
                "sockopt": { "dialerProxy": "front-masque" }
            }
        }),
    ];
    apply_sni_spoof_xray(&mut xray_obs, &spoof);
    assert_eq!(xray_obs[0]["streamSettings"]["tlsSettings"]["serverName"], "www.cloudflare.com");
    assert_eq!(xray_obs[0]["streamSettings"]["tlsSettings"]["fingerprint"], "chrome");
    assert_eq!(xray_obs[0]["streamSettings"]["sockopt"]["dialerProxy"], "sni-fragment");
    assert_eq!(xray_obs[1]["streamSettings"]["sockopt"]["dialerProxy"], "front-masque");
    assert!(xray_obs.iter().any(|o| o["tag"] == "sni-fragment" && o["protocol"] == "freedom"));
}

#[test]
fn test_v1_vpn_clash_config_chain_and_tun() {
    let key = sample_key();
    let custom = vec![CustomNode {
        id: "c1".into(),
        name: "Germany-VLESS".into(),
        protocol: "vless".into(),
        link: "vless://11111111-1111-1111-1111-111111111111@de.example.com:443?security=tls&type=ws#DE".into(),
        host: "de.example.com".into(),
        port: 443,
        parsed_outbound: Some(json!({
            "type": "vless",
            "tag": "de",
            "server": "de.example.com",
            "server_port": 443,
            "uuid": "11111111-1111-1111-1111-111111111111",
            "tls": { "enabled": true, "server_name": "de.example.com" }
        })),
        added_at: "2026-12-07T00:00:00Z".into(),
        enabled: true,
        sub_id: None,
        entry_proxy: None,
    }];
    let lantern = LanternPayload {
        entries: vec![LanternEntry {
            kind: "vless".into(),
            tag: "lan-1".into(),
            protocol: "vless".into(),
            host: "1.2.3.4".into(),
            port: "443".into(),
            country_code: "NL".into(),
            country_name: "Netherlands".into(),
            flag: "🇳🇱".into(),
            city: "Amsterdam".into(),
            name: "NL-Fast@lantern".into(),
            link: String::new(),
            raw_outbound: Some(json!({
                "type": "vless",
                "tag": "lan-1",
                "server": "1.2.3.4",
                "server_port": 443,
                "uuid": "11111111-1111-1111-1111-111111111111",
                "tls": { "enabled": true, "server_name": "1.2.3.4" }
            })),
        }],
        ..Default::default()
    };

    let mut ms = MixedSettings::default();
    ms.sni_spoof.enabled = true;
    ms.sni_spoof.tls_fragment = true;

    let req = VpnConnectRequest {
        server_name: Some("MASQUE-1".into()),
        mode: "tun".into(),
        routing_mode: "rule".into(),
        chain_enabled: true,
        chain_front_name: Some("MASQUE-1".into()),
        chain_exit_name: Some("Custom | Germany-VLESS".into()),
        mixed_port: 17895,
        allow_lan: false,
        auto_failover: true,
        exit_pin_country: None,
        ..Default::default()
    };

    let built = build_vpn_clash_config(
        Some(&key),
        &lantern,
        &custom,
        &ms,
        &req,
        "tun",
        "rule",
        17895,
        19095,
    )
    .unwrap();

    assert!(built.chain_active);
    assert!(built.yaml.contains("tun:\n  enable: true"));
    assert!(built.yaml.contains("mixed-port: 17895"));
    assert!(built.yaml.contains("external-controller: 127.0.0.1:19095"));
    assert!(built.yaml.contains("dialer-proxy:"));
    assert!(built.yaml.contains("tls-fragment: true"));
    assert!(built.yaml.contains("Lantern | NL-Fast"));
    assert!(!built.yaml.contains("@lantern"));
}

#[tokio::test]
async fn test_v1_brand_routes_vpn_endpoints_and_ui_assets() {
    let dir = std::env::temp_dir().join(format!("mls_v1_test_{}", uuid::Uuid::new_v4()));
    let state = AppState::new_with_storage(AppStorage::with_dir(dir.clone()), None, None);
    let app = build_router(state);

    // 1. /logo.png & /favicon.ico
    let r_logo = app
        .clone()
        .oneshot(Request::builder().uri("/logo.png").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(r_logo.status(), StatusCode::OK);
    let b_logo = axum::body::to_bytes(r_logo.into_body(), usize::MAX).await.unwrap();
    assert_eq!(&b_logo[0..4], b"\x89PNG");

    let r_ico = app
        .clone()
        .oneshot(Request::builder().uri("/favicon.ico").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(r_ico.status(), StatusCode::OK);
    let b_ico = axum::body::to_bytes(r_ico.into_body(), usize::MAX).await.unwrap();
    assert_eq!(&b_ico[0..4], &[0, 0, 1, 0]);

    // 2. /api/vpn/status & /api/vpn/logs & /api/vpn/disconnect
    let r_st = app
        .clone()
        .oneshot(Request::builder().uri("/api/vpn/status").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(r_st.status(), StatusCode::OK);
    let j_st: Value = serde_json::from_slice(&axum::body::to_bytes(r_st.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert_eq!(j_st["ok"], true);
    assert_eq!(j_st["status"]["state"], "disconnected");

    let r_logs = app
        .clone()
        .oneshot(Request::builder().uri("/api/vpn/logs").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(r_logs.status(), StatusCode::OK);

    let r_disc = app
        .clone()
        .oneshot(Request::builder().method("POST").uri("/api/vpn/disconnect").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(r_disc.status(), StatusCode::OK);

    // 3. UI v1.0.0 assets check
    let html = include_str!("../src/ui/index.html");
    let css = include_str!("../src/ui/styles.css");
    let js = include_str!("../src/ui/app.js");
    assert!(html.contains("id=\"tab-vpn\""));
    assert!(html.contains("id=\"vpnPowerOrb\""));
    assert!(html.contains("/logo.png"));
    assert!(html.contains("id=\"sniSpoofCard\""));
    assert!(html.contains("id=\"lgWallpaper\""));
    assert!(html.contains("id=\"lg-pill-refract\""));
    assert!(css.contains(".vpn-orb"));
    assert!(css.contains(".lg-wallpaper"));
    assert!(css.contains("url(#lg-pill-refract)"));
    assert!(js.contains("initVpnPanel"));
    assert!(js.contains("/api/vpn/connect"));

    let _ = std::fs::remove_dir_all(dir);
}
