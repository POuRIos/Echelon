use axum::body::{to_bytes, Body};
use axum::http::{header, Method, Request, StatusCode};
use masque_lantern_studio::{
    lantern::parse_custom_link,
    masque::{
        data::{
            is_verified_white_sni, single_endpoints, sni_catalog, sni_for_index, AUTO_PATTNG_SNI,
            PATTNG_BYPASS_SNIS, SNIS,
        },
        generator::generate_masque_config,
    },
    models::{
        AdBlockSettings, CustomNode, ExitPinSettings, LanternPayload, MasqueKey, MasqueSettings,
        MixedSettings, PsiphonSettings, SniSpoofSettings,
    },
    server::{build_router, AppState},
    storage::AppStorage,
    vpn::{build_vpn_clash_config, VpnConnectRequest},
};
use serde_json::{json, Value};
use std::path::Path;
use std::process::Command;
use tower::ServiceExt;

fn sample_key() -> MasqueKey {
    MasqueKey {
        id: "k-v14".into(),
        label: "PattNG-Key".into(),
        private_key: "MHcCAQEEIEt21YUsVq0QON4KWFfcMOnIO+wVIWk4JXdwkZKLrpPhoAoGCCqGSM49AwEHoUQDQgAEcPkYWU6FKDDJ3p/Tjan0dgNP8mG5NIXc7QwOlJvJFtI/S1n5zaArzb0WQUOSHmXikGCGKnGACo2OTRWqm29Kzg==".into(),
        endpoint_pub_key: "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEIaU7MToJm9NKp8YfGxR6r+/h4mcG7SxI8tsW8OR1A5tv/zCzVbCRRh2t87/kxnP6lAy0lkr7qYwu+ox+k3dr6w==".into(),
        ipv4: "172.16.0.2".into(),
        ipv6: "2606:4700:110::2".into(),
        license: None,
        access_token: None,
        created_at: "2026-12-09T00:00:00Z".into(),
        source: "test".into(),
    }
}

async fn body_json(resp: axum::response::Response) -> Value {
    let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    serde_json::from_slice(&bytes).unwrap_or_else(|_| json!({}))
}

#[test]
fn test_v1_4_pattng_sni_catalog_and_invariants() {
    assert_eq!(SNIS[0].0, "consumer-masque.cloudflareclient.com");
    assert!(!is_verified_white_sni("tgju.org"));
    assert_eq!(PATTNG_BYPASS_SNIS.len(), 30);
    for req_sni in [
        "chatgpt.com",
        "www.chatgpt.com",
        "chat.openai.com",
        "ws.chatgpt.com",
        "android.chat.openai.com",
        "tcr9i.chat.openai.com",
        "openai.com",
        "grok.com",
        "chess.com",
        "cloudflareinsights.com",
        "github.com",
        "elsevier.com",
    ] {
        assert!(
            PATTNG_BYPASS_SNIS.contains(&req_sni),
            "Missing PattNG SNI: {req_sni}"
        );
    }

    let cat = sni_catalog();
    assert!(cat
        .iter()
        .any(|c| c.domain == "chatgpt.com" && c.tier == "pattng_bypass"));
    assert!(single_endpoints().iter().any(|e| e.0 == "162.159.198.75"));

    let s0 = sni_for_index(AUTO_PATTNG_SNI, 0, 3);
    let s1 = sni_for_index(AUTO_PATTNG_SNI, 1, 3);
    assert_ne!(s0, s1);
    assert!(PATTNG_BYPASS_SNIS.contains(&s0.as_str()));
}

#[test]
fn test_v1_4_aether_uri_parse_and_generate_roundtrip() {
    let hostless = "aether://?protocol=masque&scan=balanced&ip=v4&transport=h2&sni=openai.com&fingerprint=firefox#%DB%8C%DA%A9%20%D9%86%D8%A7%D9%85%20%D8%AF%D9%84%D8%AE%D9%88%D8%A7%D9%87";
    let n1 = parse_custom_link(hostless).expect("hostless aether:// must parse");
    assert_eq!(n1.protocol, "masque");
    let ob1 = n1.parsed_outbound.as_ref().unwrap();
    assert_eq!(ob1["type"], "aether_masque");
    assert_eq!(ob1["sni"], "openai.com");
    assert_eq!(ob1["fingerprint"], "firefox");
    assert_eq!(ob1["transport"], "h2");
    assert_eq!(n1.name, "یک نام دلخواه");

    let explicit = "aether://162.159.198.75:443?protocol=masque&scan=balanced&ip=both&transport=h2&fingerprint=firefox&masque_sni=chatgpt.com#Aether%20%3E%20masq";
    let n2 = parse_custom_link(explicit).expect("explicit host:port aether:// must parse");
    assert_eq!(n2.host, "162.159.198.75");
    assert_eq!(n2.port, 443);
    let ob2 = n2.parsed_outbound.as_ref().unwrap();
    assert_eq!(ob2["sni"], "chatgpt.com");
    assert_eq!(ob2["ip_mode"], "both");
    assert_eq!(n2.name, "Aether > masq");

    let key = sample_key();
    let mut ms = MasqueSettings::default();
    ms.client = "aether".into();
    ms.sni = "chatgpt.com".into();
    ms.fingerprint = "firefox".into();
    ms.count = 2;
    let out = generate_masque_config(&key, &ms);
    assert!(out.validation.valid);
    assert!(out.text.contains("aether://"));
    assert!(out.text.contains("fingerprint=firefox"));
    assert!(out.text.contains("masque_sni=chatgpt.com"));
}

#[test]
fn test_v1_4_subchain_and_aether_mihomo_validation() {
    let key = sample_key();
    let mut ms = MasqueSettings::default();
    ms.sni = "chatgpt.com".into();
    ms.fingerprint = "firefox".into();
    ms.count = 1;

    let aether_node = parse_custom_link(
        "aether://162.159.198.75:443?protocol=masque&transport=h2&fingerprint=firefox&masque_sni=openai.com#AetherNode",
    )
    .unwrap();
    let chained_node = CustomNode {
        id: "fs1".into(),
        name: "FreeSocks-WS".into(),
        protocol: "vless".into(),
        link: "vless://11111111-1111-1111-1111-111111111111@104.16.132.229:443?security=tls&type=ws#FreeSocks-WS".into(),
        host: "104.16.132.229".into(),
        port: 443,
        parsed_outbound: Some(json!({
            "type": "vless",
            "tag": "FreeSocks-WS",
            "server": "104.16.132.229",
            "server_port": 443,
            "uuid": "11111111-1111-1111-1111-111111111111",
            "tls": { "enabled": true, "server_name": "chatgpt.com" },
            "transport": { "type": "ws", "path": "/ws", "headers": { "Host": "chatgpt.com" } }
        })),
        added_at: "2026-12-09T00:00:00Z".into(),
        enabled: true,
        sub_id: Some("sub_1".into()),
        entry_proxy: Some("AUTO:MASQUE-H2".into()),
    };

    let mixed = MixedSettings {
        adblock: AdBlockSettings::default(),
        sni_spoof: SniSpoofSettings::default(),
        exit_pin: ExitPinSettings::default(),
        psiphon: PsiphonSettings::default(),
        ..MixedSettings::default()
    };
    let req = VpnConnectRequest {
        mode: "local_only".into(),
        routing_mode: "rule".into(),
        ..Default::default()
    };

    let built = build_vpn_clash_config(
        Some(&key),
        &LanternPayload::default(),
        &[aether_node, chained_node],
        &mixed,
        &req,
        "local_only",
        "rule",
        29080,
        29090,
    )
    .unwrap();

    assert!(built.yaml.contains("client-fingerprint: \"firefox\""));
    assert!(built.yaml.contains("dialer-proxy: \""));
    assert!(built.servers.iter().any(|s| s.group == "SubChain"));
    assert!(built
        .servers
        .iter()
        .any(|s| s.name.contains("AetherNode") && s.group == "MASQUE"));

    let mihomo_exe = Path::new(r"D:\Program Files\V2RayN\bin\mihomo\mihomo.exe");
    if mihomo_exe.exists() {
        let tmp_yaml = std::env::temp_dir().join(format!(
            "aetherglass_v14_mihomo_{}.yaml",
            std::process::id()
        ));
        std::fs::write(&tmp_yaml, &built.yaml).unwrap();
        let out = Command::new(mihomo_exe)
            .args(["-t", "-f", tmp_yaml.to_str().unwrap()])
            .output()
            .expect("run mihomo -t -f");
        let _ = std::fs::remove_file(&tmp_yaml);
        assert!(
            out.status.success(),
            "mihomo -t -f failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[tokio::test]
async fn test_v1_4_api_endpoints_ipv6_preset_and_subscriptions() {
    let dir = std::env::temp_dir().join(format!("ag_v14_api_{}", uuid::Uuid::new_v4()));
    let state = AppState::new_with_storage(AppStorage::with_dir(dir.clone()), None, None);
    let app = build_router(state);

    let r_v6 = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/network/ipv6-check")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_v6.status(), StatusCode::OK);
    let j_v6 = body_json(r_v6).await;
    assert_eq!(j_v6["ok"], true);
    assert!(j_v6.get("ipv6_available").is_some());

    let r_preset = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/masque/apply-bypass-preset")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "sni": "chatgpt.com", "fingerprint": "firefox", "mode": "h2" })
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_preset.status(), StatusCode::OK);
    let j_pre = body_json(r_preset).await;
    assert_eq!(j_pre["masque"]["sni"], "chatgpt.com");
    assert_eq!(j_pre["masque"]["fingerprint"], "firefox");
    assert_eq!(j_pre["masque"]["mode"], "h2");

    // SSRF block on loopback sub URL
    let r_ssrf = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/subscriptions")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "name": "BadLocal", "url": "http://127.0.0.1:8080/sub" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_ssrf.status(), StatusCode::BAD_REQUEST);

    // Anti-CSRF block on foreign Origin
    let r_csrf = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/subscriptions")
                .header(header::ORIGIN, "https://evil.example")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "name": "FreeSocks", "url": "https://freesocks.org/sub" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_csrf.status(), StatusCode::FORBIDDEN);

    // Valid subscription CRUD
    let r_create = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/subscriptions")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "name": "FreeSocks Iran-WS",
                        "url": "https://freesocks.org/sub/demo",
                        "mirror_urls": ["https://mirror.freesocks.org/sub/demo"],
                        "entry_proxy": "AUTO:MASQUE-H2",
                        "preferred_sni": "chatgpt.com"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_create.status(), StatusCode::OK);
    let j_cr = body_json(r_create).await;
    let id = j_cr["subscription"]["id"].as_str().unwrap().to_string();
    assert_eq!(j_cr["subscriptions"].as_array().unwrap().len(), 1);

    let r_del = app
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(format!("/api/subscriptions/{id}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_del.status(), StatusCode::OK);
    let j_del = body_json(r_del).await;
    assert_eq!(j_del["subscriptions"].as_array().unwrap().len(), 0);

    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn test_v1_4_ui_pattng_and_chained_sub_hooks() {
    let html = include_str!("../src/ui/index.html");
    let css = include_str!("../src/ui/styles.css");
    let js = include_str!("../src/ui/app.js");

    assert!(!html.contains("v1.3.0"));
    assert!(html.contains("id=\"vpnPattngCard\""));
    assert!(html.contains("id=\"vpnIpv6Badge\""));
    assert!(html.contains("id=\"vpnChainedSubForm\""));
    assert!(html.contains("id=\"mFingerprint\""));
    assert!(html.contains("id=\"mCopyAetherBtn\""));
    assert!(html.contains("id=\"extSubViaVpnChk\""));
    assert!(html.contains("data-vsfilter=\"SubChain\""));
    assert!(css.contains(".pattng-sni-chip"));
    assert!(css.contains(".sub-chain-row"));
    assert!(js.contains("/api/network/ipv6-check"));
    assert!(js.contains("/api/masque/apply-bypass-preset"));
    assert!(js.contains("/api/subscriptions"));
}

#[tokio::test]
async fn test_v1_4_strict_full_menu_audit_and_backup_subscriptions() {
    let css = include_str!("../src/ui/styles.css");
    let js = include_str!("../src/ui/app.js");

    assert!(css.contains(".app-shell.sidebar-collapsed .rail-actions { display: flex; flex-direction: column;"));
    assert!(css.contains(".app-shell.sidebar-collapsed .nav-btn { justify-content: center; padding: 6px; width: 46px; height: 46px; margin-inline: auto; }"));
    assert!(js.contains("function safeAsync(fn)"));
    assert!(js.contains("let activeInputCancel = null;"));
    assert!(js.contains("ms.masque.mahsa_fmt"));
    assert!(js.contains("ms.masque.noise !== undefined"));
    assert!(js.contains("ms.masque.mtu"));
    assert!(js.contains("ms.masque.keep_alive"));
    assert!(js.contains("ms.masque.node_name"));
    assert!(js.contains("$(\"sLang\").addEventListener(\"change\""));
    assert!(js.contains("$(\"sUiScale\").addEventListener(\"change\""));
    assert!(!js.contains("ms.masque.sni === \"tgju.org\""));

    let dir = std::env::temp_dir().join(format!("ag_v14_audit_bak_{}", uuid::Uuid::new_v4()));
    let state = AppState::new_with_storage(AppStorage::with_dir(dir.clone()), None, None);
    let app = build_router(state);

    let r_sub = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/subscriptions")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "name": "FreeSocks Backup Check",
                        "url": "https://freesocks.org/sub/backup",
                        "entry_proxy": "AUTO:MASQUE-H2",
                        "preferred_sni": "chatgpt.com"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_sub.status(), StatusCode::OK);
    let sub_id = body_json(r_sub).await["subscription"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    let r_exp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/backup/export")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_exp.status(), StatusCode::OK);
    let backup = body_json(r_exp).await["backup"].clone();
    assert_eq!(backup["subscriptions"].as_array().unwrap().len(), 1);

    let _ = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(format!("/api/subscriptions/{sub_id}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    let r_imp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/backup/import")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(backup.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_imp.status(), StatusCode::OK);

    let r_list = app
        .oneshot(
            Request::builder()
                .uri("/api/subscriptions")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let j_list = body_json(r_list).await;
    assert_eq!(j_list["subscriptions"].as_array().unwrap().len(), 1);
    assert_eq!(
        j_list["subscriptions"][0]["name"],
        "FreeSocks Backup Check"
    );

    let _ = std::fs::remove_dir_all(dir);
}
