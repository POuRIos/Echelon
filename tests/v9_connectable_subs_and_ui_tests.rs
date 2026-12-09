use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use masque_lantern_studio::lantern::parse_lantern_config_json;
use masque_lantern_studio::masque::data::{resolve_nodes, sni_for_index, H2_VERIFIED_PORTS, SNIS};
use masque_lantern_studio::mixed::{compile_identity_bundle, generate_mixed_config};
use masque_lantern_studio::models::{
    LanternEntry, LanternPayload, MasqueKey, MasqueSettings, MixedSettings, UserIdentity,
};
use masque_lantern_studio::server::{build_router, AppState};
use masque_lantern_studio::storage::AppStorage;
use masque_lantern_studio::sync_util::lock_unpoison;
use masque_lantern_studio::validator::validate_output;
use serde_json::{json, Value};
use tower::ServiceExt;

fn sample_key() -> MasqueKey {
    MasqueKey {
        id: "k-v9".into(),
        label: "v9-key".into(),
        private_key: "MHcCAQEEIEt21YUsVq0QON4KWFfcMOnIO+wVIWk4JXdwkZKLrpPhoAoGCCqGSM49AwEHoUQDQgAEcPkYWU6FKDDJ3p/Tjan0dgNP8mG5NIXc7QwOlJvJFtI/S1n5zaArzb0WQUOSHmXikGCGKnGACo2OTRWqm29Kzg==".into(),
        endpoint_pub_key: "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEIaU7MToJm9NKp8YfGxR6r+/h4mcG7SxI8tsW8OR1A5tv/zCzVbCRRh2t87/kxnP6lAy0lkr7qYwu+ox+k3dr6w==".into(),
        ipv4: "172.16.0.2".into(),
        ipv6: "2606:4700:110:87be:9d29:e98f:cbb7:bd1c".into(),
        license: Some("5A8bpf20-H9GNI704-4p8wYy52".into()),
        access_token: None,
        created_at: "2026-12-06T00:00:00Z".into(),
        source: "test".into(),
    }
}

fn sample_raw_lantern_json() -> Value {
    json!({
        "ok": true,
        "source": "https://df.iantem.io/api/v1/config-new",
        "fetched_at": "2026-12-06T12:00:00Z",
        "detected": { "country": "IR" },
        "entries": [
            {
                "tag": "samizdat-1",
                "protocol": "samizdat",
                "host": "3.79.57.207",
                "port": 57587,
                "country_code": "DE",
                "country_name": "Germany",
                "flag": "🇩🇪",
                "name": "🇩🇪 Germany · Samizdat @configwireguard",
                "link": ""
            },
            {
                "tag": "vless-1",
                "protocol": "vless",
                "host": "108.129.238.69",
                "port": 443,
                "country_code": "DE",
                "country_name": "Germany",
                "flag": "🇩🇪",
                "name": "🇩🇪 Germany · Frankfurt @configwireguard",
                "link": "vless://fad6c240-14d0-47ce-9264-21c5f18689c1@108.129.238.69:443?encryption=none&type=tcp&flow=xtls-rprx-vision#stripped"
            },
            {
                "tag": "hy2-1",
                "protocol": "hysteria2x",
                "host": "172.234.98.27",
                "port": 31443,
                "country_code": "SE",
                "country_name": "Sweden",
                "flag": "🇸🇪",
                "name": "🇸🇪 Sweden · Stockholm @configwireguard",
                "link": "hysteria2://ffb7d3d02767e306bf9facc9ed4ec0e963d2a9371dd3b6b8378def9bbda2e9be@172.234.98.27:31443?#stripped"
            },
            {
                "tag": "ss-1",
                "protocol": "shadowsocks",
                "host": "18.130.7.16",
                "port": 443,
                "country_code": "GB",
                "country_name": "United Kingdom",
                "flag": "🇬🇧",
                "name": "🇬🇧 UK · London @configwireguard",
                "link": "ss://unpadded@18.130.7.16:443#stripped"
            }
        ],
        "singbox": {
            "options": {
                "outbounds": [
                    {
                        "type": "samizdat",
                        "tag": "samizdat-1",
                        "server": "3.79.57.207",
                        "server_port": 57587
                    },
                    {
                        "type": "vless",
                        "tag": "vless-1",
                        "server": "108.129.238.69",
                        "server_port": 443,
                        "uuid": "fad6c240-14d0-47ce-9264-21c5f18689c1",
                        "flow": "xtls-rprx-vision",
                        "tls": {
                            "enabled": true,
                            "server_name": "www.amazon.com",
                            "utls": { "enabled": true, "fingerprint": "chrome" },
                            "reality": { "enabled": true, "public_key": "ZODw0ijKEfbSpHjvQqTyYzsbLpnlnA3j9Io5PfmZ-Ts", "short_id": "abcd" }
                        }
                    },
                    {
                        "type": "hysteria2x",
                        "tag": "hy2-1",
                        "server": "172.234.98.27",
                        "server_port": 31443,
                        "obfs": { "type": "salamander", "password": "sal-secret" },
                        "password": "ffb7d3d02767e306bf9facc9ed4ec0e963d2a9371dd3b6b8378def9bbda2e9be",
                        "tls": { "enabled": true, "server_name": "api.push.apple.com", "certificate": "PEM" }
                    },
                    {
                        "type": "shadowsocks",
                        "tag": "ss-1",
                        "server": "18.130.7.16",
                        "server_port": 443,
                        "method": "2022-blake3-chacha20-poly1305",
                        "password": "Cg2Dw4OhdBZhqbeO9ZTA3g/Gk/AvsrYZGhAJeGnQIx4="
                    }
                ]
            }
        }
    })
}

#[test]
fn test_v9_masque_defaults_sni_consistency_and_h2_ports() {
    let ms = MasqueSettings::default();
    assert_eq!(ms.sni, "consumer-masque.cloudflareclient.com");
    assert_eq!(ms.endpoint, "all3");
    assert_eq!(ms.port, "random");
    assert_eq!(SNIS[0].0, "consumer-masque.cloudflareclient.com");

    // sni_for_index never rotates to decoy domains
    for i in 0..5 {
        assert_eq!(
            sni_for_index("consumer-masque.cloudflareclient.com", i, 5),
            "consumer-masque.cloudflareclient.com"
        );
        assert_eq!(
            sni_for_index("", i, 5),
            "consumer-masque.cloudflareclient.com"
        );
    }

    // H2 random ports exclude TCP-dead 4500
    assert!(!H2_VERIFIED_PORTS.contains(&"4500"));
    let mut ms_rnd = MasqueSettings::default();
    ms_rnd.mode = "h2".into();
    ms_rnd.endpoint = "rnd4".into();
    ms_rnd.port = "random".into();
    ms_rnd.count = 10;
    let nodes = resolve_nodes(&ms_rnd);
    assert!(nodes.iter().all(|n| n.port != "4500"));

    // Validator warns if decoy SNI is used
    let clash_decoy = generate_mixed_config(
        Some(&sample_key()),
        &LanternPayload::default(),
        &[],
        &MixedSettings {
            include_masque: true,
            include_lantern: false,
            output_format: "clash".into(),
            masque: MasqueSettings {
                sni: "tgju.org".into(),
                ..MasqueSettings::default()
            },
            ..MixedSettings::default()
        },
    );
    assert!(clash_decoy
        .validation
        .warnings
        .iter()
        .any(|w| w.contains("consumer-masque.cloudflareclient.com")));
}

#[test]
fn test_v9_lantern_reconstructs_full_vless_hy2_ss_links_and_drops_samizdat() {
    let payload = parse_lantern_config_json(&sample_raw_lantern_json()).unwrap();
    assert_eq!(payload.entries.len(), 4);
    // links excludes samizdat
    assert_eq!(payload.links.len(), 3);
    assert!(!payload.links.iter().any(|l| l.contains("samizdat")));

    let vless_link = &payload.entries[1].link;
    assert!(vless_link.starts_with("vless://fad6c240-14d0-47ce-9264-21c5f18689c1@108.129.238.69:443?"));
    assert!(vless_link.contains("security=reality"));
    assert!(vless_link.contains("pbk=ZODw0ijKEfbSpHjvQqTyYzsbLpnlnA3j9Io5PfmZ-Ts"));
    assert!(vless_link.contains("sni=www.amazon.com"));
    assert!(vless_link.contains("fp=chrome"));
    assert!(!vless_link.contains("@configwireguard"));

    let hy2_link = &payload.entries[2].link;
    assert!(hy2_link.starts_with("hysteria2://"));
    assert!(hy2_link.contains("obfs=salamander"));
    assert!(hy2_link.contains("obfs-password=sal-secret"));
    assert!(hy2_link.contains("sni=api.push.apple.com"));
    assert!(hy2_link.contains("insecure=1"));

    let ss_link = &payload.entries[3].link;
    assert!(ss_link.starts_with("ss://"));
    let b64_part = ss_link.split("://").nth(1).unwrap().split('@').next().unwrap();
    assert_eq!(b64_part.len() % 4, 0);
}

#[test]
fn test_v9_adblock_clash_domain_behavior_singbox_std_xray_inbounds_and_links_std() {
    let lantern = parse_lantern_config_json(&sample_raw_lantern_json()).unwrap();
    let key = sample_key();
    let mut ms = MixedSettings::default();
    ms.ad_block = true;
    ms.adblock.providers = vec![
        "category_ads".into(),
        "iran_persian_ads".into(),
        "malware_phishing".into(),
        "cryptominers".into(),
        "loyalsoldier_reject".into(),
    ];

    // 1. Clash: Iran-clash-rules & Loyalsoldier use behavior: domain, ai_domain uses behavior: classical
    ms.output_format = "clash".into();
    let clash = generate_mixed_config(Some(&key), &lantern, &[], &ms);
    assert!(clash.validation.valid, "Clash errors: {:?}", clash.validation.errors);
    for line in clash.text.lines() {
        if line.contains("ab_iran_persian_ads:")
            || line.contains("ab_malware_phishing:")
            || line.contains("ab_phishing:")
            || line.contains("ab_cryptominers:")
            || line.contains("ab_loyalsoldier_reject:")
        {
            assert!(line.contains("behavior: domain"), "Expected behavior: domain in: {line}");
        }
        if line.contains("ai_domain:") {
            assert!(line.contains("behavior: classical"), "Expected behavior: classical in: {line}");
        }
    }

    // 2. singbox_std omits Hiddify-only type: masque while singbox retains it
    ms.output_format = "singbox_std".into();
    let sb_std = generate_mixed_config(Some(&key), &lantern, &[], &ms);
    assert!(sb_std.validation.valid, "singbox_std errors: {:?}", sb_std.validation.errors);
    let sb_std_json: Value = serde_json::from_str(&sb_std.text).unwrap();
    let obs = sb_std_json["outbounds"].as_array().unwrap();
    assert!(!obs.iter().any(|o| o["type"] == "masque"));
    assert!(obs.iter().any(|o| o["type"] == "vless"));

    ms.output_format = "singbox".into();
    let sb_hid = generate_mixed_config(Some(&key), &lantern, &[], &ms);
    let sb_hid_json: Value = serde_json::from_str(&sb_hid.text).unwrap();
    assert!(sb_hid_json["outbounds"].as_array().unwrap().iter().any(|o| o["type"] == "masque"));

    // 3. xray_pc includes inbounds and no geosite:category-ads-all crash dependency
    ms.output_format = "xray_pc".into();
    let xray = generate_mixed_config(Some(&key), &lantern, &[], &ms);
    assert!(xray.validation.valid);
    assert!(!xray.text.contains("geosite:category-ads-all"));
    let xray_json: Value = serde_json::from_str(&xray.text).unwrap();
    assert!(xray_json["inbounds"].as_array().unwrap().len() >= 2);

    // 4. links_std_b64 omits masque://; links_b64 puts standard links before masque://
    ms.output_format = "links_std_b64".into();
    let lstd = generate_mixed_config(Some(&key), &lantern, &[], &ms);
    let dec_std = String::from_utf8(STANDARD.decode(lstd.text.trim()).unwrap()).unwrap();
    assert!(dec_std.contains("vless://"));
    assert!(!dec_std.contains("masque://"));

    ms.output_format = "links_b64".into();
    let lfull = generate_mixed_config(Some(&key), &lantern, &[], &ms);
    let dec_full = String::from_utf8(STANDARD.decode(lfull.text.trim()).unwrap()).unwrap();
    let first_line = dec_full.lines().next().unwrap();
    assert!(first_line.starts_with("vless://") || first_line.starts_with("hysteria2://") || first_line.starts_with("ss://"));
    assert!(dec_full.contains("masque://"));
    let _ = validate_output("links_b64", &lfull.text, 1);
}

#[test]
fn test_v9_storage_migrates_legacy_tgju_sni() {
    let dir = std::env::temp_dir().join(format!("mls_v9_mig_{}", uuid::Uuid::new_v4()));
    let storage = AppStorage::with_dir(dir.clone());
    let mut ms = MixedSettings::default();
    ms.masque.sni = "tgju.org".into();
    storage.save_mixed_settings(&ms).unwrap();

    let mut id = UserIdentity {
        id: "id-1".into(),
        name: "Pori".into(),
        slug: "pori".into(),
        token: "tok123".into(),
        enabled: true,
        note: String::new(),
        created_at: "2026-12-03T00:00:00Z".into(),
        updated_at: "2026-12-03T00:00:00Z".into(),
        expires_at: None,
        masque_key_id: None,
        mixed_settings: ms.clone(),
        selected_custom_ids: vec![],
        compiled_servers: vec![],
        compiled_clash: String::new(),
        compiled_singbox: String::new(),
        compiled_singbox_std: String::new(),
        compiled_xray: String::new(),
        compiled_links: String::new(),
        compiled_links_std: String::new(),
        last_compiled_at: None,
        sub_hits: 0,
        revision: 1,
        compiled_fingerprint: "old".into(),
        last_accessed_at: None,
        last_client_ua: None,
    };
    compile_identity_bundle(&mut id, Some(&sample_key()), &LanternPayload::default(), &[]);
    storage.save_identities(&[id]).unwrap();

    let loaded_ms = storage.load_mixed_settings();
    assert_eq!(loaded_ms.masque.sni, "consumer-masque.cloudflareclient.com");
    let loaded_ids = storage.load_identities();
    assert_eq!(
        loaded_ids[0].mixed_settings.masque.sni,
        "consumer-masque.cloudflareclient.com"
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn test_v9_smart_ua_routing_headers_and_ui_assets() {
    let dir = std::env::temp_dir().join(format!("mls_v9_srv_{}", uuid::Uuid::new_v4()));
    let storage = AppStorage::with_dir(dir.clone());
    let state = AppState::new_with_storage(storage, None, None);
    state.add_or_activate_key(sample_key());
    {
        let mut ms = lock_unpoison(&state.last_mixed_settings);
        ms.include_masque = true;
        ms.include_lantern = true;
        ms.include_custom = false;
    }
    // Seed a custom node so standard links are present even without network
    {
        let mut cns = lock_unpoison(&state.custom_nodes);
        let lp = parse_lantern_config_json(&sample_raw_lantern_json()).unwrap();
        for e in lp.entries.into_iter().filter(|x| !x.link.is_empty()) {
            cns.push(masque_lantern_studio::models::CustomNode {
                id: e.tag,
                name: e.name,
                protocol: e.protocol,
                link: e.link,
                host: e.host,
                port: e.port.parse().unwrap_or(443),
                parsed_outbound: e.raw_outbound,
                added_at: "2026-12-06T00:00:00Z".into(),
                enabled: true,
                sub_id: None,
                entry_proxy: None,
            });
        }
    }
    {
        let mut ms = lock_unpoison(&state.last_mixed_settings);
        ms.include_custom = true;
        ms.include_lantern = false;
    }

    let app = build_router(state);

    // 1. sing-box UA -> singbox_std (no type: masque) + inline Content-Disposition
    let r_sb = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/sub?mode=mixed&format=auto")
                .header(header::USER_AGENT, "NekoBox/1.3.0 sing-box/1.14")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_sb.status(), StatusCode::OK);
    let disp_sb = r_sb
        .headers()
        .get(header::CONTENT_DISPOSITION)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(disp_sb.starts_with("inline;"), "Expected inline, got {disp_sb}");
    let body_sb = String::from_utf8(
        axum::body::to_bytes(r_sb.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(!body_sb.contains("\"type\": \"masque\""));

    // 2. Hiddify UA -> Hiddify singbox (contains type: masque)
    let r_hid = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/sub?mode=mixed&format=auto")
                .header(header::USER_AGENT, "HiddifyNext/2.5.7")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let body_hid = String::from_utf8(
        axum::body::to_bytes(r_hid.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(body_hid.contains("\"type\": \"masque\""));

    // 3. v2rayNG UA -> links_std_b64 (valid vless://, no masque://)
    let r_v2 = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/sub?mode=mixed&format=auto")
                .header(header::USER_AGENT, "v2rayNG/1.9.10")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let b64_v2 = String::from_utf8(
        axum::body::to_bytes(r_v2.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    let dec_v2 = String::from_utf8(STANDARD.decode(b64_v2.trim()).unwrap()).unwrap();
    assert!(dec_v2.contains("vless://"));
    assert!(!dec_v2.contains("masque://"));

    // 4. Download route returns attachment
    let r_dl = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/download/mixed?format=clash")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let disp_dl = r_dl
        .headers()
        .get(header::CONTENT_DISPOSITION)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(disp_dl.starts_with("attachment;"));

    // 5. UI v9.0 flagship assets check
    let html = include_str!("../src/ui/index.html");
    let css = include_str!("../src/ui/styles.css");
    let js = include_str!("../src/ui/app.js");
    assert!(html.contains("mixCompatStrip"));
    assert!(html.contains("mixLiveTestBtn"));
    assert!(html.contains("v9.0") || html.contains("v10.0") || html.contains("v1.0") || html.contains("v1.1"));
    assert!(css.contains(".ico3d"));
    assert!(css.contains("lgAuroraDrift"));
    assert!(css.contains("--lg-rx"));
    assert!(css.contains(".lg-cursor-lens.dimmed"));
    assert!(!css.contains("@supports (backdrop-filter: url(#lg-lens-refract))"));
    assert!(js.contains("renderCompatibilityStrip"));
    assert!(js.contains("runLiveTunnelTest"));
    assert!(js.contains("updateProximityWave"));
    assert!(js.contains("/sub?mode=lantern&format=singbox\" + subTokenParam()"));

    let _ = std::fs::remove_dir_all(dir);
}

#[allow(dead_code)]
fn _keep_lantern_entry_import(_: LanternEntry) {}
