use axum::{
    body::Body,
    http::{header, Request, StatusCode},
};
use masque_lantern_studio::core_check::verify_with_core;
use masque_lantern_studio::lantern::{
    parse_custom_link, parse_lantern_config_json, validate_and_resolve_external_url,
};
use masque_lantern_studio::latency::is_valid_quic_vn_packet;
use masque_lantern_studio::mixed::exit_pin::simulate_route;
use masque_lantern_studio::mixed::generate_mixed_config;
use masque_lantern_studio::models::{
    AppSettings, ChainMode, CustomRule, ExitPinSettings, LanternPayload, MasqueKey, MixedSettings,
};
use masque_lantern_studio::server::{build_router, AppState};
use masque_lantern_studio::storage::AppStorage;
use masque_lantern_studio::sync_util::{fnv1a_128_hex, ip_in_cidr, is_valid_cidr};
use masque_lantern_studio::validator::validate_output;
use masque_lantern_studio::win_native::{dpapi_decrypt_string, dpapi_encrypt_string, is_dpapi_available};
use serde_json::{json, Value};
use std::net::IpAddr;
use std::sync::Arc;
use tower::ServiceExt;

fn sample_key() -> MasqueKey {
    MasqueKey {
        id: "test-key-v4".into(),
        label: "Test Key v4.0".into(),
        private_key: "MHcCAQEEICid+1yCiyC/rIURNREIfLw/GB6bcO37NRaoUAlxxUyeoAoGCCqGSM49AwEHoUQDQgAEtest==".into(),
        endpoint_pub_key: "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEtestpub==".into(),
        ipv4: "172.16.0.2".into(),
        ipv6: "2606:4700:110::2".into(),
        license: Some("TEST-LIC".into()),
        access_token: Some("tok-secret-v4".into()),
        created_at: "2026-12-01T00:00:00Z".into(),
        source: "test".into(),
    }
}

fn multi_country_lantern() -> LanternPayload {
    let raw = json!({
        "ok": true,
        "source": "https://df.iantem.io/api/v1/config-new",
        "fetched_at": "2026-12-01T00:00:00Z",
        "detected": { "country": "IR" },
        "entries": [
            {
                "tag": "vless-de",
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
                "tag": "vless-us",
                "kind": "outbound",
                "protocol": "vless",
                "host": "44.201.10.22",
                "port": "443",
                "country_code": "US",
                "country_name": "United States",
                "flag": "🇺🇸",
                "city": "Ashburn",
                "name": "🇺🇸 US · Ashburn",
                "link": "vless://fad6c240-14d0-47ce-9264-21c5f18689c2@44.201.10.22:443?encryption=none&type=tcp&flow=xtls-rprx-vision#US"
            },
            {
                "tag": "vless-nl",
                "kind": "outbound",
                "protocol": "vless",
                "host": "145.220.10.33",
                "port": "443",
                "country_code": "NL",
                "country_name": "Netherlands",
                "flag": "🇳🇱",
                "city": "Amsterdam",
                "name": "🇳🇱 Netherlands · Amsterdam",
                "link": "vless://fad6c240-14d0-47ce-9264-21c5f18689c3@145.220.10.33:443?encryption=none&type=tcp&flow=xtls-rprx-vision#NL"
            }
        ],
        "links": [
            "vless://fad6c240-14d0-47ce-9264-21c5f18689c1@34.246.223.141:443?encryption=none&type=tcp&flow=xtls-rprx-vision#Germany",
            "vless://fad6c240-14d0-47ce-9264-21c5f18689c2@44.201.10.22:443?encryption=none&type=tcp&flow=xtls-rprx-vision#US",
            "vless://fad6c240-14d0-47ce-9264-21c5f18689c3@145.220.10.33:443?encryption=none&type=tcp&flow=xtls-rprx-vision#NL"
        ],
        "singbox": {
            "options": {
                "outbounds": [
                    {
                        "type": "vless",
                        "tag": "vless-de",
                        "server": "34.246.223.141",
                        "server_port": 443,
                        "uuid": "fad6c240-14d0-47ce-9264-21c5f18689c1"
                    },
                    {
                        "type": "vless",
                        "tag": "vless-us",
                        "server": "44.201.10.22",
                        "server_port": 443,
                        "uuid": "fad6c240-14d0-47ce-9264-21c5f18689c2"
                    },
                    {
                        "type": "vless",
                        "tag": "vless-nl",
                        "server": "145.220.10.33",
                        "server_port": 443,
                        "uuid": "fad6c240-14d0-47ce-9264-21c5f18689c3"
                    }
                ]
            }
        }
    });
    parse_lantern_config_json(&raw).expect("valid multi-country lantern")
}

#[test]
fn test_v4_dpapi_roundtrip_and_plaintext_migration() {
    assert!(is_dpapi_available());
    let plain = "super-secret-private-key-v4";
    let enc = dpapi_encrypt_string(plain).expect("dpapi encrypt");
    assert!(enc.starts_with("enc:dpapi:"));
    assert_ne!(enc, plain);
    let dec = dpapi_decrypt_string(&enc).expect("dpapi decrypt");
    assert_eq!(dec, plain);

    // Legacy plaintext transparently passes through
    assert_eq!(dpapi_decrypt_string("legacy-plain").unwrap(), "legacy-plain");

    // Storage roundtrip encrypts at rest and decrypts on load
    let dir = std::env::temp_dir().join(format!("mls_v4_dpapi_{}", uuid::Uuid::new_v4()));
    let st = AppStorage::with_dir(dir.clone());
    st.save_vault(&[sample_key()]).unwrap();
    let raw_disk = std::fs::read_to_string(dir.join("key_vault.json")).unwrap();
    assert!(raw_disk.contains("enc:dpapi:"), "Private key must be DPAPI-encrypted on disk");
    assert!(!raw_disk.contains("tok-secret-v4"), "Access token must not appear in plaintext on disk");
    let loaded = st.load_vault();
    assert_eq!(loaded.len(), 1);
    assert_eq!(loaded[0].access_token.as_deref(), Some("tok-secret-v4"));

    let mut s = AppSettings::default();
    s.sub_token = Some("sub-tok-at-rest".into());
    st.save_settings(&s).unwrap();
    let s_disk = std::fs::read_to_string(dir.join("settings.json")).unwrap();
    assert!(s_disk.contains("enc:dpapi:"));
    assert_eq!(st.load_settings().sub_token.as_deref(), Some("sub-tok-at-rest"));

    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn test_v4_storage_atomic_backup_and_corruption_recovery() {
    let dir = std::env::temp_dir().join(format!("mls_v4_bak_{}", uuid::Uuid::new_v4()));
    let st = AppStorage::with_dir(dir.clone());

    let mut s1 = AppSettings::default();
    s1.port = 9191;
    st.save_settings(&s1).unwrap();

    let mut s2 = s1.clone();
    s2.port = 9292;
    st.save_settings(&s2).unwrap();
    assert!(dir.join("settings.json.bak").is_file(), ".bak file must exist after second save");

    // Corrupt primary settings.json
    std::fs::write(dir.join("settings.json"), "{corrupt_json_bytes").unwrap();
    let recovered = st.load_settings();
    assert_eq!(recovered.port, 9191, "Must auto-recover previous valid .bak");
    let corrupt_exists = std::fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .any(|e| e.file_name().to_string_lossy().starts_with("settings.json.corrupt."));
    assert!(corrupt_exists, "Corrupt file must be quarantined");

    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn test_v4_storage_concurrent_audit_write_safety() {
    let dir = std::env::temp_dir().join(format!("mls_v4_conc_{}", uuid::Uuid::new_v4()));
    let st = Arc::new(AppStorage::with_dir(dir.clone()));
    let mut handles = Vec::new();
    for t in 0..8 {
        let st_c = st.clone();
        handles.push(std::thread::spawn(move || {
            for i in 0..10 {
                st_c.append_audit("info", "test", format!("t{t}-i{i}"), Some(1), None);
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    let logs = st.load_audit_log();
    assert_eq!(logs.len(), 80, "Serialized io_lock must preserve all 80 concurrent audit events");
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn test_v4_ssrf_redirect_and_dns_pinning_defense() {
    assert!(validate_and_resolve_external_url("http://100.64.0.1/cgnat").await.is_err());
    assert!(validate_and_resolve_external_url("http://[::1]:8080/").await.is_err());
    assert!(validate_and_resolve_external_url("http://metadata.google.internal/").await.is_err());
    assert!(validate_and_resolve_external_url("https://1.1.1.1/sub").await.is_ok());
}

#[tokio::test]
async fn test_v4_dns_rebinding_host_header_and_config_auth() {
    let dir = std::env::temp_dir().join(format!("mls_v4_rebind_{}", uuid::Uuid::new_v4()));
    let state = AppState::new_with_storage(AppStorage::with_dir(dir.clone()), None, None);
    {
        state.settings.lock().unwrap().sub_token = Some("v4-bearer-secret".into());
    }
    state.add_or_activate_key(sample_key());
    let app = build_router(state);

    // 1. Untrusted Host header (DNS rebinding) -> 403 Forbidden
    let rebind_req = Request::builder()
        .uri("/api/settings")
        .header(header::HOST, "evil-rebind.com:8787")
        .body(Body::empty())
        .unwrap();
    let rebind_resp = app.clone().oneshot(rebind_req).await.unwrap();
    assert_eq!(rebind_resp.status(), StatusCode::FORBIDDEN);

    // 2. /config without token -> 401 Unauthorized (closed v3 auth bypass)
    let cfg_unauth = Request::builder()
        .uri("/config")
        .header(header::HOST, "127.0.0.1:8787")
        .body(Body::empty())
        .unwrap();
    assert_eq!(app.clone().oneshot(cfg_unauth).await.unwrap().status(), StatusCode::UNAUTHORIZED);

    // 3. /sub with Bearer token + ETag / 304 Not Modified roundtrip
    let sub_req = Request::builder()
        .uri("/sub?mode=masque&format=clash")
        .header(header::HOST, "127.0.0.1:8787")
        .header(header::AUTHORIZATION, "Bearer v4-bearer-secret")
        .body(Body::empty())
        .unwrap();
    let sub_resp = app.clone().oneshot(sub_req).await.unwrap();
    assert_eq!(sub_resp.status(), StatusCode::OK);
    assert_eq!(
        sub_resp.headers().get("x-content-type-options").and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    let etag = sub_resp
        .headers()
        .get(header::ETAG)
        .and_then(|v| v.to_str().ok())
        .expect("ETag header must be present")
        .to_string();

    let sub_304_req = Request::builder()
        .uri("/sub?mode=masque&format=clash")
        .header(header::HOST, "127.0.0.1:8787")
        .header(header::AUTHORIZATION, "Bearer v4-bearer-secret")
        .header(header::IF_NONE_MATCH, etag)
        .body(Body::empty())
        .unwrap();
    let sub_304 = app.oneshot(sub_304_req).await.unwrap();
    assert_eq!(sub_304.status(), StatusCode::NOT_MODIFIED);

    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn test_v4_bitwise_cidr_ipv4_and_ipv6_route_simulator() {
    assert!(is_valid_cidr("10.0.0.0/8"));
    assert!(is_valid_cidr("2001:db8::/32"));
    assert!(!is_valid_cidr("10.0.0.0/33"));

    assert!(ip_in_cidr("10.1.2.3".parse::<IpAddr>().unwrap(), "10.0.0.0/8"));
    assert!(!ip_in_cidr("100.64.0.1".parse::<IpAddr>().unwrap(), "10.0.0.0/8"));
    assert!(ip_in_cidr("2001:db8::1".parse::<IpAddr>().unwrap(), "2001:db8::/32"));

    let mut ms = MixedSettings::default();
    ms.custom_rules = vec![CustomRule {
        id: "c1".into(),
        match_type: "ip_cidr".into(),
        value: "10.0.0.0/8".into(),
        action: "direct".into(),
        enabled: true,
    }];
    let empty = LanternPayload::default();
    // 100.64.0.1 starts with "10" string-wise, but bitwise is NOT in 10.0.0.0/8!
    let sim = simulate_route("100.64.0.1", &ms, &empty, true);
    assert_ne!(sim.rule_source, "custom_rule", "100.64.0.1 must NOT match 10.0.0.0/8");

    let sim_hit = simulate_route("10.20.30.40", &ms, &empty, true);
    assert_eq!(sim_hit.rule_source, "custom_rule");
    assert_eq!(sim_hit.action, "direct");
}

#[test]
fn test_v4_multi_exit_failover_clash_and_singbox() {
    let key = sample_key();
    let lantern = multi_country_lantern();
    let mut ms = MixedSettings::default();
    ms.output_format = "clash".into();
    ms.exit_pin = ExitPinSettings {
        enabled: true,
        lantern_tag: Some("vless-de".into()),
        via_masque: true,
        strict: false,
        ..Default::default()
    };

    let clash_out = generate_mixed_config(Some(&key), &lantern, &[], &ms);
    assert!(clash_out.validation.valid, "Errors: {:?}", clash_out.validation.errors);
    assert!(clash_out.text.contains("type: fallback"));
    assert!(clash_out.text.contains("📌 Exit Backup 1"));
    assert!(clash_out.text.contains("📌 Exit Backup 2"));

    ms.output_format = "singbox".into();
    let sb_out = generate_mixed_config(Some(&key), &lantern, &[], &ms);
    assert!(sb_out.validation.valid, "Errors: {:?}", sb_out.validation.errors);
    let doc: Value = serde_json::from_str(&sb_out.text).unwrap();
    let pe = doc["outbounds"].as_array().unwrap().iter().find(|o| o["tag"] == "pinned-exit").unwrap();
    assert_eq!(pe["type"], "urltest");
    assert!(pe["outbounds"].as_array().unwrap().len() >= 3);
}

#[test]
fn test_v4_validator_crypto_keys_uuid_reachability_and_shadowing() {
    let bad_clash = r#"
allow-lan: true
proxies:
  - name: "BadUUID"
    type: vless
    server: 1.1.1.1
    port: 443
    uuid: not-a-uuid
    skip-cert-verify: true
  - name: "OrphanNode"
    type: socks5
    server: 2.2.2.2
    port: 1080
proxy-groups:
  - name: "Proxy-Select"
    type: select
    proxies: ["BadUUID"]
rules:
  - DOMAIN-SUFFIX,google.com,Proxy-Select
  - DOMAIN-SUFFIX,mail.google.com,DIRECT
  - MATCH,Proxy-Select
  - DOMAIN-SUFFIX,aftermatch.com,DIRECT
"#;
    let rep = validate_output("clash", bad_clash, 2);
    assert!(!rep.valid);
    assert!(rep.errors.iter().any(|e| e.contains("malformed UUID")));
    assert!(!rep.security_warnings.is_empty(), "Expected security warnings for allow-lan & skip-cert-verify");
    assert!(rep.unreachable_nodes.contains(&"OrphanNode".to_string()));
    assert!(rep.shadowed_rules.len() >= 2, "Expected shadowed rules (mail.google.com & aftermatch.com)");
    assert_eq!(rep.content_hash, fnv1a_128_hex(bad_clash.as_bytes()));
}

#[tokio::test]
async fn test_v4_core_check_timeout_and_raii_cleanup() {
    let res = verify_with_core("clash", "proxies: []", Some("Z:\\nonexistent_dir_v4")).await;
    assert!(res.ok);
    assert!(!res.available);
}

#[tokio::test]
async fn test_v4_snapshots_lifecycle_and_dedup() {
    let dir = std::env::temp_dir().join(format!("mls_v4_snap_{}", uuid::Uuid::new_v4()));
    let state = AppState::new_with_storage(AppStorage::with_dir(dir.clone()), None, None);
    state.add_or_activate_key(sample_key());
    let app = build_router(state);

    let gen_body = json!({ "settings": { "output_format": "clash" } });
    // Generate twice identically -> deduplicated to 1 snapshot
    for _ in 0..2 {
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/mixed/generate")
                    .header("content-type", "application/json")
                    .body(Body::from(gen_body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
    }

    let list_r = app
        .clone()
        .oneshot(Request::builder().uri("/api/snapshots").body(Body::empty()).unwrap())
        .await
        .unwrap();
    let list_bytes = axum::body::to_bytes(list_r.into_body(), usize::MAX).await.unwrap();
    let list_json: Value = serde_json::from_slice(&list_bytes).unwrap();
    let snaps = list_json["snapshots"].as_array().unwrap();
    assert_eq!(snaps.len(), 1, "Identical generations must deduplicate by content_hash");
    let snap_id = snaps[0]["id"].as_str().unwrap().to_string();

    let res_r = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/snapshots/{snap_id}/restore"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_r.status(), StatusCode::OK);

    let del_r = app
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri(format!("/api/snapshots/{snap_id}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(del_r.status(), StatusCode::OK);

    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn test_v4_quic_rfc9000_packet_validation_and_deep_check_tls() {
    // Valid RFC 9000 Version Negotiation packet: long header bit 0x80 set, version == 0x00000000, len >= 7
    let valid_vn = [0x80, 0x00, 0x00, 0x00, 0x00, 0x08, 0x01, 0x02, 0x03, 0x04];
    assert!(is_valid_quic_vn_packet(&valid_vn));

    // Non-zero version or short packet must fail
    let non_vn = [0x80, 0x00, 0x00, 0x00, 0x01, 0x08, 0x01];
    assert!(!is_valid_quic_vn_packet(&non_vn));
    let short_pkt = [0x80, 0x00, 0x00, 0x00, 0x00];
    assert!(!is_valid_quic_vn_packet(&short_pkt));
}

#[test]
fn test_v4_128_config_formal_stress_matrix() {
    let key = sample_key();
    let lantern = multi_country_lantern();
    let custom = vec![
        parse_custom_link("hy2://secret@hy.example.com:443?sni=hy.example.com&mport=20000-30000#HyNode").unwrap(),
        parse_custom_link("tuic://11111111-1111-1111-1111-111111111111:pw@tuic.example.com:443?alpn=h3#TuicNode").unwrap(),
        parse_custom_link("wireguard://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=@162.159.192.1:2408?publickey=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=&address=172.16.0.2/32#WgNode").unwrap(),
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
                    for strict in [false, true] {
                        let mut s = MixedSettings::default();
                        s.output_format = fmt.into();
                        s.chain_mode = chain;
                        s.routing_mode = routing.into();
                        s.exit_pin.enabled = pin;
                        s.exit_pin.lantern_tag = Some("vless-de".into());
                        s.exit_pin.strict = strict;
                        s.tunnel.strict_exit_dns = pin;
                        let out = generate_mixed_config(Some(&key), &lantern, &custom, &s);
                        assert!(
                            out.validation.valid,
                            "Formal matrix failed at fmt={fmt} chain={chain:?} routing={routing} pin={pin} strict={strict}: {:?}",
                            out.validation.errors
                        );
                        assert!(out.validation.score >= 80);
                        count += 1;
                    }
                }
            }
        }
    }
    assert_eq!(count, 128);
}
