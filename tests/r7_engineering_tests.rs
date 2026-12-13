use axum::{
    body::Body,
    extract::ConnectInfo,
    http::{header, Request, StatusCode},
};
use base64::{engine::general_purpose, Engine as _};
use masque_lantern_studio::builder::build_protocol_node;
use masque_lantern_studio::lantern::parse_custom_link;
use masque_lantern_studio::masque::generator::build_clash_masque_proxy_yaml;
use masque_lantern_studio::masque::data::MasqueNode;
use masque_lantern_studio::mixed::exit_pin::simulate_route;
use masque_lantern_studio::mixed::{generate_mixed_config, outbound_to_clash_yaml, yaml_quote};
use masque_lantern_studio::models::{
    AppBackup, AppSettings, BuilderSpec, CustomNode, LanternPayload, MasqueKey, MasqueSettings,
    MixedSettings,
};
use masque_lantern_studio::security::{hmac_sha256_hex, redact_secrets, sha256_hex, AuthRateLimiter};
use masque_lantern_studio::server::{build_router, AppState};
use masque_lantern_studio::storage::AppStorage;
use masque_lantern_studio::sync_util::ct_eq;
use masque_lantern_studio::validator::validate_output;
use masque_lantern_studio::win_native::dpapi_encrypt_string;
use serde_json::{json, Value};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use tower::ServiceExt;

fn sample_key() -> MasqueKey {
    MasqueKey {
        id: "r7-key".into(),
        label: "R7 Key".into(),
        private_key: "MHcCAQEEICid+1yCiyC/rIURNREIfLw/GB6bcO37NRaoUAlxxUyeoAoGCCqGSM49AwEHoUQDQgAEtest==".into(),
        endpoint_pub_key: "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEtestpub==".into(),
        ipv4: "172.16.0.2".into(),
        ipv6: "2606:4700:110::2".into(),
        license: None,
        access_token: None,
        created_at: "2026-12-02T00:00:00Z".into(),
        source: "test".into(),
    }
}

#[test]
fn test_r7_nist_sha256_and_rfc4231_hmac_vectors() {
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );

    // RFC 4231 Test Case 1
    assert_eq!(
        hmac_sha256_hex(&[0x0b; 20], b"Hi There"),
        "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
    );
    // RFC 4231 Test Case 2
    assert_eq!(
        hmac_sha256_hex(b"Jefe", b"what do ya want for nothing?"),
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    );
    // RFC 4231 Test Case 3
    assert_eq!(
        hmac_sha256_hex(&[0xaa; 20], &[0xdd; 50]),
        "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"
    );
}

#[test]
fn test_r7_ct_eq_and_secret_redaction() {
    assert!(ct_eq(b"", b""));
    assert!(ct_eq("سلام-توکن".as_bytes(), "سلام-توکن".as_bytes()));
    assert!(!ct_eq(b"secretA", b"secretB"));
    assert!(!ct_eq(b"short", b"longer-secret"));

    let raw = "GET /u/ali?token=tok_9911&format=clash Authorization: Bearer my_bearer_xyz vless://uuid-1234@1.2.3.4:443#n {\"private_key\":\"priv_secret\",\"password\":\"pw123\"}";
    let red = redact_secrets(raw);
    assert!(!red.contains("tok_9911"));
    assert!(!red.contains("my_bearer_xyz"));
    assert!(!red.contains("uuid-1234"));
    assert!(!red.contains("priv_secret"));
    assert!(!red.contains("pw123"));
    assert!(red.contains("[REDACTED]"));
}

#[tokio::test]
async fn test_r7_lan_auth_qr_block_and_health_redaction() {
    let dir = std::env::temp_dir().join(format!("mls_r7_lan_{}", uuid::Uuid::new_v4()));
    let state = AppState::new_with_storage(AppStorage::with_dir(dir.clone()), None, None);
    {
        let mut s = state.settings.lock().unwrap();
        s.sub_token = Some("r7-lan-secret".into());
        let _ = state.storage.save_settings(&s);
    }
    state.add_or_activate_key(sample_key());
    let app = build_router(state.clone());

    let lan_ci = ConnectInfo(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)), 51234));

    // /api/download/mixed without token -> 401
    let mut req = Request::builder()
        .uri("/api/download/mixed?format=links")
        .header(header::HOST, "192.168.1.10:8787")
        .body(Body::empty())
        .unwrap();
    req.extensions_mut().insert(lan_ci);
    let r_unauth = app.clone().oneshot(req).await.unwrap();
    assert_eq!(r_unauth.status(), StatusCode::UNAUTHORIZED);

    // /api/download/mixed with token -> 200
    let mut req_ok = Request::builder()
        .uri("/api/download/mixed?format=links&token=r7-lan-secret")
        .header(header::HOST, "192.168.1.10:8787")
        .body(Body::empty())
        .unwrap();
    req_ok.extensions_mut().insert(lan_ci);
    let r_ok = app.clone().oneshot(req_ok).await.unwrap();
    assert_eq!(r_ok.status(), StatusCode::OK);

    // /api/qr from LAN -> 403
    let mut req_qr = Request::builder()
        .uri("/api/qr?text=hello")
        .header(header::HOST, "127.0.0.1:8787")
        .body(Body::empty())
        .unwrap();
    req_qr.extensions_mut().insert(lan_ci);
    let r_qr = app.clone().oneshot(req_qr).await.unwrap();
    assert_eq!(r_qr.status(), StatusCode::FORBIDDEN);

    // Oversized QR from loopback -> 400
    let big = "a".repeat(5000);
    let r_big_qr = app
        .clone()
        .oneshot(Request::builder().uri(format!("/api/qr?text={big}")).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(r_big_qr.status(), StatusCode::BAD_REQUEST);

    // LAN /health omits data_dir
    let mut req_h = Request::builder()
        .uri("/health")
        .header(header::HOST, "192.168.1.10:8787")
        .body(Body::empty())
        .unwrap();
    req_h.extensions_mut().insert(lan_ci);
    let r_h = app.oneshot(req_h).await.unwrap();
    let jh: Value = serde_json::from_slice(&axum::body::to_bytes(r_h.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert!(jh.get("data_dir").is_none());
    assert_eq!(jh["version"], env!("CARGO_PKG_VERSION"));

    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn test_r7_auth_rate_limiter_429_and_loopback_exempt() {
    let limiter = AuthRateLimiter::new(3, 60);
    let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5));
    assert!(limiter.check_blocked(ip).is_none());
    limiter.record_failure(ip);
    limiter.record_failure(ip);
    limiter.record_failure(ip);
    assert!(limiter.check_blocked(ip).is_some());
    limiter.record_success(ip);
    assert!(limiter.check_blocked(ip).is_none());

    let dir = std::env::temp_dir().join(format!("mls_r7_rl_{}", uuid::Uuid::new_v4()));
    let state = AppState::new_with_storage(AppStorage::with_dir(dir.clone()), None, None);
    {
        let mut s = state.settings.lock().unwrap();
        s.sub_token = Some("correct-token".into());
    }
    let app = build_router(state.clone());
    let lan_ci = ConnectInfo(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 77)), 40000));

    for _ in 0..12 {
        let mut req = Request::builder()
            .uri("/sub?mode=masque&token=wrong")
            .header(header::HOST, "192.168.1.10:8787")
            .body(Body::empty())
            .unwrap();
        req.extensions_mut().insert(lan_ci);
        let r = app.clone().oneshot(req).await.unwrap();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    }

    let mut blocked_req = Request::builder()
        .uri("/sub?mode=masque&token=wrong")
        .header(header::HOST, "192.168.1.10:8787")
        .body(Body::empty())
        .unwrap();
    blocked_req.extensions_mut().insert(lan_ci);
    let r_429 = app.clone().oneshot(blocked_req).await.unwrap();
    assert_eq!(r_429.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(r_429.headers().contains_key(header::RETRY_AFTER));

    // Loopback remains exempt
    let r_loop = app
        .oneshot(Request::builder().uri("/sub?mode=masque&token=wrong").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(r_loop.status(), StatusCode::UNAUTHORIZED);

    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn test_r7_yaml_injection_immunity() {
    let evil_ob = json!({
        "type": "vless",
        "server": "1.2.3.4\n  - name: injected",
        "server_port": 443,
        "uuid": "11111111-1111-1111-1111-111111111111",
        "flow": "xtls-rprx-vision\n    injected: true",
        "tls": { "enabled": true, "server_name": "ok.com\"\nfoo: bar" }
    });
    let y = outbound_to_clash_yaml(&evil_ob, "evil\nname", None).unwrap();
    assert!(!y.contains("injected: true\n"));
    let doc: serde_yaml::Value = serde_yaml::from_str(&format!("proxies:\n{y}")).unwrap();
    assert_eq!(doc["proxies"].as_sequence().unwrap().len(), 1);

    let mut evil_key = sample_key();
    evil_key.ipv4 = "172.16.0.2\n  - name: pwn".into();
    let node = MasqueNode {
        server: "162.159.198.2".into(),
        port: "443".into(),
        prefix: "Official".into(),
        suffix: "Nav".into(),
    };
    let my = build_clash_masque_proxy_yaml(&evil_key, &MasqueSettings::default(), &node, "safe", "tgju.org", None);
    let mdoc: serde_yaml::Value = serde_yaml::from_str(&format!("proxies:\n{my}")).unwrap();
    assert_eq!(mdoc["proxies"].as_sequence().unwrap().len(), 1);

    let spec = BuilderSpec {
        protocol: "hysteria2".into(),
        host: "1.2.3.4".into(),
        port: 443,
        password: "pw\"\n  injected: 1".into(),
        port_hopping: "20000-20010".into(),
        hop_interval: 45,
        ..Default::default()
    };
    let bout = build_protocol_node(&spec).unwrap();
    let ndoc: serde_yaml::Value = serde_yaml::from_str(&bout.native_client_yaml).unwrap();
    assert!(ndoc.get("injected").is_none());
    assert!(bout.share_link.contains("hop_interval=45"));
    assert!(bout.native_client_yaml.contains("hopInterval: 45s"));
}

#[test]
fn test_r7_audit_hash_chain_and_tamper_detection() {
    let dir = std::env::temp_dir().join(format!("mls_r7_audit_{}", uuid::Uuid::new_v4()));
    let st = AppStorage::with_dir(dir.clone());
    st.append_audit("info", "test", "event 1 token=abc123", Some(5), None);
    st.append_audit("info", "test", "event 2", Some(7), Some("Bearer secret99".into()));
    let status = st.verify_audit_chain();
    assert!(status.valid);
    assert_eq!(status.verified_entries, 2);

    // Tamper 1 entry
    let logs = st.load_audit_log();
    let target_id = logs[0].id.clone();
    let path = dir.join("audit_log.json");
    let raw = std::fs::read_to_string(&path).unwrap().replacen("event 2", "tampered 2", 1);
    std::fs::write(&path, raw).unwrap();

    let tampered = st.verify_audit_chain();
    assert!(!tampered.valid);
    assert_eq!(tampered.broken_at_id.as_deref(), Some(target_id.as_str()));

    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn test_r7_dpapi_corrupt_detection_and_storage_recovery() {
    let dir = std::env::temp_dir().join(format!("mls_r7_st_{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("orphan.123.tmp"), b"junk").unwrap();
    let st = AppStorage::with_dir(dir.clone());
    assert_eq!(st.health_snapshot().orphan_tmps_cleaned, 1);

    let mut s1 = AppSettings::default();
    s1.port = 8888;
    st.save_settings(&s1).unwrap();
    let mut s2 = s1.clone();
    s2.port = 9999;
    st.save_settings(&s2).unwrap();
    std::fs::write(dir.join("settings.json"), "{broken json").unwrap();
    let rec = st.load_settings();
    assert_eq!(rec.port, 8888);
    assert_eq!(st.health_snapshot().backup_recoveries, 1);

    // Corrupt DPAPI ciphertext in key_vault
    let mut k = sample_key();
    k.private_key = "enc:dpapi:AAAA_INVALID_BASE64_!!!".into();
    std::fs::write(dir.join("key_vault.json"), serde_json::to_string(&vec![k]).unwrap()).unwrap();
    let state = AppState::new_with_storage(AppStorage::with_dir(dir.clone()), None, None);
    assert!(!state.storage.health_snapshot().dpapi_decrypt_failures.is_empty());

    let app = build_router(state);
    let r = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/masque/generate")
                .header("content-type", "application/json")
                .body(Body::from(json!({ "settings": MasqueSettings::default() }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);

    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn test_r7_signed_backup_roundtrip_and_tamper_rejection() {
    let dir = std::env::temp_dir().join(format!("mls_r7_bkp_{}", uuid::Uuid::new_v4()));
    let state = AppState::new_with_storage(AppStorage::with_dir(dir.clone()), None, None);
    state.add_or_activate_key(sample_key());
    let app = build_router(state);

    let _ = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/identities")
                .header("content-type", "application/json")
                .body(Body::from(json!({ "name": "BackupUser", "mixed_settings": { "include_lantern": false } }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();

    let r_exp = app
        .clone()
        .oneshot(Request::builder().uri("/api/backup/export").body(Body::empty()).unwrap())
        .await
        .unwrap();
    let jexp: Value = serde_json::from_slice(&axum::body::to_bytes(r_exp.into_body(), usize::MAX).await.unwrap()).unwrap();
    let mut backup: AppBackup = serde_json::from_value(jexp["backup"].clone()).unwrap();
    assert_eq!(backup.schema_version, 7);
    assert_eq!(backup.identities.len(), 1);
    assert!(backup.sha256.is_some());

    // Valid import -> 200
    let r_imp_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/backup/import")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_string(&backup).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_imp_ok.status(), StatusCode::OK);

    // Tamper port -> sha256 mismatch -> 400
    backup.settings.port = 12345;
    let r_imp_bad = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/backup/import")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_string(&backup).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_imp_bad.status(), StatusCode::BAD_REQUEST);

    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn test_r7_concurrent_identity_cas_and_persian_headers() {
    let dir = std::env::temp_dir().join(format!("mls_r7_cas_{}", uuid::Uuid::new_v4()));
    let state = AppState::new_with_storage(AppStorage::with_dir(dir.clone()), None, None);
    state.add_or_activate_key(sample_key());
    let app = build_router(state.clone());

    let r_c = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/identities")
                .header("content-type", "application/json")
                .body(Body::from(json!({ "name": "علی رضایی", "mixed_settings": { "include_lantern": false } }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let jc: Value = serde_json::from_slice(&axum::body::to_bytes(r_c.into_body(), usize::MAX).await.unwrap()).unwrap();
    let slug = jc["identity"]["slug"].as_str().unwrap().to_string();
    let tok = jc["identity"]["token"].as_str().unwrap().to_string();

    // Check Persian Profile-Title base64 encoding
    let r_u = app
        .clone()
        .oneshot(Request::builder().uri(format!("/u/{slug}?token={tok}&format=clash")).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(r_u.status(), StatusCode::OK);
    let ptitle = r_u.headers().get("Profile-Title").unwrap().to_str().unwrap();
    assert!(ptitle.starts_with("base64:"));

    // 16 concurrent /u/:slug hits
    let mut handles = Vec::new();
    for _ in 0..16 {
        let a = app.clone();
        let u = format!("/u/{slug}?token={tok}&format=clash");
        handles.push(tokio::spawn(async move {
            a.oneshot(Request::builder().uri(u).body(Body::empty()).unwrap()).await.unwrap().status()
        }));
    }
    for h in handles {
        assert_eq!(h.await.unwrap(), StatusCode::OK);
    }

    state.flush_dirty_identities();
    let reloaded = state.storage.load_identities();
    assert_eq!(reloaded[0].sub_hits, 17);

    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn test_r7_validator_links_b64_strict_dns_selftest_metrics_and_fuzz() {
    assert!(!validate_output("links_b64", "not-valid-b64!!!", 1).valid);
    let b64_ok = general_purpose::STANDARD.encode("vless://11111111-1111-1111-1111-111111111111@1.1.1.1:443#ok");
    assert!(validate_output("links_b64", &b64_ok, 1).valid);
    let b64_bad_line = general_purpose::STANDARD.encode("not-a-uri");
    assert!(!validate_output("links_b64", &b64_bad_line, 1).valid);

    let dir = std::env::temp_dir().join(format!("mls_r7_st2_{}", uuid::Uuid::new_v4()));
    let state = AppState::new_with_storage(AppStorage::with_dir(dir.clone()), None, None);
    let app = build_router(state);

    let r_st = app
        .clone()
        .oneshot(Request::builder().method("POST").uri("/api/selftest").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(r_st.status(), StatusCode::OK);
    let jst: Value = serde_json::from_slice(&axum::body::to_bytes(r_st.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert_eq!(jst["ok"], true);
    assert_eq!(jst["passed"], 10);
    assert_eq!(jst["failed"], 0);

    let r_m = app
        .oneshot(Request::builder().uri("/api/metrics").body(Body::empty()).unwrap())
        .await
        .unwrap();
    let jm: Value = serde_json::from_slice(&axum::body::to_bytes(r_m.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert_eq!(jm["metrics"]["selftests_run"], 1);
    assert!(jm["metrics"]["http_requests"].as_u64().unwrap() >= 2);

    // 200-input fuzz/property check (0 panics)
    let mut seed: u64 = 0x9e3779b97f4a7c15;
    for i in 0..200 {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
        let s = format!("fuzz-{i}-{seed:x}\n\r\"'token=abc123://@host:443");
        let _ = parse_custom_link(&s);
        let _ = validate_output("clash", &s, 1);
        let _ = validate_output("singbox", &s, 1);
        let _ = redact_secrets(&s);
        let _ = yaml_quote(&s);
        let _ = simulate_route(&s, &MixedSettings::default(), &LanternPayload::default(), false);
    }

    // Verify DPAPI encrypt/decrypt if on Windows
    if let Ok(c) = dpapi_encrypt_string("test-dpapi") {
        assert!(!c.is_empty());
    }

    // Check generate_mixed_config with strict_exit_dns custom domains
    let mut ms = MixedSettings::default();
    ms.exit_pin.enabled = true;
    ms.exit_pin.custom_domains = vec!["claude.ai".into()];
    let mut lantern = LanternPayload::default();
    lantern.entries.push(masque_lantern_studio::models::LanternEntry {
        tag: "de-1".into(),
        kind: "outbound".into(),
        protocol: "vless".into(),
        host: "1.2.3.4".into(),
        port: "443".into(),
        country_code: "DE".into(),
        country_name: "Germany".into(),
        flag: "DE".into(),
        city: "Frankfurt".into(),
        name: "DE Node".into(),
        link: "vless://11111111-1111-1111-1111-111111111111@1.2.3.4:443#DE".into(),
        raw_outbound: Some(json!({ "type": "vless", "tag": "de-1", "server": "1.2.3.4", "server_port": 443, "uuid": "11111111-1111-1111-1111-111111111111" })),
    });
    let out = generate_mixed_config(Some(&sample_key()), &lantern, &[] as &[CustomNode], &ms);
    assert!(out.text.contains("+.gemini.google.com"));
    assert!(out.text.contains("+.claude.ai"));
    assert!(!out.validation.sha256.is_empty());

    let _ = std::fs::remove_dir_all(dir);
}
