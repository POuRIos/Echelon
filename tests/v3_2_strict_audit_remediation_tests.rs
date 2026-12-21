use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{header, Method, Request, StatusCode};
use masque_lantern_studio::lantern::validate_external_url_syntax;
use masque_lantern_studio::latency::parse_tls_server_hello;
use masque_lantern_studio::mixed::exit_pin::{simulate_route, CompiledRouteEngine};
use masque_lantern_studio::security::redact_secrets;
use masque_lantern_studio::server::{build_router, AppState};
use masque_lantern_studio::storage::AppStorage;
use masque_lantern_studio::validator::validate_output;
use masque_lantern_studio::win_native::{
    image_path_matches_expected, invalidate_physical_egress_cache, recover_network_state,
    save_proxy_guard_detailed, save_proxy_guard_with_applied, should_restore_proxy_guard,
    ChildJobObject, ProxyGuardRecord, SystemProxySnapshot,
};
use serde_json::{json, Value};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::Ordering;
use tower::ServiceExt;

fn test_state() -> (std::sync::Arc<AppState>, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!("echelon-audit-{}", uuid::Uuid::new_v4()));
    let _ = std::fs::create_dir_all(&dir);
    let storage = AppStorage::with_dir(dir.clone());
    let state = AppState::new_with_storage(storage, None, None);
    state.runtime_port.store(18787, Ordering::Relaxed);
    (state, dir)
}

fn build_valid_tls13_server_hello() -> Vec<u8> {
    // Minimal RFC 8446 ServerHello with supported_versions=TLS 1.3 (0x0304)
    let mut random = vec![0x42u8; 32];
    random[31] = 0x99;
    let session_id: Vec<u8> = vec![0xaa; 4];
    let cipher = [0x13u8, 0x01u8]; // TLS_AES_128_GCM_SHA256
    let comp = 0x00u8;
    // Extension: supported_versions (0x002b), len 2, value 0x0304
    let exts = [0x00u8, 0x2b, 0x00, 0x02, 0x03, 0x04];

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]); // legacy_version TLS 1.2
    body.extend_from_slice(&random);
    body.push(session_id.len() as u8);
    body.extend_from_slice(&session_id);
    body.extend_from_slice(&cipher);
    body.push(comp);
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let hs_len = body.len();
    let mut hs = vec![0x02u8, ((hs_len >> 16) & 0xff) as u8, ((hs_len >> 8) & 0xff) as u8, (hs_len & 0xff) as u8];
    hs.extend_from_slice(&body);

    let rec_len = hs.len();
    let mut rec = vec![0x16u8, 0x03, 0x03];
    rec.extend_from_slice(&(rec_len as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

#[test]
fn audit_portability_and_release_workflow_contracts() {
    let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    for rel in [
        ".cargo/config.toml",
        "build.rs",
        "src/win_native.rs",
        "src/core_check.rs",
        ".github/workflows/ci.yml",
        ".github/workflows/release.yml",
    ] {
        let content = std::fs::read_to_string(manifest_dir.join(rel))
            .unwrap_or_else(|e| panic!("failed reading {rel}: {e}"));
        assert!(
            !content.contains(r"C:\Users\Public\llvm-mingw"),
            "hardcoded llvm-mingw path found in {rel}"
        );
        assert!(
            !content.contains(r"D:\Program Files\"),
            "hardcoded D:\\Program Files path found in {rel}"
        );
    }
    let rel_yml = std::fs::read_to_string(manifest_dir.join(".github/workflows/release.yml")).unwrap();
    assert!(rel_yml.contains("WebView2Loader.dll"));
    assert!(rel_yml.contains("wintun.dll"));
    assert!(rel_yml.contains("signtool verify"));
    assert!(rel_yml.contains("gh release upload"));
}

#[tokio::test]
async fn audit_local_api_strict_port_csrf_rotation_and_cache_control() {
    let (state, dir) = test_state();
    let initial_tok = state.current_csrf_token();
    let app = build_router(state.clone());

    // Port-less Host header MUST be rejected when runtime_port != 80
    let r_portless = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/security/posture")
                .header(header::HOST, "127.0.0.1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_portless.status(), StatusCode::FORBIDDEN);

    // Wrong-port Host header rejected
    let r_wrong_port = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/security/posture")
                .header(header::HOST, "127.0.0.1:9999")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_wrong_port.status(), StatusCode::FORBIDDEN);

    // /api/* responses must carry Cache-Control: no-store, private
    let r_posture = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/security/posture")
                .header(header::HOST, "127.0.0.1:18787")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_posture.status(), StatusCode::OK);
    let cc = r_posture
        .headers()
        .get(header::CACHE_CONTROL)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(cc.contains("no-store") && cc.contains("private"));
    let posture: Value = serde_json::from_slice(
        &axum::body::to_bytes(r_posture.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(posture["csrf_rotation_supported"], true);
    assert_eq!(posture["strict_port_required_on_host"], true);
    assert_eq!(posture["api_cache_no_store"], true);
    assert_eq!(posture["audit_chain_ok"], true);

    // Live socket mutating route (/api/masque/reroll) without CSRF MUST be rejected
    let loop_ci = ConnectInfo(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 51111));
    let mut r_live_no_csrf = Request::builder()
        .method(Method::POST)
        .uri("/api/masque/reroll")
        .header(header::HOST, "127.0.0.1:18787")
        .body(Body::empty())
        .unwrap();
    r_live_no_csrf.extensions_mut().insert(loop_ci);
    let resp_no_csrf = app.clone().oneshot(r_live_no_csrf).await.unwrap();
    assert_eq!(resp_no_csrf.status(), StatusCode::FORBIDDEN);

    // LAN client blocked from mutating /api/masque/reroll
    let lan_ci = ConnectInfo(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 99)), 51112));
    let mut r_lan = Request::builder()
        .method(Method::POST)
        .uri("/api/masque/reroll")
        .header(header::HOST, "127.0.0.1:18787")
        .header("X-Echelon-Token", &initial_tok)
        .body(Body::empty())
        .unwrap();
    r_lan.extensions_mut().insert(lan_ci);
    assert_eq!(app.clone().oneshot(r_lan).await.unwrap().status(), StatusCode::FORBIDDEN);

    // Rotate CSRF token
    let mut r_rot = Request::builder()
        .method(Method::POST)
        .uri("/api/security/rotate-csrf")
        .header(header::HOST, "127.0.0.1:18787")
        .header("X-Echelon-Token", &initial_tok)
        .body(Body::empty())
        .unwrap();
    r_rot.extensions_mut().insert(loop_ci);
    let rot_resp = app.clone().oneshot(r_rot).await.unwrap();
    assert_eq!(rot_resp.status(), StatusCode::OK);
    let rot_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(rot_resp.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    let new_tok = rot_json["csrf_token"].as_str().unwrap().to_string();
    assert_ne!(new_tok, initial_tok);

    // Old token rejected after rotation
    let mut r_old = Request::builder()
        .method(Method::POST)
        .uri("/api/vpn/disconnect")
        .header(header::HOST, "127.0.0.1:18787")
        .header("X-Echelon-Token", &initial_tok)
        .body(Body::empty())
        .unwrap();
    r_old.extensions_mut().insert(loop_ci);
    assert_eq!(app.clone().oneshot(r_old).await.unwrap().status(), StatusCode::FORBIDDEN);

    // New token accepted
    let mut r_new = Request::builder()
        .method(Method::POST)
        .uri("/api/vpn/disconnect")
        .header(header::HOST, "127.0.0.1:18787")
        .header("X-Echelon-Token", &new_tok)
        .body(Body::empty())
        .unwrap();
    r_new.extensions_mut().insert(loop_ci);
    assert_eq!(app.clone().oneshot(r_new).await.unwrap().status(), StatusCode::OK);

    // POST /api/settings rejects SSRF custom_lantern_url
    let mut bad_settings = state.settings.lock().unwrap().clone();
    bad_settings.custom_lantern_url = Some("http://127.0.0.1:6379".into());
    let mut r_ssrf = Request::builder()
        .method(Method::POST)
        .uri("/api/settings")
        .header(header::HOST, "127.0.0.1:18787")
        .header(header::CONTENT_TYPE, "application/json")
        .header("X-Echelon-Token", &new_tok)
        .body(Body::from(serde_json::to_string(&bad_settings).unwrap()))
        .unwrap();
    r_ssrf.extensions_mut().insert(loop_ci);
    assert_eq!(app.oneshot(r_ssrf).await.unwrap().status(), StatusCode::BAD_REQUEST);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn audit_ssrf_alternate_ips_rebinding_and_secret_redaction() {
    for bad in [
        "http://2130706433/sub",
        "http://0x7f000001/sub",
        "http://localhost./sub",
        "http://[fe80::1%25eth0]/sub",
        "http://[::127.0.0.1]/sub",
        "http://[2002:7f00:0001::1]/sub",
        "http://[2001:0000::1]/sub",
        "http://127.0.0.1.nip.io/sub",
        "http://a.sslip.io/sub",
        "http://localtest.me/sub",
    ] {
        assert!(
            validate_external_url_syntax(bad).is_err(),
            "expected SSRF block for {bad}"
        );
    }
    assert!(validate_external_url_syntax("https://example.com/sub").is_ok());

    let raw = concat!(
        "socks5h://u1:p1@127.0.0.1:1080 ",
        "https://alice:topsecret@example.com/sub ",
        "X-Echelon-Token: tok_abc123\n",
        "X-Echelon-Focus-Token: ftok_xyz789\n",
        "{\"controller_secret\":\"cs_99\",\"pro_token\":\"pt_88\",\"hmac_key\":\"hk_77\"}"
    );
    let red = redact_secrets(raw);
    for secret in ["u1:p1", "alice:topsecret", "tok_abc123", "ftok_xyz789", "cs_99", "pt_88", "hk_77"] {
        assert!(!red.contains(secret), "secret leaked in redacted output: {secret} -> {red}");
    }
}

#[test]
fn audit_job_object_exact_pid_match_and_resilient_proxy_guard() {
    // Exact executable matching rejects substring spoofing
    assert!(!image_path_matches_expected(
        r"C:\Tools\my-xray-viewer.exe",
        "xray",
        ""
    ));
    assert!(image_path_matches_expected(
        r"C:\Tools\xray.exe",
        "xray",
        ""
    ));
    assert!(!image_path_matches_expected(
        r"C:\Other\xray.exe",
        "xray",
        r"C:\Expected\xray.exe"
    ));

    // Real Win32 Job Object kill-on-close verification
    #[cfg(windows)]
    {
        let job = ChildJobObject::new_kill_on_close().expect("create Job Object");
        let mut child = std::process::Command::new("cmd")
            .args(["/C", "ping -n 10 127.0.0.1 >nul"])
            .spawn()
            .expect("spawn child");
        job.assign_child(&child).expect("assign child to Job Object");
        drop(job);
        let mut exited = false;
        for _ in 0..20 {
            if let Ok(Some(_)) = child.try_wait() {
                exited = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        if !exited {
            let _ = child.kill();
            let _ = child.wait();
        }
        assert!(exited, "Job Object kill-on-close must terminate assigned child");
    }

    // Corrupt proxy_guard.json is quarantined and 2nd recovery run is idempotent
    let dir = std::env::temp_dir().join(format!("echelon-corrupt-guard-{}", uuid::Uuid::new_v4()));
    let rt_dir = dir.join("vpn_runtime");
    std::fs::create_dir_all(&rt_dir).unwrap();
    std::fs::write(rt_dir.join("proxy_guard.json"), "{not-valid-json").unwrap();
    let rep1 = recover_network_state(&dir);
    assert!(rep1.proxy_guard_found);
    assert!(rep1.proxy_guard_corrupted);
    assert!(rep1.degraded);
    assert!(rt_dir.join("proxy_guard.json.corrupt").is_file());
    let rep2 = recover_network_state(&dir);
    assert!(!rep2.proxy_guard_found);
    assert!(!rep2.degraded);

    // User-modified proxy must NOT be overwritten
    let rec = ProxyGuardRecord {
        schema_version: 3,
        pid: 0,
        snapshot: SystemProxySnapshot {
            proxy_enable: 0,
            proxy_server: String::new(),
            proxy_override: String::new(),
        },
        applied_proxy_enable: Some(1),
        applied_proxy_server: Some("127.0.0.1:17890".into()),
        applied_proxy_override: Some(masque_lantern_studio::win_native::ECHELON_PROXY_OVERRIDE.into()),
        engine_name: "mihomo".into(),
        exe_path: "mihomo.exe".into(),
        mode: "system_proxy".into(),
        listen_port: 17890,
        created_at_unix: 0,
    };
    let user_proxy = SystemProxySnapshot {
        proxy_enable: 1,
        proxy_server: "10.0.0.2:8080".into(),
        proxy_override: "internal.corp".into(),
    };
    assert!(!should_restore_proxy_guard(&rec, &user_proxy));
    let echelon_proxy = SystemProxySnapshot {
        proxy_enable: 1,
        proxy_server: "127.0.0.1:17890".into(),
        proxy_override: masque_lantern_studio::win_native::ECHELON_PROXY_OVERRIDE.into(),
    };
    assert!(should_restore_proxy_guard(&rec, &echelon_proxy));

    // Fail-closed save_proxy_guard_detailed rejects unwritable file path
    let blocked_file = dir.join("not_a_dir");
    std::fs::write(&blocked_file, b"file").unwrap();
    assert!(save_proxy_guard_detailed(
        &blocked_file,
        &user_proxy,
        123,
        "mihomo",
        "mihomo.exe",
        "system_proxy",
        17890
    )
    .is_err());

    // Keep helper linked/exercised
    assert!(save_proxy_guard_with_applied(
        &dir,
        &user_proxy,
        Some("127.0.0.1:17890".into()),
        0,
        "mihomo",
        "mihomo.exe",
        "local_only",
        17890
    )
    .is_ok());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn audit_hmac_keyring_rotation_tamper_and_quarantine() {
    let dir = std::env::temp_dir().join(format!("echelon-hmac-audit-{}", uuid::Uuid::new_v4()));
    let st = AppStorage::with_dir(dir.clone());
    st.append_audit("info", "security", "initial event", Some(1), None);
    let key1 = st.verify_audit_chain();
    assert!(key1.valid);
    assert_eq!(key1.hmac_verified_entries, 1);
    let first_id = key1.active_key_id.clone();
    assert!(!first_id.is_empty());

    let second_id = st.rotate_audit_key().expect("rotate audit key");
    assert_ne!(first_id, second_id);
    st.append_audit("info", "security", "post-rotation event", Some(2), None);
    let verified = st.verify_audit_chain();
    assert!(verified.valid);
    assert_eq!(verified.hmac_verified_entries, 2);
    assert_eq!(verified.active_key_id, second_id);

    // Tamper HMAC field
    let path = dir.join("audit_log.json");
    let mut entries: Vec<Value> = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    entries[0]["hmac"] = json!("deadbeef");
    std::fs::write(&path, serde_json::to_string_pretty(&entries).unwrap()).unwrap();
    let bad_mac = st.verify_audit_chain();
    assert!(!bad_mac.valid);
    assert!(bad_mac.reason.unwrap_or_default().contains("HMAC"));

    // Remove key ring -> must fail closed (not silently downgrade to hash-only)
    let _ = std::fs::remove_file(dir.join("audit_hmac.key"));
    let no_key = st.verify_audit_chain();
    assert!(!no_key.valid);
    assert!(no_key.reason.unwrap_or_default().contains("key ring"));

    // Corrupt audit log JSON -> quarantined
    std::fs::write(&path, "{corrupt").unwrap();
    let q = st.verify_audit_chain();
    assert!(!q.valid);
    assert!(q.corrupted_log_quarantined);
    assert!(dir.join("audit_log.json.corrupt").is_file());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn audit_strict_tls_parser_dns_invalidation_validator_and_route_parity() {
    // Reject 6-byte stub
    assert!(parse_tls_server_hello(&[0x16, 0x03, 0x03, 0x00, 0x04, 0x02]).is_err());

    // Reject all-zero ServerHello random
    let mut zero_rand = build_valid_tls13_server_hello();
    for b in &mut zero_rand[11..43] {
        *b = 0;
    }
    assert!(parse_tls_server_hello(&zero_rand).is_err());

    // Reject RFC 8446 downgrade sentinel
    let mut downgrd = build_valid_tls13_server_hello();
    downgrd[35..43].copy_from_slice(b"DOWNGRD\x01");
    assert!(parse_tls_server_hello(&downgrd).is_err());

    // Accept valid RFC 8446 TLS 1.3 ServerHello
    let valid = build_valid_tls13_server_hello();
    let (ver, cipher) = parse_tls_server_hello(&valid).expect("valid TLS 1.3 ServerHello");
    assert_eq!(ver, "TLS 1.3");
    assert_eq!(cipher, 0x1301);

    // DNS cache invalidation hook must succeed cleanly
    invalidate_physical_egress_cache();

    // Clash YAML validator rejects tls: true with empty sni
    let bad_yaml = r#"
proxies:
  - name: empty-sni-node
    type: vless
    server: example.com
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    tls: true
    servername: ""
proxy-groups:
  - name: PROXY
    type: select
    proxies: [empty-sni-node]
rules:
  - MATCH,PROXY
"#;
    let vres = validate_output("clash", bad_yaml, 1);
    assert!(!vres.valid);
    assert!(vres.errors.iter().any(|e| e.contains("empty 'servername'")));

    // CompiledRouteEngine parity against reference simulate_route
    let settings = masque_lantern_studio::models::MixedSettings::default();
    let lantern = masque_lantern_studio::models::LanternPayload::default();
    let eng = CompiledRouteEngine::new(&settings, &lantern, true);
    for target in [
        "www.google.com",
        "chatgpt.com",
        "digikala.com",
        "example.org",
    ] {
        let ref_out = simulate_route(target, &settings, &lantern, true);
        let fast_out = eng.simulate_one(target);
        assert_eq!(
            serde_json::to_value(&fast_out).unwrap(),
            serde_json::to_value(&ref_out).unwrap(),
            "route mismatch for {target}"
        );
    }
}
