use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use masque_lantern_studio::lantern::{
    validate_external_url_syntax, validate_local_proxy_url, validate_subscription_payload,
};
use masque_lantern_studio::server::{build_router, AppState};
use masque_lantern_studio::storage::AppStorage;
use masque_lantern_studio::vpn::VpnManager;
use masque_lantern_studio::win_native::{
    process_image_matches_engine, recover_network_state, save_proxy_guard_detailed,
    ChildJobObject, SystemProxySnapshot,
};
use serde_json::Value;
use std::sync::atomic::Ordering;
use tower::ServiceExt;

fn test_state() -> (std::sync::Arc<AppState>, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!("echelon-v32-{}", uuid::Uuid::new_v4()));
    let _ = std::fs::create_dir_all(&dir);
    let storage = AppStorage::with_dir(dir.clone());
    let state = AppState::new_with_storage(storage, None, None);
    state.runtime_port.store(18787, Ordering::Relaxed);
    (state, dir)
}

#[tokio::test]
async fn v3_2_local_api_csrf_host_port_and_cors_hardening() {
    let (state, dir) = test_state();
    let token = state.current_csrf_token();
    let app = build_router(state);

    // 1. GET / injects session CSRF meta tag with Cache-Control: no-store
    let r_idx = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/")
                .header(header::HOST, "127.0.0.1:18787")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_idx.status(), StatusCode::OK);
    let cc = r_idx
        .headers()
        .get(header::CACHE_CONTROL)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(cc.contains("no-store"));
    let html = String::from_utf8(
        axum::body::to_bytes(r_idx.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(html.contains(&format!("meta name=\"echelon-csrf\" content=\"{token}\"")));

    // 2. Wrong port in Host header rejected (DNS rebinding protection)
    let r_bad_host = app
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
    assert_eq!(r_bad_host.status(), StatusCode::FORBIDDEN);

    // 3. Wrong-port Origin does NOT get CORS Access-Control-Allow-Origin echoed
    let r_cors = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/security/posture")
                .header(header::HOST, "127.0.0.1:18787")
                .header(header::ORIGIN, "http://127.0.0.1:9999")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(r_cors.headers().get(header::ACCESS_CONTROL_ALLOW_ORIGIN).is_none());

    // 4. Browser-context mutating POST without X-Echelon-Token rejected
    let r_no_csrf = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/vpn/disconnect")
                .header(header::HOST, "127.0.0.1:18787")
                .header(header::ORIGIN, "http://127.0.0.1:18787")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_no_csrf.status(), StatusCode::FORBIDDEN);

    // 5. Same request WITH valid X-Echelon-Token succeeds
    let r_ok_csrf = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/vpn/disconnect")
                .header(header::HOST, "127.0.0.1:18787")
                .header(header::ORIGIN, "http://127.0.0.1:18787")
                .header("X-Echelon-Token", &token)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_ok_csrf.status(), StatusCode::OK);

    // 6. Cross-origin Referer rejected
    let r_bad_ref = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/vpn/disconnect")
                .header(header::HOST, "127.0.0.1:18787")
                .header(header::REFERER, "http://evil.example/page")
                .header("X-Echelon-Token", &token)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_bad_ref.status(), StatusCode::FORBIDDEN);

    // 7. Sensitive GET from browser context without CSRF token rejected
    let r_sens = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/vault")
                .header(header::HOST, "127.0.0.1:18787")
                .header(header::ORIGIN, "http://127.0.0.1:18787")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_sens.status(), StatusCode::FORBIDDEN);

    // 8. Security posture endpoint reports active defenses
    let r_posture = app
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
    let body: Value = serde_json::from_slice(
        &axum::body::to_bytes(r_posture.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(body["version"], "3.2.1");
    assert_eq!(body["csrf_token_active"], true);
    assert_eq!(body["exact_port_cors"], true);
    assert_eq!(body["ssrf_dns_pinning"], true);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn v3_2_ssrf_url_proxy_and_payload_hardening() {
    for bad in [
        "http://user:pass@example.com/sub",
        "http://example.com:22/sub",
        "http://example.com:6379/sub",
        "http://example.com:3389/sub",
        "http://metadata.azure.com/latest",
        "http://router.lan/config",
        "http://192.0.2.1/sub",
        "http://198.18.0.1/sub",
        "http://[::ffff:127.0.0.1]/sub",
        "http://[64:ff9b::127.0.0.1]/sub",
        "http://[2001:db8::1]/sub",
    ] {
        assert!(
            validate_external_url_syntax(bad).is_err(),
            "expected SSRF block for {bad}"
        );
    }
    assert!(validate_external_url_syntax("https://example.com/sub").is_ok());

    assert!(validate_local_proxy_url("http://127.0.0.1:17890").is_ok());
    assert!(validate_local_proxy_url("socks5://127.0.0.1:1080").is_ok());
    assert!(validate_local_proxy_url("socks5h://127.0.0.1:1080").is_err());
    assert!(validate_local_proxy_url("http://10.0.0.5:8080").is_err());
    assert!(validate_local_proxy_url("ftp://127.0.0.1:21").is_err());

    assert!(validate_subscription_payload(Some("image/png"), b"hello").is_err());
    assert!(validate_subscription_payload(Some("text/plain"), b"MZ\x90\x00").is_err());
    assert!(validate_subscription_payload(Some("text/html"), b"<!doctype html><html>err</html>").is_err());
    assert!(validate_subscription_payload(
        Some("text/plain; charset=utf-8"),
        b"vless://11111111-1111-1111-1111-111111111111@example.com:443#OK"
    )
    .is_ok());
}

#[test]
fn v3_2_job_object_pid_verification_and_crash_recovery() {
    if cfg!(windows) {
        assert!(ChildJobObject::new_kill_on_close().is_ok());
        let my_pid = std::process::id();
        // Our own test binary is NOT mihomo.exe, so PID mismatch must protect it
        assert!(!process_image_matches_engine(my_pid, "mihomo"));
    }

    let dir = std::env::temp_dir().join(format!("echelon-recover-{}", uuid::Uuid::new_v4()));
    let rt_dir = dir.join("vpn_runtime");
    std::fs::create_dir_all(&rt_dir).unwrap();
    std::fs::write(rt_dir.join("config.yaml"), "stale: true").unwrap();
    std::fs::write(rt_dir.join("xray-config.json"), "{}").unwrap();
    let snap = SystemProxySnapshot {
        proxy_enable: 0,
        proxy_server: String::new(),
        proxy_override: String::new(),
    };
    save_proxy_guard_detailed(&dir, &snap, std::process::id(), "mihomo", "mihomo.exe", "local_only", 17890)
        .unwrap();

    let rep = recover_network_state(&dir);
    assert!(rep.proxy_guard_found);
    assert!(rep.pid_skipped_mismatch);
    assert!(!rep.pid_terminated);
    assert_eq!(rep.stale_configs_removed, 2);
    assert!(!rt_dir.join("proxy_guard.json").exists());

    let mgr = VpnManager::new();
    let st = mgr.status();
    assert!(!st.engine_alive);
    assert!(st.engine_pid.is_none());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn v3_2_documentation_and_version_consistency() {
    let cargo = include_str!("../Cargo.toml");
    let rc = include_str!("../assets/app.rc");
    let manifest = include_str!("../assets/app.manifest");
    let html = include_str!("../src/ui/index.html");
    let security = include_str!("../SECURITY.md");
    let readme = include_str!("../README.md");
    let arch = include_str!("../ARCHITECTURE.md");
    let bench = include_str!("../BENCHMARKS.md");
    let changelog = include_str!("../CHANGELOG.md");
    let notes = include_str!("../RELEASE_NOTES_v3.2.1.md");

    assert!(cargo.contains("version = \"3.2.1\""));
    assert!(rc.contains("3,2,1,0"));
    assert!(manifest.contains("version=\"3.2.1.0\""));
    assert!(html.contains("<title>Echelon v3.2.1</title>"));
    assert_eq!(html.matches("v3.2.1").count(), 3);

    for (name, doc) in [
        ("SECURITY.md", security),
        ("README.md", readme),
        ("ARCHITECTURE.md", arch),
        ("BENCHMARKS.md", bench),
        ("CHANGELOG.md", changelog),
        ("RELEASE_NOTES_v3.2.1.md", notes),
    ] {
        assert!(doc.contains("3.2.1"), "{name} missing 3.2.1");
        let lower = doc.to_ascii_lowercase();
        assert!(!lower.contains("pattng"), "{name} contains pattng");
        assert!(!lower.contains("freesocks"), "{name} contains freesocks");
    }
    assert!(!security.contains("v2.1.0-pre | Active Pre-Release"));
    assert!(readme.contains("23 Rust source files"));
    assert!(readme.contains("46.81"));
    assert!(arch.contains("23 Rust source files"));
}

#[test]
fn test_v3_2_full_english_ui_parity_and_device_agnostic_docs() {
    let html = include_str!("../src/ui/index.html");
    let js = include_str!("../src/ui/app.js");

    let has_persian = |s: &str| s.chars().any(|c| ('\u{0600}'..='\u{06FF}').contains(&c));

    // Every line in index.html containing Persian text must carry data-i18n= or data-i18n-title=
    for (idx, line) in html.lines().enumerate() {
        if has_persian(line) {
            assert!(
                line.contains("data-i18n=") || line.contains("data-i18n-title="),
                "index.html line {} has Persian text without data-i18n: {}",
                idx + 1,
                line.trim()
            );
        }
    }

    // I18N.en block must contain zero Persian/Arabic characters
    let en_start = js.find("    en: {").expect("I18N.en start");
    let en_end = js[en_start..].find("  };").expect("I18N.en end") + en_start;
    let en_block = &js[en_start..en_end];
    assert!(
        !has_persian(en_block),
        "I18N.en block must not contain Persian/Arabic characters"
    );

    // langToggleBtn must never render Persian glyphs in English mode
    assert!(js.contains("lang === \"fa\" ? \"EN\" : \"FA\""));

    // Active docs must remain device-agnostic (no hardware specs or machine names)
    let forbidden_hw = [
        "hardware specs",
        "captured on **Windows 11",
        "16 GB",
        "8 core",
        "Ryzen",
        "Quadro",
        "ThinkPad",
        "DESKTOP-",
        "LAPTOP-",
    ];
    for (name, doc) in [
        ("README.md", include_str!("../README.md")),
        ("BENCHMARKS.md", include_str!("../BENCHMARKS.md")),
        ("SECURITY.md", include_str!("../SECURITY.md")),
        ("ARCHITECTURE.md", include_str!("../ARCHITECTURE.md")),
        ("CHANGELOG.md", include_str!("../CHANGELOG.md")),
        ("CONTRIBUTING.md", include_str!("../CONTRIBUTING.md")),
        ("RELEASE_NOTES_v3.2.1.md", include_str!("../RELEASE_NOTES_v3.2.1.md")),
    ] {
        for needle in forbidden_hw {
            assert!(
                !doc.contains(needle),
                "{name} contains forbidden hardware/device reference: {needle}"
            );
        }
    }
    assert!(include_str!("../README.md").contains("Echelon-v3.2.1-win64.zip"));
}
