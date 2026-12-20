use axum::body::Body;
use axum::http::{Request, StatusCode};
use masque_lantern_studio::lantern::parse_custom_link;
use masque_lantern_studio::models::{AppSettings, LanternPayload, MixedSettings, RegionalNode, WindowGeometry};
use masque_lantern_studio::region_discovery::regional_node_to_custom;
use masque_lantern_studio::server::{build_router, AppState};
use masque_lantern_studio::storage::AppStorage;
use masque_lantern_studio::vpn::{build_vpn_clash_config_with_options, VpnConnectRequest};
use masque_lantern_studio::win_native::{get_primary_work_area_logical, sanitize_geometry};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tower::ServiceExt;

#[test]
fn test_v1_3_app_settings_defaults_clean_exit_and_ui_scale() {
    let s = AppSettings::default();
    assert!(!s.close_to_tray, "Default close_to_tray must be false so X exits cleanly");
    assert_eq!(s.ui_scale, "auto");

    let (work_w, work_h) = get_primary_work_area_logical();
    assert!(work_w >= 640 && work_w <= 3840);
    assert!(work_h >= 480 && work_h <= 2160);

    let huge = WindowGeometry {
        x: -99999,
        y: -99999,
        width: 9999,
        height: 9999,
        maximized: false,
    };
    let clamped = sanitize_geometry(huge);
    assert!(clamped.width <= work_w.max(640));
    assert!(clamped.height <= work_h.max(480));
    assert!(clamped.x >= 0 && clamped.y >= 0);
}

#[test]
fn test_v1_3_manifest_and_rc_per_monitor_dpi_v2() {
    let manifest = include_str!("../assets/app.manifest");
    let rc = include_str!("../assets/app.rc");
    assert!(manifest.contains("PerMonitorV2"));
    assert!(manifest.contains("dpiAware"));
    assert!(manifest.contains("longPathAware"));
    assert!(rc.contains("1 24 \"app.manifest\""));
    assert!(rc.contains("3,2,0,0"));
}

#[test]
fn test_v1_3_regional_node_conversion_vpn_exit_pin_exact_match_and_real_mihomo() {
    let ae_link = "vless://11111111-1111-4111-8111-111111111111@185.199.108.153:443?security=tls&sni=cdn.example.ae&type=ws#Dubai";
    let parsed_ae = parse_custom_link(ae_link).expect("parse AE vless");
    let ae_reg = RegionalNode {
        id: "reg-ae-185.199.108.153-443".into(),
        name: "Regional | 🇦🇪 AE · Dubai (42ms)".into(),
        protocol: "vless".into(),
        host: "185.199.108.153".into(),
        port: 443,
        country_code: "AE".into(),
        flag: "🇦🇪".into(),
        city: "Dubai".into(),
        isp: "Etisalat".into(),
        link: ae_link.into(),
        source: "SoliSpirit".into(),
        ping_ms: Some(42),
        geo_verified: true,
        checked_at: "2026-12-08T18:00:00Z".into(),
        parsed_outbound: parsed_ae.parsed_outbound,
    };

    let qa_link = "socks5://176.202.184.21:8080#Doha";
    let parsed_qa = parse_custom_link(qa_link).expect("parse QA socks5");
    let qa_reg = RegionalNode {
        id: "reg-qa-176.202.184.21-8080".into(),
        name: "Regional | 🇶🇦 QA · Doha (58ms)".into(),
        protocol: "socks5".into(),
        host: "176.202.184.21".into(),
        port: 8080,
        country_code: "QA".into(),
        flag: "🇶🇦".into(),
        city: "Doha".into(),
        isp: "Ooredoo".into(),
        link: qa_link.into(),
        source: "Proxifly".into(),
        ping_ms: Some(58),
        geo_verified: true,
        checked_at: "2026-12-08T18:00:00Z".into(),
        parsed_outbound: parsed_qa.parsed_outbound,
    };

    let custom_nodes = vec![regional_node_to_custom(&ae_reg), regional_node_to_custom(&qa_reg)];
    let mut mixed = MixedSettings::default();
    mixed.exit_pin.enabled = true;
    mixed.exit_pin.country = Some("AE".into());
    let req = VpnConnectRequest {
        mode: "local_only".into(),
        routing_mode: "rule".into(),
        exit_pin_country: Some("AE".into()),
        ..Default::default()
    };

    let built = build_vpn_clash_config_with_options(
        None,
        &LanternPayload::default(),
        &custom_nodes,
        &mixed,
        &req,
        "local_only",
        "rule",
        17890,
        19090,
        19091,
        false,
    )
    .expect("build vpn config with regional nodes");

    assert!(built.servers.iter().any(|s| s.group == "Regional" && s.country_code == "AE"));
    assert!(built.servers.iter().any(|s| s.group == "Regional" && s.country_code == "QA"));
    assert_eq!(built.exit_pin_status, "matched_exact");

    // Validate with real mihomo.exe if installed
    let mihomo_candidates = [
        r"D:\Program Files\V2RayN\bin\mihomo\mihomo.exe",
        r"D:\Program Files\MasqueLantern Studio\data\cores\mihomo.exe",
    ];
    if let Some(bin) = mihomo_candidates.iter().find(|p| PathBuf::from(p).exists()) {
        let tmp = std::env::temp_dir().join("aetherglass_v13_reg_test.yaml");
        std::fs::write(&tmp, &built.yaml).unwrap();
        let out = Command::new(bin)
            .args(["-t", "-f", tmp.to_str().unwrap()])
            .output()
            .expect("run mihomo -t");
        let _ = std::fs::remove_file(&tmp);
        assert!(
            out.status.success(),
            "mihomo -t failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[tokio::test]
async fn test_v1_3_api_regions_status_and_app_exit_route() {
    let dir = std::env::temp_dir().join(format!("ag_v13_test_{}", uuid::Uuid::new_v4()));
    let storage = AppStorage::with_dir(dir.clone());
    let state = AppState::new_with_storage(storage, None, None);
    let quit_called = Arc::new(AtomicBool::new(false));
    let qflag = quit_called.clone();
    state.set_quit_callback(Arc::new(move || {
        qflag.store(true, Ordering::SeqCst);
    }));

    let app = build_router(state.clone());

    let res_reg = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/regions/status")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_reg.status(), StatusCode::OK);

    // Cross-origin POST /api/app/exit must be blocked with 403
    let res_csrf = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/app/exit")
                .header("Origin", "https://evil.example")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_csrf.status(), StatusCode::FORBIDDEN);

    let csrf_tok = state.session_csrf_token.clone();
    // Same-origin POST /api/app/exit must succeed and trigger quit_cb
    let res_exit = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/app/exit")
                .header("Origin", "http://127.0.0.1:8787")
                .header("Sec-Fetch-Site", "same-origin")
                .header("X-Echelon-Token", &csrf_tok)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_exit.status(), StatusCode::OK);
    tokio::time::sleep(std::time::Duration::from_millis(220)).await;
    assert!(quit_called.load(Ordering::SeqCst));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_v1_3_ui_responsive_dpi_regional_and_exit_hooks() {
    let html = include_str!("../src/ui/index.html");
    let css = include_str!("../src/ui/styles.css");
    let js = include_str!("../src/ui/app.js");

    assert!(html.contains("class=\"mobile-topbar\""));
    assert!(html.contains("id=\"sidebarToggleBtn\""));
    assert!(html.contains("id=\"appExitBtn\""));
    assert!(html.contains("id=\"mobileExitBtn\""));
    assert!(html.contains("id=\"vpnRegionDiscoverBar\""));
    assert!(html.contains("id=\"sUiScale\""));
    assert!(!css.contains(".nav-group-lbl, .nav-btn kbd, .brand-sub, .nav-footer { display: none; }"));
    assert!(css.contains(".mobile-topbar"));
    assert!(css.contains(".sidebar-collapsed"));
    assert!(js.contains("initResponsiveLayout"));
    assert!(js.contains("ResizeObserver"));
    assert!(js.contains("/api/regions/discover"));
    assert!(js.contains("/api/app/exit"));
}
