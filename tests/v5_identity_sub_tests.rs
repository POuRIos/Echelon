use axum::{
    body::Body,
    http::{header, Request, StatusCode},
};
use base64::{engine::general_purpose, Engine as _};
use masque_lantern_studio::lantern::parse_lantern_config_json;
use masque_lantern_studio::masque::generator::collect_masque_server_items;
use masque_lantern_studio::mixed::{collect_mixed_server_items, generate_mixed_config};
use masque_lantern_studio::models::{LanternPayload, MasqueKey, MasqueSettings, MixedSettings};
use masque_lantern_studio::server::{build_router, AppState};
use masque_lantern_studio::storage::AppStorage;
use serde_json::{json, Value};
use std::sync::atomic::Ordering;
use tower::ServiceExt;

fn sample_key() -> MasqueKey {
    MasqueKey {
        id: "test-key-v5".into(),
        label: "Test Key v5.0".into(),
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
                "tag": "vless-fresh-1",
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
                        "tag": "vless-fresh-1",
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
fn test_v5_stale_lantern_tags_never_empty() {
    let key = sample_key();
    let lantern = sample_lantern();
    let mut ms = MixedSettings::default();
    ms.selected_lantern_tags = Some(vec!["stale-uuid-tag-does-not-exist".into()]);
    ms.output_format = "clash".into();
    let out = generate_mixed_config(Some(&key), &lantern, &[], &ms);
    assert!(out.text.contains("34.246.223.141"), "Stale selected_lantern_tags must fall back to all live entries");
    let items = collect_mixed_server_items(Some(&key), &lantern, &[], &ms);
    assert!(items.iter().any(|i| i.source == "lantern" && i.host == "34.246.223.141"));
}

#[tokio::test]
async fn test_v5_sub_smart_ua_auto_detect_and_non_empty() {
    let dir = std::env::temp_dir().join(format!("mls_v5_ua_{}", uuid::Uuid::new_v4()));
    let state = AppState::new_with_storage(AppStorage::with_dir(dir.clone()), None, None);
    state.add_or_activate_key(sample_key());
    let app = build_router(state);

    // 1. Clash Verge UA -> Clash YAML
    let r_clash = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/sub?mode=mixed&format=auto")
                .header(header::USER_AGENT, "clash-verge/2.0.0")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_clash.status(), StatusCode::OK);
    let cnt_hdr = r_clash.headers().get("x-server-count").unwrap().to_str().unwrap().parse::<usize>().unwrap();
    assert!(cnt_hdr > 0);
    let body_c = String::from_utf8_lossy(&axum::body::to_bytes(r_clash.into_body(), usize::MAX).await.unwrap()).to_string();
    assert!(body_c.contains("proxies:"));

    // 2. Hiddify UA -> sing-box JSON
    let r_sb = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/sub?mode=mixed&format=auto")
                .header(header::USER_AGENT, "Hiddify/2.5.0")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_sb.status(), StatusCode::OK);
    let body_sb = String::from_utf8_lossy(&axum::body::to_bytes(r_sb.into_body(), usize::MAX).await.unwrap()).to_string();
    assert!(serde_json::from_str::<Value>(&body_sb).is_ok());

    // 3. v2rayNG UA -> Base64 links
    let r_v2 = app
        .oneshot(
            Request::builder()
                .uri("/sub?mode=mixed&format=auto")
                .header(header::USER_AGENT, "v2rayNG/1.8.5")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_v2.status(), StatusCode::OK);
    let body_v2 = String::from_utf8_lossy(&axum::body::to_bytes(r_v2.into_body(), usize::MAX).await.unwrap()).to_string();
    let decoded = String::from_utf8(general_purpose::STANDARD.decode(body_v2.trim()).unwrap()).unwrap();
    assert!(
        decoded.contains("vless://")
            || decoded.contains("hysteria2://")
            || decoded.contains("ss://")
            || decoded.contains("masque://"),
        "Decoded v2rayNG subscription should contain valid share links: {decoded}"
    );

    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn test_v5_identity_create_compile_and_isolated_sub_urls() {
    let dir = std::env::temp_dir().join(format!("mls_v5_id_{}", uuid::Uuid::new_v4()));
    let state = AppState::new_with_storage(AppStorage::with_dir(dir.clone()), None, None);
    state.add_or_activate_key(sample_key());
    let app = build_router(state);

    let mut ms_a = MixedSettings::default();
    ms_a.include_lantern = false;
    ms_a.masque.count = 2;

    let mut ms_b = MixedSettings::default();
    ms_b.include_lantern = false;
    ms_b.masque.count = 4;

    let r_a = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/identities")
                .header("content-type", "application/json")
                .body(Body::from(json!({ "name": "Alice Phone", "mixed_settings": ms_a }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_a.status(), StatusCode::OK);
    let ja: Value = serde_json::from_slice(&axum::body::to_bytes(r_a.into_body(), usize::MAX).await.unwrap()).unwrap();
    let slug_a = ja["identity"]["slug"].as_str().unwrap().to_string();
    let tok_a = ja["identity"]["token"].as_str().unwrap().to_string();
    assert_eq!(ja["identity"]["compiled_servers"].as_array().unwrap().len(), 2);

    let r_b = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/identities")
                .header("content-type", "application/json")
                .body(Body::from(json!({ "name": "Bob Laptop", "mixed_settings": ms_b }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_b.status(), StatusCode::OK);
    let jb: Value = serde_json::from_slice(&axum::body::to_bytes(r_b.into_body(), usize::MAX).await.unwrap()).unwrap();
    let slug_b = jb["identity"]["slug"].as_str().unwrap().to_string();
    let tok_b = jb["identity"]["token"].as_str().unwrap().to_string();
    assert_eq!(jb["identity"]["compiled_servers"].as_array().unwrap().len(), 4);
    assert_ne!(slug_a, slug_b);
    assert_ne!(tok_a, tok_b);

    // Fetch Alice sub with Bob token -> 401
    let r_cross = app
        .clone()
        .oneshot(Request::builder().uri(format!("/u/{slug_a}?token={tok_b}")).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(r_cross.status(), StatusCode::UNAUTHORIZED);

    // Fetch Alice sub with Alice token -> 200
    let r_ok = app
        .oneshot(Request::builder().uri(format!("/u/{slug_a}?token={tok_a}&format=clash")).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(r_ok.status(), StatusCode::OK);
    assert_eq!(r_ok.headers().get("x-server-count").unwrap().to_str().unwrap(), "2");

    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn test_v5_identity_token_rotation_disable_and_expiry() {
    let dir = std::env::temp_dir().join(format!("mls_v5_rot_{}", uuid::Uuid::new_v4()));
    let state = AppState::new_with_storage(AppStorage::with_dir(dir.clone()), None, None);
    state.add_or_activate_key(sample_key());
    let app = build_router(state);

    let r_c = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/identities")
                .header("content-type", "application/json")
                .body(Body::from(json!({ "name": "TestUser", "mixed_settings": { "include_lantern": false } }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let jc: Value = serde_json::from_slice(&axum::body::to_bytes(r_c.into_body(), usize::MAX).await.unwrap()).unwrap();
    let id = jc["identity"]["id"].as_str().unwrap().to_string();
    let slug = jc["identity"]["slug"].as_str().unwrap().to_string();
    let old_tok = jc["identity"]["token"].as_str().unwrap().to_string();

    // Rotate token -> old token becomes 401, new token works
    let r_rot = app
        .clone()
        .oneshot(Request::builder().method("POST").uri(format!("/api/identities/{id}/rotate-token")).body(Body::empty()).unwrap())
        .await
        .unwrap();
    let jrot: Value = serde_json::from_slice(&axum::body::to_bytes(r_rot.into_body(), usize::MAX).await.unwrap()).unwrap();
    let new_tok = jrot["identity"]["token"].as_str().unwrap().to_string();
    assert_ne!(old_tok, new_tok);
    assert_eq!(
        app.clone().oneshot(Request::builder().uri(format!("/u/{slug}?token={old_tok}")).body(Body::empty()).unwrap()).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );

    // Toggle disabled -> 403
    app.clone()
        .oneshot(Request::builder().method("POST").uri(format!("/api/identities/{id}/toggle")).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(
        app.clone().oneshot(Request::builder().uri(format!("/u/{slug}?token={new_tok}")).body(Body::empty()).unwrap()).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );

    // Re-enable & set past expiry -> 403
    app.clone()
        .oneshot(Request::builder().method("POST").uri(format!("/api/identities/{id}/toggle")).body(Body::empty()).unwrap())
        .await
        .unwrap();
    app.clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/identities/{id}/update"))
                .header("content-type", "application/json")
                .body(Body::from(json!({ "expires_at": "2020-01-01T00:00:00Z" }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        app.oneshot(Request::builder().uri(format!("/u/{slug}?token={new_tok}")).body(Body::empty()).unwrap()).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );

    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn test_v5_identity_download_and_offline_non_empty_fallback() {
    let dir = std::env::temp_dir().join(format!("mls_v5_dl_{}", uuid::Uuid::new_v4()));
    let state = AppState::new_with_storage(AppStorage::with_dir(dir.clone()), None, None);
    state.add_or_activate_key(sample_key());
    let app = build_router(state);

    let r_c = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/identities")
                .header("content-type", "application/json")
                .body(Body::from(json!({ "name": "OfflineUser", "mixed_settings": { "include_lantern": false } }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let jc: Value = serde_json::from_slice(&axum::body::to_bytes(r_c.into_body(), usize::MAX).await.unwrap()).unwrap();
    let slug = jc["identity"]["slug"].as_str().unwrap().to_string();
    let tok = jc["identity"]["token"].as_str().unwrap().to_string();

    let r_dl = app
        .oneshot(Request::builder().uri(format!("/u/{slug}/download?token={tok}&format=clash")).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(r_dl.status(), StatusCode::OK);
    let cd = r_dl.headers().get(header::CONTENT_DISPOSITION).unwrap().to_str().unwrap().to_string();
    assert!(cd.contains("attachment"));
    let body = axum::body::to_bytes(r_dl.into_body(), usize::MAX).await.unwrap();
    assert!(!body.is_empty());

    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn test_v5_identity_token_dpapi_encrypted_at_rest() {
    let dir = std::env::temp_dir().join(format!("mls_v5_dpapi_{}", uuid::Uuid::new_v4()));
    let state = AppState::new_with_storage(AppStorage::with_dir(dir.clone()), None, None);
    state.add_or_activate_key(sample_key());
    let app = build_router(state);

    let r_c = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/identities")
                .header("content-type", "application/json")
                .body(Body::from(json!({ "name": "DpapiUser", "mixed_settings": { "include_lantern": false } }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let jc: Value = serde_json::from_slice(&axum::body::to_bytes(r_c.into_body(), usize::MAX).await.unwrap()).unwrap();
    let tok = jc["identity"]["token"].as_str().unwrap().to_string();

    let raw_disk = std::fs::read_to_string(dir.join("identities.json")).unwrap();
    assert!(raw_disk.contains("enc:dpapi:"), "Identity token must be DPAPI-encrypted on disk");
    assert!(!raw_disk.contains(&tok), "Plaintext token must not appear on disk");

    let reloaded = AppStorage::with_dir(dir.clone()).load_identities();
    assert_eq!(reloaded[0].token, tok);

    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn test_v5_server_links_extracted_for_all_generators() {
    let key = sample_key();
    let ms = MasqueSettings::default();
    let items = collect_masque_server_items(&key, &ms);
    assert_eq!(items.len(), ms.count);
    assert!(items.iter().all(|i| i.link.starts_with("masque://")));
}

#[tokio::test]
async fn test_v5_sub_verify_endpoint_returns_live_counts_and_links() {
    let dir = std::env::temp_dir().join(format!("mls_v5_ver_{}", uuid::Uuid::new_v4()));
    let state = AppState::new_with_storage(AppStorage::with_dir(dir.clone()), None, None);
    state.add_or_activate_key(sample_key());
    let app = build_router(state);

    let r = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/sub/verify")
                .header("content-type", "application/json")
                .body(Body::from(json!({ "mode": "masque", "format": "auto", "user_agent": "clash-verge/2.0" }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let j: Value = serde_json::from_slice(&axum::body::to_bytes(r.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert_eq!(j["ok"], true);
    assert_eq!(j["resolved_format"], "clash");
    assert!(j["server_count"].as_u64().unwrap() >= 3);
    assert!(!j["server_links"].as_array().unwrap().is_empty());

    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn test_v5_lan_private_ip_host_allowed_external_blocked() {
    let dir = std::env::temp_dir().join(format!("mls_v5_host_{}", uuid::Uuid::new_v4()));
    let state = AppState::new_with_storage(AppStorage::with_dir(dir.clone()), None, None);
    let app = build_router(state);

    let ok_lan = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/health")
                .header(header::HOST, "192.168.1.42:8787")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_lan.status(), StatusCode::OK);

    let blocked_ext = app
        .oneshot(
            Request::builder()
                .uri("/health")
                .header(header::HOST, "evil.example:8787")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(blocked_ext.status(), StatusCode::FORBIDDEN);

    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn test_v5_runtime_port_isolated_from_persisted_settings() {
    let dir = std::env::temp_dir().join(format!("mls_v5_port_{}", uuid::Uuid::new_v4()));
    let state = AppState::new_with_storage(AppStorage::with_dir(dir.clone()), None, None);
    state.runtime_port.store(19930, Ordering::Relaxed);
    let app = build_router(state.clone());

    let r = app
        .oneshot(Request::builder().uri("/health").body(Body::empty()).unwrap())
        .await
        .unwrap();
    let j: Value = serde_json::from_slice(&axum::body::to_bytes(r.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert_eq!(j["port"], 19930);
    assert_eq!(j["configured_port"], 8787);

    let _ = std::fs::remove_dir_all(dir);
}
