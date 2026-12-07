use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use masque_lantern_studio::lantern::{clean_link_fragment, parse_lantern_config_json, strip_at_handle};
use masque_lantern_studio::latency::{
    compute_quality_grade, evaluate_ip_leak_verdict, probe_psiphon_socks,
    run_precision_latency_probes, socks5_http_get,
};
use masque_lantern_studio::mixed::exit_pin::simulate_route;
use masque_lantern_studio::mixed::generate_mixed_config;
use masque_lantern_studio::models::{
    AppSettings, HopIpCheck, LanternPayload, LatencyTarget, MasqueKey, MixedSettings,
    PsiphonSettings,
};
use masque_lantern_studio::server::{build_router, AppState};
use masque_lantern_studio::storage::AppStorage;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tower::ServiceExt;

fn sample_key() -> MasqueKey {
    MasqueKey {
        id: "k-v7".into(),
        label: "v7-Key".into(),
        private_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
        endpoint_pub_key: "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=".into(),
        ipv4: "172.16.0.2".into(),
        ipv6: "2606:4700:110:8::2".into(),
        license: None,
        access_token: None,
        created_at: "2026-12-02T00:00:00Z".into(),
        source: "test".into(),
    }
}

#[test]
fn test_v7_lantern_at_handle_stripping_preserves_uri_userinfo() {
    assert_eq!(
        strip_at_handle("🇩🇪 Germany · Frankfurt @configwireguard"),
        "🇩🇪 Germany · Frankfurt"
    );
    assert_eq!(
        strip_at_handle("🇺🇸 US - New York | @channel_name"),
        "🇺🇸 US - New York"
    );
    assert_eq!(strip_at_handle("🇫🇷 France @a @b"), "🇫🇷 France");

    // Must preserve userinfo@host before # while stripping @handle after #
    let vless = "vless://11111111-1111-1111-1111-111111111111@203.0.113.10:443?security=reality#DE%20Frankfurt%20%40mychannel";
    let cleaned_vless = clean_link_fragment(vless);
    assert!(cleaned_vless.starts_with("vless://11111111-1111-1111-1111-111111111111@203.0.113.10:443"));
    assert!(!cleaned_vless.contains("mychannel"));
    assert!(cleaned_vless.contains("DE%20Frankfurt"));

    let hy2 = "hysteria2://secretpass@198.51.100.2:443/#%F0%9F%87%A9%F0%9F%87%AA%20DE%20%40tg_bot";
    let cleaned_hy2 = clean_link_fragment(hy2);
    assert!(cleaned_hy2.starts_with("hysteria2://secretpass@198.51.100.2:443/#"));
    assert!(!cleaned_hy2.contains("tg_bot"));

    let raw = json!({
        "ok": true,
        "entries": [{
            "tag": "t1",
            "protocol": "vless",
            "host": "203.0.113.10",
            "port": 443,
            "country_code": "DE",
            "country_name": "Germany",
            "flag": "🇩🇪",
            "name": "🇩🇪 Germany · Frankfurt @configwireguard",
            "link": vless
        }],
        "links": [vless]
    });
    let payload = parse_lantern_config_json(&raw).unwrap();
    assert_eq!(payload.entries[0].name, "🇩🇪 Germany · Frankfurt");
    assert!(!payload.entries[0].name.contains('@'));
    assert!(!payload.links[0].contains("mychannel"));
}

#[test]
fn test_v7_psiphon_exit_loopback_vs_remote_and_route_sim() {
    let key = sample_key();
    let lantern = LanternPayload::default();

    // 1. Loopback Psiphon (127.0.0.1:1080) MUST NOT emit dialer-proxy/detour/dialerProxy
    let mut ms_local = MixedSettings::default();
    ms_local.include_lantern = false;
    ms_local.exit_pin.enabled = true;
    ms_local.exit_pin.via_masque = true;
    ms_local.exit_pin.strict = true;
    ms_local.psiphon = PsiphonSettings {
        enabled: true,
        use_as_exit: true,
        socks_host: "127.0.0.1".into(),
        socks_port: 1080,
        region: "DE".into(),
        ..Default::default()
    };

    for fmt in ["clash", "singbox", "xray_pc", "xray_mobile", "links"] {
        ms_local.output_format = fmt.into();
        let out = generate_mixed_config(Some(&key), &lantern, &[], &ms_local);
        assert!(out.validation.valid, "format {fmt} invalid: {:?}", out.validation.errors);
        assert!(
            !out.validation.security_warnings.iter().any(|w| w.contains("socks5")),
            "loopback socks5 should not trigger plaintext warning in {fmt}: {:?}",
            out.validation.security_warnings
        );
        if fmt == "clash" {
            assert!(out.text.contains("Psiphon Exit (DE)"));
            assert!(out.text.contains("Pinned-Exit"));
            assert!(!out.text.contains("dialer-proxy: \"Front-Endpoint\""));
        } else if fmt == "singbox" {
            assert!(out.text.contains("Psiphon Exit (DE)"));
            assert!(!out.text.contains("\"detour\": \"masque-auto\""));
        } else if fmt == "xray_pc" {
            assert!(out.text.contains("\"protocol\": \"socks\""));
            assert!(out.text.contains("\"tag\": \"pinned-exit\""));
            assert!(!out.text.contains("\"dialerProxy\""));
        } else if fmt == "links" {
            assert!(out.text.contains("socks5://127.0.0.1:1080#Psiphon%20Exit%20%28DE%29"));
        }
    }

    // Route simulator routes antigravity.google to Psiphon Exit even with include_lantern=false
    let sim = simulate_route("https://antigravity.google/v1", &ms_local, &lantern, true);
    assert_eq!(sim.action, "pinned_exit");
    assert!(sim.outbound_label.contains("Psiphon DE"));
    assert!(sim.hop_path.iter().any(|h| h.contains("Psiphon Exit")));

    // 2. Remote Psiphon (203.0.113.20:1080) with via_masque=true MUST attach front-hop chaining
    let mut ms_remote = ms_local.clone();
    ms_remote.psiphon.socks_host = "203.0.113.20".into();
    ms_remote.output_format = "clash".into();
    let out_remote = generate_mixed_config(Some(&key), &lantern, &[], &ms_remote);
    assert!(out_remote.validation.valid);
    assert!(out_remote.text.contains("dialer-proxy: \"Front-Endpoint\""));
}

/// Starts an in-process HTTP server (/generate_204 -> 204, /cdn-cgi/trace -> 200)
/// and an in-process RFC 1928 SOCKS5 proxy forwarding everything to that HTTP server.
async fn spawn_mock_socks5_and_204_server() -> (u16, tokio::task::JoinHandle<()>) {
    let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_port = http_listener.local_addr().unwrap().port();

    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = http_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let resp = if req.contains("/cdn-cgi/trace") {
                    "HTTP/1.1 200 OK\r\nContent-Length: 41\r\nConnection: close\r\n\r\nip=198.51.100.42\nloc=DE\ncolo=FRA\nwarp=off"
                } else {
                    "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                };
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });

    let socks_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socks_port = socks_listener.local_addr().unwrap().port();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut client, _)) = socks_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut greet = [0u8; 3];
                if client.read_exact(&mut greet).await.is_err() {
                    return;
                }
                let _ = client.write_all(&[0x05, 0x00]).await;
                let mut hdr = [0u8; 4];
                if client.read_exact(&mut hdr).await.is_err() {
                    return;
                }
                match hdr[3] {
                    0x01 => {
                        let mut skip = [0u8; 6];
                        let _ = client.read_exact(&mut skip).await;
                    }
                    0x03 => {
                        let mut len = [0u8; 1];
                        let _ = client.read_exact(&mut len).await;
                        let mut skip = vec![0u8; len[0] as usize + 2];
                        let _ = client.read_exact(&mut skip).await;
                    }
                    0x04 => {
                        let mut skip = [0u8; 18];
                        let _ = client.read_exact(&mut skip).await;
                    }
                    _ => return,
                }
                let _ = client
                    .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                    .await;
                if let Ok(mut upstream) =
                    tokio::net::TcpStream::connect(("127.0.0.1", http_port)).await
                {
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                }
            });
        }
    });

    (socks_port, handle)
}

#[tokio::test]
async fn test_v7_socks5_204_real_delay_and_psiphon_probe() {
    let (socks_port, _h) = spawn_mock_socks5_and_204_server().await;

    let (code, _, ms) = socks5_http_get(
        "127.0.0.1",
        socks_port,
        "connectivitycheck.gstatic.com",
        80,
        "/generate_204",
        2500,
    )
    .await
    .unwrap();
    assert_eq!(code, 204);
    assert!(ms >= 1);

    let probe = probe_psiphon_socks("127.0.0.1", socks_port, 2500).await;
    assert!(probe.ok);
    assert_eq!(probe.http_status, Some(204));
    assert_eq!(probe.exit_ip.as_deref(), Some("198.51.100.42"));
    assert_eq!(probe.exit_loc.as_deref(), Some("DE"));

    let res = run_precision_latency_probes(
        vec![LatencyTarget {
            id: "psiphon-exit".into(),
            name: "Psiphon DE".into(),
            host: "127.0.0.1".into(),
            port: socks_port,
            source: "psiphon".into(),
            protocol: "socks5".into(),
            transport: "socks5".into(),
        }],
        "http://connectivitycheck.gstatic.com/generate_204",
    )
    .await;
    assert_eq!(res.len(), 1);
    assert!(res[0].ok);
    assert_eq!(res[0].probe_method, "socks5_204");
    assert_eq!(res[0].http_status, Some(204));
    assert!(res[0].real_delay_ms.is_some());
    assert_eq!(res[0].loss_pct, 0);
    assert_eq!(res[0].grade, "A+");
    assert_eq!(compute_quality_grade(false, None, None, 100), "F");
}

#[test]
fn test_v7_ip_leak_audit_verdicts() {
    let ms = MixedSettings {
        exit_pin: masque_lantern_studio::models::ExitPinSettings {
            enabled: true,
            strict: true,
            ..Default::default()
        },
        ..Default::default()
    };
    let direct = HopIpCheck {
        label: "Direct".into(),
        via: "direct".into(),
        reachable: true,
        ip: Some("198.51.100.1".into()),
        loc: Some("IR".into()),
        colo: None,
        warp: Some("off".into()),
        generate_204_ok: false,
        generate_204_ms: None,
        generate_204_status: None,
        google_clean: false,
        leaks_direct_ip: false,
        same_as_hop1: false,
        detail: "Direct".into(),
        ..Default::default()
    };
    let hop1_clean = HopIpCheck {
        label: "Hop 1".into(),
        via: "socks5://127.0.0.1:7890".into(),
        reachable: true,
        ip: Some("172.70.10.2".into()),
        loc: Some("NL".into()),
        colo: Some("AMS".into()),
        warp: Some("plus".into()),
        generate_204_ok: true,
        generate_204_ms: Some(75),
        generate_204_status: Some(204),
        google_clean: true,
        leaks_direct_ip: false,
        same_as_hop1: false,
        detail: "OK".into(),
        ..Default::default()
    };
    let hop2_clean = HopIpCheck {
        label: "Hop 2".into(),
        via: "socks5://127.0.0.1:1080".into(),
        reachable: true,
        ip: Some("203.0.113.55".into()),
        loc: Some("DE".into()),
        colo: Some("FRA".into()),
        warp: Some("off".into()),
        generate_204_ok: true,
        generate_204_ms: Some(110),
        generate_204_status: Some(204),
        google_clean: true,
        leaks_direct_ip: false,
        same_as_hop1: false,
        detail: "OK".into(),
        ..Default::default()
    };

    let clean_report = evaluate_ip_leak_verdict(
        direct.clone(),
        Some(hop1_clean.clone()),
        Some(hop2_clean),
        &ms,
    );
    assert!(clean_report.ok);
    assert_eq!(clean_report.verdict, "CLEAN_DUAL_HOP");
    assert_eq!(clean_report.clean_score, 100);

    let mut hop2_leak = hop1_clean.clone();
    hop2_leak.ip = direct.ip.clone();
    hop2_leak.leaks_direct_ip = true;
    let leak_report = evaluate_ip_leak_verdict(direct, Some(hop1_clean), Some(hop2_leak), &ms);
    assert!(!leak_report.ok);
    assert_eq!(leak_report.verdict, "LEAK_DETECTED");
}

#[tokio::test]
async fn test_v7_settings_amoled_liquid_glass_and_router_endpoints() {
    let tmp = std::env::temp_dir().join(format!("mls-v7-test-{}", uuid::Uuid::new_v4()));
    let storage = AppStorage::with_dir(tmp.clone());
    let mut s = AppSettings::default();
    assert_eq!(s.appearance, "liquid_glass");
    s.theme = "amoled".into();
    s.appearance = "static".into();
    storage.save_settings(&s).unwrap();
    let loaded = storage.load_settings();
    assert_eq!(loaded.theme, "amoled");
    assert_eq!(loaded.appearance, "static");

    let state = AppState::new_with_storage(storage, None, None);
    let app = build_router(state);

    // Index contains Liquid Glass, AMOLED, and Psiphon UI elements
    let idx = app
        .clone()
        .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(idx.status(), StatusCode::OK);
    let html = String::from_utf8_lossy(
        &axum::body::to_bytes(idx.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .into_owned();
    assert!(html.contains("lgCursorLens"));
    assert!(html.contains("lg-lens-refract"));
    assert!(html.contains("amoled"));
    assert!(html.contains("psiphonEnabled"));

    // Psiphon detect endpoint
    let ps = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/psiphon/detect")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ps.status(), StatusCode::OK);
    let ps_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(ps.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(ps_json["regions"].as_array().unwrap().iter().any(|r| r == "DE"));

    let _ = std::fs::remove_dir_all(tmp);
}
