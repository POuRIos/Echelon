use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use masque_lantern_studio::latency::{
    evaluate_ip_leak_verdict, probe_hop_via_socks_with_ips,
};
use masque_lantern_studio::mixed::exit_pin::{
    expand_country_preference, is_google_friendly, region_catalog, resolve_exit_entry,
    simulate_route,
};
use masque_lantern_studio::mixed::generate_mixed_config;
use masque_lantern_studio::models::{
    ExitPinSettings, HopIpCheck, LanternEntry, LanternPayload, MasqueKey, MixedSettings,
};
use masque_lantern_studio::server::{build_router, AppState};
use masque_lantern_studio::storage::AppStorage;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tower::ServiceExt;

fn sample_key() -> MasqueKey {
    MasqueKey {
        id: "k-v8".into(),
        label: "v8-Key".into(),
        private_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
        endpoint_pub_key: "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=".into(),
        ipv4: "172.16.0.2".into(),
        ipv6: "2606:4700:110:8::2".into(),
        license: None,
        access_token: None,
        created_at: "2026-12-03T00:00:00Z".into(),
        source: "test".into(),
    }
}

fn make_lantern_entry(tag: &str, cc: &str, host: &str) -> LanternEntry {
    LanternEntry {
        tag: tag.into(),
        kind: "vless".into(),
        protocol: "vless".into(),
        host: host.into(),
        port: "443".into(),
        country_code: cc.into(),
        country_name: cc.into(),
        flag: "🌐".into(),
        city: "".into(),
        name: format!("{cc} Node"),
        link: format!("vless://11111111-1111-1111-1111-111111111111@{host}:443#{cc}"),
        raw_outbound: Some(json!({
            "type": "vless",
            "tag": tag,
            "server": host,
            "server_port": 443,
            "uuid": "11111111-1111-1111-1111-111111111111",
            "tls": { "enabled": true, "server_name": "www.cloudflare.com" }
        })),
    }
}

#[test]
fn test_v8_region_catalog_arab_gulf_eu_us_and_exit_resolution() {
    let cat = region_catalog();
    assert!(cat.iter().any(|g| g.id == "arab_gulf"));
    assert!(cat.iter().any(|g| g.id == "europe"));
    assert!(cat.iter().any(|g| g.id == "americas"));
    assert!(cat.iter().any(|g| g.id == "asia_pacific"));

    for cc in ["QA", "OM", "AE", "SA", "BH", "KW", "DE", "NL", "GB", "US", "JP"] {
        assert!(is_google_friendly(cc), "{cc} should be Google-friendly");
    }

    let arab = expand_country_preference("REGION:ARAB");
    assert_eq!(&arab[..4], &["QA", "OM", "AE", "SA"]);

    let eu = expand_country_preference("REGION:EU");
    assert!(eu.contains(&"DE".to_string()) && eu.contains(&"NL".to_string()));

    let entries = vec![
        make_lantern_entry("e-de", "DE", "203.0.113.10"),
        make_lantern_entry("e-om", "OM", "203.0.113.20"),
        make_lantern_entry("e-qa", "QA", "203.0.113.30"),
        make_lantern_entry("e-us", "US", "203.0.113.40"),
    ];

    // Exact match on QA
    let pin_qa = ExitPinSettings {
        enabled: true,
        country: Some("QA".into()),
        ..Default::default()
    };
    assert_eq!(resolve_exit_entry(&entries, &pin_qa, false).unwrap().country_code, "QA");

    // Single Arab country AE unavailable -> falls back within Arab Gulf (OM/QA) before DE/US
    let pin_ae = ExitPinSettings {
        enabled: true,
        country: Some("AE".into()),
        ..Default::default()
    };
    let resolved_ae = resolve_exit_entry(&entries, &pin_ae, false).unwrap();
    assert!(matches!(resolved_ae.country_code.as_str(), "QA" | "OM"));

    // Multi-country comma priority
    let pin_multi = ExitPinSettings {
        enabled: true,
        country: Some("US,DE".into()),
        ..Default::default()
    };
    assert_eq!(resolve_exit_entry(&entries, &pin_multi, false).unwrap().country_code, "US");
}

#[test]
fn test_v8_stealth_adblock_clash_singbox_xray_validation_100() {
    let key = sample_key();
    let lantern = LanternPayload {
        ok: true,
        entries: vec![make_lantern_entry("e-qa", "QA", "203.0.113.30")],
        ..Default::default()
    };
    let mut ms = MixedSettings::default();
    ms.ad_block = true;
    ms.adblock.mode = "stealth".into();
    ms.adblock.silent_drop = true;
    ms.adblock.anti_adblock_bypass = true;
    ms.adblock.dns_stealth_noerror = true;
    ms.adblock.providers = vec![
        "category_ads".into(),
        "adguard".into(),
        "oisd".into(),
        "hagezi_pro".into(),
        "iran_persian_ads".into(),
        "telemetry_spy".into(),
        "malware_phishing".into(),
        "cryptominers".into(),
        "loyalsoldier_reject".into(),
    ];
    ms.adblock.custom_whitelist = vec!["trusted-app.example.com".into()];
    ms.adblock.custom_blacklist = vec!["tracker.bad.example".into()];
    ms.adblock.custom_lists = vec!["https://example.com/my-ads.txt".into()];
    ms.exit_pin.enabled = true;
    ms.exit_pin.country = Some("QA".into());

    // Clash YAML
    ms.output_format = "clash".into();
    let clash_out = generate_mixed_config(Some(&key), &lantern, &[], &ms);
    assert!(clash_out.validation.valid, "Clash errors: {:?}", clash_out.validation.errors);
    assert!(clash_out.validation.shadowed_rules.is_empty(), "Shadowed rules: {:?}", clash_out.validation.shadowed_rules);
    assert!(clash_out.text.contains("REJECT-DROP"));
    assert!(clash_out.text.contains("ab_oisd"));
    assert!(clash_out.text.contains("ab_hagezi_pro"));
    assert!(clash_out.text.contains("ab_iran_persian_ads"));
    assert!(clash_out.text.contains("DOMAIN,cdn.cookielaw.org,Proxy-Select"));
    assert!(clash_out.text.contains("DOMAIN,trusted-app.example.com,Proxy-Select"));
    assert!(clash_out.text.contains("DOMAIN-SUFFIX,tracker.bad.example,Global-Block"));

    // sing-box JSON
    ms.output_format = "singbox".into();
    let sb_out = generate_mixed_config(Some(&key), &lantern, &[], &ms);
    assert!(sb_out.validation.valid, "sing-box errors: {:?}", sb_out.validation.errors);
    assert!(sb_out.text.contains("\"method\": \"drop\""));
    assert!(sb_out.text.contains("\"rcode\": \"NOERROR\""));
    assert!(sb_out.text.contains("geosite-ab-oisd"));
    assert!(sb_out.text.contains("geosite-ab-iran_persian_ads"));

    // Xray PC & Mobile
    for fmt in ["xray_pc", "xray_mobile"] {
        ms.output_format = fmt.into();
        let x_out = generate_mixed_config(Some(&key), &lantern, &[], &ms);
        assert!(x_out.validation.valid, "{fmt} errors: {:?}", x_out.validation.errors);
        assert!(x_out.text.contains("\"type\": \"none\""));
        assert!(x_out.text.contains("full:cdn.cookielaw.org"));
        assert!(x_out.text.contains("domain:yektanet.com"));
    }
}

#[test]
fn test_v8_stealth_adblock_route_simulator_bait_bypass_and_persian_ads() {
    let mut ms = MixedSettings::default();
    ms.ad_block = true;
    ms.adblock.mode = "stealth".into();
    ms.adblock.anti_adblock_bypass = true;
    ms.adblock.silent_drop = true;
    ms.adblock.custom_whitelist = vec!["doubleclick.net".into()];

    let lantern = LanternPayload::default();

    // Anti-AdBlock bait domain passes cleanly via Proxy-Select
    let sim_bait = simulate_route("https://fundingchoicesmessages.google.com/i/123", &ms, &lantern, true);
    assert_eq!(sim_bait.action, "proxy");
    assert_eq!(sim_bait.rule_source, "adblock_stealth_bypass");

    // Whitelist overrides ad block
    let sim_wl = simulate_route("https://stats.doubleclick.net/a", &ms, &lantern, true);
    assert_eq!(sim_wl.action, "proxy");

    // Persian ad network blocked with REJECT-DROP silent stealth
    let sim_ir = simulate_route("https://api.yektanet.com/v1/ad", &ms, &lantern, true);
    assert_eq!(sim_ir.action, "block");
    assert_eq!(sim_ir.rule_source, "ad_block");
    assert!(sim_ir.outbound_label.contains("REJECT-DROP"));
}

async fn spawn_multi_checker_socks5(split_leak: bool) -> (u16, tokio::task::JoinHandle<()>) {
    let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_port = http_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = http_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let resp = if req.contains("Host: ip-api.com") {
                    let body = json!({
                        "status": "success",
                        "countryCode": "QA",
                        "regionName": "Doha",
                        "city": "Doha",
                        "isp": "Ooredoo Q.S.C.",
                        "as": "AS8781 Ooredoo",
                        "hosting": false,
                        "proxy": false,
                        "query": "185.10.20.30"
                    })
                    .to_string();
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    )
                } else if req.contains("Host: api.ipify.org") {
                    let ip = if split_leak { "198.51.100.1" } else { "185.10.20.30" };
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        ip.len(),
                        ip
                    )
                } else if req.contains("Host: icanhazip.com") {
                    let body = "185.10.20.30\n";
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    )
                } else if req.contains("/cdn-cgi/trace") {
                    let body = "ip=185.10.20.30\nloc=QA\ncolo=DOH\nwarp=off\n";
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    )
                } else if req.contains("/connecttest.txt") {
                    let body = "Microsoft Connect Test";
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    )
                } else if req.contains("/hotspot-detect.html") || req.contains("/success.txt") {
                    let body = "Success";
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    )
                } else {
                    "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                };
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });

    let socks_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socks_port = socks_listener.local_addr().unwrap().port();
    let h = tokio::spawn(async move {
        loop {
            let Ok((mut c, _)) = socks_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut greet = [0u8; 3];
                if c.read_exact(&mut greet).await.is_err() {
                    return;
                }
                let _ = c.write_all(&[0x05, 0x00]).await;
                let mut hdr = [0u8; 4];
                if c.read_exact(&mut hdr).await.is_err() {
                    return;
                }
                match hdr[3] {
                    0x01 => {
                        let mut skip = [0u8; 6];
                        let _ = c.read_exact(&mut skip).await;
                    }
                    0x03 => {
                        let mut len = [0u8; 1];
                        let _ = c.read_exact(&mut len).await;
                        let mut skip = vec![0u8; len[0] as usize + 2];
                        let _ = c.read_exact(&mut skip).await;
                    }
                    0x04 => {
                        let mut skip = [0u8; 18];
                        let _ = c.read_exact(&mut skip).await;
                    }
                    _ => return,
                }
                let _ = c.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]).await;
                if let Ok(mut up) = tokio::net::TcpStream::connect(("127.0.0.1", http_port)).await {
                    let _ = tokio::io::copy_bidirectional(&mut c, &mut up).await;
                }
            });
        }
    });
    (socks_port, h)
}

#[tokio::test]
async fn test_v8_multi_ip_checker_consensus_split_leak_and_dual_hop_hygiene() {
    let direct = HopIpCheck {
        label: "Direct".into(),
        via: "direct".into(),
        reachable: true,
        ip: Some("198.51.100.1".into()),
        loc: Some("IR".into()),
        ..Default::default()
    };
    let ms = MixedSettings::default();

    // 1. Clean 5/5 checker consensus in Qatar (QA) + 7/7 sites passing
    let (clean_port, _hc) = spawn_multi_checker_socks5(false).await;
    let hop_clean = probe_hop_via_socks_with_ips(
        "Hop 2",
        "127.0.0.1",
        clean_port,
        &["198.51.100.1".into()],
        &["172.70.10.2".into()],
    )
    .await;
    assert_eq!(hop_clean.checkers.len(), 5);
    assert!(hop_clean.consensus_ok);
    assert!(!hop_clean.leaks_direct_ip);
    assert!(!hop_clean.same_as_hop1);
    assert_eq!(hop_clean.loc.as_deref(), Some("QA"));
    assert_eq!(hop_clean.hygiene_grade, "A+");
    assert_eq!(hop_clean.multi_site_passed, 7);
    assert_eq!(hop_clean.multi_site_total, 7);

    // 2. 1 of 5 checkers leaks Direct IP -> LEAK_DETECTED + consensus_ok=false
    let (leak_port, _hl) = spawn_multi_checker_socks5(true).await;
    let hop_leak = probe_hop_via_socks_with_ips(
        "Hop 2",
        "127.0.0.1",
        leak_port,
        &["198.51.100.1".into()],
        &[],
    )
    .await;
    assert!(!hop_leak.consensus_ok);
    assert!(hop_leak.leaks_direct_ip);
    assert_eq!(hop_leak.hygiene_grade, "F");
    let leak_report = evaluate_ip_leak_verdict(direct, None, Some(hop_leak), &ms);
    assert!(!leak_report.ok);
    assert_eq!(leak_report.verdict, "LEAK_DETECTED");
}

#[tokio::test]
async fn test_v8_meta_api_and_ui_3d_liquid_glass_assets() {
    let dir = std::env::temp_dir().join(format!("mls_v8_{}", uuid::Uuid::new_v4()));
    let state = AppState::new_with_storage(AppStorage::with_dir(dir.clone()), None, None);
    let app = build_router(state);

    let r_meta = app
        .oneshot(Request::builder().uri("/api/meta").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(r_meta.status(), StatusCode::OK);
    let jm: Value = serde_json::from_slice(&axum::body::to_bytes(r_meta.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert!(jm["region_catalog"].as_array().unwrap().iter().any(|g| g["id"] == "arab_gulf"));
    assert!(jm["adblock_providers"].as_array().unwrap().iter().any(|p| p["id"] == "oisd"));
    assert!(jm["adblock_providers"].as_array().unwrap().iter().any(|p| p["id"] == "hagezi_pro"));

    let html = include_str!("../src/ui/index.html");
    let css = include_str!("../src/ui/styles.css");
    let js = include_str!("../src/ui/app.js");

    assert!(html.contains("ico3d-mixed"));
    assert!(html.contains("abMode"));
    assert!(html.contains("REGION:ARAB"));
    assert!(css.contains(".ico3d"));
    assert!(css.contains("lgAuroraDrift"));
    assert!(css.contains("--lg-rx"));
    assert!(!css.contains("@supports (backdrop-filter: url(#lg-lens-refract))"));
    assert!(js.contains("updateProximityWave"));
    assert!(js.contains("collectAdBlockSettings"));
    assert!(js.contains("checker-matrix"));

    let _ = std::fs::remove_dir_all(dir);
}
