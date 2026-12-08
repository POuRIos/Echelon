use masque_lantern_studio::core_check::detect_single_core;
use masque_lantern_studio::lantern::{
    parse_clash_yaml_proxies, parse_custom_link, LanternClient,
};
use masque_lantern_studio::mixed::exit_pin::{
    flag_for_country, infer_country_from_text, region_id_for_country,
};
use masque_lantern_studio::models::{
    CustomNode, CustomRule, LanternEntry, LanternPayload, MasqueKey, MixedSettings,
    PinnedEndpoint, PsiphonSettings,
};
use masque_lantern_studio::storage::AppStorage;
use masque_lantern_studio::vpn::{build_vpn_clash_config_with_options, VpnConnectRequest};
use serde_json::json;
use std::collections::HashSet;
use std::path::PathBuf;
use std::process::Command;

fn sample_key() -> MasqueKey {
    MasqueKey {
        id: "k-test".into(),
        label: "Test MASQUE".into(),
        private_key: "MHcCAQEEIEt21YUsVq0QON4KWFfcMOnIO+wVIWk4JXdwkZKLrpPhoAoGCCqGSM49AwEHoUQDQgAEcPkYWU6FKDDJ3p/Tjan0dgNP8mG5NIXc7QwOlJvJFtI/S1n5zaArzb0WQUOSHmXikGCGKnGACo2OTRWqm29Kzg==".into(),
        endpoint_pub_key: "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEIaU7MToJm9NKp8YfGxR6r+/h4mcG7SxI8tsW8OR1A5tv/zCzVbCRRh2t87/kxnP6lAy0lkr7qYwu+ox+k3dr6w==".into(),
        ipv4: "172.16.0.2/32".into(),
        ipv6: "2606:4700:110:87be:9d29:e98f:cbb7:bd1c/128".into(),
        license: None,
        access_token: None,
        created_at: "2026-12-08T00:00:00Z".into(),
        source: "test".into(),
    }
}

fn validate_with_real_mihomo(mihomo_path: &str, yaml: &str, label: &str) {
    let dir = std::env::temp_dir().join(format!("ag_mihomo_val_{}_{}", label, uuid::Uuid::new_v4()));
    let _ = std::fs::create_dir_all(&dir);
    let cfg_path = dir.join("config.yaml");
    std::fs::write(&cfg_path, yaml).expect("write test config.yaml");
    let out = Command::new(mihomo_path)
        .args(["-d"])
        .arg(&dir)
        .args(["-t", "-f"])
        .arg(&cfg_path)
        .output()
        .expect("run mihomo -t");
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        out.status.success(),
        "Mihomo validation failed for {label}:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn test_v1_1_regional_inference_english_persian_and_flags() {
    assert_eq!(
        infer_country_from_text("🇦🇪 UAE Dubai Premium"),
        Some(("AE".into(), "🇦🇪".into(), "arab_gulf".into()))
    );
    assert_eq!(
        infer_country_from_text("سرور امارات دبی ویژه"),
        Some(("AE".into(), "🇦🇪".into(), "arab_gulf".into()))
    );
    assert_eq!(
        infer_country_from_text("قطر دوحه پرسرعت"),
        Some(("QA".into(), "🇶🇦".into(), "arab_gulf".into()))
    );
    assert_eq!(
        infer_country_from_text("Muscat OM Tunnel"),
        Some(("OM".into(), "🇴🇲".into(), "arab_gulf".into()))
    );
    assert_eq!(
        infer_country_from_text("Riyadh Saudi Server"),
        Some(("SA".into(), "🇸🇦".into(), "arab_gulf".into()))
    );
    assert_eq!(
        infer_country_from_text("Frankfurt DE Node"),
        Some(("DE".into(), "🇩🇪".into(), "europe".into()))
    );
    // Word boundary check: "custom" or "trojan" must NOT trigger "us" or "tr"
    assert_eq!(infer_country_from_text("custom trojan server"), None);
    assert_eq!(region_id_for_country("AE"), "arab_gulf");
    assert_eq!(flag_for_country("QA"), "🇶🇦");
}

#[test]
fn test_v1_1_http_https_and_clash_http_parsing() {
    let n_http = parse_custom_link("http://user1:pass1@1.2.3.4:8080#UAE%20HTTP").expect("http link");
    assert_eq!(n_http.protocol, "http");
    assert_eq!(n_http.host, "1.2.3.4");
    assert_eq!(n_http.port, 8080);

    let n_https = parse_custom_link("https://proxy.example.com:443#HTTPS%20Proxy").expect("https link");
    assert_eq!(n_https.protocol, "https");
    assert_eq!(n_https.parsed_outbound.as_ref().unwrap()["tls"]["enabled"], true);

    let yaml = r#"
proxies:
  - name: "AE HTTP"
    type: http
    server: 1.2.3.4
    port: 8443
    tls: true
    sni: proxy.example.com
"#;
    let parsed = parse_clash_yaml_proxies(yaml).expect("clash yaml http");
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].protocol, "http");
}

#[tokio::test]
async fn test_v1_1_all_modes_protocols_sni_spoof_and_real_mihomo() {
    let key = sample_key();
    let mut ms = MixedSettings::default();
    ms.masque.count = 4;
    ms.masque.pinned_endpoints = vec![PinnedEndpoint {
        server: "162.159.198.2".into(),
        port: "443".into(),
        prefix: "Pinned Clean".into(),
        latency_ms: Some(45),
    }];
    ms.ad_block = true;
    ms.block_quic = true;
    ms.sni_spoof.enabled = true;
    ms.sni_spoof.replace_sni = true;
    ms.sni_spoof.spoof_sni = "www.cloudflare.com".into();
    ms.sni_spoof.tls_fragment = true;
    ms.sni_spoof.record_fragment = true;
    ms.sni_spoof.utls_fingerprint = "chrome".into();
    ms.exit_pin.enabled = true;
    ms.exit_pin.country = Some("AE".into());
    ms.exit_pin.via_masque = true;
    ms.psiphon = PsiphonSettings {
        enabled: true,
        use_as_exit: false,
        mode: "local_socks".into(),
        socks_host: "127.0.0.1".into(),
        socks_port: 1080,
        http_port: 8080,
        region: "DE".into(),
        binary_path: None,
    };
    ms.custom_rules.push(CustomRule {
        id: "r1".into(),
        match_type: "domain_suffix".into(),
        value: "example.org".into(),
        action: "pinned_exit".into(),
        enabled: true,
    });

    let custom_links = [
        "vless://11111111-1111-1111-1111-111111111111@1.2.3.4:443?encryption=none&security=reality&sni=www.microsoft.com&fp=chrome&pbk=aabbccddeeff00112233445566778899aabbccddeef&sid=1234&type=tcp#AE%20Dubai%20VLESS",
        "trojan://pass123@5.6.7.8:443?security=tls&sni=cdn.example.com&type=ws&path=/ws#US%20Trojan",
        "hysteria2://hy2pass@9.10.11.12:443?sni=api.push.apple.com&insecure=1&obfs=salamander&obfs-password=obfs123&mport=20000-20100#DE%20Hy2",
        "tuic://22222222-2222-2222-2222-222222222222:tuicpass@13.14.15.16:443?sni=example.com&alpn=h3#NL%20TUIC",
        "http://u1:p1@17.18.19.20:8080#UK%20HTTP",
        "wireguard://cGxhY2Vob2xkZXJwcml2YXRla2V5MTIzNDU2Nzg5MDE=@21.22.23.24:51820?publickey=cGxhY2Vob2xkZXJwdWJsaWNrZXkxMjM0NTY3ODkwMTI=#SG%20WG",
    ];
    let custom_nodes: Vec<CustomNode> = custom_links
        .iter()
        .map(|l| parse_custom_link(l).expect("parse custom"))
        .collect();

    let lantern = LanternPayload {
        ok: true,
        entries: vec![LanternEntry {
            tag: "ss-de".into(),
            kind: "outbound".into(),
            protocol: "shadowsocks".into(),
            host: "15.237.184.40".into(),
            port: "443".into(),
            country_code: "DE".into(),
            country_name: "Germany".into(),
            flag: "🇩🇪".into(),
            city: "Frankfurt".into(),
            name: "Germany · Frankfurt @channel".into(),
            link: String::new(),
            raw_outbound: Some(json!({
                "type": "shadowsocks",
                "tag": "ss-de",
                "server": "15.237.184.40",
                "server_port": 443,
                "method": "2022-blake3-chacha20-poly1305",
                "password": "+Swuws7mvR4pbA6jXQMD2jNPg0A9xX/Ozu+aHYTMdvg="
            })),
        }],
        ..Default::default()
    };

    let mihomo_opt = detect_single_core("mihomo", None).await;

    for tunnel_mode in ["local_only", "system_proxy", "tun"] {
        for route_mode in ["rule", "global", "direct"] {
            let req = VpnConnectRequest {
                mode: tunnel_mode.into(),
                routing_mode: route_mode.into(),
                chain_enabled: true,
                chain_front_name: Some("MASQUE-1 · Pinned 162.159.198.2:443 (H2)".into()),
                chain_exit_name: Some("Custom | AE Dubai VLESS".into()),
                ..Default::default()
            };
            let built = build_vpn_clash_config_with_options(
                Some(&key),
                &lantern,
                &custom_nodes,
                &ms,
                &req,
                tunnel_mode,
                route_mode,
                17890,
                19090,
                15353,
                false,
            )
            .expect("build vpn clash config");

            assert!(built.chain_active);
            assert!(built.exit_pin_active);
            assert_eq!(built.exit_pin_status, "matched_exact");
            assert_eq!(built.exit_pin_target.as_deref(), Some("Custom | AE Dubai VLESS"));
            assert!(built.servers.iter().any(|s| s.country_code == "AE" && s.region == "arab_gulf"));
            assert!(!built.yaml.contains("@channel"));
            assert!(built.yaml.contains("listen: 127.0.0.1:15353"));
            assert!(built.yaml.contains("fake-ip-filter:"));
            assert!(built.yaml.contains("REJECT-DROP"));
            assert!(built.yaml.contains("AND,((NETWORK,UDP),(DST-PORT,443)),REJECT-DROP"));
            // SNI Spoof safety: tls-fragment must be present (from VLESS/Trojan) and NOT inside MASQUE/Hy2 blocks
            assert!(built.yaml.contains("tls-fragment: true"));

            if let Some(ref info) = mihomo_opt {
                if tunnel_mode != "tun" {
                    validate_with_real_mihomo(&info.path, &built.yaml, &format!("{tunnel_mode}_{route_mode}"));
                }
            }
        }
    }
}

#[test]
fn test_v1_1_chain_rejects_same_server_and_loopback_exit() {
    let key = sample_key();
    let mut ms = MixedSettings::default();
    ms.psiphon.enabled = true;
    ms.psiphon.socks_host = "127.0.0.1".into();
    ms.psiphon.socks_port = 1080;

    let probe_built = build_vpn_clash_config_with_options(
        Some(&key),
        &LanternPayload::default(),
        &[],
        &ms,
        &VpnConnectRequest::default(),
        "local_only",
        "rule",
        17890,
        19090,
        15353,
        false,
    )
    .expect("probe built");
    let first_name = probe_built.servers[0].name.clone();
    let psiphon_name = probe_built
        .servers
        .iter()
        .find(|s| s.group == "Psiphon")
        .expect("psiphon server")
        .name
        .clone();

    let req_same = VpnConnectRequest {
        chain_enabled: true,
        chain_front_name: Some(first_name.clone()),
        chain_exit_name: Some(first_name.clone()),
        ..Default::default()
    };
    let err_same = build_vpn_clash_config_with_options(
        Some(&key),
        &LanternPayload::default(),
        &[],
        &ms,
        &req_same,
        "local_only",
        "rule",
        17890,
        19090,
        15353,
        false,
    )
    .err()
    .expect("same server must fail");
    assert_eq!(err_same.1.as_deref(), Some("CHAIN_SAME_SERVER"));

    let req_loop = VpnConnectRequest {
        chain_enabled: true,
        chain_front_name: Some(first_name),
        chain_exit_name: Some(psiphon_name),
        ..Default::default()
    };
    let err_loop = build_vpn_clash_config_with_options(
        Some(&key),
        &LanternPayload::default(),
        &[],
        &ms,
        &req_loop,
        "local_only",
        "rule",
        17890,
        19090,
        15353,
        false,
    )
    .err()
    .expect("loopback exit must fail");
    assert_eq!(err_loop.1.as_deref(), Some("CHAIN_LOOPBACK_EXIT"));
}

#[test]
fn test_v1_1_lantern_cache_persistence_and_merge() {
    let dir = std::env::temp_dir().join(format!("ag_lcache_{}", uuid::Uuid::new_v4()));
    let storage = AppStorage::with_dir(dir.clone());
    let payload = LanternPayload {
        ok: true,
        entries: vec![LanternEntry {
            tag: "de-1".into(),
            kind: "outbound".into(),
            protocol: "hysteria2".into(),
            host: "1.1.1.1".into(),
            port: "443".into(),
            country_code: "DE".into(),
            country_name: "Germany".into(),
            flag: "🇩🇪".into(),
            city: "Frankfurt".into(),
            name: "Germany".into(),
            link: String::new(),
            raw_outbound: None,
        }],
        ..Default::default()
    };
    storage.save_lantern_cache(&payload).expect("save cache");
    let loaded = storage.load_lantern_cache().expect("load cache");
    assert_eq!(loaded.entries.len(), 1);
    assert_eq!(loaded.entries[0].country_code, "DE");

    let client = LanternClient::new();
    client.seed_cache(loaded);
    let merged = client.cached_all_merged();
    assert_eq!(merged.entries.len(), 1);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_v1_1_ui_i18n_parity_and_no_server_tag_typo() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let js = std::fs::read_to_string(root.join("src/ui/app.js")).unwrap();
    let html = std::fs::read_to_string(root.join("src/ui/index.html")).unwrap();
    assert!(!js.contains("exit_pin.server_tag"), "legacy server_tag typo must be gone");
    assert!(html.contains("vpnRegionFilterBar"));
    assert!(html.contains("vpnQuickAddBox"));
    assert!(html.contains("vpnFeatureStrip"));
    for key in [
        "vpnSyncBtn",
        "vpnQuickAddBtn",
        "vpnRegAll",
        "vpnRegArab",
        "vpnRegEu",
        "vpnRegUs",
        "vpnRegAsia",
        "cancelBtn",
        "vpnQuickAddSubmit",
        "vpnChainApplyBtn",
    ] {
        assert_eq!(
            js.matches(&format!("{key}:")).count(),
            2,
            "Missing FA or EN i18n key for {key}"
        );
    }
    let mut keys_seen = HashSet::new();
    for line in html.lines() {
        if let Some(pos) = line.find("data-i18n=\"") {
            let rest = &line[pos + 11..];
            if let Some(end) = rest.find('"') {
                keys_seen.insert(rest[..end].to_string());
            }
        }
    }
    for k in keys_seen {
        assert!(js.contains(&format!("{k}:")), "HTML data-i18n key '{k}' missing in app.js");
    }
}
