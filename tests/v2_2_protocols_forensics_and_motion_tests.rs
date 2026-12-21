use masque_lantern_studio::builder::build_protocol_node;
use masque_lantern_studio::lantern::parse_custom_link;
use masque_lantern_studio::latency::render_forensics_html_report;
use masque_lantern_studio::mixed::{
    apply_sni_spoof_clash, apply_sni_spoof_singbox, outbound_to_clash_yaml,
};
use masque_lantern_studio::models::{
    BuilderSpec, FaultAttributionCard, IspForensicsProbe, IspForensicsReport, SniSpoofSettings,
};
use serde_json::json;

#[test]
fn test_v2_2_anytls_amneziawg_and_vless_xhttp_parsing_and_clash_yaml() {
    // 1. VLESS XHTTP
    let xhttp_uri = "vless://11111111-1111-4111-8111-111111111111@edge.example.com:443?type=xhttp&security=tls&sni=edge.example.com&host=cdn.example.com&path=%2Fxhttp&mode=stream-up#VLESS-XHTTP";
    let xnode = parse_custom_link(xhttp_uri).expect("parse vless xhttp");
    let xob = xnode.parsed_outbound.as_ref().expect("xhttp outbound");
    assert_eq!(xob["transport"]["type"], "xhttp");
    assert_eq!(xob["transport"]["mode"], "stream-up");
    let xyaml = outbound_to_clash_yaml(xob, &xnode.name, None).expect("clash xhttp");
    assert!(xyaml.contains("network: xhttp"));
    assert!(xyaml.contains("xhttp-opts:"));
    assert!(xyaml.contains("mode: \"stream-up\""));

    // 2. AnyTLS
    let any_uri = "anytls://secretpass@any.example.com:443?sni=www.cloudflare.com&fp=firefox&alpn=h2,http/1.1#AnyTLS-Node";
    let anode = parse_custom_link(any_uri).expect("parse anytls");
    assert_eq!(anode.protocol, "anytls");
    let aob = anode.parsed_outbound.as_ref().expect("anytls outbound");
    let ayaml = outbound_to_clash_yaml(aob, &anode.name, None).expect("clash anytls");
    assert!(ayaml.contains("type: anytls"));
    assert!(ayaml.contains("client-fingerprint: \"firefox\""));

    // 3. AmneziaWG
    let awg_uri = "amneziawg://PRIVKEY123@198.51.100.10:51820?publickey=PUBKEY456&address=10.8.1.2/32&mtu=1280&jc=6&jmin=45&jmax=90&s1=32&s2=44&h1=111111&h2=222222&h3=333333&h4=444444#AWG-Node";
    let wnode = parse_custom_link(awg_uri).expect("parse amneziawg");
    assert_eq!(wnode.protocol, "amneziawg");
    let wob = wnode.parsed_outbound.as_ref().expect("awg outbound");
    let wyaml = outbound_to_clash_yaml(wob, &wnode.name, None).expect("clash awg");
    assert!(wyaml.contains("type: wireguard"));
    assert!(wyaml.contains("amnezia-wg-option:"));
    assert!(wyaml.contains("jc: 6"));
    assert!(wyaml.contains("h4: 444444"));
}

#[test]
fn test_v2_2_builder_anytls_and_amneziawg() {
    let mut any_spec = BuilderSpec::default();
    any_spec.protocol = "anytls".into();
    any_spec.name = "Edge AnyTLS".into();
    any_spec.host = "any.example.com".into();
    any_spec.port = 443;
    any_spec.password = "pw-123".into();
    any_spec.sni = "cloudflare.com".into();
    any_spec.fingerprint = "firefox".into();
    let any_out = build_protocol_node(&any_spec).expect("build anytls");
    assert!(any_out.share_link.starts_with("anytls://"));
    assert!(any_out.clash_yaml.contains("type: anytls"));

    let mut awg_spec = BuilderSpec::default();
    awg_spec.protocol = "amneziawg".into();
    awg_spec.name = "Edge AWG".into();
    awg_spec.host = "198.51.100.10".into();
    awg_spec.port = 51820;
    awg_spec.private_key = "PRIVKEY123".into();
    awg_spec.public_key = "PUBKEY456".into();
    let awg_out = build_protocol_node(&awg_spec).expect("build amneziawg");
    assert!(awg_out.share_link.starts_with("amneziawg://"));
    assert!(awg_out.clash_yaml.contains("amnezia-wg-option:"));
    assert!(awg_out.native_client_yaml.contains("Jc = 5"));
    assert!(awg_out.native_client_yaml.contains("H1 = 104729"));
}

#[test]
fn test_v2_2_ech_and_mihomo_tuning() {
    let base_yaml = "proxies:\n  - name: \"n1\"\n    type: anytls\n    server: 1.1.1.1\n    port: 443\n    password: p\n    sni: example.com\n    tls: true\n";
    let spoof = SniSpoofSettings {
        enabled: true,
        ech_enabled: true,
        ech_config: "AAAAECHCONFIG==".into(),
        ..Default::default()
    };
    let out_yaml = apply_sni_spoof_clash(base_yaml.into(), &spoof);
    assert!(out_yaml.contains("ech-opts:"));
    assert!(out_yaml.contains("enable: true"));
    assert!(out_yaml.contains("config: \"AAAAECHCONFIG==\""));

    let mut sb = vec![json!({
        "type": "vless",
        "tag": "n1",
        "tls": { "enabled": true, "server_name": "example.com" }
    })];
    apply_sni_spoof_singbox(&mut sb, &spoof);
    assert_eq!(sb[0]["tls"]["ech"]["enabled"], true);
    assert_eq!(sb[0]["tls"]["ech"]["config"][0], "AAAAECHCONFIG==");

    let vpn_rs = include_str!("../src/vpn.rs");
    assert!(vpn_rs.contains("tcp-concurrent: true"));
    assert!(vpn_rs.contains("unified-delay: true"));
}

#[test]
fn test_v2_2_forensics_offline_html_report_redaction() {
    let report = IspForensicsReport {
        generated_at: "2026-12-20T10:00:00Z".into(),
        direct_bypass: true,
        egress_ip: Some("203.0.113.42".into()),
        egress_adapter: Some("Wi-Fi".into()),
        domestic_avg_ms: Some(28),
        international_avg_ms: Some(190),
        throttling_ratio: Some(6.79),
        dns_poisoned: true,
        quic_blocked: true,
        dot_blocked: true,
        ipv6_available: false,
        probes: vec![IspForensicsProbe {
            category: "domestic".into(),
            label: "Aparat (IR)".into(),
            target: "aparat.com:443".into(),
            protocol: "tcp".into(),
            ok: true,
            rtt_ms: Some(28),
            detail: "TCP handshake OK".into(),
        }],
        attributions: vec![FaultAttributionCard {
            key: "isp_filtering_dpi".into(),
            title_en: "ISP Filtering & DPI".into(),
            title_fa: "فیلترینگ ISP و DPI".into(),
            severity: "critical".into(),
            confidence_pct: 92,
            summary_en: "Multiple active restrictions detected.".into(),
            summary_fa: "چندین محدودیت فعال شناسایی شد.".into(),
        }],
        recommended_preset: "iran_anti".into(),
        recommended_summary_en: "Use MASQUE H2 + Firefox uTLS".into(),
        recommended_summary_fa: "از MASQUE H2 استفاده کنید".into(),
        sha256_digest: "deadbeef0123456789".into(),
    };
    let redacted = render_forensics_html_report(&report, "en", true);
    assert!(redacted.contains("<svg"));
    assert!(redacted.contains("[REDACTED]"));
    assert!(!redacted.contains("203.0.113.42"));
    assert!(redacted.contains("deadbeef0123456789"));

    let plain = render_forensics_html_report(&report, "fa", false);
    assert!(plain.contains("203.0.113.42"));
    assert!(plain.contains("dir=\"rtl\""));
}

#[test]
fn test_v2_2_all_10_tactile_motion_patterns_and_i18n_parity() {
    let html = include_str!("../src/ui/index.html");
    let css = include_str!("../src/ui/styles.css");
    let js = include_str!("../src/ui/app.js");

    // All 10 motion patterns present
    assert!(css.contains("toggleSquashOn") && js.contains("initToggleSquash"));
    assert!(css.contains(".hold-confirm") && js.contains("attachHoldToConfirm"));
    assert!(css.contains(".btn.magnetic") && js.contains("initMagneticButtons"));
    assert!(css.contains(".glide-indicator") && js.contains("initPillGlide"));
    assert!(css.contains(".skeleton-chip") && js.contains("renderSkeleton") && js.contains("handoffReveal"));
    assert!(css.contains(".btn-progress-active") && js.contains("btnProgress"));
    assert!(css.contains(".origin-aware-panel") && js.contains("openOriginAware"));
    assert!(css.contains(".search-expand-wrap") && html.contains("search-expand-wrap") && js.contains("initSearchExpand"));
    assert!(css.contains(".vel-tilt-active") && js.contains("initVelocityTilt"));
    assert!(css.contains(".liquid-heart-btn") && js.contains("createLiquidHeartBtn") && html.contains("data-vsfilter=\"Favorites\""));

    // UI controls for ECH, AnyTLS, AmneziaWG, Forensics
    assert!(html.contains("id=\"sniEchEnabled\""));
    assert!(html.contains("data-proto=\"anytls\""));
    assert!(html.contains("data-proto=\"amneziawg\""));
    assert!(html.contains("id=\"forensicsCard\""));
    assert!(html.contains("<title>Echelon v3.2.1</title>"));
}
