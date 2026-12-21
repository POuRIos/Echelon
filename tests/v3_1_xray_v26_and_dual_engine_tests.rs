use masque_lantern_studio::builder::build_protocol_node;
use masque_lantern_studio::lantern::parse_custom_link;
use masque_lantern_studio::mixed::{apply_sni_spoof_xray, singbox_to_xray_outbound_pub};
use masque_lantern_studio::models::{
    BuilderSpec, LanternPayload, MixedSettings, SniSpoofSettings,
};
use masque_lantern_studio::validator::validate_output;
use masque_lantern_studio::vpn::{build_vpn_xray_config, VpnConnectRequest};
use serde_json::{json, Value};

#[test]
fn v3_1_version_alignment_and_ui_markers() {
    let cargo = include_str!("../Cargo.toml");
    assert!(cargo.contains("version = \"3.2.1\""));
    let rc = include_str!("../assets/app.rc");
    assert!(rc.contains("3,2,1,0"));
    let manifest = include_str!("../assets/app.manifest");
    assert!(manifest.contains("version=\"3.2.1.0\""));
    let html = include_str!("../src/ui/index.html");
    assert!(html.contains("<title>Echelon v3.2.1</title>"));
    assert_eq!(html.matches("v3.2.1").count(), 3);
    for marker in [
        "id=\"vpnEngineSeg\"",
        "data-vengine=\"xray\"",
        "Xray-core v26",
        "id=\"sniXrayFinalmask\"",
        "data-bout=\"xray_json\"",
    ] {
        assert!(html.contains(marker), "missing UI marker {marker}");
    }
}

#[test]
fn v3_1_vless_xhttp_encryption_mldsa65_and_ech_roundtrip() {
    let link = "vless://11111111-1111-1111-1111-111111111111@edge.example.com:443?type=xhttp&mode=packet-up&path=%2Fapi%2Fv2&host=cdn.example.com&extra=%7B%22scMaxEachPostBytes%22%3A1000000%7D&encryption=mlkem768x25519plus.native.0rtt.abc&security=reality&sni=www.microsoft.com&pbk=PUBLICKEY123&sid=a1b2&pqv=MLDSA65KEY999&fp=firefox#XHTTP-PQ";
    let node = parse_custom_link(link).expect("parse vless xhttp");
    let ob = node.parsed_outbound.expect("outbound");
    let xob = singbox_to_xray_outbound_pub(&ob, "xhttp-pq").expect("xray outbound");

    assert_eq!(xob["protocol"], "vless");
    assert_eq!(
        xob["settings"]["vnext"][0]["users"][0]["encryption"],
        "mlkem768x25519plus.native.0rtt.abc"
    );
    assert_eq!(xob["streamSettings"]["network"], "xhttp");
    assert_eq!(xob["streamSettings"]["xhttpSettings"]["path"], "/api/v2");
    assert_eq!(xob["streamSettings"]["xhttpSettings"]["host"], "cdn.example.com");
    assert_eq!(xob["streamSettings"]["xhttpSettings"]["mode"], "packet-up");
    assert_eq!(
        xob["streamSettings"]["xhttpSettings"]["extra"]["scMaxEachPostBytes"],
        1000000
    );
    assert_eq!(xob["streamSettings"]["security"], "reality");
    assert_eq!(
        xob["streamSettings"]["realitySettings"]["mldsa65Verify"],
        "MLDSA65KEY999"
    );

    let tls_link = "vless://11111111-1111-1111-1111-111111111111@tls.example.com:443?type=raw&security=tls&sni=tls.example.com&ech=cloudflare-ech.com%2Bhttps%3A%2F%2F1.1.1.1%2Fdns-query#RAW-ECH";
    let tls_node = parse_custom_link(tls_link).expect("parse vless raw+ech");
    let tls_xob =
        singbox_to_xray_outbound_pub(&tls_node.parsed_outbound.unwrap(), "raw-ech").unwrap();
    assert_eq!(tls_xob["streamSettings"]["network"], "raw");
    assert_eq!(
        tls_xob["streamSettings"]["tlsSettings"]["echConfigList"],
        "cloudflare-ech.com+https://1.1.1.1/dns-query"
    );
}

#[test]
fn v3_1_native_hysteria2_xray_v26_and_builder() {
    let spec = BuilderSpec {
        protocol: "hysteria2".into(),
        name: "Hy2-Xray26".into(),
        host: "hy2.example.com".into(),
        port: 443,
        password: "secret-auth-password".into(),
        sni: "hy2.example.com".into(),
        obfs: "salamander".into(),
        obfs_password: "obfs-pass".into(),
        port_hopping: "20000-30000".into(),
        hop_interval: 25,
        up_mbps: 50,
        down_mbps: 200,
        ..Default::default()
    };
    let built = build_protocol_node(&spec).expect("build hy2");
    assert!(!built.xray_json.is_empty());
    let doc: Value = serde_json::from_str(&built.xray_json).expect("valid json");
    let rep = validate_output("xray_pc", &built.xray_json, 1);
    assert!(rep.valid, "validator errors: {:?}", rep.errors);

    let ob = &doc["outbounds"][0];
    assert_eq!(ob["protocol"], "hysteria");
    assert_eq!(ob["settings"]["version"], 2);
    assert_eq!(ob["streamSettings"]["network"], "hysteria");
    assert_eq!(ob["streamSettings"]["hysteriaSettings"]["version"], 2);
    assert_eq!(ob["streamSettings"]["hysteriaSettings"]["auth"], "secret-auth-password");
    assert_eq!(ob["streamSettings"]["finalmask"]["udp"][0]["type"], "salamander");
    assert_eq!(ob["streamSettings"]["finalmask"]["quicParams"]["congestion"], "brutal");
    assert_eq!(ob["streamSettings"]["finalmask"]["quicParams"]["brutalUp"], "50 mbps");
    assert_eq!(ob["streamSettings"]["finalmask"]["quicParams"]["brutalDown"], "200 mbps");
    assert_eq!(
        ob["streamSettings"]["finalmask"]["quicParams"]["udpHop"]["ports"],
        "20000-30000"
    );
}

#[test]
fn v3_1_apply_sni_spoof_xray_finalmask_and_ech() {
    let mut obs = vec![json!({
        "tag": "node-1",
        "protocol": "vless",
        "streamSettings": {
            "network": "xhttp",
            "security": "tls",
            "tlsSettings": { "serverName": "origin.example.com" }
        }
    })];
    let spoof = SniSpoofSettings {
        enabled: true,
        replace_sni: true,
        spoof_sni: "chatgpt.com".into(),
        tls_fragment: true,
        padding_noise: true,
        ech_enabled: true,
        ech_config: String::new(),
        xray_finalmask: true,
        apply_to_proxies: true,
        ..Default::default()
    };
    apply_sni_spoof_xray(&mut obs, &spoof);
    assert_eq!(obs[0]["streamSettings"]["tlsSettings"]["serverName"], "chatgpt.com");
    assert_eq!(
        obs[0]["streamSettings"]["tlsSettings"]["echConfigList"],
        "cloudflare-ech.com+https://1.1.1.1/dns-query"
    );
    assert_eq!(obs[0]["streamSettings"]["finalmask"]["tcp"][0]["type"], "fragment");
    assert_eq!(obs[0]["streamSettings"]["finalmask"]["udp"][0]["type"], "noise");
    assert!(obs[0]["streamSettings"]["sockopt"].is_null());
}

#[test]
fn v3_1_build_vpn_xray_config_modes_and_chain() {
    let n1 = parse_custom_link(
        "vless://11111111-1111-1111-1111-111111111111@front.example.com:443?type=xhttp&security=tls&sni=front.example.com#Front-XHTTP",
    )
    .unwrap();
    let n2 = parse_custom_link(
        "hysteria2://pw@exit.example.com:443?sni=exit.example.com#Exit-Hy2",
    )
    .unwrap();
    let req = VpnConnectRequest {
        server_name: Some("Exit-Hy2".into()),
        mode: "tun".into(),
        routing_mode: "rule".into(),
        core_engine: "xray".into(),
        chain_enabled: true,
        chain_front_name: Some("Front-XHTTP".into()),
        ..Default::default()
    };
    let mut ms = MixedSettings::default();
    ms.ad_block = true;
    let built = build_vpn_xray_config(
        None,
        &LanternPayload::default(),
        &[n1, n2],
        &ms,
        &req,
        "tun",
        "rule",
        17890,
        17891,
    )
    .expect("build_vpn_xray_config");
    assert_eq!(built.chain_hops, vec!["Front-XHTTP", "Exit-Hy2"]);
    let doc: Value = serde_json::from_str(&built.json).expect("valid json");
    let inbounds = doc["inbounds"].as_array().unwrap();
    assert!(inbounds.iter().any(|i| i["protocol"] == "tun"));
    let outbounds = doc["outbounds"].as_array().unwrap();
    assert_eq!(
        outbounds[0]["streamSettings"]["sockopt"]["dialerProxy"],
        "Front-XHTTP"
    );
    let rep = validate_output("xray_pc", &built.json, 2);
    assert!(rep.valid, "xray vpn config errors: {:?}", rep.errors);
}
