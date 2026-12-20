use crate::lantern::parse_custom_link;
use crate::mixed::outbound_to_clash_yaml;
use crate::models::{BuilderSpec, CustomNode, ValidationReport};
use crate::validator::validate_output;
use serde::{Deserialize, Serialize};
use serde_json::json;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BuilderOutput {
    pub share_link: String,
    pub clash_yaml: String,
    pub singbox_json: String,
    #[serde(default)]
    pub xray_json: String,
    pub native_client_yaml: String,
    pub custom_node: CustomNode,
    pub validation: ValidationReport,
}

fn bracket_host(host: &str) -> String {
    let h = host.trim();
    if h.contains(':') && !h.starts_with('[') {
        format!("[{h}]")
    } else {
        h.to_string()
    }
}

pub fn build_protocol_node(spec: &BuilderSpec) -> Result<BuilderOutput, String> {
    let host = spec.host.trim();
    if host.is_empty() {
        return Err("Host / IP is required".into());
    }
    if host.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("Host / IP must not contain whitespace or control characters".into());
    }
    if spec.port == 0 {
        return Err("Port must be between 1 and 65535".into());
    }
    let hi = if spec.hop_interval == 0 {
        30
    } else {
        spec.hop_interval.clamp(5, 3600)
    };

    let proto = spec.protocol.trim().to_ascii_lowercase();
    let label = if spec.name.trim().is_empty() {
        format!("{} · {}:{}", proto.to_uppercase(), host, spec.port)
    } else {
        spec.name.trim().to_string()
    };
    let sni = if spec.sni.trim().is_empty() {
        host.to_string()
    } else {
        spec.sni.trim().to_string()
    };
    let bhost = bracket_host(host);

    let (share_link, native_client_yaml) = match proto.as_str() {
        "hysteria2" | "hy2" => {
            if spec.password.trim().is_empty() {
                return Err("Password (auth) is required for Hysteria2".into());
            }
            let mut params = vec![format!("sni={}", urlencoding::encode(&sni))];
            if spec.insecure {
                params.push("insecure=1".into());
            }
            if !spec.obfs.trim().is_empty() && !spec.obfs_password.trim().is_empty() {
                params.push(format!("obfs={}", urlencoding::encode(spec.obfs.trim())));
                params.push(format!(
                    "obfs-password={}",
                    urlencoding::encode(spec.obfs_password.trim())
                ));
            }
            if !spec.port_hopping.trim().is_empty() {
                params.push(format!(
                    "mport={}",
                    urlencoding::encode(spec.port_hopping.trim())
                ));
                params.push(format!("hop_interval={hi}"));
            }
            if spec.up_mbps > 0 {
                params.push(format!("up={}", spec.up_mbps));
            }
            if spec.down_mbps > 0 {
                params.push(format!("down={}", spec.down_mbps));
            }
            if !spec.alpn.trim().is_empty() {
                params.push(format!("alpn={}", urlencoding::encode(spec.alpn.trim())));
            }
            let uri = format!(
                "hysteria2://{}@{}:{}?{}#{}",
                urlencoding::encode(spec.password.trim()),
                bhost,
                spec.port,
                params.join("&"),
                urlencoding::encode(&label)
            );

            let server_val = if spec.port_hopping.trim().is_empty() {
                format!("{bhost}:{}", spec.port)
            } else {
                format!("{bhost}:{},{}", spec.port, spec.port_hopping.trim())
            };
            let mut nat_lines = vec![
                format!("server: {}", crate::mixed::yaml_quote(&server_val)),
                format!("auth: {}", crate::mixed::yaml_quote(spec.password.trim())),
                "tls:".into(),
                format!("  sni: {}", crate::mixed::yaml_quote(&sni)),
                format!("  insecure: {}", spec.insecure),
            ];
            if !spec.port_hopping.trim().is_empty() {
                nat_lines.push("transport:".into());
                nat_lines.push("  type: udp".into());
                nat_lines.push("  udp:".into());
                nat_lines.push(format!("    hopInterval: {hi}s"));
            }
            if !spec.obfs.trim().is_empty() && !spec.obfs_password.trim().is_empty() {
                nat_lines.push("obfs:".into());
                nat_lines.push(format!("  type: {}", crate::mixed::yaml_quote(spec.obfs.trim())));
                nat_lines.push("  salamander:".into());
                nat_lines.push(format!(
                    "    password: {}",
                    crate::mixed::yaml_quote(spec.obfs_password.trim())
                ));
            }
            if spec.up_mbps > 0 || spec.down_mbps > 0 {
                nat_lines.push("bandwidth:".into());
                if spec.up_mbps > 0 {
                    nat_lines.push(format!("  up: {} mbps", spec.up_mbps));
                }
                if spec.down_mbps > 0 {
                    nat_lines.push(format!("  down: {} mbps", spec.down_mbps));
                }
            }
            if spec.fast_open {
                nat_lines.push("fastOpen: true".into());
            }
            nat_lines.push("socks5:\n  listen: 127.0.0.1:1080".into());
            nat_lines.push("http:\n  listen: 127.0.0.1:8080".into());
            (uri, nat_lines.join("\n"))
        }
        "hysteria" | "hy" => {
            let up = if spec.up_mbps > 0 { spec.up_mbps } else { 50 };
            let down = if spec.down_mbps > 0 { spec.down_mbps } else { 100 };
            let alpn = if spec.alpn.trim().is_empty() {
                "hysteria"
            } else {
                spec.alpn.trim()
            };
            let mut params = vec![
                "protocol=udp".to_string(),
                format!("peer={}", urlencoding::encode(&sni)),
                format!("upmbps={up}"),
                format!("downmbps={down}"),
                format!("alpn={}", urlencoding::encode(alpn)),
            ];
            if !spec.password.trim().is_empty() {
                params.push(format!("auth={}", urlencoding::encode(spec.password.trim())));
            }
            if !spec.obfs_password.trim().is_empty() {
                params.push("obfs=xplus".into());
                params.push(format!(
                    "obfsParam={}",
                    urlencoding::encode(spec.obfs_password.trim())
                ));
            }
            if spec.insecure {
                params.push("insecure=1".into());
            }
            let uri = format!(
                "hysteria://{bhost}:{}?{}#{}",
                spec.port,
                params.join("&"),
                urlencoding::encode(&label)
            );
            let mut native = serde_json::Map::new();
            native.insert("server".into(), json!(format!("{bhost}:{}", spec.port)));
            native.insert("protocol".into(), json!("udp"));
            native.insert("up_mbps".into(), json!(up));
            native.insert("down_mbps".into(), json!(down));
            native.insert("server_name".into(), json!(sni));
            native.insert("insecure".into(), json!(spec.insecure));
            native.insert("alpn".into(), json!(alpn));
            if !spec.password.trim().is_empty() {
                native.insert("auth_str".into(), json!(spec.password.trim()));
            }
            if !spec.obfs_password.trim().is_empty() {
                native.insert("obfs".into(), json!(spec.obfs_password.trim()));
            }
            native.insert("socks5".into(), json!({ "listen": "127.0.0.1:1080" }));
            native.insert("http".into(), json!({ "listen": "127.0.0.1:8080" }));
            (
                uri,
                serde_json::to_string_pretty(&serde_json::Value::Object(native)).unwrap_or_default(),
            )
        }
        "tuic" => {
            if spec.uuid.trim().is_empty() || spec.password.trim().is_empty() {
                return Err("UUID and Password are required for TUIC v5".into());
            }
            let cc = if spec.congestion_control.trim().is_empty() {
                "bbr"
            } else {
                spec.congestion_control.trim()
            };
            let udp_mode = if spec.udp_relay_mode.trim().is_empty() {
                "native"
            } else {
                spec.udp_relay_mode.trim()
            };
            let alpn = if spec.alpn.trim().is_empty() {
                "h3"
            } else {
                spec.alpn.trim()
            };
            let mut params = vec![
                format!("congestion_control={}", urlencoding::encode(cc)),
                format!("udp_relay_mode={}", urlencoding::encode(udp_mode)),
                format!("sni={}", urlencoding::encode(&sni)),
                format!("alpn={}", urlencoding::encode(alpn)),
            ];
            if spec.insecure {
                params.push("allow_insecure=1".into());
            }
            if spec.zero_rtt {
                params.push("reduce_rtt=1".into());
            }
            let uri = format!(
                "tuic://{}:{}@{}:{}?{}#{}",
                urlencoding::encode(spec.uuid.trim()),
                urlencoding::encode(spec.password.trim()),
                bhost,
                spec.port,
                params.join("&"),
                urlencoding::encode(&label)
            );
            let native = json!({
                "relay": {
                    "server": format!("{bhost}:{}", spec.port),
                    "uuid": spec.uuid.trim(),
                    "password": spec.password.trim(),
                    "congestion_control": cc,
                    "udp_relay_mode": udp_mode,
                    "zero_rtt_handshake": spec.zero_rtt,
                    "alpn": alpn.split(',').map(|s| s.trim()).filter(|s| !s.is_empty()).collect::<Vec<_>>(),
                    "skip_cert_verify": spec.insecure
                },
                "local": {
                    "server": "127.0.0.1:1080"
                }
            });
            (uri, serde_json::to_string_pretty(&native).unwrap_or_default())
        }
        "anytls" => {
            if spec.password.trim().is_empty() {
                return Err("Password is required for AnyTLS".into());
            }
            let fp = if spec.fingerprint.trim().is_empty() {
                "chrome"
            } else {
                spec.fingerprint.trim()
            };
            let mut params = vec![
                format!("sni={}", urlencoding::encode(&sni)),
                format!("fp={}", urlencoding::encode(fp)),
            ];
            if spec.insecure {
                params.push("insecure=1".into());
            }
            if !spec.alpn.trim().is_empty() {
                params.push(format!("alpn={}", urlencoding::encode(spec.alpn.trim())));
            }
            let uri = format!(
                "anytls://{}@{}:{}?{}#{}",
                urlencoding::encode(spec.password.trim()),
                bhost,
                spec.port,
                params.join("&"),
                urlencoding::encode(&label)
            );
            let native = format!(
                "# AnyTLS Client\nserver: {bhost}:{}\npassword: {}\nsni: {sni}\nfingerprint: {fp}\ninsecure: {}\n",
                spec.port,
                spec.password.trim(),
                spec.insecure
            );
            (uri, native)
        }
        "amneziawg" | "awg" => {
            let priv_k = spec.private_key.trim();
            let pub_k = spec.public_key.trim();
            if priv_k.is_empty() || pub_k.is_empty() {
                return Err("Private Key and Peer Public Key are required for AmneziaWG".into());
            }
            let addr = if spec.local_address.trim().is_empty() {
                "10.8.1.2/32"
            } else {
                spec.local_address.trim()
            };
            let mtu = if spec.mtu == 0 { 1280 } else { spec.mtu.clamp(1200, 1500) };
            let jc = if spec.awg_jc == 0 { 5 } else { spec.awg_jc };
            let jmin = if spec.awg_jmin == 0 { 40 } else { spec.awg_jmin };
            let jmax = if spec.awg_jmax <= jmin { jmin + 30 } else { spec.awg_jmax };
            let s1 = if spec.awg_s1 == 0 { 30 } else { spec.awg_s1 };
            let s2 = if spec.awg_s2 == 0 { 40 } else { spec.awg_s2 };
            let h1 = if spec.awg_h1 == 0 { 104729 } else { spec.awg_h1 };
            let h2 = if spec.awg_h2 == 0 { 209441 } else { spec.awg_h2 };
            let h3 = if spec.awg_h3 == 0 { 314159 } else { spec.awg_h3 };
            let h4 = if spec.awg_h4 == 0 { 418879 } else { spec.awg_h4 };
            let params = [
                format!("publickey={}", urlencoding::encode(pub_k)),
                format!("address={}", urlencoding::encode(addr)),
                format!("mtu={mtu}"),
                format!("jc={jc}"),
                format!("jmin={jmin}"),
                format!("jmax={jmax}"),
                format!("s1={s1}"),
                format!("s2={s2}"),
                format!("h1={h1}"),
                format!("h2={h2}"),
                format!("h3={h3}"),
                format!("h4={h4}"),
            ];
            let uri = format!(
                "amneziawg://{}@{}:{}?{}#{}",
                urlencoding::encode(priv_k),
                bhost,
                spec.port,
                params.join("&"),
                urlencoding::encode(&label)
            );
            let native_conf = format!(
                "[Interface]\nPrivateKey = {priv_k}\nAddress = {addr}\nDNS = 1.1.1.1\nMTU = {mtu}\nJc = {jc}\nJmin = {jmin}\nJmax = {jmax}\nS1 = {s1}\nS2 = {s2}\nH1 = {h1}\nH2 = {h2}\nH3 = {h3}\nH4 = {h4}\n\n[Peer]\nPublicKey = {pub_k}\nEndpoint = {bhost}:{}\nAllowedIPs = 0.0.0.0/0, ::/0\nPersistentKeepalive = 25\n",
                spec.port
            );
            (uri, native_conf)
        }
        other => return Err(format!("Unsupported builder protocol: {other}")),
    };

    let custom_node = parse_custom_link(&share_link)?;
    let ob = custom_node
        .parsed_outbound
        .as_ref()
        .ok_or_else(|| "Failed to build parsed outbound".to_string())?;

    let clash_proxy = outbound_to_clash_yaml(ob, &custom_node.name, None)
        .ok_or_else(|| "Failed to render Clash YAML".to_string())?;
    let clash_yaml = format!("proxies:\n{clash_proxy}");
    let singbox_json = serde_json::to_string_pretty(ob).unwrap_or_default();

    let sb_wrapper = json!({
        "outbounds": [
            ob,
            { "type": "direct", "tag": "direct" }
        ],
        "route": {
            "rules": [],
            "final": custom_node.name
        }
    });
    let sb_text = serde_json::to_string_pretty(&sb_wrapper).unwrap_or_default();
    let validation = validate_output("singbox", &sb_text, 1);

    let xray_json = match crate::mixed::singbox_to_xray_outbound_pub(ob, &custom_node.name) {
        Some(xob) => {
            let doc = json!({
                "outbounds": [
                    xob,
                    { "tag": "direct", "protocol": "freedom" }
                ]
            });
            serde_json::to_string_pretty(&doc).unwrap_or_default()
        }
        None => serde_json::to_string_pretty(&json!({
            "note": format!("Protocol '{}' requires Mihomo (Clash) or sing-box; Xray-core v26 supports VLESS/XHTTP/REALITY, Hysteria2, MASQUE, VMess, Trojan, SS & WireGuard.", custom_node.protocol)
        })).unwrap_or_default(),
    };

    Ok(BuilderOutput {
        share_link,
        clash_yaml,
        singbox_json,
        xray_json,
        native_client_yaml,
        custom_node,
        validation,
    })
}
