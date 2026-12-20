pub mod adblock;
pub mod exit_pin;

use crate::masque::data::{geo_source_urls, resolve_nodes, sni_for_index, MasqueNode};
use crate::masque::generator::{
    build_clash_masque_proxy_yaml, build_hiddify_masque_outbound, build_masque_share_link,
    build_mobile_xray_item, build_xray_outbound, collect_masque_server_items,
};
use crate::masque::templates::{build_clash_proxy_groups_with_pin, to_iran_clash, CLASH_TEMPLATE};
use crate::models::{
    ChainMode, CompiledServerItem, CustomNode, GeneratedOutput, LanternEntry, LanternPayload,
    MasqueKey, MixedSettings, PsiphonSettings, SniSpoofSettings, UserIdentity,
};
use crate::validator::validate_output;
use base64::{engine::general_purpose, Engine as _};
use chrono::Local;
use exit_pin::{
    is_loopback_host, pin_domains, psiphon_exit_active, psiphon_fallback_available,
    resolve_exit_entries_with_backups, resolve_exit_entry,
};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::net::IpAddr;

fn filter_lantern_entries<'a>(
    lantern: &'a LanternPayload,
    selected_tags: &Option<Vec<String>>,
) -> Vec<&'a LanternEntry> {
    if let Some(tags) = selected_tags {
        if !tags.is_empty() {
            let filtered: Vec<&'a LanternEntry> = lantern
                .entries
                .iter()
                .filter(|e| tags.iter().any(|t| t == &e.tag))
                .collect();
            // If saved UUID tags went stale after Lantern refreshed, fall back to all entries
            // so generated configs and subscriptions never become silently empty.
            if !filtered.is_empty() {
                return filtered;
            }
        }
    }
    lantern.entries.iter().collect()
}

pub fn build_psiphon_singbox_outbound(ps: &PsiphonSettings) -> Value {
    if ps.mode.trim().eq_ignore_ascii_case("local_http") {
        let port = if ps.socks_port > 0 {
            ps.socks_port
        } else {
            ps.http_port
        };
        return json!({
            "type": "http",
            "server": ps.socks_host.trim(),
            "server_port": port
        });
    }
    json!({
        "type": "socks",
        "server": ps.socks_host.trim(),
        "server_port": ps.socks_port,
        "version": "5"
    })
}

pub fn psiphon_label(ps: &PsiphonSettings) -> String {
    let reg = ps.region.trim().to_ascii_uppercase();
    if reg.is_empty() {
        "Psiphon Exit".into()
    } else {
        format!("Psiphon Exit ({reg})")
    }
}

fn psiphon_has_valid_endpoint(ps: &PsiphonSettings) -> bool {
    ps.enabled && !ps.socks_host.trim().is_empty() && ps.socks_port > 0
}

fn clean_name(s: &str, fallback: &str) -> String {
    let stripped = crate::lantern::strip_at_handle(s);
    let t = stripped.trim();
    if t.is_empty() {
        fallback.to_string()
    } else {
        t.replace('"', "'")
    }
}

pub fn sanitize_yaml_scalar(s: &str) -> String {
    s.chars()
        .filter(|&c| c != '\r' && c != '\n' && c != '\0' && (c >= ' ' || c == '\t'))
        .collect()
}

pub fn yaml_quote(s: &str) -> String {
    let cleaned = sanitize_yaml_scalar(s);
    let escaped = cleaned
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\t', "\\t");
    format!("\"{escaped}\"")
}

/// Convert a sing-box outbound (from Lantern or CustomNode) into a Clash/Mihomo YAML proxy block.
pub fn outbound_to_clash_yaml(
    ob: &Value,
    name: &str,
    dialer_proxy: Option<&str>,
) -> Option<String> {
    let typ = ob.get("type").and_then(|v| v.as_str())?;
    let server = ob.get("server").and_then(|v| v.as_str())?;
    let port = ob.get("server_port").and_then(|v| v.as_u64())?;
    let dialer = dialer_proxy
        .filter(|s| !s.is_empty())
        .map(|dp| format!("\n    dialer-proxy: {}", yaml_quote(dp)))
        .unwrap_or_default();

    let q_name = yaml_quote(name);
    let tr_type = ob
        .get("transport")
        .and_then(|t| t.get("type"))
        .and_then(|v| v.as_str())
        .unwrap_or("tcp");
    let ws_path = ob
        .get("transport")
        .and_then(|t| t.get("path"))
        .and_then(|v| v.as_str())
        .unwrap_or("/");
    let ws_host = ob
        .get("transport")
        .and_then(|t| {
            t.get("headers")
                .and_then(|h| h.get("Host"))
                .or_else(|| t.get("host"))
        })
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let grpc_svc = ob
        .get("transport")
        .and_then(|t| t.get("service_name"))
        .and_then(|v| v.as_str())
        .unwrap_or("");

    let append_transport = |lines: &mut Vec<String>| {
        if tr_type == "ws" || tr_type == "httpupgrade" {
            lines.push("    network: ws".into());
            lines.push("    ws-opts:".into());
            lines.push(format!("      path: {}", yaml_quote(ws_path)));
            if !ws_host.is_empty() {
                lines.push("      headers:".into());
                lines.push(format!("        Host: {}", yaml_quote(ws_host)));
            }
            if tr_type == "httpupgrade" {
                lines.push("      v2ray-http-upgrade: true".into());
            }
        } else if tr_type == "grpc" && !grpc_svc.is_empty() {
            lines.push("    network: grpc".into());
            lines.push("    grpc-opts:".into());
            lines.push(format!("      grpc-service-name: {}", yaml_quote(grpc_svc)));
        } else if tr_type == "xhttp" || tr_type == "splithttp" {
            let xmode = ob
                .get("transport")
                .and_then(|t| t.get("mode"))
                .and_then(|v| v.as_str())
                .unwrap_or("auto");
            lines.push("    network: xhttp".into());
            lines.push("    xhttp-opts:".into());
            lines.push(format!("      path: {}", yaml_quote(ws_path)));
            if !ws_host.is_empty() {
                lines.push(format!("      host: {}", yaml_quote(ws_host)));
            }
            lines.push(format!("      mode: {}", yaml_quote(xmode)));
        } else {
            lines.push("    network: tcp".into());
        }
    };

    match typ {
        "vless" => {
            let uuid = ob.get("uuid").and_then(|v| v.as_str()).unwrap_or("");
            let flow = ob.get("flow").and_then(|v| v.as_str()).unwrap_or("");
            let tls = ob.get("tls");
            let tls_on = tls.and_then(|t| t.get("enabled")).and_then(|v| v.as_bool()).unwrap_or(false);
            let sni = tls
                .and_then(|t| t.get("server_name"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let fp = tls
                .and_then(|t| t.get("utls"))
                .and_then(|u| u.get("fingerprint"))
                .and_then(|v| v.as_str())
                .unwrap_or("chrome");
            let reality = tls.and_then(|t| t.get("reality"));
            let pbk = reality
                .and_then(|r| r.get("public_key"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let sid = reality
                .and_then(|r| r.get("short_id"))
                .and_then(|v| v.as_str())
                .unwrap_or("");

            let q_server = yaml_quote(server);
            let mut lines = vec![
                format!("  - name: {q_name}"),
                "    type: vless".into(),
                format!("    server: {q_server}"),
                format!("    port: {port}"),
                format!("    uuid: {}", yaml_quote(uuid)),
                "    udp: true".into(),
            ];
            append_transport(&mut lines);
            if tls_on || !pbk.is_empty() {
                lines.push("    tls: true".into());
            }
            if tls.and_then(|t| t.get("insecure")).and_then(|v| v.as_bool()).unwrap_or(false) {
                lines.push("    skip-cert-verify: true".into());
            }
            if !flow.is_empty() {
                lines.push(format!("    flow: {}", yaml_quote(flow)));
            }
            if !sni.is_empty() {
                lines.push(format!("    servername: {}", yaml_quote(sni)));
            }
            if let Some(alpn_arr) = tls.and_then(|t| t.get("alpn")).and_then(|v| v.as_array()) {
                let alpns: Vec<String> = alpn_arr.iter().filter_map(|v| v.as_str()).map(yaml_quote).collect();
                if !alpns.is_empty() {
                    lines.push(format!("    alpn: [{}]", alpns.join(", ")));
                }
            }
            if tls_on || !pbk.is_empty() {
                lines.push(format!("    client-fingerprint: {}", yaml_quote(fp)));
            }
            if !pbk.is_empty() {
                lines.push("    reality-opts:".into());
                lines.push(format!("      public-key: {}", yaml_quote(pbk)));
                if !sid.is_empty() {
                    lines.push(format!("      short-id: {}", yaml_quote(sid)));
                }
            }
            let mut out = lines.join("\n");
            out.push_str(&dialer);
            Some(out)
        }
        "vmess" => {
            let uuid = ob.get("uuid").and_then(|v| v.as_str()).unwrap_or("");
            let tls_on = ob
                .get("tls")
                .and_then(|t| t.get("enabled"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let sni = ob
                .get("tls")
                .and_then(|t| t.get("server_name"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let q_server = yaml_quote(server);
            let mut lines = vec![
                format!("  - name: {q_name}"),
                "    type: vmess".into(),
                format!("    server: {q_server}"),
                format!("    port: {port}"),
                format!("    uuid: {}", yaml_quote(uuid)),
                "    alterId: 0".into(),
                "    cipher: auto".into(),
                "    udp: true".into(),
            ];
            append_transport(&mut lines);
            if tls_on {
                lines.push("    tls: true".into());
                if ob.get("tls").and_then(|t| t.get("insecure")).and_then(|v| v.as_bool()).unwrap_or(false) {
                    lines.push("    skip-cert-verify: true".into());
                }
                if !sni.is_empty() {
                    lines.push(format!("    servername: {}", yaml_quote(sni)));
                }
                if let Some(alpn_arr) = ob.get("tls").and_then(|t| t.get("alpn")).and_then(|v| v.as_array()) {
                    let alpns: Vec<String> = alpn_arr.iter().filter_map(|v| v.as_str()).map(yaml_quote).collect();
                    if !alpns.is_empty() {
                        lines.push(format!("    alpn: [{}]", alpns.join(", ")));
                    }
                }
            }
            let mut out = lines.join("\n");
            out.push_str(&dialer);
            Some(out)
        }
        "shadowsocks" => {
            let method = sanitize_yaml_scalar(
                ob.get("method")
                    .and_then(|v| v.as_str())
                    .unwrap_or("2022-blake3-chacha20-poly1305"),
            );
            let password = ob.get("password").and_then(|v| v.as_str()).unwrap_or("");
            Some(format!(
                "  - name: {q_name}\n    type: ss\n    server: {}\n    port: {port}\n    cipher: {}\n    password: {}\n    udp: true{dialer}",
                yaml_quote(server),
                yaml_quote(&method),
                yaml_quote(password)
            ))
        }
        "hysteria2" | "hysteria2x" => {
            let password = ob.get("password").and_then(|v| v.as_str()).unwrap_or("");
            let obfs_type = ob
                .get("obfs")
                .and_then(|o| o.get("type"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let obfs_pw = ob
                .get("obfs")
                .and_then(|o| o.get("password"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let sni = ob
                .get("tls")
                .and_then(|t| t.get("server_name"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let skip_cert = if typ == "hysteria2x" {
                true
            } else {
                ob.get("tls")
                    .and_then(|t| t.get("insecure"))
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false)
            };
            let mut lines = vec![
                format!("  - name: {q_name}"),
                "    type: hysteria2".into(),
                format!("    server: {}", yaml_quote(server)),
                format!("    port: {port}"),
                format!("    password: {}", yaml_quote(password)),
                "    udp: true".into(),
                format!("    skip-cert-verify: {skip_cert}"),
            ];
            if !sni.is_empty() {
                lines.push(format!("    sni: {}", yaml_quote(sni)));
            }
            if let Some(alpn_arr) = ob
                .get("tls")
                .and_then(|t| t.get("alpn"))
                .and_then(|v| v.as_array())
            {
                let alpns: Vec<String> = alpn_arr
                    .iter()
                    .filter_map(|v| v.as_str())
                    .map(yaml_quote)
                    .collect();
                if !alpns.is_empty() {
                    lines.push(format!("    alpn: [{}]", alpns.join(", ")));
                }
            }
            if let Some(up) = ob.get("up_mbps").and_then(|v| v.as_u64()) {
                lines.push(format!("    up: \"{up} Mbps\""));
            }
            if let Some(down) = ob.get("down_mbps").and_then(|v| v.as_u64()) {
                lines.push(format!("    down: \"{down} Mbps\""));
            }
            if let Some(sp_arr) = ob.get("server_ports").and_then(|v| v.as_array()) {
                let hop_parts: Vec<String> = sp_arr
                    .iter()
                    .filter_map(|v| v.as_str())
                    .map(|s| {
                        let replaced = sanitize_yaml_scalar(s).replace(':', "-");
                        if let Some((a, b)) = replaced.split_once('-') {
                            if a == b {
                                a.to_string()
                            } else {
                                replaced
                            }
                        } else {
                            replaced
                        }
                    })
                    .collect();
                if !hop_parts.is_empty() {
                    let hi = ob
                        .get("hop_interval")
                        .and_then(|v| {
                            v.as_u64().or_else(|| {
                                v.as_str()
                                    .and_then(|s| s.trim().trim_end_matches('s').parse::<u64>().ok())
                            })
                        })
                        .unwrap_or(30)
                        .clamp(5, 3600);
                    lines.push(format!("    ports: {}", yaml_quote(&hop_parts.join(","))));
                    lines.push(format!("    hop-interval: {hi}"));
                }
            }
            if !obfs_type.is_empty() {
                lines.push(format!("    obfs: {}", yaml_quote(obfs_type)));
                if !obfs_pw.is_empty() {
                    lines.push(format!("    obfs-password: {}", yaml_quote(obfs_pw)));
                }
            }
            let mut out = lines.join("\n");
            out.push_str(&dialer);
            Some(out)
        }
        "hysteria" => {
            let auth_str = ob.get("auth_str").and_then(|v| v.as_str()).unwrap_or("");
            let obfs = ob.get("obfs").and_then(|v| v.as_str()).unwrap_or("");
            let up = ob.get("up_mbps").and_then(|v| v.as_u64()).unwrap_or(50);
            let down = ob.get("down_mbps").and_then(|v| v.as_u64()).unwrap_or(100);
            let sni = ob
                .get("tls")
                .and_then(|t| t.get("server_name"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let skip_cert = ob
                .get("tls")
                .and_then(|t| t.get("insecure"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let mut lines = vec![
                format!("  - name: {q_name}"),
                "    type: hysteria".into(),
                format!("    server: {}", yaml_quote(server)),
                format!("    port: {port}"),
                "    protocol: udp".into(),
                format!("    up: \"{up} Mbps\""),
                format!("    down: \"{down} Mbps\""),
                "    udp: true".into(),
                format!("    skip-cert-verify: {skip_cert}"),
            ];
            if !auth_str.is_empty() {
                lines.push(format!("    auth-str: {}", yaml_quote(auth_str)));
            }
            if !obfs.is_empty() {
                lines.push(format!("    obfs: {}", yaml_quote(obfs)));
            }
            if !sni.is_empty() {
                lines.push(format!("    sni: {}", yaml_quote(sni)));
            }
            if let Some(alpn_arr) = ob
                .get("tls")
                .and_then(|t| t.get("alpn"))
                .and_then(|v| v.as_array())
            {
                let alpns: Vec<String> = alpn_arr
                    .iter()
                    .filter_map(|v| v.as_str())
                    .map(yaml_quote)
                    .collect();
                if !alpns.is_empty() {
                    lines.push(format!("    alpn: [{}]", alpns.join(", ")));
                }
            }
            let mut out = lines.join("\n");
            out.push_str(&dialer);
            Some(out)
        }
        "tuic" => {
            let uuid = ob.get("uuid").and_then(|v| v.as_str()).unwrap_or("");
            let password = ob.get("password").and_then(|v| v.as_str()).unwrap_or("");
            let cc = ob
                .get("congestion_control")
                .and_then(|v| v.as_str())
                .unwrap_or("bbr");
            let udp_mode = ob
                .get("udp_relay_mode")
                .and_then(|v| v.as_str())
                .unwrap_or("native");
            let reduce_rtt = ob
                .get("zero_rtt_handshake")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let sni = ob
                .get("tls")
                .and_then(|t| t.get("server_name"))
                .and_then(|v| v.as_str())
                .unwrap_or(server);
            let skip_cert = ob
                .get("tls")
                .and_then(|t| t.get("insecure"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let mut lines = vec![
                format!("  - name: {q_name}"),
                "    type: tuic".into(),
                format!("    server: {}", yaml_quote(server)),
                format!("    port: {port}"),
                format!("    uuid: {}", yaml_quote(uuid)),
                format!("    password: {}", yaml_quote(password)),
                format!("    congestion-controller: {}", yaml_quote(cc)),
                format!("    udp-relay-mode: {}", yaml_quote(udp_mode)),
                format!("    sni: {}", yaml_quote(sni)),
                format!("    reduce-rtt: {reduce_rtt}"),
                "    udp: true".into(),
                format!("    skip-cert-verify: {skip_cert}"),
            ];
            if let Some(alpn_arr) = ob
                .get("tls")
                .and_then(|t| t.get("alpn"))
                .and_then(|v| v.as_array())
            {
                let alpns: Vec<String> = alpn_arr
                    .iter()
                    .filter_map(|v| v.as_str())
                    .map(yaml_quote)
                    .collect();
                if !alpns.is_empty() {
                    lines.push(format!("    alpn: [{}]", alpns.join(", ")));
                }
            }
            let mut out = lines.join("\n");
            out.push_str(&dialer);
            Some(out)
        }
        "anytls" => {
            let password = ob.get("password").and_then(|v| v.as_str()).unwrap_or("");
            let tls = ob.get("tls");
            let sni = tls
                .and_then(|t| t.get("server_name"))
                .and_then(|v| v.as_str())
                .unwrap_or(server);
            let fp = tls
                .and_then(|t| t.get("utls"))
                .and_then(|u| u.get("fingerprint"))
                .and_then(|v| v.as_str())
                .unwrap_or("chrome");
            let insecure = tls
                .and_then(|t| t.get("insecure"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let mut lines = vec![
                format!("  - name: {q_name}"),
                "    type: anytls".into(),
                format!("    server: {}", yaml_quote(server)),
                format!("    port: {port}"),
                format!("    password: {}", yaml_quote(password)),
                format!("    sni: {}", yaml_quote(sni)),
                format!("    client-fingerprint: {}", yaml_quote(fp)),
                "    udp: true".into(),
            ];
            if insecure {
                lines.push("    skip-cert-verify: true".into());
            }
            if let Some(alpn_arr) = tls.and_then(|t| t.get("alpn")).and_then(|v| v.as_array()) {
                let alpns: Vec<String> = alpn_arr.iter().filter_map(|v| v.as_str()).map(yaml_quote).collect();
                if !alpns.is_empty() {
                    lines.push(format!("    alpn: [{}]", alpns.join(", ")));
                }
            }
            let mut out = lines.join("\n");
            out.push_str(&dialer);
            Some(out)
        }
        "wireguard" => {
            let priv_k = ob.get("private_key").and_then(|v| v.as_str()).unwrap_or("");
            let pub_k = ob.get("peer_public_key").and_then(|v| v.as_str()).unwrap_or("");
            let mtu = ob.get("mtu").and_then(|v| v.as_u64()).unwrap_or(1280);
            let addrs: Vec<&str> = ob
                .get("local_address")
                .and_then(|v| v.as_array())
                .map(|a| a.iter().filter_map(|x| x.as_str()).collect())
                .unwrap_or_default();
            let ip_v4 = addrs
                .iter()
                .find(|a| !a.contains(':'))
                .map(|s| s.split('/').next().unwrap_or(s))
                .unwrap_or("172.16.0.2");
            let ip_v6 = addrs
                .iter()
                .find(|a| a.contains(':'))
                .map(|s| s.split('/').next().unwrap_or(s));
            let mut lines = vec![
                format!("  - name: {q_name}"),
                "    type: wireguard".into(),
                format!("    server: {}", yaml_quote(server)),
                format!("    port: {port}"),
                format!("    ip: {}", yaml_quote(ip_v4)),
                format!("    private-key: {}", yaml_quote(priv_k)),
                format!("    public-key: {}", yaml_quote(pub_k)),
                format!("    mtu: {mtu}"),
                "    udp: true".into(),
            ];
            if let Some(v6) = ip_v6 {
                lines.push(format!("    ipv6: {}", yaml_quote(v6)));
            }
            if let Some(res) = ob.get("reserved").and_then(|v| v.as_array()) {
                let nums: Vec<String> = res.iter().filter_map(|x| x.as_u64()).map(|n| n.to_string()).collect();
                if !nums.is_empty() {
                    lines.push(format!("    reserved: [{}]", nums.join(", ")));
                }
            }
            if let Some(awg) = ob.get("amnezia_wg").and_then(|v| v.as_object()) {
                if !awg.is_empty() {
                    lines.push("    amnezia-wg-option:".into());
                    for k in ["jc", "jmin", "jmax", "s1", "s2", "h1", "h2", "h3", "h4"] {
                        if let Some(val) = awg.get(k).and_then(|v| v.as_u64()) {
                            lines.push(format!("      {k}: {val}"));
                        }
                    }
                }
            }
            let mut out = lines.join("\n");
            out.push_str(&dialer);
            Some(out)
        }
        "socks" => {
            let user = ob.get("username").and_then(|v| v.as_str()).unwrap_or("");
            let pass = ob.get("password").and_then(|v| v.as_str()).unwrap_or("");
            let mut lines = vec![
                format!("  - name: {q_name}"),
                "    type: socks5".into(),
                format!("    server: {}", yaml_quote(server)),
                format!("    port: {port}"),
                "    udp: true".into(),
            ];
            if !user.is_empty() {
                lines.push(format!("    username: {}", yaml_quote(user)));
            }
            if !pass.is_empty() {
                lines.push(format!("    password: {}", yaml_quote(pass)));
            }
            let mut out = lines.join("\n");
            out.push_str(&dialer);
            Some(out)
        }
        "http" => {
            let user = ob.get("username").and_then(|v| v.as_str()).unwrap_or("");
            let pass = ob.get("password").and_then(|v| v.as_str()).unwrap_or("");
            let tls_on = ob
                .get("tls")
                .and_then(|t| t.get("enabled"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let sni = ob
                .get("tls")
                .and_then(|t| t.get("server_name"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let skip_cert = ob
                .get("tls")
                .and_then(|t| t.get("insecure"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let mut lines = vec![
                format!("  - name: {q_name}"),
                "    type: http".into(),
                format!("    server: {}", yaml_quote(server)),
                format!("    port: {port}"),
            ];
            if !user.is_empty() {
                lines.push(format!("    username: {}", yaml_quote(user)));
            }
            if !pass.is_empty() {
                lines.push(format!("    password: {}", yaml_quote(pass)));
            }
            if tls_on {
                lines.push("    tls: true".into());
                if !sni.is_empty() {
                    lines.push(format!("    sni: {}", yaml_quote(sni)));
                }
                if skip_cert {
                    lines.push("    skip-cert-verify: true".into());
                }
            }
            let mut out = lines.join("\n");
            out.push_str(&dialer);
            Some(out)
        }
        "trojan" => {
            let password = ob.get("password").and_then(|v| v.as_str()).unwrap_or("");
            let sni = ob
                .get("tls")
                .and_then(|t| t.get("server_name"))
                .and_then(|v| v.as_str())
                .unwrap_or(server);
            let skip_cert = ob
                .get("tls")
                .and_then(|t| t.get("insecure"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let mut lines = vec![
                format!("  - name: {q_name}"),
                "    type: trojan".into(),
                format!("    server: {}", yaml_quote(server)),
                format!("    port: {port}"),
                format!("    password: {}", yaml_quote(password)),
                format!("    sni: {}", yaml_quote(sni)),
                "    udp: true".into(),
                format!("    skip-cert-verify: {skip_cert}"),
            ];
            if let Some(alpn_arr) = ob.get("tls").and_then(|t| t.get("alpn")).and_then(|v| v.as_array()) {
                let alpns: Vec<String> = alpn_arr.iter().filter_map(|v| v.as_str()).map(yaml_quote).collect();
                if !alpns.is_empty() {
                    lines.push(format!("    alpn: [{}]", alpns.join(", ")));
                }
            }
            append_transport(&mut lines);
            let mut out = lines.join("\n");
            out.push_str(&dialer);
            Some(out)
        }
        _ => None,
    }
}

/// Normalize a Lantern/Custom sing-box outbound so standard sing-box / Hiddify cores accept it.
fn normalize_singbox_outbound(ob: &Value, tag: &str, detour: Option<&str>) -> Option<Value> {
    let mut cloned = ob.clone();
    let obj = cloned.as_object_mut()?;
    let typ = obj.get("type").and_then(|v| v.as_str())?.to_string();
    if typ == "samizdat" {
        return None;
    }
    if typ == "hysteria2x" {
        obj.insert("type".into(), json!("hysteria2"));
        obj.remove("pre_initial_junk");
        if let Some(tls) = obj.get_mut("tls").and_then(|t| t.as_object_mut()) {
            tls.remove("certificate");
            tls.insert("insecure".into(), json!(true));
        }
    } else if typ == "hysteria" {
        if !obj.contains_key("up_mbps") {
            obj.insert("up_mbps".into(), json!(50));
        }
        if !obj.contains_key("down_mbps") {
            obj.insert("down_mbps".into(), json!(100));
        }
    } else if matches!(typ.as_str(), "vless" | "vmess") && !obj.contains_key("packet_encoding") {
        obj.insert("packet_encoding".into(), json!("xudp"));
    }
    obj.insert("tag".into(), json!(tag));
    if let Some(d) = detour {
        obj.insert("detour".into(), json!(d));
    }
    Some(Value::Object(obj.clone()))
}

/// Public wrapper for server real-delay Xray probing.
pub fn singbox_to_xray_outbound_pub(ob: &Value, tag: &str) -> Option<Value> {
    singbox_to_xray_outbound(ob, tag, None)
}

/// Convert a sing-box outbound into an Xray-core JSON outbound (VLESS / VMess / Shadowsocks / Trojan).
fn singbox_to_xray_outbound(ob: &Value, tag: &str, dialer_proxy: Option<&str>) -> Option<Value> {
    let typ = ob.get("type").and_then(|v| v.as_str())?;
    let server = ob.get("server").and_then(|v| v.as_str())?;
    let port = ob.get("server_port").and_then(|v| v.as_u64())?;

    let mut sockopt = serde_json::Map::new();
    if let Some(dp) = dialer_proxy {
        sockopt.insert("dialerProxy".into(), json!(dp));
    }

    let tr_type = ob
        .get("transport")
        .and_then(|t| t.get("type"))
        .and_then(|v| v.as_str())
        .unwrap_or("tcp");
    let ws_path = ob
        .get("transport")
        .and_then(|t| t.get("path"))
        .and_then(|v| v.as_str())
        .unwrap_or("/");
    let ws_host = ob
        .get("transport")
        .and_then(|t| {
            t.get("headers")
                .and_then(|h| h.get("Host"))
                .or_else(|| t.get("host"))
        })
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let grpc_svc = ob
        .get("transport")
        .and_then(|t| t.get("service_name"))
        .and_then(|v| v.as_str())
        .unwrap_or("");

    let apply_transport = |ss: &mut serde_json::Map<String, Value>| {
        if tr_type == "ws" {
            ss.insert("network".into(), json!("ws"));
            let mut ws = serde_json::Map::new();
            ws.insert("path".into(), json!(ws_path));
            if !ws_host.is_empty() {
                ws.insert("headers".into(), json!({ "Host": ws_host }));
            }
            ss.insert("wsSettings".into(), Value::Object(ws));
        } else if tr_type == "httpupgrade" {
            ss.insert("network".into(), json!("httpupgrade"));
            let mut hu = serde_json::Map::new();
            hu.insert("path".into(), json!(ws_path));
            if !ws_host.is_empty() {
                hu.insert("host".into(), json!(ws_host));
            }
            ss.insert("httpupgradeSettings".into(), Value::Object(hu));
        } else if tr_type == "grpc" && !grpc_svc.is_empty() {
            ss.insert("network".into(), json!("grpc"));
            ss.insert("grpcSettings".into(), json!({ "serviceName": grpc_svc }));
        } else if tr_type == "xhttp" || tr_type == "splithttp" {
            ss.insert("network".into(), json!("xhttp"));
            let mut xh = serde_json::Map::new();
            xh.insert("path".into(), json!(ws_path));
            let xmode = ob
                .get("transport")
                .and_then(|t| t.get("mode"))
                .and_then(|v| v.as_str())
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("auto");
            xh.insert("mode".into(), json!(xmode));
            if !ws_host.is_empty() {
                xh.insert("host".into(), json!(ws_host));
            }
            if let Some(extra) = ob.get("transport").and_then(|t| t.get("extra")) {
                xh.insert("extra".into(), extra.clone());
            }
            ss.insert("xhttpSettings".into(), Value::Object(xh));
        } else if tr_type == "raw" {
            ss.insert("network".into(), json!("raw"));
        } else {
            ss.insert("network".into(), json!("tcp"));
        }
    };

    match typ {
        "vless" => {
            let uuid = ob.get("uuid").and_then(|v| v.as_str()).unwrap_or("");
            let flow = ob.get("flow").and_then(|v| v.as_str()).unwrap_or("");
            let tls = ob.get("tls");
            let sni = tls
                .and_then(|t| t.get("server_name"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let fp = tls
                .and_then(|t| t.get("utls"))
                .and_then(|u| u.get("fingerprint"))
                .and_then(|v| v.as_str())
                .unwrap_or("chrome");
            let pbk = tls
                .and_then(|t| t.get("reality"))
                .and_then(|r| r.get("public_key"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let sid = tls
                .and_then(|t| t.get("reality"))
                .and_then(|r| r.get("short_id"))
                .and_then(|v| v.as_str())
                .unwrap_or("");

            let encryption = ob
                .get("encryption")
                .and_then(|v| v.as_str())
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .unwrap_or("none");
            let pqv = tls
                .and_then(|t| t.get("reality"))
                .and_then(|r| r.get("mldsa65_verify").or_else(|| r.get("mldsa65Verify")))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let ech_list = tls
                .and_then(|t| t.get("ech_config_list").or_else(|| t.get("echConfigList")))
                .and_then(|v| v.as_str())
                .unwrap_or("");

            let mut user = serde_json::Map::new();
            user.insert("id".into(), json!(uuid));
            user.insert("encryption".into(), json!(encryption));
            if !flow.is_empty() {
                user.insert("flow".into(), json!(flow));
            }

            let mut ss = serde_json::Map::new();
            apply_transport(&mut ss);
            if !pbk.is_empty() {
                ss.insert("security".into(), json!("reality"));
                let mut rs = serde_json::Map::new();
                rs.insert("serverName".into(), json!(sni));
                rs.insert("fingerprint".into(), json!(fp));
                rs.insert("publicKey".into(), json!(pbk));
                rs.insert("shortId".into(), json!(sid));
                if !pqv.is_empty() {
                    rs.insert("mldsa65Verify".into(), json!(pqv));
                }
                ss.insert("realitySettings".into(), Value::Object(rs));
            } else if tls.and_then(|t| t.get("enabled")).and_then(|v| v.as_bool()).unwrap_or(false) {
                ss.insert("security".into(), json!("tls"));
                let mut ts = serde_json::Map::new();
                ts.insert("serverName".into(), json!(sni));
                ts.insert("fingerprint".into(), json!(fp));
                if tls.and_then(|t| t.get("insecure")).and_then(|v| v.as_bool()).unwrap_or(false) {
                    ts.insert("allowInsecure".into(), json!(true));
                }
                if let Some(alpn) = tls.and_then(|t| t.get("alpn")).and_then(|v| v.as_array()) {
                    ts.insert("alpn".into(), Value::Array(alpn.clone()));
                }
                if !ech_list.is_empty() {
                    ts.insert("echConfigList".into(), json!(ech_list));
                }
                ss.insert("tlsSettings".into(), Value::Object(ts));
            }
            if !sockopt.is_empty() {
                ss.insert("sockopt".into(), Value::Object(sockopt));
            }

            Some(json!({
                "tag": tag,
                "protocol": "vless",
                "settings": {
                    "vnext": [{
                        "address": server,
                        "port": port,
                        "users": [Value::Object(user)]
                    }]
                },
                "streamSettings": Value::Object(ss)
            }))
        }
        "vmess" => {
            let uuid = ob.get("uuid").and_then(|v| v.as_str()).unwrap_or("");
            let tls_on = ob.get("tls").and_then(|t| t.get("enabled")).and_then(|v| v.as_bool()).unwrap_or(false);
            let sni = ob.get("tls").and_then(|t| t.get("server_name")).and_then(|v| v.as_str()).unwrap_or("");
            let mut ss = serde_json::Map::new();
            apply_transport(&mut ss);
            if tls_on {
                ss.insert("security".into(), json!("tls"));
                let mut ts = serde_json::Map::new();
                if !sni.is_empty() {
                    ts.insert("serverName".into(), json!(sni));
                }
                if ob.get("tls").and_then(|t| t.get("insecure")).and_then(|v| v.as_bool()).unwrap_or(false) {
                    ts.insert("allowInsecure".into(), json!(true));
                }
                if let Some(alpn) = ob.get("tls").and_then(|t| t.get("alpn")).and_then(|v| v.as_array()) {
                    ts.insert("alpn".into(), Value::Array(alpn.clone()));
                }
                if !ts.is_empty() {
                    ss.insert("tlsSettings".into(), Value::Object(ts));
                }
            }
            if !sockopt.is_empty() {
                ss.insert("sockopt".into(), Value::Object(sockopt));
            }
            Some(json!({
                "tag": tag,
                "protocol": "vmess",
                "settings": {
                    "vnext": [{
                        "address": server,
                        "port": port,
                        "users": [{ "id": uuid, "alterId": 0, "security": "auto" }]
                    }]
                },
                "streamSettings": Value::Object(ss)
            }))
        }
        "shadowsocks" => {
            let method = ob
                .get("method")
                .and_then(|v| v.as_str())
                .unwrap_or("2022-blake3-chacha20-poly1305");
            let password = ob.get("password").and_then(|v| v.as_str()).unwrap_or("");
            let mut ob_map = serde_json::Map::new();
            ob_map.insert("tag".into(), json!(tag));
            ob_map.insert("protocol".into(), json!("shadowsocks"));
            ob_map.insert(
                "settings".into(),
                json!({
                    "servers": [{
                        "address": server,
                        "port": port,
                        "method": method,
                        "password": password
                    }]
                }),
            );
            if !sockopt.is_empty() {
                ob_map.insert("streamSettings".into(), json!({ "sockopt": Value::Object(sockopt) }));
            }
            Some(Value::Object(ob_map))
        }
        "trojan" => {
            let password = ob.get("password").and_then(|v| v.as_str()).unwrap_or("");
            let sni = ob
                .get("tls")
                .and_then(|t| t.get("server_name"))
                .and_then(|v| v.as_str())
                .unwrap_or(server);
            let mut ss = serde_json::Map::new();
            apply_transport(&mut ss);
            ss.insert("security".into(), json!("tls"));
            let mut ts = serde_json::Map::new();
            ts.insert("serverName".into(), json!(sni));
            if ob.get("tls").and_then(|t| t.get("insecure")).and_then(|v| v.as_bool()).unwrap_or(false) {
                ts.insert("allowInsecure".into(), json!(true));
            }
            if let Some(alpn) = ob.get("tls").and_then(|t| t.get("alpn")).and_then(|v| v.as_array()) {
                ts.insert("alpn".into(), Value::Array(alpn.clone()));
            }
            ss.insert("tlsSettings".into(), Value::Object(ts));
            if !sockopt.is_empty() {
                ss.insert("sockopt".into(), Value::Object(sockopt));
            }
            Some(json!({
                "tag": tag,
                "protocol": "trojan",
                "settings": {
                    "servers": [{ "address": server, "port": port, "password": password }]
                },
                "streamSettings": Value::Object(ss)
            }))
        }
        "socks" => {
            let mut srv = serde_json::Map::new();
            srv.insert("address".into(), json!(server));
            srv.insert("port".into(), json!(port));
            if let Some(u) = ob.get("username").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
                let p = ob.get("password").and_then(|v| v.as_str()).unwrap_or("");
                srv.insert("users".into(), json!([{ "user": u, "pass": p }]));
            }
            let mut m = serde_json::Map::new();
            m.insert("tag".into(), json!(tag));
            m.insert("protocol".into(), json!("socks"));
            m.insert("settings".into(), json!({ "servers": [Value::Object(srv)] }));
            if !sockopt.is_empty() {
                m.insert("streamSettings".into(), json!({ "sockopt": Value::Object(sockopt) }));
            }
            Some(Value::Object(m))
        }
        "wireguard" => {
            let priv_k = ob.get("private_key").and_then(|v| v.as_str()).unwrap_or("");
            let pub_k = ob.get("peer_public_key").and_then(|v| v.as_str()).unwrap_or("");
            let mtu = ob.get("mtu").and_then(|v| v.as_u64()).unwrap_or(1280);
            let addrs = ob.get("local_address").cloned().unwrap_or_else(|| json!(["172.16.0.2/32"]));
            let mut m = serde_json::Map::new();
            m.insert("tag".into(), json!(tag));
            m.insert("protocol".into(), json!("wireguard"));
            m.insert("settings".into(), json!({
                "secretKey": priv_k,
                "address": addrs,
                "peers": [{ "publicKey": pub_k, "endpoint": format!("{server}:{port}") }],
                "mtu": mtu
            }));
            if !sockopt.is_empty() {
                m.insert("streamSettings".into(), json!({ "sockopt": Value::Object(sockopt) }));
            }
            Some(Value::Object(m))
        }
        "hysteria2" | "hysteria2x" => {
            let password = ob.get("password").and_then(|v| v.as_str()).unwrap_or("");
            let tls = ob.get("tls");
            let sni = tls
                .and_then(|t| t.get("server_name"))
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .unwrap_or(server);
            let skip_cert = if typ == "hysteria2x" {
                true
            } else {
                tls.and_then(|t| t.get("insecure"))
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false)
            };
            let mut ts = serde_json::Map::new();
            ts.insert("serverName".into(), json!(sni));
            ts.insert("alpn".into(), json!(["h3"]));
            if skip_cert {
                ts.insert("allowInsecure".into(), json!(true));
            }
            if let Some(ech) = tls
                .and_then(|t| t.get("ech_config_list").or_else(|| t.get("echConfigList")))
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
            {
                ts.insert("echConfigList".into(), json!(ech));
            }

            let mut finalmask = serde_json::Map::new();
            if let Some(obfs) = ob.get("obfs") {
                let ot = obfs.get("type").and_then(|v| v.as_str()).unwrap_or("");
                let op = obfs.get("password").and_then(|v| v.as_str()).unwrap_or("");
                if ot.eq_ignore_ascii_case("salamander") && !op.is_empty() {
                    finalmask.insert(
                        "udp".into(),
                        json!([{ "type": "salamander", "settings": { "password": op } }]),
                    );
                }
            }
            let up_mbps = ob.get("up_mbps").and_then(|v| v.as_u64()).unwrap_or(0);
            let down_mbps = ob.get("down_mbps").and_then(|v| v.as_u64()).unwrap_or(0);
            let mut quic_params = serde_json::Map::new();
            if up_mbps > 0 || down_mbps > 0 {
                quic_params.insert("congestion".into(), json!("brutal"));
                if up_mbps > 0 {
                    quic_params.insert("brutalUp".into(), json!(format!("{up_mbps} mbps")));
                }
                if down_mbps > 0 {
                    quic_params.insert("brutalDown".into(), json!(format!("{down_mbps} mbps")));
                }
            } else {
                quic_params.insert("congestion".into(), json!("bbr"));
            }
            let hop_spec = ob
                .get("server_ports")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|x| x.as_str())
                        .map(|s| s.replace(':', "-"))
                        .collect::<Vec<_>>()
                        .join(",")
                })
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    ob.get("hop_ports")
                        .and_then(|v| v.as_str())
                        .map(|s| s.replace(':', "-"))
                        .filter(|s| !s.is_empty())
                });
            if let Some(ports) = hop_spec {
                let hi_raw = ob
                    .get("hop_interval")
                    .and_then(|v| v.as_str())
                    .unwrap_or("30s");
                let hi = if hi_raw.ends_with('s') {
                    hi_raw.to_string()
                } else {
                    format!("{hi_raw}s")
                };
                quic_params.insert("udpHop".into(), json!({ "ports": ports, "interval": hi }));
            }
            finalmask.insert("quicParams".into(), Value::Object(quic_params));

            let mut ss = serde_json::Map::new();
            ss.insert("network".into(), json!("hysteria"));
            ss.insert("security".into(), json!("tls"));
            ss.insert("tlsSettings".into(), Value::Object(ts));
            ss.insert(
                "hysteriaSettings".into(),
                json!({ "version": 2, "auth": password }),
            );
            ss.insert("finalmask".into(), Value::Object(finalmask));
            if !sockopt.is_empty() {
                ss.insert("sockopt".into(), Value::Object(sockopt));
            }
            Some(json!({
                "tag": tag,
                "protocol": "hysteria",
                "settings": {
                    "version": 2,
                    "address": server,
                    "port": port
                },
                "streamSettings": Value::Object(ss)
            }))
        }
        _ => None,
    }
}

fn attach_xray_dialer(ob: &mut Value, dialer_tag: &str) {
    if let Some(obj) = ob.as_object_mut() {
        let ss = obj
            .entry("streamSettings")
            .or_insert_with(|| json!({}));
        if let Some(ss_obj) = ss.as_object_mut() {
            ss_obj.insert("sockopt".into(), json!({ "dialerProxy": dialer_tag }));
        }
    }
}

fn sanitize_rule_value(match_type: &str, raw: &str) -> Option<String> {
    let v = raw.trim();
    if v.is_empty()
        || v.chars()
            .any(|c| matches!(c, '\n' | '\r' | ',' | '#' | '"' | '\'' | ' ' | '\t'))
    {
        return None;
    }
    if match_type == "ip_cidr" {
        if let Some((ip_s, pfx_s)) = v.split_once('/') {
            let ip: IpAddr = ip_s.parse().ok()?;
            let pfx: u8 = pfx_s.parse().ok()?;
            let max_pfx = if ip.is_ipv4() { 32 } else { 128 };
            if pfx > max_pfx {
                return None;
            }
            Some(format!("{ip}/{pfx}"))
        } else {
            let ip: IpAddr = v.parse().ok()?;
            let suffix = if ip.is_ipv4() { 32 } else { 128 };
            Some(format!("{ip}/{suffix}"))
        }
    } else {
        Some(v.to_string())
    }
}

pub fn generate_mixed_config(
    masque_key: Option<&MasqueKey>,
    lantern: &LanternPayload,
    custom_nodes: &[CustomNode],
    settings: &MixedSettings,
) -> GeneratedOutput {
    let masque_nodes: Vec<MasqueNode> = if settings.include_masque && masque_key.is_some() {
        resolve_nodes(&settings.masque)
    } else {
        Vec::new()
    };
    let lantern_entries = if settings.include_lantern {
        filter_lantern_entries(lantern, &settings.selected_lantern_tags)
    } else {
        Vec::new()
    };
    let customs: Vec<&CustomNode> = if settings.include_custom {
        custom_nodes.iter().filter(|c| c.enabled).collect()
    } else {
        Vec::new()
    };

    let total_masque = masque_nodes.len();
    let format = settings.output_format.as_str();
    let is_global = settings.routing_mode == "global";

    match format {
        "clash" => {
            let mut proxy_blocks = Vec::new();
            let mut masque_names = Vec::new();
            let mut lantern_names = Vec::new();
            let mut custom_names = Vec::new();
            let mut chain_names = Vec::new();
            let mut seen_names = HashSet::new();

            let mut unique_name = |base: String| -> String {
                if seen_names.insert(base.clone()) {
                    return base;
                }
                let mut n = 2usize;
                loop {
                    let cand = format!("{base} #{n}");
                    if seen_names.insert(cand.clone()) {
                        return cand;
                    }
                    n += 1;
                }
            };

            if let Some(key) = masque_key {
                for (i, node) in masque_nodes.iter().enumerate() {
                    let sni = sni_for_index(&settings.masque.sni, i, total_masque);
                    let name = unique_name(node.clash_name());
                    proxy_blocks.push(build_clash_masque_proxy_yaml(
                        key,
                        &settings.masque,
                        node,
                        &name,
                        &sni,
                        None,
                    ));
                    masque_names.push(name);
                }
            }

            for entry in &lantern_entries {
                if let Some(ob) = &entry.raw_outbound {
                    let name = unique_name(clean_name(&entry.name, &entry.tag));
                    if let Some(block) = outbound_to_clash_yaml(ob, &name, None) {
                        proxy_blocks.push(block);
                        lantern_names.push(name);
                    }
                }
            }

            for cn in &customs {
                if let Some(ob) = &cn.parsed_outbound {
                    let name = unique_name(clean_name(&cn.name, &cn.host));
                    if let Some(block) = outbound_to_clash_yaml(ob, &name, None) {
                        proxy_blocks.push(block);
                        custom_names.push(name);
                    }
                }
            }

            if psiphon_has_valid_endpoint(&settings.psiphon) {
                let pname = unique_name(format!("🌀 {}", psiphon_label(&settings.psiphon)));
                let ps_ob = build_psiphon_singbox_outbound(&settings.psiphon);
                if let Some(block) = outbound_to_clash_yaml(&ps_ob, &pname, None) {
                    proxy_blocks.push(block);
                    custom_names.push(pname);
                }
            }

            if matches!(settings.chain_mode, ChainMode::MasqueToLantern | ChainMode::Both)
                && !masque_names.is_empty()
            {
                for entry in &lantern_entries {
                    if let Some(ob) = &entry.raw_outbound {
                        let base = clean_name(&entry.name, &entry.tag);
                        let cname = unique_name(format!("MASQUE → {base}"));
                        if let Some(block) = outbound_to_clash_yaml(ob, &cname, Some("Front-Endpoint")) {
                            proxy_blocks.push(block);
                            chain_names.push(cname);
                        }
                    }
                }
            }
            if matches!(settings.chain_mode, ChainMode::LanternToMasque | ChainMode::Both)
                && !lantern_names.is_empty()
            {
                if let Some(key) = masque_key {
                    for (i, node) in masque_nodes.iter().enumerate() {
                        let sni = sni_for_index(&settings.masque.sni, i, total_masque);
                        let cname = unique_name(format!("Lantern → {}", node.clash_name()));
                        proxy_blocks.push(build_clash_masque_proxy_yaml(
                            key,
                            &settings.masque,
                            node,
                            &cname,
                            &sni,
                            Some("Lantern-Entry"),
                        ));
                        chain_names.push(cname);
                    }
                }
            }

            let mut total_proxies =
                masque_names.len() + lantern_names.len() + custom_names.len() + chain_names.len();
            let pin_applied_preview =
                settings.exit_pin.enabled && (settings.include_lantern || settings.psiphon.enabled);
            let pin_google_svc_pre = pin_applied_preview
                && settings
                    .exit_pin
                    .services
                    .iter()
                    .any(|s| s.eq_ignore_ascii_case("google"));
            let pin_ai_svc_pre = pin_applied_preview
                && settings
                    .exit_pin
                    .services
                    .iter()
                    .any(|s| s.eq_ignore_ascii_case("gemini") || s.eq_ignore_ascii_case("antigravity"));
            let mut groups = String::new();

            let mut pin_warnings: Vec<String> = Vec::new();
            let mut pin_summary_suffix = String::new();
            let mut pin_rules: Vec<String> = Vec::new();
            let mut pin_google_svc = false;
            let mut pin_group_block = String::new();

            if settings.exit_pin.enabled && (settings.include_lantern || settings.psiphon.enabled) {
                let exits = if settings.include_lantern {
                    resolve_exit_entries_with_backups(&lantern.entries, &settings.exit_pin, false, 2)
                } else {
                    Vec::new()
                };
                let via = if settings.exit_pin.via_masque && !masque_names.is_empty() {
                    Some("Front-Endpoint")
                } else {
                    None
                };
                let ps_primary = psiphon_exit_active(&settings);
                let ps_avail = psiphon_fallback_available(&settings);
                let ps_via = if !is_loopback_host(&settings.psiphon.socks_host) {
                    via
                } else {
                    None
                };

                let mut exit_member_names = Vec::new();
                let mut used_psiphon_primary = false;
                if ps_primary {
                    let pname = unique_name(format!("📌 Exit | {}", psiphon_label(&settings.psiphon)));
                    let ps_ob = build_psiphon_singbox_outbound(&settings.psiphon);
                    if let Some(block) = outbound_to_clash_yaml(&ps_ob, &pname, ps_via) {
                        proxy_blocks.push(block);
                        total_proxies += 1;
                        exit_member_names.push(yaml_quote(&pname));
                        used_psiphon_primary = true;
                    }
                }

                for (idx, exit_entry) in exits.iter().enumerate() {
                    if let Some(ob) = &exit_entry.raw_outbound {
                        let label = if idx == 0 && !used_psiphon_primary {
                            format!(
                                "📌 Exit | {}",
                                clean_name(&exit_entry.name, &exit_entry.tag)
                            )
                        } else {
                            format!(
                                "📌 Exit Backup {} | {}",
                                idx + usize::from(used_psiphon_primary),
                                clean_name(&exit_entry.name, &exit_entry.tag)
                            )
                        };
                        let pname = unique_name(label);
                        if let Some(block) = outbound_to_clash_yaml(ob, &pname, via) {
                            proxy_blocks.push(block);
                            total_proxies += 1;
                            exit_member_names.push(yaml_quote(&pname));
                        }
                    }
                }

                if !ps_primary && ps_avail {
                    let prefix = if exits.is_empty() { "📌 Exit" } else { "📌 Exit Backup" };
                    let pname = unique_name(format!("{prefix} | {}", psiphon_label(&settings.psiphon)));
                    let ps_ob = build_psiphon_singbox_outbound(&settings.psiphon);
                    if let Some(block) = outbound_to_clash_yaml(&ps_ob, &pname, ps_via) {
                        proxy_blocks.push(block);
                        total_proxies += 1;
                        exit_member_names.push(yaml_quote(&pname));
                    }
                }

                if !exit_member_names.is_empty() {
                    if !settings.exit_pin.strict {
                        if !lantern_names.is_empty() {
                            exit_member_names.push("\"Lantern-Auto\"".into());
                        }
                        exit_member_names.push("\"Proxy-Select\"".into());
                    } else {
                        exit_member_names.push("REJECT".into());
                    }
                    let group_members = format!("[{}]", exit_member_names.join(", "));
                    pin_group_block = format!(
                        "\n  - name: Pinned-Exit\n    type: fallback\n    url: \"https://www.gstatic.com/generate_204\"\n    interval: 180\n    proxies: {group_members}\n    icon: \"https://cdn.jsdelivr.net/gh/Koolson/Qure@master/IconSet/Color/Google_Search.png\""
                    );
                    for dom in pin_domains(&settings.exit_pin) {
                        pin_rules.push(format!("  - DOMAIN-SUFFIX,{dom},Pinned-Exit"));
                    }
                    pin_google_svc = pin_google_svc_pre;
                    pin_summary_suffix = if used_psiphon_primary || exits.is_empty() {
                        format!(
                            " · 📌 Exit {} ({}:{})",
                            psiphon_label(&settings.psiphon),
                            settings.psiphon.socks_host.trim(),
                            settings.psiphon.socks_port
                        )
                    } else if let Some(&primary) = exits.first() {
                        if exits.len() > 1 {
                            format!(
                                " · 📌 Exit {} {} (+{} backup)",
                                primary.country_code,
                                primary.host,
                                exits.len() - 1
                            )
                        } else {
                            format!(" · 📌 Exit {} {}", primary.country_code, primary.host)
                        }
                    } else {
                        String::new()
                    };
                } else {
                    pin_warnings.push(
                        "Pinned Exit: no Google-friendly Lantern or Psiphon server available; pin skipped".into(),
                    );
                }
            }

            let has_pin_group = !pin_group_block.is_empty();
            groups.push_str(&build_clash_proxy_groups_with_pin(
                &masque_names,
                &lantern_names,
                &chain_names,
                &custom_names,
                has_pin_group && pin_google_svc_pre,
                has_pin_group && pin_ai_svc_pre,
            ));
            groups.push_str(&pin_group_block);

            let mut geo_key = settings.masque.geo_source.as_str();
            if settings.masque.region == "ir"
                && !matches!(geo_key, "metacubexIr" | "metacubexFull")
            {
                geo_key = "metacubexIr";
            }
            let geo_block = geo_source_urls(geo_key)
                .into_iter()
                .map(|(k, v)| format!("  {k}: \"{v}\""))
                .collect::<Vec<_>>()
                .join("\n");

            let stamp = format!(
                "# Echelon v{} Mixed — {}",
                env!("CARGO_PKG_VERSION"),
                Local::now().format("%Y/%m/%d %H:%M:%S")
            );
            let mut tpl = CLASH_TEMPLATE.to_string();
            if settings.masque.region == "ir" {
                tpl = to_iran_clash(tpl);
            }
            if !settings.ad_block {
                tpl = tpl
                    .lines()
                    .filter(|l| !l.contains(",Global-Block"))
                    .collect::<Vec<_>>()
                    .join("\n");
            } else if settings.adblock.silent_drop && settings.adblock.mode != "strict" {
                groups = groups.replace(
                    "proxies: [REJECT, Proxy-Select, DIRECT]",
                    "proxies: [REJECT-DROP, REJECT, Proxy-Select, DIRECT]",
                );
            }
            if is_global {
                tpl = tpl
                    .lines()
                    .filter(|l| !l.contains(",Domestic-Direct") || l.contains("private"))
                    .collect::<Vec<_>>()
                    .join("\n");
            }

            // Tunnel options on Clash
            let tun_opts = &settings.tunnel;
            tpl = tpl
                .replace("allow-lan: true", &format!("allow-lan: {}", tun_opts.allow_lan))
                .replace("mixed-port: 7890", &format!("mixed-port: {}", tun_opts.clash_mixed_port))
                .replace(
                    "tun:\n  enable: false\n  stack: mixed",
                    &format!("tun:\n  enable: {}\n  stack: {}", tun_opts.tun_enabled, tun_opts.tun_stack),
                );
            let dash_url = match tun_opts.clash_dashboard.as_str() {
                "zashboard" => "https://github.com/Zephyruso/zashboard/releases/latest/download/dist.zip",
                "yacd" => "https://github.com/MetaCubeX/Yacd-meta/archive/refs/heads/gh-pages.zip",
                _ => "https://github.com/MetaCubeX/metacubexd/archive/refs/heads/gh-pages.zip",
            };
            tpl = tpl.replace(
                "https://github.com/MetaCubeX/metacubexd/archive/refs/heads/gh-pages.zip",
                dash_url,
            );
            let url_int = tun_opts.url_test_interval.clamp(30, 3600);
            groups = groups.replace("interval: 300", &format!("interval: {url_int}"));

            let pin_applied = !pin_summary_suffix.is_empty();
            if pin_applied && tun_opts.strict_exit_dns {
                let mut dns_policies = Vec::new();
                let mut seen_dns_pat = HashSet::new();
                if settings.exit_pin.services.iter().any(|s| s.eq_ignore_ascii_case("google")) {
                    if seen_dns_pat.insert("geosite:google".to_string()) {
                        dns_policies.push("    \"geosite:google\":\n      - https://dns.google/dns-query#Pinned-Exit".into());
                    }
                }
                if settings.exit_pin.services.iter().any(|s| s.eq_ignore_ascii_case("antigravity")) {
                    for pat in ["+.antigravity.google", "+.cloudcode-pa.googleapis.com"] {
                        if seen_dns_pat.insert(pat.to_string()) {
                            dns_policies.push(format!("    \"{pat}\":\n      - https://dns.google/dns-query#Pinned-Exit"));
                        }
                    }
                }
                if settings.exit_pin.services.iter().any(|s| s.eq_ignore_ascii_case("gemini")) {
                    for pat in [
                        "+.gemini.google.com",
                        "+.generativelanguage.googleapis.com",
                        "+.aistudio.google.com",
                    ] {
                        if seen_dns_pat.insert(pat.to_string()) {
                            dns_policies.push(format!("    \"{pat}\":\n      - https://dns.google/dns-query#Pinned-Exit"));
                        }
                    }
                }
                if settings.exit_pin.services.iter().any(|s| s.eq_ignore_ascii_case("youtube")) {
                    for pat in ["+.youtube.com", "+.googlevideo.com"] {
                        if seen_dns_pat.insert(pat.to_string()) {
                            dns_policies.push(format!("    \"{pat}\":\n      - https://dns.google/dns-query#Pinned-Exit"));
                        }
                    }
                }
                for dom in &settings.exit_pin.custom_domains {
                    if let Some(clean_dom) = sanitize_rule_value("domain_suffix", dom) {
                        let pat = format!("+.{clean_dom}");
                        if seen_dns_pat.insert(pat.clone()) {
                            dns_policies.push(format!("    \"{pat}\":\n      - https://dns.google/dns-query#Pinned-Exit"));
                        }
                    }
                }
                if !dns_policies.is_empty() {
                    tpl = tpl.replacen(
                        "nameserver-policy:\n",
                        &format!("nameserver-policy:\n{}\n", dns_policies.join("\n")),
                        1,
                    );
                }
            }

            let mut first_rules: Vec<String> = Vec::new();
            if settings.block_quic {
                first_rules.push("  - AND,((NETWORK,UDP),(DST-PORT,443)),REJECT".into());
            }
            for rule in &settings.custom_rules {
                if !rule.enabled {
                    continue;
                }
                let Some(val) = sanitize_rule_value(&rule.match_type, &rule.value) else {
                    continue;
                };
                let target = match rule.action.as_str() {
                    "direct" => "Domestic-Direct",
                    "block" => "Global-Block",
                    "pinned_exit" if pin_applied => "Pinned-Exit",
                    _ => "Proxy-Select",
                };
                let line = match rule.match_type.as_str() {
                    "domain_suffix" => format!("  - DOMAIN-SUFFIX,{val},{target}"),
                    "domain_keyword" => format!("  - DOMAIN-KEYWORD,{val},{target}"),
                    "domain" => format!("  - DOMAIN,{val},{target}"),
                    "ip_cidr" => format!("  - IP-CIDR,{val},{target},no-resolve"),
                    _ => continue,
                };
                first_rules.push(line);
            }
            let raw_pin_doms = if settings.exit_pin.enabled {
                pin_domains(&settings.exit_pin)
            } else {
                Vec::new()
            };
            let (ab_providers, ab_rules, keep_default_ads) =
                adblock::build_clash_adblock_parts(settings, &raw_pin_doms);
            if settings.ad_block && !keep_default_ads {
                tpl = tpl
                    .lines()
                    .filter(|l| {
                        !l.contains("RULE-SET,category-ads-all,Global-Block")
                            && !l.contains("RULE-SET,ad_ip,Global-Block")
                    })
                    .collect::<Vec<_>>()
                    .join("\n");
            }
            if !ab_providers.is_empty() {
                tpl = tpl.replacen(
                    "rule-providers:\n",
                    &format!("rule-providers:\n{}\n", ab_providers.join("\n")),
                    1,
                );
            }
            first_rules.extend(ab_rules);
            first_rules.extend(pin_rules);
            if !first_rules.is_empty() {
                tpl = tpl.replacen(
                    "rules:\n",
                    &format!("rules:\n{}\n", first_rules.join("\n")),
                    1,
                );
            }
            if pin_google_svc {
                tpl = tpl
                    .replace("RULE-SET,google_domain,Google", "RULE-SET,google_domain,Pinned-Exit")
                    .replace(
                        "RULE-SET,google_ip,Google,no-resolve",
                        "RULE-SET,google_ip,Pinned-Exit,no-resolve",
                    );
            }

            let mut yaml = tpl
                .replace("__HEADER__", &stamp)
                .replace("__DNS_ENHANCED_MODE__", "enhanced-mode: fake-ip")
                .replace("__GEOX_URL_BLOCK__", &geo_block)
                .replace("__GLOBAL_IPV6__", if settings.masque.with_v6 { "true" } else { "false" })
                .replace("__DNS_IPV6__", if settings.masque.with_v6 { "true" } else { "false" })
                .replace("__PROXY_GROUPS__", &groups)
                .replace("__NODES__", &proxy_blocks.join("\n\n"));

            yaml = apply_sni_spoof_clash(yaml, &settings.sni_spoof);

            let mut validation = validate_output("clash", &yaml, total_proxies);
            validation.warnings.extend(pin_warnings);
            GeneratedOutput {
                text: yaml,
                ext: "yaml".into(),
                summary: format!(
                    "Mixed Clash ({} MASQUE, {} Lantern, {} Chained, {} Custom){}",
                    masque_names.len(),
                    lantern_names.len(),
                    chain_names.len(),
                    custom_names.len(),
                    pin_summary_suffix
                ),
                validation,
            }
        }
        "singbox" | "singbox_std" => {
            let allow_masque = format != "singbox_std";
            let mut outbounds = Vec::new();
            let mut masque_tags = Vec::new();
            let mut lantern_tags = Vec::new();
            let mut chain_tags = Vec::new();
            let mut all_tags = Vec::new();
            let mut seen = HashSet::new();

            let mut unique_tag = |base: String| -> String {
                if seen.insert(base.clone()) {
                    return base;
                }
                let mut n = 2usize;
                loop {
                    let cand = format!("{base} #{n}");
                    if seen.insert(cand.clone()) {
                        return cand;
                    }
                    n += 1;
                }
            };

            if allow_masque {
                if let Some(key) = masque_key {
                    for (i, node) in masque_nodes.iter().enumerate() {
                        let sni = sni_for_index(&settings.masque.sni, i, total_masque);
                        let tag = unique_tag(format!("MASQUE | {}", node.clash_name()));
                        outbounds.push(build_hiddify_masque_outbound(
                            key,
                            &settings.masque,
                            node,
                            &tag,
                            &sni,
                            None,
                        ));
                        masque_tags.push(tag.clone());
                        all_tags.push(tag);
                    }
                }
            }

            for entry in &lantern_entries {
                if let Some(ob) = &entry.raw_outbound {
                    let tag = unique_tag(clean_name(&entry.name, &entry.tag));
                    if let Some(norm) = normalize_singbox_outbound(ob, &tag, None) {
                        outbounds.push(norm);
                        lantern_tags.push(tag.clone());
                        all_tags.push(tag);
                    }
                }
            }

            for cn in &customs {
                if let Some(ob) = &cn.parsed_outbound {
                    let tag = unique_tag(clean_name(&cn.name, &cn.host));
                    if let Some(norm) = normalize_singbox_outbound(ob, &tag, None) {
                        outbounds.push(norm);
                        all_tags.push(tag);
                    }
                }
            }

            if psiphon_has_valid_endpoint(&settings.psiphon) {
                let tag = unique_tag(format!("🌀 {}", psiphon_label(&settings.psiphon)));
                let ps_ob = build_psiphon_singbox_outbound(&settings.psiphon);
                if let Some(norm) = normalize_singbox_outbound(&ps_ob, &tag, None) {
                    outbounds.push(norm);
                    all_tags.push(tag);
                }
            }

            let url_int_s = format!("{}s", settings.tunnel.url_test_interval.clamp(30, 3600));
            if !masque_tags.is_empty() {
                outbounds.push(json!({
                    "type": "urltest",
                    "tag": "masque-auto",
                    "outbounds": masque_tags,
                    "url": "https://cloudflare.com/cdn-cgi/trace",
                    "interval": url_int_s,
                    "tolerance": 50
                }));
            }
            if !lantern_tags.is_empty() {
                outbounds.push(json!({
                    "type": "urltest",
                    "tag": "lantern-auto",
                    "outbounds": lantern_tags,
                    "url": "https://www.gstatic.com/generate_204",
                    "interval": url_int_s,
                    "tolerance": 50
                }));
            }

            if matches!(settings.chain_mode, ChainMode::MasqueToLantern | ChainMode::Both)
                && !masque_tags.is_empty()
            {
                for entry in &lantern_entries {
                    if let Some(ob) = &entry.raw_outbound {
                        let tag = unique_tag(format!("MASQUE → {}", clean_name(&entry.name, &entry.tag)));
                        if let Some(norm) = normalize_singbox_outbound(ob, &tag, Some("masque-auto")) {
                            outbounds.push(norm);
                            chain_tags.push(tag);
                        }
                    }
                }
            }
            if allow_masque && matches!(settings.chain_mode, ChainMode::LanternToMasque | ChainMode::Both)
                && !lantern_tags.is_empty()
            {
                if let Some(key) = masque_key {
                    for (i, node) in masque_nodes.iter().enumerate() {
                        let sni = sni_for_index(&settings.masque.sni, i, total_masque);
                        let tag = unique_tag(format!("Lantern → {}", node.clash_name()));
                        outbounds.push(build_hiddify_masque_outbound(
                            key,
                            &settings.masque,
                            node,
                            &tag,
                            &sni,
                            Some("lantern-auto"),
                        ));
                        chain_tags.push(tag);
                    }
                }
            }

            let url_int_s2 = format!("{}s", settings.tunnel.url_test_interval.clamp(30, 3600));
            if all_tags.is_empty() {
                outbounds.push(json!({
                    "type": "selector",
                    "tag": "auto",
                    "outbounds": ["direct"],
                    "default": "direct"
                }));
            } else {
                outbounds.push(json!({
                    "type": "urltest",
                    "tag": "auto",
                    "outbounds": all_tags,
                    "url": "https://www.gstatic.com/generate_204",
                    "interval": url_int_s2,
                    "tolerance": 50
                }));
            }

            let mut manual_list = vec!["auto".to_string()];
            if !masque_tags.is_empty() {
                manual_list.push("masque-auto".into());
            }
            if !lantern_tags.is_empty() {
                manual_list.push("lantern-auto".into());
            }
            manual_list.extend(chain_tags.clone());
            manual_list.extend(all_tags.clone());

            outbounds.push(json!({
                "type": "selector",
                "tag": "manual",
                "outbounds": manual_list,
                "default": "auto"
            }));
            let mut pin_warnings: Vec<String> = Vec::new();
            let mut pin_summary_suffix = String::new();
            let mut pin_target: Option<String> = None;
            let mut pin_count_extra = 0usize;

            if settings.exit_pin.enabled && (settings.include_lantern || settings.psiphon.enabled) {
                let exits = if settings.include_lantern {
                    resolve_exit_entries_with_backups(&lantern.entries, &settings.exit_pin, false, 2)
                } else {
                    Vec::new()
                };
                let via = if settings.exit_pin.via_masque && !masque_tags.is_empty() {
                    Some("masque-auto")
                } else {
                    None
                };
                let ps_primary = psiphon_exit_active(&settings);
                let ps_avail = psiphon_fallback_available(&settings);
                let ps_via = if !is_loopback_host(&settings.psiphon.socks_host) {
                    via
                } else {
                    None
                };
                let mut exit_tags = Vec::new();
                let mut used_psiphon_primary = false;
                if ps_primary {
                    let tag = unique_tag(format!("📌 Exit | {}", psiphon_label(&settings.psiphon)));
                    let ps_ob = build_psiphon_singbox_outbound(&settings.psiphon);
                    if let Some(norm) = normalize_singbox_outbound(&ps_ob, &tag, ps_via) {
                        outbounds.push(norm);
                        exit_tags.push(tag);
                        pin_count_extra += 1;
                        used_psiphon_primary = true;
                    }
                }
                for (idx, exit_entry) in exits.iter().enumerate() {
                    if let Some(ob) = &exit_entry.raw_outbound {
                        let label = if idx == 0 && !used_psiphon_primary {
                            format!(
                                "📌 Exit | {}",
                                clean_name(&exit_entry.name, &exit_entry.tag)
                            )
                        } else {
                            format!(
                                "📌 Exit Backup {} | {}",
                                idx + usize::from(used_psiphon_primary),
                                clean_name(&exit_entry.name, &exit_entry.tag)
                            )
                        };
                        let tag = unique_tag(label);
                        if let Some(norm) = normalize_singbox_outbound(ob, &tag, via) {
                            outbounds.push(norm);
                            exit_tags.push(tag);
                            pin_count_extra += 1;
                        }
                    }
                }
                if !ps_primary && ps_avail {
                    let prefix = if exits.is_empty() { "📌 Exit" } else { "📌 Exit Backup" };
                    let tag = unique_tag(format!("{prefix} | {}", psiphon_label(&settings.psiphon)));
                    let ps_ob = build_psiphon_singbox_outbound(&settings.psiphon);
                    if let Some(norm) = normalize_singbox_outbound(&ps_ob, &tag, ps_via) {
                        outbounds.push(norm);
                        exit_tags.push(tag);
                        pin_count_extra += 1;
                    }
                }
                if !exit_tags.is_empty() {
                    if exit_tags.len() > 1 {
                        let mut group_obs = exit_tags.clone();
                        if !settings.exit_pin.strict {
                            group_obs.push("auto".into());
                        }
                        outbounds.push(json!({
                            "type": "urltest",
                            "tag": "pinned-exit",
                            "outbounds": group_obs,
                            "url": "https://www.gstatic.com/generate_204",
                            "interval": "3m",
                            "tolerance": 80
                        }));
                        pin_target = Some("pinned-exit".into());
                    } else if settings.exit_pin.strict {
                        pin_target = Some(exit_tags[0].clone());
                    } else {
                        outbounds.push(json!({
                            "type": "selector",
                            "tag": "pinned-exit",
                            "outbounds": [exit_tags[0], "auto"],
                            "default": exit_tags[0]
                        }));
                        pin_target = Some("pinned-exit".into());
                    }
                    pin_summary_suffix = if used_psiphon_primary || exits.is_empty() {
                        format!(
                            " · 📌 Exit {} ({}:{})",
                            psiphon_label(&settings.psiphon),
                            settings.psiphon.socks_host.trim(),
                            settings.psiphon.socks_port
                        )
                    } else if let Some(&primary) = exits.first() {
                        if exit_tags.len() > 1 {
                            format!(
                                " · 📌 Exit {} {} (+{} backup)",
                                primary.country_code,
                                primary.host,
                                exit_tags.len() - 1
                            )
                        } else {
                            format!(" · 📌 Exit {} {}", primary.country_code, primary.host)
                        }
                    } else {
                        String::new()
                    };
                } else {
                    pin_warnings.push(
                        "Pinned Exit: no Google-friendly Lantern or Psiphon server available; pin skipped".into(),
                    );
                }
            }

            outbounds.push(json!({ "type": "direct", "tag": "direct" }));

            let is_ir = settings.masque.region == "ir";
            let mut route_rules = vec![
                json!({ "action": "sniff" }),
                json!({ "protocol": "dns", "action": "hijack-dns" }),
            ];
            if settings.block_quic {
                route_rules.push(json!({ "network": "udp", "port": 443, "action": "reject" }));
            }
            for rule in &settings.custom_rules {
                if !rule.enabled {
                    continue;
                }
                let Some(val) = sanitize_rule_value(&rule.match_type, &rule.value) else {
                    continue;
                };
                let match_key = match rule.match_type.as_str() {
                    "domain_suffix" => "domain_suffix",
                    "domain_keyword" => "domain_keyword",
                    "domain" => "domain",
                    "ip_cidr" => "ip_cidr",
                    _ => continue,
                };
                if rule.action == "block" {
                    route_rules.push(json!({ match_key: [val], "action": "reject" }));
                } else {
                    let ob = match rule.action.as_str() {
                        "direct" => "direct",
                        "pinned_exit" => pin_target.as_deref().unwrap_or("auto"),
                        _ => "auto",
                    };
                    route_rules.push(json!({ match_key: [val], "outbound": ob }));
                }
            }

            let mut rule_sets = Vec::new();
            let mut strict_dns_doms: Vec<String> = Vec::new();
            if let Some(ref target_ob) = pin_target {
                let doms = pin_domains(&settings.exit_pin);
                if !doms.is_empty() {
                    if settings.tunnel.strict_exit_dns {
                        strict_dns_doms = doms.clone();
                    }
                    route_rules.push(json!({ "domain_suffix": doms, "outbound": target_ob }));
                }
                if settings
                    .exit_pin
                    .services
                    .iter()
                    .any(|s| s.eq_ignore_ascii_case("google"))
                {
                    rule_sets.push(json!({
                        "type": "remote",
                        "tag": "geosite-google",
                        "url": "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geosite/google.srs",
                        "update_interval": "24h0m0s",
                        "download_detour": "direct"
                    }));
                    route_rules.push(json!({ "rule_set": ["geosite-google"], "outbound": target_ob }));
                }
            }

            let raw_pin_doms_sb = if settings.exit_pin.enabled {
                pin_domains(&settings.exit_pin)
            } else {
                Vec::new()
            };
            let (ab_sb_rules, ab_sb_rsets, ab_sb_dns_rules) =
                adblock::build_singbox_adblock_parts(settings, "auto", &raw_pin_doms_sb);
            route_rules.extend(ab_sb_rules);
            rule_sets.extend(ab_sb_rsets);

            if !is_global {
                route_rules.push(json!({ "ip_is_private": true, "outbound": "direct" }));
                if is_ir {
                    route_rules.push(json!({ "rule_set": ["geosite-ir", "geoip-ir"], "outbound": "direct" }));
                    rule_sets.push(json!({
                        "type": "remote",
                        "tag": "geosite-ir",
                        "url": "https://raw.githubusercontent.com/Chocolate4U/Iran-sing-box-rules/rule-set/geosite-ir.srs",
                        "update_interval": "24h0m0s",
                        "download_detour": "direct"
                    }));
                    rule_sets.push(json!({
                        "type": "remote",
                        "tag": "geoip-ir",
                        "url": "https://raw.githubusercontent.com/Chocolate4U/Iran-sing-box-rules/rule-set/geoip-ir.srs",
                        "update_interval": "24h0m0s",
                        "download_detour": "direct"
                    }));
                } else {
                    route_rules.push(json!({ "ip_cidr": ["223.5.5.5/32"], "outbound": "direct" }));
                    route_rules.push(json!({ "rule_set": ["geosite-cn", "geoip-cn"], "outbound": "direct" }));
                    rule_sets.push(json!({
                        "type": "remote",
                        "tag": "geosite-cn",
                        "url": "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geosite/cn.srs",
                        "update_interval": "24h0m0s",
                        "download_detour": "direct"
                    }));
                    rule_sets.push(json!({
                        "type": "remote",
                        "tag": "geoip-cn",
                        "url": "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geoip/cn.srs",
                        "update_interval": "24h0m0s",
                        "download_detour": "direct"
                    }));
                }
            }

            let local_dns_server = if is_ir {
                json!({ "type": "https", "tag": "dns_local", "server": "1.1.1.1", "server_port": 443, "path": "/dns-query" })
            } else {
                json!({ "type": "https", "tag": "dns_local", "server": "223.5.5.5", "server_port": 443, "path": "/dns-query" })
            };

            let mut dns_servers = vec![
                json!({ "type": "https", "tag": "dns_remote", "detour": "auto", "server": "9.9.9.9", "server_port": 443, "path": "/dns-query" }),
                local_dns_server,
                json!({ "type": "fakeip", "tag": "dns_fakeip", "inet4_range": "198.18.0.0/15", "inet6_range": "fc00::/18" }),
            ];
            let mut dns_rules = Vec::new();
            dns_rules.extend(ab_sb_dns_rules);
            if let Some(ref target_ob) = pin_target {
                if !strict_dns_doms.is_empty() {
                    dns_servers.push(json!({
                        "type": "https",
                        "tag": "dns_pinned_exit",
                        "detour": target_ob,
                        "server": "8.8.8.8",
                        "server_port": 443,
                        "path": "/dns-query"
                    }));
                    dns_rules.push(json!({ "domain_suffix": strict_dns_doms, "server": "dns_pinned_exit" }));
                }
            }
            if settings.routing_mode == "bypass_local" {
                let local_rs = if is_ir { "geosite-ir" } else { "geosite-cn" };
                dns_rules.push(json!({ "rule_set": [local_rs], "server": "dns_local" }));
            }
            dns_rules.push(json!({ "query_type": ["A", "AAAA"], "server": "dns_fakeip" }));
            dns_rules.push(json!({ "query_type": ["HTTPS", "SVCB"], "action": "predefined", "rcode": "NOERROR" }));

            let mut dns_obj = serde_json::Map::new();
            dns_obj.insert("servers".into(), Value::Array(dns_servers));
            dns_obj.insert("rules".into(), Value::Array(dns_rules));
            dns_obj.insert("final".into(), json!("dns_remote"));
            if settings.tunnel.dns_strategy != "as_is" && !settings.tunnel.dns_strategy.is_empty() {
                dns_obj.insert("strategy".into(), json!(settings.tunnel.dns_strategy));
            }

            apply_sni_spoof_singbox(&mut outbounds, &settings.sni_spoof);

            let mixed_listen = if settings.tunnel.allow_lan { "0.0.0.0" } else { "127.0.0.1" };
            let doc = json!({
                "log": { "level": "warn" },
                "dns": Value::Object(dns_obj),
                "inbounds": [
                    {
                        "type": "tun",
                        "tag": "tun-in",
                        "address": ["172.19.0.1/30", "fdfe:dcba:9876::1/126"],
                        "stack": settings.tunnel.tun_stack,
                        "auto_route": true,
                        "strict_route": true,
                        "mtu": 9000
                    },
                    {
                        "type": "mixed",
                        "tag": "mixed-in",
                        "listen": mixed_listen,
                        "listen_port": settings.tunnel.singbox_mixed_port
                    }
                ],
                "outbounds": outbounds,
                "route": {
                    "rules": route_rules,
                    "rule_set": rule_sets,
                    "final": "auto",
                    "default_domain_resolver": "dns_local",
                    "auto_detect_interface": true
                }
            });

            let text = serde_json::to_string_pretty(&doc).unwrap_or_default();
            let count = all_tags.len() + chain_tags.len() + pin_count_extra;
            let mut validation = validate_output("singbox", &text, count);
            validation.warnings.extend(pin_warnings);
            GeneratedOutput {
                text,
                ext: "json".into(),
                summary: format!(
                    "Mixed sing-box/Hiddify ({} MASQUE, {} Lantern, {} Chained){}",
                    masque_tags.len(),
                    lantern_tags.len(),
                    chain_tags.len(),
                    pin_summary_suffix
                ),
                validation,
            }
        }
        "xray_pc" | "xray_mobile" => {
            let dns_array: Vec<String> = settings
                .masque
                .dns
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            let mut outbounds = Vec::new();
            let mut first_masque_ob: Option<Value> = None;
            let mut first_lantern_ob: Option<Value> = None;
            let mut seen_tags: HashSet<String> = ["direct", "block", "pinned-exit", "proxy"]
                .iter()
                .map(|s| (*s).to_string())
                .collect();

            let mut unique_tag = |base: String| -> String {
                if seen_tags.insert(base.clone()) {
                    return base;
                }
                let mut n = 2usize;
                loop {
                    let cand = format!("{base} #{n}");
                    if seen_tags.insert(cand.clone()) {
                        return cand;
                    }
                    n += 1;
                }
            };

            if let Some(key) = masque_key {
                for (i, node) in masque_nodes.iter().enumerate() {
                    let sni = sni_for_index(&settings.masque.sni, i, total_masque);
                    let tag = unique_tag(node.tag(&settings.masque.mode));
                    let ob = build_xray_outbound(key, &settings.masque, node, &tag, &sni, &dns_array);
                    if first_masque_ob.is_none() {
                        first_masque_ob = Some(ob.clone());
                    }
                    outbounds.push(ob);
                }
            }

            let mut skipped_non_xray = 0usize;
            for entry in &lantern_entries {
                if let Some(ob) = &entry.raw_outbound {
                    let tag = unique_tag(clean_name(&entry.name, &entry.tag));
                    if let Some(xob) = singbox_to_xray_outbound(ob, &tag, None) {
                        if first_lantern_ob.is_none() {
                            first_lantern_ob = Some(xob.clone());
                        }
                        outbounds.push(xob);
                    } else {
                        skipped_non_xray += 1;
                    }
                }
            }

            for cn in &customs {
                if let Some(ob) = &cn.parsed_outbound {
                    let tag = unique_tag(clean_name(&cn.name, &cn.host));
                    if let Some(xob) = singbox_to_xray_outbound(ob, &tag, None) {
                        outbounds.push(xob);
                    } else {
                        skipped_non_xray += 1;
                    }
                }
            }

            // Mobile items track optional front-hop outbound so dialerProxy resolves inside single config
            let mut mobile_chains: Vec<(String, Value, Value)> = Vec::new();

            if matches!(settings.chain_mode, ChainMode::MasqueToLantern | ChainMode::Both) {
                if let Some(ref front_ob) = first_masque_ob {
                    let front_tag = front_ob.get("tag").and_then(|t| t.as_str()).unwrap_or("front-masque");
                    for entry in &lantern_entries {
                        if let Some(ob) = &entry.raw_outbound {
                            let tag = unique_tag(format!("MASQUE → {}", clean_name(&entry.name, &entry.tag)));
                            if let Some(xob) = singbox_to_xray_outbound(ob, &tag, Some(front_tag)) {
                                mobile_chains.push((tag.clone(), xob.clone(), front_ob.clone()));
                                outbounds.push(xob);
                            }
                        }
                    }
                }
            }

            if matches!(settings.chain_mode, ChainMode::LanternToMasque | ChainMode::Both) {
                if let Some(ref front_ob) = first_lantern_ob {
                    let front_tag = front_ob.get("tag").and_then(|t| t.as_str()).unwrap_or("front-lantern");
                    if let Some(key) = masque_key {
                        for (i, node) in masque_nodes.iter().enumerate() {
                            let sni = sni_for_index(&settings.masque.sni, i, total_masque);
                            let tag = unique_tag(format!("Lantern → {}", node.tag(&settings.masque.mode)));
                            let mut xob = build_xray_outbound(key, &settings.masque, node, &tag, &sni, &dns_array);
                            attach_xray_dialer(&mut xob, front_tag);
                            mobile_chains.push((tag.clone(), xob.clone(), front_ob.clone()));
                            outbounds.push(xob);
                        }
                    }
                }
            }

            let mut pin_warnings: Vec<String> = Vec::new();
            let mut pin_summary_suffix = String::new();
            let mut pinned_xray_ob: Option<Value> = None;
            let mut pinned_domains_list: Vec<String> = Vec::new();

            if settings.exit_pin.enabled && (settings.include_lantern || settings.psiphon.enabled) {
                let via = if settings.exit_pin.via_masque {
                    first_masque_ob
                        .as_ref()
                        .and_then(|o| o.get("tag").and_then(|t| t.as_str()))
                } else {
                    None
                };
                let ps_primary = psiphon_exit_active(&settings);
                let ps_avail = psiphon_fallback_available(&settings);
                let ps_via = if !is_loopback_host(&settings.psiphon.socks_host) {
                    via
                } else {
                    None
                };

                if ps_primary {
                    let ps_ob = build_psiphon_singbox_outbound(&settings.psiphon);
                    if let Some(xob) = singbox_to_xray_outbound(&ps_ob, "pinned-exit", ps_via) {
                        pinned_xray_ob = Some(xob);
                        pinned_domains_list = pin_domains(&settings.exit_pin)
                            .into_iter()
                            .map(|d| format!("domain:{d}"))
                            .collect();
                        pin_summary_suffix = format!(
                            " · 📌 Exit {} ({}:{})",
                            psiphon_label(&settings.psiphon),
                            settings.psiphon.socks_host.trim(),
                            settings.psiphon.socks_port
                        );
                    }
                } else if settings.include_lantern {
                    if let Some(exit_entry) =
                        resolve_exit_entry(&lantern.entries, &settings.exit_pin, true)
                    {
                        if let Some(ob) = &exit_entry.raw_outbound {
                            if let Some(xob) = singbox_to_xray_outbound(ob, "pinned-exit", via) {
                                pinned_xray_ob = Some(xob);
                                pinned_domains_list = pin_domains(&settings.exit_pin)
                                    .into_iter()
                                    .map(|d| format!("domain:{d}"))
                                    .collect();
                                pin_summary_suffix = format!(
                                    " · 📌 Exit {} {}",
                                    exit_entry.country_code, exit_entry.host
                                );
                            }
                        }
                    }
                }
                if pinned_xray_ob.is_none() && ps_avail {
                    let ps_ob = build_psiphon_singbox_outbound(&settings.psiphon);
                    if let Some(xob) = singbox_to_xray_outbound(&ps_ob, "pinned-exit", ps_via) {
                        pinned_xray_ob = Some(xob);
                        pinned_domains_list = pin_domains(&settings.exit_pin)
                            .into_iter()
                            .map(|d| format!("domain:{d}"))
                            .collect();
                        pin_summary_suffix = format!(
                            " · 📌 Exit {} ({}:{})",
                            psiphon_label(&settings.psiphon),
                            settings.psiphon.socks_host.trim(),
                            settings.psiphon.socks_port
                        );
                    }
                }
                if pinned_xray_ob.is_none() {
                    pin_warnings.push(
                        "Pinned Exit: no Google-friendly Lantern or Psiphon server available; pin skipped".into(),
                    );
                }
            }

            let count = outbounds.len() + usize::from(pinned_xray_ob.is_some());
            let text = if format == "xray_mobile" && (!outbounds.is_empty() || pinned_xray_ob.is_some()) {
                let mut items: Vec<Value> = outbounds
                    .into_iter()
                    .filter(|ob| {
                        let has_dialer = ob
                            .get("streamSettings")
                            .and_then(|s| s.get("sockopt"))
                            .and_then(|so| so.get("dialerProxy"))
                            .is_some();
                        !has_dialer
                    })
                    .map(|mut ob| {
                        let remark = ob.get("tag").and_then(|t| t.as_str()).unwrap_or("Mixed").to_string();
                        if let Some(obj) = ob.as_object_mut() {
                            obj.insert("tag".into(), json!("proxy"));
                        }
                        build_mobile_xray_item(ob, &remark, &settings.masque.region, "v2rayNG | Happ")
                    })
                    .collect();

                // Append chained mobile items with both exit ("proxy") and front-hop outbound
                for (remark, mut exit_ob, front_ob) in mobile_chains {
                    if let Some(obj) = exit_ob.as_object_mut() {
                        obj.insert("tag".into(), json!("proxy"));
                    }
                    let mut item = build_mobile_xray_item(exit_ob, &remark, &settings.masque.region, "v2rayNG | Happ");
                    if let Some(arr) = item.get_mut("outbounds").and_then(|o| o.as_array_mut()) {
                        arr.insert(1, front_ob);
                    }
                    items.push(item);
                }

                let raw_pin_doms_mob = if settings.exit_pin.enabled {
                    pin_domains(&settings.exit_pin)
                } else {
                    Vec::new()
                };
                let (ab_mob_rules, mob_blackhole) =
                    adblock::build_xray_adblock_parts(settings, "proxy", &raw_pin_doms_mob);

                for item in &mut items {
                    if let Some(arr) = item.get_mut("outbounds").and_then(|o| o.as_array_mut()) {
                        for ob in arr.iter_mut() {
                            if ob.get("tag").and_then(|t| t.as_str()) == Some("block") {
                                *ob = mob_blackhole.clone();
                            }
                        }
                    }
                    if !ab_mob_rules.is_empty() {
                        if let Some(rules) = item
                            .get_mut("routing")
                            .and_then(|r| r.get_mut("rules"))
                            .and_then(|r| r.as_array_mut())
                        {
                            for r in ab_mob_rules.iter().rev() {
                                rules.insert(0, r.clone());
                            }
                        }
                    }
                    if !settings.block_quic {
                        if let Some(rules) = item
                            .get_mut("routing")
                            .and_then(|r| r.get_mut("rules"))
                            .and_then(|r| r.as_array_mut())
                        {
                            rules.retain(|rule| {
                                !(rule.get("port").and_then(|v| v.as_str()) == Some("443")
                                    && rule.get("network").and_then(|v| v.as_str()) == Some("udp")
                                    && rule.get("outboundTag").and_then(|v| v.as_str()) == Some("block"))
                            });
                        }
                    }

                    if let Some(ref pob) = pinned_xray_ob {
                        if let Some(arr) = item.get_mut("outbounds").and_then(|o| o.as_array_mut()) {
                            let has_pin = arr.iter().any(|o| o.get("tag").and_then(|t| t.as_str()) == Some("pinned-exit"));
                            if !has_pin {
                                arr.push(pob.clone());
                            }
                            if settings.exit_pin.via_masque {
                                if let Some(ref f_ob) = first_masque_ob {
                                    let f_tag = f_ob.get("tag").and_then(|t| t.as_str()).unwrap_or("");
                                    let has_front = arr.iter().any(|o| o.get("tag").and_then(|t| t.as_str()) == Some(f_tag));
                                    if !has_front && !f_tag.is_empty() {
                                        arr.push(f_ob.clone());
                                    }
                                }
                            }
                        }
                        if !pinned_domains_list.is_empty() {
                            if let Some(rules) = item
                                .get_mut("routing")
                                .and_then(|r| r.get_mut("rules"))
                                .and_then(|r| r.as_array_mut())
                            {
                                if settings.exit_pin.strict {
                                    rules.insert(
                                        0,
                                        json!({ "type": "field", "domain": pinned_domains_list, "outboundTag": "block" }),
                                    );
                                }
                                rules.insert(
                                    0,
                                    json!({ "type": "field", "domain": pinned_domains_list, "outboundTag": "pinned-exit" }),
                                );
                            }
                        }
                    }
                    if !settings.custom_rules.is_empty() {
                        if let Some(rules) = item
                            .get_mut("routing")
                            .and_then(|r| r.get_mut("rules"))
                            .and_then(|r| r.as_array_mut())
                        {
                            for rule in settings.custom_rules.iter().rev() {
                                if !rule.enabled {
                                    continue;
                                }
                                let Some(val) = sanitize_rule_value(&rule.match_type, &rule.value) else {
                                    continue;
                                };
                                let ot = match rule.action.as_str() {
                                    "direct" => "direct",
                                    "block" => "block",
                                    "pinned_exit" if pinned_xray_ob.is_some() => "pinned-exit",
                                    _ => "proxy",
                                };
                                match rule.match_type.as_str() {
                                    "domain_suffix" => rules.insert(0, json!({ "type": "field", "domain": [format!("domain:{val}")], "outboundTag": ot })),
                                    "domain_keyword" => rules.insert(0, json!({ "type": "field", "domain": [format!("keyword:{val}")], "outboundTag": ot })),
                                    "domain" => rules.insert(0, json!({ "type": "field", "domain": [format!("full:{val}")], "outboundTag": ot })),
                                    "ip_cidr" => rules.insert(0, json!({ "type": "field", "ip": [val], "outboundTag": ot })),
                                    _ => {}
                                }
                            }
                        }
                    }
                    if let Some(arr) = item.get_mut("outbounds").and_then(|o| o.as_array_mut()) {
                        apply_sni_spoof_xray(arr, &settings.sni_spoof);
                    }
                }

                serde_json::to_string_pretty(&Value::Array(items)).unwrap_or_default()
            } else {
                let first_pc_tag = outbounds
                    .first()
                    .and_then(|o| o.get("tag").and_then(|t| t.as_str()))
                    .map(|s| s.to_string());
                let has_pin_pc = pinned_xray_ob.is_some();
                if let Some(pob) = pinned_xray_ob {
                    outbounds.push(pob);
                }
                let mut pc_rules: Vec<Value> = Vec::new();
                for rule in &settings.custom_rules {
                    if !rule.enabled {
                        continue;
                    }
                    let Some(val) = sanitize_rule_value(&rule.match_type, &rule.value) else {
                        continue;
                    };
                    let ot = match rule.action.as_str() {
                        "direct" => "direct",
                        "block" => "block",
                        "pinned_exit" if has_pin_pc => "pinned-exit",
                        _ => match first_pc_tag.as_deref() {
                            Some(t) => t,
                            None => continue,
                        },
                    };
                    match rule.match_type.as_str() {
                        "domain_suffix" => pc_rules.push(json!({ "type": "field", "domain": [format!("domain:{val}")], "outboundTag": ot })),
                        "domain_keyword" => pc_rules.push(json!({ "type": "field", "domain": [format!("keyword:{val}")], "outboundTag": ot })),
                        "domain" => pc_rules.push(json!({ "type": "field", "domain": [format!("full:{val}")], "outboundTag": ot })),
                        "ip_cidr" => pc_rules.push(json!({ "type": "field", "ip": [val], "outboundTag": ot })),
                        _ => {}
                    }
                }
                if !pinned_domains_list.is_empty() {
                    pc_rules.push(json!({ "type": "field", "domain": pinned_domains_list, "outboundTag": "pinned-exit" }));
                    if settings.exit_pin.strict {
                        pc_rules.push(json!({ "type": "field", "domain": pinned_domains_list, "outboundTag": "block" }));
                    }
                }
                let raw_pin_doms_pc = if settings.exit_pin.enabled {
                    pin_domains(&settings.exit_pin)
                } else {
                    Vec::new()
                };
                let pc_default_tag = first_pc_tag.as_deref().unwrap_or("direct");
                let (ab_pc_rules, pc_blackhole) =
                    adblock::build_xray_adblock_parts(settings, pc_default_tag, &raw_pin_doms_pc);
                pc_rules.extend(ab_pc_rules);
                if settings.block_quic {
                    pc_rules.push(json!({ "type": "field", "port": "443", "network": "udp", "outboundTag": "block" }));
                }
                if !pc_rules.is_empty() {
                    if !outbounds.iter().any(|o| o.get("tag").and_then(|t| t.as_str()) == Some("direct")) {
                        outbounds.push(json!({ "tag": "direct", "protocol": "freedom" }));
                    }
                    if !outbounds.iter().any(|o| o.get("tag").and_then(|t| t.as_str()) == Some("block")) {
                        outbounds.push(pc_blackhole);
                    }
                }

                let listen_ip = if settings.tunnel.allow_lan { "0.0.0.0" } else { "127.0.0.1" };
                let mut doc_map = serde_json::Map::new();
                doc_map.insert(
                    "_Echelon".into(),
                    json!([
                        "Mixed Xray Config (MASQUE + Lantern VLESS/VMess/SS/Trojan)",
                        if skipped_non_xray > 0 {
                            format!("{skipped_non_xray} Hysteria v1 / unsupported UDP node(s) skipped: Xray v26 natively carries Hysteria2, VLESS XHTTP, REALITY & MASQUE; use Clash/Mihomo or sing-box for Hysteria v1 / TUIC")
                        } else {
                            "All nodes included".into()
                        }
                    ]),
                );
                doc_map.insert("log".into(), json!({ "loglevel": "warning" }));
                doc_map.insert(
                    "inbounds".into(),
                    json!([
                        {
                            "tag": "socks-in",
                            "listen": listen_ip,
                            "port": 10808,
                            "protocol": "socks",
                            "sniffing": { "enabled": true, "destOverride": ["http", "tls", "quic"] },
                            "settings": { "auth": "noauth", "udp": true }
                        },
                        {
                            "tag": "http-in",
                            "listen": listen_ip,
                            "port": 10809,
                            "protocol": "http",
                            "sniffing": { "enabled": true, "destOverride": ["http", "tls", "quic"] }
                        }
                    ]),
                );
                apply_sni_spoof_xray(&mut outbounds, &settings.sni_spoof);
                doc_map.insert("outbounds".into(), Value::Array(outbounds));
                if !pc_rules.is_empty() {
                    doc_map.insert(
                        "routing".into(),
                        json!({ "domainStrategy": "AsIs", "rules": pc_rules }),
                    );
                }
                serde_json::to_string_pretty(&Value::Object(doc_map)).unwrap_or_default()
            };

            let mut validation = validate_output(format, &text, count);
            if skipped_non_xray > 0 {
                validation.warnings.push(format!(
                    "{skipped_non_xray} Hysteria v1 / unsupported UDP node(s) skipped: Xray v26 natively carries Hysteria2, VLESS XHTTP, REALITY & MASQUE; use Clash/Mihomo or sing-box for Hysteria v1 / TUIC"
                ));
            }
            validation.warnings.extend(pin_warnings);
            GeneratedOutput {
                text,
                ext: "json".into(),
                summary: format!("Mixed Xray ({count} outbounds){pin_summary_suffix}"),
                validation,
            }
        }
        _ => {
            let include_masque_links = !matches!(format, "links_std" | "links_std_b64");
            let mut lines = Vec::new();
            let mut seen = HashSet::new();

            // Universal standard links first so v2rayN / v2rayNG / Happ / Shadowrocket import them cleanly
            for entry in &lantern_entries {
                if !entry.link.trim().is_empty() && seen.insert(entry.link.clone()) {
                    lines.push(entry.link.clone());
                }
            }
            for cn in &customs {
                if !cn.link.trim().is_empty() && seen.insert(cn.link.clone()) {
                    lines.push(cn.link.clone());
                }
            }
            if psiphon_has_valid_endpoint(&settings.psiphon) {
                let lbl = psiphon_label(&settings.psiphon);
                let host_raw = settings.psiphon.socks_host.trim();
                let host_fmt = if host_raw.contains(':') && !host_raw.starts_with('[') {
                    format!("[{host_raw}]")
                } else {
                    host_raw.to_string()
                };
                let ps_link = format!(
                    "socks5://{}:{}#{}",
                    host_fmt,
                    settings.psiphon.socks_port,
                    urlencoding::encode(&lbl)
                );
                if seen.insert(ps_link.clone()) {
                    lines.push(ps_link);
                }
            }
            if include_masque_links || lines.is_empty() {
                if let Some(key) = masque_key {
                    for (i, node) in masque_nodes.iter().enumerate() {
                        let sni = sni_for_index(&settings.masque.sni, i, total_masque);
                        let link = build_masque_share_link(key, &settings.masque, node, &sni, false);
                        if seen.insert(link.clone()) {
                            lines.push(link);
                        }
                    }
                }
            }

            let count = lines.len();
            let raw = lines.join("\n");
            let is_b64 = matches!(format, "links_b64" | "links_std_b64");
            let text = if is_b64 {
                general_purpose::STANDARD.encode(raw.as_bytes())
            } else {
                raw
            };
            let val_fmt = if is_b64 { "links_b64" } else { "links" };
            let mut validation = validate_output(val_fmt, &text, count);
            if settings.exit_pin.enabled {
                validation
                    .warnings
                    .push("Pinned Exit needs Clash, sing-box or Xray format".into());
            }
            GeneratedOutput {
                text,
                ext: "txt".into(),
                summary: format!("Mixed Share Links ({count} links)"),
                validation,
            }
        }
    }
}

pub fn collect_mixed_server_items(
    masque_key: Option<&MasqueKey>,
    lantern: &LanternPayload,
    custom_nodes: &[CustomNode],
    settings: &MixedSettings,
) -> Vec<CompiledServerItem> {
    let mut items = Vec::new();
    let mut seen_links = HashSet::new();

    if settings.include_masque {
        if let Some(key) = masque_key {
            for item in collect_masque_server_items(key, &settings.masque) {
                if seen_links.insert(item.link.clone()) {
                    items.push(item);
                }
            }
        }
    }

    if settings.include_lantern {
        for entry in filter_lantern_entries(lantern, &settings.selected_lantern_tags) {
            if !entry.link.trim().is_empty() && seen_links.insert(entry.link.clone()) {
                let cleaned_name = crate::lantern::strip_at_handle(&entry.name);
                items.push(CompiledServerItem {
                    id: format!("lantern-{}", entry.tag),
                    name: if cleaned_name.trim().is_empty() {
                        entry.tag.clone()
                    } else {
                        cleaned_name
                    },
                    protocol: entry.protocol.clone(),
                    source: "lantern".into(),
                    host: entry.host.clone(),
                    port: entry.port.clone(),
                    link: entry.link.clone(),
                });
            }
        }
    }

    if settings.include_custom {
        for cn in custom_nodes.iter().filter(|c| c.enabled) {
            if !cn.link.trim().is_empty() && seen_links.insert(cn.link.clone()) {
                items.push(CompiledServerItem {
                    id: cn.id.clone(),
                    name: cn.name.clone(),
                    protocol: cn.protocol.clone(),
                    source: if cn.id.starts_with("builder") {
                        "builder".into()
                    } else {
                        "custom".into()
                    },
                    host: cn.host.clone(),
                    port: cn.port.to_string(),
                    link: cn.link.clone(),
                });
            }
        }
    }

    if psiphon_has_valid_endpoint(&settings.psiphon) {
        let lbl = psiphon_label(&settings.psiphon);
        let host_raw = settings.psiphon.socks_host.trim();
        let host_fmt = if host_raw.contains(':') && !host_raw.starts_with('[') {
            format!("[{host_raw}]")
        } else {
            host_raw.to_string()
        };
        let ps_link = format!(
            "socks5://{}:{}#{}",
            host_fmt,
            settings.psiphon.socks_port,
            urlencoding::encode(&lbl)
        );
        if seen_links.insert(ps_link.clone()) {
            items.push(CompiledServerItem {
                id: "psiphon-exit".into(),
                name: lbl,
                protocol: "socks5".into(),
                source: "psiphon".into(),
                host: host_raw.to_string(),
                port: settings.psiphon.socks_port.to_string(),
                link: ps_link,
            });
        }
    }

    items
}

pub fn identity_compile_fingerprint(
    identity: &UserIdentity,
    key: Option<&MasqueKey>,
    lantern: &LanternPayload,
    all_custom: &[CustomNode],
) -> String {
    let settings_json = serde_json::to_string(&identity.mixed_settings).unwrap_or_default();
    let key_id = key.map(|k| k.id.as_str()).unwrap_or("");
    let custom_sig: Vec<String> = all_custom
        .iter()
        .filter(|c| {
            c.enabled
                && (identity.selected_custom_ids.is_empty()
                    || identity.selected_custom_ids.iter().any(|id| id == &c.id))
        })
        .map(|c| format!("{}:{}", c.id, c.link))
        .collect();
    let payload = format!(
        "{}|{}|{}|{}|{}",
        settings_json,
        key_id,
        lantern.fetched_at,
        lantern.entries.len(),
        custom_sig.join(",")
    );
    crate::security::sha256_hex(payload.as_bytes())
}

pub fn compile_identity_bundle(
    identity: &mut UserIdentity,
    key: Option<&MasqueKey>,
    lantern: &LanternPayload,
    all_custom: &[CustomNode],
) -> Vec<CompiledServerItem> {
    let usable_key = key.filter(|k| !crate::win_native::is_dpapi_ciphertext(&k.private_key));
    let filtered_custom: Vec<CustomNode> = if identity.selected_custom_ids.is_empty() {
        all_custom.to_vec()
    } else {
        all_custom
            .iter()
            .filter(|c| identity.selected_custom_ids.iter().any(|id| id == &c.id))
            .cloned()
            .collect()
    };

    let mut ms = identity.mixed_settings.clone();
    for fmt in ["clash", "singbox", "singbox_std", "xray_pc", "links", "links_std"] {
        ms.output_format = fmt.into();
        let out = generate_mixed_config(usable_key, lantern, &filtered_custom, &ms);
        match fmt {
            "clash" if !out.text.trim().is_empty() => identity.compiled_clash = out.text,
            "singbox" if !out.text.trim().is_empty() => identity.compiled_singbox = out.text,
            "singbox_std" => identity.compiled_singbox_std = out.text,
            "xray_pc" if !out.text.trim().is_empty() => identity.compiled_xray = out.text,
            "links" if !out.text.trim().is_empty() => identity.compiled_links = out.text,
            "links_std" => identity.compiled_links_std = out.text,
            _ => {}
        }
    }

    let servers =
        collect_mixed_server_items(usable_key, lantern, &filtered_custom, &identity.mixed_settings);
    if !servers.is_empty() {
        identity.compiled_servers = servers.clone();
    }
    identity.compiled_fingerprint = identity_compile_fingerprint(identity, usable_key, lantern, all_custom);
    let now = chrono::Utc::now().to_rfc3339();
    identity.last_compiled_at = Some(now.clone());
    identity.updated_at = now;
    identity.compiled_servers.clone()
}

pub fn apply_sni_spoof_clash(yaml: String, spoof: &SniSpoofSettings) -> String {
    if !spoof.enabled {
        return yaml;
    }
    let clean_sni = spoof.spoof_sni.trim();
    let fp = spoof.utls_fingerprint.trim();

    let mut out_lines: Vec<String> = Vec::with_capacity((yaml.len() / 24).max(32));
    let mut in_proxies = false;
    let mut current_block: Vec<String> = Vec::new();

    let flush_block = |block: &mut Vec<String>, out: &mut Vec<String>| {
        if block.is_empty() {
            return;
        }
        let is_masque = block.iter().any(|l| l.trim() == "type: masque");
        let is_tcp_tls = block.iter().any(|l| {
            let t = l.trim();
            t.starts_with("type: vless")
                || t.starts_with("type: vmess")
                || t.starts_with("type: trojan")
                || t.starts_with("type: anytls")
        });
        let is_quic_tls = block.iter().any(|l| {
            let t = l.trim();
            t.starts_with("type: hysteria") || t.starts_with("type: tuic")
        });
        let applies = if is_masque {
            spoof.apply_to_masque
        } else {
            spoof.apply_to_proxies
        };
        if !applies {
            out.append(block);
            return;
        }
        let has_tls_or_quic = is_masque
            || is_quic_tls
            || block.iter().any(|l| {
                let t = l.trim();
                t == "tls: true" || t.starts_with("type: vless") || t.starts_with("type: trojan")
            });

        let mut saw_fp = false;
        let mut saw_skip = false;
        let mut saw_tls_frag = false;
        let mut saw_rec_frag = false;

        for line in block.iter_mut() {
            let trimmed = line.trim();
            if spoof.replace_sni && !clean_sni.is_empty() {
                if trimmed.starts_with("sni:") {
                    *line = format!("    sni: {}", yaml_quote(clean_sni));
                    continue;
                } else if trimmed.starts_with("servername:") {
                    *line = format!("    servername: {}", yaml_quote(clean_sni));
                    continue;
                }
            }
            if is_tcp_tls && !fp.is_empty() && fp != "none" && trimmed.starts_with("client-fingerprint:") {
                *line = format!("    client-fingerprint: {}", yaml_quote(fp));
                saw_fp = true;
            } else if has_tls_or_quic && spoof.allow_insecure && trimmed.starts_with("skip-cert-verify:") {
                *line = "    skip-cert-verify: true".to_string();
                saw_skip = true;
            } else if is_tcp_tls && spoof.tls_fragment && trimmed.starts_with("tls-fragment:") {
                *line = "    tls-fragment: true".to_string();
                saw_tls_frag = true;
            } else if is_tcp_tls && spoof.record_fragment && trimmed.starts_with("record-fragment:") {
                *line = "    record-fragment: true".to_string();
                saw_rec_frag = true;
            }
        }

        if is_tcp_tls {
            if !fp.is_empty() && fp != "none" && !saw_fp {
                block.push(format!("    client-fingerprint: {}", yaml_quote(fp)));
            }
            if spoof.tls_fragment && !saw_tls_frag {
                block.push("    tls-fragment: true".to_string());
            }
            if spoof.record_fragment && !saw_rec_frag {
                block.push("    record-fragment: true".to_string());
            }
        }
        if has_tls_or_quic && spoof.allow_insecure && !saw_skip {
            block.push("    skip-cert-verify: true".to_string());
        }
        if has_tls_or_quic && spoof.ech_enabled && !block.iter().any(|l| l.trim().starts_with("ech-opts:")) {
            block.push("    ech-opts:".to_string());
            block.push("      enable: true".to_string());
            let ec = spoof.ech_config.trim();
            if !ec.is_empty() {
                block.push(format!("      config: {}", yaml_quote(ec)));
            }
        }
        out.append(block);
    };

    for raw_line in yaml.lines() {
        let trimmed = raw_line.trim_end();
        if trimmed == "proxies:" {
            in_proxies = true;
            out_lines.push(raw_line.to_string());
            continue;
        }
        if in_proxies && !raw_line.starts_with(' ') && !raw_line.trim().is_empty() && !raw_line.trim_start().starts_with('#') {
            flush_block(&mut current_block, &mut out_lines);
            in_proxies = false;
            out_lines.push(raw_line.to_string());
            continue;
        }
        if in_proxies {
            if raw_line.starts_with("  - ") {
                flush_block(&mut current_block, &mut out_lines);
                current_block.push(raw_line.to_string());
            } else if !current_block.is_empty() {
                if raw_line.trim().is_empty() {
                    flush_block(&mut current_block, &mut out_lines);
                    out_lines.push(raw_line.to_string());
                } else {
                    current_block.push(raw_line.to_string());
                }
            } else {
                out_lines.push(raw_line.to_string());
            }
        } else {
            out_lines.push(raw_line.to_string());
        }
    }
    flush_block(&mut current_block, &mut out_lines);
    out_lines.join("\n")
}

pub fn apply_sni_spoof_singbox(outbounds: &mut Vec<Value>, spoof: &SniSpoofSettings) {
    if !spoof.enabled {
        return;
    }
    let clean_sni = spoof.spoof_sni.trim();
    let fp = spoof.utls_fingerprint.trim();

    for ob in outbounds.iter_mut() {
        let Some(obj) = ob.as_object_mut() else {
            continue;
        };
        let ob_type = obj.get("type").and_then(|v| v.as_str()).unwrap_or("").to_string();
        if matches!(ob_type.as_str(), "direct" | "block" | "dns" | "selector" | "urltest") {
            continue;
        }
        let is_masque = ob_type == "masque";
        if (is_masque && !spoof.apply_to_masque) || (!is_masque && !spoof.apply_to_proxies) {
            continue;
        }
        if is_masque {
            if spoof.replace_sni && !clean_sni.is_empty() {
                obj.insert("server_name".into(), json!(clean_sni));
            }
            continue;
        }
        if let Some(tls) = obj.get_mut("tls").and_then(|v| v.as_object_mut()) {
            if spoof.replace_sni && !clean_sni.is_empty() {
                tls.insert("server_name".into(), json!(clean_sni));
            }
            if !fp.is_empty() && fp != "none" {
                tls.insert("utls".into(), json!({ "enabled": true, "fingerprint": fp }));
            }
            if spoof.tls_fragment {
                tls.insert("fragment".into(), json!(true));
                tls.insert("fragment_fallback_delay".into(), json!("50ms"));
            }
            if spoof.record_fragment {
                tls.insert("record_fragment".into(), json!(true));
            }
            if spoof.allow_insecure {
                tls.insert("insecure".into(), json!(true));
            }
            if spoof.ech_enabled {
                let mut ech = serde_json::Map::new();
                ech.insert("enabled".into(), json!(true));
                let ec = spoof.ech_config.trim();
                if !ec.is_empty() {
                    ech.insert("config".into(), json!([ec]));
                }
                tls.insert("ech".into(), Value::Object(ech));
            }
        }
    }
}

pub fn apply_sni_spoof_xray(outbounds: &mut Vec<Value>, spoof: &SniSpoofSettings) {
    if !spoof.enabled {
        return;
    }
    let clean_sni = spoof.spoof_sni.trim();
    let fp = spoof.utls_fingerprint.trim();
    let frag_len = if spoof.fragment_length.trim().is_empty() {
        "20-80"
    } else {
        spoof.fragment_length.trim()
    };
    let frag_int = if spoof.fragment_interval.trim().is_empty() {
        "10-20"
    } else {
        spoof.fragment_interval.trim()
    };

    let mut used_fragment = false;
    for ob in outbounds.iter_mut() {
        let Some(obj) = ob.as_object_mut() else {
            continue;
        };
        let proto = obj.get("protocol").and_then(|v| v.as_str()).unwrap_or("").to_string();
        if matches!(proto.as_str(), "freedom" | "blackhole" | "dns" | "") {
            continue;
        }
        let is_masque = proto == "masque";
        if (is_masque && !spoof.apply_to_masque) || (!is_masque && !spoof.apply_to_proxies) {
            continue;
        }

        if let Some(stream) = obj.get_mut("streamSettings").and_then(|v| v.as_object_mut()) {
            if let Some(tls) = stream.get_mut("tlsSettings").and_then(|v| v.as_object_mut()) {
                if spoof.replace_sni && !clean_sni.is_empty() {
                    tls.insert("serverName".into(), json!(clean_sni));
                }
                if !fp.is_empty() && fp != "none" {
                    tls.insert("fingerprint".into(), json!(fp));
                }
                if spoof.allow_insecure {
                    tls.insert("allowInsecure".into(), json!(true));
                }
                if spoof.ech_enabled {
                    let ech_val = if spoof.ech_config.trim().is_empty() {
                        "cloudflare-ech.com+https://1.1.1.1/dns-query"
                    } else {
                        spoof.ech_config.trim()
                    };
                    tls.insert("echConfigList".into(), json!(ech_val));
                }
            }
            if spoof.tls_fragment && !is_masque {
                let net = stream.get("network").and_then(|v| v.as_str()).unwrap_or("tcp");
                if matches!(net, "tcp" | "raw" | "ws" | "websocket" | "grpc" | "httpupgrade" | "xhttp" | "h2") {
                    if spoof.xray_finalmask {
                        let fm = stream
                            .entry("finalmask".to_string())
                            .or_insert_with(|| json!({}));
                        if let Some(fm_obj) = fm.as_object_mut() {
                            fm_obj.insert(
                                "tcp".into(),
                                json!([{
                                    "type": "fragment",
                                    "settings": {
                                        "packets": "tlshello",
                                        "lengths": [frag_len],
                                        "delays": [frag_int]
                                    }
                                }]),
                            );
                            if spoof.padding_noise {
                                fm_obj.insert(
                                    "udp".into(),
                                    json!([{
                                        "type": "noise",
                                        "settings": { "reset": "10-30", "type": "exp", "packet": "<b 0d0a0d0a><t><r 24>" }
                                    }]),
                                );
                            }
                        }
                    } else {
                        let sockopt = stream
                            .entry("sockopt".to_string())
                            .or_insert_with(|| json!({}));
                        if let Some(so) = sockopt.as_object_mut() {
                            if !so.contains_key("dialerProxy") {
                                so.insert("dialerProxy".into(), json!("sni-fragment"));
                                used_fragment = true;
                            }
                        }
                    }
                }
            }
        }
    }

    if used_fragment && !outbounds.iter().any(|o| o.get("tag").and_then(|v| v.as_str()) == Some("sni-fragment")) {
        let mut settings = serde_json::Map::new();
        settings.insert(
            "fragment".into(),
            json!({
                "packets": "tlshello",
                "length": frag_len,
                "interval": frag_int,
            }),
        );
        if spoof.padding_noise {
            settings.insert(
                "noises".into(),
                json!([{ "type": "rand", "packet": "10-20", "delay": "10-16" }]),
            );
        }
        outbounds.push(json!({
            "tag": "sni-fragment",
            "protocol": "freedom",
            "settings": Value::Object(settings),
        }));
    }
}
