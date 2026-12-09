use super::data::*;
use super::templates::{build_clash_proxy_groups, to_iran_clash, CLASH_TEMPLATE};
use crate::models::{CompiledServerItem, GeneratedOutput, MasqueKey, MasqueSettings};
use crate::validator::validate_output;
use chrono::Local;
use serde_json::{json, Value};

fn notes() -> Vec<String> {
    vec![
        "Please keep the Xray core and your v2ray client up to date; some clients may be incompatible".into(),
        "Use MASQUE with official endpoints or official clients only; third-party resources may cause privacy leaks or losses".into(),
        "This config is completely free! Beware of scams, and share it with your friends!".into(),
        "For technical research only. Delete the config after 24 hours; any other use is prohibited!".into(),
        format!("Website - {SITE_URL}"),
        format!("Telegram - {TG_URL}"),
    ]
}

fn strip_cidr(ip: &str) -> String {
    ip.split('/').next().unwrap_or(ip).trim().to_string()
}

fn ensure_cidr(ip: &str, suffix: &str) -> String {
    let trimmed = ip.trim();
    if trimmed.contains('/') {
        trimmed.to_string()
    } else {
        format!("{trimmed}{suffix}")
    }
}

fn enc_param(v: &str) -> String {
    urlencoding::encode(v).replace("%2C", ",")
}

pub fn is_plain_dns(s: &str) -> bool {
    !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_hexdigit() || c == '.' || c == ':' || c == ',' || c == ' ')
}

pub fn build_xray_outbound(
    key: &MasqueKey,
    settings: &MasqueSettings,
    node: &MasqueNode,
    tag: &str,
    sni: &str,
    dns_array: &[String],
) -> Value {
    let mut address = vec![ensure_cidr(&key.ipv4, "/32")];
    if settings.with_v6 && !key.ipv6.trim().is_empty() {
        address.push(ensure_cidr(&key.ipv6, "/128"));
    }

    let mut tls_settings = serde_json::Map::new();
    tls_settings.insert("serverName".into(), json!(sni));
    tls_settings.insert("alpn".into(), json!([settings.mode]));
    let fp = settings.fingerprint.trim();
    if !fp.is_empty() && !fp.eq_ignore_ascii_case("none") {
        tls_settings.insert("fingerprint".into(), json!(fp));
    }

    let mut stream = json!({
        "method": "masque",
        "masqueSettings": {
            "warp": {
                "privateKey": key.private_key.trim(),
                "publicKey": pem_body(&key.endpoint_pub_key),
                "address": address
            }
        },
        "security": "tls",
        "tlsSettings": Value::Object(tls_settings)
    });

    if settings.fragment {
        let finalmask = if settings.mode == "h2" {
            json!({
                "tcp": [{
                    "type": "fragment",
                    "settings": { "packets": "tlshello", "lengths": ["100-200"], "delays": ["10-20"] }
                }]
            })
        } else {
            json!({
                "udp": [{
                    "type": "noise",
                    "settings": { "reset": "10-30", "type": "exp", "packet": "<b 0d0a0d0a><t><r 24>" }
                }]
            })
        };
        if let Some(obj) = stream.as_object_mut() {
            obj.insert("finalmask".into(), finalmask);
        }
    }

    json!({
        "protocol": "masque",
        "settings": {
            "address": node.server,
            "port": node.port.parse::<u16>().unwrap_or(443),
            "remoteDNS": dns_array
        },
        "streamSettings": stream,
        "tag": tag
    })
}

pub fn build_mobile_xray_item(outbound: Value, remark: &str, region: &str, client_label: &str) -> Value {
    let is_ir = region == "ir";
    let mut hosts = serde_json::Map::new();
    hosts.insert("one.one.one.one".into(), json!(["1.1.1.1", "1.0.0.1", "2606:4700:4700::1111", "2606:4700:4700::1001"]));
    hosts.insert("1dot1dot1dot1.cloudflare-dns.com".into(), json!(["1.1.1.1", "1.0.0.1", "2606:4700:4700::1111", "2606:4700:4700::1001"]));
    hosts.insert("dns.google".into(), json!(["8.8.8.8", "8.8.4.4", "2001:4860:4860::8888", "2001:4860:4860::8844"]));
    hosts.insert("cloudflare-dns.com".into(), json!(["104.16.249.249", "104.16.248.249", "2606:4700::6810:f8f9", "2606:4700::6810:f9f9"]));
    hosts.insert("dns.cloudflare.com".into(), json!(["162.159.61.8", "172.64.41.8", "2a06:98c1:52::8", "2803:f800:53::8"]));
    hosts.insert("engage.cloudflareclient.com".into(), json!(["162.159.192.1", "2606:4700:d0::a29f:c001"]));
    if !is_ir {
        hosts.insert("dns.alidns.com".into(), json!(["223.5.5.5", "223.6.6.6", "2400:3200::1", "2400:3200:baba::1"]));
        hosts.insert("dot.pub".into(), json!(["1.12.12.12", "120.53.53.53"]));
        hosts.insert("doh.pub".into(), json!(["1.12.12.12", "120.53.53.53"]));
    }

    let dns_servers = if is_ir {
        json!([
            { "address": "localhost", "domains": ["geosite:category-ir", "domain:ir"], "skipFallback": true, "tag": "direct-dns" },
            "https://cloudflare-dns.com/dns-query",
            "https://dns.google/dns-query",
            "8.8.8.8"
        ])
    } else {
        json!([
            { "address": "223.5.5.5", "domains": ["full:cloudflare-dns.com", "full:dns.google"], "skipFallback": true },
            { "address": "223.5.5.5", "domains": ["domain:alidns.com", "domain:doh.pub", "domain:dot.pub"], "skipFallback": true, "tag": "direct-dns-1" },
            { "address": "223.5.5.5", "domains": ["geosite:private", "geosite:cn"], "skipFallback": true, "tag": "direct-dns-2" },
            "https://cloudflare-dns.com/dns-query",
            "https://dns.google/dns-query",
            "8.8.8.8"
        ])
    };

    let rules = if is_ir {
        json!([
            { "type": "field", "outboundTag": "proxy", "domain": ["domain:googleapis.cn", "domain:gstatic.com"] },
            { "type": "field", "port": "443", "network": "udp", "outboundTag": "block" },
            { "type": "field", "outboundTag": "direct", "ip": ["geoip:private"] },
            { "type": "field", "outboundTag": "direct", "domain": ["geosite:private"] },
            { "type": "field", "outboundTag": "direct", "domain": ["domain:ir", "geosite:category-ir"] },
            { "type": "field", "outboundTag": "direct", "ip": ["geoip:ir"] },
            { "type": "field", "inboundTag": ["direct-dns"], "outboundTag": "direct" },
            { "type": "field", "inboundTag": ["dns-module"], "outboundTag": "proxy" }
        ])
    } else {
        json!([
            { "type": "field", "outboundTag": "proxy", "domain": ["domain:googleapis.cn", "domain:gstatic.com"] },
            { "type": "field", "port": "443", "network": "udp", "outboundTag": "block" },
            { "type": "field", "outboundTag": "direct", "ip": ["geoip:private"] },
            { "type": "field", "outboundTag": "direct", "domain": ["geosite:private"] },
            { "type": "field", "outboundTag": "direct", "ip": ["geoip:cn"] },
            { "type": "field", "outboundTag": "direct", "domain": ["geosite:cn"] },
            { "type": "field", "inboundTag": ["direct-dns-1", "direct-dns-2"], "outboundTag": "direct" },
            { "type": "field", "inboundTag": ["dns-module"], "outboundTag": "proxy" }
        ])
    };

    let note_key = format!("_{client_label}");
    let mut obj = serde_json::Map::new();
    obj.insert(note_key, json!(notes()));
    obj.insert("log".into(), json!({ "loglevel": "warning" }));
    obj.insert("dns".into(), json!({ "hosts": Value::Object(hosts), "servers": dns_servers, "tag": "dns-module" }));
    obj.insert("inbounds".into(), json!([{
        "tag": "socks",
        "port": 10808,
        "listen": "0.0.0.0",
        "protocol": "mixed",
        "sniffing": { "enabled": false, "destOverride": ["http", "tls"], "routeOnly": false },
        "settings": { "auth": "noauth", "udp": true, "allowTransparent": false }
    }]));
    obj.insert("outbounds".into(), json!([
        outbound,
        { "tag": "direct", "protocol": "freedom" },
        { "tag": "block", "protocol": "blackhole" }
    ]));
    obj.insert("routing".into(), json!({ "domainStrategy": "AsIs", "rules": rules }));
    obj.insert("metrics".into(), json!({ "listen": "127.0.0.1:10812" }));
    obj.insert("policy".into(), json!({ "system": { "statsOutboundUplink": true, "statsOutboundDownlink": true } }));
    obj.insert("stats".into(), json!({}));
    obj.insert("remarks".into(), json!(remark));
    Value::Object(obj)
}

pub fn build_clash_masque_proxy_yaml(
    key: &MasqueKey,
    settings: &MasqueSettings,
    node: &MasqueNode,
    name: &str,
    sni: &str,
    dialer_proxy: Option<&str>,
) -> String {
    let is_l4 = settings.l4;
    let final_udp = !is_l4;
    let zero = settings.endpoint == "zerotrust";
    let mut dns_list: Vec<String> = settings
        .dns
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if is_l4 && dns_list.iter().all(|d| is_plain_dns(d)) {
        dns_list = vec![
            "https://1.1.1.1/dns-query".into(),
            "https://8.8.8.8/dns-query".into(),
        ];
    }
    let sni_final = if is_l4 {
        if zero {
            "zt-masque-proxy.cloudflareclient.com".to_string()
        } else {
            "consumer-masque-proxy.cloudflareclient.com".to_string()
        }
    } else {
        sni.to_string()
    };

    let net_line = if settings.mode == "h2" && !is_l4 {
        "\n    network: h2"
    } else if is_l4 {
        "\n    network: h3-l4proxy"
    } else {
        ""
    };

    let dialer_line = match dialer_proxy {
        Some(dp) if !dp.is_empty() => format!("\n    dialer-proxy: {}", crate::mixed::yaml_quote(dp)),
        _ => String::new(),
    };

    let mtu: u16 = settings.mtu.trim().parse::<u16>().unwrap_or(1280).clamp(1200, 1500);
    let safe_name = crate::mixed::yaml_quote(name);
    let q_server = crate::mixed::yaml_quote(&node.server);
    let q_priv = crate::mixed::yaml_quote(key.private_key.trim());
    let q_pub = crate::mixed::yaml_quote(&pem_body(&key.endpoint_pub_key));
    let q_ip = crate::mixed::yaml_quote(&strip_cidr(&key.ipv4));
    let q_sni = crate::mixed::yaml_quote(&sni_final);
    let q_dns = dns_list
        .iter()
        .map(|d| crate::mixed::yaml_quote(d))
        .collect::<Vec<_>>()
        .join(", ");
    let ipv6_line = if settings.with_v6 && !key.ipv6.trim().is_empty() {
        format!("\n    ipv6: {}", crate::mixed::yaml_quote(&strip_cidr(&key.ipv6)))
    } else {
        String::new()
    };

    let fp = settings.fingerprint.trim();
    let fp_line = if settings.mode == "h2" && !is_l4 && !fp.is_empty() && !fp.eq_ignore_ascii_case("none") {
        format!("\n    client-fingerprint: {}", crate::mixed::yaml_quote(fp))
    } else {
        String::new()
    };

    format!(
        "  - name: {safe_name}\n    type: masque\n    server: {q_server}\n    port: {port}\n    private-key: {q_priv}\n    public-key: {q_pub}\n    ip: {q_ip}{ipv6_line}\n    uri: https://cloudflareaccess.com\n    mtu: {mtu}\n    udp: {final_udp}\n    remote-dns-resolve: true\n    congestion-controller: bbr\n    dns: [ {q_dns} ]\n    sni: {q_sni}{net_line}{fp_line}{dialer_line}",
        port = node.port,
    )
}

pub fn build_hiddify_masque_outbound(
    key: &MasqueKey,
    settings: &MasqueSettings,
    node: &MasqueNode,
    tag: &str,
    sni: &str,
    detour: Option<&str>,
) -> Value {
    let hv = if settings.hd_mode.is_empty() {
        "auto"
    } else {
        settings.hd_mode.as_str()
    };
    let v6 = node.server.contains(':');
    let hp = format!("{}:{}", node.host_bracketed(), node.port);
    let mut device = serde_json::Map::new();
    device.insert("private_key".into(), json!(pem_body(&key.private_key)));
    device.insert("endpoint_public_key".into(), json!(pem_body(&key.endpoint_pub_key)));
    device.insert("ipv4".into(), json!(key.ipv4.trim()));
    device.insert("ipv6".into(), json!(if settings.with_v6 { key.ipv6.trim() } else { "" }));
    device.insert("endpoint_v4".into(), json!(if v6 { "" } else { hp.as_str() }));
    device.insert("endpoint_v6".into(), json!(if v6 { hp.as_str() } else { "" }));
    device.insert("endpoint_h2_v4".into(), json!(if v6 { "" } else { hp.as_str() }));
    device.insert("endpoint_h2_v6".into(), json!(if v6 { hp.as_str() } else { "" }));
    if let Some(id) = &key.license {
        device.insert("license".into(), json!(id));
    }
    if !key.id.is_empty() {
        device.insert("id".into(), json!(key.id));
    }

    let mut ob = serde_json::Map::new();
    ob.insert("type".into(), json!("masque"));
    ob.insert("tag".into(), json!(tag));
    ob.insert("vhttp".into(), json!(hv));
    ob.insert(
        "server_name".into(),
        json!(if sni.is_empty() { "consumer-masque.cloudflareclient.com" } else { sni }),
    );
    ob.insert("use_ipv6".into(), json!(v6));
    ob.insert("device".into(), Value::Object(device));
    if let Some(d) = detour {
        ob.insert("detour".into(), json!(d));
    }
    Value::Object(ob)
}

pub fn build_masque_share_link(
    key: &MasqueKey,
    settings: &MasqueSettings,
    node: &MasqueNode,
    sni: &str,
    for_rocket: bool,
) -> String {
    if for_rocket {
        let name = if settings.node_name.trim().is_empty() {
            "WARP-MASQUE"
        } else {
            settings.node_name.trim()
        };
        let params = [
            ("publicKey", pem_body(&key.endpoint_pub_key)),
            ("privateKey", key.private_key.trim().to_string()),
            ("ip", key.ipv4.trim().to_string()),
            ("dns", settings.dns.clone()),
            ("sni", sni.to_string()),
            ("h2", "1".to_string()),
            ("flag", "CDN".to_string()),
        ];
        let q = params
            .iter()
            .map(|(a, b)| format!("{a}={}", enc_param(b)))
            .collect::<Vec<_>>()
            .join("&");
        format!("masque://{}:{}?{q}#{}", node.host_bracketed(), node.port, enc_param(name))
    } else {
        let mut address = vec![ensure_cidr(&key.ipv4, "/32")];
        if settings.with_v6 && !key.ipv6.trim().is_empty() {
            address.push(ensure_cidr(&key.ipv6, "/128"));
        }
        let first_dns = settings
            .dns
            .split(',')
            .map(|s| s.trim())
            .find(|s| !s.is_empty())
            .unwrap_or("1.1.1.1");
        let mtu = if settings.mtu.trim().is_empty() { "1280" } else { settings.mtu.trim() };
        let keep = if settings.keep_alive.trim().is_empty() { "5" } else { settings.keep_alive.trim() };
        let raw = pem_body(&key.private_key);
        let mut q = vec![
            ("transport", settings.mode.clone()),
            ("address", address.join(",")),
            ("mtu", mtu.to_string()),
            ("remoteDNS", first_dns.to_string()),
            ("sni", sni.to_string()),
            ("insecure", "1".to_string()),
            ("keepalive", keep.to_string()),
        ];
        if !settings.noise.trim().is_empty() {
            q.push(("wnoise", settings.noise.trim().to_string()));
            q.push(("wnoisecount", "15".into()));
            q.push(("wnoisedelay", "1-2".into()));
            q.push(("wpayloadsize", "5-10".into()));
        }
        let qs = q
            .iter()
            .map(|(a, b)| format!("{a}={}", urlencoding::encode(b)))
            .collect::<Vec<_>>()
            .join("&");
        format!(
            "masque://{}@{}:{}?{qs}#{}",
            urlencoding::encode(&raw),
            node.host_bracketed(),
            node.port,
            urlencoding::encode(&node.tag(&settings.mode))
        )
    }
}

pub fn build_aether_share_link(
    settings: &MasqueSettings,
    node: Option<&MasqueNode>,
    sni: &str,
) -> String {
    let eff_sni = if sni.trim().is_empty() {
        "chatgpt.com"
    } else {
        sni.trim()
    };
    let transport = if settings.mode.eq_ignore_ascii_case("h3") {
        "h3"
    } else {
        "h2"
    };
    let fp = if settings.fingerprint.trim().is_empty() || settings.fingerprint.eq_ignore_ascii_case("none") {
        "firefox"
    } else {
        settings.fingerprint.trim()
    };
    let ip_mode = if settings.with_v6 { "both" } else { "v4" };
    let base_name = if settings.node_name.trim().is_empty() {
        "AetherGlass-MASQUE"
    } else {
        settings.node_name.trim()
    };
    let (host_port, remark) = match node {
        Some(n) => (
            format!("{}:{}", n.host_bracketed(), n.port),
            format!("{base_name} · {eff_sni} ({transport})"),
        ),
        None => (
            String::new(),
            format!("{base_name} Auto · {eff_sni} ({transport})"),
        ),
    };
    let params = [
        ("protocol", "masque"),
        ("scan", "balanced"),
        ("ip", ip_mode),
        ("transport", transport),
        ("fingerprint", fp),
        ("sni", eff_sni),
        ("masque_sni", eff_sni),
    ];
    let q = params
        .iter()
        .map(|(k, v)| format!("{k}={}", enc_param(v)))
        .collect::<Vec<_>>()
        .join("&");
    format!("aether://{host_port}?{q}#{}", enc_param(&remark))
}

pub fn collect_masque_server_items(key: &MasqueKey, settings: &MasqueSettings) -> Vec<CompiledServerItem> {
    let nodes = resolve_nodes(settings);
    let total = nodes.len();
    nodes
        .iter()
        .enumerate()
        .map(|(i, node)| {
            let sni = sni_for_index(&settings.sni, i, total);
            let link = build_masque_share_link(key, settings, node, &sni, false);
            CompiledServerItem {
                id: format!("masque-{}", i + 1),
                name: node.tag(&settings.mode),
                protocol: format!("masque-{}", settings.mode),
                source: "masque".into(),
                host: node.server.clone(),
                port: node.port.clone(),
                link,
            }
        })
        .collect()
}

fn unique_masque_name(seen: &mut std::collections::HashSet<String>, base: &str) -> String {
    if seen.insert(base.to_string()) {
        return base.to_string();
    }
    let mut idx = 2usize;
    loop {
        let cand = format!("{base} #{idx}");
        if seen.insert(cand.clone()) {
            return cand;
        }
        idx += 1;
    }
}

pub fn generate_masque_config(key: &MasqueKey, settings: &MasqueSettings) -> GeneratedOutput {
    let nodes = resolve_nodes(settings);
    let total = nodes.len();
    let label = format!(
        "{total} {} ({})",
        if total == 1 { "node" } else { "nodes" },
        if is_combined_endpoint(&settings.endpoint) {
            "combined"
        } else {
            "single endpoint"
        }
    );

    let (text, ext, format_name) = match settings.client.as_str() {
        "clash" => {
            let mut proxies_yaml = Vec::new();
            let mut names = Vec::new();
            let mut seen_names = std::collections::HashSet::new();
            for (i, n) in nodes.iter().enumerate() {
                let name = unique_masque_name(&mut seen_names, &n.clash_name());
                let sni = sni_for_index(&settings.sni, i, total);
                proxies_yaml.push(build_clash_masque_proxy_yaml(key, settings, n, &name, &sni, None));
                names.push(name);
            }
            let groups = build_clash_proxy_groups(&names, &[], &[], &[]);
            let mut geo_key = settings.geo_source.as_str();
            if settings.region == "ir" && !matches!(geo_key, "metacubexIr" | "metacubexFull") {
                geo_key = "metacubexIr";
            }
            let geo_block = geo_source_urls(geo_key)
                .into_iter()
                .map(|(k, v)| format!("  {k}: \"{v}\""))
                .collect::<Vec<_>>()
                .join("\n");

            let dns_list: Vec<&str> = settings.dns.split(',').map(|s| s.trim()).filter(|s| !s.is_empty()).collect();
            let v6_on = nodes.iter().any(|n| n.is_v6())
                || dns_list.iter().any(|d| d.contains(':') && !d.starts_with("http"));

            let stamp = format!("# Generated - {}", Local::now().format("%Y/%m/%d %H:%M:%S"));
            let mut header_lines = vec![stamp];
            for (i, note) in notes().into_iter().enumerate() {
                let line = if i == 0 {
                    note.replace("v2ray client", "Clash client")
                        .replace("Xray core", "Mihomo core")
                } else {
                    note
                };
                header_lines.push(format!("# {line}"));
            }

            let mut tpl = CLASH_TEMPLATE.to_string();
            if settings.region == "ir" {
                tpl = to_iran_clash(tpl);
            }
            let yaml = tpl
                .replace("__HEADER__", &header_lines.join("\n"))
                .replace("__DNS_ENHANCED_MODE__", "enhanced-mode: fake-ip")
                .replace("__GEOX_URL_BLOCK__", &geo_block)
                .replace("__GLOBAL_IPV6__", if v6_on { "true" } else { "false" })
                .replace("__DNS_IPV6__", if v6_on { "true" } else { "false" })
                .replace("__PROXY_GROUPS__", &groups)
                .replace("__NODES__", &proxies_yaml.join("\n\n"));

            (yaml, "yaml", "yaml")
        }
        "rocket" => {
            let links = nodes
                .iter()
                .enumerate()
                .map(|(i, n)| build_masque_share_link(key, settings, n, &sni_for_index(&settings.sni, i, total), true))
                .collect::<Vec<_>>()
                .join("\n");
            (links, "txt", "links")
        }
        "aether" => {
            let first_sni = sni_for_index(&settings.sni, 0, total);
            let mut out_links = vec![build_aether_share_link(settings, None, &first_sni)];
            for (i, n) in nodes.iter().enumerate() {
                let sni = sni_for_index(&settings.sni, i, total);
                out_links.push(build_aether_share_link(settings, Some(n), &sni));
            }
            (out_links.join("\n"), "txt", "links")
        }
        "hiddify" => {
            let hv = if settings.hd_mode.is_empty() { "auto" } else { settings.hd_mode.as_str() };
            let mode_tag = hv.to_ascii_uppercase();
            let mut outbounds = vec![json!({ "type": "direct", "tag": "direct" })];
            let mut seen_tags = std::collections::HashSet::new();
            for (i, n) in nodes.iter().enumerate() {
                let raw_tag = format!("{mode_tag} | {}", n.clash_name());
                let tag = unique_masque_name(&mut seen_tags, &raw_tag);
                let sni = sni_for_index(&settings.sni, i, total);
                outbounds.push(build_hiddify_masque_outbound(key, settings, n, &tag, &sni, None));
            }
            let mut doc = serde_json::Map::new();
            let mut h_notes = vec!["This config only works with the latest Hiddify client (newer than v5.5.5)".to_string()];
            h_notes.extend(notes().into_iter().skip(1));
            doc.insert("_Hiddify_Singbox".into(), json!(h_notes));
            doc.insert("log".into(), json!({ "level": "info" }));
            doc.insert("outbounds".into(), Value::Array(outbounds));
            let body = format!(
                "# profile-title: MASQUE-To-Hiddify-{mode_tag}\n{}",
                serde_json::to_string_pretty(&Value::Object(doc)).unwrap_or_default()
            );
            (body, "json", "hiddify")
        }
        "mahsa" => {
            if settings.mahsa_fmt == "link" {
                let links = nodes
                    .iter()
                    .enumerate()
                    .map(|(i, n)| build_masque_share_link(key, settings, n, &sni_for_index(&settings.sni, i, total), false))
                    .collect::<Vec<_>>()
                    .join("\n");
                (links, "txt", "links")
            } else {
                let mut address = vec![ensure_cidr(&key.ipv4, "/32")];
                if settings.with_v6 && !key.ipv6.trim().is_empty() {
                    address.push(ensure_cidr(&key.ipv6, "/128"));
                }
                let first_dns = settings
                    .dns
                    .split(',')
                    .map(|s| s.trim())
                    .find(|s| !s.is_empty())
                    .unwrap_or("1.1.1.1");
                let mtu: u64 = settings.mtu.trim().parse().unwrap_or(1280);
                let keep: u64 = settings.keep_alive.trim().parse().unwrap_or(5);
                let pem = format_ec_pem(&key.private_key);

                let cfgs: Vec<Value> = nodes
                    .iter()
                    .enumerate()
                    .map(|(i, n)| {
                        let sni = sni_for_index(&settings.sni, i, total);
                        let mut st = serde_json::Map::new();
                        st.insert("address".into(), json!(address));
                        st.insert("endpoint".into(), json!(format!("{}:{}", n.host_bracketed(), n.port)));
                        st.insert("keepAlivePeriod".into(), json!(keep));
                        st.insert("mtu".into(), json!(mtu));
                        st.insert("privateKey".into(), json!(pem));
                        st.insert("remoteDNS".into(), json!([first_dns]));
                        st.insert("transport".into(), json!(settings.mode));
                        if !settings.noise.trim().is_empty() {
                            st.insert("wnoise".into(), json!(settings.noise.trim()));
                            st.insert("wnoisecount".into(), json!("15"));
                            st.insert("wnoisedelay".into(), json!("1-2"));
                            st.insert("wpayloadsize".into(), json!("5-10"));
                        }
                        json!({
                            "dns": { "hosts": { "geosite:category-porn": "127.0.0.1", "domain:googleapis.cn": "googleapis.com" }, "servers": ["8.8.8.8"] },
                            "inbounds": [
                                { "listen": "127.0.0.1", "port": 10808, "protocol": "socks", "settings": { "auth": "noauth", "udp": true, "userLevel": 8 }, "sniffing": { "destOverride": ["http", "tls"], "enabled": true }, "tag": "socks" },
                                { "listen": "127.0.0.1", "port": 10809, "protocol": "http", "settings": { "userLevel": 8 }, "tag": "http" }
                            ],
                            "log": { "access": "none", "loglevel": "warning" },
                            "outbounds": [
                                { "protocol": "masque", "settings": Value::Object(st), "streamSettings": { "network": "tcp", "security": "tls", "tlsSettings": { "allowInsecure": true, "alpn": [settings.mode], "serverName": sni, "show": false } }, "tag": "proxy" },
                                { "protocol": "freedom", "settings": {}, "tag": "direct" },
                                { "protocol": "blackhole", "settings": { "response": { "type": "http" } }, "tag": "block" }
                            ],
                            "remarks": n.tag(&settings.mode),
                            "routing": { "domainStrategy": "AsIs", "rules": [
                                { "ip": ["8.8.8.8"], "outboundTag": "proxy", "port": "53", "type": "field" },
                                { "domain": ["domain:ir", "geosite:category-ir", "geosite:private"], "outboundTag": "direct", "type": "field" },
                                { "ip": ["geoip:ir", "geoip:private"], "outboundTag": "direct", "type": "field" },
                                { "domain": ["geosite:category-porn"], "outboundTag": "block", "type": "field" },
                                { "ip": ["10.10.34.34", "10.10.34.35", "10.10.34.36"], "outboundTag": "block", "type": "field" }
                            ] }
                        })
                    })
                    .collect();
                let val = if cfgs.len() == 1 { cfgs[0].clone() } else { Value::Array(cfgs) };
                (serde_json::to_string_pretty(&val).unwrap_or_default(), "json", "json")
            }
        }
        "phone" | "streisand" => {
            let dns_array: Vec<String> = settings.dns.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
            let client_label = if settings.client == "streisand" { "Streisand" } else { "v2rayNG | Happ" };
            let items: Vec<Value> = nodes
                .iter()
                .enumerate()
                .map(|(i, n)| {
                    let sni = sni_for_index(&settings.sni, i, total);
                    let ob = build_xray_outbound(key, settings, n, "proxy", &sni, &dns_array);
                    build_mobile_xray_item(ob, &n.tag(&settings.mode), &settings.region, client_label)
                })
                .collect();
            (serde_json::to_string_pretty(&Value::Array(items)).unwrap_or_default(), "json", "json")
        }
        _ => {
            // pc: v2rayN | Throne | OneXray
            let dns_array: Vec<String> = settings.dns.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
            let mut seen_pc_tags = std::collections::HashSet::new();
            let outbounds: Vec<Value> = nodes
                .iter()
                .enumerate()
                .map(|(i, n)| {
                    let sni = sni_for_index(&settings.sni, i, total);
                    let tag = unique_masque_name(&mut seen_pc_tags, &n.tag(&settings.mode));
                    build_xray_outbound(key, settings, n, &tag, &sni, &dns_array)
                })
                .collect();
            let mut doc = serde_json::Map::new();
            doc.insert("_v2rayN | Throne | OneXray".into(), json!(notes()));
            doc.insert("log".into(), json!({ "loglevel": "warning" }));
            doc.insert("outbounds".into(), Value::Array(outbounds));
            (serde_json::to_string_pretty(&Value::Object(doc)).unwrap_or_default(), "json", "json")
        }
    };

    let validation = validate_output(format_name, &text, total);
    GeneratedOutput {
        text,
        ext: ext.into(),
        summary: label,
        validation,
    }
}
