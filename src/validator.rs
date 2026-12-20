use crate::models::{ValidationCheck, ValidationReport};
use crate::sync_util::fnv1a_128_hex;
use base64::{
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
    Engine as _,
};
use serde_json::Value;
use std::collections::{HashMap, HashSet, VecDeque};

fn is_valid_uuid(s: &str) -> bool {
    let b = s.trim().as_bytes();
    if b.len() != 36 {
        return false;
    }
    for (i, &ch) in b.iter().enumerate() {
        if matches!(i, 8 | 13 | 18 | 23) {
            if ch != b'-' {
                return false;
            }
        } else if !ch.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

fn decoded_b64_len(s: &str) -> Option<usize> {
    let t = s.trim();
    if t.is_empty() {
        return None;
    }
    STANDARD
        .decode(t)
        .or_else(|_| STANDARD_NO_PAD.decode(t))
        .or_else(|_| URL_SAFE.decode(t))
        .or_else(|_| URL_SAFE_NO_PAD.decode(t))
        .ok()
        .map(|v| v.len())
}

fn is_valid_port_range_spec(s: &str) -> bool {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return false;
    }
    for part in trimmed.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        let sep = if part.contains('-') {
            Some('-')
        } else if part.contains(':') {
            Some(':')
        } else {
            None
        };
        if let Some(c) = sep {
            let Some((a, b)) = part.split_once(c) else {
                return false;
            };
            let Ok(p1) = a.trim().parse::<u32>() else {
                return false;
            };
            let Ok(p2) = b.trim().parse::<u32>() else {
                return false;
            };
            if p1 == 0 || p2 > 65535 || p1 > p2 {
                return false;
            }
        } else {
            let Ok(p) = part.parse::<u32>() else {
                return false;
            };
            if p == 0 || p > 65535 {
                return false;
            }
        }
    }
    true
}

fn bfs_reachable(seeds: &[String], adj: &HashMap<String, Vec<String>>) -> HashSet<String> {
    let mut visited = HashSet::new();
    let mut q = VecDeque::new();
    for s in seeds {
        if visited.insert(s.clone()) {
            q.push_back(s.clone());
        }
    }
    while let Some(u) = q.pop_front() {
        if let Some(neighbors) = adj.get(&u) {
            for v in neighbors {
                if visited.insert(v.clone()) {
                    q.push_back(v.clone());
                }
            }
        }
    }
    visited
}

fn find_cycle(adj: &HashMap<String, Vec<String>>) -> Option<Vec<String>> {
    // 0 = unvisited, 1 = visiting, 2 = visited
    let mut state: HashMap<&str, u8> = HashMap::new();
    let mut stack: Vec<String> = Vec::new();

    fn dfs<'a>(
        u: &'a str,
        adj: &'a HashMap<String, Vec<String>>,
        state: &mut HashMap<&'a str, u8>,
        stack: &mut Vec<String>,
    ) -> Option<Vec<String>> {
        state.insert(u, 1);
        stack.push(u.to_string());
        if let Some(neighbors) = adj.get(u) {
            for v in neighbors {
                match state.get(v.as_str()).copied().unwrap_or(0) {
                    1 => {
                        let pos = stack.iter().position(|x| x == v).unwrap_or(0);
                        let mut cyc = stack[pos..].to_vec();
                        cyc.push(v.clone());
                        return Some(cyc);
                    }
                    0 => {
                        if let Some(cyc) = dfs(v.as_str(), adj, state, stack) {
                            return Some(cyc);
                        }
                    }
                    _ => {}
                }
            }
        }
        stack.pop();
        state.insert(u, 2);
        None
    }

    for k in adj.keys() {
        if state.get(k.as_str()).copied().unwrap_or(0) == 0 {
            if let Some(cyc) = dfs(k.as_str(), adj, &mut state, &mut stack) {
                return Some(cyc);
            }
        }
    }
    None
}

fn check_xray_doc(
    val: &Value,
    prefix: &str,
    errors: &mut Vec<String>,
    security_warnings: &mut Vec<String>,
    unreachable_nodes: &mut Vec<String>,
    ref_ok: &mut bool,
    acyclic_ok: &mut bool,
    crypto_ok: &mut bool,
) {
    let mut tags = HashSet::new();
    let mut ordered_tags = Vec::new();
    let mut adj: HashMap<String, Vec<String>> = HashMap::new();

    if let Some(obs) = val.get("outbounds").and_then(|v| v.as_array()) {
        for ob in obs {
            if let Some(tag) = ob.get("tag").and_then(|t| t.as_str()) {
                if !tags.insert(tag.to_string()) {
                    errors.push(format!("{prefix}Duplicate outbound tag: {tag}"));
                } else {
                    ordered_tags.push(tag.to_string());
                }
            }
        }
        for ob in obs {
            let tag = ob.get("tag").and_then(|t| t.as_str()).unwrap_or("<untagged>");
            let proto = ob.get("protocol").and_then(|p| p.as_str()).unwrap_or("");
            if ob
                .get("streamSettings")
                .and_then(|s| s.get("tlsSettings"))
                .and_then(|t| t.get("allowInsecure"))
                .and_then(|b| b.as_bool())
                == Some(true)
            {
                security_warnings.push(format!("{prefix}Xray outbound '{tag}' enables TLS allowInsecure"));
            }
            if proto == "wireguard" {
                if let Some(sk) = ob
                    .get("settings")
                    .and_then(|s| s.get("secretKey"))
                    .and_then(|v| v.as_str())
                {
                    if decoded_b64_len(sk) != Some(32) {
                        *crypto_ok = false;
                        errors.push(format!("{prefix}Xray wireguard '{tag}' secretKey must be 32-byte base64"));
                    }
                }
            }
            if proto == "hysteria" {
                let ver = ob
                    .get("settings")
                    .and_then(|s| s.get("version"))
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0);
                if ver != 2 {
                    errors.push(format!("{prefix}Xray hysteria '{tag}' settings.version must be 2"));
                }
                let auth_ok = ob
                    .get("streamSettings")
                    .and_then(|s| s.get("hysteriaSettings"))
                    .and_then(|h| h.get("auth"))
                    .and_then(|a| a.as_str())
                    .map(|s| !s.is_empty())
                    .unwrap_or(false);
                if !auth_ok {
                    errors.push(format!("{prefix}Xray hysteria '{tag}' missing streamSettings.hysteriaSettings.auth"));
                }
            }
            if let Some(dp) = ob
                .get("streamSettings")
                .and_then(|s| s.get("sockopt"))
                .and_then(|so| so.get("dialerProxy"))
                .and_then(|d| d.as_str())
            {
                if !dp.is_empty() {
                    if !tags.contains(dp) {
                        *ref_ok = false;
                        errors.push(format!(
                            "{prefix}Xray dialerProxy '{dp}' references missing outbound tag"
                        ));
                    } else {
                        adj.entry(tag.to_string()).or_default().push(dp.to_string());
                    }
                }
            }
        }
    }
    if let Some(cyc) = find_cycle(&adj) {
        *acyclic_ok = false;
        errors.push(format!("{prefix}Xray dialerProxy cycle detected: {}", cyc.join(" -> ")));
    }
    let mut seeds = Vec::new();
    if let Some(first) = ordered_tags.first() {
        seeds.push(first.clone());
    }
    if let Some(rules) = val
        .get("routing")
        .and_then(|r| r.get("rules"))
        .and_then(|r| r.as_array())
    {
        for (idx, rule) in rules.iter().enumerate() {
            if let Some(ot) = rule.get("outboundTag").and_then(|v| v.as_str()) {
                if !ot.is_empty() {
                    if !tags.contains(ot) {
                        *ref_ok = false;
                        errors.push(format!(
                            "{prefix}Xray routing.rules[{idx}].outboundTag '{ot}' references missing outbound tag"
                        ));
                    } else {
                        seeds.push(ot.to_string());
                    }
                }
            }
        }
    }
    if !ordered_tags.is_empty() {
        let reached = bfs_reachable(&seeds, &adj);
        for t in &ordered_tags {
            if !matches!(t.as_str(), "direct" | "block" | "dns") && !reached.contains(t) {
                unreachable_nodes.push(format!("{prefix}{t}"));
            }
        }
    }
}

fn has_non_empty_str(obj: &serde_json::Map<String, Value>, key: &str) -> bool {
    obj.get(key)
        .and_then(|v| v.as_str())
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false)
}

fn has_valid_port(obj: &serde_json::Map<String, Value>, key: &str) -> bool {
    obj.get(key)
        .and_then(|v| v.as_u64())
        .map(|p| (1..=65535).contains(&p))
        .unwrap_or(false)
}

fn check_singbox_doc(
    val: &Value,
    errors: &mut Vec<String>,
    warnings: &mut Vec<String>,
    security_warnings: &mut Vec<String>,
    unreachable_nodes: &mut Vec<String>,
    shadowed_rules: &mut Vec<String>,
    ref_ok: &mut bool,
    acyclic_ok: &mut bool,
    dns_ok: &mut bool,
    crypto_ok: &mut bool,
) {
    let mut ob_tags = HashSet::new();
    let mut ordered_tags = Vec::new();
    let mut adj: HashMap<String, Vec<String>> = HashMap::new();

    if let Some(obs) = val.get("outbounds").and_then(|v| v.as_array()) {
        for ob in obs {
            if let Some(tag) = ob.get("tag").and_then(|t| t.as_str()) {
                if !ob_tags.insert(tag.to_string()) {
                    errors.push(format!("Duplicate outbound tag: {tag}"));
                } else {
                    ordered_tags.push(tag.to_string());
                }
            }
        }

        for ob in obs {
            let Some(obj) = ob.as_object() else { continue };
            let tag = obj.get("tag").and_then(|v| v.as_str()).unwrap_or("<untagged>");
            let typ = obj.get("type").and_then(|v| v.as_str()).unwrap_or("");
            if obj.get("tls").and_then(|t| t.get("insecure")).and_then(|b| b.as_bool()) == Some(true) {
                security_warnings.push(format!("sing-box outbound '{tag}' enables tls.insecure"));
            }

            match typ {
                "vless" | "vmess" => {
                    if !has_non_empty_str(obj, "server") {
                        errors.push(format!("sing-box outbound '{tag}' ({typ}) missing server"));
                    }
                    if !has_valid_port(obj, "server_port") {
                        errors.push(format!("sing-box outbound '{tag}' ({typ}) invalid server_port"));
                    }
                    if !has_non_empty_str(obj, "uuid") {
                        errors.push(format!("sing-box outbound '{tag}' ({typ}) missing uuid"));
                    } else if let Some(u) = obj.get("uuid").and_then(|v| v.as_str()) {
                        if !is_valid_uuid(u) {
                            *crypto_ok = false;
                            errors.push(format!("sing-box outbound '{tag}' ({typ}) malformed UUID '{u}'"));
                        }
                    }
                }
                "trojan" => {
                    if !has_non_empty_str(obj, "server") {
                        errors.push(format!("sing-box outbound '{tag}' (trojan) missing server"));
                    }
                    if !has_valid_port(obj, "server_port") {
                        errors.push(format!("sing-box outbound '{tag}' (trojan) invalid server_port"));
                    }
                    if !has_non_empty_str(obj, "password") {
                        errors.push(format!("sing-box outbound '{tag}' (trojan) missing password"));
                    }
                }
                "shadowsocks" => {
                    if !has_non_empty_str(obj, "server") {
                        errors.push(format!("sing-box outbound '{tag}' (shadowsocks) missing server"));
                    }
                    if !has_valid_port(obj, "server_port") {
                        errors.push(format!("sing-box outbound '{tag}' (shadowsocks) invalid server_port"));
                    }
                    if !has_non_empty_str(obj, "method") || !has_non_empty_str(obj, "password") {
                        errors.push(format!("sing-box outbound '{tag}' (shadowsocks) missing method or password"));
                    } else if let (Some(m), Some(pw)) = (
                        obj.get("method").and_then(|v| v.as_str()),
                        obj.get("password").and_then(|v| v.as_str()),
                    ) {
                        let expected_len = match m {
                            "2022-blake3-aes-128-gcm" => Some(16),
                            "2022-blake3-aes-256-gcm" | "2022-blake3-chacha20-poly1305" => Some(32),
                            _ => None,
                        };
                        if let Some(exp) = expected_len {
                            let ok_part = pw.split(':').all(|p| decoded_b64_len(p) == Some(exp));
                            if !ok_part {
                                *crypto_ok = false;
                                errors.push(format!(
                                    "sing-box shadowsocks '{tag}' ({m}) requires {exp}-byte base64 key"
                                ));
                            }
                        }
                    }
                }
                "hysteria" => {
                    if !has_non_empty_str(obj, "server") {
                        errors.push(format!("sing-box outbound '{tag}' (hysteria) missing server"));
                    }
                    if !has_valid_port(obj, "server_port") {
                        errors.push(format!("sing-box outbound '{tag}' (hysteria) invalid server_port"));
                    }
                    if obj.get("up_mbps").and_then(|v| v.as_u64()).unwrap_or(0) == 0
                        || obj.get("down_mbps").and_then(|v| v.as_u64()).unwrap_or(0) == 0
                    {
                        errors.push(format!("sing-box outbound '{tag}' (hysteria) missing up_mbps/down_mbps"));
                    }
                }
                "hysteria2" => {
                    if !has_non_empty_str(obj, "server") {
                        errors.push(format!("sing-box outbound '{tag}' (hysteria2) missing server"));
                    }
                    let has_sp = obj
                        .get("server_ports")
                        .and_then(|v| v.as_array())
                        .map(|a| !a.is_empty())
                        .unwrap_or(false);
                    if !has_sp && !has_valid_port(obj, "server_port") {
                        errors.push(format!("sing-box outbound '{tag}' (hysteria2) invalid server_port"));
                    }
                    if let Some(sp_arr) = obj.get("server_ports").and_then(|v| v.as_array()) {
                        for sp in sp_arr {
                            if let Some(s) = sp.as_str() {
                                if !is_valid_port_range_spec(s) {
                                    *crypto_ok = false;
                                    errors.push(format!("sing-box hysteria2 '{tag}' invalid server_ports '{s}'"));
                                }
                            }
                        }
                    }
                    if !has_non_empty_str(obj, "password") {
                        errors.push(format!("sing-box outbound '{tag}' (hysteria2) missing password"));
                    }
                }
                "tuic" => {
                    if !has_non_empty_str(obj, "server") {
                        errors.push(format!("sing-box outbound '{tag}' (tuic) missing server"));
                    }
                    if !has_valid_port(obj, "server_port") {
                        errors.push(format!("sing-box outbound '{tag}' (tuic) invalid server_port"));
                    }
                    if !has_non_empty_str(obj, "uuid") || !has_non_empty_str(obj, "password") {
                        errors.push(format!("sing-box outbound '{tag}' (tuic) missing uuid or password"));
                    } else if let Some(u) = obj.get("uuid").and_then(|v| v.as_str()) {
                        if !is_valid_uuid(u) {
                            *crypto_ok = false;
                            errors.push(format!("sing-box tuic '{tag}' malformed UUID '{u}'"));
                        }
                    }
                }
                "wireguard" => {
                    if !has_non_empty_str(obj, "server") {
                        errors.push(format!("sing-box outbound '{tag}' (wireguard) missing server"));
                    }
                    if !has_valid_port(obj, "server_port") {
                        errors.push(format!("sing-box outbound '{tag}' (wireguard) invalid server_port"));
                    }
                    if !has_non_empty_str(obj, "private_key") || !has_non_empty_str(obj, "peer_public_key") {
                        errors.push(format!("sing-box outbound '{tag}' (wireguard) missing private_key or peer_public_key"));
                    } else {
                        if obj.get("private_key").and_then(|v| v.as_str()).and_then(decoded_b64_len) != Some(32) {
                            *crypto_ok = false;
                            errors.push(format!("sing-box wireguard '{tag}' private_key must be 32-byte base64"));
                        }
                        if obj.get("peer_public_key").and_then(|v| v.as_str()).and_then(decoded_b64_len) != Some(32) {
                            *crypto_ok = false;
                            errors.push(format!("sing-box wireguard '{tag}' peer_public_key must be 32-byte base64"));
                        }
                    }
                }
                "masque" => {
                    if let Some(dev) = obj.get("device").and_then(|v| v.as_object()) {
                        let pk = dev.get("private_key").and_then(|v| v.as_str()).unwrap_or("");
                        let pubk = dev.get("endpoint_public_key").and_then(|v| v.as_str()).unwrap_or("");
                        let ip4 = dev.get("ipv4").and_then(|v| v.as_str()).unwrap_or("");
                        if pk.trim().is_empty() || pubk.trim().is_empty() || ip4.trim().is_empty() {
                            *crypto_ok = false;
                            errors.push(format!("sing-box masque '{tag}' missing device private_key, endpoint_public_key, or ipv4"));
                        }
                        if crate::win_native::is_dpapi_ciphertext(pk) {
                            *crypto_ok = false;
                            errors.push(format!("sing-box masque '{tag}' contains undecrypted DPAPI ciphertext"));
                        }
                    } else {
                        errors.push(format!("sing-box masque '{tag}' missing device object"));
                    }
                }
                "socks" => {
                    if !has_non_empty_str(obj, "server") {
                        errors.push(format!("sing-box outbound '{tag}' (socks) missing server"));
                    }
                    if !has_valid_port(obj, "server_port") {
                        errors.push(format!("sing-box outbound '{tag}' (socks) invalid server_port"));
                    }
                }
                "block" => {
                    warnings.push(format!(
                        "Deprecated sing-box 'block' outbound '{tag}'; prefer route action 'reject'"
                    ));
                }
                "selector" | "urltest" => {
                    let members = obj.get("outbounds").and_then(|v| v.as_array());
                    let mut member_set = HashSet::new();
                    if members.map(|m| m.is_empty()).unwrap_or(true) {
                        errors.push(format!("sing-box group '{tag}' ({typ}) has empty outbounds"));
                    } else if let Some(arr) = members {
                        for m in arr {
                            if let Some(m_tag) = m.as_str() {
                                member_set.insert(m_tag.to_string());
                                if !ob_tags.contains(m_tag) {
                                    *ref_ok = false;
                                    errors.push(format!(
                                        "sing-box group '{tag}' references missing outbound '{m_tag}'"
                                    ));
                                } else {
                                    adj.entry(tag.to_string()).or_default().push(m_tag.to_string());
                                }
                            }
                        }
                    }
                    if typ == "selector" {
                        if let Some(def) = obj.get("default").and_then(|v| v.as_str()) {
                            if !def.is_empty() && !member_set.contains(def) {
                                *ref_ok = false;
                                errors.push(format!(
                                    "sing-box selector '{tag}' default '{def}' is not in its outbounds"
                                ));
                            }
                        }
                    }
                }
                _ => {}
            }

            if let Some(detour) = obj.get("detour").and_then(|v| v.as_str()) {
                if !detour.is_empty() {
                    if !ob_tags.contains(detour) {
                        *ref_ok = false;
                        errors.push(format!(
                            "sing-box outbound '{tag}' detour '{detour}' references missing outbound"
                        ));
                    } else {
                        adj.entry(tag.to_string()).or_default().push(detour.to_string());
                    }
                }
            }
        }
    }

    if let Some(cyc) = find_cycle(&adj) {
        *acyclic_ok = false;
        errors.push(format!("sing-box outbound/detour cycle detected: {}", cyc.join(" -> ")));
    }

    let mut dns_tags = HashSet::new();
    if let Some(dns) = val.get("dns").and_then(|v| v.as_object()) {
        if let Some(servers) = dns.get("servers").and_then(|v| v.as_array()) {
            for srv in servers {
                if let Some(tag) = srv.get("tag").and_then(|v| v.as_str()) {
                    dns_tags.insert(tag.to_string());
                }
                if let Some(detour) = srv.get("detour").and_then(|v| v.as_str()) {
                    if !detour.is_empty() && !ob_tags.contains(detour) {
                        *dns_ok = false;
                        *ref_ok = false;
                        errors.push(format!(
                            "sing-box dns server detour '{detour}' references missing outbound"
                        ));
                    }
                }
            }
        }
        if let Some(fin) = dns.get("final").and_then(|v| v.as_str()) {
            if !fin.is_empty() && !dns_tags.contains(fin) {
                *dns_ok = false;
                errors.push(format!("sing-box dns.final '{fin}' references missing dns server"));
            }
        }
        if let Some(rules) = dns.get("rules").and_then(|v| v.as_array()) {
            for (idx, rule) in rules.iter().enumerate() {
                if let Some(srv) = rule.get("server").and_then(|v| v.as_str()) {
                    if !srv.is_empty() && !dns_tags.contains(srv) {
                        *dns_ok = false;
                        errors.push(format!(
                            "sing-box dns.rules[{idx}].server '{srv}' references missing dns server"
                        ));
                    }
                }
            }
        }
    }

    if let Some(route) = val.get("route").and_then(|v| v.as_object()) {
        if let Some(fin) = route.get("final").and_then(|v| v.as_str()) {
            if !fin.is_empty() && !ob_tags.contains(fin) {
                *ref_ok = false;
                errors.push(format!("sing-box route.final '{fin}' references missing outbound"));
            }
        }
        if let Some(ddr) = route.get("default_domain_resolver").and_then(|v| v.as_str()) {
            if !ddr.is_empty() && !dns_tags.contains(ddr) {
                *dns_ok = false;
                errors.push(format!(
                    "sing-box route.default_domain_resolver '{ddr}' references missing dns server"
                ));
            }
        }

        let mut rs_tags = HashSet::new();
        if let Some(rsets) = route.get("rule_set").and_then(|v| v.as_array()) {
            for rs in rsets {
                if let Some(tag) = rs.get("tag").and_then(|v| v.as_str()) {
                    rs_tags.insert(tag.to_string());
                }
                if let Some(dd) = rs.get("download_detour").and_then(|v| v.as_str()) {
                    if !dd.is_empty() && !ob_tags.contains(dd) {
                        *ref_ok = false;
                        errors.push(format!("sing-box rule_set download_detour '{dd}' missing"));
                    }
                }
            }
        }

        if let Some(rules) = route.get("rules").and_then(|v| v.as_array()) {
            let mut seen_sb_rules: HashSet<String> = HashSet::new();
            for (idx, rule) in rules.iter().enumerate() {
                if let Ok(canonical) = serde_json::to_string(rule) {
                    if !seen_sb_rules.insert(canonical) {
                        let msg = format!("sing-box route.rules[{idx}] is a duplicate rule");
                        shadowed_rules.push(msg.clone());
                        warnings.push(msg);
                    }
                }
                if let Some(ob) = rule.get("outbound").and_then(|v| v.as_str()) {
                    if !ob.is_empty() && !ob_tags.contains(ob) {
                        *ref_ok = false;
                        errors.push(format!(
                            "sing-box route.rules[{idx}].outbound '{ob}' references missing outbound"
                        ));
                    }
                }
                if let Some(rset_arr) = rule.get("rule_set").and_then(|v| v.as_array()) {
                    for rs in rset_arr {
                        if let Some(rs_name) = rs.as_str() {
                            if !rs_tags.contains(rs_name) {
                                *ref_ok = false;
                                errors.push(format!(
                                    "sing-box route.rules[{idx}].rule_set '{rs_name}' is not declared in route.rule_set"
                                ));
                            }
                        }
                    }
                }
            }
        }
    }

    if !ordered_tags.is_empty() {
        let mut seeds = Vec::new();
        if let Some(fin) = val.get("route").and_then(|r| r.get("final")).and_then(|v| v.as_str()) {
            seeds.push(fin.to_string());
        }
        if let Some(rules) = val.get("route").and_then(|r| r.get("rules")).and_then(|v| v.as_array()) {
            for r in rules {
                if let Some(ob) = r.get("outbound").and_then(|v| v.as_str()) {
                    seeds.push(ob.to_string());
                }
            }
        }
        if let Some(srvs) = val.get("dns").and_then(|d| d.get("servers")).and_then(|v| v.as_array()) {
            for s in srvs {
                if let Some(dt) = s.get("detour").and_then(|v| v.as_str()) {
                    seeds.push(dt.to_string());
                }
            }
        }
        let reached = bfs_reachable(&seeds, &adj);
        for t in &ordered_tags {
            if !matches!(t.as_str(), "direct" | "block" | "dns") && !reached.contains(t) {
                unreachable_nodes.push(t.clone());
            }
        }
    }
}

fn check_clash_dns_entry(
    entry: &str,
    valid_targets: &HashSet<String>,
    errors: &mut Vec<String>,
    dns_ok: &mut bool,
) {
    if let Some((_, frag)) = entry.split_once('#') {
        let target = frag.trim();
        if !target.is_empty() && !valid_targets.contains(target) {
            *dns_ok = false;
            errors.push(format!(
                "Clash DNS entry '{entry}' references missing proxy/group '#{target}'"
            ));
        }
    }
}

fn check_clash_doc(
    doc: &serde_yaml::Value,
    errors: &mut Vec<String>,
    warnings: &mut Vec<String>,
    security_warnings: &mut Vec<String>,
    unreachable_nodes: &mut Vec<String>,
    shadowed_rules: &mut Vec<String>,
    ref_ok: &mut bool,
    acyclic_ok: &mut bool,
    dns_ok: &mut bool,
    crypto_ok: &mut bool,
) {
    let mut valid_targets: HashSet<String> = ["DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE"]
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    let mut proxy_names = HashSet::new();
    let mut ordered_nodes = Vec::new();
    let mut group_names = HashSet::new();
    let mut adj: HashMap<String, Vec<String>> = HashMap::new();

    if doc.get("allow-lan").and_then(|v| v.as_bool()) == Some(true)
        && doc.get("authentication").and_then(|v| v.as_sequence()).map(|a| a.is_empty()).unwrap_or(true)
    {
        security_warnings.push("Clash allow-lan is true without authentication credentials".into());
    }

    if let Some(proxies) = doc.get("proxies").and_then(|p| p.as_sequence()) {
        if proxies.is_empty() {
            errors.push("Clash YAML has 0 proxies".into());
        }
        for (idx, p) in proxies.iter().enumerate() {
            let name = p.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let typ = p.get("type").and_then(|v| v.as_str()).unwrap_or("");
            let server = p.get("server").and_then(|v| v.as_str()).unwrap_or("");
            let port = p.get("port").and_then(|v| v.as_u64()).unwrap_or(0);
            if name.trim().is_empty() {
                errors.push(format!("Clash proxy[{idx}] missing name"));
            } else if !proxy_names.insert(name.to_string()) {
                errors.push(format!("Clash duplicate proxy name: {name}"));
            } else {
                valid_targets.insert(name.to_string());
                ordered_nodes.push(name.to_string());
            }
            if p.get("skip-cert-verify").and_then(|v| v.as_bool()) == Some(true) {
                security_warnings.push(format!("Clash proxy '{name}' has skip-cert-verify: true"));
            }
            if p.get("tls").and_then(|v| v.as_bool()) == Some(true) {
                for sni_key in ["sni", "servername"] {
                    if let Some(sv) = p.get(sni_key) {
                        if sv.as_str().map(|s| s.trim().is_empty()).unwrap_or(false) {
                            errors.push(format!(
                                "Clash proxy '{name}' has tls: true with empty '{sni_key}'"
                            ));
                        }
                    }
                }
            }
            if typ == "socks5"
                && p.get("tls").and_then(|v| v.as_bool()) != Some(true)
                && !crate::mixed::exit_pin::is_loopback_host(server)
            {
                security_warnings.push(format!("Clash socks5 proxy '{name}' uses plaintext without TLS"));
            }
            if typ.trim().is_empty() {
                errors.push(format!("Clash proxy '{name}' missing type"));
            }
            if server.trim().is_empty() {
                errors.push(format!("Clash proxy '{name}' missing server"));
            }
            if !(1..=65535).contains(&port) {
                errors.push(format!("Clash proxy '{name}' invalid port: {port}"));
            }
            match typ {
                "vless" | "vmess" => {
                    if let Some(u) = p.get("uuid").and_then(|v| v.as_str()) {
                        if !is_valid_uuid(u) {
                            *crypto_ok = false;
                            errors.push(format!("Clash {typ} proxy '{name}' malformed UUID '{u}'"));
                        }
                    }
                }
                "ss" => {
                    if let (Some(c), Some(pw)) = (
                        p.get("cipher").and_then(|v| v.as_str()),
                        p.get("password").and_then(|v| v.as_str()),
                    ) {
                        let expected_len = match c {
                            "2022-blake3-aes-128-gcm" => Some(16),
                            "2022-blake3-aes-256-gcm" | "2022-blake3-chacha20-poly1305" => Some(32),
                            _ => None,
                        };
                        if let Some(exp) = expected_len {
                            let ok_part = pw.split(':').all(|part| decoded_b64_len(part) == Some(exp));
                            if !ok_part {
                                *crypto_ok = false;
                                errors.push(format!("Clash ss '{name}' ({c}) requires {exp}-byte base64 key"));
                            }
                        }
                    }
                }
                "hysteria2" => {
                    if p.get("password").and_then(|v| v.as_str()).map(|s| s.is_empty()).unwrap_or(true) {
                        errors.push(format!("Clash hysteria2 proxy '{name}' missing password"));
                    }
                    if let Some(ports) = p.get("ports").and_then(|v| v.as_str()) {
                        if !ports.trim().is_empty() && !is_valid_port_range_spec(ports) {
                            *crypto_ok = false;
                            errors.push(format!("Clash hysteria2 '{name}' invalid ports range '{ports}'"));
                        }
                    }
                }
                "hysteria" => {
                    if p.get("up").is_none() || p.get("down").is_none() {
                        errors.push(format!("Clash hysteria proxy '{name}' missing up/down"));
                    }
                }
                "tuic" => {
                    let u_str = p.get("uuid").and_then(|v| v.as_str()).unwrap_or("");
                    let has_p = p.get("password").and_then(|v| v.as_str()).map(|s| !s.is_empty()).unwrap_or(false);
                    if u_str.is_empty() || !has_p {
                        errors.push(format!("Clash tuic proxy '{name}' missing uuid or password"));
                    } else if !is_valid_uuid(u_str) {
                        *crypto_ok = false;
                        errors.push(format!("Clash tuic '{name}' malformed UUID '{u_str}'"));
                    }
                }
                "wireguard" => {
                    let priv_s = p.get("private-key").and_then(|v| v.as_str()).unwrap_or("");
                    let pub_s = p.get("public-key").and_then(|v| v.as_str()).unwrap_or("");
                    if priv_s.is_empty() || pub_s.is_empty() {
                        errors.push(format!("Clash wireguard proxy '{name}' missing private-key or public-key"));
                    } else {
                        if decoded_b64_len(priv_s) != Some(32) {
                            *crypto_ok = false;
                            errors.push(format!("Clash wireguard '{name}' private-key must be 32-byte base64"));
                        }
                        if decoded_b64_len(pub_s) != Some(32) {
                            *crypto_ok = false;
                            errors.push(format!("Clash wireguard '{name}' public-key must be 32-byte base64"));
                        }
                    }
                }
                "masque" => {
                    let priv_s = p.get("private-key").and_then(|v| v.as_str()).unwrap_or("");
                    let pub_s = p.get("public-key").and_then(|v| v.as_str()).unwrap_or("");
                    let ip_s = p.get("ip").and_then(|v| v.as_str()).unwrap_or("");
                    if priv_s.trim().is_empty() || pub_s.trim().is_empty() || ip_s.trim().is_empty() {
                        *crypto_ok = false;
                        errors.push(format!("Clash masque '{name}' missing private-key, public-key, or ip"));
                    }
                    if crate::win_native::is_dpapi_ciphertext(priv_s) {
                        *crypto_ok = false;
                        errors.push(format!("Clash masque '{name}' contains undecrypted DPAPI ciphertext"));
                    }
                    if let Some(mtu) = p.get("mtu").and_then(|v| v.as_u64()) {
                        if !(1200..=1500).contains(&mtu) {
                            warnings.push(format!("Clash masque '{name}' mtu {mtu} outside recommended 1200..=1500"));
                        }
                    }
                    if let Some(sni) = p.get("sni").and_then(|v| v.as_str()) {
                        let sni_low = sni.trim().to_ascii_lowercase();
                        if !sni_low.is_empty() && !crate::masque::data::is_verified_white_sni(&sni_low) {
                            let reason = if sni_low == "tgju.org" {
                                "legacy SNI"
                            } else if crate::masque::data::KNOWN_BAD_MASQUE_SNIS.contains(&sni_low.as_str()) {
                                "TLS handshake alert SNI"
                            } else if sni_low.ends_with(".workers.dev") {
                                "blocked workers.dev SNI"
                            } else {
                                "unverified SNI"
                            };
                            warnings.push(format!(
                                "Clash masque '{name}' uses {reason} '{sni}'; prefer consumer-masque.cloudflareclient.com or a verified white SNI (varzesh3.com / digikala.com)"
                            ));
                        }
                    }
                }
                _ => {}
            }
        }
    } else {
        errors.push("Clash YAML has 0 proxies".into());
    }

    if let Some(groups) = doc.get("proxy-groups").and_then(|g| g.as_sequence()) {
        for g in groups {
            if let Some(name) = g.get("name").and_then(|v| v.as_str()) {
                if !group_names.insert(name.to_string()) {
                    errors.push(format!("Clash duplicate proxy-group name: {name}"));
                }
                valid_targets.insert(name.to_string());
            }
        }
        for g in groups {
            let gname = g.get("name").and_then(|v| v.as_str()).unwrap_or("<group>");
            if let Some(members) = g.get("proxies").and_then(|v| v.as_sequence()) {
                for m in members {
                    if let Some(m_name) = m.as_str() {
                        if !valid_targets.contains(m_name) {
                            *ref_ok = false;
                            errors.push(format!(
                                "Clash proxy-group '{gname}' references missing target '{m_name}'"
                            ));
                        } else {
                            adj.entry(gname.to_string()).or_default().push(m_name.to_string());
                        }
                    }
                }
            }
        }
    } else {
        errors.push("Clash YAML missing proxy-groups".into());
    }

    if let Some(proxies) = doc.get("proxies").and_then(|p| p.as_sequence()) {
        for p in proxies {
            let pname = p.get("name").and_then(|v| v.as_str()).unwrap_or("<proxy>");
            if let Some(dp) = p.get("dialer-proxy").and_then(|v| v.as_str()) {
                if !dp.is_empty() {
                    if !valid_targets.contains(dp) {
                        *ref_ok = false;
                        errors.push(format!(
                            "Clash proxy '{pname}' dialer-proxy '{dp}' references missing target"
                        ));
                    } else {
                        adj.entry(pname.to_string()).or_default().push(dp.to_string());
                    }
                }
            }
        }
    }

    if let Some(cyc) = find_cycle(&adj) {
        *acyclic_ok = false;
        errors.push(format!("Clash reference cycle detected: {}", cyc.join(" -> ")));
    }

    if let Some(dns) = doc.get("dns").and_then(|d| d.as_mapping()) {
        for key in ["nameserver", "fallback"] {
            if let Some(arr) = dns.get(key).and_then(|v| v.as_sequence()) {
                for item in arr {
                    if let Some(s) = item.as_str() {
                        check_clash_dns_entry(s, &valid_targets, errors, dns_ok);
                    }
                }
            }
        }
        if let Some(pol) = dns.get("nameserver-policy").and_then(|v| v.as_mapping()) {
            for (_k, v) in pol {
                if let Some(s) = v.as_str() {
                    check_clash_dns_entry(s, &valid_targets, errors, dns_ok);
                } else if let Some(arr) = v.as_sequence() {
                    for item in arr {
                        if let Some(s) = item.as_str() {
                            check_clash_dns_entry(s, &valid_targets, errors, dns_ok);
                        }
                    }
                }
            }
        }
    }

    let mut rule_seeds: Vec<String> = vec!["Proxy-Select".into()];
    let mut seen_rules: HashSet<String> = HashSet::new();
    let mut seen_suffixes: HashMap<String, String> = HashMap::new();
    let mut saw_match = false;

    if let Some(rules) = doc.get("rules").and_then(|r| r.as_sequence()) {
        for (idx, r) in rules.iter().enumerate() {
            let Some(rule_str) = r.as_str() else { continue };
            let trimmed_rule = rule_str.trim();
            if saw_match {
                let msg = format!("Clash rules[{idx}] '{trimmed_rule}' is shadowed by earlier MATCH rule");
                shadowed_rules.push(msg.clone());
                warnings.push(msg);
            }
            if !seen_rules.insert(trimmed_rule.to_ascii_lowercase()) {
                let msg = format!("Clash rules[{idx}] '{trimmed_rule}' is a duplicate rule");
                shadowed_rules.push(msg.clone());
                warnings.push(msg);
            }
            let parts: Vec<&str> = trimmed_rule.split(',').map(|s| s.trim()).collect();
            if !parts.is_empty() && parts[0].eq_ignore_ascii_case("MATCH") {
                saw_match = true;
            }
            if parts.len() < 2 {
                continue;
            }
            let target = if parts.last() == Some(&"no-resolve") && parts.len() >= 3 {
                parts[parts.len() - 2]
            } else {
                parts[parts.len() - 1]
            };
            if parts[0].eq_ignore_ascii_case("DOMAIN-SUFFIX") {
                let dom = parts[1].to_ascii_lowercase();
                for (dot_idx, _) in dom.match_indices('.') {
                    let parent = &dom[dot_idx + 1..];
                    if let Some(b_target) = seen_suffixes.get(parent) {
                        if b_target != target {
                            let msg = format!(
                                "Clash rules[{idx}] '{dom}' -> '{target}' shadowed by earlier DOMAIN-SUFFIX,{parent},{b_target}"
                            );
                            shadowed_rules.push(msg.clone());
                            warnings.push(msg);
                            break;
                        }
                    }
                }
                seen_suffixes.entry(dom).or_insert_with(|| target.to_string());
            }
            if !target.is_empty() {
                if !valid_targets.contains(target) {
                    *ref_ok = false;
                    errors.push(format!(
                        "Clash rules[{idx}] references missing target '{target}'"
                    ));
                } else {
                    rule_seeds.push(target.to_string());
                }
            }
        }
    }

    if !ordered_nodes.is_empty() {
        let reached = bfs_reachable(&rule_seeds, &adj);
        for n in &ordered_nodes {
            if !reached.contains(n) {
                unreachable_nodes.push(n.clone());
            }
        }
    }
}

pub fn validate_output(format: &str, text: &str, expected_nodes: usize) -> ValidationReport {
    let mut errors = Vec::new();
    let mut warnings = Vec::new();
    let mut security_warnings = Vec::new();
    let mut unreachable_nodes = Vec::new();
    let mut shadowed_rules = Vec::new();
    let byte_len = text.len();
    let mut syntax_ok = true;
    let mut ref_ok = true;
    let mut acyclic_ok = true;
    let mut dns_ok = true;
    let mut crypto_ok = true;

    if text.trim().is_empty() {
        syntax_ok = false;
        errors.push("Generated output is empty".into());
    }

    if text.contains("__") {
        for marker in [
            "__HEADER__",
            "__NODES__",
            "__PROXY_GROUPS__",
            "__GEOX_URL_BLOCK__",
            "__MASQUE_OUTBOUND__",
        ] {
            if text.contains(marker) {
                syntax_ok = false;
                errors.push(format!("Unresolved template placeholder: {marker}"));
            }
        }
    }

    match format {
        "singbox" | "hiddify" => {
            let json_body = if text.trim_start().starts_with('#') {
                text.lines()
                    .skip_while(|l| l.trim_start().starts_with('#'))
                    .collect::<Vec<_>>()
                    .join("\n")
            } else {
                text.to_string()
            };
            match serde_json::from_str::<Value>(&json_body) {
                Ok(val) => check_singbox_doc(
                    &val,
                    &mut errors,
                    &mut warnings,
                    &mut security_warnings,
                    &mut unreachable_nodes,
                    &mut shadowed_rules,
                    &mut ref_ok,
                    &mut acyclic_ok,
                    &mut dns_ok,
                    &mut crypto_ok,
                ),
                Err(e) => {
                    syntax_ok = false;
                    errors.push(format!("Invalid JSON: {e}"));
                }
            }
        }
        "json" | "xray_pc" | "xray_mobile" => match serde_json::from_str::<Value>(text) {
            Ok(val) => {
                if let Some(arr) = val.as_array() {
                    for (idx, item) in arr.iter().enumerate() {
                        check_xray_doc(
                            item,
                            &format!("[item {idx}] "),
                            &mut errors,
                            &mut security_warnings,
                            &mut unreachable_nodes,
                            &mut ref_ok,
                            &mut acyclic_ok,
                            &mut crypto_ok,
                        );
                    }
                } else {
                    check_xray_doc(
                        &val,
                        "",
                        &mut errors,
                        &mut security_warnings,
                        &mut unreachable_nodes,
                        &mut ref_ok,
                        &mut acyclic_ok,
                        &mut crypto_ok,
                    );
                }
            }
            Err(e) => {
                syntax_ok = false;
                errors.push(format!("Invalid JSON: {e}"));
            }
        },
        "yaml" | "clash" => match serde_yaml::from_str::<serde_yaml::Value>(text) {
            Ok(doc) => check_clash_doc(
                &doc,
                &mut errors,
                &mut warnings,
                &mut security_warnings,
                &mut unreachable_nodes,
                &mut shadowed_rules,
                &mut ref_ok,
                &mut acyclic_ok,
                &mut dns_ok,
                &mut crypto_ok,
            ),
            Err(e) => {
                syntax_ok = false;
                errors.push(format!("Invalid YAML: {e}"));
            }
        },
        "links" | "links_b64" => {
            let decoded_text = if format == "links_b64" {
                let clean = text.trim().replace('-', "+").replace('_', "/");
                let padded = match clean.len() % 4 {
                    2 => format!("{clean}=="),
                    3 => format!("{clean}="),
                    _ => clean,
                };
                match STANDARD.decode(padded.as_bytes()) {
                    Ok(bytes) => match String::from_utf8(bytes) {
                        Ok(s) => s,
                        Err(e) => {
                            syntax_ok = false;
                            errors.push(format!("Base64 subscription is not valid UTF-8: {e}"));
                            String::new()
                        }
                    },
                    Err(e) => {
                        syntax_ok = false;
                        errors.push(format!("Invalid Base64 subscription payload: {e}"));
                        String::new()
                    }
                }
            } else {
                text.to_string()
            };

            if syntax_ok {
                let count = decoded_text.lines().filter(|l| !l.trim().is_empty()).count();
                if count == 0 {
                    syntax_ok = false;
                    errors.push("No share links generated".into());
                }
                for (idx, line) in decoded_text.lines().enumerate() {
                    let l = line.trim();
                    if l.is_empty() {
                        continue;
                    }
                    if !l.contains("://") {
                        syntax_ok = false;
                        errors.push(format!("Line {} is not a valid URI", idx + 1));
                    }
                    if l.contains("enc:dpapi:") {
                        crypto_ok = false;
                        errors.push(format!("Line {} contains undecrypted DPAPI ciphertext", idx + 1));
                    }
                }
            }
        }
        _ => {}
    }

    if expected_nodes == 0 && errors.is_empty() {
        warnings.push("Node count is 0".into());
    }

    let valid = errors.is_empty();
    let mut raw_score: i32 = 100;
    raw_score -= (errors.len() as i32) * 35;
    raw_score -= ((warnings.len() as i32) * 5).min(20);
    let mut score = raw_score.clamp(0, 100) as u8;
    if !valid && score > 49 {
        score = 49;
    }

    let mk_check = |name: &str, passed: bool, warn_only: bool, detail: String| -> ValidationCheck {
        let status = if passed {
            "pass"
        } else if warn_only {
            "warn"
        } else {
            "fail"
        };
        ValidationCheck {
            name: name.into(),
            passed,
            detail,
            status: status.into(),
        }
    };

    let checks = vec![
        mk_check(
            "Syntax & Structure",
            syntax_ok && valid,
            false,
            if syntax_ok { "Parsed cleanly".into() } else { "Syntax or placeholder error".into() },
        ),
        mk_check(
            "Reference Integrity",
            ref_ok,
            false,
            if ref_ok { "All outbound/group/rule targets resolve".into() } else { "Dangling target reference".into() },
        ),
        mk_check(
            "Acyclic Graph",
            acyclic_ok,
            false,
            if acyclic_ok { "No dialer/detour/group cycles".into() } else { "Cycle detected in routing graph".into() },
        ),
        mk_check(
            "Crypto & UUID",
            crypto_ok,
            false,
            if crypto_ok { "UUIDs, WG/SS-2022 keys & port ranges valid".into() } else { "Malformed key, UUID, or port range".into() },
        ),
        mk_check(
            "DNS Policy Integrity",
            dns_ok,
            false,
            if dns_ok { "All DNS upstreams & proxies valid".into() } else { "Broken DNS server/proxy reference".into() },
        ),
        mk_check(
            "Reachability & Rules",
            unreachable_nodes.is_empty() && shadowed_rules.is_empty(),
            true,
            if unreachable_nodes.is_empty() && shadowed_rules.is_empty() {
                "All nodes reachable, zero shadowed rules".into()
            } else {
                format!("{} unreachable, {} shadowed", unreachable_nodes.len(), shadowed_rules.len())
            },
        ),
        mk_check(
            "Security Posture",
            security_warnings.is_empty() && warnings.is_empty(),
            true,
            if security_warnings.is_empty() && warnings.is_empty() {
                "Clean output".into()
            } else {
                format!("{} sec-note(s), {} warning(s)", security_warnings.len(), warnings.len())
            },
        ),
    ];

    ValidationReport {
        valid,
        format: format.to_string(),
        errors,
        warnings,
        node_count: expected_nodes,
        byte_len,
        score,
        checks,
        content_hash: fnv1a_128_hex(text.as_bytes()),
        sha256: crate::security::sha256_hex(text.as_bytes()),
        security_warnings,
        unreachable_nodes,
        shadowed_rules,
    }
}
