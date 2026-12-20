use crate::lantern::parse_custom_link;
use crate::latency::{http_proxy_get, probe_quic, socks5_http_get};
use crate::mixed::exit_pin::{
    expand_country_preference, flag_for_country, infer_country_from_text, is_loopback_host,
    region_catalog,
};
use crate::models::{CustomNode, LanternEntry, RegionalDiscoveryReport, RegionalNode};
use serde::Deserialize;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

#[derive(Debug, Clone)]
struct RawCandidate {
    protocol: String,
    host: String,
    port: u16,
    link: String,
    source: String,
    country_hint: String,
    parsed_outbound: Value,
}

#[derive(Debug, Clone)]
struct ProbedCandidate {
    raw: RawCandidate,
    ping_ms: u64,
}

#[derive(Debug, Deserialize)]
struct IpApiBatchItem {
    #[serde(default)]
    status: String,
    #[serde(rename = "countryCode", default)]
    country_code: String,
    #[serde(default)]
    city: String,
    #[serde(default)]
    isp: String,
    #[serde(default)]
    query: String,
}

fn solispirit_country_file(cc: &str) -> Option<&'static str> {
    match cc {
        "AE" => Some("United_Arab_Emirates"),
        "SA" => Some("Saudi_Arabia"),
        "DE" => Some("Germany"),
        "NL" => Some("The_Netherlands"),
        "GB" => Some("United_Kingdom"),
        "US" => Some("United_States"),
        "FR" => Some("France"),
        "CA" => Some("Canada"),
        "JP" => Some("Japan"),
        "SG" => Some("Singapore"),
        "SE" => Some("Sweden"),
        "FI" => Some("Finland"),
        "CH" => Some("Switzerland"),
        "RO" => Some("Romania"),
        _ => None,
    }
}

fn silentshsh_country_file(cc: &str) -> Option<&'static str> {
    match cc {
        "AE" => Some("AE-United-Arab-Emirates"),
        "TR" => Some("TR-Turkey"),
        "DE" => Some("DE-Germany"),
        "NL" => Some("NL-Netherlands"),
        "GB" => Some("GB-United-Kingdom"),
        "US" => Some("US-United-States"),
        "SG" => Some("SG-Singapore"),
        "JP" => Some("JP-Japan"),
        "AU" => Some("AU-Australia"),
        "FI" => Some("FI-Finland"),
        "SE" => Some("SE-Sweden"),
        "AT" => Some("AT-Austria"),
        "RO" => Some("RO-Romania"),
        _ => None,
    }
}

fn rzashakeri_supported(cc: &str) -> bool {
    matches!(
        cc,
        "AE" | "AT"
            | "CA"
            | "CH"
            | "DE"
            | "ES"
            | "FI"
            | "FR"
            | "GB"
            | "IE"
            | "IT"
            | "NL"
            | "PL"
            | "SG"
            | "US"
    )
}

fn country_keywords(cc: &str) -> &'static [&'static str] {
    match cc {
        "AE" => &["🇦🇪", "uae", "dubai", "emirates", "abudhabi", "|ae|", "_ae_", "[ae]"],
        "QA" => &["🇶🇦", "qatar", "doha", "|qa|", "_qa_", "[qa]"],
        "OM" => &["🇴🇲", "oman", "muscat", "|om|", "_om_", "[om]"],
        "SA" => &["🇸🇦", "saudi", "riyadh", "jeddah", "|sa|", "_sa_", "[sa]"],
        "BH" => &["🇧🇭", "bahrain", "manama", "|bh|", "_bh_", "[bh]"],
        "KW" => &["🇰🇼", "kuwait", "|kw|", "_kw_", "[kw]"],
        "JO" => &["🇯🇴", "jordan", "amman", "|jo|", "_jo_", "[jo]"],
        "TR" => &["🇹🇷", "turkey", "turkiye", "istanbul", "ankara", "|tr|", "_tr_", "[tr]"],
        "DE" => &["🇩🇪", "germany", "frankfurt", "berlin", "|de|", "_de_", "[de]"],
        "NL" => &["🇳🇱", "netherlands", "amsterdam", "|nl|", "_nl_", "[nl]"],
        "GB" => &["🇬🇧", "united kingdom", "london", "cardiff", "|gb|", "_gb_", "[gb]", "|uk|"],
        "US" => &["🇺🇸", "united states", "new york", "phoenix", "dallas", "|us|", "_us_", "[us]"],
        "FR" => &["🇫🇷", "france", "paris", "|fr|", "_fr_", "[fr]"],
        "SG" => &["🇸🇬", "singapore", "|sg|", "_sg_", "[sg]"],
        "JP" => &["🇯🇵", "japan", "tokyo", "osaka", "|jp|", "_jp_", "[jp]"],
        "CA" => &["🇨🇦", "canada", "toronto", "montreal", "|ca|", "_ca_", "[ca]"],
        "SE" => &["🇸🇪", "sweden", "stockholm", "|se|", "_se_", "[se]"],
        "CH" => &["🇨🇭", "switzerland", "zurich", "|ch|", "_ch_", "[ch]"],
        "FI" => &["🇫🇮", "finland", "helsinki", "|fi|", "_fi_", "[fi]"],
        "AU" => &["🇦🇺", "australia", "sydney", "|au|", "_au_", "[au]"],
        _ => &[],
    }
}

fn is_non_routable_ip(host: &str) -> bool {
    if is_loopback_host(host) {
        return true;
    }
    if let Ok(ip) = host.trim().parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(v4) => {
                v4.is_private()
                    || v4.is_link_local()
                    || v4.is_multicast()
                    || v4.is_broadcast()
                    || v4.is_documentation()
            }
            IpAddr::V6(v6) => v6.is_loopback() || v6.is_unspecified() || v6.is_multicast(),
        };
    }
    false
}

fn protocol_priority(proto: &str) -> u8 {
    match proto {
        "vless" | "trojan" | "hysteria2" | "tuic" => 0,
        "vmess" | "shadowsocks" | "ss" | "hysteria" => 1,
        "socks5" => 2,
        "https" | "http" => 3,
        _ => 4,
    }
}

fn clean_raw_v2ray_line(raw: &str) -> String {
    raw.trim()
        .replace("&amp;", "&")
        .replace("\\u0026", "&")
        .to_string()
}

fn push_parsed_link(
    out: &mut Vec<RawCandidate>,
    seen: &mut HashSet<(String, String, u16)>,
    line: &str,
    source: &str,
    default_cc: &str,
) {
    let cleaned = clean_raw_v2ray_line(line);
    if cleaned.is_empty() || cleaned.starts_with('#') {
        return;
    }
    if let Ok(cn) = parse_custom_link(&cleaned) {
        let proto = cn.protocol.to_ascii_lowercase();
        if !matches!(
            proto.as_str(),
            "vless" | "vmess" | "trojan" | "shadowsocks" | "hysteria2" | "hysteria" | "tuic" | "socks5" | "http" | "https"
        ) {
            return;
        }
        if cn.port == 0 || is_non_routable_ip(&cn.host) {
            return;
        }
        let key = (proto.clone(), cn.host.to_ascii_lowercase(), cn.port);
        if !seen.insert(key) {
            return;
        }
        let Some(ob) = cn.parsed_outbound else {
            return;
        };
        let inferred = infer_country_from_text(&cn.name)
            .map(|(cc, _, _)| cc)
            .unwrap_or_default();
        let country_hint = if !inferred.is_empty() {
            inferred
        } else {
            default_cc.to_string()
        };
        out.push(RawCandidate {
            protocol: proto,
            host: cn.host,
            port: cn.port,
            link: cn.link,
            source: source.to_string(),
            country_hint,
            parsed_outbound: ob,
        });
    }
}

pub async fn fetch_first_working_text(client: &reqwest::Client, urls: &[String]) -> Option<String> {
    const MAX_MIRROR_BYTES: usize = 5 * 1024 * 1024;
    if urls.is_empty() {
        return None;
    }
    let mut set = JoinSet::new();
    for u in urls {
        let u_owned = u.clone();
        let c = client.clone();
        set.spawn(async move {
            let (validated, addrs) = crate::lantern::validate_and_resolve_external_url(&u_owned).await.ok()?;
            let host = validated
                .host_str()?
                .trim_start_matches('[')
                .trim_end_matches(']')
                .to_string();
            let req_client = if host.parse::<std::net::IpAddr>().is_err() && !addrs.is_empty() {
                reqwest::Client::builder()
                    .connect_timeout(Duration::from_secs(6))
                    .timeout(Duration::from_secs(12))
                    .redirect(reqwest::redirect::Policy::none())
                    .resolve_to_addrs(&host, &addrs)
                    .user_agent(concat!("Echelon/", env!("CARGO_PKG_VERSION")))
                    .build()
                    .ok()?
            } else {
                c
            };
            let mut resp = req_client.get(validated).send().await.ok()?;
            if !resp.status().is_success() {
                return None;
            }
            if let Some(len) = resp.content_length() {
                if len as usize > MAX_MIRROR_BYTES {
                    return None;
                }
            }
            let mut buf = Vec::new();
            while let Ok(Some(chunk)) = resp.chunk().await {
                if buf.len() + chunk.len() > MAX_MIRROR_BYTES {
                    return None;
                }
                buf.extend_from_slice(&chunk);
            }
            let txt = String::from_utf8_lossy(&buf).into_owned();
            if txt.trim().is_empty() {
                None
            } else {
                Some(txt)
            }
        });
    }
    while let Some(res) = set.join_next().await {
        if let Ok(Some(txt)) = res {
            set.abort_all();
            return Some(txt);
        }
    }
    None
}

fn github_cdn_mirrors(repo: &str, path: &str) -> Vec<String> {
    vec![
        format!("https://cdn.jsdelivr.net/gh/{repo}@main/{path}"),
        format!("https://fastly.jsdelivr.net/gh/{repo}@main/{path}"),
        format!("https://testingcf.jsdelivr.net/gh/{repo}@main/{path}"),
        format!("https://raw.githubusercontent.com/{repo}/main/{path}"),
    ]
}

async fn fetch_country_candidates(
    client: &reqwest::Client,
    cc: &str,
) -> (Vec<RawCandidate>, Vec<String>) {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut sources_used = Vec::new();

    // 1. SoliSpirit country list (4 CDN mirrors)
    let solispirit_fut = async {
        let Some(fname) = solispirit_country_file(cc) else {
            return Vec::new();
        };
        let urls = github_cdn_mirrors("SoliSpirit/v2ray-configs", &format!("Countries/{fname}.txt"));
        fetch_first_working_text(client, &urls)
            .await
            .map(|t| t.lines().take(60).map(str::to_string).collect())
            .unwrap_or_default()
    };

    // 2. rzashakeri country list (4 CDN mirrors)
    let rz_fut = async {
        if !rzashakeri_supported(cc) {
            return Vec::new();
        }
        let urls = github_cdn_mirrors("rzashakeri/v2ray-configs", &format!("configs/countries/{cc}.txt"));
        fetch_first_working_text(client, &urls)
            .await
            .map(|t| t.lines().take(50).map(str::to_string).collect())
            .unwrap_or_default()
    };

    // 3. silentshsh country list (4 CDN mirrors)
    let silent_fut = async {
        let Some(fname) = silentshsh_country_file(cc) else {
            return Vec::new();
        };
        let urls = github_cdn_mirrors("silentshsh/free-v2ray-configs-by-country", &format!("{fname}.txt"));
        fetch_first_working_text(client, &urls)
            .await
            .map(|t| t.lines().take(50).map(str::to_string).collect())
            .unwrap_or_default()
    };

    // 4. Proxifly JSON (socks5/http/https via 4 CDN mirrors)
    let proxifly_fut = async {
        let urls = github_cdn_mirrors("proxifly/free-proxy-list", &format!("proxies/countries/{cc}/data.json"));
        let mut items: Vec<(String, String, u16)> = Vec::new();
        if let Some(txt) = fetch_first_working_text(client, &urls).await {
            if let Ok(arr) = serde_json::from_str::<Vec<Value>>(&txt) {
                for x in arr.into_iter().take(40) {
                    let proto = x
                        .get("protocol")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_ascii_lowercase();
                    if !matches!(proto.as_str(), "socks5" | "http" | "https") {
                        continue;
                    }
                    let ip = x.get("ip").and_then(|v| v.as_str()).unwrap_or("").trim();
                    let port = x.get("port").and_then(|v| v.as_u64()).unwrap_or(0) as u16;
                    if !ip.is_empty() && port > 0 {
                        items.push((proto, ip.to_string(), port));
                    }
                }
            }
        }
        items
    };

    // 5. Geonode JSON (socks5/http/https only)
    let geonode_fut = async {
        let url = format!(
            "https://proxylist.geonode.com/api/proxy-list?country={cc}&limit=25&page=1&sort_by=lastChecked&sort_type=desc"
        );
        let mut items: Vec<(String, String, u16, String)> = Vec::new();
        if let Ok(resp) = client.get(&url).send().await {
            if resp.status().is_success() {
                if let Ok(v) = resp.json::<Value>().await {
                    if let Some(arr) = v.get("data").and_then(|d| d.as_array()) {
                        for x in arr {
                            let ip = x.get("ip").and_then(|v| v.as_str()).unwrap_or("").trim();
                            let port = x
                                .get("port")
                                .and_then(|v| v.as_str().and_then(|s| s.parse::<u16>().ok()).or_else(|| v.as_u64().map(|n| n as u16)))
                                .unwrap_or(0);
                            let city = x.get("city").and_then(|v| v.as_str()).unwrap_or("").to_string();
                            if ip.is_empty() || port == 0 {
                                continue;
                            }
                            if let Some(protos) = x.get("protocols").and_then(|p| p.as_array()) {
                                for p in protos {
                                    let ps = p.as_str().unwrap_or("").to_ascii_lowercase();
                                    if matches!(ps.as_str(), "socks5" | "http" | "https") {
                                        items.push((ps, ip.to_string(), port, city.clone()));
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        items
    };

    // 6. ProxyScrape v4 JSON (socks5/http/https only)
    let proxyscrape_fut = async {
        let url = format!(
            "https://api.proxyscrape.com/v4/free-proxy-list/get?request=display_proxies&country={cc}&format=json&timeout=5000"
        );
        let mut items: Vec<(String, String, u16)> = Vec::new();
        if let Ok(resp) = client.get(&url).send().await {
            if resp.status().is_success() {
                if let Ok(v) = resp.json::<Value>().await {
                    if let Some(arr) = v.get("proxies").and_then(|d| d.as_array()) {
                        for x in arr.into_iter().take(25) {
                            let proto = x
                                .get("protocol")
                                .and_then(|v| v.as_str())
                                .unwrap_or("")
                                .to_ascii_lowercase();
                            if !matches!(proto.as_str(), "socks5" | "http" | "https") {
                                continue;
                            }
                            let ip = x.get("ip").and_then(|v| v.as_str()).unwrap_or("").trim();
                            let port = x.get("port").and_then(|v| v.as_u64()).unwrap_or(0) as u16;
                            if !ip.is_empty() && port > 0 {
                                items.push((proto, ip.to_string(), port));
                            }
                        }
                    }
                }
            }
        }
        items
    };

    let (sol_lines, rz_lines, silent_lines, pf_items, gn_items, ps_items) = tokio::join!(
        solispirit_fut,
        rz_fut,
        silent_fut,
        proxifly_fut,
        geonode_fut,
        proxyscrape_fut
    );

    if !sol_lines.is_empty() {
        sources_used.push("SoliSpirit".into());
        for line in sol_lines {
            push_parsed_link(&mut out, &mut seen, &line, "SoliSpirit", cc);
        }
    }
    if !rz_lines.is_empty() {
        sources_used.push("rzashakeri".into());
        for line in rz_lines {
            push_parsed_link(&mut out, &mut seen, &line, "rzashakeri", cc);
        }
    }
    if !silent_lines.is_empty() {
        sources_used.push("silentshsh".into());
        for line in silent_lines {
            push_parsed_link(&mut out, &mut seen, &line, "silentshsh", cc);
        }
    }
    if !pf_items.is_empty() {
        sources_used.push("Proxifly".into());
        for (proto, ip, port) in pf_items {
            let link = format!("{proto}://{ip}:{port}#{cc}-{proto}");
            push_parsed_link(&mut out, &mut seen, &link, "Proxifly", cc);
        }
    }
    if !gn_items.is_empty() {
        sources_used.push("Geonode".into());
        for (proto, ip, port, city) in gn_items {
            let tag = if city.is_empty() {
                format!("{cc}-{proto}")
            } else {
                format!("{cc}-{city}")
            };
            let link = format!("{proto}://{ip}:{port}#{tag}");
            push_parsed_link(&mut out, &mut seen, &link, "Geonode", cc);
        }
    }
    if !ps_items.is_empty() {
        sources_used.push("ProxyScrape".into());
        for (proto, ip, port) in ps_items {
            let link = format!("{proto}://{ip}:{port}#{cc}-{proto}");
            push_parsed_link(&mut out, &mut seen, &link, "ProxyScrape", cc);
        }
    }

    // 7. If few encrypted V2Ray candidates were found (e.g. QA, OM, SA, BH, KW, TR), scan barry-far & mahdibland aggregators via multi-CDN mirrors
    let encrypted_count = out
        .iter()
        .filter(|c| protocol_priority(&c.protocol) <= 1)
        .count();
    let kws = country_keywords(cc);
    if encrypted_count < 4 && !kws.is_empty() {
        let bf_urls = github_cdn_mirrors("barry-far/V2ray-Config", "All_Configs_Sub.txt");
        let mut matched = 0usize;
        if let Some(txt) = fetch_first_working_text(&client, &bf_urls).await {
            for line in txt.lines() {
                let lower = line.to_ascii_lowercase();
                if kws.iter().any(|kw| line.contains(kw) || lower.contains(kw)) {
                    push_parsed_link(&mut out, &mut seen, line, "barry-far", cc);
                    matched += 1;
                    if matched >= 25 {
                        break;
                    }
                }
            }
            if matched > 0 {
                sources_used.push("barry-far".into());
            }
        }
        if matched < 16 {
            let mb_urls = github_cdn_mirrors("mahdibland/V2RayAggregator", "sub/sub_merge.txt");
            if let Some(txt) = fetch_first_working_text(&client, &mb_urls).await {
                let mut mb_matched = 0usize;
                for line in txt.lines() {
                    let lower = line.to_ascii_lowercase();
                    if kws.iter().any(|kw| line.contains(kw) || lower.contains(kw)) {
                        push_parsed_link(&mut out, &mut seen, line, "mahdibland", cc);
                        mb_matched += 1;
                        if mb_matched >= 20 {
                            break;
                        }
                    }
                }
                if mb_matched > 0 {
                    sources_used.push("mahdibland".into());
                }
            }
        }
    }

    out.sort_by_key(|c| protocol_priority(&c.protocol));
    (out, sources_used)
}

async fn probe_candidate(c: RawCandidate) -> Option<ProbedCandidate> {
    let t0 = Instant::now();
    let proto = c.protocol.as_str();
    match proto {
        "socks5" => {
            match socks5_http_get(&c.host, c.port, "cp.cloudflare.com", 80, "/generate_204", 3200).await {
                Ok((status, _, elapsed_ms)) if status == 204 || status == 200 => Some(ProbedCandidate {
                    raw: c,
                    ping_ms: elapsed_ms.max(1),
                }),
                _ => None,
            }
        }
        "http" | "https" => {
            match http_proxy_get(&c.host, c.port, "cp.cloudflare.com", 80, "/generate_204", 3200).await {
                Ok((status, _, elapsed_ms)) if status == 204 || status == 200 => Some(ProbedCandidate {
                    raw: c,
                    ping_ms: elapsed_ms.max(1),
                }),
                _ => None,
            }
        }
        "hysteria2" | "hysteria" | "tuic" => match probe_quic(&c.host, c.port, 2500).await {
            Ok(ms) => Some(ProbedCandidate {
                raw: c,
                ping_ms: ms.max(1),
            }),
            Err(_) => None,
        },
        _ => {
            // VLESS / VMess / Trojan / Shadowsocks direct TCP handshake RTT check
            let addr = format!("{}:{}", c.host, c.port);
            let tmo = if crate::latency::is_harsh_network_mode() {
                3400
            } else {
                2600
            };
            if crate::latency::connect_tcp_probe(
                &addr,
                tmo,
                crate::latency::is_direct_probe_bypass(),
            )
            .await
            .is_ok()
            {
                Some(ProbedCandidate {
                    raw: c,
                    ping_ms: (t0.elapsed().as_millis() as u64).max(1),
                })
            } else {
                None
            }
        }
    }
}

async fn resolve_ipv4_for_geoip(host: &str) -> Option<String> {
    let addrs = crate::latency::resolve_host_unpoisoned(
        host.trim(),
        443,
        crate::latency::is_direct_probe_bypass(),
    )
    .await;
    for sa in addrs {
        if sa.is_ipv4() {
            return Some(sa.ip().to_string());
        }
    }
    None
}

async fn batch_geoip_lookup(
    client: &reqwest::Client,
    hosts: &[String],
) -> HashMap<String, IpApiBatchItem> {
    let mut host_to_ip: HashMap<String, String> = HashMap::new();
    let mut unique_ips: Vec<String> = Vec::new();
    let mut seen_ip = HashSet::new();

    let dns_sem = Arc::new(Semaphore::new(32));
    let mut dns_set = JoinSet::new();
    for h in hosts.iter().take(50) {
        let host = h.clone();
        let permit_sem = dns_sem.clone();
        dns_set.spawn(async move {
            let _p = permit_sem.acquire().await.ok()?;
            let ip = resolve_ipv4_for_geoip(&host).await?;
            Some((host, ip))
        });
    }
    while let Some(res) = dns_set.join_next().await {
        if let Ok(Some((h, ip))) = res {
            host_to_ip.insert(h, ip.clone());
            if seen_ip.insert(ip.clone()) {
                unique_ips.push(ip);
            }
        }
    }

    let mut ip_info: HashMap<String, IpApiBatchItem> = HashMap::new();
    if unique_ips.is_empty() {
        return ip_info;
    }
    if let Ok(resp) = client
        .post("http://ip-api.com/batch?fields=status,countryCode,city,isp,query")
        .json(&unique_ips)
        .send()
        .await
    {
        if resp.status().is_success() {
            if let Ok(items) = resp.json::<Vec<IpApiBatchItem>>().await {
                for item in items {
                    if item.status == "success" && !item.query.is_empty() {
                        ip_info.insert(item.query.clone(), item);
                    }
                }
            }
        }
    }

    if ip_info.is_empty() {
        let geo_sem = Arc::new(Semaphore::new(12));
        let mut geo_set = JoinSet::new();
        for ip in unique_ips.iter().take(12).cloned() {
            let c = client.clone();
            let sem_c = geo_sem.clone();
            geo_set.spawn(async move {
                let _p = sem_c.acquire().await.ok()?;
                let resp = c.get(format!("https://ipwho.is/{ip}")).send().await.ok()?;
                if !resp.status().is_success() {
                    return None;
                }
                let v = resp.json::<Value>().await.ok()?;
                if v.get("success").and_then(|b| b.as_bool()) != Some(true) {
                    return None;
                }
                let cc = v
                    .get("country_code")
                    .and_then(|s| s.as_str())
                    .unwrap_or("")
                    .to_string();
                if cc.is_empty() {
                    return None;
                }
                let city = v.get("city").and_then(|s| s.as_str()).unwrap_or("").to_string();
                let isp = v
                    .get("connection")
                    .and_then(|c| c.get("isp"))
                    .and_then(|s| s.as_str())
                    .unwrap_or("")
                    .to_string();
                Some((
                    ip.clone(),
                    IpApiBatchItem {
                        status: "success".into(),
                        country_code: cc,
                        city,
                        isp,
                        query: ip,
                    },
                ))
            });
        }
        while let Some(res) = geo_set.join_next().await {
            if let Ok(Some((ip, item))) = res {
                ip_info.insert(ip, item);
            }
        }
    }

    let mut out = HashMap::new();
    for (host, ip) in host_to_ip {
        if let Some(item) = ip_info.get(&ip) {
            out.insert(
                host,
                IpApiBatchItem {
                    status: item.status.clone(),
                    country_code: item.country_code.clone(),
                    city: item.city.clone(),
                    isp: item.isp.clone(),
                    query: item.query.clone(),
                },
            );
        }
    }
    out
}

pub async fn discover_regional_servers(
    target: &str,
    max_results: usize,
) -> RegionalDiscoveryReport {
    discover_regional_servers_with_feed_proxy(target, max_results, None).await
}

pub async fn discover_regional_servers_with_feed_proxy(
    target: &str,
    max_results: usize,
    feed_proxy_url: Option<&str>,
) -> RegionalDiscoveryReport {
    let started = Instant::now();
    let norm = target.trim().to_ascii_uppercase();
    let is_region_query = norm.starts_with("REGION:")
        || region_catalog()
            .iter()
            .any(|g| g.id.eq_ignore_ascii_case(&norm));

    let target_countries: Vec<String> = if norm.is_empty() {
        vec!["AE".into()]
    } else if is_region_query {
        expand_country_preference(&norm)
    } else {
        vec![norm.clone()]
    };

    let client = if let Some(p_url) = feed_proxy_url.map(str::trim).filter(|s| !s.is_empty()) {
        let mut b = reqwest::Client::builder()
            .timeout(Duration::from_secs(12))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!("Echelon/", env!("CARGO_PKG_VERSION")));
        if crate::lantern::validate_local_proxy_url(p_url).is_ok() {
            if let Ok(px) = reqwest::Proxy::all(p_url) {
                b = b.proxy(px);
            }
        }
        b.build().unwrap_or_else(|_| reqwest::Client::new())
    } else {
        crate::latency::build_probe_http_client(10_000, crate::latency::is_direct_probe_bypass())
    };

    let mut all_candidates: Vec<RawCandidate> = Vec::new();
    let mut sources_set: HashSet<String> = HashSet::new();
    let mut seen_global: HashSet<(String, String, u16)> = HashSet::new();

    let per_country_cap = if target_countries.len() > 1 { 15 } else { 40 };
    let cc_sem = Arc::new(Semaphore::new(8));
    let mut cc_set = JoinSet::new();
    for cc in &target_countries {
        let cc_owned = cc.clone();
        let c = client.clone();
        let sem_c = cc_sem.clone();
        cc_set.spawn(async move {
            let _p = sem_c.acquire().await.ok();
            fetch_country_candidates(&c, &cc_owned).await
        });
    }
    while let Some(res) = cc_set.join_next().await {
        if let Ok((cands, srcs)) = res {
            for s in srcs {
                sources_set.insert(s);
            }
            for c in cands.into_iter().take(per_country_cap) {
                let key = (c.protocol.clone(), c.host.to_ascii_lowercase(), c.port);
                if seen_global.insert(key) {
                    all_candidates.push(c);
                }
            }
        }
    }

    let fetched_candidates = all_candidates.len();
    let probe_pool: Vec<RawCandidate> = all_candidates.into_iter().take(80).collect();
    let probed_candidates = probe_pool.len();

    let sem = Arc::new(Semaphore::new(48));
    let mut handles = Vec::with_capacity(probe_pool.len());
    for cand in probe_pool {
        let permit = sem.clone();
        handles.push(tokio::spawn(async move {
            let _p = permit.acquire().await.ok()?;
            probe_candidate(cand).await
        }));
    }

    let mut alive: Vec<ProbedCandidate> = Vec::new();
    for h in handles {
        if let Ok(Some(ok)) = h.await {
            alive.push(ok);
        }
    }
    let alive_count = alive.len();

    let alive_hosts: Vec<String> = alive.iter().map(|a| a.raw.host.clone()).collect();
    let geo_map = batch_geoip_lookup(&client, &alive_hosts).await;
    let geo_service_ok = !geo_map.is_empty();
    let target_set: HashSet<String> = target_countries.iter().cloned().collect();
    let now = chrono::Utc::now().to_rfc3339();

    let mut nodes: Vec<RegionalNode> = Vec::new();
    let mut verified_exact = 0usize;

    for item in alive {
        let geo = geo_map.get(&item.raw.host);
        let (cc, city, isp, geo_verified) = if let Some(g) = geo {
            let gcc = g.country_code.trim().to_ascii_uppercase();
            if !gcc.is_empty() {
                (gcc, g.city.clone(), g.isp.clone(), true)
            } else {
                (item.raw.country_hint.clone(), String::new(), String::new(), false)
            }
        } else {
            (item.raw.country_hint.clone(), String::new(), String::new(), false)
        };

        // Strict honesty: for single-country queries, drop verified mismatches so DE never pretends to be AE
        if !is_region_query && geo_verified && !target_set.contains(&cc) {
            continue;
        }
        if target_set.contains(&cc) && geo_verified {
            verified_exact += 1;
        }

        let flag = flag_for_country(&cc);
        let loc_label = if !city.trim().is_empty() {
            city.clone()
        } else {
            item.raw.protocol.to_ascii_uppercase()
        };
        let clean_name = format!(
            "Regional | {flag} {cc} · {loc_label} ({}ms)",
            item.ping_ms
        );
        let id = format!(
            "reg-{}-{}-{}",
            cc.to_ascii_lowercase(),
            item.raw.host.replace(':', "_"),
            item.raw.port
        );

        nodes.push(RegionalNode {
            id,
            name: clean_name,
            protocol: item.raw.protocol,
            host: item.raw.host,
            port: item.raw.port,
            country_code: cc,
            flag,
            city,
            isp,
            link: item.raw.link,
            source: item.raw.source,
            ping_ms: Some(item.ping_ms),
            geo_verified,
            checked_at: now.clone(),
            parsed_outbound: Some(item.raw.parsed_outbound),
        });
    }

    nodes.sort_by_key(|n| {
        (
            if n.geo_verified { 0u8 } else { 1u8 },
            protocol_priority(&n.protocol),
            n.ping_ms.unwrap_or(9999),
        )
    });
    let cap = max_results.clamp(1, 40);
    nodes.truncate(cap);

    let mut sources_used: Vec<String> = sources_set.into_iter().collect();
    sources_used.sort();

    let note = if nodes.is_empty() {
        format!(
            "Probed {probed_candidates} candidates for {norm}, 0 live verified servers responded right now. Try another Gulf/MENA sibling or import a subscription."
        )
    } else if !geo_service_ok {
        format!(
            "Found {} live {} server(s) (GeoIP batch lookup unavailable; tagged by country feed).",
            nodes.len(),
            norm
        )
    } else {
        format!(
            "Discovered {} live verified server(s) for {} ({verified_exact} GeoIP-confirmed).",
            nodes.len(),
            norm
        )
    };

    RegionalDiscoveryReport {
        ok: !nodes.is_empty(),
        requested: norm,
        target_countries,
        fetched_candidates,
        probed_candidates,
        alive_count,
        verified_exact,
        sources_used,
        nodes,
        note,
        elapsed_ms: started.elapsed().as_millis() as u64,
    }
}

pub fn regional_node_to_custom(n: &RegionalNode) -> CustomNode {
    let parsed_outbound = n.parsed_outbound.clone().or_else(|| {
        parse_custom_link(&n.link)
            .ok()
            .and_then(|c| c.parsed_outbound)
    });
    CustomNode {
        id: n.id.clone(),
        name: n.name.clone(),
        protocol: n.protocol.clone(),
        host: n.host.clone(),
        port: n.port,
        link: n.link.clone(),
        enabled: true,
        parsed_outbound,
        added_at: n.checked_at.clone(),
        sub_id: None,
        entry_proxy: None,
    }
}

pub fn regional_node_to_lantern_entry(n: &RegionalNode) -> LanternEntry {
    let raw_outbound = n.parsed_outbound.clone().or_else(|| {
        parse_custom_link(&n.link)
            .ok()
            .and_then(|c| c.parsed_outbound)
    });
    LanternEntry {
        tag: n.id.clone(),
        kind: "regional".into(),
        name: n.name.clone(),
        protocol: n.protocol.clone(),
        host: n.host.clone(),
        port: n.port.to_string(),
        country_code: n.country_code.clone(),
        country_name: if n.city.is_empty() {
            n.country_code.clone()
        } else {
            format!("{} · {}", n.country_code, n.city)
        },
        flag: n.flag.clone(),
        city: n.city.clone(),
        link: n.link.clone(),
        raw_outbound,
    }
}
