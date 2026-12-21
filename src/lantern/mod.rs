use crate::mixed::exit_pin::{flag_for_country, infer_country_from_text};
use crate::models::{CustomNode, LanternEntry, LanternPayload, LanternRadianceAccount};
use crate::sync_util::{read_unpoison, write_unpoison};
use base64::{engine::general_purpose, Engine as _};
use chrono::Utc;
use rand::Rng;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::RwLock;
use std::time::{Duration, Instant};
use uuid::Uuid;

pub const LANTERN_ORIGIN: &str = "https://lantern.darkpx.workers.dev";
pub const LANTERN_PRO_API: &str = "https://api.getiantem.org";
pub const LANTERN_RADIANCE_ENDPOINTS: &[&str] = &[
    "https://df.iantem.io/api/v1/config-new",
    "https://df.getiantem.org/api/v1/config-new",
    "https://df.dcdn.getiantem.org/api/v1/config-new",
];
const LANTERN_CACHE_TTL_SECS: u64 = 600;
const MAX_SUB_BYTES: usize = 5 * 1024 * 1024;

fn is_forbidden_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_broadcast()
                || o[0] == 0
                || o[0] >= 240
                || (o[0] == 100 && (64..=127).contains(&o[1]))
                || (o[0] == 192 && o[1] == 0 && o[2] == 0)
                || (o[0] == 192 && o[1] == 0 && o[2] == 2)
                || (o[0] == 198 && (18..=19).contains(&o[1]))
                || (o[0] == 198 && o[1] == 51 && o[2] == 100)
                || (o[0] == 203 && o[1] == 0 && o[2] == 113)
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_forbidden_ip(IpAddr::V4(v4));
            }
            let seg = v6.segments();
            // Deprecated IPv4-compatible IPv6 (::a.b.c.d)
            if seg[0] == 0 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0 && seg[4] == 0 && seg[5] == 0 {
                if seg[6] == 0 && seg[7] <= 1 {
                    return true;
                }
                let embedded = std::net::Ipv4Addr::new(
                    (seg[6] >> 8) as u8,
                    (seg[6] & 0xff) as u8,
                    (seg[7] >> 8) as u8,
                    (seg[7] & 0xff) as u8,
                );
                return is_forbidden_ip(IpAddr::V4(embedded));
            }
            // 6to4 (2002::/16) wrapping IPv4 in segments 1..3
            if seg[0] == 0x2002 {
                let embedded = std::net::Ipv4Addr::new(
                    (seg[1] >> 8) as u8,
                    (seg[1] & 0xff) as u8,
                    (seg[2] >> 8) as u8,
                    (seg[2] & 0xff) as u8,
                );
                return is_forbidden_ip(IpAddr::V4(embedded));
            }
            // Teredo (2001:0000::/32)
            if seg[0] == 0x2001 && seg[1] == 0x0000 {
                return true;
            }
            // Documentation prefix 2001:db8::/32
            if seg[0] == 0x2001 && seg[1] == 0x0db8 {
                return true;
            }
            // NAT64 64:ff9b::/96 wrapping embedded IPv4
            if seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2] == 0 && seg[3] == 0 && seg[4] == 0 && seg[5] == 0 {
                let embedded = std::net::Ipv4Addr::new(
                    (seg[6] >> 8) as u8,
                    (seg[6] & 0xff) as u8,
                    (seg[7] >> 8) as u8,
                    (seg[7] & 0xff) as u8,
                );
                return is_forbidden_ip(IpAddr::V4(embedded));
            }
            let seg0 = seg[0];
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (seg0 & 0xfe00) == 0xfc00
                || (seg0 & 0xffc0) == 0xfe80
        }
    }
}

pub fn validate_external_url_syntax(raw: &str) -> Result<reqwest::Url, String> {
    let url = reqwest::Url::parse(raw.trim()).map_err(|e| format!("Invalid URL: {e}"))?;
    match url.scheme() {
        "http" | "https" => {}
        s => return Err(format!("Unsupported URL scheme '{s}'; only http/https allowed")),
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("Embedded credentials in external URL are not allowed".into());
    }
    let host = url.host_str().ok_or("URL missing host")?.trim();
    if host.contains('%') {
        return Err(format!("Blocked IPv6 zone identifier in host '{host}'"));
    }
    // Strip trailing DNS root dot(s) so `localhost.` cannot bypass checks
    let lower = host.trim_end_matches('.').to_ascii_lowercase();
    if lower.is_empty()
        || lower == "localhost"
        || lower.ends_with(".localhost")
        || lower.ends_with(".local")
        || lower.ends_with(".localdomain")
        || lower.ends_with(".internal")
        || lower.ends_with(".intranet")
        || lower.ends_with(".corp")
        || lower.ends_with(".lan")
        || lower.ends_with(".home.arpa")
        || lower == "nip.io"
        || lower.ends_with(".nip.io")
        || lower == "sslip.io"
        || lower.ends_with(".sslip.io")
        || lower == "xip.io"
        || lower.ends_with(".xip.io")
        || lower == "localtest.me"
        || lower.ends_with(".localtest.me")
        || lower == "lvh.me"
        || lower.ends_with(".lvh.me")
        || lower == "vcap.me"
        || lower.ends_with(".vcap.me")
        || lower == "metadata"
        || lower == "instance-data"
        || lower == "metadata.google.internal"
        || lower == "metadata.azure.com"
    {
        return Err(format!("Blocked internal or rebinding host '{host}'"));
    }
    // reqwest::Url::parse canonicalizes decimal/hex/octal/shorthand IPv4 in url.host_str()
    // which is validated below via clean_host.parse::<IpAddr>().
    if let Some(port) = url.port() {
        if matches!(
            port,
            22 | 23
                | 25
                | 53
                | 110
                | 135
                | 137
                | 138
                | 139
                | 143
                | 445
                | 587
                | 1433
                | 1521
                | 2049
                | 2375
                | 2376
                | 3306
                | 3389
                | 5432
                | 5900
                | 6379
                | 9200
                | 11211
                | 27017
        ) {
            return Err(format!("Blocked sensitive service port {port}"));
        }
    }
    let clean_host = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = clean_host.parse::<IpAddr>() {
        if is_forbidden_ip(ip) {
            return Err(format!("Blocked private/loopback IP '{ip}'"));
        }
    }
    Ok(url)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FetchSecurityPolicy {
    DirectPinned,
    ProxyPinned,
}

pub async fn resolve_and_validate_with_resolver<F, Fut>(
    raw: &str,
    timeout_dur: Duration,
    resolver: F,
) -> Result<(reqwest::Url, Vec<SocketAddr>), String>
where
    F: FnOnce(String, u16) -> Fut,
    Fut: std::future::Future<Output = Result<Vec<SocketAddr>, String>>,
{
    let url = validate_external_url_syntax(raw)?;
    let host = url.host_str().ok_or("URL missing host")?.trim();
    let port = url.port_or_known_default().unwrap_or(443);
    let clean_host = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = clean_host.parse::<IpAddr>() {
        return Ok((url, vec![SocketAddr::new(ip, port)]));
    }
    let addrs = tokio::time::timeout(timeout_dur, resolver(clean_host.to_string(), port))
        .await
        .map_err(|_| format!("DNS resolution timed out for '{host}'"))??;
    if addrs.is_empty() {
        return Err(format!("Host '{host}' resolved to no addresses"));
    }
    for addr in &addrs {
        if is_forbidden_ip(addr.ip()) {
            return Err(format!("Blocked host '{host}' resolving to private IP {}", addr.ip()));
        }
    }
    Ok((url, addrs))
}

pub async fn validate_and_resolve_external_url(raw: &str) -> Result<(reqwest::Url, Vec<SocketAddr>), String> {
    resolve_and_validate_with_resolver(raw, Duration::from_secs(5), |host, port| async move {
        let iter = tokio::net::lookup_host((host.as_str(), port))
            .await
            .map_err(|e| format!("DNS resolution failed for '{host}': {e}"))?;
        Ok(iter.collect())
    })
    .await
}

pub async fn validate_external_url(raw: &str) -> Result<reqwest::Url, String> {
    let (url, _) = validate_and_resolve_external_url(raw).await?;
    Ok(url)
}

/// Validates an optional local proxy URL used for fetching chained subscriptions.
/// Only loopback `http://` or `socks5://` endpoints are permitted.
/// `socks5h://` is explicitly rejected because it delegates DNS resolution remotely,
/// bypassing client-side SSRF validation and IP pinning.
pub fn validate_local_proxy_url(raw: &str) -> Result<reqwest::Url, String> {
    let url = reqwest::Url::parse(raw.trim()).map_err(|e| format!("Invalid proxy URL: {e}"))?;
    match url.scheme() {
        "http" | "socks5" => {}
        "socks5h" => {
            return Err(
                "Proxy scheme 'socks5h' delegates DNS remotely and bypasses SSRF IP pinning; use 'socks5://' (client-pinned DNS) or 'http://' instead"
                    .into(),
            );
        }
        s => return Err(format!("Unsupported proxy scheme '{s}'; only http/socks5 allowed")),
    }
    let host = url
        .host_str()
        .ok_or("Proxy URL missing host")?
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    if !matches!(host.as_str(), "127.0.0.1" | "::1" | "localhost") {
        return Err(format!("Proxy URL host '{host}' must be loopback (127.0.0.1 / localhost / ::1)"));
    }
    Ok(url)
}

/// Rewrites an `http://` target URL to a validated numeric IP address while preserving
/// the original `Host[:port]` header so an HTTP proxy never performs remote DNS resolution.
pub fn rewrite_http_url_for_pinned_proxy(
    url: &reqwest::Url,
    pinned: SocketAddr,
) -> Result<(reqwest::Url, String), String> {
    if url.scheme() != "http" {
        return Err("Only http:// targets may be rewritten for pinned HTTP proxy transport".into());
    }
    if is_forbidden_ip(pinned.ip()) {
        return Err(format!("Refusing to pin HTTP proxy target to forbidden IP {}", pinned.ip()));
    }
    let orig_host = url.host_str().ok_or("URL missing host")?.trim();
    let host_hdr = match url.port() {
        Some(p) if p != 80 => format!("{orig_host}:{p}"),
        _ => orig_host.to_string(),
    };
    let mut rewritten = url.clone();
    let ip_str = match pinned.ip() {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => format!("[{v6}]"),
    };
    rewritten
        .set_host(Some(&ip_str))
        .map_err(|e| format!("Failed pinning HTTP proxy URL host: {e}"))?;
    Ok((rewritten, host_hdr))
}

/// Rejects binary executables, media, archives, and bare HTML error pages from subscription fetches.
pub fn validate_subscription_payload(content_type: Option<&str>, bytes: &[u8]) -> Result<(), String> {
    if let Some(ct) = content_type {
        let lower = ct.trim().to_ascii_lowercase();
        let mime = lower.split(';').next().unwrap_or("").trim();
        if mime.starts_with("image/")
            || mime.starts_with("video/")
            || mime.starts_with("audio/")
            || mime.starts_with("font/")
            || matches!(
                mime,
                "application/pdf"
                    | "application/zip"
                    | "application/gzip"
                    | "application/x-gzip"
                    | "application/x-msdownload"
                    | "application/x-executable"
                    | "application/vnd.microsoft.portable-executable"
            )
        {
            return Err(format!("Disallowed subscription Content-Type '{mime}'"));
        }
    }
    if bytes.starts_with(b"MZ")
        || bytes.starts_with(b"\x7fELF")
        || bytes.starts_with(b"%PDF")
        || bytes.starts_with(b"\x89PNG")
        || bytes.starts_with(b"PK\x03\x04")
        || bytes.starts_with(b"\x1f\x8b")
    {
        return Err("Subscription response appears to be binary content".into());
    }
    let head = String::from_utf8_lossy(&bytes[..bytes.len().min(512)]).to_ascii_lowercase();
    if (head.contains("<!doctype html") || head.contains("<html"))
        && !bytes.windows(3).any(|w| w == b"://")
        && !head.contains("proxies:")
    {
        return Err("Subscription URL returned an HTML page instead of proxy config".into());
    }
    Ok(())
}

pub struct LanternClient {
    http: reqwest::Client,
    cache: RwLock<HashMap<String, (LanternPayload, Instant)>>,
    fetch_lock: tokio::sync::Mutex<()>,
    radiance_account: RwLock<Option<LanternRadianceAccount>>,
    custom_worker_url: RwLock<Option<String>>,
}

impl LanternClient {
    pub fn new() -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(25))
            .redirect(reqwest::redirect::Policy::limited(5))
            .user_agent(concat!("Echelon/", env!("CARGO_PKG_VERSION")))
            .build()
            .expect("reqwest client");
        Self {
            http,
            cache: RwLock::new(HashMap::new()),
            fetch_lock: tokio::sync::Mutex::new(()),
            radiance_account: RwLock::new(None),
            custom_worker_url: RwLock::new(None),
        }
    }

    pub fn seed_radiance_account(&self, acc: Option<LanternRadianceAccount>) {
        *write_unpoison(&self.radiance_account) = acc;
    }

    pub fn get_radiance_account(&self) -> Option<LanternRadianceAccount> {
        read_unpoison(&self.radiance_account).clone()
    }

    pub fn clear_radiance_account(&self) {
        *write_unpoison(&self.radiance_account) = None;
        write_unpoison(&self.cache).clear();
    }

    pub fn set_custom_worker_url(&self, url: Option<String>) {
        let clean = url
            .map(|s| s.trim().trim_end_matches('/').to_string())
            .filter(|s| !s.is_empty() && validate_external_url_syntax(s).is_ok());
        *write_unpoison(&self.custom_worker_url) = clean;
    }

    fn effective_worker_origin(&self) -> String {
        read_unpoison(&self.custom_worker_url)
            .clone()
            .unwrap_or_else(|| LANTERN_ORIGIN.to_string())
    }

    pub fn cached_default(&self) -> Option<LanternPayload> {
        read_unpoison(&self.cache)
            .get("default")
            .map(|(p, _)| p.clone())
    }

    pub fn seed_cache(&self, payload: LanternPayload) {
        if payload.entries.is_empty() {
            return;
        }
        let mut cache = write_unpoison(&self.cache);
        cache
            .entry("default".to_string())
            .or_insert_with(|| (payload, Instant::now()));
    }

    pub fn cached_all_merged(&self) -> LanternPayload {
        let cache = read_unpoison(&self.cache);
        if cache.is_empty() {
            return LanternPayload::default();
        }
        let mut base = cache
            .get("default")
            .map(|(p, _)| p.clone())
            .unwrap_or_else(|| cache.values().next().map(|(p, _)| p.clone()).unwrap_or_default());

        let mut merged_entries: Vec<LanternEntry> = Vec::new();
        let mut idx_by_key: HashMap<(String, String, String), usize> = HashMap::new();

        // Keep default first, then merge any regional/city cached payloads
        let mut ordered: Vec<&LanternPayload> = Vec::new();
        if let Some((def, _)) = cache.get("default") {
            ordered.push(def);
        }
        for (k, (p, _)) in cache.iter() {
            if k != "default" {
                ordered.push(p);
            }
        }

        for payload in ordered {
            for e in &payload.entries {
                let key = (
                    e.host.trim().to_string(),
                    e.port.trim().to_string(),
                    e.protocol.trim().to_ascii_lowercase(),
                );
                if let Some(&pos) = idx_by_key.get(&key) {
                    let cur = &merged_entries[pos];
                    let replace = (cur.raw_outbound.is_none() && e.raw_outbound.is_some())
                        || (cur.country_code.trim().is_empty() && !e.country_code.trim().is_empty());
                    if replace {
                        merged_entries[pos] = e.clone();
                    }
                } else {
                    idx_by_key.insert(key, merged_entries.len());
                    merged_entries.push(e.clone());
                }
            }
        }

        base.ok = !merged_entries.is_empty();
        base.links = merged_entries
            .iter()
            .filter(|e| !e.protocol.eq_ignore_ascii_case("samizdat") && !e.link.trim().is_empty())
            .map(|e| e.link.clone())
            .collect();
        base.entries = merged_entries;
        base
    }

    pub async fn fetch(
        &self,
        country: Option<&str>,
        city: Option<&str>,
        refresh: bool,
    ) -> Result<LanternPayload, String> {
        self.fetch_with_source(country, city, refresh, "all").await
    }

    pub async fn fetch_with_source(
        &self,
        country: Option<&str>,
        city: Option<&str>,
        refresh: bool,
        source: &str,
    ) -> Result<LanternPayload, String> {
        let norm_src = match source.trim().to_ascii_lowercase().as_str() {
            "radiance" | "official" => "radiance",
            "worker" | "mirror" => "worker",
            _ => "all",
        };
        let c_clean = country.map(str::trim).filter(|s| !s.is_empty());
        let ct_clean = city.map(str::trim).filter(|s| !s.is_empty());
        let cache_key = if norm_src == "all" {
            match (c_clean, ct_clean) {
                (Some(c), Some(ct)) => format!("{c}:{ct}"),
                (Some(c), None) => c.to_string(),
                _ => "default".to_string(),
            }
        } else {
            format!(
                "{norm_src}:{}:{}",
                c_clean.unwrap_or(""),
                ct_clean.unwrap_or("")
            )
        };

        if !refresh {
            if let Some((hit, cached_at)) = read_unpoison(&self.cache).get(&cache_key).cloned() {
                if hit.ok
                    && !hit.entries.is_empty()
                    && cached_at.elapsed() < Duration::from_secs(LANTERN_CACHE_TTL_SECS)
                {
                    return Ok(hit);
                }
            }
        }

        let _fetch_guard = self.fetch_lock.lock().await;
        if !refresh {
            if let Some((hit, cached_at)) = read_unpoison(&self.cache).get(&cache_key).cloned() {
                if hit.ok
                    && !hit.entries.is_empty()
                    && cached_at.elapsed() < Duration::from_secs(LANTERN_CACHE_TTL_SECS)
                {
                    return Ok(hit);
                }
            }
        }

        let origin = self.effective_worker_origin();
        let mut worker_url = format!("{origin}/config");
        let mut params = Vec::new();
        if let Some(c) = c_clean {
            params.push(format!("country={}", urlencoding::encode(c)));
        }
        if let Some(ct) = ct_clean {
            params.push(format!("city={}", urlencoding::encode(ct)));
        }
        if refresh {
            params.push("refresh=1".into());
        }
        if !params.is_empty() {
            worker_url.push('?');
            worker_url.push_str(&params.join("&"));
        }

        let res = match norm_src {
            "radiance" => self.fetch_radiance_direct(c_clean, ct_clean).await,
            "worker" => self.fetch_remote(&worker_url).await,
            _ => {
                let (rad_res, wrk_res) = tokio::join!(
                    self.fetch_radiance_direct(c_clean, ct_clean),
                    self.fetch_remote(&worker_url)
                );
                let mut payloads = Vec::new();
                let mut errs = Vec::new();
                match rad_res {
                    Ok(p) if !p.entries.is_empty() => payloads.push(p),
                    Ok(_) => errs.push("Official Radiance returned 0 entries".to_string()),
                    Err(e) => errs.push(format!("Official Radiance: {e}")),
                }
                match wrk_res {
                    Ok(p) if !p.entries.is_empty() => payloads.push(p),
                    Ok(_) => errs.push("Worker mirror returned 0 entries".to_string()),
                    Err(e) => errs.push(format!("Worker mirror: {e}")),
                }
                if payloads.is_empty() {
                    Err(errs.join(" | "))
                } else {
                    Ok(merge_lantern_payloads(payloads))
                }
            }
        };

        match res {
            Ok(payload) => {
                write_unpoison(&self.cache).insert(cache_key, (payload.clone(), Instant::now()));
                Ok(payload)
            }
            Err(err) => {
                if let Some((mut stale, _)) = read_unpoison(&self.cache).get(&cache_key).cloned() {
                    stale.stale = true;
                    stale.error = Some(err);
                    return Ok(stale);
                }
                Err(err)
            }
        }
    }

    pub async fn renew_radiance_account(&self) -> Result<LanternRadianceAccount, String> {
        self.clear_radiance_account();
        self.ensure_radiance_account().await
    }

    async fn ensure_radiance_account(&self) -> Result<LanternRadianceAccount, String> {
        if let Some(acc) = read_unpoison(&self.radiance_account).clone() {
            if !acc.device_id.is_empty() && !acc.user_id.is_empty() && !acc.pro_token.is_empty() {
                return Ok(acc);
            }
        }
        let device_id = Uuid::new_v4().to_string();
        let url = format!("{LANTERN_PRO_API}/user-create");
        let resp = self
            .http
            .post(&url)
            .header("X-Lantern-Device-Id", &device_id)
            .header("X-Lantern-Platform", "windows")
            .header("X-Lantern-App", "lantern")
            .header("X-Lantern-Version", "9.0.0")
            .header("X-Lantern-App-Version", "9.0.0")
            .header("Content-Type", "application/x-www-form-urlencoded")
            .send()
            .await
            .map_err(|e| format!("Lantern user-create failed: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("Lantern user-create HTTP {}", resp.status().as_u16()));
        }
        let raw: Value = resp
            .json()
            .await
            .map_err(|e| format!("Invalid JSON from Lantern user-create: {e}"))?;
        let user_id = raw
            .get("userId")
            .and_then(|v| {
                v.as_u64()
                    .map(|n| n.to_string())
                    .or_else(|| v.as_i64().map(|n| n.to_string()))
                    .or_else(|| v.as_str().map(str::to_string))
            })
            .filter(|s| !s.is_empty())
            .ok_or("Lantern user-create missing userId")?;
        let pro_token = raw
            .get("token")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or("Lantern user-create missing token")?
            .to_string();
        let acc = LanternRadianceAccount {
            device_id,
            user_id,
            pro_token,
            created_at: Utc::now().to_rfc3339(),
        };
        *write_unpoison(&self.radiance_account) = Some(acc.clone());
        Ok(acc)
    }

    async fn fetch_radiance_direct(
        &self,
        country: Option<&str>,
        city: Option<&str>,
    ) -> Result<LanternPayload, String> {
        let acc = self.ensure_radiance_account().await?;
        let mut body = json!({
            "device_id": acc.device_id,
            "singbox_version": "1.12.0",
            "platform": "windows",
            "app_name": "lantern",
            "user_id": acc.user_id,
            "pro_token": acc.pro_token,
            "backend": "sing-box",
            "locale": "en-US",
            "protocols": ["vless", "shadowsocks", "hysteria2", "tuic", "trojan", "vmess"],
            "capabilities": ["non_selectable_outbounds"]
        });
        let cc_opt = country
            .map(|s| s.trim().to_ascii_uppercase())
            .filter(|s| !s.is_empty());
        if let Some(ref cc) = cc_opt {
            let mut loc = serde_json::Map::new();
            loc.insert("country_code".into(), json!(cc));
            loc.insert("country".into(), json!(cc));
            if let Some(ct) = city.map(str::trim).filter(|s| !s.is_empty()) {
                loc.insert("city".into(), json!(ct));
            }
            if let Some(obj) = body.as_object_mut() {
                obj.insert("preferred_location".into(), Value::Object(loc));
            }
        }
        let body_bytes = serde_json::to_vec(&body).unwrap_or_default();
        let rand_pad: String = {
            let mut rng = rand::thread_rng();
            let len = rng.gen_range(16..=48);
            (0..len)
                .map(|_| (b'a' + rng.gen_range(0..26)) as char)
                .collect()
        };

        let mut last_err = String::from("No Radiance endpoint responded");
        for ep in LANTERN_RADIANCE_ENDPOINTS {
            let mut req = self
                .http
                .post(*ep)
                .header("Content-Type", "application/json")
                .header("Cache-Control", "no-cache")
                .header("X-Lantern-Device-Id", &acc.device_id)
                .header("X-Lantern-User-Id", &acc.user_id)
                .header("X-Lantern-Pro-Token", &acc.pro_token)
                .header("X-Lantern-Platform", "windows")
                .header("X-Lantern-App", "lantern")
                .header("X-Lantern-Version", "9.0.0")
                .header("X-Lantern-App-Version", "9.0.0")
                .header("X-Lantern-Rand", &rand_pad)
                .body(body_bytes.clone());
            if let Some(ref cc) = cc_opt {
                req = req.header("X-Lantern-Client-Country", cc);
            }
            match req.send().await {
                Ok(resp) => {
                    let status = resp.status();
                    if !status.is_success() {
                        last_err = format!("{ep} -> HTTP {}", status.as_u16());
                        continue;
                    }
                    match resp.json::<Value>().await {
                        Ok(raw) => match parse_radiance_config_response(&raw) {
                            Ok(p) if !p.entries.is_empty() => return Ok(p),
                            Ok(_) => {
                                last_err = format!("{ep} -> 0 proxy outbounds");
                            }
                            Err(e) => {
                                last_err = format!("{ep} -> {e}");
                            }
                        },
                        Err(e) => {
                            last_err = format!("{ep} -> invalid JSON: {e}");
                        }
                    }
                }
                Err(e) => {
                    last_err = format!("{ep} -> {e}");
                }
            }
        }
        Err(last_err)
    }

    pub async fn fetch_external_subscription(&self, url: &str) -> Result<Vec<CustomNode>, String> {
        let (nodes, _) = self
            .fetch_external_subscription_with_proxy(&[url.to_string()], None)
            .await?;
        Ok(nodes)
    }

    pub async fn fetch_external_subscription_with_proxy(
        &self,
        urls: &[String],
        proxy_url: Option<&str>,
    ) -> Result<(Vec<CustomNode>, String), String> {
        let mut last_err = "No subscription URLs provided".to_string();
        for raw_url in urls {
            let trimmed_url = raw_url.trim();
            if trimmed_url.is_empty() {
                continue;
            }
            match self.fetch_single_external_sub(trimmed_url, proxy_url).await {
                Ok(nodes) => return Ok((nodes, trimmed_url.to_string())),
                Err(e) => last_err = e,
            }
        }
        Err(last_err)
    }

    async fn fetch_single_external_sub(
        &self,
        url: &str,
        proxy_url: Option<&str>,
    ) -> Result<Vec<CustomNode>, String> {
        self.fetch_single_external_sub_with_resolver(url, proxy_url, |host, port| async move {
            let iter = tokio::net::lookup_host((host.as_str(), port))
                .await
                .map_err(|e| format!("DNS resolution failed for '{host}': {e}"))?;
            Ok(iter.collect())
        })
        .await
    }

    pub async fn fetch_single_external_sub_with_resolver<F, Fut>(
        &self,
        url: &str,
        proxy_url: Option<&str>,
        resolver: F,
    ) -> Result<Vec<CustomNode>, String>
    where
        F: Fn(String, u16) -> Fut + Send + Sync,
        Fut: std::future::Future<Output = Result<Vec<SocketAddr>, String>> + Send,
    {
        static SUB_FETCH_SEMAPHORE: std::sync::OnceLock<std::sync::Arc<tokio::sync::Semaphore>> =
            std::sync::OnceLock::new();
        let sem = SUB_FETCH_SEMAPHORE
            .get_or_init(|| std::sync::Arc::new(tokio::sync::Semaphore::new(6)))
            .clone();
        let _permit = sem
            .acquire_owned()
            .await
            .map_err(|_| "Subscription fetch semaphore closed".to_string())?;

        let proxy_parsed = match proxy_url.map(str::trim).filter(|s| !s.is_empty()) {
            Some(p_url) => Some((p_url.to_string(), validate_local_proxy_url(p_url)?)),
            None => None,
        };
        let policy = if proxy_parsed.is_some() {
            FetchSecurityPolicy::ProxyPinned
        } else {
            FetchSecurityPolicy::DirectPinned
        };
        let mut current = url.to_string();
        let mut bytes: Vec<u8> = Vec::new();
        let mut content_type: Option<String> = None;
        let mut fetched = false;

        let fetch_res = tokio::time::timeout(Duration::from_secs(30), async {
            for hop in 0..=5 {
                // Fail-closed DNS resolution & SSRF validation on EVERY hop (direct AND proxy)
                let (validated, addrs) =
                    resolve_and_validate_with_resolver(&current, Duration::from_secs(5), |h, p| {
                        resolver(h, p)
                    })
                    .await?;
                let host = validated
                    .host_str()
                    .ok_or("URL missing host")?
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .to_string();
                let is_ip_literal = host.parse::<IpAddr>().is_ok();
                let mut builder = reqwest::Client::builder()
                    .connect_timeout(Duration::from_secs(6))
                    .timeout(Duration::from_secs(12))
                    .redirect(reqwest::redirect::Policy::none())
                    .user_agent(concat!("Echelon/", env!("CARGO_PKG_VERSION")));

                let (mut request_url, host_override): (reqwest::Url, Option<String>) =
                    match (policy, &proxy_parsed) {
                        (FetchSecurityPolicy::DirectPinned, _) => {
                            if !is_ip_literal && !addrs.is_empty() {
                                builder = builder.resolve_to_addrs(&host, &addrs);
                            }
                            (validated.clone(), None)
                        }
                        (FetchSecurityPolicy::ProxyPinned, Some((p_str, p_url))) => {
                            let proxy = reqwest::Proxy::all(p_str)
                                .map_err(|e| format!("Invalid proxy URL {p_str}: {e}"))?;
                            builder = builder.proxy(proxy);
                            if p_url.scheme() == "socks5" {
                                // reqwest socks5:// sends resolved numeric IP (ATYP=IPv4/IPv6)
                                if !is_ip_literal {
                                    builder = builder.resolve_to_addrs(&host, &addrs);
                                }
                                (validated.clone(), None)
                            } else if validated.scheme() == "http" {
                                if !is_ip_literal {
                                    let pinned = *addrs
                                        .first()
                                        .ok_or("No validated IP available for pinned HTTP proxy")?;
                                    let (rewritten, orig_host_hdr) =
                                        rewrite_http_url_for_pinned_proxy(&validated, pinned)?;
                                    (rewritten, Some(orig_host_hdr))
                                } else {
                                    (validated.clone(), None)
                                }
                            } else if !is_ip_literal {
                                // HTTP proxy CONNECT sends the raw hostname remotely and cannot pin DNS
                                return Err(
                                    "HTTP proxy CONNECT resolves hostnames remotely and cannot enforce client-side DNS pinning for HTTPS targets; use socks5:// (client-pinned DNS) instead"
                                        .into(),
                                );
                            } else {
                                (validated.clone(), None)
                            }
                        }
                        _ => (validated.clone(), None),
                    };

                let client = builder.build().map_err(|e| format!("HTTP client error: {e}"))?;
                let mut req_builder = client.get(request_url.clone());
                if let Some(h_val) = host_override {
                    req_builder = req_builder.header(reqwest::header::HOST, h_val);
                }
                let mut resp = req_builder
                    .send()
                    .await
                    .map_err(|e| format!("Failed to fetch subscription URL: {e}"))?;

                let status = resp.status();
                if status.is_redirection() {
                    if hop == 5 {
                        return Err("Too many redirects (max 5)".into());
                    }
                    let loc = resp
                        .headers()
                        .get(reqwest::header::LOCATION)
                        .and_then(|v| v.to_str().ok())
                        .ok_or("Redirect missing Location header")?;
                    current = validated
                        .join(loc)
                        .map_err(|e| format!("Invalid redirect URL: {e}"))?
                        .to_string();
                    let _ = &mut request_url;
                    continue;
                }
                if !status.is_success() {
                    return Err(format!("Subscription URL returned HTTP {}", status.as_u16()));
                }
                content_type = resp
                    .headers()
                    .get(reqwest::header::CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok())
                    .map(|s| s.to_string());
                if let Some(len) = resp.content_length() {
                    if len as usize > MAX_SUB_BYTES {
                        return Err("Subscription response exceeds 5 MB limit".into());
                    }
                }
                while let Some(chunk) = resp
                    .chunk()
                    .await
                    .map_err(|e| format!("Failed to read subscription body: {e}"))?
                {
                    if bytes.len() + chunk.len() > MAX_SUB_BYTES {
                        return Err("Subscription response exceeds 5 MB limit".into());
                    }
                    bytes.extend_from_slice(&chunk);
                }
                fetched = true;
                break;
            }
            Ok::<(), String>(())
        })
        .await;
        match fetch_res {
            Ok(Ok(())) => {}
            Ok(Err(e)) => return Err(e),
            Err(_) => return Err("Subscription fetch timed out (max 30s)".into()),
        }
        if !fetched {
            return Err("Failed to fetch subscription".into());
        }
        validate_subscription_payload(content_type.as_deref(), &bytes)?;
        let body = String::from_utf8_lossy(&bytes);
        let trimmed = body.trim();
        let text = if !trimmed.contains("://") && !trimmed.contains("proxies:") {
            decode_b64_flexible(trimmed).unwrap_or_else(|_| trimmed.to_string())
        } else {
            trimmed.to_string()
        };

        let mut nodes = Vec::new();
        for line in text.lines() {
            let l = line.trim();
            if l.is_empty() || l.starts_with('#') {
                continue;
            }
            if let Ok(node) = parse_custom_link(l) {
                nodes.push(node);
            }
        }
        if nodes.is_empty() && text.contains("proxies:") {
            if let Ok(yaml_nodes) = parse_clash_yaml_proxies(&text) {
                nodes = yaml_nodes;
            }
        }
        if nodes.is_empty() {
            return Err("No valid proxy links or Clash proxies found in subscription".into());
        }
        Ok(nodes)
    }

    async fn fetch_remote(&self, url: &str) -> Result<LanternPayload, String> {
        let (validated, addrs) = validate_and_resolve_external_url(url).await?;
        let host = validated
            .host_str()
            .ok_or("URL missing host")?
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_string();
        let mut builder = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(6))
            .timeout(Duration::from_secs(12))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!("Echelon/", env!("CARGO_PKG_VERSION")));
        if host.parse::<IpAddr>().is_err() && !addrs.is_empty() {
            builder = builder.resolve_to_addrs(&host, &addrs);
        }
        let client = builder
            .build()
            .map_err(|e| format!("Failed to build Lantern HTTP client: {e}"))?;
        let mut resp = client
            .get(validated)
            .send()
            .await
            .map_err(|e| format!("Failed to reach Lantern worker: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("Lantern worker returned HTTP {}", resp.status().as_u16()));
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| format!("Failed reading Lantern response stream: {e}"))?
        {
            if bytes.len() + chunk.len() > MAX_SUB_BYTES {
                return Err("Lantern worker response exceeded 5 MB limit".into());
            }
            bytes.extend_from_slice(&chunk);
        }
        let raw: Value = serde_json::from_slice(&bytes)
            .map_err(|e| format!("Invalid JSON from Lantern worker: {e}"))?;
        parse_lantern_config_json(&raw)
    }
}

pub fn strip_at_handle(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let chars: Vec<char> = raw.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let ch = chars[i];
        let boundary = i == 0
            || chars[i - 1].is_whitespace()
            || matches!(chars[i - 1], '|' | '-' | '·' | '(' | '[' | '/' | '—');
        if ch == '@' && boundary {
            i += 1;
            while i < chars.len() && !chars[i].is_whitespace() && !matches!(chars[i], '|' | ')' | ']') {
                i += 1;
            }
            continue;
        }
        out.push(ch);
        i += 1;
    }

    let cleaned = out
        .replace("()", "")
        .replace("[]", "")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");

    cleaned
        .trim_matches(|c: char| {
            c.is_whitespace() || matches!(c, '|' | '-' | '·' | '—' | '/' | ':' | ',')
        })
        .trim()
        .to_string()
}

pub fn clean_link_fragment(link: &str) -> String {
    let trimmed = link.trim();
    if let Some((base, frag)) = trimmed.split_once('#') {
        let decoded = urlencoding::decode(frag)
            .map(|c| c.into_owned())
            .unwrap_or_else(|_| frag.to_string());
        let cleaned = strip_at_handle(&decoded);
        if cleaned.is_empty() {
            base.to_string()
        } else {
            format!("{base}#{}", urlencoding::encode(&cleaned))
        }
    } else {
        trimmed.to_string()
    }
}

fn bracket_host(host: &str) -> String {
    let h = host.trim().trim_start_matches('[').trim_end_matches(']');
    if h.contains(':') {
        format!("[{h}]")
    } else {
        h.to_string()
    }
}

/// Reconstruct a complete, connectable share link from a Lantern/sing-box outbound object.
pub fn build_share_link_from_outbound(ob: &Value, display_name: &str) -> Option<String> {
    let typ = ob.get("type").and_then(|v| v.as_str())?.trim().to_ascii_lowercase();
    if typ == "samizdat" {
        return None;
    }
    let server = ob.get("server").and_then(|v| v.as_str())?.trim();
    let port = ob.get("server_port").and_then(|v| v.as_u64())?;
    if server.is_empty() || port == 0 {
        return None;
    }
    let host_fmt = bracket_host(server);
    let frag = urlencoding::encode(display_name.trim());

    match typ.as_str() {
        "vless" => {
            let uuid = ob.get("uuid").and_then(|v| v.as_str()).unwrap_or("").trim();
            if uuid.is_empty() {
                return None;
            }
            let flow = ob.get("flow").and_then(|v| v.as_str()).unwrap_or("").trim();
            let tr = ob.get("transport");
            let net = tr
                .and_then(|t| t.get("type"))
                .and_then(|v| v.as_str())
                .unwrap_or("tcp");
            let ws_path = tr.and_then(|t| t.get("path")).and_then(|v| v.as_str()).unwrap_or("");
            let ws_host = tr
                .and_then(|t| t.get("headers").and_then(|h| h.get("Host")).or_else(|| t.get("host")))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let grpc_svc = tr.and_then(|t| t.get("service_name")).and_then(|v| v.as_str()).unwrap_or("");

            let tls = ob.get("tls");
            let tls_on = tls.and_then(|t| t.get("enabled")).and_then(|v| v.as_bool()).unwrap_or(false);
            let sni = tls.and_then(|t| t.get("server_name")).and_then(|v| v.as_str()).unwrap_or("");
            let fp = tls
                .and_then(|t| t.get("utls"))
                .and_then(|u| u.get("fingerprint"))
                .and_then(|v| v.as_str())
                .unwrap_or("chrome");
            let alpn = tls
                .and_then(|t| t.get("alpn"))
                .and_then(|v| v.as_array())
                .map(|arr| arr.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(","))
                .unwrap_or_default();
            let insecure = tls.and_then(|t| t.get("insecure")).and_then(|v| v.as_bool()).unwrap_or(false);
            let reality = tls.and_then(|t| t.get("reality"));
            let reality_on = reality.and_then(|r| r.get("enabled")).and_then(|v| v.as_bool()).unwrap_or(false);
            let pbk = reality.and_then(|r| r.get("public_key")).and_then(|v| v.as_str()).unwrap_or("");
            let sid = reality.and_then(|r| r.get("short_id")).and_then(|v| v.as_str()).unwrap_or("");

            let security = if reality_on || !pbk.is_empty() {
                "reality"
            } else if tls_on {
                "tls"
            } else {
                "none"
            };

            let mut params = vec![
                ("encryption", "none".to_string()),
                ("type", net.to_string()),
                ("security", security.to_string()),
            ];
            if !flow.is_empty() {
                params.push(("flow", flow.to_string()));
            }
            if !sni.is_empty() {
                params.push(("sni", sni.to_string()));
            }
            if security != "none" && !fp.is_empty() {
                params.push(("fp", fp.to_string()));
            }
            if !pbk.is_empty() {
                params.push(("pbk", pbk.to_string()));
            }
            if !sid.is_empty() {
                params.push(("sid", sid.to_string()));
            }
            if !alpn.is_empty() {
                params.push(("alpn", alpn));
            }
            if insecure {
                params.push(("allowInsecure", "1".into()));
            }
            if !ws_path.is_empty() {
                params.push(("path", ws_path.to_string()));
            }
            if !ws_host.is_empty() {
                params.push(("host", ws_host.to_string()));
            }
            if !grpc_svc.is_empty() {
                params.push(("serviceName", grpc_svc.to_string()));
            }
            let qs = params
                .into_iter()
                .map(|(k, v)| format!("{k}={}", urlencoding::encode(&v)))
                .collect::<Vec<_>>()
                .join("&");
            Some(format!("vless://{}@{host_fmt}:{port}?{qs}#{frag}", urlencoding::encode(uuid)))
        }
        "hysteria2" | "hysteria2x" => {
            let password = ob.get("password").and_then(|v| v.as_str()).unwrap_or("").trim();
            if password.is_empty() {
                return None;
            }
            let tls = ob.get("tls");
            let sni = tls.and_then(|t| t.get("server_name")).and_then(|v| v.as_str()).unwrap_or("");
            let has_cert = tls.and_then(|t| t.get("certificate")).is_some();
            let insecure = typ == "hysteria2x"
                || has_cert
                || tls.and_then(|t| t.get("insecure")).and_then(|v| v.as_bool()).unwrap_or(false);
            let obfs = ob.get("obfs");
            let obfs_type = obfs.and_then(|o| o.get("type")).and_then(|v| v.as_str()).unwrap_or("");
            let obfs_pw = obfs.and_then(|o| o.get("password")).and_then(|v| v.as_str()).unwrap_or("");
            let alpn = tls
                .and_then(|t| t.get("alpn"))
                .and_then(|v| v.as_array())
                .map(|arr| arr.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(","))
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "h3".into());

            let mut params = Vec::new();
            if !sni.is_empty() {
                params.push(("sni", sni.to_string()));
            }
            if insecure {
                params.push(("insecure", "1".to_string()));
            }
            if !obfs_type.is_empty() {
                params.push(("obfs", obfs_type.to_string()));
                if !obfs_pw.is_empty() {
                    params.push(("obfs-password", obfs_pw.to_string()));
                }
            }
            if !alpn.is_empty() {
                params.push(("alpn", alpn));
            }
            if let Some(sp_arr) = ob.get("server_ports").and_then(|v| v.as_array()) {
                let mport: Vec<String> = sp_arr
                    .iter()
                    .filter_map(|v| v.as_str())
                    .map(|s| s.replace(':', "-"))
                    .collect();
                if !mport.is_empty() {
                    params.push(("mport", mport.join(",")));
                }
            }
            let qs = params
                .into_iter()
                .map(|(k, v)| format!("{k}={}", urlencoding::encode(&v)))
                .collect::<Vec<_>>()
                .join("&");
            Some(format!("hysteria2://{}@{host_fmt}:{port}?{qs}#{frag}", urlencoding::encode(password)))
        }
        "shadowsocks" => {
            let method = ob
                .get("method")
                .and_then(|v| v.as_str())
                .unwrap_or("2022-blake3-chacha20-poly1305")
                .trim();
            let password = ob.get("password").and_then(|v| v.as_str()).unwrap_or("").trim();
            if password.is_empty() {
                return None;
            }
            let cred = general_purpose::STANDARD.encode(format!("{method}:{password}").as_bytes());
            Some(format!("ss://{cred}@{host_fmt}:{port}#{frag}"))
        }
        "trojan" => {
            let password = ob.get("password").and_then(|v| v.as_str()).unwrap_or("").trim();
            if password.is_empty() {
                return None;
            }
            let tls = ob.get("tls");
            let sni = tls.and_then(|t| t.get("server_name")).and_then(|v| v.as_str()).unwrap_or(server);
            let insecure = tls.and_then(|t| t.get("insecure")).and_then(|v| v.as_bool()).unwrap_or(false);
            let mut params = vec![("sni", sni.to_string())];
            if insecure {
                params.push(("allowInsecure", "1".into()));
            }
            let qs = params
                .into_iter()
                .map(|(k, v)| format!("{k}={}", urlencoding::encode(&v)))
                .collect::<Vec<_>>()
                .join("&");
            Some(format!("trojan://{}@{host_fmt}:{port}?{qs}#{frag}", urlencoding::encode(password)))
        }
        "vmess" => {
            let uuid = ob.get("uuid").and_then(|v| v.as_str()).unwrap_or("").trim();
            if uuid.is_empty() {
                return None;
            }
            let tr = ob.get("transport");
            let net = tr.and_then(|t| t.get("type")).and_then(|v| v.as_str()).unwrap_or("tcp");
            let path = tr.and_then(|t| t.get("path")).and_then(|v| v.as_str()).unwrap_or("");
            let host = tr
                .and_then(|t| t.get("headers").and_then(|h| h.get("Host")).or_else(|| t.get("host")))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let tls_on = ob.get("tls").and_then(|t| t.get("enabled")).and_then(|v| v.as_bool()).unwrap_or(false);
            let sni = ob.get("tls").and_then(|t| t.get("server_name")).and_then(|v| v.as_str()).unwrap_or("");
            let doc = json!({
                "v": "2",
                "ps": display_name.trim(),
                "add": server,
                "port": port.to_string(),
                "id": uuid,
                "aid": "0",
                "net": net,
                "type": "none",
                "host": host,
                "path": path,
                "tls": if tls_on { "tls" } else { "" },
                "sni": sni
            });
            let b64 = general_purpose::STANDARD.encode(doc.to_string().as_bytes());
            Some(format!("vmess://{b64}"))
        }
        "tuic" => {
            let uuid = ob.get("uuid").and_then(|v| v.as_str()).unwrap_or("").trim();
            let password = ob.get("password").and_then(|v| v.as_str()).unwrap_or("").trim();
            if uuid.is_empty() {
                return None;
            }
            let sni = ob.get("tls").and_then(|t| t.get("server_name")).and_then(|v| v.as_str()).unwrap_or(server);
            let cc = ob.get("congestion_control").and_then(|v| v.as_str()).unwrap_or("bbr");
            let udp = ob.get("udp_relay_mode").and_then(|v| v.as_str()).unwrap_or("native");
            let qs = format!(
                "congestion_control={}&udp_relay_mode={}&sni={}&alpn=h3",
                urlencoding::encode(cc),
                urlencoding::encode(udp),
                urlencoding::encode(sni),
            );
            Some(format!(
                "tuic://{}:{}@{host_fmt}:{port}?{qs}#{frag}",
                urlencoding::encode(uuid),
                urlencoding::encode(password)
            ))
        }
        "hysteria" => {
            let auth = ob.get("auth_str").and_then(|v| v.as_str()).unwrap_or("");
            let up = ob.get("up_mbps").and_then(|v| v.as_u64()).unwrap_or(50);
            let down = ob.get("down_mbps").and_then(|v| v.as_u64()).unwrap_or(100);
            let sni = ob.get("tls").and_then(|t| t.get("server_name")).and_then(|v| v.as_str()).unwrap_or("");
            let qs = format!(
                "protocol=udp&auth={}&upmbps={up}&downmbps={down}&peer={}",
                urlencoding::encode(auth),
                urlencoding::encode(sni)
            );
            Some(format!("hysteria://{host_fmt}:{port}?{qs}#{frag}"))
        }
        _ => None,
    }
}

pub fn parse_lantern_config_json(raw: &Value) -> Result<LanternPayload, String> {
    let ok = raw.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
    if !ok {
        let err = raw
            .get("error")
            .and_then(|v| v.as_str())
            .unwrap_or("Lantern returned ok=false");
        return Err(err.to_string());
    }

    let singbox_raw = raw.get("singbox").cloned();
    let mut outbound_map: HashMap<String, Value> = HashMap::new();
    let mut outbounds_raw: Vec<Value> = Vec::new();

    if let Some(arr) = raw
        .get("singbox")
        .and_then(|s| s.get("options"))
        .and_then(|o| o.get("outbounds"))
        .and_then(|x| x.as_array())
    {
        for ob in arr {
            outbounds_raw.push(ob.clone());
            if let Some(tag) = ob.get("tag").and_then(|t| t.as_str()) {
                outbound_map.insert(tag.to_string(), ob.clone());
            }
        }
    }

    let mut entries: Vec<LanternEntry> = Vec::new();
    if let Some(arr) = raw.get("entries").and_then(|e| e.as_array()) {
        for item in arr {
            let tag = item
                .get("tag")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let raw_outbound = outbound_map.get(&tag).cloned();
            let raw_name = item.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let country_name = item.get("country_name").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let flag = item.get("flag").and_then(|v| v.as_str()).unwrap_or("🌐").to_string();
            let mut clean_entry_name = strip_at_handle(raw_name);
            if clean_entry_name.is_empty() {
                let fallback = format!("{flag} {country_name}").trim().to_string();
                clean_entry_name = if fallback.is_empty() || fallback == "🌐" {
                    tag.clone()
                } else {
                    fallback
                };
            }
            let raw_link = item.get("link").and_then(|v| v.as_str()).unwrap_or("");
            let proto_str = item.get("protocol").and_then(|v| v.as_str()).unwrap_or("");
            let repaired_link = if proto_str.eq_ignore_ascii_case("samizdat") {
                String::new()
            } else {
                raw_outbound
                    .as_ref()
                    .and_then(|ob| build_share_link_from_outbound(ob, &clean_entry_name))
                    .unwrap_or_else(|| clean_link_fragment(raw_link))
            };
            entries.push(LanternEntry {
                tag,
                kind: item.get("kind").and_then(|v| v.as_str()).unwrap_or("outbound").into(),
                protocol: proto_str.into(),
                host: item.get("host").and_then(|v| v.as_str()).unwrap_or("").into(),
                port: item
                    .get("port")
                    .map(|v| {
                        if let Some(s) = v.as_str() {
                            s.to_string()
                        } else if let Some(n) = v.as_u64() {
                            n.to_string()
                        } else {
                            String::new()
                        }
                    })
                    .unwrap_or_default(),
                country_code: item.get("country_code").and_then(|v| v.as_str()).unwrap_or("").into(),
                country_name,
                flag,
                city: item.get("city").and_then(|v| v.as_str()).unwrap_or("").into(),
                name: clean_entry_name,
                link: repaired_link,
                raw_outbound,
            });
        }
    }

    let mut links: Vec<String> = entries
        .iter()
        .filter(|e| !e.protocol.eq_ignore_ascii_case("samizdat") && !e.link.trim().is_empty())
        .map(|e| e.link.clone())
        .collect();
    if links.is_empty() {
        if let Some(arr) = raw.get("links").and_then(|l| l.as_array()) {
            links = arr
                .iter()
                .filter_map(|v| v.as_str().map(clean_link_fragment))
                .filter(|s| !s.is_empty())
                .collect();
        }
    }

    let mut sources_used = Vec::new();
    let mut source_counts = HashMap::new();
    let src_name = raw
        .get("source")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("worker-mirror")
        .to_string();
    if !entries.is_empty() {
        sources_used.push(src_name.clone());
        source_counts.insert(src_name.clone(), entries.len());
    }

    Ok(LanternPayload {
        ok: true,
        source: src_name,
        fetched_at: raw
            .get("fetched_at")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .unwrap_or_else(|| Utc::now().to_rfc3339()),
        country: raw
            .get("detected")
            .and_then(|d| d.get("country"))
            .and_then(|c| c.as_str())
            .unwrap_or("IR")
            .to_string(),
        entries,
        links,
        outbounds_raw,
        singbox_raw,
        account_level: raw
            .get("account")
            .and_then(|a| a.get("level"))
            .and_then(|l| l.as_str())
            .map(|s| s.to_string()),
        stale: false,
        error: None,
        sources_used,
        source_counts,
    })
}

/// Parse an official Lantern Radiance `/api/v1/config-new` `ConfigResponse` JSON into `LanternPayload`.
pub fn parse_radiance_config_response(raw: &Value) -> Result<LanternPayload, String> {
    let outbounds = raw
        .get("options")
        .and_then(|o| o.get("outbounds"))
        .and_then(|a| a.as_array())
        .ok_or_else(|| "Radiance config missing options.outbounds".to_string())?;

    let non_selectable: HashSet<String> = raw
        .get("non_selectable_outbounds")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();

    let locations = raw.get("outbound_locations").and_then(|v| v.as_object());
    let mut entries = Vec::new();
    let mut outbounds_raw = Vec::new();

    for ob in outbounds {
        let tag = ob
            .get("tag")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        if tag.is_empty() || non_selectable.contains(&tag) {
            continue;
        }
        let typ = ob
            .get("type")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if matches!(
            typ.as_str(),
            "" | "direct" | "block" | "dns" | "selector" | "urltest" | "samizdat" | "proxyless" | "unbounded" | "water"
        ) {
            continue;
        }
        let host = ob
            .get("server")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        let port_u64 = ob.get("server_port").and_then(|v| v.as_u64()).unwrap_or(0);
        if host.is_empty() || port_u64 == 0 {
            continue;
        }

        let loc_obj = locations.and_then(|m| m.get(&tag));
        let mut cc = loc_obj
            .and_then(|l| l.get("country_code"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_ascii_uppercase();
        let country_name = loc_obj
            .and_then(|l| l.get("country"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        let city = loc_obj
            .and_then(|l| l.get("city"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        let mut flag = if cc.is_empty() {
            "🌐".to_string()
        } else {
            flag_for_country(&cc)
        };
        if cc.is_empty() {
            if let Some((inf_cc, inf_flag, _)) =
                infer_country_from_text(&format!("{tag} {country_name} {city} {host}"))
            {
                cc = inf_cc;
                flag = inf_flag;
            }
        }
        let display_name = match (!country_name.is_empty(), !city.is_empty()) {
            (true, true) => format!("{flag} {country_name} · {city}"),
            (true, false) => format!("{flag} {country_name}"),
            (false, true) => format!("{flag} {city}"),
            (false, false) => format!("{flag} {tag}"),
        };
        let link = build_share_link_from_outbound(ob, &display_name).unwrap_or_default();
        outbounds_raw.push(ob.clone());
        entries.push(LanternEntry {
            tag,
            kind: "radiance".into(),
            protocol: typ,
            host,
            port: port_u64.to_string(),
            country_code: cc,
            country_name,
            flag,
            city,
            name: display_name,
            link,
            raw_outbound: Some(ob.clone()),
        });
    }

    let links: Vec<String> = entries
        .iter()
        .filter(|e| !e.link.trim().is_empty())
        .map(|e| e.link.clone())
        .collect();
    let mut source_counts = HashMap::new();
    source_counts.insert("radiance-official".to_string(), entries.len());

    Ok(LanternPayload {
        ok: !entries.is_empty(),
        source: "radiance-official".into(),
        fetched_at: Utc::now().to_rfc3339(),
        country: raw
            .get("country")
            .and_then(|v| v.as_str())
            .unwrap_or("US")
            .to_string(),
        entries,
        links,
        outbounds_raw,
        singbox_raw: Some(raw.clone()),
        account_level: Some("radiance-free".into()),
        stale: false,
        error: None,
        sources_used: vec!["radiance-official".into()],
        source_counts,
    })
}

/// Merge and deduplicate multiple `LanternPayload` sources (e.g., Official Radiance + Worker Mirror).
pub fn merge_lantern_payloads(payloads: Vec<LanternPayload>) -> LanternPayload {
    let mut out = LanternPayload {
        ok: false,
        source: "merged".into(),
        fetched_at: Utc::now().to_rfc3339(),
        country: payloads
            .first()
            .map(|p| p.country.clone())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "IR".into()),
        ..Default::default()
    };
    let mut idx_by_key: HashMap<(String, String, String), usize> = HashMap::new();

    for p in payloads {
        if p.entries.is_empty() {
            continue;
        }
        let src_lbl = if p.source.trim().is_empty() {
            "worker-mirror".to_string()
        } else {
            p.source.clone()
        };
        if !out.sources_used.contains(&src_lbl) {
            out.sources_used.push(src_lbl.clone());
        }
        *out.source_counts.entry(src_lbl).or_insert(0) += p.entries.len();
        if out.singbox_raw.is_none() && p.singbox_raw.is_some() {
            out.singbox_raw = p.singbox_raw.clone();
        }
        if out.account_level.is_none() && p.account_level.is_some() {
            out.account_level = p.account_level.clone();
        }

        for e in p.entries {
            if e.protocol.eq_ignore_ascii_case("samizdat") {
                continue;
            }
            let key = (
                e.host.trim().to_string(),
                e.port.trim().to_string(),
                e.protocol.trim().to_ascii_lowercase(),
            );
            if let Some(&pos) = idx_by_key.get(&key) {
                let cur = &out.entries[pos];
                let replace = (cur.raw_outbound.is_none() && e.raw_outbound.is_some())
                    || (cur.country_code.trim().is_empty() && !e.country_code.trim().is_empty())
                    || (cur.link.trim().is_empty() && !e.link.trim().is_empty());
                if replace {
                    out.entries[pos] = e;
                }
            } else {
                idx_by_key.insert(key, out.entries.len());
                if let Some(ref ob) = e.raw_outbound {
                    out.outbounds_raw.push(ob.clone());
                }
                out.entries.push(e);
            }
        }
    }

    out.ok = !out.entries.is_empty();
    out.links = out
        .entries
        .iter()
        .filter(|e| !e.link.trim().is_empty())
        .map(|e| e.link.clone())
        .collect();
    if out.sources_used.len() == 1 {
        out.source = out.sources_used[0].clone();
    } else if !out.sources_used.is_empty() {
        out.source = out.sources_used.join("+");
    }
    out
}

pub fn is_udp_protocol(p: &str) -> bool {
    matches!(
        p.trim().to_ascii_lowercase().as_str(),
        "hysteria" | "hysteria2" | "hysteria2x" | "hy2" | "hy" | "tuic"
    )
}

fn parse_mbps(s: &str) -> Option<u64> {
    let digits: String = s.trim().chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        None
    } else {
        digits.parse::<u64>().ok()
    }
}

fn split_host_port_hop(hp: &str) -> Result<(String, u16, Option<String>), String> {
    let s = hp.trim().trim_end_matches('/');
    let (host, port_part) = if s.starts_with('[') {
        let end = s.find(']').ok_or("Invalid IPv6 host:port")?;
        let host = s[1..end].trim().to_string();
        let rest = &s[end + 1..];
        let pp = rest.strip_prefix(':').ok_or("Missing port")?;
        (host, pp)
    } else if let Some((h, pp)) = s.rsplit_once(':') {
        (h.trim().to_string(), pp)
    } else {
        return Err("Missing :port".into());
    };
    if host.is_empty() {
        return Err("Empty host".into());
    }

    if port_part.contains(',') || port_part.contains('-') {
        let first_num: String = port_part
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .collect();
        let port: u16 = first_num.parse().map_err(|_| "Invalid port in hop spec")?;
        if port == 0 {
            return Err("Port cannot be 0".into());
        }
        Ok((host, port, Some(port_part.to_string())))
    } else {
        let port: u16 = port_part.parse().map_err(|_| "Invalid port")?;
        if port == 0 {
            return Err("Port cannot be 0".into());
        }
        Ok((host, port, None))
    }
}

fn hop_spec_to_singbox_ports(spec: &str) -> Vec<String> {
    spec.split(',')
        .map(|part| part.trim())
        .filter(|part| !part.is_empty())
        .map(|part| {
            if let Some((a, b)) = part.split_once('-') {
                format!("{}:{}", a.trim(), b.trim())
            } else {
                format!("{part}:{part}")
            }
        })
        .collect()
}

fn parse_query(q: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for pair in q.split('&') {
        if pair.is_empty() {
            continue;
        }
        if let Some((k, v)) = pair.split_once('=') {
            map.insert(
                urlencoding::decode(k).unwrap_or_else(|_| k.into()).into_owned(),
                urlencoding::decode(v).unwrap_or_else(|_| v.into()).into_owned(),
            );
        }
    }
    map
}

fn decode_b64_flexible(input: &str) -> Result<String, String> {
    let clean = input.trim().replace('-', "+").replace('_', "/");
    let padded = match clean.len() % 4 {
        2 => format!("{clean}=="),
        3 => format!("{clean}="),
        _ => clean,
    };
    let bytes = general_purpose::STANDARD
        .decode(padded)
        .map_err(|e| format!("Base64 decode error: {e}"))?;
    String::from_utf8(bytes).map_err(|e| format!("UTF-8 decode error: {e}"))
}

pub fn parse_custom_link(raw_link: &str) -> Result<CustomNode, String> {
    let link = raw_link.trim();
    if link.is_empty() {
        return Err("Empty link".into());
    }
    let (scheme, rest) = link.split_once("://").ok_or("Missing scheme://")?;
    let proto = scheme.to_ascii_lowercase();

    if proto == "vmess" {
        let decoded = decode_b64_flexible(rest)?;
        let v: Value = serde_json::from_str(&decoded).map_err(|e| format!("Invalid VMess JSON: {e}"))?;
        let host = v
            .get("add")
            .and_then(|x| x.as_str())
            .ok_or("VMess missing add")?
            .trim()
            .to_string();
        if host.is_empty() {
            return Err("Empty VMess host".into());
        }
        let port: u16 = v
            .get("port")
            .and_then(|x| x.as_u64().or_else(|| x.as_str().and_then(|s| s.parse().ok())))
            .filter(|&p| (1..=65535).contains(&p))
            .ok_or("VMess invalid port")? as u16;
        let name = v
            .get("ps")
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("VMess Node")
            .to_string();
        let uuid = v.get("id").and_then(|x| x.as_str()).unwrap_or("").to_string();
        let net = v.get("net").and_then(|x| x.as_str()).unwrap_or("tcp");
        let path = v.get("path").and_then(|x| x.as_str()).unwrap_or("");
        let ws_host = v.get("host").and_then(|x| x.as_str()).unwrap_or("");
        let tls_flag = v.get("tls").and_then(|x| x.as_str()).unwrap_or("") == "tls";
        let sni = v.get("sni").and_then(|x| x.as_str()).filter(|s| !s.is_empty()).unwrap_or(ws_host);
        let mut ob = serde_json::Map::new();
        ob.insert("type".into(), json!("vmess"));
        ob.insert("tag".into(), json!(name));
        ob.insert("server".into(), json!(host));
        ob.insert("server_port".into(), json!(port));
        ob.insert("uuid".into(), json!(uuid));
        ob.insert("security".into(), json!("auto"));
        if net == "ws" {
            let mut tr = serde_json::Map::new();
            tr.insert("type".into(), json!("ws"));
            if !path.is_empty() {
                tr.insert("path".into(), json!(path));
            }
            if !ws_host.is_empty() {
                tr.insert("headers".into(), json!({ "Host": ws_host }));
            }
            ob.insert("transport".into(), Value::Object(tr));
        } else if net == "grpc" && !path.is_empty() {
            ob.insert("transport".into(), json!({ "type": "grpc", "service_name": path }));
        }
        if tls_flag {
            ob.insert(
                "tls".into(),
                json!({ "enabled": true, "server_name": if sni.is_empty() { host.as_str() } else { sni } }),
            );
        }
        return Ok(CustomNode {
            id: Uuid::new_v4().to_string(),
            name,
            protocol: "vmess".into(),
            link: link.to_string(),
            host,
            port,
            parsed_outbound: Some(Value::Object(ob)),
            added_at: Utc::now().to_rfc3339(),
            enabled: true,
            sub_id: None,
            entry_proxy: None,
        });
    }

    if proto == "aether" {
        let (without_frag, frag) = match rest.split_once('#') {
            Some((a, b)) => (
                a,
                urlencoding::decode(b).unwrap_or_else(|_| b.into()).into_owned(),
            ),
            None => (rest, String::new()),
        };
        let (authority_raw, query_part) = match without_frag.split_once('?') {
            Some((a, q)) => (a, q),
            None => (without_frag, ""),
        };
        let qp = parse_query(query_part);
        let auth_clean = authority_raw.trim_end_matches('/');
        let (host, port) = if auth_clean.is_empty() {
            ("162.159.198.2".to_string(), 443u16)
        } else {
            let (h, p, _) = split_host_port_hop(auth_clean).unwrap_or((auth_clean.to_string(), 443, None));
            (
                if h.trim().is_empty() { "162.159.198.2".into() } else { h },
                if p == 0 { 443 } else { p },
            )
        };
        let transport = qp
            .get("transport")
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| s == "h2" || s == "h3")
            .unwrap_or_else(|| "h2".into());
        let eff_sni = qp
            .get("masque_sni")
            .or_else(|| qp.get("sni"))
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "chatgpt.com".into());
        let fp = qp
            .get("fingerprint")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "firefox".into());
        let ip_mode = qp
            .get("ip")
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "both".into());
        let scan = qp
            .get("scan")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "balanced".into());
        let name = if frag.trim().is_empty() {
            format!("Aether MASQUE ({transport} · {eff_sni})")
        } else {
            frag
        };
        let ob = json!({
            "type": "aether_masque",
            "tag": name,
            "server": host,
            "server_port": port,
            "transport": transport,
            "sni": eff_sni,
            "fingerprint": fp,
            "ip_mode": ip_mode,
            "scan": scan,
        });
        return Ok(CustomNode {
            id: Uuid::new_v4().to_string(),
            name,
            protocol: "masque".into(),
            link: link.to_string(),
            host,
            port,
            parsed_outbound: Some(ob),
            added_at: Utc::now().to_rfc3339(),
            enabled: true,
            sub_id: None,
            entry_proxy: None,
        });
    }

    let (without_frag, frag) = match rest.split_once('#') {
        Some((a, b)) => (
            a,
            urlencoding::decode(b).unwrap_or_else(|_| b.into()).into_owned(),
        ),
        None => (rest, String::new()),
    };
    let (authority_raw, query_part) = match without_frag.split_once('?') {
        Some((a, q)) => (a, q),
        None => (without_frag, ""),
    };
    let authority_part = authority_raw.trim_end_matches('/');
    let params = parse_query(query_part);

    if proto == "hysteria" || proto == "hy" {
        let hp = authority_part
            .rsplit_once('@')
            .map(|(_, h)| h)
            .unwrap_or(authority_part);
        let (host, port, _hop) = split_host_port_hop(hp)?;
        if let Some(p) = params.get("protocol") {
            if !p.trim().eq_ignore_ascii_case("udp") {
                return Err(format!("Hysteria v1 protocol {} unsupported; only udp", p));
            }
        }
        let name = if frag.trim().is_empty() {
            format!("HYSTERIA · {}:{}", host, port)
        } else {
            frag.trim().to_string()
        };
        let up_mbps = params.get("upmbps").and_then(|v| parse_mbps(v)).unwrap_or(50);
        let down_mbps = params.get("downmbps").and_then(|v| parse_mbps(v)).unwrap_or(100);
        let auth_str = params.get("auth").cloned().unwrap_or_default();
        let obfs_param = params
            .get("obfsParam")
            .or_else(|| params.get("obfs_param"))
            .cloned()
            .unwrap_or_default();
        let sni = params
            .get("peer")
            .or_else(|| params.get("sni"))
            .cloned()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| host.clone());
        let insecure = params
            .get("insecure")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        let alpn_val = params
            .get("alpn")
            .cloned()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "hysteria".into());

        let mut ob = serde_json::Map::new();
        ob.insert("type".into(), json!("hysteria"));
        ob.insert("tag".into(), json!(name));
        ob.insert("server".into(), json!(host));
        ob.insert("server_port".into(), json!(port));
        ob.insert("up_mbps".into(), json!(up_mbps));
        ob.insert("down_mbps".into(), json!(down_mbps));
        if !auth_str.is_empty() {
            ob.insert("auth_str".into(), json!(auth_str));
        }
        if !obfs_param.is_empty() {
            ob.insert("obfs".into(), json!(obfs_param));
        }
        ob.insert(
            "tls".into(),
            json!({
                "enabled": true,
                "server_name": sni,
                "insecure": insecure,
                "alpn": [alpn_val]
            }),
        );
        return Ok(CustomNode {
            id: Uuid::new_v4().to_string(),
            name,
            protocol: "hysteria".into(),
            link: link.to_string(),
            host,
            port,
            parsed_outbound: Some(Value::Object(ob)),
            added_at: Utc::now().to_rfc3339(),
            enabled: true,
            sub_id: None,
            entry_proxy: None,
        });
    }

    if proto == "socks5" || proto == "socks" {
        let (user_opt, hp) = match authority_part.rsplit_once('@') {
            Some((u, h)) => (Some(u), h),
            None => (None, authority_part),
        };
        let (host, port, _) = split_host_port_hop(hp)?;
        let name = if frag.trim().is_empty() {
            format!("SOCKS5 · {}:{}", host, port)
        } else {
            frag.trim().to_string()
        };
        let mut ob = serde_json::Map::new();
        ob.insert("type".into(), json!("socks"));
        ob.insert("tag".into(), json!(name));
        ob.insert("server".into(), json!(host));
        ob.insert("server_port".into(), json!(port));
        ob.insert("version".into(), json!("5"));
        if let Some(ui) = user_opt {
            let (u, p) = ui.split_once(':').unwrap_or((ui, ""));
            let u_dec = urlencoding::decode(u).unwrap_or_else(|_| u.into()).into_owned();
            let p_dec = urlencoding::decode(p).unwrap_or_else(|_| p.into()).into_owned();
            if !u_dec.is_empty() {
                ob.insert("username".into(), json!(u_dec));
            }
            if !p_dec.is_empty() {
                ob.insert("password".into(), json!(p_dec));
            }
        }
        return Ok(CustomNode {
            id: Uuid::new_v4().to_string(),
            name,
            protocol: "socks5".into(),
            link: link.to_string(),
            host,
            port,
            parsed_outbound: Some(Value::Object(ob)),
            added_at: Utc::now().to_rfc3339(),
            enabled: true,
            sub_id: None,
            entry_proxy: None,
        });
    }

    if proto == "http" || proto == "https" {
        let (user_opt, hp) = match authority_part.rsplit_once('@') {
            Some((u, h)) => (Some(u), h),
            None => (None, authority_part),
        };
        let (host, port, _) = split_host_port_hop(hp)?;
        let is_tls = proto == "https";
        let name = if frag.trim().is_empty() {
            format!("{} · {}:{}", if is_tls { "HTTPS" } else { "HTTP" }, host, port)
        } else {
            frag.trim().to_string()
        };
        let mut ob = serde_json::Map::new();
        ob.insert("type".into(), json!("http"));
        ob.insert("tag".into(), json!(name));
        ob.insert("server".into(), json!(host));
        ob.insert("server_port".into(), json!(port));
        if let Some(ui) = user_opt {
            let (u, p) = ui.split_once(':').unwrap_or((ui, ""));
            let u_dec = urlencoding::decode(u).unwrap_or_else(|_| u.into()).into_owned();
            let p_dec = urlencoding::decode(p).unwrap_or_else(|_| p.into()).into_owned();
            if !u_dec.is_empty() {
                ob.insert("username".into(), json!(u_dec));
            }
            if !p_dec.is_empty() {
                ob.insert("password".into(), json!(p_dec));
            }
        }
        if is_tls {
            ob.insert("tls".into(), json!({ "enabled": true, "server_name": host }));
        }
        return Ok(CustomNode {
            id: Uuid::new_v4().to_string(),
            name,
            protocol: proto,
            link: link.to_string(),
            host,
            port,
            parsed_outbound: Some(Value::Object(ob)),
            added_at: Utc::now().to_rfc3339(),
            enabled: true,
            sub_id: None,
            entry_proxy: None,
        });
    }

    let legacy_ss_decoded;
    let effective_authority = if proto == "ss" && !authority_part.contains('@') {
        if let Ok(decoded) = decode_b64_flexible(authority_part) {
            if decoded.contains('@') {
                legacy_ss_decoded = decoded;
                legacy_ss_decoded.as_str()
            } else {
                authority_part
            }
        } else {
            authority_part
        }
    } else {
        authority_part
    };

    let (userinfo, hostport) = effective_authority
        .rsplit_once('@')
        .ok_or("Missing userinfo@host:port")?;
    let (host, port, hop_spec) = split_host_port_hop(hostport)?;
    let name = if frag.trim().is_empty() {
        format!("{} · {}:{}", proto.to_uppercase(), host, port)
    } else {
        frag.trim().to_string()
    };

    let parsed_outbound = match proto.as_str() {
        "vless" => {
            let uuid_dec = urlencoding::decode(userinfo)
                .unwrap_or_else(|_| userinfo.into())
                .into_owned();
            let sni = params.get("sni").cloned().unwrap_or_default();
            let pbk = params.get("pbk").cloned().unwrap_or_default();
            let sid = params.get("sid").cloned().unwrap_or_default();
            let fp = params.get("fp").cloned().unwrap_or_else(|| "chrome".into());
            let flow = params.get("flow").cloned().unwrap_or_default();
            let encryption = params
                .get("encryption")
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            let net = params.get("type").cloned().unwrap_or_else(|| "tcp".into());
            let security = params.get("security").cloned().unwrap_or_default();
            let path = params.get("path").cloned().unwrap_or_default();
            let ws_host = params.get("host").cloned().unwrap_or_default();
            let svc = params.get("serviceName").cloned().unwrap_or_default();
            let pqv = params
                .get("pqv")
                .or_else(|| params.get("mldsa65Verify"))
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            let ech = params
                .get("ech")
                .or_else(|| params.get("echConfigList"))
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            let mut ob = serde_json::Map::new();
            ob.insert("type".into(), json!("vless"));
            ob.insert("tag".into(), json!(name));
            ob.insert("server".into(), json!(host));
            ob.insert("server_port".into(), json!(port));
            ob.insert("uuid".into(), json!(uuid_dec));
            if !encryption.is_empty() && encryption != "none" {
                ob.insert("encryption".into(), json!(encryption));
            }
            if !flow.is_empty() {
                ob.insert("flow".into(), json!(flow));
            }
            if net == "ws" || net == "httpupgrade" {
                let mut tr = serde_json::Map::new();
                tr.insert("type".into(), json!(net));
                if !path.is_empty() {
                    tr.insert("path".into(), json!(path));
                }
                if !ws_host.is_empty() {
                    if net == "httpupgrade" {
                        tr.insert("host".into(), json!(ws_host));
                    } else {
                        tr.insert("headers".into(), json!({ "Host": ws_host }));
                    }
                }
                ob.insert("transport".into(), Value::Object(tr));
            } else if net == "grpc" && !svc.is_empty() {
                ob.insert("transport".into(), json!({ "type": "grpc", "service_name": svc }));
            } else if net == "xhttp" || net == "splithttp" {
                let mut tr = serde_json::Map::new();
                tr.insert("type".into(), json!("xhttp"));
                if !path.is_empty() {
                    tr.insert("path".into(), json!(path));
                }
                if !ws_host.is_empty() {
                    tr.insert("host".into(), json!(ws_host));
                }
                let xmode = params
                    .get("mode")
                    .cloned()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| "auto".into());
                tr.insert("mode".into(), json!(xmode));
                if let Some(raw_extra) = params.get("extra").map(|s| s.trim()).filter(|s| !s.is_empty()) {
                    if let Ok(parsed_extra) = serde_json::from_str::<Value>(raw_extra) {
                        tr.insert("extra".into(), parsed_extra);
                    } else {
                        tr.insert("extra".into(), json!(raw_extra));
                    }
                }
                ob.insert("transport".into(), Value::Object(tr));
            } else if net == "raw" {
                ob.insert("transport".into(), json!({ "type": "raw" }));
            }
            if !sni.is_empty() || !pbk.is_empty() || security == "tls" || security == "reality" {
                let mut tls = serde_json::Map::new();
                tls.insert("enabled".into(), json!(true));
                if !sni.is_empty() {
                    tls.insert("server_name".into(), json!(sni));
                }
                let insecure = params
                    .get("allowInsecure")
                    .or_else(|| params.get("insecure"))
                    .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
                    .unwrap_or(false);
                if insecure {
                    tls.insert("insecure".into(), json!(true));
                }
                if let Some(alpn) = params.get("alpn").filter(|s| !s.trim().is_empty()) {
                    let list: Vec<String> = alpn
                        .split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect();
                    if !list.is_empty() {
                        tls.insert("alpn".into(), json!(list));
                    }
                }
                if !ech.is_empty() {
                    tls.insert("ech_config_list".into(), json!(ech));
                }
                tls.insert("utls".into(), json!({ "enabled": true, "fingerprint": fp }));
                if !pbk.is_empty() {
                    let mut r = serde_json::Map::new();
                    r.insert("enabled".into(), json!(true));
                    r.insert("public_key".into(), json!(pbk));
                    if !sid.is_empty() {
                        r.insert("short_id".into(), json!(sid));
                    }
                    if !pqv.is_empty() {
                        r.insert("mldsa65_verify".into(), json!(pqv));
                    }
                    tls.insert("reality".into(), Value::Object(r));
                }
                ob.insert("tls".into(), Value::Object(tls));
            }
            Some(Value::Object(ob))
        }
        "ss" => {
            let decoded = decode_b64_flexible(userinfo).unwrap_or_else(|_| userinfo.to_string());
            let (method, password) = decoded
                .split_once(':')
                .unwrap_or(("2022-blake3-chacha20-poly1305", &decoded));
            Some(json!({
                "type": "shadowsocks",
                "tag": name,
                "server": host,
                "server_port": port,
                "method": method,
                "password": password
            }))
        }
        "hysteria2" | "hy2" => {
            let password = urlencoding::decode(userinfo)
                .unwrap_or_else(|_| userinfo.into())
                .into_owned();
            let sni = params
                .get("sni")
                .cloned()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| host.clone());
            let insecure = params
                .get("insecure")
                .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
                .unwrap_or(false);
            let mut ob = serde_json::Map::new();
            ob.insert("type".into(), json!("hysteria2"));
            ob.insert("tag".into(), json!(name));
            ob.insert("server".into(), json!(host));
            ob.insert("server_port".into(), json!(port));
            ob.insert("password".into(), json!(password));
            if let (Some(obfs), Some(obfs_pw)) = (params.get("obfs"), params.get("obfs-password")) {
                if !obfs.is_empty() {
                    ob.insert("obfs".into(), json!({ "type": obfs, "password": obfs_pw }));
                }
            }
            if let Some(up) = params.get("up").and_then(|v| parse_mbps(v)) {
                ob.insert("up_mbps".into(), json!(up));
            }
            if let Some(down) = params.get("down").and_then(|v| parse_mbps(v)) {
                ob.insert("down_mbps".into(), json!(down));
            }
            let effective_hop = params
                .get("mport")
                .filter(|s| !s.trim().is_empty())
                .cloned()
                .or_else(|| hop_spec.clone());
            if let Some(spec) = effective_hop {
                let ports = hop_spec_to_singbox_ports(&spec);
                if !ports.is_empty() {
                    let hi = params
                        .get("hop_interval")
                        .or_else(|| params.get("hop-interval"))
                        .and_then(|s| s.trim().trim_end_matches('s').parse::<u64>().ok())
                        .unwrap_or(30)
                        .clamp(5, 3600);
                    ob.insert("server_ports".into(), json!(ports));
                    ob.insert("hop_interval".into(), json!(format!("{hi}s")));
                }
            }
            let mut tls = serde_json::Map::new();
            tls.insert("enabled".into(), json!(true));
            tls.insert("server_name".into(), json!(sni));
            tls.insert("insecure".into(), json!(insecure));
            if let Some(alpn) = params.get("alpn").filter(|s| !s.trim().is_empty()) {
                let list: Vec<String> = alpn
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
                if !list.is_empty() {
                    tls.insert("alpn".into(), json!(list));
                }
            }
            ob.insert("tls".into(), Value::Object(tls));
            Some(Value::Object(ob))
        }
        "tuic" => {
            let (raw_uuid, raw_pw) = userinfo.split_once(':').unwrap_or((userinfo, ""));
            let uuid = urlencoding::decode(raw_uuid)
                .unwrap_or_else(|_| raw_uuid.into())
                .into_owned();
            let password = urlencoding::decode(raw_pw)
                .unwrap_or_else(|_| raw_pw.into())
                .into_owned();
            let sni = params
                .get("sni")
                .cloned()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| host.clone());
            let cc = params
                .get("congestion_control")
                .cloned()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "bbr".into());
            let udp_mode = params
                .get("udp_relay_mode")
                .cloned()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "native".into());
            let insecure = params
                .get("allow_insecure")
                .or_else(|| params.get("insecure"))
                .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
                .unwrap_or(false);
            let zero_rtt = params
                .get("reduce_rtt")
                .or_else(|| params.get("zero_rtt_handshake"))
                .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
                .unwrap_or(false);
            let alpn_list: Vec<String> = params
                .get("alpn")
                .filter(|s| !s.trim().is_empty())
                .map(|a| {
                    a.split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect()
                })
                .unwrap_or_else(|| vec!["h3".into()]);
            Some(json!({
                "type": "tuic",
                "tag": name,
                "server": host,
                "server_port": port,
                "uuid": uuid,
                "password": password,
                "congestion_control": cc,
                "udp_relay_mode": udp_mode,
                "zero_rtt_handshake": zero_rtt,
                "tls": {
                    "enabled": true,
                    "server_name": sni,
                    "insecure": insecure,
                    "alpn": alpn_list
                }
            }))
        }
        "trojan" => {
            let trojan_pw = urlencoding::decode(userinfo)
                .unwrap_or_else(|_| userinfo.into())
                .into_owned();
            let sni = params.get("sni").cloned().unwrap_or_else(|| host.clone());
            let net = params.get("type").cloned().unwrap_or_else(|| "tcp".into());
            let path = params.get("path").cloned().unwrap_or_default();
            let ws_host = params.get("host").cloned().unwrap_or_default();
            let insecure = params
                .get("allowInsecure")
                .or_else(|| params.get("insecure"))
                .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
                .unwrap_or(false);
            let mut tls = serde_json::Map::new();
            tls.insert("enabled".into(), json!(true));
            tls.insert("server_name".into(), json!(sni));
            if insecure {
                tls.insert("insecure".into(), json!(true));
            }
            if let Some(alpn) = params.get("alpn").filter(|s| !s.trim().is_empty()) {
                let list: Vec<String> = alpn
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
                if !list.is_empty() {
                    tls.insert("alpn".into(), json!(list));
                }
            }
            let mut ob = serde_json::Map::new();
            ob.insert("type".into(), json!("trojan"));
            ob.insert("tag".into(), json!(name));
            ob.insert("server".into(), json!(host));
            ob.insert("server_port".into(), json!(port));
            ob.insert("password".into(), json!(trojan_pw));
            ob.insert("tls".into(), Value::Object(tls));
            if net == "ws" || net == "httpupgrade" {
                let mut tr = serde_json::Map::new();
                tr.insert("type".into(), json!(net));
                if !path.is_empty() {
                    tr.insert("path".into(), json!(path));
                }
                if !ws_host.is_empty() {
                    if net == "httpupgrade" {
                        tr.insert("host".into(), json!(ws_host));
                    } else {
                        tr.insert("headers".into(), json!({ "Host": ws_host }));
                    }
                }
                ob.insert("transport".into(), Value::Object(tr));
            }
            Some(Value::Object(ob))
        }
        "anytls" => {
            let pw = urlencoding::decode(userinfo)
                .unwrap_or_else(|_| userinfo.into())
                .into_owned();
            let sni = params.get("sni").cloned().unwrap_or_else(|| host.clone());
            let fp = params
                .get("fp")
                .cloned()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "chrome".into());
            let insecure = params
                .get("allowInsecure")
                .or_else(|| params.get("insecure"))
                .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
                .unwrap_or(false);
            let mut tls = serde_json::Map::new();
            tls.insert("enabled".into(), json!(true));
            tls.insert("server_name".into(), json!(sni));
            if insecure {
                tls.insert("insecure".into(), json!(true));
            }
            if let Some(alpn) = params.get("alpn").filter(|s| !s.trim().is_empty()) {
                let list: Vec<String> = alpn
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
                if !list.is_empty() {
                    tls.insert("alpn".into(), json!(list));
                }
            }
            tls.insert("utls".into(), json!({ "enabled": true, "fingerprint": fp }));
            let mut ob = serde_json::Map::new();
            ob.insert("type".into(), json!("anytls"));
            ob.insert("tag".into(), json!(name));
            ob.insert("server".into(), json!(host));
            ob.insert("server_port".into(), json!(port));
            ob.insert("password".into(), json!(pw));
            ob.insert("tls".into(), Value::Object(tls));
            Some(Value::Object(ob))
        }
        "wireguard" | "wg" | "amneziawg" | "awg" => {
            let priv_k = urlencoding::decode(userinfo)
                .unwrap_or_else(|_| userinfo.into())
                .into_owned();
            let pub_k = params
                .get("publickey")
                .or_else(|| params.get("public_key"))
                .cloned()
                .unwrap_or_default();
            let addrs: Vec<String> = params
                .get("address")
                .map(|a| {
                    a.split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect()
                })
                .unwrap_or_else(|| vec!["172.16.0.2/32".into()]);
            let mtu: u64 = params.get("mtu").and_then(|v| v.parse().ok()).unwrap_or(1280);
            let mut ob = serde_json::Map::new();
            ob.insert("type".into(), json!("wireguard"));
            ob.insert("tag".into(), json!(name));
            ob.insert("server".into(), json!(host));
            ob.insert("server_port".into(), json!(port));
            ob.insert("private_key".into(), json!(priv_k));
            ob.insert("peer_public_key".into(), json!(pub_k));
            ob.insert("local_address".into(), json!(addrs));
            ob.insert("mtu".into(), json!(mtu));
            if let Some(res) = params.get("reserved").filter(|s| !s.trim().is_empty()) {
                let bytes: Vec<u64> = res
                    .split(',')
                    .filter_map(|x| x.trim().parse::<u64>().ok())
                    .collect();
                if bytes.len() == 3 {
                    ob.insert("reserved".into(), json!(bytes));
                }
            }
            let mut awg = serde_json::Map::new();
            for k in ["jc", "jmin", "jmax", "s1", "s2", "h1", "h2", "h3", "h4"] {
                if let Some(val) = params.get(k).and_then(|s| s.trim().parse::<u64>().ok()) {
                    awg.insert(k.into(), json!(val));
                }
            }
            if !awg.is_empty() {
                ob.insert("amnezia_wg".into(), Value::Object(awg));
            }
            Some(Value::Object(ob))
        }
        _ => None,
    };

    Ok(CustomNode {
        id: Uuid::new_v4().to_string(),
        name,
        protocol: match proto.as_str() {
            "hy2" => "hysteria2".into(),
            "wg" => "wireguard".into(),
            "awg" | "amneziawg" => "amneziawg".into(),
            _ => proto,
        },
        link: link.to_string(),
        host,
        port,
        parsed_outbound,
        added_at: Utc::now().to_rfc3339(),
        enabled: true,
        sub_id: None,
        entry_proxy: None,
    })
}

fn parse_yaml_transport(p: &serde_yaml::Value) -> Option<Value> {
    let net = p.get("network").and_then(|v| v.as_str()).unwrap_or("tcp");
    if net == "ws" {
        let ws_opts = p.get("ws-opts");
        let path = ws_opts
            .and_then(|o| o.get("path"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let ws_host = ws_opts
            .and_then(|o| o.get("headers"))
            .and_then(|h| h.get("Host"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let is_upgrade = ws_opts
            .and_then(|o| o.get("v2ray-http-upgrade"))
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let mut tr = serde_json::Map::new();
        tr.insert("type".into(), json!(if is_upgrade { "httpupgrade" } else { "ws" }));
        if !path.is_empty() {
            tr.insert("path".into(), json!(path));
        }
        if !ws_host.is_empty() {
            if is_upgrade {
                tr.insert("host".into(), json!(ws_host));
            } else {
                tr.insert("headers".into(), json!({ "Host": ws_host }));
            }
        }
        Some(Value::Object(tr))
    } else if net == "grpc" {
        let svc = p
            .get("grpc-opts")
            .and_then(|o| o.get("grpc-service-name"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if !svc.is_empty() {
            Some(json!({ "type": "grpc", "service_name": svc }))
        } else {
            None
        }
    } else {
        None
    }
}

fn parse_yaml_alpn(p: &serde_yaml::Value) -> Vec<String> {
    p.get("alpn")
        .and_then(|v| v.as_sequence())
        .map(|seq| {
            seq.iter()
                .filter_map(|x| x.as_str())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

pub fn parse_clash_yaml_proxies(yaml_text: &str) -> Result<Vec<CustomNode>, String> {
    let doc: serde_yaml::Value =
        serde_yaml::from_str(yaml_text).map_err(|e| format!("Invalid Clash YAML: {e}"))?;
    let proxies = doc
        .get("proxies")
        .and_then(|p| p.as_sequence())
        .ok_or_else(|| "Clash YAML has no proxies list".to_string())?;

    let mut nodes = Vec::new();
    for p in proxies {
        let Some(typ) = p.get("type").and_then(|v| v.as_str()) else { continue };
        let Some(name) = p.get("name").and_then(|v| v.as_str()) else { continue };
        let Some(server) = p.get("server").and_then(|v| v.as_str()).map(str::trim).filter(|s| !s.is_empty()) else { continue };
        let Some(port) = p.get("port").and_then(|v| v.as_u64()).filter(|&n| (1..=65535).contains(&n)) else { continue };
        let port_u16 = port as u16;
        let ob = match typ {
            "vless" => {
                let uuid = p.get("uuid").and_then(|v| v.as_str()).unwrap_or("");
                let mut m = serde_json::Map::new();
                m.insert("type".into(), json!("vless"));
                m.insert("tag".into(), json!(name));
                m.insert("server".into(), json!(server));
                m.insert("server_port".into(), json!(port_u16));
                m.insert("uuid".into(), json!(uuid));
                if let Some(flow) = p.get("flow").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
                    m.insert("flow".into(), json!(flow));
                }
                if let Some(tr) = parse_yaml_transport(p) {
                    m.insert("transport".into(), tr);
                }
                let reality_opts = p.get("reality-opts");
                let pbk = reality_opts
                    .and_then(|r| r.get("public-key"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let sid = reality_opts
                    .and_then(|r| r.get("short-id"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let tls_on = p.get("tls").and_then(|v| v.as_bool()).unwrap_or(false) || !pbk.is_empty();
                if tls_on {
                    let sni = p.get("servername").and_then(|v| v.as_str()).unwrap_or(server);
                    let insec = p.get("skip-cert-verify").and_then(|v| v.as_bool()).unwrap_or(false);
                    let fp = p.get("client-fingerprint").and_then(|v| v.as_str()).unwrap_or("chrome");
                    let mut tls = serde_json::Map::new();
                    tls.insert("enabled".into(), json!(true));
                    tls.insert("server_name".into(), json!(sni));
                    if insec {
                        tls.insert("insecure".into(), json!(true));
                    }
                    let alpn = parse_yaml_alpn(p);
                    if !alpn.is_empty() {
                        tls.insert("alpn".into(), json!(alpn));
                    }
                    tls.insert("utls".into(), json!({ "enabled": true, "fingerprint": fp }));
                    if !pbk.is_empty() {
                        let mut r = serde_json::Map::new();
                        r.insert("enabled".into(), json!(true));
                        r.insert("public_key".into(), json!(pbk));
                        if !sid.is_empty() {
                            r.insert("short_id".into(), json!(sid));
                        }
                        tls.insert("reality".into(), Value::Object(r));
                    }
                    m.insert("tls".into(), Value::Object(tls));
                }
                Some(Value::Object(m))
            }
            "vmess" => {
                let uuid = p.get("uuid").and_then(|v| v.as_str()).unwrap_or("");
                let mut m = serde_json::Map::new();
                m.insert("type".into(), json!("vmess"));
                m.insert("tag".into(), json!(name));
                m.insert("server".into(), json!(server));
                m.insert("server_port".into(), json!(port_u16));
                m.insert("uuid".into(), json!(uuid));
                m.insert("security".into(), json!("auto"));
                if let Some(tr) = parse_yaml_transport(p) {
                    m.insert("transport".into(), tr);
                }
                if p.get("tls").and_then(|v| v.as_bool()).unwrap_or(false) {
                    let sni = p.get("servername").and_then(|v| v.as_str()).unwrap_or(server);
                    let insec = p.get("skip-cert-verify").and_then(|v| v.as_bool()).unwrap_or(false);
                    let mut tls = serde_json::Map::new();
                    tls.insert("enabled".into(), json!(true));
                    tls.insert("server_name".into(), json!(sni));
                    if insec {
                        tls.insert("insecure".into(), json!(true));
                    }
                    let alpn = parse_yaml_alpn(p);
                    if !alpn.is_empty() {
                        tls.insert("alpn".into(), json!(alpn));
                    }
                    m.insert("tls".into(), Value::Object(tls));
                }
                Some(Value::Object(m))
            }
            "ss" => {
                let cipher = p.get("cipher").and_then(|v| v.as_str()).unwrap_or("aes-256-gcm");
                let pw = p.get("password").and_then(|v| v.as_str()).unwrap_or("");
                Some(json!({ "type": "shadowsocks", "tag": name, "server": server, "server_port": port_u16, "method": cipher, "password": pw }))
            }
            "trojan" => {
                let pw = p.get("password").and_then(|v| v.as_str()).unwrap_or("");
                let sni = p.get("sni").and_then(|v| v.as_str()).unwrap_or(server);
                let insec = p.get("skip-cert-verify").and_then(|v| v.as_bool()).unwrap_or(false);
                let mut tls = serde_json::Map::new();
                tls.insert("enabled".into(), json!(true));
                tls.insert("server_name".into(), json!(sni));
                if insec {
                    tls.insert("insecure".into(), json!(true));
                }
                let alpn = parse_yaml_alpn(p);
                if !alpn.is_empty() {
                    tls.insert("alpn".into(), json!(alpn));
                }
                let mut m = serde_json::Map::new();
                m.insert("type".into(), json!("trojan"));
                m.insert("tag".into(), json!(name));
                m.insert("server".into(), json!(server));
                m.insert("server_port".into(), json!(port_u16));
                m.insert("password".into(), json!(pw));
                m.insert("tls".into(), Value::Object(tls));
                if let Some(tr) = parse_yaml_transport(p) {
                    m.insert("transport".into(), tr);
                }
                Some(Value::Object(m))
            }
            "hysteria2" => {
                let pw = p.get("password").and_then(|v| v.as_str()).unwrap_or("");
                let sni = p.get("sni").and_then(|v| v.as_str()).unwrap_or(server);
                let insec = p.get("skip-cert-verify").and_then(|v| v.as_bool()).unwrap_or(false);
                let mut tls = serde_json::Map::new();
                tls.insert("enabled".into(), json!(true));
                tls.insert("server_name".into(), json!(sni));
                tls.insert("insecure".into(), json!(insec));
                let alpn = parse_yaml_alpn(p);
                if !alpn.is_empty() {
                    tls.insert("alpn".into(), json!(alpn));
                }
                let mut m = serde_json::Map::new();
                m.insert("type".into(), json!("hysteria2"));
                m.insert("tag".into(), json!(name));
                m.insert("server".into(), json!(server));
                m.insert("server_port".into(), json!(port_u16));
                m.insert("password".into(), json!(pw));
                if let Some(obfs) = p.get("obfs").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
                    let obfs_pw = p.get("obfs-password").and_then(|v| v.as_str()).unwrap_or("");
                    m.insert("obfs".into(), json!({ "type": obfs, "password": obfs_pw }));
                }
                if let Some(up) = p.get("up").and_then(|v| v.as_u64().or_else(|| v.as_str().and_then(parse_mbps))) {
                    m.insert("up_mbps".into(), json!(up));
                }
                if let Some(down) = p.get("down").and_then(|v| v.as_u64().or_else(|| v.as_str().and_then(parse_mbps))) {
                    m.insert("down_mbps".into(), json!(down));
                }
                if let Some(ports_str) = p.get("ports").and_then(|v| v.as_str()).filter(|s| !s.trim().is_empty()) {
                    let sp = hop_spec_to_singbox_ports(ports_str);
                    if !sp.is_empty() {
                        m.insert("server_ports".into(), json!(sp));
                        let hi = p.get("hop-interval").and_then(|v| v.as_u64()).unwrap_or(30).clamp(5, 3600);
                        m.insert("hop_interval".into(), json!(format!("{hi}s")));
                    }
                }
                m.insert("tls".into(), Value::Object(tls));
                Some(Value::Object(m))
            }
            "hysteria" => {
                let auth = p.get("auth-str").and_then(|v| v.as_str()).unwrap_or("");
                let sni = p.get("sni").and_then(|v| v.as_str()).unwrap_or(server);
                let insec = p.get("skip-cert-verify").and_then(|v| v.as_bool()).unwrap_or(false);
                let up = p.get("up").and_then(|v| v.as_u64().or_else(|| v.as_str().and_then(parse_mbps))).unwrap_or(50);
                let down = p.get("down").and_then(|v| v.as_u64().or_else(|| v.as_str().and_then(parse_mbps))).unwrap_or(100);
                let mut m = serde_json::Map::new();
                m.insert("type".into(), json!("hysteria"));
                m.insert("tag".into(), json!(name));
                m.insert("server".into(), json!(server));
                m.insert("server_port".into(), json!(port_u16));
                m.insert("up_mbps".into(), json!(up));
                m.insert("down_mbps".into(), json!(down));
                if !auth.is_empty() { m.insert("auth_str".into(), json!(auth)); }
                if let Some(obfs) = p.get("obfs").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
                    m.insert("obfs".into(), json!(obfs));
                }
                m.insert("tls".into(), json!({ "enabled": true, "server_name": sni, "insecure": insec }));
                Some(Value::Object(m))
            }
            "tuic" => {
                let uuid = p.get("uuid").and_then(|v| v.as_str()).unwrap_or("");
                let pw = p.get("password").and_then(|v| v.as_str()).unwrap_or("");
                let sni = p.get("sni").and_then(|v| v.as_str()).unwrap_or(server);
                let insec = p.get("skip-cert-verify").and_then(|v| v.as_bool()).unwrap_or(false);
                let alpn = {
                    let a = parse_yaml_alpn(p);
                    if a.is_empty() { vec!["h3".into()] } else { a }
                };
                Some(json!({ "type": "tuic", "tag": name, "server": server, "server_port": port_u16, "uuid": uuid, "password": pw, "tls": { "enabled": true, "server_name": sni, "insecure": insec, "alpn": alpn } }))
            }
            "wireguard" => {
                let priv_k = p.get("private-key").and_then(|v| v.as_str()).unwrap_or("");
                let pub_k = p.get("public-key").and_then(|v| v.as_str()).unwrap_or("");
                let ip = p.get("ip").and_then(|v| v.as_str()).unwrap_or("172.16.0.2");
                let ip_cidr = if ip.contains('/') { ip.to_string() } else { format!("{ip}/32") };
                let mut local_addrs = vec![ip_cidr];
                if let Some(v6) = p.get("ipv6").and_then(|v| v.as_str()).filter(|s| !s.trim().is_empty()) {
                    let v6_cidr = if v6.contains('/') { v6.to_string() } else { format!("{v6}/128") };
                    local_addrs.push(v6_cidr);
                }
                let mtu = p.get("mtu").and_then(|v| v.as_u64()).unwrap_or(1280);
                let mut m = serde_json::Map::new();
                m.insert("type".into(), json!("wireguard"));
                m.insert("tag".into(), json!(name));
                m.insert("server".into(), json!(server));
                m.insert("server_port".into(), json!(port_u16));
                m.insert("private_key".into(), json!(priv_k));
                m.insert("peer_public_key".into(), json!(pub_k));
                m.insert("local_address".into(), json!(local_addrs));
                m.insert("mtu".into(), json!(mtu));
                if let Some(res) = p.get("reserved").and_then(|v| v.as_sequence()) {
                    let bytes: Vec<u64> = res.iter().filter_map(|x| x.as_u64()).collect();
                    if !bytes.is_empty() {
                        m.insert("reserved".into(), json!(bytes));
                    }
                }
                Some(Value::Object(m))
            }
            "socks5" => {
                let mut m = serde_json::Map::new();
                m.insert("type".into(), json!("socks"));
                m.insert("tag".into(), json!(name));
                m.insert("server".into(), json!(server));
                m.insert("server_port".into(), json!(port_u16));
                m.insert("version".into(), json!("5"));
                if let Some(u) = p.get("username").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
                    m.insert("username".into(), json!(u));
                }
                if let Some(pw) = p.get("password").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
                    m.insert("password".into(), json!(pw));
                }
                Some(Value::Object(m))
            }
            "http" => {
                let mut m = serde_json::Map::new();
                m.insert("type".into(), json!("http"));
                m.insert("tag".into(), json!(name));
                m.insert("server".into(), json!(server));
                m.insert("server_port".into(), json!(port_u16));
                if let Some(u) = p.get("username").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
                    m.insert("username".into(), json!(u));
                }
                if let Some(pw) = p.get("password").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
                    m.insert("password".into(), json!(pw));
                }
                if p.get("tls").and_then(|v| v.as_bool()).unwrap_or(false) {
                    let sni = p.get("sni").or_else(|| p.get("servername")).and_then(|v| v.as_str()).unwrap_or(server);
                    let insec = p.get("skip-cert-verify").and_then(|v| v.as_bool()).unwrap_or(false);
                    m.insert("tls".into(), json!({ "enabled": true, "server_name": sni, "insecure": insec }));
                }
                Some(Value::Object(m))
            }
            _ => None,
        };
        if let Some(parsed) = ob {
            nodes.push(CustomNode {
                id: Uuid::new_v4().to_string(),
                name: name.to_string(),
                protocol: typ.to_string(),
                link: format!("clash-import://{typ}/{server}:{port_u16}#{}", urlencoding::encode(name)),
                host: server.to_string(),
                port: port_u16,
                parsed_outbound: Some(parsed),
                added_at: Utc::now().to_rfc3339(),
                enabled: true,
                sub_id: None,
                entry_proxy: None,
            });
        }
    }
    if nodes.is_empty() {
        return Err("No supported proxies found in Clash YAML".into());
    }
    Ok(nodes)
}
