use crate::core_check::detect_psiphon_binaries;
use crate::mixed::exit_pin::{expand_country_preference, is_google_friendly};
use crate::models::{
    ConnectivityProbeResult, DeepCheckProbe, DeepCheckReport, HopIpCheck, IpCheckerSample,
    IpLeakAuditReport, LatencyResult, LatencyTarget, MixedSettings, NetworkTrace,
    PsiphonDetectReport, PsiphonPortProbe, ValidationCheck,
};
use rand::Rng;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock, RwLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{lookup_host, TcpStream, UdpSocket};
use tokio::process::Command;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

pub const DEFAULT_CONNECTIVITY_URLS: &[(&str, &str)] = &[
    ("Google Android 204", "http://connectivitycheck.gstatic.com/generate_204"),
    ("Google Clients3 204", "http://clients3.google.com/generate_204"),
    ("Google Static 204", "http://www.gstatic.com/generate_204"),
    ("Cloudflare Captive 204", "http://cp.cloudflare.com/generate_204"),
    ("Apple Captive Detect", "http://captive.apple.com/hotspot-detect.html"),
    ("Microsoft NCSI Connect", "http://www.msftconnecttest.com/connecttest.txt"),
    ("Firefox DetectPortal", "http://detectportal.firefox.com/success.txt"),
];

pub const PSIPHON_REGIONS: &[&str] = &[
    "AUTO", "QA", "OM", "AE", "SA", "BH", "KW", "JO", "TR",
    "DE", "NL", "GB", "FR", "CH", "SE", "FI", "AT", "NO", "PL", "IT", "ES", "IE",
    "US", "CA", "BR",
    "JP", "SG", "KR", "AU", "TW", "IN",
];

pub fn colo_to_region(colo: &str) -> Option<&'static str> {
    match colo.trim().to_ascii_uppercase().as_str() {
        "DOH" => Some("QA · Doha"),
        "MCT" => Some("OM · Muscat"),
        "DXB" => Some("AE · Dubai"),
        "RUH" => Some("SA · Riyadh"),
        "JED" => Some("SA · Jeddah"),
        "DMM" => Some("SA · Dammam"),
        "BAH" => Some("BH · Manama"),
        "KWI" => Some("KW · Kuwait"),
        "AMM" => Some("JO · Amman"),
        "IST" => Some("TR · Istanbul"),
        "FRA" => Some("DE · Frankfurt"),
        "MUC" => Some("DE · Munich"),
        "AMS" => Some("NL · Amsterdam"),
        "LHR" => Some("GB · London"),
        "CDG" => Some("FR · Paris"),
        "ZRH" => Some("CH · Zurich"),
        "ARN" => Some("SE · Stockholm"),
        "HEL" => Some("FI · Helsinki"),
        "VIE" => Some("AT · Vienna"),
        "OSL" => Some("NO · Oslo"),
        "WAW" => Some("PL · Warsaw"),
        "MXP" => Some("IT · Milan"),
        "MAD" => Some("ES · Madrid"),
        "DUB" => Some("IE · Dublin"),
        "IAD" => Some("US · Ashburn"),
        "EWR" => Some("US · Newark"),
        "LAX" => Some("US · Los Angeles"),
        "SJC" => Some("US · San Jose"),
        "YYZ" => Some("CA · Toronto"),
        "NRT" => Some("JP · Tokyo"),
        "SIN" => Some("SG · Singapore"),
        "ICN" => Some("KR · Seoul"),
        "SYD" => Some("AU · Sydney"),
        _ => None,
    }
}

static DIRECT_PROBE_BYPASS: AtomicBool = AtomicBool::new(true);
static HARSH_NETWORK_MODE: AtomicBool = AtomicBool::new(true);

pub fn set_direct_probe_bypass(v: bool) {
    DIRECT_PROBE_BYPASS.store(v, Ordering::Relaxed);
}

pub fn is_direct_probe_bypass() -> bool {
    DIRECT_PROBE_BYPASS.load(Ordering::Relaxed)
}

pub fn set_harsh_network_mode(v: bool) {
    HARSH_NETWORK_MODE.store(v, Ordering::Relaxed);
}

pub fn is_harsh_network_mode() -> bool {
    HARSH_NETWORK_MODE.load(Ordering::Relaxed)
}

pub fn is_iran_dns_sinkhole(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            (o[0] == 10 && o[1] == 10 && o[2] == 34)
                || v4.is_unspecified()
                || v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
        }
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unspecified(),
    }
}

pub fn build_probe_http_client(timeout_ms: u64, direct_bypass: bool) -> reqwest::Client {
    let mut builder = reqwest::Client::builder()
        .timeout(Duration::from_millis(timeout_ms.max(1500)))
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(concat!("Echelon/", env!("CARGO_PKG_VERSION")));
    if direct_bypass {
        builder = builder.no_proxy();
        if let Some(ip_str) = crate::win_native::detect_physical_egress().ipv4 {
            if let Ok(v4) = ip_str.parse::<Ipv4Addr>() {
                builder = builder.local_address(Some(IpAddr::V4(v4)));
            }
        }
    }
    builder.build().unwrap_or_else(|_| reqwest::Client::new())
}

static SHARED_HTTP_CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
static SHARED_DIRECT_HTTP_CLIENT: OnceLock<reqwest::Client> = OnceLock::new();

fn shared_http_client() -> Result<&'static reqwest::Client, String> {
    if is_direct_probe_bypass() {
        if let Some(c) = SHARED_DIRECT_HTTP_CLIENT.get() {
            return Ok(c);
        }
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .user_agent(concat!("Echelon/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| e.to_string())?;
        let _ = SHARED_DIRECT_HTTP_CLIENT.set(client);
        return Ok(SHARED_DIRECT_HTTP_CLIENT
            .get()
            .expect("initialized direct shared client"));
    }
    if let Some(c) = SHARED_HTTP_CLIENT.get() {
        return Ok(c);
    }
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(concat!("Echelon/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| e.to_string())?;
    let _ = SHARED_HTTP_CLIENT.set(client);
    Ok(SHARED_HTTP_CLIENT.get().expect("initialized shared client"))
}

static DNS_CACHE: OnceLock<RwLock<HashMap<String, (Instant, Vec<IpAddr>)>>> = OnceLock::new();
const DNS_CACHE_TTL: Duration = Duration::from_secs(300);

pub fn clear_dns_cache() {
    if let Some(lock) = DNS_CACHE.get() {
        if let Ok(mut w) = lock.write() {
            w.clear();
        }
    }
}

pub async fn resolve_host_unpoisoned(host: &str, port: u16, direct_bypass: bool) -> Vec<SocketAddr> {
    let clean = host.trim().trim_start_matches('[').trim_end_matches(']');
    if clean.is_empty() {
        return Vec::new();
    }
    if let Ok(ip) = clean.parse::<IpAddr>() {
        return vec![SocketAddr::new(ip, port)];
    }
    if clean.eq_ignore_ascii_case("localhost") {
        return vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)];
    }
    let egress_ip = crate::win_native::detect_physical_egress()
        .ipv4
        .unwrap_or_else(|| "default".into());
    let cache_key = format!("{direct_bypass}:{egress_ip}:{}", clean.to_ascii_lowercase());
    let cache = DNS_CACHE.get_or_init(|| RwLock::new(HashMap::new()));
    if let Ok(r) = cache.read() {
        if let Some((ts, ips)) = r.get(&cache_key) {
            if ts.elapsed() < DNS_CACHE_TTL && !ips.is_empty() {
                return ips.iter().map(|&ip| SocketAddr::new(ip, port)).collect();
            }
        }
    }

    let mut resolved_ips: Vec<IpAddr> = Vec::new();
    if let Ok(Ok(addrs)) = tokio::time::timeout(
        Duration::from_millis(1200),
        lookup_host((clean, port)),
    )
    .await
    {
        for sa in addrs {
            if !is_iran_dns_sinkhole(sa.ip()) && !resolved_ips.contains(&sa.ip()) {
                resolved_ips.push(sa.ip());
            }
        }
    }

    // Concurrent hedged DoH JSON race over numeric IPs (bypasses ISP DNS hijacking & sinkholes)
    if resolved_ips.is_empty() {
        let client = build_probe_http_client(2200, direct_bypass);
        let mut set = JoinSet::new();
        for doh in [
            format!("https://1.1.1.1/dns-query?name={clean}&type=A"),
            format!("https://1.0.0.1/dns-query?name={clean}&type=A"),
            format!("https://9.9.9.9:5053/dns-query?name={clean}&type=A"),
        ] {
            let c = client.clone();
            set.spawn(async move {
                let resp = c
                    .get(&doh)
                    .header("Accept", "application/dns-json")
                    .send()
                    .await
                    .ok()?;
                if !resp.status().is_success() {
                    return None;
                }
                let val = resp.json::<Value>().await.ok()?;
                let mut ips = Vec::new();
                if let Some(answers) = val.get("Answer").and_then(|v| v.as_array()) {
                    for ans in answers {
                        if ans.get("type").and_then(|t| t.as_u64()) == Some(1) {
                            if let Some(data) = ans.get("data").and_then(|d| d.as_str()) {
                                if let Ok(ip) = data.trim().parse::<IpAddr>() {
                                    if !is_iran_dns_sinkhole(ip) && !ips.contains(&ip) {
                                        ips.push(ip);
                                    }
                                }
                            }
                        }
                    }
                }
                if ips.is_empty() { None } else { Some(ips) }
            });
        }
        while let Some(res) = set.join_next().await {
            if let Ok(Some(ips)) = res {
                resolved_ips = ips;
                set.abort_all();
                break;
            }
        }
    }

    if !resolved_ips.is_empty() {
        if let Ok(mut w) = cache.write() {
            if w.len() >= 2048 {
                w.clear();
            }
            w.insert(cache_key, (Instant::now(), resolved_ips.clone()));
        }
        return resolved_ips.into_iter().map(|ip| SocketAddr::new(ip, port)).collect();
    }
    Vec::new()
}

fn split_host_port_target(target: &str) -> Option<(String, u16)> {
    let t = target.trim();
    if let Ok(sa) = t.parse::<SocketAddr>() {
        return Some((sa.ip().to_string(), sa.port()));
    }
    if let Some(rest) = t.strip_prefix('[') {
        let (h, p_part) = rest.split_once("]:")?;
        let p = p_part.parse::<u16>().ok()?;
        return Some((h.to_string(), p));
    }
    let (h, p_str) = t.rsplit_once(':')?;
    let p = p_str.parse::<u16>().ok()?;
    Some((h.to_string(), p))
}

pub async fn connect_tcp_probe(
    target: &str,
    timeout_ms: u64,
    direct_bypass: bool,
) -> Result<TcpStream, String> {
    let remote = if let Ok(sa) = target.trim().parse::<SocketAddr>() {
        sa
    } else if let Some((h, p)) = split_host_port_target(target) {
        let addrs = resolve_host_unpoisoned(&h, p, direct_bypass).await;
        addrs
            .into_iter()
            .next()
            .ok_or_else(|| format!("DNS resolution failed for {target}"))?
    } else {
        return Err(format!("Invalid target {target}"));
    };

    if direct_bypass && !remote.ip().is_loopback() && remote.is_ipv4() {
        let egress = crate::win_native::detect_physical_egress();
        if let Some(v4) = egress.ipv4.as_deref().and_then(|s| s.parse::<Ipv4Addr>().ok()) {
            if let Ok(sock) = tokio::net::TcpSocket::new_v4() {
                if sock.bind(SocketAddr::new(IpAddr::V4(v4), 0)).is_ok() {
                    #[cfg(windows)]
                    if let Some(if_idx) = egress.if_index {
                        use std::os::windows::io::AsRawSocket;
                        crate::win_native::bind_socket_to_physical_if(sock.as_raw_socket(), if_idx);
                    }
                    if let Ok(Ok(stream)) = tokio::time::timeout(
                        Duration::from_millis(timeout_ms),
                        sock.connect(remote),
                    )
                    .await
                    {
                        return Ok(stream);
                    }
                }
            }
        }
    }

    tokio::time::timeout(Duration::from_millis(timeout_ms), TcpStream::connect(remote))
        .await
        .map_err(|_| format!("timeout ({timeout_ms}ms)"))?
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::ConnectionRefused {
                format!("connection_refused: {e}")
            } else {
                e.to_string()
            }
        })
}

pub async fn bind_udp_probe(target_is_v6: bool, direct_bypass: bool) -> Result<UdpSocket, String> {
    if !target_is_v6 && direct_bypass {
        let egress = crate::win_native::detect_physical_egress();
        if let Some(v4) = egress.ipv4.as_deref().and_then(|s| s.parse::<Ipv4Addr>().ok()) {
            if let Ok(sock) = UdpSocket::bind(SocketAddr::new(IpAddr::V4(v4), 0)).await {
                #[cfg(windows)]
                if let Some(if_idx) = egress.if_index {
                    use std::os::windows::io::AsRawSocket;
                    crate::win_native::bind_socket_to_physical_if(sock.as_raw_socket(), if_idx);
                }
                return Ok(sock);
            }
        }
    }
    let bind_addr = if target_is_v6 { "[::]:0" } else { "0.0.0.0:0" };
    UdpSocket::bind(bind_addr)
        .await
        .map_err(|e| format!("UDP bind failed: {e}"))
}

pub fn is_valid_quic_vn_packet(buf: &[u8]) -> bool {
    buf.len() >= 7 && (buf[0] & 0x80) != 0 && buf[1..5] == [0, 0, 0, 0]
}

pub async fn probe_quic(host: &str, port: u16, timeout_ms: u64) -> Result<u64, String> {
    let direct_bypass = is_direct_probe_bypass();
    let addrs = resolve_host_unpoisoned(host, port, direct_bypass).await;
    let remote = addrs
        .into_iter()
        .next()
        .ok_or_else(|| "DNS lookup failed: No address resolved".to_string())?;

    let sock = bind_udp_probe(remote.is_ipv6(), direct_bypass && !remote.ip().is_loopback()).await?;
    sock.connect(remote)
        .await
        .map_err(|e| format!("UDP connect failed: {e}"))?;

    for attempt in 0..2 {
        let mut pkt = [0u8; 1200];
        {
            let mut rng = rand::thread_rng();
            pkt[0] = 0xC0 | (rng.gen::<u8>() & 0x0F);
            pkt[1..5].copy_from_slice(&[0x1a, 0x1a, 0x1a, 0x1a]);
            pkt[5] = 8;
            rng.fill(&mut pkt[6..14]);
            pkt[14] = 8;
            rng.fill(&mut pkt[15..23]);
        }

        let start = Instant::now();
        sock.send(&pkt)
            .await
            .map_err(|e| format!("UDP send failed: {e}"))?;

        let mut buf = [0u8; 1500];
        match tokio::time::timeout(Duration::from_millis(timeout_ms), sock.recv(&mut buf)).await {
            Ok(Ok(n)) => {
                if is_valid_quic_vn_packet(&buf[..n]) {
                    return Ok(start.elapsed().as_millis().max(1) as u64);
                } else {
                    return Err("unexpected non-QUIC UDP reply".into());
                }
            }
            Ok(Err(e)) => return Err(format!("UDP recv error: {e}")),
            Err(_) => {
                if attempt == 0 {
                    tokio::time::sleep(Duration::from_millis(80)).await;
                }
            }
        }
    }
    Err("no UDP/QUIC reply (obfuscated server or UDP filtered)".into())
}

pub fn compute_quality_grade(ok: bool, avg_ms: Option<u64>, jitter_ms: Option<u64>, loss_pct: u8) -> String {
    if !ok || loss_pct >= 100 {
        return "F".into();
    }
    let ms = avg_ms.unwrap_or(9999);
    let j = jitter_ms.unwrap_or(0);
    if loss_pct == 0 && ms <= 120 && j <= 25 {
        "A+".into()
    } else if loss_pct == 0 && ms <= 220 && j <= 50 {
        "A".into()
    } else if loss_pct <= 34 && ms <= 380 && j <= 90 {
        "B".into()
    } else if loss_pct <= 34 && ms <= 650 {
        "C".into()
    } else if ms <= 1200 {
        "D".into()
    } else {
        "F".into()
    }
}

fn parse_http_url_parts(raw: &str) -> Result<(bool, String, u16, String), String> {
    let url = reqwest::Url::parse(raw.trim()).map_err(|e| format!("Invalid URL: {e}"))?;
    let is_https = match url.scheme() {
        "http" => false,
        "https" => true,
        other => return Err(format!("Unsupported scheme '{other}'")),
    };
    let host = url
        .host_str()
        .ok_or_else(|| "URL missing host".to_string())?
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    let port = url
        .port_or_known_default()
        .unwrap_or(if is_https { 443 } else { 80 });
    let mut path = url.path().to_string();
    if path.is_empty() {
        path = "/".into();
    }
    if let Some(q) = url.query() {
        path.push('?');
        path.push_str(q);
    }
    Ok((is_https, host, port, path))
}

fn format_sock_addr(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// Pure-Rust RFC 1928 SOCKS5 + HTTP/1.1 GET prober (zero external dependencies).
/// Returns `(status_code, body, real_delay_ms)`.
pub async fn socks5_http_get(
    socks_host: &str,
    socks_port: u16,
    target_host: &str,
    target_port: u16,
    path: &str,
    timeout_ms: u64,
) -> Result<(u16, String, u64), String> {
    let socks_addr = format_sock_addr(socks_host.trim(), socks_port);
    let fut = async move {
        let mut stream = connect_tcp_probe(&socks_addr, timeout_ms, is_direct_probe_bypass())
            .await
            .map_err(|e| format!("SOCKS5 connect failed ({socks_addr}): {e}"))?;

        // 1. RFC 1928 Greeting: VER=5, NMETHODS=1, NO_AUTH=0
        stream
            .write_all(&[0x05, 0x01, 0x00])
            .await
            .map_err(|e| format!("SOCKS5 greeting write failed: {e}"))?;
        let mut greet_resp = [0u8; 2];
        stream
            .read_exact(&mut greet_resp)
            .await
            .map_err(|e| format!("SOCKS5 greeting read failed: {e}"))?;
        if greet_resp != [0x05, 0x00] {
            return Err(format!(
                "SOCKS5 auth rejected (ver={}, method={})",
                greet_resp[0], greet_resp[1]
            ));
        }

        // 2. RFC 1928 CONNECT request
        let mut req = Vec::with_capacity(64);
        req.extend_from_slice(&[0x05, 0x01, 0x00]);
        if let Ok(ip) = target_host.parse::<IpAddr>() {
            match ip {
                IpAddr::V4(v4) => {
                    req.push(0x01);
                    req.extend_from_slice(&v4.octets());
                }
                IpAddr::V6(v6) => {
                    req.push(0x04);
                    req.extend_from_slice(&v6.octets());
                }
            }
        } else {
            let hb = target_host.as_bytes();
            if hb.len() > 255 {
                return Err("Target hostname exceeds 255 bytes".into());
            }
            req.push(0x03);
            req.push(hb.len() as u8);
            req.extend_from_slice(hb);
        }
        req.extend_from_slice(&target_port.to_be_bytes());
        stream
            .write_all(&req)
            .await
            .map_err(|e| format!("SOCKS5 CONNECT write failed: {e}"))?;

        let mut hdr = [0u8; 4];
        stream
            .read_exact(&mut hdr)
            .await
            .map_err(|e| format!("SOCKS5 CONNECT read failed: {e}"))?;
        if hdr[0] != 0x05 {
            return Err(format!("Invalid SOCKS5 reply version {}", hdr[0]));
        }
        if hdr[1] != 0x00 {
            return Err(format!("SOCKS5 CONNECT error code 0x{:02X}", hdr[1]));
        }
        // Consume BND.ADDR + BND.PORT
        match hdr[3] {
            0x01 => {
                let mut skip = [0u8; 6];
                stream
                    .read_exact(&mut skip)
                    .await
                    .map_err(|e| format!("SOCKS5 BND.ADDR read failed: {e}"))?;
            }
            0x03 => {
                let mut len_b = [0u8; 1];
                stream
                    .read_exact(&mut len_b)
                    .await
                    .map_err(|e| format!("SOCKS5 BND domain len failed: {e}"))?;
                let mut skip = vec![0u8; len_b[0] as usize + 2];
                stream
                    .read_exact(&mut skip)
                    .await
                    .map_err(|e| format!("SOCKS5 BND domain read failed: {e}"))?;
            }
            0x04 => {
                let mut skip = [0u8; 18];
                stream
                    .read_exact(&mut skip)
                    .await
                    .map_err(|e| format!("SOCKS5 BND IPv6 read failed: {e}"))?;
            }
            other => return Err(format!("Unknown SOCKS5 ATYP 0x{other:02X}")),
        }

        // 3. Send HTTP/1.1 request and measure end-to-end RTT
        if target_host.contains('\r')
            || target_host.contains('\n')
            || path.contains('\r')
            || path.contains('\n')
        {
            return Err("Invalid CR/LF in HTTP target".into());
        }
        let req_path = if path.starts_with('/') {
            path.to_string()
        } else {
            format!("/{path}")
        };
        let host_hdr = if target_host.contains(':') && !target_host.starts_with('[') {
            if target_port == 80 {
                format!("[{target_host}]")
            } else {
                format!("[{target_host}]:{target_port}")
            }
        } else if target_port == 80 {
            target_host.to_string()
        } else {
            format!("{target_host}:{target_port}")
        };
        let http_req = format!(
            "GET {req_path} HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: Echelon/2.0.0\r\nAccept: */*\r\nConnection: close\r\n\r\n"
        );
        let t0 = Instant::now();
        stream
            .write_all(http_req.as_bytes())
            .await
            .map_err(|e| format!("HTTP write failed: {e}"))?;

        let mut buf = Vec::with_capacity(4096);
        let mut chunk = [0u8; 2048];
        loop {
            let n = stream
                .read(&mut chunk)
                .await
                .map_err(|e| format!("HTTP read failed: {e}"))?;
            if n == 0 {
                break;
            }
            let take = n.min(16 * 1024 - buf.len());
            buf.extend_from_slice(&chunk[..take]);
            if buf.len() >= 16 * 1024 {
                break;
            }
            if let Some(hdr_end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                let head_str = String::from_utf8_lossy(&buf[..hdr_end]);
                let status_code = head_str
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .and_then(|s| s.parse::<u16>().ok());
                if matches!(status_code, Some(204 | 304)) {
                    break;
                }
                let content_len = head_str.lines().find_map(|line| {
                    let (k, v) = line.split_once(':')?;
                    if k.trim().eq_ignore_ascii_case("content-length") {
                        v.trim().parse::<usize>().ok()
                    } else {
                        None
                    }
                });
                if let Some(cl) = content_len {
                    let body_len = buf.len().saturating_sub(hdr_end + 4);
                    if body_len >= cl {
                        break;
                    }
                }
            }
        }
        let elapsed_ms = t0.elapsed().as_millis().max(1) as u64;
        let text = String::from_utf8_lossy(&buf).into_owned();
        let status_line = text.lines().next().unwrap_or("");
        let status = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .ok_or_else(|| format!("Malformed HTTP response: {status_line}"))?;
        let body = text
            .split_once("\r\n\r\n")
            .map(|(_, b)| b.to_string())
            .unwrap_or_default();
        Ok((status, body, elapsed_ms))
    };

    match tokio::time::timeout(Duration::from_millis(timeout_ms), fut).await {
        Ok(res) => res,
        Err(_) => Err(format!("SOCKS5 HTTP timeout ({timeout_ms}ms)")),
    }
}

/// Pure-Rust HTTP Proxy (`GET http://...`) prober.
/// Returns `(status_code, body, real_delay_ms)`.
pub async fn http_proxy_get(
    proxy_host: &str,
    proxy_port: u16,
    target_host: &str,
    target_port: u16,
    path: &str,
    timeout_ms: u64,
) -> Result<(u16, String, u64), String> {
    let proxy_addr = format_sock_addr(proxy_host.trim(), proxy_port);
    let fut = async move {
        let mut stream = connect_tcp_probe(&proxy_addr, timeout_ms, is_direct_probe_bypass())
            .await
            .map_err(|e| format!("HTTP proxy connect failed ({proxy_addr}): {e}"))?;

        if target_host.contains('\r')
            || target_host.contains('\n')
            || path.contains('\r')
            || path.contains('\n')
        {
            return Err("Invalid CR/LF in HTTP target".into());
        }
        let req_path = if path.starts_with('/') {
            path.to_string()
        } else {
            format!("/{path}")
        };
        let host_hdr = if target_host.contains(':') && !target_host.starts_with('[') {
            if target_port == 80 {
                format!("[{target_host}]")
            } else {
                format!("[{target_host}]:{target_port}")
            }
        } else if target_port == 80 {
            target_host.to_string()
        } else {
            format!("{target_host}:{target_port}")
        };
        let full_url = format!("http://{host_hdr}{req_path}");
        let http_req = format!(
            "GET {full_url} HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: Echelon/2.0.0\r\nAccept: */*\r\nProxy-Connection: close\r\nConnection: close\r\n\r\n"
        );
        let t0 = Instant::now();
        stream
            .write_all(http_req.as_bytes())
            .await
            .map_err(|e| format!("HTTP proxy write failed: {e}"))?;

        let mut buf = Vec::with_capacity(4096);
        let mut chunk = [0u8; 2048];
        loop {
            let n = stream
                .read(&mut chunk)
                .await
                .map_err(|e| format!("HTTP proxy read failed: {e}"))?;
            if n == 0 {
                break;
            }
            let take = n.min(16 * 1024 - buf.len());
            buf.extend_from_slice(&chunk[..take]);
            if buf.len() >= 16 * 1024 {
                break;
            }
            if let Some(hdr_end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                let head_str = String::from_utf8_lossy(&buf[..hdr_end]);
                let status_code = head_str
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .and_then(|s| s.parse::<u16>().ok());
                if matches!(status_code, Some(204 | 304)) {
                    break;
                }
                let content_len = head_str.lines().find_map(|line| {
                    let (k, v) = line.split_once(':')?;
                    if k.trim().eq_ignore_ascii_case("content-length") {
                        v.trim().parse::<usize>().ok()
                    } else {
                        None
                    }
                });
                if let Some(cl) = content_len {
                    let body_len = buf.len().saturating_sub(hdr_end + 4);
                    if body_len >= cl {
                        break;
                    }
                }
            }
        }
        let elapsed_ms = t0.elapsed().as_millis().max(1) as u64;
        let text = String::from_utf8_lossy(&buf).into_owned();
        let status_line = text.lines().next().unwrap_or("");
        let status = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .ok_or_else(|| format!("Malformed HTTP proxy response: {status_line}"))?;
        let body = text
            .split_once("\r\n\r\n")
            .map(|(_, b)| b.to_string())
            .unwrap_or_default();
        Ok((status, body, elapsed_ms))
    };

    match tokio::time::timeout(Duration::from_millis(timeout_ms), fut).await {
        Ok(res) => res,
        Err(_) => Err(format!("HTTP proxy timeout ({timeout_ms}ms)")),
    }
}

pub async fn probe_http_204_direct(url: &str, timeout_ms: u64) -> Result<(u16, u64), String> {
    let client = shared_http_client()?;
    let t0 = Instant::now();
    let resp = tokio::time::timeout(Duration::from_millis(timeout_ms), client.get(url).send())
        .await
        .map_err(|_| format!("timeout ({timeout_ms}ms)"))?
        .map_err(|e| e.to_string())?;
    let code = resp.status().as_u16();
    let ms = t0.elapsed().as_millis().max(1) as u64;
    Ok((code, ms))
}

pub async fn run_connectivity_suite(
    custom_url: Option<&str>,
    socks_proxy: Option<(&str, u16)>,
) -> Vec<ConnectivityProbeResult> {
    run_connectivity_suite_with_proto(
        custom_url,
        socks_proxy.map(|(h, p)| (h, p, "socks5")),
    )
    .await
}

pub async fn run_connectivity_suite_with_proto(
    custom_url: Option<&str>,
    proxy: Option<(&str, u16, &str)>,
) -> Vec<ConnectivityProbeResult> {
    let mut list: Vec<(String, String)> = DEFAULT_CONNECTIVITY_URLS
        .iter()
        .map(|(n, u)| {
            if proxy.is_some() && *u == "https://www.gstatic.com/generate_204" {
                (
                    "Google Static 204 (HTTP via Proxy)".to_string(),
                    "http://www.gstatic.com/generate_204".to_string(),
                )
            } else {
                ((*n).to_string(), (*u).to_string())
            }
        })
        .collect();
    if let Some(u) = custom_url.map(str::trim).filter(|s| !s.is_empty()) {
        if !list.iter().any(|(_, existing)| existing == u) {
            list.insert(0, ("Custom 204 URL".into(), u.to_string()));
        }
    }

    let proxy_owned = proxy.map(|(h, p, pr)| (h.to_string(), p, pr.to_ascii_lowercase()));
    let mut handles = Vec::with_capacity(list.len());
    for (name, url) in list {
        let sp = proxy_owned.clone();
        handles.push(tokio::spawn(async move {
            if let Some((sh, sp_port, proto)) = sp {
                let is_http = proto == "http";
                let via = format!("{}://{sh}:{sp_port}", if is_http { "http" } else { "socks5" });
                match parse_http_url_parts(&url) {
                    Ok((false, host, port, path)) => {
                        let res = if is_http {
                            http_proxy_get(&sh, sp_port, &host, port, &path, 5000).await
                        } else {
                            socks5_http_get(&sh, sp_port, &host, port, &path, 5000).await
                        };
                        match res {
                            Ok((code, body, ms)) => {
                                let low = body.to_ascii_lowercase();
                                let ok = code == 204
                                    || (code == 200
                                        && (low.contains("success")
                                            || low.contains("microsoft connect test")));
                                ConnectivityProbeResult {
                                    name,
                                    url,
                                    ok,
                                    status_code: Some(code),
                                    latency_ms: Some(ms),
                                    via,
                                    detail: format!(
                                        "{} Real-Delay HTTP {code} ({ms}ms)",
                                        if is_http { "HTTP" } else { "SOCKS5" }
                                    ),
                                }
                            }
                            Err(e) => ConnectivityProbeResult {
                                name,
                                url,
                                ok: false,
                                status_code: None,
                                latency_ms: None,
                                via,
                                detail: e,
                            },
                        }
                    }
                    Ok((true, _, _, _)) => ConnectivityProbeResult {
                        name,
                        url,
                        ok: false,
                        status_code: None,
                        latency_ms: None,
                        via,
                        detail: "Skipped: HTTPS URL requires plain http:// for raw proxy 204 probe".into(),
                    },
                    Err(e) => ConnectivityProbeResult {
                        name,
                        url,
                        ok: false,
                        status_code: None,
                        latency_ms: None,
                        via,
                        detail: e,
                    },
                }
            } else {
                match probe_http_204_direct(&url, 4500).await {
                    Ok((code, ms)) => {
                        let ok = code == 204 || code == 200 || code == 304;
                        ConnectivityProbeResult {
                            name,
                            url,
                            ok,
                            status_code: Some(code),
                            latency_ms: Some(ms),
                            via: "direct".into(),
                            detail: format!("HTTP {code} ({ms}ms)"),
                        }
                    }
                    Err(e) => ConnectivityProbeResult {
                        name,
                        url,
                        ok: false,
                        status_code: None,
                        latency_ms: None,
                        via: "direct".into(),
                        detail: e,
                    },
                }
            }
        }));
    }

    let mut out = Vec::with_capacity(handles.len());
    for h in handles {
        if let Ok(r) = h.await {
            out.push(r);
        }
    }
    out
}

fn summarize_samples(samples: &[u64]) -> (u64, u64, u64, u64) {
    let mut sorted = samples.to_vec();
    sorted.sort_unstable();
    let min_ms = sorted[0];
    let p95_ms = sorted[sorted.len() - 1];
    let avg = (samples.iter().sum::<u64>() / samples.len() as u64).max(1);
    let jitter = if samples.len() >= 2 {
        let sum_diff: u64 = samples.windows(2).map(|w| w[0].abs_diff(w[1])).sum();
        sum_diff / (samples.len() as u64 - 1)
    } else {
        0
    };
    (min_ms, avg, p95_ms, jitter)
}

pub async fn run_latency_probes(targets: Vec<LatencyTarget>) -> Vec<LatencyResult> {
    run_precision_latency_probes(targets, "http://connectivitycheck.gstatic.com/generate_204").await
}

pub async fn run_precision_latency_probes(
    targets: Vec<LatencyTarget>,
    _test_url: &str,
) -> Vec<LatencyResult> {
    let sem = Arc::new(Semaphore::new(48));
    let mut handles = Vec::with_capacity(targets.len());

    for target in targets {
        let permit = sem.clone();
        handles.push(tokio::spawn(async move {
            let _guard = permit.acquire().await.ok();

            if target.transport == "socks5"
                || target.protocol.eq_ignore_ascii_case("socks5")
                || target.protocol.eq_ignore_ascii_case("http")
                || target.source == "psiphon"
            {
                let pref = if target.protocol.eq_ignore_ascii_case("http") {
                    "http"
                } else {
                    "socks5"
                };
                let probe = probe_psiphon_endpoint(&target.host, target.port, pref, 4500).await;
                if probe.ok {
                    let ms = probe.http_204_ms.unwrap_or(1);
                    let grade = compute_quality_grade(true, Some(ms), Some(0), 0);
                    let method = if probe.protocol == "http" {
                        "http_proxy_204"
                    } else {
                        "socks5_204"
                    };
                    LatencyResult {
                        id: target.id,
                        name: target.name,
                        host: target.host,
                        port: target.port,
                        source: target.source,
                        protocol: if probe.protocol.is_empty() {
                            target.protocol
                        } else {
                            probe.protocol
                        },
                        transport: target.transport,
                        latency_ms: Some(ms),
                        ok: true,
                        error: None,
                        min_ms: Some(ms),
                        jitter_ms: Some(0),
                        attempts: 1,
                        p95_ms: Some(ms),
                        loss_pct: 0,
                        http_status: probe.http_status,
                        real_delay_ms: Some(ms),
                        probe_method: method.into(),
                        grade,
                        exit_ip: probe.exit_ip,
                    }
                } else {
                    LatencyResult {
                        id: target.id,
                        name: target.name,
                        host: target.host,
                        port: target.port,
                        source: target.source,
                        protocol: target.protocol,
                        transport: target.transport,
                        latency_ms: None,
                        ok: false,
                        error: Some(probe.detail),
                        min_ms: None,
                        jitter_ms: None,
                        attempts: 1,
                        p95_ms: None,
                        loss_pct: 100,
                        http_status: probe.http_status,
                        real_delay_ms: None,
                        probe_method: "psiphon_204".into(),
                        grade: "F".into(),
                        exit_ip: None,
                    }
                }
            } else if target.transport == "udp" {
                let mut samples = Vec::new();
                let mut last_err = None;
                let mut made_attempts = 0u8;
                for i in 0..3u8 {
                    made_attempts += 1;
                    match probe_quic(&target.host, target.port, 1800).await {
                        Ok(ms) => samples.push(ms),
                        Err(e) => {
                            last_err = Some(e);
                            if i == 0 {
                                break;
                            }
                        }
                    }
                    if i < 2 {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                }
                if !samples.is_empty() {
                    let loss_pct = (((made_attempts as usize - samples.len()) * 100) / made_attempts as usize) as u8;
                    let (min_ms, avg, p95_ms, jitter) = summarize_samples(&samples);
                    let grade = compute_quality_grade(true, Some(avg), Some(jitter), loss_pct);
                    LatencyResult {
                        id: target.id,
                        name: target.name,
                        host: target.host,
                        port: target.port,
                        source: target.source,
                        protocol: target.protocol,
                        transport: target.transport,
                        latency_ms: Some(avg),
                        ok: true,
                        error: None,
                        min_ms: Some(min_ms),
                        jitter_ms: Some(jitter),
                        attempts: made_attempts,
                        p95_ms: Some(p95_ms),
                        loss_pct,
                        http_status: None,
                        real_delay_ms: None,
                        probe_method: "quic_vn_3x".into(),
                        grade,
                        exit_ip: None,
                    }
                } else {
                    LatencyResult {
                        id: target.id,
                        name: target.name,
                        host: target.host,
                        port: target.port,
                        source: target.source,
                        protocol: target.protocol,
                        transport: target.transport,
                        latency_ms: None,
                        ok: false,
                        error: last_err,
                        min_ms: None,
                        jitter_ms: None,
                        attempts: made_attempts,
                        p95_ms: None,
                        loss_pct: 100,
                        http_status: None,
                        real_delay_ms: None,
                        probe_method: "quic_vn_3x".into(),
                        grade: "F".into(),
                        exit_ip: None,
                    }
                }
            } else {
                let addr = format_sock_addr(&target.host, target.port);
                let mut samples = Vec::new();
                let mut last_err = None;
                let mut made_attempts = 0u8;
                for i in 0..3u8 {
                    made_attempts += 1;
                    let start = Instant::now();
                    let tcp_tmo = if is_harsh_network_mode() { 3200 } else { 2200 };
                    match connect_tcp_probe(&addr, tcp_tmo, is_direct_probe_bypass()).await {
                        Ok(stream) => {
                            drop(stream);
                            let ms = start.elapsed().as_millis().max(1) as u64;
                            samples.push(ms);
                            if ms >= 900 {
                                break;
                            }
                        }
                        Err(e) => {
                            last_err = Some(e);
                            if i == 0 {
                                break;
                            }
                        }
                    }
                    if i < 2 {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                }
                if !samples.is_empty() {
                    let loss_pct = (((made_attempts as usize - samples.len()) * 100) / made_attempts as usize) as u8;
                    let (min_ms, avg, p95_ms, jitter) = summarize_samples(&samples);
                    let grade = compute_quality_grade(true, Some(avg), Some(jitter), loss_pct);
                    LatencyResult {
                        id: target.id,
                        name: target.name,
                        host: target.host,
                        port: target.port,
                        source: target.source,
                        protocol: target.protocol,
                        transport: target.transport,
                        latency_ms: Some(avg),
                        ok: true,
                        error: None,
                        min_ms: Some(min_ms),
                        jitter_ms: Some(jitter),
                        attempts: made_attempts,
                        p95_ms: Some(p95_ms),
                        loss_pct,
                        http_status: None,
                        real_delay_ms: None,
                        probe_method: "tcp_3x".into(),
                        grade,
                        exit_ip: None,
                    }
                } else {
                    LatencyResult {
                        id: target.id,
                        name: target.name,
                        host: target.host,
                        port: target.port,
                        source: target.source,
                        protocol: target.protocol,
                        transport: target.transport,
                        latency_ms: None,
                        ok: false,
                        error: last_err,
                        min_ms: None,
                        jitter_ms: None,
                        attempts: made_attempts,
                        p95_ms: None,
                        loss_pct: 100,
                        http_status: None,
                        real_delay_ms: None,
                        probe_method: "tcp_3x".into(),
                        grade: "F".into(),
                        exit_ip: None,
                    }
                }
            }
        }));
    }

    let mut results = Vec::with_capacity(handles.len());
    for h in handles {
        if let Ok(res) = h.await {
            results.push(res);
        }
    }
    results.sort_by_key(|r| (!r.ok, r.real_delay_ms.or(r.latency_ms).unwrap_or(u64::MAX)));
    results
}

struct EphemeralFileGuard(PathBuf);
impl Drop for EphemeralFileGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Optional ephemeral Xray core real-delay prober (`http://connectivitycheck.gstatic.com/generate_204`).
/// Maps target_id -> `(real_delay_ms, http_status)`.
pub async fn probe_outbounds_with_xray_core(
    outbounds: Vec<(String, Value)>,
    xray_path: &str,
    test_url: &str,
) -> HashMap<String, (u64, u16)> {
    let mut map = HashMap::new();
    if outbounds.is_empty() {
        return map;
    }
    let (test_host, test_port, test_path) = match parse_http_url_parts(test_url) {
        Ok((_, h, p, path)) => (h, if p == 443 { 80 } else { p }, path),
        Err(_) => (
            "connectivitycheck.gstatic.com".to_string(),
            80,
            "/generate_204".to_string(),
        ),
    };

    let mut reserved_listeners: Vec<std::net::TcpListener> = Vec::new();
    let mut bindings: Vec<(String, u16, Value)> = Vec::new();
    for (idx, (id, mut ob)) in outbounds.into_iter().take(12).enumerate() {
        if let Ok(listener) = std::net::TcpListener::bind("127.0.0.1:0") {
            if let Ok(addr) = listener.local_addr() {
                let port = addr.port();
                reserved_listeners.push(listener);
                let ob_tag = format!("probe_ob_{idx}");
                if let Some(obj) = ob.as_object_mut() {
                    obj.insert("tag".into(), json!(ob_tag));
                }
                bindings.push((id, port, ob));
            }
        }
    }
    drop(reserved_listeners);
    if bindings.is_empty() {
        return map;
    }

    let mut inbounds = Vec::new();
    let mut xray_outbounds = Vec::new();
    let mut rules = Vec::new();
    for (idx, (_, port, ob)) in bindings.iter().enumerate() {
        let in_tag = format!("probe_in_{idx}");
        let ob_tag = format!("probe_ob_{idx}");
        inbounds.push(json!({
            "tag": in_tag,
            "listen": "127.0.0.1",
            "port": port,
            "protocol": "socks",
            "settings": { "auth": "noauth", "udp": true }
        }));
        xray_outbounds.push(ob.clone());
        rules.push(json!({
            "type": "field",
            "inboundTag": [in_tag],
            "outboundTag": ob_tag
        }));
    }
    xray_outbounds.push(json!({ "tag": "direct", "protocol": "freedom" }));

    let cfg = json!({
        "log": { "loglevel": "none" },
        "inbounds": inbounds,
        "outbounds": xray_outbounds,
        "routing": { "domainStrategy": "AsIs", "rules": rules }
    });
    let tmp_path = std::env::temp_dir().join(format!("mls-xray-probe-{}.json", uuid::Uuid::new_v4()));
    let _guard = EphemeralFileGuard(tmp_path.clone());
    if std::fs::write(&tmp_path, serde_json::to_string(&cfg).unwrap_or_default()).is_err() {
        return map;
    }

    let mut cmd = Command::new(xray_path);
    cmd.args(["run", "-c", &tmp_path.display().to_string()])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true);
    #[cfg(windows)]
    {
        cmd.creation_flags(0x0800_0000);
    }
    let Ok(mut child) = cmd.spawn() else {
        return map;
    };

    let first_port = bindings[0].1;
    let deadline = Instant::now() + Duration::from_millis(2500);
    loop {
        if let Ok(Some(_)) = child.try_wait() {
            return map;
        }
        if tokio::net::TcpStream::connect(("127.0.0.1", first_port))
            .await
            .is_ok()
        {
            break;
        }
        if Instant::now() >= deadline {
            break;
        }
        tokio::time::sleep(Duration::from_millis(60)).await;
    }

    let mut futs = Vec::with_capacity(bindings.len());
    for (id, port, _) in &bindings {
        let id_c = id.clone();
        let port_c = *port;
        let h_c = test_host.clone();
        let p_c = test_path.clone();
        futs.push(tokio::spawn(async move {
            let res = socks5_http_get("127.0.0.1", port_c, &h_c, test_port, &p_c, 4000).await;
            (id_c, res)
        }));
    }
    for f in futs {
        if let Ok((id, Ok((code, _, ms)))) = f.await {
            if code == 204 || code == 200 {
                map.insert(id, (ms, code));
            }
        }
    }

    let _ = child.kill().await;
    let _ = child.wait().await;
    map
}

fn parse_trace_kv(body: &str) -> HashMap<String, String> {
    let mut kv = HashMap::new();
    for line in body.lines() {
        if let Some((k, v)) = line.split_once('=') {
            kv.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    kv
}

fn ips_equal(a: &str, b: &str) -> bool {
    match (
        a.trim().parse::<std::net::IpAddr>(),
        b.trim().parse::<std::net::IpAddr>(),
    ) {
        (Ok(ia), Ok(ib)) => ia == ib,
        _ => a.trim().eq_ignore_ascii_case(b.trim()),
    }
}

/// Fetch trace IP/location over a SOCKS5 proxy using plain-HTTP 200 endpoints
/// (avoids `http://1.1.1.1/cdn-cgi/trace` which returns 301 Moved Permanently).
pub async fn socks5_fetch_trace(
    host: &str,
    port: u16,
    timeout_ms: u64,
) -> Result<HashMap<String, String>, String> {
    let mut first_err: Option<String> = None;

    for cf_host in ["cp.cloudflare.com", "www.cloudflare.com"] {
        match socks5_http_get(host, port, cf_host, 80, "/cdn-cgi/trace", timeout_ms).await {
            Ok((200, body, _)) => {
                let kv = parse_trace_kv(&body);
                if kv.get("ip").is_some_and(|s| !s.is_empty()) {
                    return Ok(kv);
                }
                first_err.get_or_insert_with(|| format!("{cf_host} trace missing ip="));
            }
            Ok((code, _, _)) => {
                first_err.get_or_insert_with(|| format!("{cf_host} trace HTTP {code}"));
            }
            Err(e) => {
                first_err.get_or_insert(e);
            }
        }
    }

    match socks5_http_get(
        host,
        port,
        "ip-api.com",
        80,
        "/line/?fields=query,countryCode",
        timeout_ms,
    )
    .await
    {
        Ok((200, body, _)) => {
            let mut lines = body.lines().map(str::trim).filter(|l| !l.is_empty());
            if let Some(ip_str) = lines.next() {
                if ip_str.parse::<std::net::IpAddr>().is_ok() {
                    let mut kv = HashMap::new();
                    kv.insert("ip".to_string(), ip_str.to_string());
                    if let Some(cc) = lines.next() {
                        if cc.len() == 2 && cc.chars().all(|c| c.is_ascii_alphabetic()) {
                            kv.insert("loc".to_string(), cc.to_ascii_uppercase());
                        }
                    }
                    return Ok(kv);
                }
            }
            Err(first_err.unwrap_or_else(|| "ip-api.com returned invalid IP".into()))
        }
        Ok((code, _, _)) => Err(first_err.unwrap_or_else(|| format!("ip-api.com HTTP {code}"))),
        Err(e) => Err(first_err.unwrap_or(e)),
    }
}

pub async fn http_proxy_fetch_trace(
    host: &str,
    port: u16,
    timeout_ms: u64,
) -> Result<HashMap<String, String>, String> {
    let mut first_err: Option<String> = None;

    for cf_host in ["cp.cloudflare.com", "www.cloudflare.com"] {
        match http_proxy_get(host, port, cf_host, 80, "/cdn-cgi/trace", timeout_ms).await {
            Ok((200, body, _)) => {
                let kv = parse_trace_kv(&body);
                if kv.get("ip").is_some_and(|s| !s.is_empty()) {
                    return Ok(kv);
                }
                first_err.get_or_insert_with(|| format!("{cf_host} trace missing ip="));
            }
            Ok((code, _, _)) => {
                first_err.get_or_insert_with(|| format!("{cf_host} trace HTTP {code}"));
            }
            Err(e) => {
                first_err.get_or_insert(e);
            }
        }
    }

    match http_proxy_get(
        host,
        port,
        "ip-api.com",
        80,
        "/line/?fields=query,countryCode",
        timeout_ms,
    )
    .await
    {
        Ok((200, body, _)) => {
            let mut lines = body.lines().map(str::trim).filter(|l| !l.is_empty());
            if let Some(ip_str) = lines.next() {
                if ip_str.parse::<std::net::IpAddr>().is_ok() {
                    let mut kv = HashMap::new();
                    kv.insert("ip".to_string(), ip_str.to_string());
                    if let Some(cc) = lines.next() {
                        if cc.len() == 2 && cc.chars().all(|c| c.is_ascii_alphabetic()) {
                            kv.insert("loc".to_string(), cc.to_ascii_uppercase());
                        }
                    }
                    return Ok(kv);
                }
            }
            Err(first_err.unwrap_or_else(|| "ip-api.com returned invalid IP".into()))
        }
        Ok((code, _, _)) => Err(first_err.unwrap_or_else(|| format!("ip-api.com HTTP {code}"))),
        Err(e) => Err(first_err.unwrap_or(e)),
    }
}

async fn try_proxy_204_multi(
    host: &str,
    port: u16,
    proto: &str,
    timeout_ms: u64,
) -> Result<(u16, u64), String> {
    const PROBE_204_TARGETS: &[(&str, &str)] = &[
        ("connectivitycheck.gstatic.com", "/generate_204"),
        ("cp.cloudflare.com", "/generate_204"),
        ("www.gstatic.com", "/generate_204"),
    ];
    let mut last_err = String::from("No 204 endpoint succeeded");
    for &(t_host, t_path) in PROBE_204_TARGETS {
        let res = if proto == "http" {
            http_proxy_get(host, port, t_host, 80, t_path, timeout_ms).await
        } else {
            socks5_http_get(host, port, t_host, 80, t_path, timeout_ms).await
        };
        match res {
            Ok((code, _, ms)) if code == 204 || code == 200 => return Ok((code, ms)),
            Ok((code, _, _)) => last_err = format!("Unexpected HTTP {code} from {t_host}"),
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

/// Dual-protocol (SOCKS5 + HTTP CONNECT/GET) Psiphon endpoint prober with fast TCP pre-check and 3x 204 fallback.
pub async fn probe_psiphon_endpoint(
    host: &str,
    port: u16,
    preferred_proto: &str,
    timeout_ms: u64,
) -> PsiphonPortProbe {
    let eff_timeout = timeout_ms.max(4000);
    let addr = format_sock_addr(host.trim(), port);
    match tokio::time::timeout(Duration::from_millis(1200), TcpStream::connect(&addr)).await {
        Ok(Ok(stream)) => drop(stream),
        Ok(Err(e)) => {
            return PsiphonPortProbe {
                host: host.to_string(),
                port,
                ok: false,
                http_204_ms: None,
                http_status: None,
                exit_ip: None,
                exit_loc: None,
                detail: format!("Port {addr} closed: {e}"),
                protocol: preferred_proto.to_string(),
                process_name: None,
            };
        }
        Err(_) => {
            return PsiphonPortProbe {
                host: host.to_string(),
                port,
                ok: false,
                http_204_ms: None,
                http_status: None,
                exit_ip: None,
                exit_loc: None,
                detail: format!("TCP connect timeout ({addr})"),
                protocol: preferred_proto.to_string(),
                process_name: None,
            };
        }
    }

    let order = if preferred_proto.eq_ignore_ascii_case("http") {
        ["http", "socks5"]
    } else {
        ["socks5", "http"]
    };

    let mut last_err = String::new();
    for proto in order {
        match try_proxy_204_multi(host, port, proto, eff_timeout).await {
            Ok((code, ms)) => {
                let trace_res = if proto == "http" {
                    http_proxy_fetch_trace(host, port, eff_timeout).await
                } else {
                    socks5_fetch_trace(host, port, eff_timeout).await
                };
                let (exit_ip, exit_loc) = match trace_res {
                    Ok(mut kv) => (kv.remove("ip"), kv.remove("loc")),
                    Err(_) => (None, None),
                };
                let lbl = if proto == "http" { "HTTP" } else { "SOCKS5" };
                return PsiphonPortProbe {
                    host: host.to_string(),
                    port,
                    ok: true,
                    http_204_ms: Some(ms),
                    http_status: Some(code),
                    exit_ip,
                    exit_loc,
                    detail: format!("{lbl} generate_204 OK ({code}, {ms}ms)"),
                    protocol: proto.to_string(),
                    process_name: None,
                };
            }
            Err(e) => {
                last_err = e;
            }
        }
    }

    PsiphonPortProbe {
        host: host.to_string(),
        port,
        ok: false,
        http_204_ms: None,
        http_status: None,
        exit_ip: None,
        exit_loc: None,
        detail: if last_err.is_empty() {
            "Psiphon proxy unreachable (tried SOCKS5 & HTTP)".into()
        } else {
            last_err
        },
        protocol: preferred_proto.to_string(),
        process_name: None,
    }
}

pub async fn probe_psiphon_socks(host: &str, port: u16, timeout_ms: u64) -> PsiphonPortProbe {
    probe_psiphon_endpoint(host, port, "socks5", timeout_ms).await
}

/// Discover dynamically bound local ports of running Psiphon / warp-plus processes on Windows.
pub async fn discover_windows_psiphon_ports() -> Vec<(u16, String)> {
    #[cfg(not(windows))]
    {
        Vec::new()
    }
    #[cfg(windows)]
    {
        let mut out: Vec<(u16, String)> = Vec::new();
        let mut seen_ports: HashSet<u16> = HashSet::new();
        let mut pid_to_name: HashMap<u32, String> = HashMap::new();

        // 1. Find PIDs of running Psiphon / warp-plus processes
        let mut tl_cmd = Command::new("tasklist");
        tl_cmd.args(["/FO", "CSV", "/NH"]).creation_flags(0x0800_0000);
        if let Ok(Ok(tl_out)) = tokio::time::timeout(Duration::from_secs(3), tl_cmd.output()).await {
            let txt = String::from_utf8_lossy(&tl_out.stdout);
            for line in txt.lines() {
                let cols: Vec<&str> = line.split(',').map(|c| c.trim().trim_matches('"')).collect();
                if cols.len() >= 2 {
                    let img = cols[0].to_ascii_lowercase();
                    if matches!(
                        img.as_str(),
                        "psiphon3.exe" | "psiphon-tunnel-core.exe" | "warp-plus.exe" | "psiphon.exe"
                    ) {
                        if let Ok(pid) = cols[1].parse::<u32>() {
                            pid_to_name.insert(pid, cols[0].to_string());
                        }
                    }
                }
            }
        }

        // 2. Match LISTENING TCP ports in netstat -ano -p tcp to those PIDs
        if !pid_to_name.is_empty() {
            let mut ns_cmd = Command::new("netstat");
            ns_cmd.args(["-ano", "-p", "tcp"]).creation_flags(0x0800_0000);
            if let Ok(Ok(ns_out)) = tokio::time::timeout(Duration::from_secs(3), ns_cmd.output()).await {
                let txt = String::from_utf8_lossy(&ns_out.stdout);
                for line in txt.lines() {
                    let parts: Vec<&str> = line.split_whitespace().collect();
                    if parts.len() >= 5 && parts[3].eq_ignore_ascii_case("LISTENING") {
                        if let Ok(pid) = parts[4].parse::<u32>() {
                            if let Some(pname) = pid_to_name.get(&pid) {
                                if let Some((_, port_str)) = parts[1].rsplit_once(':') {
                                    if let Ok(port) = port_str.parse::<u16>() {
                                        if port > 0 && seen_ports.insert(port) {
                                            out.push((port, pname.clone()));
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        // 3. Check HKCU\Software\Psiphon3 & Internet Settings ProxyServer
        let mut reg_cmd = Command::new("reg");
        reg_cmd
            .args(["query", r"HKCU\Software\Psiphon3"])
            .creation_flags(0x0800_0000);
        if let Ok(Ok(reg_out)) = tokio::time::timeout(Duration::from_secs(2), reg_cmd.output()).await {
            let txt = String::from_utf8_lossy(&reg_out.stdout);
            for line in txt.lines() {
                let low = line.to_ascii_lowercase();
                if low.contains("socksport") || low.contains("httpport") || low.contains("local") {
                    if let Some(tok) = line.split_whitespace().last() {
                        let parsed = if let Some(hex) = tok.strip_prefix("0x") {
                            u16::from_str_radix(hex, 16).ok()
                        } else {
                            tok.parse::<u16>().ok()
                        };
                        if let Some(p) = parsed.filter(|&p| p > 0) {
                            if seen_ports.insert(p) {
                                out.push((p, "Psiphon3 (Registry)".into()));
                            }
                        }
                    }
                }
            }
        }

        out
    }
}

pub async fn detect_psiphon_status(
    configured_host: &str,
    configured_port: u16,
    custom_core_dir: Option<&str>,
) -> PsiphonDetectReport {
    let host = if configured_host.trim().is_empty() {
        "127.0.0.1".to_string()
    } else {
        configured_host.trim().to_string()
    };

    let discovered = discover_windows_psiphon_ports().await;
    let mut proc_by_port: HashMap<u16, String> = HashMap::new();
    let mut ports = Vec::new();
    let mut seen = HashSet::new();

    for (p, pname) in discovered {
        if p > 0 && p != 8787 && seen.insert(p) {
            proc_by_port.insert(p, pname);
            ports.push(p);
        }
    }
    for p in [
        configured_port,
        1080,
        1081,
        1010,
        8080,
        8086,
        10808,
        10809,
        2080,
        7890,
        12334,
    ] {
        if p > 0 && p != 8787 && seen.insert(p) {
            ports.push(p);
        }
    }

    let mut handles = Vec::with_capacity(ports.len());
    for p in ports {
        let h = host.clone();
        let pname = proc_by_port.get(&p).cloned();
        handles.push(tokio::spawn(async move {
            let mut res = probe_psiphon_endpoint(&h, p, "socks5", 4500).await;
            res.process_name = pname;
            res
        }));
    }
    let binaries = detect_psiphon_binaries(custom_core_dir).await;
    let mut scanned_ports = Vec::new();
    for h in handles {
        if let Ok(res) = h.await {
            scanned_ports.push(res);
        }
    }
    let active_socks = scanned_ports
        .iter()
        .find(|p| p.ok && p.protocol != "http")
        .or_else(|| scanned_ports.iter().find(|p| p.ok))
        .cloned();
    let active_http = scanned_ports
        .iter()
        .find(|p| p.ok && p.protocol == "http")
        .cloned();
    let ok = active_socks.is_some() || active_http.is_some();
    let recommendation = if let Some(ref active) = active_socks {
        let proto_lbl = if active.protocol == "http" { "HTTP" } else { "SOCKS5" };
        let proc_lbl = active
            .process_name
            .as_deref()
            .map(|n| format!(" [{n}]"))
            .unwrap_or_default();
        format!(
            "Active local {proto_lbl} Psiphon bridge detected at {}:{}{proc_lbl} ({}ms{}).",
            active.host,
            active.port,
            active.http_204_ms.unwrap_or(0),
            active
                .exit_loc
                .as_deref()
                .map(|c| format!(", Exit {c}"))
                .unwrap_or_default()
        )
    } else if !binaries.is_empty() {
        format!(
            "Found {} binary ({}) — click 'Start Psiphon Bridge' or launch Psiphon 3 to expose a local port, then click Auto-Detect.",
            binaries[0].kind, binaries[0].path
        )
    } else {
        "No active Psiphon listener detected. Launch Psiphon 3 / warp-plus --cfon (or place psiphon3.exe / warp-plus.exe in your Core Binaries folder) and click Auto-Detect.".into()
    };

    PsiphonDetectReport {
        ok,
        active_socks,
        active_http,
        scanned_ports,
        binaries,
        regions: PSIPHON_REGIONS.iter().map(|s| (*s).to_string()).collect(),
        recommendation,
        managed_running: false,
        managed_pid: None,
    }
}

fn parse_ip_checker_response(provider: &str, code: u16, body: &str, ms: u64) -> IpCheckerSample {
    if code != 200 {
        return IpCheckerSample {
            provider: provider.to_string(),
            ok: false,
            latency_ms: Some(ms),
            error: Some(format!("HTTP {code}")),
            ..Default::default()
        };
    }
    match provider {
        "Cloudflare CP" | "Cloudflare WWW" => {
            let mut kv = parse_trace_kv(body);
            let ip = kv.remove("ip").filter(|s| s.parse::<IpAddr>().is_ok());
            IpCheckerSample {
                provider: provider.to_string(),
                ok: ip.is_some(),
                ip,
                country: kv.remove("loc"),
                colo: kv.remove("colo"),
                latency_ms: Some(ms),
                error: None,
                ..Default::default()
            }
        }
        "ip-api.com" => {
            if let Ok(v) = serde_json::from_str::<Value>(body) {
                let ip = v
                    .get("query")
                    .and_then(|x| x.as_str())
                    .map(str::trim)
                    .filter(|s| s.parse::<IpAddr>().is_ok())
                    .map(str::to_string);
                IpCheckerSample {
                    provider: provider.to_string(),
                    ok: ip.is_some(),
                    ip,
                    country: v.get("countryCode").and_then(|x| x.as_str()).map(|s| s.trim().to_ascii_uppercase()),
                    city: v.get("city").and_then(|x| x.as_str()).map(str::to_string),
                    isp: v.get("isp").and_then(|x| x.as_str()).map(str::to_string),
                    asn: v.get("as").and_then(|x| x.as_str()).map(str::to_string),
                    is_proxy: v.get("proxy").and_then(|x| x.as_bool()),
                    is_hosting: v.get("hosting").and_then(|x| x.as_bool()),
                    latency_ms: Some(ms),
                    error: None,
                    ..Default::default()
                }
            } else {
                IpCheckerSample {
                    provider: provider.to_string(),
                    ok: false,
                    latency_ms: Some(ms),
                    error: Some("Invalid JSON from ip-api.com".into()),
                    ..Default::default()
                }
            }
        }
        _ => {
            let ip = body
                .lines()
                .map(str::trim)
                .find(|l| !l.is_empty())
                .filter(|s| s.parse::<IpAddr>().is_ok())
                .map(str::to_string);
            let ok = ip.is_some();
            IpCheckerSample {
                provider: provider.to_string(),
                ok,
                ip,
                latency_ms: Some(ms),
                error: if ok { None } else { Some("No IP in response".into()) },
                ..Default::default()
            }
        }
    }
}

const IP_CHECKER_ENDPOINTS: &[(&str, &str, &str)] = &[
    ("Cloudflare CP", "cp.cloudflare.com", "/cdn-cgi/trace"),
    ("Cloudflare WWW", "www.cloudflare.com", "/cdn-cgi/trace"),
    (
        "ip-api.com",
        "ip-api.com",
        "/json/?fields=status,countryCode,regionName,city,isp,org,as,hosting,proxy,query",
    ),
    ("ipify", "api.ipify.org", "/?format=text"),
    ("icanhazip", "icanhazip.com", "/"),
];

pub async fn probe_all_ip_checkers_direct() -> Vec<IpCheckerSample> {
    let client = match shared_http_client() {
        Ok(c) => c.clone(),
        Err(_) => return Vec::new(),
    };
    let mut handles = Vec::with_capacity(IP_CHECKER_ENDPOINTS.len());
    for &(name, host, path) in IP_CHECKER_ENDPOINTS {
        let cl = client.clone();
        handles.push(tokio::spawn(async move {
            let url = format!("http://{host}{path}");
            let t0 = Instant::now();
            match tokio::time::timeout(Duration::from_millis(4000), cl.get(&url).send()).await {
                Ok(Ok(resp)) => {
                    let code = resp.status().as_u16();
                    let body = resp.text().await.unwrap_or_default();
                    let ms = t0.elapsed().as_millis().max(1) as u64;
                    parse_ip_checker_response(name, code, &body, ms)
                }
                Ok(Err(e)) => IpCheckerSample {
                    provider: name.to_string(),
                    ok: false,
                    error: Some(e.to_string()),
                    ..Default::default()
                },
                Err(_) => IpCheckerSample {
                    provider: name.to_string(),
                    ok: false,
                    error: Some("timeout (4000ms)".into()),
                    ..Default::default()
                },
            }
        }));
    }
    let mut out = Vec::with_capacity(handles.len());
    for h in handles {
        if let Ok(s) = h.await {
            out.push(s);
        }
    }
    out
}

pub async fn probe_all_ip_checkers_socks(
    socks_host: &str,
    socks_port: u16,
    timeout_ms: u64,
) -> Vec<IpCheckerSample> {
    let mut handles = Vec::with_capacity(IP_CHECKER_ENDPOINTS.len());
    for &(name, target_host, target_path) in IP_CHECKER_ENDPOINTS {
        let sh = socks_host.to_string();
        handles.push(tokio::spawn(async move {
            match socks5_http_get(&sh, socks_port, target_host, 80, target_path, timeout_ms).await {
                Ok((code, body, ms)) => parse_ip_checker_response(name, code, &body, ms),
                Err(e) => IpCheckerSample {
                    provider: name.to_string(),
                    ok: false,
                    error: Some(e),
                    ..Default::default()
                },
            }
        }));
    }
    let mut out = Vec::with_capacity(handles.len());
    for h in handles {
        if let Ok(s) = h.await {
            out.push(s);
        }
    }
    out
}

pub async fn check_dns_poisoning() -> (bool, Vec<String>) {
    let domains = [
        "google.com",
        "youtube.com",
        "antigravity.google",
        "cloudflare.com",
        "telegram.org",
    ];
    let mut set = JoinSet::new();
    for dom in domains {
        set.spawn(async move {
            let mut local_poisoned = false;
            let mut local_details = Vec::new();
            if let Ok(Ok(addrs)) = tokio::time::timeout(
                Duration::from_millis(2000),
                lookup_host((dom, 443)),
            )
            .await
            {
                for addr in addrs {
                    let ip = addr.ip();
                    let is_dpi_sinkhole = match ip {
                        IpAddr::V4(v4) => {
                            let o = v4.octets();
                            (o[0] == 10 && o[1] == 10 && o[2] == 34 && (34..=37).contains(&o[3]))
                                || v4.is_private()
                                || v4.is_loopback()
                        }
                        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unspecified(),
                    };
                    if is_dpi_sinkhole {
                        local_poisoned = true;
                        local_details.push(format!("{dom} -> {ip} (DPI Sinkhole / Hijack)"));
                    }
                }
            }
            (local_poisoned, local_details)
        });
    }
    let mut poisoned = false;
    let mut details = Vec::new();
    while let Some(res) = set.join_next().await {
        if let Ok((p, d)) = res {
            poisoned |= p;
            details.extend(d);
        }
    }
    (poisoned, details)
}

pub fn analyze_hop_checkers(
    checkers: &[IpCheckerSample],
    direct_ips: &[String],
    hop1_ips: &[String],
    multi_site_passed: usize,
    multi_site_total: usize,
    g204_ok: bool,
) -> (
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<bool>,
    Option<bool>,
    bool,
    bool,
    bool,
    u8,
    String,
) {
    let ok_ips: Vec<String> = checkers
        .iter()
        .filter(|c| c.ok)
        .filter_map(|c| c.ip.clone())
        .collect();

    let primary_ip = ok_ips.first().cloned();
    let consensus_ok = if ok_ips.is_empty() {
        false
    } else {
        let first = &ok_ips[0];
        ok_ips.iter().all(|ip| ips_equal(ip, first))
    };

    let country = checkers
        .iter()
        .find_map(|c| c.country.clone())
        .or_else(|| None);
    let colo = checkers.iter().find_map(|c| c.colo.clone());
    let city = checkers
        .iter()
        .find_map(|c| c.city.clone())
        .or_else(|| colo.as_deref().and_then(colo_to_region).map(str::to_string));
    let isp = checkers.iter().find_map(|c| c.isp.clone());
    let asn = checkers.iter().find_map(|c| c.asn.clone());
    let is_proxy = checkers.iter().find_map(|c| c.is_proxy);
    let is_hosting = checkers.iter().find_map(|c| c.is_hosting);

    let leaks_direct_ip = ok_ips
        .iter()
        .any(|ip| direct_ips.iter().any(|d| ips_equal(ip, d)));
    let same_as_hop1 = ok_ips
        .iter()
        .any(|ip| hop1_ips.iter().any(|h| ips_equal(ip, h)));

    let mut score: i32 = 100;
    if ok_ips.is_empty() {
        score = 0;
    } else {
        if leaks_direct_ip {
            score = 10;
        } else {
            if same_as_hop1 {
                score -= 35;
            }
            if !consensus_ok {
                score -= 25;
            }
            if !g204_ok {
                score -= 25;
            }
            if !country.as_deref().map(is_google_friendly).unwrap_or(false) {
                score -= 30;
            }
            if is_proxy == Some(true) {
                score -= 15;
            }
            if multi_site_total > 0 && multi_site_passed < multi_site_total {
                let missed = (multi_site_total - multi_site_passed) as i32;
                score -= missed * 6;
            }
        }
    }
    let hygiene_score = score.clamp(0, 100) as u8;
    let hygiene_grade = if ok_ips.is_empty() || leaks_direct_ip {
        "F"
    } else if hygiene_score >= 95 {
        "A+"
    } else if hygiene_score >= 85 {
        "A"
    } else if hygiene_score >= 72 {
        "B"
    } else if hygiene_score >= 55 {
        "C"
    } else {
        "D"
    }
    .to_string();

    (
        primary_ip,
        country,
        colo,
        city,
        isp,
        asn,
        is_proxy,
        is_hosting,
        consensus_ok,
        leaks_direct_ip,
        same_as_hop1,
        hygiene_score,
        hygiene_grade,
    )
}

pub async fn probe_hop_via_socks_with_ips(
    label: &str,
    host: &str,
    port: u16,
    direct_ips: &[String],
    hop1_ips: &[String],
) -> HopIpCheck {
    let via = format!("socks5://{host}:{port}");
    let (checkers, g204_res, suite) = tokio::join!(
        probe_all_ip_checkers_socks(host, port, 4000),
        socks5_http_get(host, port, "connectivitycheck.gstatic.com", 80, "/generate_204", 4000),
        run_connectivity_suite(None, Some((host, port))),
    );

    let (generate_204_ok, generate_204_ms, generate_204_status, g_err) = match g204_res {
        Ok((code, _, ms)) => (code == 204 || code == 200, Some(ms), Some(code), None),
        Err(e) => (false, None, None, Some(e)),
    };

    let multi_site_total = suite.len();
    let multi_site_passed = suite.iter().filter(|s| s.ok).count();

    let (
        ip,
        loc,
        colo,
        city,
        isp,
        asn,
        is_proxy_flagged,
        is_hosting,
        consensus_ok,
        leaks_direct_ip,
        same_as_hop1,
        hygiene_score,
        hygiene_grade,
    ) = analyze_hop_checkers(
        &checkers,
        direct_ips,
        hop1_ips,
        multi_site_passed,
        multi_site_total,
        generate_204_ok,
    );

    let reachable = ip.is_some() || generate_204_ok;
    let google_clean = generate_204_ok
        && !leaks_direct_ip
        && consensus_ok
        && loc.as_deref().map(is_google_friendly).unwrap_or(false);

    let ok_count = checkers.iter().filter(|c| c.ok).count();
    let detail = if !reachable {
        checkers
            .iter()
            .find_map(|c| c.error.clone())
            .or(g_err)
            .unwrap_or_else(|| "Unreachable SOCKS5 hop".into())
    } else if leaks_direct_ip {
        "LEAK: At least one IP checker returned your direct system IP!".into()
    } else if !consensus_ok && ok_count >= 2 {
        "WARNING: IP checkers disagree on exit IP (split-routing leak risk)!".into()
    } else if same_as_hop1 {
        "WARNING: Hop 2 exit IP is identical to Hop 1 IP".into()
    } else if google_clean {
        format!(
            "Clean {} ({}/{} IP checkers · {}/{} sites · 204 {}ms)",
            loc.as_deref().unwrap_or("?"),
            ok_count,
            checkers.len(),
            multi_site_passed,
            multi_site_total,
            generate_204_ms.unwrap_or(0)
        )
    } else {
        format!(
            "Reachable ({}) · {}/{} checkers · 204={}",
            ip.as_deref().unwrap_or("unknown"),
            ok_count,
            checkers.len(),
            if generate_204_ok { "OK" } else { "FAIL" }
        )
    };

    HopIpCheck {
        label: label.to_string(),
        via,
        reachable,
        ip,
        loc,
        colo,
        warp: None,
        generate_204_ok,
        generate_204_ms,
        generate_204_status,
        google_clean,
        leaks_direct_ip,
        same_as_hop1,
        detail,
        checkers,
        consensus_ok,
        isp,
        asn,
        city,
        is_hosting,
        is_proxy_flagged,
        multi_site_passed,
        multi_site_total,
        hygiene_score,
        hygiene_grade,
    }
}

pub async fn probe_hop_via_socks(
    label: &str,
    host: &str,
    port: u16,
    direct_ip: Option<&str>,
    hop1_ip: Option<&str>,
) -> HopIpCheck {
    let direct_ips: Vec<String> = direct_ip.map(|s| vec![s.to_string()]).unwrap_or_default();
    let hop1_ips: Vec<String> = hop1_ip.map(|s| vec![s.to_string()]).unwrap_or_default();
    probe_hop_via_socks_with_ips(label, host, port, &direct_ips, &hop1_ips).await
}

pub fn evaluate_ip_leak_verdict(
    direct: HopIpCheck,
    hop1: Option<HopIpCheck>,
    hop2: Option<HopIpCheck>,
    mixed: &MixedSettings,
) -> IpLeakAuditReport {
    let mut checks = Vec::new();
    let mut score: i32 = 100;

    let strict_dns = mixed.tunnel.strict_exit_dns;
    if !strict_dns {
        score -= 20;
    }
    checks.push(ValidationCheck {
        name: "Strict Exit DNS Anti-Leak".into(),
        passed: strict_dns,
        detail: if strict_dns {
            "Google/Antigravity DNS resolves through Pinned-Exit (no ISP DNS leak)".into()
        } else {
            "strict_exit_dns is off — enable it to prevent local DNS leaks".into()
        },
        status: if strict_dns { "pass".into() } else { "warn".into() },
    });

    let pin_on = mixed.exit_pin.enabled;
    if !pin_on {
        score -= 15;
    }
    checks.push(ValidationCheck {
        name: "Pinned Exit Isolation".into(),
        passed: pin_on,
        detail: if pin_on {
            if mixed.psiphon.enabled && mixed.psiphon.use_as_exit {
                format!("Pinned Exit active via Psiphon ({})", mixed.psiphon.region)
            } else {
                "Pinned Exit active via Lantern".into()
            }
        } else {
            "Pinned Exit is disabled; Google/Antigravity shares general pool".into()
        },
        status: if pin_on { "pass".into() } else { "warn".into() },
    });

    let kill_switch = mixed.exit_pin.strict;
    checks.push(ValidationCheck {
        name: "Kill-Switch (No Direct/Pool Fallback)".into(),
        passed: kill_switch,
        detail: if kill_switch {
            "Strict Kill-Switch enabled: blocks fallback if Pinned Exit drops".into()
        } else {
            "Non-strict mode: may fall back to Proxy-Select if exit drops".into()
        },
        status: if kill_switch { "pass".into() } else { "warn".into() },
    });

    let ab_stealth = crate::mixed::adblock::stealth_score(&mixed.adblock, mixed.ad_block);
    checks.push(ValidationCheck {
        name: "Stealth Anti-AdBlock Shield".into(),
        passed: !mixed.ad_block || ab_stealth >= 65,
        detail: if !mixed.ad_block {
            "AdBlocker disabled".into()
        } else {
            format!(
                "Stealth score {ab_stealth}/100 ({} · {} providers)",
                mixed.adblock.mode,
                mixed.adblock.providers.len()
            )
        },
        status: if !mixed.ad_block || ab_stealth >= 65 {
            "pass".into()
        } else {
            "warn".into()
        },
    });

    let bad_country = mixed
        .exit_pin
        .country
        .as_deref()
        .map(str::trim)
        .filter(|c| !c.is_empty())
        .map(|raw| {
            let prefs = expand_country_preference(raw);
            !prefs.is_empty() && prefs.iter().all(|c| !is_google_friendly(c))
        })
        .unwrap_or(false);
    if bad_country {
        score -= 25;
    }
    checks.push(ValidationCheck {
        name: "Exit Country Cleanliness".into(),
        passed: !bad_country,
        detail: if bad_country {
            "Configured exit country is geo-restricted for Google/Antigravity".into()
        } else {
            "Exit region is Google/Antigravity compatible".into()
        },
        status: if bad_country { "fail".into() } else { "pass".into() },
    });

    let any_leak = hop1.as_ref().map(|h| h.leaks_direct_ip).unwrap_or(false)
        || hop2.as_ref().map(|h| h.leaks_direct_ip).unwrap_or(false);
    let same_hops = hop2.as_ref().map(|h| h.same_as_hop1).unwrap_or(false);
    let split_leak = hop1
        .as_ref()
        .map(|h| !h.checkers.is_empty() && !h.consensus_ok)
        .unwrap_or(false)
        || hop2
            .as_ref()
            .map(|h| !h.checkers.is_empty() && !h.consensus_ok)
            .unwrap_or(false);

    if any_leak {
        score = score.min(20);
    }
    if same_hops {
        score -= 25;
    }
    if split_leak {
        score -= 20;
    }

    let hop1_clean = hop1
        .as_ref()
        .map(|h| h.reachable && !h.leaks_direct_ip && (h.checkers.is_empty() || h.consensus_ok));
    let hop2_clean = hop2
        .as_ref()
        .map(|h| h.reachable && !h.leaks_direct_ip && !h.same_as_hop1 && h.google_clean);

    let (ok, verdict, summary) = if any_leak {
        (
            false,
            "LEAK_DETECTED".to_string(),
            "CRITICAL: A probed proxy hop returned your direct system IP!".to_string(),
        )
    } else if split_leak {
        (
            false,
            "SPLIT_ROUTING_WARN".to_string(),
            "WARNING: Multi-IP checkers returned conflicting exit IPs on a probed hop!".to_string(),
        )
    } else if let (Some(h1), Some(h2)) = (&hop1, &hop2) {
        if h1.reachable && h2.reachable && !h2.same_as_hop1 && h2.google_clean {
            (
                true,
                "CLEAN_DUAL_HOP".to_string(),
                format!(
                    "Verified zero leak: Direct ({}) ≠ Hop 1 ({}) ≠ Hop 2 ({} / {}) · 204 OK",
                    direct.ip.as_deref().unwrap_or("?"),
                    h1.ip.as_deref().unwrap_or("?"),
                    h2.ip.as_deref().unwrap_or("?"),
                    h2.loc.as_deref().unwrap_or("?"),
                ),
            )
        } else if same_hops {
            (
                false,
                "SAME_EXIT_IP_WARN".to_string(),
                "Hop 1 and Hop 2 report the same IP — dual-hop separation is not active.".into(),
            )
        } else {
            (
                false,
                "HOP_INCOMPLETE".to_string(),
                "One or both hops were unreachable or failed Google 204 check.".into(),
            )
        }
    } else if let Some(h2) = &hop2 {
        if h2.reachable && h2.google_clean {
            (
                true,
                "CLEAN_EXIT_VERIFIED".to_string(),
                format!(
                    "Exit verified clean: Direct ({}) ≠ Exit ({} / {}) · 204 OK",
                    direct.ip.as_deref().unwrap_or("?"),
                    h2.ip.as_deref().unwrap_or("?"),
                    h2.loc.as_deref().unwrap_or("?"),
                ),
            )
        } else {
            (
                false,
                "EXIT_UNREACHABLE".to_string(),
                h2.detail.clone(),
            )
        }
    } else if let Some(h1) = &hop1 {
        if h1.reachable && !h1.leaks_direct_ip {
            (
                true,
                "HOP1_CLEAN_VERIFIED".to_string(),
                format!(
                    "Hop 1 verified clean: Direct ({}) ≠ Hop 1 ({})",
                    direct.ip.as_deref().unwrap_or("?"),
                    h1.ip.as_deref().unwrap_or("?"),
                ),
            )
        } else {
            (false, "HOP1_UNREACHABLE".to_string(), h1.detail.clone())
        }
    } else if !direct.reachable {
        (
            false,
            "DIRECT_UNREACHABLE".to_string(),
            "Direct ISP baseline could not be reached to capture your real IP.".into(),
        )
    } else if bad_country {
        (
            false,
            "EXIT_COUNTRY_BLOCKED".to_string(),
            "Configured exit country is geo-restricted for Google/Antigravity.".into(),
        )
    } else {
        (
            true,
            "DIRECT_BASELINE_ONLY".to_string(),
            "Direct IP baseline captured & config leak checks passed. Enter local Hop-1/Hop-2 SOCKS5 ports to probe live tunnel exit IPs.".into(),
        )
    };

    IpLeakAuditReport {
        ok,
        verdict,
        clean_score: score.clamp(0, 100) as u8,
        direct,
        hop1,
        hop2,
        config_leak_checks: checks,
        summary,
        direct_all_ips: Vec::new(),
        dns_poison_detected: false,
        dns_poison_details: Vec::new(),
        protocol_checks: Vec::new(),
        site_checks: Vec::new(),
        hop1_clean,
        hop2_clean,
    }
}

pub async fn run_ip_leak_audit(
    hop1_socks: Option<(String, u16)>,
    hop2_socks: Option<(String, u16)>,
    mixed: &MixedSettings,
) -> IpLeakAuditReport {
    let (trace, direct_checkers, g204_direct, dns_res, deep, site_suite) = tokio::join!(
        run_network_trace(),
        probe_all_ip_checkers_direct(),
        probe_http_204_direct("http://connectivitycheck.gstatic.com/generate_204", 3500),
        check_dns_poisoning(),
        run_deep_network_check(),
        run_connectivity_suite(None, None),
    );

    let mut direct_all_ips: Vec<String> = Vec::new();
    if let Some(ref ip) = trace.ip {
        direct_all_ips.push(ip.clone());
    }
    for c in &direct_checkers {
        if c.ok {
            if let Some(ref ip) = c.ip {
                if !direct_all_ips.iter().any(|x| ips_equal(x, ip)) {
                    direct_all_ips.push(ip.clone());
                }
            }
        }
    }

    let (g204_ok, g204_ms, g204_code) = match g204_direct {
        Ok((code, ms)) => (code == 204 || code == 200, Some(ms), Some(code)),
        Err(_) => (false, None, None),
    };
    let direct_city = direct_checkers.iter().find_map(|c| c.city.clone());
    let direct_isp = direct_checkers.iter().find_map(|c| c.isp.clone());
    let direct_asn = direct_checkers.iter().find_map(|c| c.asn.clone());
    let direct_ok_count = direct_checkers.iter().filter(|c| c.ok).count();
    let direct_site_ok = site_suite.iter().filter(|s| s.ok).count();

    let direct = HopIpCheck {
        label: "Direct System ISP".into(),
        via: "direct".into(),
        reachable: trace.ok || !direct_all_ips.is_empty(),
        ip: trace.ip.clone().or_else(|| direct_all_ips.first().cloned()),
        loc: trace.loc.clone().or_else(|| direct_checkers.iter().find_map(|c| c.country.clone())),
        colo: trace.colo.clone(),
        warp: trace.warp.clone(),
        generate_204_ok: g204_ok,
        generate_204_ms: g204_ms,
        generate_204_status: g204_code,
        google_clean: g204_ok && trace.loc.as_deref().map(is_google_friendly).unwrap_or(false),
        leaks_direct_ip: false,
        same_as_hop1: false,
        detail: if trace.ok || !direct_all_ips.is_empty() {
            format!(
                "Baseline ISP IP: {} ({}) · {}/{} checkers",
                trace.ip.as_deref().or_else(|| direct_all_ips.first().map(String::as_str)).unwrap_or("?"),
                trace.loc.as_deref().unwrap_or("?"),
                direct_ok_count,
                direct_checkers.len()
            )
        } else {
            trace.error.unwrap_or_else(|| "Direct trace failed".into())
        },
        checkers: direct_checkers,
        consensus_ok: true,
        isp: direct_isp,
        asn: direct_asn,
        city: direct_city,
        is_hosting: None,
        is_proxy_flagged: None,
        multi_site_passed: direct_site_ok,
        multi_site_total: site_suite.len(),
        hygiene_score: 100,
        hygiene_grade: "BASE".into(),
    };

    let hop1 = if let Some((h, p)) = hop1_socks {
        Some(probe_hop_via_socks_with_ips("Hop 1 (Entry / MASQUE)", &h, p, &direct_all_ips, &[]).await)
    } else {
        None
    };
    let mut hop1_ips: Vec<String> = Vec::new();
    if let Some(ref h1) = hop1 {
        for c in &h1.checkers {
            if c.ok {
                if let Some(ref ip) = c.ip {
                    if !hop1_ips.iter().any(|x| ips_equal(x, ip)) {
                        hop1_ips.push(ip.clone());
                    }
                }
            }
        }
        if let Some(ref ip) = h1.ip {
            if !hop1_ips.iter().any(|x| ips_equal(x, ip)) {
                hop1_ips.push(ip.clone());
            }
        }
    }

    let hop2 = if let Some((h, p)) = hop2_socks {
        Some(
            probe_hop_via_socks_with_ips(
                "Hop 2 (Exit / Lantern or Psiphon)",
                &h,
                p,
                &direct_all_ips,
                &hop1_ips,
            )
            .await,
        )
    } else {
        None
    };

    let mut report = evaluate_ip_leak_verdict(direct, hop1, hop2, mixed);
    report.direct_all_ips = direct_all_ips;
    report.dns_poison_detected = dns_res.0;
    report.dns_poison_details = dns_res.1;
    report.protocol_checks = deep.probes;
    report.site_checks = site_suite;
    report.config_leak_checks.push(ValidationCheck {
        name: "Local DNS Sinkhole / Poison Check".into(),
        passed: !report.dns_poison_detected,
        detail: if report.dns_poison_detected {
            format!("DPI Sinkhole detected: {}", report.dns_poison_details.join(", "))
        } else {
            "No Iranian 10.10.34.x DNS sinkholes detected on core domains".into()
        },
        status: if report.dns_poison_detected {
            "warn".into()
        } else {
            "pass".into()
        },
    });
    report
}

pub async fn run_network_trace() -> NetworkTrace {
    let client = match shared_http_client() {
        Ok(c) => c,
        Err(e) => {
            return NetworkTrace {
                ok: false,
                ip: None,
                loc: None,
                colo: None,
                warp: None,
                http: None,
                tls: None,
                latency_ms: None,
                error: Some(e),
            }
        }
    };

    let t0 = Instant::now();
    match client.get("https://cloudflare.com/cdn-cgi/trace").send().await {
        Ok(resp) => {
            let ms = t0.elapsed().as_millis().max(1) as u64;
            match resp.text().await {
                Ok(body) => {
                    let mut kv = HashMap::new();
                    for line in body.lines() {
                        if let Some((k, v)) = line.split_once('=') {
                            kv.insert(k.trim().to_string(), v.trim().to_string());
                        }
                    }
                    NetworkTrace {
                        ok: true,
                        ip: kv.remove("ip"),
                        loc: kv.remove("loc"),
                        colo: kv.remove("colo"),
                        warp: kv.remove("warp"),
                        http: kv.remove("http"),
                        tls: kv.remove("tls"),
                        latency_ms: Some(ms),
                        error: None,
                    }
                }
                Err(e) => NetworkTrace {
                    ok: false,
                    ip: None,
                    loc: None,
                    colo: None,
                    warp: None,
                    http: None,
                    tls: None,
                    latency_ms: Some(ms),
                    error: Some(e.to_string()),
                },
            }
        }
        Err(e) => NetworkTrace {
            ok: false,
            ip: None,
            loc: None,
            colo: None,
            warp: None,
            http: None,
            tls: None,
            latency_ms: None,
            error: Some(e.to_string()),
        },
    }
}

async fn probe_tcp(name: &str, host: &str, port: u16, timeout_ms: u64) -> DeepCheckProbe {
    let addr = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let t0 = Instant::now();
    match connect_tcp_probe(&addr, timeout_ms, is_direct_probe_bypass()).await {
        Ok(s) => {
            drop(s);
            DeepCheckProbe {
                name: name.into(),
                target: addr,
                transport: "tcp".into(),
                ok: true,
                latency_ms: Some(t0.elapsed().as_millis().max(1) as u64),
                detail: "TCP connected".into(),
                tls_verified: false,
            }
        }
        Err(e) => DeepCheckProbe {
            name: name.into(),
            target: addr,
            transport: "tcp".into(),
            ok: false,
            latency_ms: None,
            detail: e,
            tls_verified: false,
        },
    }
}

async fn probe_https_tls(name: &str, url: &str, timeout_ms: u64) -> DeepCheckProbe {
    let t0 = Instant::now();
    let Ok(c) = shared_http_client() else {
        return DeepCheckProbe {
            name: name.into(),
            target: url.into(),
            transport: "https".into(),
            ok: false,
            latency_ms: None,
            detail: "HTTP client error".into(),
            tls_verified: false,
        };
    };
    match tokio::time::timeout(Duration::from_millis(timeout_ms), c.get(url).send()).await {
        Ok(Ok(r)) => {
            let code = r.status().as_u16();
            let ms = t0.elapsed().as_millis().max(1) as u64;
            let geo_blocked = code == 403 || code == 451;
            let ok = code < 500 && !geo_blocked;
            let detail = if geo_blocked {
                format!("HTTP {code} (Geo-restricted / blocked)")
            } else {
                format!("TLS OK · HTTP {code}")
            };
            DeepCheckProbe {
                name: name.into(),
                target: url.into(),
                transport: "https".into(),
                ok,
                latency_ms: Some(ms),
                detail,
                tls_verified: true,
            }
        }
        Ok(Err(e)) => {
            let msg = e.to_string();
            let lower = msg.to_ascii_lowercase();
            let detail = if lower.contains("reset") || lower.contains("eof") || lower.contains("tls") {
                format!("TLS reset / DPI interference ({msg})")
            } else {
                msg
            };
            DeepCheckProbe {
                name: name.into(),
                target: url.into(),
                transport: "https".into(),
                ok: false,
                latency_ms: None,
                detail,
                tls_verified: false,
            }
        }
        Err(_) => DeepCheckProbe {
            name: name.into(),
            target: url.into(),
            transport: "https".into(),
            ok: false,
            latency_ms: None,
            detail: format!("timeout ({timeout_ms}ms)"),
            tls_verified: false,
        },
    }
}

pub async fn run_deep_network_check() -> DeepCheckReport {
    let (trace, g_probe, ag_probe, gem_probe, cf_tcp, cf_quic) = tokio::join!(
        run_network_trace(),
        probe_https_tls("Google 204", "https://www.gstatic.com/generate_204", 5000),
        probe_https_tls("Antigravity TLS", "https://antigravity.google", 5000),
        probe_https_tls("Gemini API TLS", "https://generativelanguage.googleapis.com", 5000),
        probe_tcp("CF MASQUE TCP (H2)", "162.159.198.2", 443, 3000),
        probe_quic("162.159.198.2", 443, 3000),
    );

    let quic_probe = match cf_quic {
        Ok(ms) => DeepCheckProbe {
            name: "CF MASQUE UDP (H3/QUIC)".into(),
            target: "162.159.198.2:443".into(),
            transport: "udp".into(),
            ok: true,
            latency_ms: Some(ms),
            detail: "RFC 9000 QUIC Version Negotiation OK".into(),
            tls_verified: false,
        },
        Err(e) => DeepCheckProbe {
            name: "CF MASQUE UDP (H3/QUIC)".into(),
            target: "162.159.198.2:443".into(),
            transport: "udp".into(),
            ok: false,
            latency_ms: None,
            detail: e,
            tls_verified: false,
        },
    };

    let udp_quic_open = quic_probe.ok;
    let google_direct_ok = g_probe.ok;
    let antigravity_direct_ok = ag_probe.ok && gem_probe.ok;

    let recommendation = if !udp_quic_open && cf_tcp.ok {
        "UDP/QUIC appears filtered on this ISP; use MASQUE H2 (TCP) + Fragment Masking + Pinned Lantern Exit."
    } else if udp_quic_open && !antigravity_direct_ok {
        "UDP/QUIC is open, but Google/Antigravity needs Pinned Exit on a non-restricted Lantern country."
    } else if !cf_tcp.ok && !udp_quic_open {
        "Cloudflare MASQUE endpoints are currently unreachable directly; try scanning Clean IPs or using Lantern-first chaining."
    } else {
        "Network healthy: both TCP/H2 and UDP/QUIC are reachable; Pinned Exit recommended for stable Google/Antigravity IP."
    };

    DeepCheckReport {
        ok: trace.ok || cf_tcp.ok || udp_quic_open,
        trace,
        probes: vec![g_probe, ag_probe, gem_probe, cf_tcp, quic_probe],
        udp_quic_open,
        google_direct_ok,
        antigravity_direct_ok,
        recommendation: recommendation.into(),
    }
}

/// Build an RFC 8446 / 5246 TLS 1.3+1.2 ClientHello packet with SNI, ALPN (`h2`, `http/1.1`), and x25519 key_share.
pub fn build_tls_client_hello(sni: &str) -> Vec<u8> {
    let mut rng = rand::thread_rng();
    let mut exts = Vec::with_capacity(192);

    // 1. server_name (0x0000)
    let sni_bytes = sni.trim().as_bytes();
    if !sni_bytes.is_empty() && sni_bytes.len() <= 253 {
        let entry_len = sni_bytes.len() + 3;
        let ext_len = entry_len + 2;
        exts.extend_from_slice(&[0x00, 0x00]);
        exts.extend_from_slice(&(ext_len as u16).to_be_bytes());
        exts.extend_from_slice(&(entry_len as u16).to_be_bytes());
        exts.push(0x00); // host_name
        exts.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
        exts.extend_from_slice(sni_bytes);
    }

    // 2. supported_groups (0x000a): x25519 (0x001d), secp256r1 (0x0017)
    exts.extend_from_slice(&[0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x00, 0x1d, 0x00, 0x17]);

    // 3. signature_algorithms (0x000d)
    exts.extend_from_slice(&[
        0x00, 0x0d, 0x00, 0x0a, 0x00, 0x08, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x08, 0x05,
    ]);

    // 4. ALPN (0x0010): "h2", "http/1.1"
    exts.extend_from_slice(&[
        0x00, 0x10, 0x00, 0x0e, 0x00, 0x0c, 0x02, b'h', b'2', 0x08, b'h', b't', b't', b'p', b'/',
        b'1', b'.', b'1',
    ]);

    // 5. supported_versions (0x002b): TLS 1.3 (0x0304), TLS 1.2 (0x0303)
    exts.extend_from_slice(&[0x00, 0x2b, 0x00, 0x05, 0x04, 0x03, 0x04, 0x03, 0x03]);

    // 6. key_share (0x0033): x25519 (0x001d, 32 random bytes)
    exts.extend_from_slice(&[0x00, 0x33, 0x00, 0x26, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20]);
    let mut pub_k = [0u8; 32];
    rng.fill(&mut pub_k);
    exts.extend_from_slice(&pub_k);

    // ClientHello body
    let mut body = Vec::with_capacity(100 + exts.len());
    body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy
    let mut random = [0u8; 32];
    rng.fill(&mut random);
    body.extend_from_slice(&random);
    body.push(32); // session_id len
    let mut sess = [0u8; 32];
    rng.fill(&mut sess);
    body.extend_from_slice(&sess);
    // Cipher suites
    body.extend_from_slice(&[
        0x00, 0x08, 0x13, 0x01, 0x13, 0x02, 0xc0, 0x2f, 0xc0, 0x2b,
    ]);
    // Compression: null
    body.extend_from_slice(&[0x01, 0x00]);
    // Extensions
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    // Handshake wrapper (type 0x01 + 24-bit len)
    let body_len = body.len() as u32;
    let mut hs = Vec::with_capacity(4 + body.len());
    hs.push(0x01);
    hs.push(((body_len >> 16) & 0xff) as u8);
    hs.push(((body_len >> 8) & 0xff) as u8);
    hs.push((body_len & 0xff) as u8);
    hs.extend_from_slice(&body);

    // TLS Record wrapper (0x16, 0x03, 0x01, len)
    let mut record = Vec::with_capacity(5 + hs.len());
    record.extend_from_slice(&[0x16, 0x03, 0x01]);
    record.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    record.extend_from_slice(&hs);
    record
}

/// Strict RFC 5246 / RFC 8446 TLS ServerHello structural parser.
/// Rejects truncated stubs, non-TLS records, all-zero server randoms, downgrade sentinels,
/// invalid cipher suites, and non-null legacy compression methods.
pub fn parse_tls_server_hello(buf: &[u8]) -> Result<(&'static str, u16), String> {
    if buf.len() < 47 {
        return Err("Truncated TLS ServerHello (fewer than 47 bytes)".into());
    }
    if buf[0] != 0x16 {
        return Err(format!("Unexpected TLS record type 0x{:02x}", buf[0]));
    }
    if buf[1] != 0x03 || !(0x01..=0x03).contains(&buf[2]) {
        return Err(format!("Unsupported TLS record version 0x{:02x}{:02x}", buf[1], buf[2]));
    }
    let record_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    if record_len < 42 {
        return Err(format!("TLS record too short ({record_len} bytes)"));
    }
    if buf[5] != 0x02 {
        return Err(format!("Expected ServerHello (0x02), got 0x{:02x}", buf[5]));
    }
    let hs_len = ((buf[6] as usize) << 16) | ((buf[7] as usize) << 8) | (buf[8] as usize);
    if hs_len < 38 || hs_len + 4 > record_len {
        return Err(format!("Invalid ServerHello handshake length ({hs_len})"));
    }
    if buf[9] != 0x03 || buf[10] != 0x03 {
        return Err(format!(
            "Unsupported ServerHello legacy version 0x{:02x}{:02x}",
            buf[9], buf[10]
        ));
    }
    let server_random = &buf[11..43];
    if server_random.iter().all(|&b| b == 0) {
        return Err("Invalid all-zero ServerHello random".into());
    }
    let tail = &server_random[24..32];
    if tail == b"DOWNGRD\x01" || tail == b"DOWNGRD\x00" {
        return Err("TLS downgrade sentinel detected in ServerHello random".into());
    }
    let session_id_len = buf[43] as usize;
    if session_id_len > 32 {
        return Err(format!("Invalid ServerHello session_id_len ({session_id_len})"));
    }
    let cs_pos = 44 + session_id_len;
    let avail = buf.len().min(5 + 4 + hs_len);
    if cs_pos + 3 > avail {
        return Err("Truncated ServerHello cipher suite / compression field".into());
    }
    let cipher_suite = u16::from_be_bytes([buf[cs_pos], buf[cs_pos + 1]]);
    if cipher_suite == 0x0000 {
        return Err("Invalid TLS_NULL_WITH_NULL_NULL cipher suite".into());
    }
    let compression = buf[cs_pos + 2];
    if compression != 0x00 {
        return Err(format!("Non-null TLS compression method (0x{compression:02x})"));
    }
    let mut tls_ver = "TLS 1.2";
    let ext_len_pos = cs_pos + 3;
    if ext_len_pos + 2 <= avail {
        let ext_len = u16::from_be_bytes([buf[ext_len_pos], buf[ext_len_pos + 1]]) as usize;
        let mut cursor = ext_len_pos + 2;
        let ext_end = (cursor + ext_len).min(avail);
        while cursor + 4 <= ext_end {
            let ext_type = u16::from_be_bytes([buf[cursor], buf[cursor + 1]]);
            let e_len = u16::from_be_bytes([buf[cursor + 2], buf[cursor + 3]]) as usize;
            cursor += 4;
            if cursor + e_len > ext_end {
                break;
            }
            if ext_type == 0x002b && e_len == 2 {
                let sv = u16::from_be_bytes([buf[cursor], buf[cursor + 1]]);
                if sv == 0x0304 {
                    tls_ver = "TLS 1.3";
                }
            }
            cursor += e_len;
        }
    }
    Ok((tls_ver, cipher_suite))
}

pub async fn probe_tls_sni_handshake(
    endpoint: &str,
    port: u16,
    sni: &str,
    timeout_ms: u64,
) -> Value {
    let ep = endpoint.trim().to_string();
    let sni_str = sni.trim().to_string();
    let t0 = Instant::now();
    let fut = async move {
        let addr_str = format_sock_addr(&ep, port);
        let mut stream = connect_tcp_probe(&addr_str, timeout_ms, is_direct_probe_bypass())
            .await
            .map_err(|e| format!("TCP connect failed: {e}"))?;
        let hello = build_tls_client_hello(&sni_str);
        stream
            .write_all(&hello)
            .await
            .map_err(|e| format!("TLS write failed: {e}"))?;
        let mut buf = [0u8; 512];
        let n = stream
            .read(&mut buf)
            .await
            .map_err(|e| format!("TLS read failed: {e}"))?;
        if n < 6 {
            return Err("Empty/truncated TLS response (DPI reset)".to_string());
        }
        let ms = t0.elapsed().as_millis().max(1) as u64;
        if buf[0] == 0x15 {
            let alert_code = if n >= 7 { buf[6] } else { 0 };
            return Err(format!("TLS Alert (code {alert_code})"));
        }
        let (ver, cipher) = parse_tls_server_hello(&buf[..n])?;
        Ok((ms, format!("ServerHello OK ({ver}, 0x{cipher:04x})")))
    };

    match tokio::time::timeout(Duration::from_millis(timeout_ms), fut).await {
        Ok(Ok((rtt_ms, status))) => json!({
            "endpoint": endpoint,
            "port": port,
            "sni": sni,
            "ok": true,
            "rtt_ms": rtt_ms,
            "status": status,
        }),
        Ok(Err(e)) => json!({
            "endpoint": endpoint,
            "port": port,
            "sni": sni,
            "ok": false,
            "rtt_ms": Value::Null,
            "status": e,
        }),
        Err(_) => json!({
            "endpoint": endpoint,
            "port": port,
            "sni": sni,
            "ok": false,
            "rtt_ms": Value::Null,
            "status": "DPI Filtered / Timeout",
        }),
    }
}

pub async fn scan_cloudflare_sni_and_ports(endpoint: Option<&str>, mode: &str) -> Value {
    let ep = endpoint
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("162.159.199.2")
        .to_string();
    let sem = Arc::new(Semaphore::new(24));

    let port_list: &[u16] = &[443, 8443, 2053, 2083, 2087, 2096, 4443, 8095];
    let mut port_futs = Vec::with_capacity(port_list.len());
    let harsh = is_harsh_network_mode();
    for &p in port_list {
        let sem_c = sem.clone();
        let ep_c = ep.clone();
        let is_white = matches!(p, 443 | 8443 | 2053 | 2083 | 2087 | 2096 | 4443);
        port_futs.push(tokio::spawn(async move {
            let _permit = sem_c.acquire_owned().await;
            let (mut tcp_res, quic_res) = tokio::join!(
                probe_tls_sni_handshake(&ep_c, p, "consumer-masque.cloudflareclient.com", 3000),
                probe_quic(&ep_c, p, 2200)
            );
            let mut unlocked_by_sni: Option<String> = None;
            if harsh && !tcp_res["ok"].as_bool().unwrap_or(false) {
                let (alt1, alt2) = tokio::join!(
                    probe_tls_sni_handshake(&ep_c, p, "chatgpt.com", 2600),
                    probe_tls_sni_handshake(&ep_c, p, "varzesh3.com", 2600)
                );
                if alt1["ok"].as_bool().unwrap_or(false) {
                    unlocked_by_sni = Some("chatgpt.com".to_string());
                    tcp_res = alt1;
                } else if alt2["ok"].as_bool().unwrap_or(false) {
                    unlocked_by_sni = Some("varzesh3.com".to_string());
                    tcp_res = alt2;
                }
            }
            let tcp_ok = tcp_res["ok"].as_bool().unwrap_or(false);
            let tcp_ms = tcp_res["rtt_ms"].as_u64();
            let (quic_ok, quic_ms) = match quic_res {
                Ok(ms) => (true, Some(ms)),
                Err(_) => (false, None),
            };
            json!({
                "port": p,
                "white_https": is_white,
                "h2_ok": tcp_ok,
                "h2_ms": tcp_ms,
                "h3_ok": quic_ok,
                "h3_ms": quic_ms,
                "unlocked_by_sni": unlocked_by_sni,
                "status": tcp_res["status"],
            })
        }));
    }

    let mut ports_out = Vec::new();
    for f in port_futs {
        if let Ok(v) = f.await {
            ports_out.push(v);
        }
    }
    ports_out.sort_by(|a, b| {
        let a_ok = a["h2_ok"].as_bool().unwrap_or(false);
        let b_ok = b["h2_ok"].as_bool().unwrap_or(false);
        b_ok.cmp(&a_ok).then_with(|| {
            a["h2_ms"]
                .as_u64()
                .unwrap_or(99999)
                .cmp(&b["h2_ms"].as_u64().unwrap_or(99999))
        })
    });

    let scan_port = ports_out
        .iter()
        .find(|p| p["h2_ok"].as_bool().unwrap_or(false))
        .and_then(|p| p["port"].as_u64())
        .unwrap_or(443) as u16;

    const PROBE_SNIS: &[(&str, &str)] = &[
        ("consumer-masque.cloudflareclient.com", "official"),
        ("zt-masque.cloudflareclient.com", "official"),
        ("engage.cloudflareclient.com", "official"),
        ("speed.cloudflare.com", "official"),
        ("one.one.one.one", "official"),
        ("varzesh3.com", "iran_white"),
        ("digikala.com", "iran_white"),
        ("aparat.com", "iran_white"),
        ("shaparak.ir", "iran_white"),
        ("snapp.ir", "iran_white"),
        ("divar.ir", "iran_white"),
        ("torob.com", "iran_white"),
        ("bale.ai", "iran_white"),
        ("arvancloud.ir", "iran_white"),
        ("www.nvidia.com", "global_white"),
        ("www.deepseek.com", "global_white"),
        ("www.apple.com", "global_white"),
        ("store.steampowered.com", "global_white"),
        ("chatgpt.com", "pattng_bypass"),
        ("www.chatgpt.com", "pattng_bypass"),
        ("chat.openai.com", "pattng_bypass"),
        ("openai.com", "pattng_bypass"),
        ("grok.com", "pattng_bypass"),
        ("cloudflareinsights.com", "pattng_bypass"),
        ("chess.com", "pattng_bypass"),
        ("qaraati.ir", "pattng_bypass"),
        ("iranva.ir", "pattng_bypass"),
        ("masterwow.ir", "pattng_bypass"),
        ("ilovepdf.com", "pattng_bypass"),
        ("hcaptcha.com", "pattng_bypass"),
        ("elsevier.com", "pattng_bypass"),
        ("github.com", "pattng_bypass"),
        ("speedtest.net", "pattng_bypass"),
        ("npmjs.com", "pattng_bypass"),
    ];

    let mut sni_futs = Vec::with_capacity(PROBE_SNIS.len());
    for &(dom, tier) in PROBE_SNIS {
        let sem_c = sem.clone();
        let ep_c = ep.clone();
        sni_futs.push(tokio::spawn(async move {
            let _permit = sem_c.acquire_owned().await;
            let mut r = probe_tls_sni_handshake(&ep_c, scan_port, dom, 3000).await;
            if let Some(obj) = r.as_object_mut() {
                obj.insert("tier".into(), json!(tier));
            }
            r
        }));
    }

    let mut snis_out = Vec::new();
    for f in sni_futs {
        if let Ok(v) = f.await {
            snis_out.push(v);
        }
    }
    snis_out.sort_by(|a, b| {
        let a_ok = a["ok"].as_bool().unwrap_or(false);
        let b_ok = b["ok"].as_bool().unwrap_or(false);
        b_ok.cmp(&a_ok).then_with(|| {
            a["rtt_ms"]
                .as_u64()
                .unwrap_or(99999)
                .cmp(&b["rtt_ms"].as_u64().unwrap_or(99999))
        })
    });

    let best_port = ports_out
        .iter()
        .find(|p| p["h2_ok"].as_bool().unwrap_or(false))
        .and_then(|p| p["port"].as_u64())
        .unwrap_or(443);
    let best_sni = snis_out
        .iter()
        .find(|s| s["ok"].as_bool().unwrap_or(false))
        .and_then(|s| s["sni"].as_str())
        .unwrap_or("consumer-masque.cloudflareclient.com")
        .to_string();
    let best_iran_sni = snis_out
        .iter()
        .find(|s| {
            s["ok"].as_bool().unwrap_or(false) && s["tier"].as_str() == Some("iran_white")
        })
        .and_then(|s| s["sni"].as_str())
        .map(str::to_string);
    let best_official_sni = snis_out
        .iter()
        .find(|s| {
            s["ok"].as_bool().unwrap_or(false) && s["tier"].as_str() == Some("official")
        })
        .and_then(|s| s["sni"].as_str())
        .map(str::to_string);
    let any_h3 = ports_out.iter().any(|p| p["h3_ok"].as_bool().unwrap_or(false));
    let recommended_mode = if mode == "h3" && any_h3 { "h3" } else { "h2" };
    let open_ports_cnt = ports_out
        .iter()
        .filter(|p| p["h2_ok"].as_bool().unwrap_or(false))
        .count();
    let ok_snis_cnt = snis_out
        .iter()
        .filter(|s| s["ok"].as_bool().unwrap_or(false))
        .count();

    json!({
        "ok": open_ports_cnt > 0 && ok_snis_cnt > 0,
        "endpoint": ep,
        "ports": ports_out,
        "snis": snis_out,
        "best_port": best_port,
        "best_sni": best_sni,
        "best_iran_sni": best_iran_sni,
        "best_official_sni": best_official_sni,
        "recommended_mode": recommended_mode,
        "summary": format!(
            "{open_ports_cnt}/{} ports open · {ok_snis_cnt}/{} white SNIs verified · best {ep}:{best_port} ({best_sni})",
            port_list.len(),
            PROBE_SNIS.len()
        ),
    })
}

pub async fn check_ipv6_availability() -> Value {
    let mut set = JoinSet::new();
    for addr in [
        "[2606:4700:4700::1111]:443",
        "[2606:4700:103::2]:443",
    ] {
        set.spawn(async move {
            let t0 = Instant::now();
            if let Ok(Ok(_)) = tokio::time::timeout(
                Duration::from_millis(2200),
                tokio::net::TcpStream::connect(addr),
            )
            .await
            {
                Some((t0.elapsed().as_millis() as u64).max(1))
            } else {
                None
            }
        });
    }
    let mut best_rtt: Option<u64> = None;
    while let Some(res) = set.join_next().await {
        if let Ok(Some(rtt)) = res {
            best_rtt = Some(best_rtt.map_or(rtt, |prev| prev.min(rtt)));
            set.abort_all();
            break;
        }
    }
    let available = best_rtt.is_some();
    json!({
        "ok": true,
        "ipv6_available": available,
        "rtt_ms": best_rtt,
        "recommendation_en": if available {
            "IPv6 detected — default MASQUE settings may connect directly, or use chatgpt.com H2 for extra stability."
        } else {
            "IPv4-only network — use MASQUE-H2 with an Adaptive H2-Stealth SNI (e.g. chatgpt.com) + firefox uTLS fingerprint."
        },
        "recommendation_fa": if available {
            "شبکه شما IPv6 فعال دارد؛ در صورت نیاز برای پایداری بیشتر از MASQUE-H2 با SNI chatgpt.com استفاده کنید."
        } else {
            "شبکه شما فقط IPv4 است — حتماً از MASQUE-H2 به همراه یکی از SNIهای بایپس (مثل chatgpt.com) و اثرانگشت firefox استفاده کنید."
        },
    })
}

pub fn compute_clean_ip_score(avg_ms: u64, jitter_ms: u64, loss_pct: u8) -> u8 {
    let latency_penalty = (avg_ms / 12).min(45) as i32;
    let jitter_penalty = (jitter_ms / 4).min(25) as i32;
    let loss_penalty = (loss_pct as i32) * 2;
    (100 - latency_penalty - jitter_penalty - loss_penalty).clamp(0, 100) as u8
}

pub fn clean_ip_grade(score: u8) -> &'static str {
    match score {
        90..=100 => "S",
        80..=89 => "A+",
        70..=79 => "A",
        55..=69 => "B",
        40..=54 => "C",
        _ => "F",
    }
}

pub async fn scan_clean_cloudflare_ips(
    targets: Vec<LatencyTarget>,
    mode: &str,
    sni: &str,
) -> Value {
    let t0 = Instant::now();
    let scanned_total = targets.len();
    let use_h3 = mode.eq_ignore_ascii_case("h3");
    let clean_sni = if sni.trim().is_empty() {
        "consumer-masque.cloudflareclient.com"
    } else {
        sni.trim()
    };

    // Stage 1: Real protocol handshake filter (TLS ServerHello for H2, QUIC VN for H3)
    let sem1 = Arc::new(Semaphore::new(64));
    let mut stage1_handles = Vec::with_capacity(targets.len());
    for target in targets {
        let permit = sem1.clone();
        let sni_c = clean_sni.to_string();
        stage1_handles.push(tokio::spawn(async move {
            let _guard = permit.acquire().await.ok();
            if use_h3 {
                match probe_quic(&target.host, target.port, 2000).await {
                    Ok(ms) => (target, true, Some(ms), None),
                    Err(e) => (target, false, None, Some(e)),
                }
            } else {
                let res = probe_tls_sni_handshake(&target.host, target.port, &sni_c, 2400).await;
                let ok = res["ok"].as_bool().unwrap_or(false);
                let ms = res["rtt_ms"].as_u64();
                let err = if ok {
                    None
                } else {
                    Some(res["status"].as_str().unwrap_or("Handshake failed").to_string())
                };
                (target, ok, ms, err)
            }
        }));
    }

    let mut stage1_ok: Vec<(LatencyTarget, u64)> = Vec::new();
    let mut stage1_fail: Vec<(LatencyTarget, String)> = Vec::new();
    for h in stage1_handles {
        if let Ok((t, ok, ms, err)) = h.await {
            if ok {
                stage1_ok.push((t, ms.unwrap_or(999)));
            } else {
                stage1_fail.push((t, err.unwrap_or_else(|| "Timeout".into())));
            }
        }
    }

    let mut rescue_pass_used = false;
    let mut recommended_sni: Option<String> = None;
    let has_non_loopback_fail = stage1_fail.iter().any(|(t, _)| !t.host.starts_with("127."));
    if !use_h3
        && is_harsh_network_mode()
        && stage1_ok.len() < 4
        && clean_sni == "consumer-masque.cloudflareclient.com"
        && has_non_loopback_fail
    {
        rescue_pass_used = true;
        let sem_r = Arc::new(Semaphore::new(32));
        let rescue_snis = ["chatgpt.com", "varzesh3.com", "speedtest.net"];
        let mut r_handles = Vec::new();
        for (idx, (t, _)) in stage1_fail.iter().filter(|(t, _)| !t.host.starts_with("127.")).take(32).enumerate() {
            let sem_c = sem_r.clone();
            let mut t_clone = t.clone();
            if idx % 3 == 1 && t_clone.port == 443 {
                t_clone.port = 8443;
            } else if idx % 3 == 2 && t_clone.port == 443 {
                t_clone.port = 2053;
            }
            let alt_sni = rescue_snis[idx % rescue_snis.len()];
            r_handles.push(tokio::spawn(async move {
                let _g = sem_c.acquire().await.ok();
                let res = probe_tls_sni_handshake(&t_clone.host, t_clone.port, alt_sni, 3200).await;
                if res["ok"].as_bool().unwrap_or(false) {
                    Some((t_clone, res["rtt_ms"].as_u64().unwrap_or(999), alt_sni.to_string()))
                } else {
                    None
                }
            }));
        }
        for h in r_handles {
            if let Ok(Some((t_ok, ms, sni_ok))) = h.await {
                if recommended_sni.is_none() {
                    recommended_sni = Some(sni_ok);
                }
                stage1_ok.push((t_ok, ms));
            }
        }
    }

    stage1_ok.sort_by_key(|(_, ms)| *ms);
    let stage1_passed = stage1_ok.len();
    let top_survivors: Vec<(LatencyTarget, u64)> = stage1_ok.into_iter().take(24).collect();
    let effective_sni = recommended_sni.as_deref().unwrap_or(clean_sni).to_string();

    // Stage 2: 3 additional stability samples on top 24 survivors (4 total samples)
    let sem2 = Arc::new(Semaphore::new(24));
    let mut stage2_handles = Vec::with_capacity(top_survivors.len());
    for (target, first_ms) in top_survivors {
        let permit = sem2.clone();
        let sni_c = effective_sni.clone();
        stage2_handles.push(tokio::spawn(async move {
            let _guard = permit.acquire().await.ok();
            let mut samples = vec![first_ms];
            let mut fails = 0u8;
            let mut sample_set = JoinSet::new();
            for _ in 0..3 {
                let h = target.host.clone();
                let port = target.port;
                let s = sni_c.clone();
                sample_set.spawn(async move {
                    if use_h3 {
                        probe_quic(&h, port, 2000).await.ok()
                    } else {
                        let res = probe_tls_sni_handshake(&h, port, &s, 2200).await;
                        if res["ok"].as_bool().unwrap_or(false) {
                            res["rtt_ms"].as_u64()
                        } else {
                            None
                        }
                    }
                });
            }
            while let Some(res) = sample_set.join_next().await {
                if let Ok(Some(ms)) = res {
                    samples.push(ms);
                } else {
                    fails += 1;
                }
            }
            let (min_ms, avg_ms, p95_ms, jitter_ms) = summarize_samples(&samples);
            let loss_pct = ((fails as u16 * 100) / 4) as u8;
            let score = compute_clean_ip_score(avg_ms, jitter_ms, loss_pct);
            let grade = clean_ip_grade(score);
            json!({
                "id": target.id,
                "name": target.name,
                "host": target.host,
                "port": target.port,
                "source": target.source,
                "protocol": target.protocol,
                "transport": target.transport,
                "latency_ms": avg_ms,
                "ok": true,
                "error": Value::Null,
                "min_ms": min_ms,
                "jitter_ms": jitter_ms,
                "attempts": 4,
                "p95_ms": p95_ms,
                "loss_pct": loss_pct,
                "clean_score": score,
                "grade": grade,
            })
        }));
    }

    let mut clean_results = Vec::new();
    for h in stage2_handles {
        if let Ok(v) = h.await {
            clean_results.push(v);
        }
    }
    clean_results.sort_by(|a, b| {
        let sa = a["clean_score"].as_u64().unwrap_or(0);
        let sb = b["clean_score"].as_u64().unwrap_or(0);
        sb.cmp(&sa).then_with(|| {
            a["latency_ms"]
                .as_u64()
                .unwrap_or(99999)
                .cmp(&b["latency_ms"].as_u64().unwrap_or(99999))
        })
    });

    let clean_found = clean_results.len();
    let best_ip = clean_results
        .first()
        .and_then(|v| v["host"].as_str())
        .map(str::to_string);
    let best_port = clean_results
        .first()
        .and_then(|v| v["port"].as_u64());
    let best_score = clean_results
        .first()
        .and_then(|v| v["clean_score"].as_u64());

    // Append up to 12 failed probes so the UI can show diagnostic errors when ISP blocks all
    for (t, err) in stage1_fail.into_iter().take(12) {
        clean_results.push(json!({
            "id": t.id,
            "name": t.name,
            "host": t.host,
            "port": t.port,
            "source": t.source,
            "protocol": t.protocol,
            "transport": t.transport,
            "latency_ms": Value::Null,
            "ok": false,
            "error": err,
            "min_ms": Value::Null,
            "jitter_ms": Value::Null,
            "attempts": 1,
            "p95_ms": Value::Null,
            "loss_pct": 100,
            "clean_score": 0,
            "grade": "F",
        }));
    }

    let verified_dt = chrono::Utc::now();
    let expires_dt = verified_dt + chrono::Duration::seconds(600);
    json!({
        "ok": true,
        "mode": mode,
        "sni": effective_sni,
        "rescue_pass_used": rescue_pass_used,
        "recommended_sni": recommended_sni,
        "direct_bypass": is_direct_probe_bypass(),
        "tls_validation": "strict_server_hello_rfc8446",
        "verified_at": verified_dt.to_rfc3339(),
        "expires_at": expires_dt.to_rfc3339(),
        "ttl_secs": 600,
        "scanned_total": scanned_total,
        "stage1_passed": stage1_passed,
        "clean_found": clean_found,
        "duration_ms": t0.elapsed().as_millis() as u64,
        "best_ip": best_ip,
        "best_port": best_port,
        "best_score": best_score,
        "results": clean_results,
    })
}

fn avg_rtt_opt(probes: &[crate::models::IspForensicsProbe], category: &str) -> Option<u64> {
    let vals: Vec<u64> = probes
        .iter()
        .filter(|p| p.category == category && p.ok)
        .filter_map(|p| p.rtt_ms)
        .collect();
    if vals.is_empty() {
        None
    } else {
        Some(vals.iter().sum::<u64>() / vals.len() as u64)
    }
}

fn html_escape_min(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// Runs a concurrent ISP Censorship Forensics Audit contrasting domestic endpoints,
/// international routes, QUIC (UDP:443), DoT (TCP:853), DNS poisoning, and IPv6 reachability.
pub async fn run_isp_forensics_audit() -> crate::models::IspForensicsReport {
    use crate::models::{FaultAttributionCard, IspForensicsProbe, IspForensicsReport};

    let direct_bypass = is_direct_probe_bypass();
    let egress = crate::win_native::detect_physical_egress();
    let egress_ip = egress.ipv4.clone();
    let egress_adapter = Some(egress.adapter_name.clone()).filter(|s| !s.is_empty());

    let domestic_targets = [
        ("Aparat (IR)", "aparat.com", 443u16),
        ("Digikala (IR)", "digikala.com", 443u16),
        ("ArvanCloud (IR)", "arvancloud.ir", 443u16),
    ];
    let intl_targets = [
        ("Cloudflare (INTL)", "cloudflare.com", 443u16),
        ("Cloudflare IP (INTL)", "1.1.1.1", 443u16),
        ("GitHub (INTL)", "github.com", 443u16),
        ("Google (INTL)", "www.google.com", 443u16),
    ];

    let mut set = tokio::task::JoinSet::new();

    for (label, host, port) in domestic_targets {
        set.spawn(async move {
            let target = format!("{host}:{port}");
            let t0 = Instant::now();
            let res = connect_tcp_probe(&target, 2500, direct_bypass).await;
            IspForensicsProbe {
                category: "domestic".into(),
                label: label.into(),
                target,
                protocol: "tcp".into(),
                ok: res.is_ok(),
                rtt_ms: res.as_ref().ok().map(|_| t0.elapsed().as_millis() as u64),
                detail: match res {
                    Ok(_) => "TCP handshake OK".into(),
                    Err(e) => e,
                },
            }
        });
    }

    for (label, host, port) in intl_targets {
        set.spawn(async move {
            let target = format!("{host}:{port}");
            let t0 = Instant::now();
            let res = connect_tcp_probe(&target, 2800, direct_bypass).await;
            IspForensicsProbe {
                category: "international".into(),
                label: label.into(),
                target,
                protocol: "tcp".into(),
                ok: res.is_ok(),
                rtt_ms: res.as_ref().ok().map(|_| t0.elapsed().as_millis() as u64),
                detail: match res {
                    Ok(_) => "TCP handshake OK".into(),
                    Err(e) => e,
                },
            }
        });
    }

    let quic_fut = probe_quic("1.1.1.1", 443, 2400);
    let dot_fut = async move {
        let t0 = Instant::now();
        let res = connect_tcp_probe("1.1.1.1:853", 2400, direct_bypass).await;
        res.map(|_| t0.elapsed().as_millis() as u64)
    };
    let dns_fut = check_dns_poisoning();
    let v6_fut = check_ipv6_availability();

    let (quic_res, dot_res, (dns_poisoned, dns_details), v6_val) =
        tokio::join!(quic_fut, dot_fut, dns_fut, v6_fut);

    let mut probes = Vec::new();
    while let Some(res) = set.join_next().await {
        if let Ok(p) = res {
            probes.push(p);
        }
    }
    probes.sort_by(|a, b| a.category.cmp(&b.category).then(a.label.cmp(&b.label)));

    let quic_blocked = quic_res.is_err();
    let dot_blocked = dot_res.is_err();
    let ipv6_available = v6_val["available"].as_bool().unwrap_or(false);

    probes.push(IspForensicsProbe {
        category: "protocol_dpi".into(),
        label: "QUIC / HTTP3 (UDP 443)".into(),
        target: "1.1.1.1:443".into(),
        protocol: "quic".into(),
        ok: !quic_blocked,
        rtt_ms: quic_res.as_ref().ok().copied(),
        detail: match quic_res {
            Ok(ms) => format!("RFC 9000 response ({ms}ms)"),
            Err(e) => e,
        },
    });
    probes.push(IspForensicsProbe {
        category: "protocol_dpi".into(),
        label: "DNS-over-TLS (TCP 853)".into(),
        target: "1.1.1.1:853".into(),
        protocol: "dot".into(),
        ok: !dot_blocked,
        rtt_ms: dot_res.as_ref().ok().copied(),
        detail: match dot_res {
            Ok(ms) => format!("TCP:853 reachable ({ms}ms)"),
            Err(e) => e,
        },
    });
    probes.push(IspForensicsProbe {
        category: "protocol_dpi".into(),
        label: "System DNS Sinkhole Check".into(),
        target: "system-dns".into(),
        protocol: "dns".into(),
        ok: !dns_poisoned,
        rtt_ms: None,
        detail: if dns_poisoned {
            format!("Hijack detected ({})", dns_details.join("; "))
        } else {
            "No sinkhole detected".into()
        },
    });
    probes.push(IspForensicsProbe {
        category: "protocol_dpi".into(),
        label: "Native IPv6 Reachability".into(),
        target: "ipv6".into(),
        protocol: "ipv6".into(),
        ok: ipv6_available,
        rtt_ms: v6_val["rtt_ms"].as_u64(),
        detail: if ipv6_available {
            "IPv6 path available".into()
        } else {
            "IPv4-only / IPv6 blocked".into()
        },
    });

    let dom_avg = avg_rtt_opt(&probes, "domestic");
    let intl_avg = avg_rtt_opt(&probes, "international");
    let throttling_ratio = match (dom_avg, intl_avg) {
        (Some(d), Some(i)) if d > 0 => Some(((i as f64) / (d as f64) * 100.0).round() / 100.0),
        _ => None,
    };

    let dom_ok = probes.iter().filter(|p| p.category == "domestic" && p.ok).count();
    let intl_ok = probes.iter().filter(|p| p.category == "international" && p.ok).count();

    // 3-Way Fault Attribution Cards
    let local_card = if dom_ok == 0 && intl_ok == 0 {
        FaultAttributionCard {
            key: "local_link".into(),
            title_en: "Local Link / Adapter".into(),
            title_fa: "لینک محلی / کارت شبکه".into(),
            severity: "critical".into(),
            confidence_pct: 90,
            summary_en: "Neither domestic nor international probes answered. Check Wi-Fi, Ethernet, or router link.".into(),
            summary_fa: "هیچ‌یک از تست‌های داخلی و بین‌المللی پاسخ ندادند. اتصال Wi-Fi، کابل یا مودم را بررسی کنید.".into(),
        }
    } else if dom_avg.unwrap_or(0) > 180 {
        FaultAttributionCard {
            key: "local_link".into(),
            title_en: "Local Link / Adapter".into(),
            title_fa: "لینک محلی / کارت شبکه".into(),
            severity: "warn".into(),
            confidence_pct: 72,
            summary_en: "Elevated RTT even on domestic targets suggests local Wi-Fi interference or last-mile congestion.".into(),
            summary_fa: "تأخیر بالا حتی روی سرورهای داخلی نشانه نویز Wi-Fi یا شلوغی خط محلی است.".into(),
        }
    } else {
        FaultAttributionCard {
            key: "local_link".into(),
            title_en: "Local Link / Adapter".into(),
            title_fa: "لینک محلی / کارت شبکه".into(),
            severity: "ok".into(),
            confidence_pct: 88,
            summary_en: "Local interface and domestic hop are healthy with low baseline latency.".into(),
            summary_fa: "کارت شبکه محلی و مسیر داخلی سالم و دارای تأخیر پایه مناسب هستند.".into(),
        }
    };

    let domestic_card = if dom_ok < 2 && dom_ok > 0 {
        FaultAttributionCard {
            key: "domestic_congestion".into(),
            title_en: "Domestic Infrastructure".into(),
            title_fa: "زیرساخت داخلی (IXP)".into(),
            severity: "warn".into(),
            confidence_pct: 68,
            summary_en: "Partial domestic packet drops detected across IR reference targets.".into(),
            summary_fa: "درصد افت بسته جزئی بین مسیرهای مرجع داخلی مشاهده شد.".into(),
        }
    } else if let Some(r) = throttling_ratio {
        if r >= 4.0 {
            FaultAttributionCard {
                key: "domestic_congestion".into(),
                title_en: "Domestic vs. International Gap".into(),
                title_fa: "اختلاف شدید داخلی و بین‌المللی".into(),
                severity: "critical".into(),
                confidence_pct: 84,
                summary_en: format!("International RTT is {r:.2}x higher than domestic baseline."),
                summary_fa: format!("تأخیر بین‌المللی {r:.2} برابر مسیر داخلی است."),
            }
        } else {
            FaultAttributionCard {
                key: "domestic_congestion".into(),
                title_en: "Domestic Infrastructure".into(),
                title_fa: "زیرساخت داخلی (IXP)".into(),
                severity: "ok".into(),
                confidence_pct: 82,
                summary_en: "Domestic vs. international latency ratio is within normal bounds.".into(),
                summary_fa: "نسبت تأخیر داخلی به بین‌المللی در محدوده طبیعی قرار دارد.".into(),
            }
        }
    } else {
        FaultAttributionCard {
            key: "domestic_congestion".into(),
            title_en: "Domestic Infrastructure".into(),
            title_fa: "زیرساخت داخلی (IXP)".into(),
            severity: "warn".into(),
            confidence_pct: 55,
            summary_en: "Insufficient domestic/international RTT pair data to calculate ratio.".into(),
            summary_fa: "داده کافی برای محاسبه نسبت تأخیر داخلی و بین‌المللی دریافت نشد.".into(),
        }
    };

    let dpi_flags = (dns_poisoned as u8) + (quic_blocked as u8) + (dot_blocked as u8) + ((dom_ok > 0 && intl_ok < 3) as u8);
    let dpi_card = if dpi_flags >= 2 {
        FaultAttributionCard {
            key: "isp_filtering_dpi".into(),
            title_en: "ISP Filtering & DPI".into(),
            title_fa: "فیلترینگ ISP و DPI".into(),
            severity: "critical".into(),
            confidence_pct: 92,
            summary_en: "Multiple active restrictions detected (DNS sinkhole, QUIC/DoT blocks, or international drops).".into(),
            summary_fa: "چندین محدودیت فعال (DNS Sinkhole، مسدودی QUIC/DoT یا افت مسیر خارجی) شناسایی شد.".into(),
        }
    } else if dpi_flags == 1 {
        FaultAttributionCard {
            key: "isp_filtering_dpi".into(),
            title_en: "ISP Filtering & DPI".into(),
            title_fa: "فیلترینگ ISP و DPI".into(),
            severity: "warn".into(),
            confidence_pct: 74,
            summary_en: "Partial protocol filtering detected. Prefer obfuscated TLS / MASQUE H2 or AmneziaWG.".into(),
            summary_fa: "محدودیت جزئی پروتکل مشاهده شد. از MASQUE H2، TLS مبهم‌شده یا AmneziaWG استفاده کنید.".into(),
        }
    } else {
        FaultAttributionCard {
            key: "isp_filtering_dpi".into(),
            title_en: "ISP Filtering & DPI".into(),
            title_fa: "فیلترینگ ISP و DPI".into(),
            severity: "ok".into(),
            confidence_pct: 85,
            summary_en: "No severe active DPI signature triggered on baseline probes.".into(),
            summary_fa: "نشانه شدیدی از فیلترینگ فعال روی تست‌های پایه مشاهده نشد.".into(),
        }
    };

    let (recommended_preset, rec_en, rec_fa) = if quic_blocked && (dns_poisoned || dot_blocked) {
        (
            "iran_anti",
            "Use MASQUE H2 + Firefox uTLS + Bypass SNI (chatgpt.com) or VLESS XHTTP / AnyTLS with ECH & Hedged DoH.",
            "از MASQUE H2 + اثرانگشت Firefox + SNI سازگار (chatgpt.com) یا VLESS XHTTP / AnyTLS همراه با ECH و Hedged DoH استفاده کنید.",
        )
    } else if !quic_blocked {
        (
            "gaming",
            "QUIC/UDP 443 is reachable — Hysteria2 (Port Hopping), TUIC v5, or MASQUE H3 will deliver lowest latency.",
            "پورت UDP 443 (QUIC) باز است — Hysteria2، TUIC v5 یا MASQUE H3 کمترین تأخیر را ارائه می‌دهند.",
        )
    } else {
        (
            "google_ag",
            "Prefer TCP-based H2/Reality/AnyTLS routes with Pinned Exit and Strict Exit DNS.",
            "مسیرهای مبتنی بر TCP مانند H2، Reality یا AnyTLS با Exit ثابت و Strict Exit DNS توصیه می‌شوند.",
        )
    };

    let generated_at = chrono::Utc::now().to_rfc3339();
    let canonical = format!(
        "{generated_at}|{dom_avg:?}|{intl_avg:?}|{dns_poisoned}|{quic_blocked}|{dot_blocked}|{ipv6_available}|{}",
        probes.len()
    );
    let sha256_digest = crate::security::sha256_hex(canonical.as_bytes());

    IspForensicsReport {
        generated_at,
        direct_bypass,
        egress_ip,
        egress_adapter,
        domestic_avg_ms: dom_avg,
        international_avg_ms: intl_avg,
        throttling_ratio,
        dns_poisoned,
        quic_blocked,
        dot_blocked,
        ipv6_available,
        probes,
        attributions: vec![local_card, domestic_card, dpi_card],
        recommended_preset: recommended_preset.into(),
        recommended_summary_en: rec_en.into(),
        recommended_summary_fa: rec_fa.into(),
        sha256_digest,
    }
}

/// Renders a self-contained offline HTML forensic report with embedded SVG chart and SHA-256 footer.
pub fn render_forensics_html_report(
    report: &crate::models::IspForensicsReport,
    lang: &str,
    redact: bool,
) -> String {
    let is_fa = lang.eq_ignore_ascii_case("fa");
    let dir = if is_fa { "rtl" } else { "ltr" };
    let ip_display = if redact {
        "[REDACTED]".to_string()
    } else {
        report
            .egress_ip
            .clone()
            .unwrap_or_else(|| "Unknown".to_string())
    };
    let dom_ms = report.domestic_avg_ms.unwrap_or(0);
    let intl_ms = report.international_avg_ms.unwrap_or(0);
    let max_ms = dom_ms.max(intl_ms).max(50) as f64;
    let dom_w = ((dom_ms as f64 / max_ms) * 320.0).round() as u32;
    let intl_w = ((intl_ms as f64 / max_ms) * 320.0).round() as u32;

    let cards_html: String = report
        .attributions
        .iter()
        .map(|c| {
            let color = match c.severity.as_str() {
                "critical" => "#f43f5e",
                "warn" => "#f59e0b",
                _ => "#10b981",
            };
            let title = if is_fa { &c.title_fa } else { &c.title_en };
            let summary = if is_fa { &c.summary_fa } else { &c.summary_en };
            format!(
                r#"<div class="card" style="border-top:3px solid {color}"><div class="card-t">{title} <span class="pill" style="color:{color}">{sev} · {conf}%</span></div><p>{summary}</p></div>"#,
                color = color,
                title = html_escape_min(title),
                sev = html_escape_min(&c.severity.to_uppercase()),
                conf = c.confidence_pct,
                summary = html_escape_min(summary)
            )
        })
        .collect();

    let rows_html: String = report
        .probes
        .iter()
        .map(|p| {
            let status_clr = if p.ok { "#10b981" } else { "#f43f5e" };
            let status_txt = if p.ok { "OK" } else { "BLOCKED" };
            let rtt_txt = p
                .rtt_ms
                .map(|m| format!("{m} ms"))
                .unwrap_or_else(|| "—".into());
            format!(
                r#"<tr><td>{}</td><td><code>{}</code></td><td>{}</td><td style="color:{status_clr};font-weight:700">{status_txt}</td><td>{rtt_txt}</td><td>{}</td></tr>"#,
                html_escape_min(&p.label),
                html_escape_min(&p.target),
                html_escape_min(&p.protocol.to_uppercase()),
                html_escape_min(&p.detail)
            )
        })
        .collect();

    let title = if is_fa {
        "گزارش تشخیصی فیلترینگ و DPI — Echelon"
    } else {
        "Echelon ISP Censorship Forensics Report"
    };
    let rec = if is_fa {
        &report.recommended_summary_fa
    } else {
        &report.recommended_summary_en
    };

    format!(
        r##"<!doctype html>
<html lang="{lang}" dir="{dir}">
<head>
<meta charset="utf-8">
<title>{title}</title>
<style>
body{{margin:0;padding:28px;background:#070a0f;color:#eef2f8;font:14px/1.6 system-ui,-apple-system,sans-serif}}
.wrap{{max-width:960px;margin:0 auto}}
h1{{margin:0 0 6px;font-size:24px}}
.meta{{color:#9aaac2;font-size:12.5px;margin-bottom:20px}}
.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(250px,1fr));gap:14px;margin:18px 0}}
.card{{background:#0e1520;border:1px solid rgba(255,255,255,.1);border-radius:12px;padding:14px 16px}}
.card-t{{display:flex;justify-content:space-between;align-items:center;font-weight:700;margin-bottom:6px}}
.pill{{font:700 11px monospace}}
table{{width:100%;border-collapse:collapse;margin-top:14px;background:#0e1520;border-radius:12px;overflow:hidden}}
th,td{{padding:9px 12px;border-bottom:1px solid rgba(255,255,255,.08);text-align:start;font-size:12.5px}}
th{{background:#131c2a;color:#9aaac2}}
code{{font-family:monospace;color:#38bdf8}}
.rec{{background:rgba(14,165,233,.12);border:1px solid rgba(56,189,248,.35);border-radius:12px;padding:12px 16px;margin:16px 0}}
.foot{{margin-top:24px;color:#9aaac2;font:11.5px monospace;word-break:break-all}}
</style>
</head>
<body>
<div class="wrap">
  <h1>{title}</h1>
  <div class="meta">Generated: {gen} · Adapter IP: <code>{ip}</code> · Direct NIC Bypass: <code>{bypass}</code></div>
  <div class="card">
    <div class="card-t">Domestic vs. International Average TCP RTT</div>
    <svg width="100%" height="96" viewBox="0 0 540 96" xmlns="http://www.w3.org/2000/svg">
      <text x="8" y="28" fill="#9aaac2" font-size="12">Domestic (IR)</text>
      <rect x="135" y="14" width="{dom_w}" height="20" rx="6" fill="#10b981"/>
      <text x="{dom_tx}" y="29" fill="#eef2f8" font-size="12" font-family="monospace">{dom_ms} ms</text>
      <text x="8" y="68" fill="#9aaac2" font-size="12">International</text>
      <rect x="135" y="54" width="{intl_w}" height="20" rx="6" fill="#38bdf8"/>
      <text x="{intl_tx}" y="69" fill="#eef2f8" font-size="12" font-family="monospace">{intl_ms} ms</text>
    </svg>
  </div>
  <div class="grid">{cards_html}</div>
  <div class="rec"><strong>Recommended Strategy ({preset}):</strong> {rec}</div>
  <table>
    <thead><tr><th>Probe</th><th>Target</th><th>Proto</th><th>Status</th><th>RTT</th><th>Detail</th></tr></thead>
    <tbody>{rows_html}</tbody>
  </table>
  <div class="foot">SHA-256 Digest: {digest}</div>
</div>
</body>
</html>"##,
        lang = html_escape_min(lang),
        dir = dir,
        title = html_escape_min(title),
        gen = html_escape_min(&report.generated_at),
        ip = html_escape_min(&ip_display),
        bypass = report.direct_bypass,
        dom_w = dom_w.max(6),
        dom_tx = 143 + dom_w.max(6),
        dom_ms = dom_ms,
        intl_w = intl_w.max(6),
        intl_tx = 143 + intl_w.max(6),
        intl_ms = intl_ms,
        cards_html = cards_html,
        preset = html_escape_min(&report.recommended_preset),
        rec = html_escape_min(rec),
        rows_html = rows_html,
        digest = html_escape_min(&report.sha256_digest)
    )
}
