use hmac::{Hmac, Mac};
use rand::Rng;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::atomic::{compiler_fence, AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;

type HmacSha256 = Hmac<Sha256>;

/// FIPS 180-4 SHA-256 digest via audited RustCrypto `sha2` crate.
pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

pub fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex_lower(&sha256_bytes(data))
}

/// RFC 2104 / RFC 4231 HMAC-SHA256 via audited RustCrypto `hmac` + `sha2` crates.
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key)
        .expect("HMAC-SHA256 accepts keys of any length");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

pub fn hmac_sha256_hex(key: &[u8], data: &[u8]) -> String {
    hex_lower(&hmac_sha256(key, data))
}

static CT_HMAC_KEY: OnceLock<[u8; 32]> = OnceLock::new();

/// Length-independent constant-time equality via keyed HMAC-SHA256 + `subtle::ConstantTimeEq`.
pub fn ct_eq_hmac(a: &[u8], b: &[u8]) -> bool {
    let key = CT_HMAC_KEY.get_or_init(|| {
        let mut buf = [0u8; 32];
        rand::thread_rng().fill(&mut buf);
        buf
    });
    let da = hmac_sha256(key, a);
    let db = hmac_sha256(key, b);
    bool::from(da.ct_eq(&db))
}

/// Volatile memory zeroizer with compiler fence to prevent dead-store elimination.
pub fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe {
            std::ptr::write_volatile(b, 0);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

/// Redact tokens, passwords, private keys, and proxy URI userinfo before logging/auditing.
pub fn redact_secrets(input: &str) -> String {
    let mut out = input.to_string();

    // 1. Proxy URI userinfo: scheme://<userinfo>@host -> scheme://[REDACTED]@host
    for scheme in [
        "masque://",
        "vless://",
        "hysteria2://",
        "hy2://",
        "hysteria://",
        "tuic://",
        "trojan://",
        "ss://",
        "wireguard://",
        "wg://",
        "socks5://",
        "socks5h://",
        "socks://",
        "http://",
        "https://",
    ] {
        let mut rebuilt = String::with_capacity(out.len());
        let mut rest = out.as_str();
        while let Some(pos) = rest.to_ascii_lowercase().find(scheme) {
            rebuilt.push_str(&rest[..pos + scheme.len()]);
            let after = &rest[pos + scheme.len()..];
            let end_token = after
                .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>'))
                .unwrap_or(after.len());
            let uri_body = &after[..end_token];
            if let Some(at_pos) = uri_body.find('@') {
                rebuilt.push_str("[REDACTED]@");
                rebuilt.push_str(&uri_body[at_pos + 1..]);
            } else {
                rebuilt.push_str(uri_body);
            }
            rest = &after[end_token..];
        }
        rebuilt.push_str(rest);
        out = rebuilt;
    }

    // 2. Bearer <token> (forward-cursor scan so multiple Bearer tokens are all redacted)
    {
        let mut rebuilt = String::with_capacity(out.len());
        let mut rest = out.as_str();
        while let Some(idx) = rest.to_ascii_lowercase().find("bearer ") {
            rebuilt.push_str(&rest[..idx + 7]);
            let after = &rest[idx + 7..];
            let tok_len = after
                .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';'))
                .unwrap_or(after.len());
            if tok_len == 0 {
                rest = after;
            } else {
                rebuilt.push_str("[REDACTED]");
                rest = &after[tok_len..];
            }
        }
        rebuilt.push_str(rest);
        out = rebuilt;
    }

    // 3. Query params: token=, password=, auth=, key=, private_key=, access_token=
    for param in [
        "private_key=",
        "access_token=",
        "password=",
        "token=",
        "auth=",
        "key=",
    ] {
        let mut rebuilt = String::with_capacity(out.len());
        let mut rest = out.as_str();
        while let Some(pos) = rest.to_ascii_lowercase().find(param) {
            // Ensure boundary before param (start, ?, &, whitespace, quote)
            let ok_boundary = pos == 0
                || matches!(
                    rest.as_bytes()[pos - 1],
                    b'?' | b'&' | b' ' | b'\t' | b'\n' | b'"' | b'\''
                );
            rebuilt.push_str(&rest[..pos + param.len()]);
            let after = &rest[pos + param.len()..];
            if ok_boundary {
                let end_val = after
                    .find(|c: char| c.is_whitespace() || matches!(c, '&' | '#' | '"' | '\''))
                    .unwrap_or(after.len());
                rebuilt.push_str("[REDACTED]");
                rest = &after[end_val..];
            } else {
                rest = after;
            }
        }
        rebuilt.push_str(rest);
        out = rebuilt;
    }

    // 4. Sensitive HTTP header values
    for hdr in [
        "x-echelon-token:",
        "x-echelon-focus-token:",
        "x-lantern-pro-token:",
    ] {
        let mut rebuilt = String::with_capacity(out.len());
        let mut rest = out.as_str();
        while let Some(pos) = rest.to_ascii_lowercase().find(hdr) {
            rebuilt.push_str(&rest[..pos + hdr.len()]);
            let after = &rest[pos + hdr.len()..];
            let ws_len = after.bytes().take_while(|b| matches!(b, b' ' | b'\t')).count();
            rebuilt.push_str(&after[..ws_len]);
            let val_start = &after[ws_len..];
            let end_val = val_start
                .find(|c: char| matches!(c, '\r' | '\n' | ',' | ';' | '"' | '\''))
                .unwrap_or(val_start.len());
            if end_val > 0 {
                rebuilt.push_str("[REDACTED]");
                rest = &val_start[end_val..];
            } else {
                rest = val_start;
            }
        }
        rebuilt.push_str(rest);
        out = rebuilt;
    }

    // 5. JSON fields: "private_key":"...", "password":"...", etc.
    for field in [
        "private_key",
        "private-key",
        "secretKey",
        "access_token",
        "sub_token",
        "obfs_password",
        "auth_str",
        "pro_token",
        "controller_secret",
        "focus_token",
        "session_csrf_token",
        "hmac_key",
        "password",
        "token",
    ] {
        let needle = format!("\"{field}\"");
        let mut rebuilt = String::with_capacity(out.len());
        let mut rest = out.as_str();
        while let Some(pos) = rest.find(&needle) {
            rebuilt.push_str(&rest[..pos + needle.len()]);
            let after = &rest[pos + needle.len()..];
            let ws_len = after
                .bytes()
                .take_while(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
                .count();
            if after[ws_len..].starts_with(':') {
                rebuilt.push_str(&after[..ws_len + 1]);
                let after_colon = &after[ws_len + 1..];
                let ws2 = after_colon
                    .bytes()
                    .take_while(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
                    .count();
                rebuilt.push_str(&after_colon[..ws2]);
                let val_start = &after_colon[ws2..];
                if let Some(stripped) = val_start.strip_prefix('"') {
                    let mut esc = false;
                    let mut end_q = None;
                    for (idx, ch) in stripped.char_indices() {
                        if esc {
                            esc = false;
                        } else if ch == '\\' {
                            esc = true;
                        } else if ch == '"' {
                            end_q = Some(idx);
                            break;
                        }
                    }
                    if let Some(q_idx) = end_q {
                        rebuilt.push_str("\"[REDACTED]\"");
                        rest = &stripped[q_idx + 1..];
                        continue;
                    }
                }
                rest = val_start;
            } else {
                rest = after;
            }
        }
        rebuilt.push_str(rest);
        out = rebuilt;
    }

    out
}

pub struct AuthRateLimiter {
    buckets: Mutex<HashMap<IpAddr, VecDeque<Instant>>>,
    max_failures: usize,
    window: Duration,
    max_buckets: usize,
    total_blocks: AtomicU64,
}

impl AuthRateLimiter {
    pub fn new(max_failures: usize, window_secs: u64) -> Self {
        Self {
            buckets: Mutex::new(HashMap::new()),
            max_failures: max_failures.max(1),
            window: Duration::from_secs(window_secs.max(1)),
            max_buckets: 1024,
            total_blocks: AtomicU64::new(0),
        }
    }

    pub fn default_limiter() -> Self {
        Self::new(12, 60)
    }

    pub fn check_blocked(&self, ip: IpAddr) -> Option<u64> {
        let now = Instant::now();
        let mut map = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(q) = map.get_mut(&ip) {
            while let Some(&front) = q.front() {
                if now.duration_since(front) >= self.window {
                    q.pop_front();
                } else {
                    break;
                }
            }
            if q.len() >= self.max_failures {
                let oldest = *q.front().unwrap_or(&now);
                let rem = self.window.saturating_sub(now.duration_since(oldest));
                self.total_blocks.fetch_add(1, Ordering::Relaxed);
                return Some(rem.as_secs().max(1));
            }
            if q.is_empty() {
                map.remove(&ip);
            }
        }
        None
    }

    pub fn record_failure(&self, ip: IpAddr) {
        let now = Instant::now();
        let mut map = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        if !map.contains_key(&ip) && map.len() >= self.max_buckets {
            let win = self.window;
            map.retain(|_, q| {
                while let Some(&front) = q.front() {
                    if now.duration_since(front) >= win {
                        q.pop_front();
                    } else {
                        break;
                    }
                }
                !q.is_empty()
            });
            if map.len() >= self.max_buckets {
                if let Some(k) = map.keys().next().copied() {
                    map.remove(&k);
                }
            }
        }
        let q = map.entry(ip).or_default();
        while let Some(&front) = q.front() {
            if now.duration_since(front) >= self.window {
                q.pop_front();
            } else {
                break;
            }
        }
        q.push_back(now);
    }

    pub fn record_success(&self, ip: IpAddr) {
        let mut map = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        map.remove(&ip);
    }

    pub fn active_buckets(&self) -> usize {
        self.buckets.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    pub fn total_blocks(&self) -> u64 {
        self.total_blocks.load(Ordering::Relaxed)
    }
}

#[derive(Default)]
pub struct RuntimeMetrics {
    pub http_requests: AtomicU64,
    pub sub_served: AtomicU64,
    pub sub_304_hits: AtomicU64,
    pub auth_failures: AtomicU64,
    pub rate_limited: AtomicU64,
    pub configs_generated: AtomicU64,
    pub config_gen_total_us: AtomicU64,
    pub identities_compiled: AtomicU64,
    pub backup_exports: AtomicU64,
    pub backup_imports: AtomicU64,
    pub selftests_run: AtomicU64,
}

impl RuntimeMetrics {
    pub fn snapshot(&self) -> Value {
        let gens = self.configs_generated.load(Ordering::Relaxed);
        let total_us = self.config_gen_total_us.load(Ordering::Relaxed);
        let avg_ms = if gens > 0 {
            (total_us as f64 / gens as f64) / 1000.0
        } else {
            0.0
        };
        json!({
            "http_requests": self.http_requests.load(Ordering::Relaxed),
            "sub_served": self.sub_served.load(Ordering::Relaxed),
            "sub_304_hits": self.sub_304_hits.load(Ordering::Relaxed),
            "auth_failures": self.auth_failures.load(Ordering::Relaxed),
            "rate_limited": self.rate_limited.load(Ordering::Relaxed),
            "configs_generated": gens,
            "avg_config_gen_ms": (avg_ms * 100.0).round() / 100.0,
            "identities_compiled": self.identities_compiled.load(Ordering::Relaxed),
            "backup_exports": self.backup_exports.load(Ordering::Relaxed),
            "backup_imports": self.backup_imports.load(Ordering::Relaxed),
            "selftests_run": self.selftests_run.load(Ordering::Relaxed),
        })
    }
}
