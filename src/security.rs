use rand::Rng;
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::atomic::{compiler_fence, AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

const SHA256_IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

/// Pure-Rust FIPS 180-4 / RFC 6234 SHA-256 digest.
pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut state = SHA256_IV;
    let bit_len = (data.len() as u64).wrapping_mul(8);

    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for block in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            let j = i * 4;
            w[i] = u32::from_be_bytes([block[j], block[j + 1], block[j + 2], block[j + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }

    let mut out = [0u8; 32];
    for (i, word) in state.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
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

/// Pure-Rust RFC 2104 HMAC-SHA256.
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let digest = sha256_bytes(key);
        k_block[..32].copy_from_slice(&digest);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let mut inner = Vec::with_capacity(64 + data.len());
    for &b in &k_block {
        inner.push(b ^ 0x36);
    }
    inner.extend_from_slice(data);
    let inner_hash = sha256_bytes(&inner);

    let mut outer = Vec::with_capacity(64 + 32);
    for &b in &k_block {
        outer.push(b ^ 0x5c);
    }
    outer.extend_from_slice(&inner_hash);
    let out = sha256_bytes(&outer);

    zeroize_bytes(&mut k_block);
    zeroize_bytes(&mut inner);
    zeroize_bytes(&mut outer);
    out
}

pub fn hmac_sha256_hex(key: &[u8], data: &[u8]) -> String {
    hex_lower(&hmac_sha256(key, data))
}

static CT_HMAC_KEY: OnceLock<[u8; 32]> = OnceLock::new();

/// Length-independent constant-time equality via keyed HMAC-SHA256 comparison.
pub fn ct_eq_hmac(a: &[u8], b: &[u8]) -> bool {
    let key = CT_HMAC_KEY.get_or_init(|| {
        let mut buf = [0u8; 32];
        rand::thread_rng().fill(&mut buf);
        buf
    });
    let da = hmac_sha256(key, a);
    let db = hmac_sha256(key, b);
    let mut diff: u8 = 0;
    for (&x, &y) in da.iter().zip(db.iter()) {
        diff |= std::hint::black_box(x ^ y);
    }
    std::hint::black_box(diff) == 0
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
