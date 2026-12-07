pub mod data;
pub mod generator;
pub mod templates;

use crate::masque::data::{pem_body, MASQUE_APIS, MASQUE_LIST_URL};
use crate::models::MasqueKey;
use crate::sync_util::lock_unpoison;
use chrono::Utc;
use rand::Rng;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use uuid::Uuid;

pub const DEFAULT_WARP_ENDPOINT_PUB: &str =
    "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEIaU7MToJm9NKp8YfGxR6r+/h4mcG7SxI8tsW8OR1A5tv/zCzVbCRRh2t87/kxnP6lAy0lkr7qYwu+ox+k3dr6w==";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiChipStatus {
    pub index: usize,
    pub host: String,
    pub state: String, // ready | next | used | fail | cooldown
    pub cooldown_left_secs: u64,
}

pub struct MasqueClient {
    http: reqwest::Client,
    cooldowns: Mutex<HashMap<usize, Instant>>,
}

impl MasqueClient {
    pub fn new() -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .user_agent(concat!("MasqueLanternStudio/", env!("CARGO_PKG_VERSION")))
            .build()
            .expect("reqwest client");
        Self {
            http,
            cooldowns: Mutex::new(HashMap::new()),
        }
    }

    pub fn chip_statuses(&self, next_idx: usize, last_states: Option<&HashMap<usize, String>>) -> Vec<ApiChipStatus> {
        let now = Instant::now();
        let cd = lock_unpoison(&self.cooldowns);
        MASQUE_APIS
            .iter()
            .enumerate()
            .map(|(i, url)| {
                let left = cd
                    .get(&i)
                    .and_then(|until| if *until > now { Some((*until - now).as_secs()) } else { None })
                    .unwrap_or(0);
                let state = if left > 0 {
                    "cooldown".to_string()
                } else if let Some(s) = last_states.and_then(|m| m.get(&i)) {
                    s.clone()
                } else if i == (next_idx % MASQUE_APIS.len()) {
                    "next".to_string()
                } else {
                    "ready".to_string()
                };
                ApiChipStatus {
                    index: i,
                    host: url
                        .trim_start_matches("https://")
                        .trim_end_matches('/')
                        .to_string(),
                    state,
                    cooldown_left_secs: left,
                }
            })
            .collect()
    }

    pub async fn register_key(&self, start_idx: usize) -> Result<(MasqueKey, usize, Vec<ApiChipStatus>), String> {
        let mut errors = Vec::new();
        let mut states = HashMap::new();
        let mut sent = 0usize;

        for step in 0..MASQUE_APIS.len() {
            let i = (start_idx + step) % MASQUE_APIS.len();
            let left = {
                let cd = lock_unpoison(&self.cooldowns);
                cd.get(&i)
                    .and_then(|until| if *until > Instant::now() { Some((*until - Instant::now()).as_secs()) } else { None })
            };
            if let Some(secs) = left {
                states.insert(i, "cooldown".into());
                errors.push(format!("API {}: cooling down ({secs}s left)", i + 1));
                continue;
            }
            if sent > 0 {
                tokio::time::sleep(Duration::from_millis(1200)).await;
            }
            sent += 1;

            match self.http.get(MASQUE_APIS[i]).send().await {
                Ok(resp) => {
                    let status = resp.status();
                    let text = resp.text().await.unwrap_or_default();
                    if !status.is_success() && (status.as_u16() == 429 || text.contains("1015")) {
                        lock_unpoison(&self.cooldowns)
                            .insert(i, Instant::now() + Duration::from_secs(300));
                        states.insert(i, "fail".into());
                        errors.push(format!("API {}: rate limited (1015)", i + 1));
                        continue;
                    }
                    if !status.is_success() {
                        states.insert(i, "fail".into());
                        errors.push(format!("API {}: HTTP {}", i + 1, status.as_u16()));
                        continue;
                    }
                    match serde_json::from_str::<Value>(&text) {
                        Ok(val) => match parse_key_json(&val, &format!("API {}", i + 1)) {
                            Ok(key) => {
                                states.insert(i, "used".into());
                                let next = (i + 1) % MASQUE_APIS.len();
                                let chips = self.chip_statuses(next, Some(&states));
                                return Ok((key, next, chips));
                            }
                            Err(e) => {
                                states.insert(i, "fail".into());
                                errors.push(format!("API {}: {e}", i + 1));
                            }
                        },
                        Err(_) => {
                            states.insert(i, "fail".into());
                            errors.push(format!("API {}: non-JSON response", i + 1));
                        }
                    }
                }
                Err(e) => {
                    states.insert(i, "fail".into());
                    errors.push(format!("API {}: {e}", i + 1));
                }
            }
        }

        Err(if sent == 0 {
            format!("All APIs are cooling down. {}", errors.join(" | "))
        } else {
            format!("All APIs failed. {}", errors.join(" | "))
        })
    }

    pub async fn import_from_list(&self, fallback_pub: Option<&str>) -> Result<MasqueKey, String> {
        let resp = self
            .http
            .get(MASQUE_LIST_URL)
            .send()
            .await
            .map_err(|e| format!("Network error fetching key list: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("List API returned HTTP {}", resp.status().as_u16()));
        }
        let val: Value = resp
            .json()
            .await
            .map_err(|e| format!("List API invalid JSON: {e}"))?;
        let arr = val
            .as_array()
            .or_else(|| val.get("keys").and_then(|k| k.as_array()))
            .ok_or_else(|| "List API did not contain an array".to_string())?;

        let valid_items: Vec<&Value> = arr
            .iter()
            .filter(|x| {
                (x.get("private_key_raw").is_some() || x.get("private_key").is_some())
                    && x.get("address").is_some()
            })
            .collect();
        if valid_items.is_empty() {
            return Err("Public key list is empty".into());
        }

        let pick = valid_items[rand::thread_rng().gen_range(0..valid_items.len())];
        let priv_raw = pick
            .get("private_key_raw")
            .or_else(|| pick.get("private_key"))
            .and_then(|v| v.as_str())
            .ok_or("Missing private key")?;
        let addrs: Vec<String> = pick
            .get("address")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .split(',')
            .map(|s| s.split('/').next().unwrap_or("").trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        let ipv4 = addrs
            .iter()
            .find(|a| !a.contains(':'))
            .cloned()
            .ok_or("Chosen entry has no IPv4 address")?;
        let ipv6 = addrs.iter().find(|a| a.contains(':')).cloned().unwrap_or_default();
        let pub_raw = pick
            .get("endpoint_pub_key")
            .or_else(|| pick.get("endpoint_public_key"))
            .and_then(|v| v.as_str())
            .map(pem_body)
            .filter(|s| !s.is_empty())
            .or_else(|| fallback_pub.map(pem_body).filter(|s| !s.is_empty()))
            .unwrap_or_else(|| DEFAULT_WARP_ENDPOINT_PUB.to_string());

        let id = pick
            .get("id")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .unwrap_or_else(|| Uuid::new_v4().to_string());

        Ok(MasqueKey {
            id: id.clone(),
            label: format!("List Key {}", &id[..id.len().min(8)]),
            private_key: pem_body(priv_raw),
            endpoint_pub_key: pub_raw,
            ipv4,
            ipv6,
            license: pick.get("license").and_then(|v| v.as_str()).map(|s| s.to_string()),
            access_token: None,
            created_at: Utc::now().to_rfc3339(),
            source: "public_list".into(),
        })
    }
}

pub fn parse_key_json(val: &Value, source: &str) -> Result<MasqueKey, String> {
    let cfg = if val.get("content").and_then(|c| c.get("private_key")).is_some() {
        val.get("content").unwrap()
    } else {
        val
    };
    if cfg.get("success").and_then(|v| v.as_bool()) == Some(false) {
        let msg = cfg.get("message").and_then(|v| v.as_str()).unwrap_or("API failure");
        return Err(msg.to_string());
    }
    let priv_k = cfg
        .get("private_key")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or("Missing private_key")?;
    let pub_k = cfg
        .get("endpoint_pub_key")
        .or_else(|| cfg.get("endpoint_public_key"))
        .and_then(|v| v.as_str())
        .map(pem_body)
        .filter(|s| !s.is_empty())
        .ok_or("Missing endpoint_pub_key")?;
    let ipv4 = cfg
        .get("ipv4")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or("Missing ipv4")?;
    let ipv6 = cfg
        .get("ipv6")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    let id = cfg
        .get("id")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .unwrap_or_else(|| Uuid::new_v4().to_string());

    Ok(MasqueKey {
        id: id.clone(),
        label: format!("{source} · {}", &id[..id.len().min(8)]),
        private_key: priv_k,
        endpoint_pub_key: pub_k,
        ipv4,
        ipv6,
        license: cfg.get("license").and_then(|v| v.as_str()).map(|s| s.to_string()),
        access_token: cfg.get("access_token").and_then(|v| v.as_str()).map(|s| s.to_string()),
        created_at: Utc::now().to_rfc3339(),
        source: source.to_string(),
    })
}

pub fn export_usque_json(key: &MasqueKey) -> Value {
    let pub_pem = format!(
        "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
        pem_body(&key.endpoint_pub_key)
    );
    serde_json::json!({
        "id": key.id,
        "label": key.label,
        "private_key": key.private_key,
        "endpoint_pub_key": pub_pem,
        "ipv4": key.ipv4,
        "ipv6": key.ipv6,
        "license": key.license,
        "access_token": key.access_token,
    })
}
