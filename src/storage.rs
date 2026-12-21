use crate::models::{
    AppSettings, AuditChainStatus, AuditEvent, ConfigSnapshot, CustomNode, MasqueKey,
    MixedSettings, StorageHealth, UserIdentity, WorkspaceProfile,
};
use crate::security::{ct_eq_hmac, hex_lower, hmac_sha256_hex, redact_secrets, sha256_hex};
use crate::sync_util::lock_unpoison;
use crate::win_native::{
    acquire_cross_process_lock, atomic_replace_file, dpapi_decrypt_string, dpapi_encrypt_string,
    is_dpapi_available, is_dpapi_ciphertext, restrict_and_verify_path_to_current_user,
};
use chrono::Utc;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use uuid::Uuid;

pub struct AppStorage {
    dir: PathBuf,
    io_lock: Mutex<()>,
    process_lock_name: String,
    health: Mutex<StorageHealth>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AuditKeyRing {
    active_key_id: String,
    keys: std::collections::HashMap<String, String>,
}

enum KeyRingLoadState {
    Absent,
    Valid(AuditKeyRing),
    CorruptedOrUnreadable(String),
}

fn is_sensitive_storage_file(file: &str) -> bool {
    matches!(
        file,
        "audit_hmac.key"
            | "key_vault.json"
            | "identities.json"
            | "settings.json"
            | "subscriptions.json"
            | "lantern_account.json"
            | "audit_log.json"
    )
}

fn compute_audit_hash(
    prev_hash: &str,
    id: &str,
    timestamp: &str,
    level: &str,
    event_type: &str,
    summary: &str,
    duration_ms: Option<u64>,
    details: Option<&str>,
) -> String {
    let dur = duration_ms.map(|d| d.to_string()).unwrap_or_default();
    let det = details.unwrap_or("");
    let payload = format!(
        "{prev_hash}|{id}|{timestamp}|{level}|{event_type}|{summary}|{dur}|{det}"
    );
    sha256_hex(payload.as_bytes())
}

fn compute_audit_hmac(key_hex: &str, key_id: &str, entry_hash: &str, prev_hash: &str) -> String {
    let msg = format!("{key_id}|{prev_hash}|{entry_hash}");
    hmac_sha256_hex(key_hex.as_bytes(), msg.as_bytes())
}

impl AppStorage {
    pub fn new() -> Self {
        let roaming = dirs::config_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join("MasqueLanternStudio");
        if let Ok(exe) = std::env::current_exe() {
            if let Some(exe_dir) = exe.parent() {
                let exe_str = exe_dir.to_string_lossy().to_ascii_lowercase();
                if !exe_str.contains("\\target\\") && !exe_str.contains("/target/") {
                    let portable = exe_dir.join("data");
                    if fs::create_dir_all(&portable).is_ok() {
                        let probe = portable.join(".write_probe");
                        if fs::write(&probe, b"ok").is_ok() {
                            let _ = fs::remove_file(&probe);
                            // One-time non-destructive migration from AppData\Roaming if portable has no vault yet
                            if !portable.join("key_vault.json").exists() && roaming.exists() {
                                if let Ok(entries) = fs::read_dir(&roaming) {
                                    for entry in entries.flatten() {
                                        let name = entry.file_name();
                                        let name_s = name.to_string_lossy();
                                        if name_s.ends_with(".json") {
                                            let dst = portable.join(&name);
                                            if !dst.exists() {
                                                let _ = fs::copy(entry.path(), dst);
                                            }
                                        }
                                    }
                                }
                            }
                            return Self::with_dir(portable);
                        }
                    }
                }
            }
        }
        Self::with_dir(roaming)
    }

    pub fn with_dir(dir: PathBuf) -> Self {
        let _ = fs::create_dir_all(&dir);
        let dir_hash = sha256_hex(dir.to_string_lossy().as_bytes());
        let process_lock_name = format!("Local\\MLS_Storage_{}", &dir_hash[..16]);

        let mut orphan_cleaned = 0u64;
        if let Ok(entries) = fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let name = entry.file_name();
                let s = name.to_string_lossy();
                if s.ends_with(".tmp") && fs::remove_file(entry.path()).is_ok() {
                    orphan_cleaned += 1;
                }
            }
        }

        Self {
            dir,
            io_lock: Mutex::new(()),
            process_lock_name,
            health: Mutex::new(StorageHealth {
                dpapi_available: is_dpapi_available(),
                dpapi_decrypt_failures: Vec::new(),
                backup_recoveries: 0,
                quarantined_files: Vec::new(),
                orphan_tmps_cleaned: orphan_cleaned,
                audit_write_failures: 0,
            }),
        }
    }

    pub fn data_dir(&self) -> &Path {
        &self.dir
    }

    pub fn health_snapshot(&self) -> StorageHealth {
        lock_unpoison(&self.health).clone()
    }

    fn record_dpapi_failure(&self, msg: String) {
        let mut h = lock_unpoison(&self.health);
        if !h.dpapi_decrypt_failures.iter().any(|x| x == &msg) {
            h.dpapi_decrypt_failures.push(msg);
        }
    }

    fn read_json_unlocked<T: DeserializeOwned + Default>(&self, file: &str) -> T {
        let path = self.dir.join(file);
        let bak_path = self.dir.join(format!("{file}.bak"));

        if let Ok(s) = fs::read_to_string(&path) {
            if let Ok(parsed) = serde_json::from_str::<T>(&s) {
                return parsed;
            }
            // Corrupt primary file: quarantine and attempt .bak recovery
            let ts = Utc::now().format("%Y%m%d%H%M%S%3f");
            let uid = Uuid::new_v4().to_string();
            let corrupt_name = format!("{file}.corrupt.{ts}.{}", &uid[..8]);
            let corrupt = self.dir.join(&corrupt_name);
            if fs::rename(&path, &corrupt).is_ok() {
                lock_unpoison(&self.health)
                    .quarantined_files
                    .push(corrupt_name);
            }
        }

        if let Ok(bak_s) = fs::read_to_string(&bak_path) {
            if let Ok(parsed) = serde_json::from_str::<T>(&bak_s) {
                let bak_restore_tmp = self.dir.join(format!("{file}.restore.{}.tmp", Uuid::new_v4()));
                if let Ok(mut f) = fs::File::create(&bak_restore_tmp) {
                    if f.write_all(bak_s.as_bytes()).is_ok() && f.sync_all().is_ok() {
                        drop(f);
                        if atomic_replace_file(&bak_restore_tmp, &path).is_ok() {
                            lock_unpoison(&self.health).backup_recoveries += 1;
                        } else {
                            let _ = fs::remove_file(&bak_restore_tmp);
                        }
                    } else {
                        let _ = fs::remove_file(&bak_restore_tmp);
                    }
                }
                return parsed;
            }
        }

        T::default()
    }

    fn read_json<T: DeserializeOwned + Default>(&self, file: &str) -> T {
        let _guard = lock_unpoison(&self.io_lock);
        let _xproc = acquire_cross_process_lock(&self.process_lock_name);
        self.read_json_unlocked(file)
    }

    fn write_json_atomic_unlocked<T: Serialize>(&self, file: &str, data: &T) -> Result<(), String> {
        let sensitive = is_sensitive_storage_file(file);
        fs::create_dir_all(&self.dir).map_err(|e| format!("Failed creating data dir: {e}"))?;
        if sensitive {
            restrict_and_verify_path_to_current_user(&self.dir)?;
        }
        let target = self.dir.join(file);
        let bak = self.dir.join(format!("{file}.bak"));
        let tmp = self.dir.join(format!("{file}.{}.tmp", Uuid::new_v4()));
        let json = serde_json::to_string_pretty(data).map_err(|e| e.to_string())?;

        {
            let mut f = fs::File::create(&tmp).map_err(|e| e.to_string())?;
            f.write_all(json.as_bytes()).map_err(|e| e.to_string())?;
            f.sync_all().map_err(|e| e.to_string())?;
        }
        if sensitive {
            if let Err(e) = restrict_and_verify_path_to_current_user(&tmp) {
                let _ = fs::remove_file(&tmp);
                return Err(format!("Failed enforcing ACL on temp file for '{file}': {e}"));
            }
        }

        if target.exists() {
            if let Ok(existing) = fs::read_to_string(&target) {
                if !existing.trim().is_empty()
                    && serde_json::from_str::<serde_json::Value>(&existing).is_ok()
                {
                    let bak_tmp = self.dir.join(format!("{file}.bak.{}.tmp", Uuid::new_v4()));
                    if let Ok(mut bf) = fs::File::create(&bak_tmp) {
                        if bf.write_all(existing.as_bytes()).is_ok() && bf.sync_all().is_ok() {
                            drop(bf);
                            if sensitive {
                                if restrict_and_verify_path_to_current_user(&bak_tmp).is_err() {
                                    let _ = fs::remove_file(&bak_tmp);
                                } else if atomic_replace_file(&bak_tmp, &bak).is_err() {
                                    let _ = fs::remove_file(&bak_tmp);
                                } else {
                                    let _ = restrict_and_verify_path_to_current_user(&bak);
                                }
                            } else if atomic_replace_file(&bak_tmp, &bak).is_err() {
                                let _ = fs::remove_file(&bak_tmp);
                            }
                        } else {
                            let _ = fs::remove_file(&bak_tmp);
                        }
                    }
                }
            }
        }

        if let Err(e) = atomic_replace_file(&tmp, &target) {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
        if sensitive {
            restrict_and_verify_path_to_current_user(&target)?;
        }
        Ok(())
    }

    fn write_json_atomic<T: Serialize>(&self, file: &str, data: &T) -> Result<(), String> {
        let _guard = lock_unpoison(&self.io_lock);
        let _xproc = acquire_cross_process_lock(&self.process_lock_name);
        self.write_json_atomic_unlocked(file, data)
    }

    pub fn load_settings(&self) -> AppSettings {
        let mut s: AppSettings = self.read_json("settings.json");
        if s.port == 0 {
            s.port = 8787;
        }
        if let Some(ref tok) = s.sub_token {
            if is_dpapi_ciphertext(tok) {
                match dpapi_decrypt_string(tok) {
                    Ok(plain) => {
                        s.sub_token = if plain.trim().is_empty() {
                            None
                        } else {
                            Some(plain)
                        };
                    }
                    Err(e) => {
                        self.record_dpapi_failure(format!("settings.sub_token: {e}"));
                    }
                }
            } else if tok.trim().is_empty() {
                s.sub_token = None;
            }
        }
        s
    }

    pub fn save_settings(&self, s: &AppSettings) -> Result<(), String> {
        let mut protected = s.clone();
        if let Some(ref tok) = protected.sub_token {
            if tok.trim().is_empty() {
                protected.sub_token = None;
            } else {
                match dpapi_encrypt_string(tok) {
                    Ok(enc) => protected.sub_token = Some(enc),
                    Err(e) if is_dpapi_available() => {
                        return Err(format!("Failed to DPAPI-protect sub_token: {e}"));
                    }
                    Err(_) => {}
                }
            }
        }
        self.write_json_atomic("settings.json", &protected)
    }

    pub fn load_mixed_settings(&self) -> MixedSettings {
        let mut ms: MixedSettings = self.read_json("mixed_settings.json");
        if ms.masque.sni.trim().eq_ignore_ascii_case("tgju.org") || ms.masque.sni.trim().is_empty() {
            ms.masque.sni = "consumer-masque.cloudflareclient.com".into();
            let _ = self.save_mixed_settings(&ms);
        }
        ms
    }

    pub fn save_mixed_settings(&self, s: &MixedSettings) -> Result<(), String> {
        self.write_json_atomic("mixed_settings.json", s)
    }

    pub fn load_profiles(&self) -> Vec<WorkspaceProfile> {
        self.read_json("profiles.json")
    }

    pub fn save_profiles(&self, profiles: &[WorkspaceProfile]) -> Result<(), String> {
        self.write_json_atomic("profiles.json", &profiles)
    }

    pub fn load_snapshots(&self) -> Vec<ConfigSnapshot> {
        self.read_json("config_snapshots.json")
    }

    pub fn save_snapshots(&self, snaps: &[ConfigSnapshot]) -> Result<(), String> {
        self.write_json_atomic("config_snapshots.json", &snaps)
    }

    pub fn load_identities(&self) -> Vec<UserIdentity> {
        let mut list: Vec<UserIdentity> = self.read_json("identities.json");
        let mut migrated = false;
        for u in &mut list {
            if is_dpapi_ciphertext(&u.token) {
                match dpapi_decrypt_string(&u.token) {
                    Ok(plain) => u.token = plain,
                    Err(e) => {
                        self.record_dpapi_failure(format!("identity '{}' token: {e}", u.slug));
                    }
                }
            }
            if u.mixed_settings.masque.sni.trim().eq_ignore_ascii_case("tgju.org")
                || u.mixed_settings.masque.sni.trim().is_empty()
            {
                u.mixed_settings.masque.sni = "consumer-masque.cloudflareclient.com".into();
                u.compiled_fingerprint.clear();
                migrated = true;
            }
        }
        if migrated {
            let _ = self.save_identities(&list);
        }
        list
    }

    pub fn save_identities(&self, list: &[UserIdentity]) -> Result<(), String> {
        let mut protected = Vec::with_capacity(list.len());
        for u in list {
            let mut c = u.clone();
            match dpapi_encrypt_string(&c.token) {
                Ok(enc) => c.token = enc,
                Err(e) if is_dpapi_available() => {
                    return Err(format!("Failed to DPAPI-protect identity '{}': {e}", c.slug));
                }
                Err(_) => {}
            }
            protected.push(c);
        }
        self.write_json_atomic("identities.json", &protected)
    }

    pub fn load_vault(&self) -> Vec<MasqueKey> {
        let mut keys: Vec<MasqueKey> = self.read_json("key_vault.json");
        for k in &mut keys {
            if is_dpapi_ciphertext(&k.private_key) {
                match dpapi_decrypt_string(&k.private_key) {
                    Ok(plain) => k.private_key = plain,
                    Err(e) => {
                        self.record_dpapi_failure(format!("vault key '{}' private_key: {e}", k.id));
                    }
                }
            }
            if let Some(ref tok) = k.access_token {
                if is_dpapi_ciphertext(tok) {
                    match dpapi_decrypt_string(tok) {
                        Ok(plain) => k.access_token = Some(plain),
                        Err(e) => {
                            self.record_dpapi_failure(format!(
                                "vault key '{}' access_token: {e}",
                                k.id
                            ));
                        }
                    }
                }
            }
        }
        keys
    }

    pub fn save_vault(&self, keys: &[MasqueKey]) -> Result<(), String> {
        let mut protected = Vec::with_capacity(keys.len());
        for k in keys {
            let mut c = k.clone();
            match dpapi_encrypt_string(&c.private_key) {
                Ok(enc) => c.private_key = enc,
                Err(e) if is_dpapi_available() => {
                    return Err(format!("Failed to DPAPI-protect key '{}': {e}", c.id));
                }
                Err(_) => {}
            }
            if let Some(ref tok) = c.access_token {
                match dpapi_encrypt_string(tok) {
                    Ok(enc) => c.access_token = Some(enc),
                    Err(e) if is_dpapi_available() => {
                        return Err(format!(
                            "Failed to DPAPI-protect key '{}' access_token: {e}",
                            c.id
                        ));
                    }
                    Err(_) => {}
                }
            }
            protected.push(c);
        }
        self.write_json_atomic("key_vault.json", &protected)
    }

    pub fn load_custom_nodes(&self) -> Vec<CustomNode> {
        self.read_json("custom_nodes.json")
    }

    pub fn save_custom_nodes(&self, nodes: &[CustomNode]) -> Result<(), String> {
        self.write_json_atomic("custom_nodes.json", &nodes)
    }

    pub fn load_lantern_cache(&self) -> Option<crate::models::LanternPayload> {
        let p: crate::models::LanternPayload = self.read_json("lantern_cache.json");
        if p.entries.is_empty() {
            None
        } else {
            Some(p)
        }
    }

    pub fn save_lantern_cache(&self, payload: &crate::models::LanternPayload) -> Result<(), String> {
        if payload.entries.is_empty() {
            return Ok(());
        }
        self.write_json_atomic("lantern_cache.json", payload)
    }

    pub fn load_lantern_account(&self) -> Option<crate::models::LanternRadianceAccount> {
        let path = self.dir.join("lantern_account.json");
        if !path.exists() {
            return None;
        }
        let mut acc: crate::models::LanternRadianceAccount = self.read_json("lantern_account.json");
        if acc.device_id.trim().is_empty() || acc.user_id.trim().is_empty() {
            return None;
        }
        if is_dpapi_ciphertext(&acc.pro_token) {
            match dpapi_decrypt_string(&acc.pro_token) {
                Ok(plain) => acc.pro_token = plain,
                Err(e) => {
                    self.record_dpapi_failure(format!("lantern_account pro_token: {e}"));
                    return None;
                }
            }
        }
        if acc.pro_token.trim().is_empty() {
            return None;
        }
        Some(acc)
    }

    pub fn save_lantern_account(
        &self,
        acc: &crate::models::LanternRadianceAccount,
    ) -> Result<(), String> {
        let mut protected = acc.clone();
        match dpapi_encrypt_string(&protected.pro_token) {
            Ok(enc) => protected.pro_token = enc,
            Err(e) if is_dpapi_available() => {
                return Err(format!("Failed to DPAPI-protect lantern_account token: {e}"));
            }
            Err(_) => {}
        }
        self.write_json_atomic("lantern_account.json", &protected)
    }

    pub fn clear_lantern_account(&self) -> Result<(), String> {
        let _guard = lock_unpoison(&self.io_lock);
        let _xproc = acquire_cross_process_lock(&self.process_lock_name);
        let p = self.dir.join("lantern_account.json");
        if p.exists() {
            fs::remove_file(&p).map_err(|e| e.to_string())?;
        }
        let bak = self.dir.join("lantern_account.json.bak");
        if bak.exists() {
            let _ = fs::remove_file(&bak);
        }
        Ok(())
    }

    pub fn load_regional_nodes(&self) -> Vec<crate::models::RegionalNode> {
        self.read_json("regional_nodes.json")
    }

    pub fn save_regional_nodes(&self, nodes: &[crate::models::RegionalNode]) -> Result<(), String> {
        self.write_json_atomic("regional_nodes.json", &nodes)
    }

    pub fn load_subscriptions(&self) -> Vec<crate::models::ChainedSubscription> {
        self.read_json("subscriptions.json")
    }

    pub fn save_subscriptions(&self, subs: &[crate::models::ChainedSubscription]) -> Result<(), String> {
        self.write_json_atomic("subscriptions.json", &subs)
    }

    pub fn load_audit_log(&self) -> Vec<AuditEvent> {
        self.read_json("audit_log.json")
    }

    pub fn clear_audit(&self) -> Result<(), String> {
        let empty: Vec<AuditEvent> = Vec::new();
        self.write_json_atomic("audit_log.json", &empty)
    }

    pub fn save_runtime_port(&self, port: u16) {
        let _guard = lock_unpoison(&self.io_lock);
        let _xproc = acquire_cross_process_lock(&self.process_lock_name);
        let _ = fs::create_dir_all(&self.dir);
        let _ = fs::write(self.dir.join("runtime.port"), port.to_string());
    }

    pub fn load_runtime_port(&self) -> Option<u16> {
        fs::read_to_string(self.dir.join("runtime.port"))
            .ok()
            .and_then(|s| s.trim().parse::<u16>().ok())
    }

    pub fn remove_runtime_port(&self) {
        let _guard = lock_unpoison(&self.io_lock);
        let _xproc = acquire_cross_process_lock(&self.process_lock_name);
        let _ = fs::remove_file(self.dir.join("runtime.port"));
    }

    pub fn save_runtime_token(&self, token: &str) -> Result<(), String> {
        let _guard = lock_unpoison(&self.io_lock);
        let _xproc = acquire_cross_process_lock(&self.process_lock_name);
        fs::create_dir_all(&self.dir).map_err(|e| format!("Failed creating data dir: {e}"))?;
        restrict_and_verify_path_to_current_user(&self.dir)?;
        let target = self.dir.join("runtime.token");
        let tmp = self.dir.join(format!("runtime.token.{}.tmp", Uuid::new_v4()));
        {
            let mut f = fs::File::create(&tmp).map_err(|e| e.to_string())?;
            f.write_all(token.trim().as_bytes()).map_err(|e| e.to_string())?;
            f.sync_all().map_err(|e| e.to_string())?;
        }
        if let Err(e) = restrict_and_verify_path_to_current_user(&tmp) {
            let _ = fs::remove_file(&tmp);
            return Err(format!("Failed enforcing ACL on runtime.token temp file: {e}"));
        }
        if let Err(e) = atomic_replace_file(&tmp, &target) {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
        restrict_and_verify_path_to_current_user(&target)?;
        Ok(())
    }

    pub fn load_runtime_token(&self) -> Option<String> {
        fs::read_to_string(self.dir.join("runtime.token"))
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    }

    pub fn remove_runtime_token(&self) {
        let _guard = lock_unpoison(&self.io_lock);
        let _xproc = acquire_cross_process_lock(&self.process_lock_name);
        let _ = fs::remove_file(self.dir.join("runtime.token"));
    }

    fn inspect_audit_keyring_unlocked(&self) -> KeyRingLoadState {
        let key_path = self.dir.join("audit_hmac.key");
        let raw = match fs::read_to_string(&key_path) {
            Ok(s) => s,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // Distinguish truly absent from an existing directory/symlink edge case
                if key_path.exists() {
                    return KeyRingLoadState::CorruptedOrUnreadable(
                        "audit_hmac.key exists but is not a readable regular file".into(),
                    );
                }
                return KeyRingLoadState::Absent;
            }
            Err(e) => {
                return KeyRingLoadState::CorruptedOrUnreadable(format!(
                    "Failed reading audit_hmac.key: {e}"
                ));
            }
        };
        let decoded = if is_dpapi_ciphertext(raw.trim()) {
            match dpapi_decrypt_string(raw.trim()) {
                Ok(p) => p,
                Err(e) => {
                    return KeyRingLoadState::CorruptedOrUnreadable(format!(
                        "DPAPI decrypt failed for audit_hmac.key: {e}"
                    ));
                }
            }
        } else {
            raw
        };
        let ring = match serde_json::from_str::<AuditKeyRing>(&decoded) {
            Ok(r) => r,
            Err(e) => {
                return KeyRingLoadState::CorruptedOrUnreadable(format!(
                    "Invalid JSON in audit_hmac.key: {e}"
                ));
            }
        };
        if ring.active_key_id.is_empty() || !ring.keys.contains_key(&ring.active_key_id) {
            return KeyRingLoadState::CorruptedOrUnreadable(
                "audit_hmac.key missing active_key_id entry".into(),
            );
        }
        KeyRingLoadState::Valid(ring)
    }

    fn load_or_create_audit_keyring_unlocked(
        &self,
        existing_logs: &[AuditEvent],
    ) -> Result<AuditKeyRing, String> {
        match self.inspect_audit_keyring_unlocked() {
            KeyRingLoadState::Valid(ring) => Ok(ring),
            KeyRingLoadState::CorruptedOrUnreadable(reason) => Err(format!(
                "Refusing to replace invalid audit_hmac.key: {reason}"
            )),
            KeyRingLoadState::Absent => {
                let has_hmac_history = existing_logs
                    .iter()
                    .any(|e| !e.hmac.is_empty() || !e.key_id.is_empty());
                if has_hmac_history {
                    return Err(
                        "Refusing to auto-create audit_hmac.key while HMAC-authenticated audit history exists"
                            .into(),
                    );
                }
                let mut raw_key = [0u8; 32];
                rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut raw_key);
                let key_id = format!("k-{}", &Uuid::new_v4().simple().to_string()[..8]);
                let mut keys = std::collections::HashMap::new();
                keys.insert(key_id.clone(), hex_lower(&raw_key));
                let ring = AuditKeyRing {
                    active_key_id: key_id,
                    keys,
                };
                self.save_audit_keyring_unlocked(&ring)?;
                Ok(ring)
            }
        }
    }

    fn save_audit_keyring_unlocked(&self, ring: &AuditKeyRing) -> Result<(), String> {
        fs::create_dir_all(&self.dir).map_err(|e| format!("Failed creating data dir: {e}"))?;
        restrict_and_verify_path_to_current_user(&self.dir)?;
        let plain = serde_json::to_string_pretty(ring).map_err(|e| e.to_string())?;
        let to_store = if is_dpapi_available() {
            dpapi_encrypt_string(&plain)?
        } else {
            plain
        };
        let target = self.dir.join("audit_hmac.key");
        let tmp = self.dir.join(format!("audit_hmac.key.{}.tmp", Uuid::new_v4()));
        {
            let mut f = fs::File::create(&tmp).map_err(|e| e.to_string())?;
            f.write_all(to_store.as_bytes()).map_err(|e| e.to_string())?;
            f.sync_all().map_err(|e| e.to_string())?;
        }
        if let Err(e) = restrict_and_verify_path_to_current_user(&tmp) {
            let _ = fs::remove_file(&tmp);
            return Err(format!("Failed enforcing ACL on audit_hmac.key temp file: {e}"));
        }
        if let Err(e) = atomic_replace_file(&tmp, &target) {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
        restrict_and_verify_path_to_current_user(&target)?;
        Ok(())
    }

    pub fn rotate_audit_key(&self) -> Result<String, String> {
        let _guard = lock_unpoison(&self.io_lock);
        let _xproc = acquire_cross_process_lock(&self.process_lock_name);
        let existing_logs: Vec<AuditEvent> = self.read_json_unlocked("audit_log.json");
        let mut ring = self.load_or_create_audit_keyring_unlocked(&existing_logs)?;
        let mut raw_key = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut raw_key);
        let new_id = format!("k-{}", &Uuid::new_v4().simple().to_string()[..8]);
        ring.keys.insert(new_id.clone(), hex_lower(&raw_key));
        ring.active_key_id = new_id.clone();
        self.save_audit_keyring_unlocked(&ring)?;
        Ok(new_id)
    }

    /// Appends an HMAC-authenticated audit record. Fails closed without writing any
    /// downgraded hash-only entry if the key ring is corrupted, unreadable, or missing
    /// while authenticated history exists.
    pub fn try_append_audit(
        &self,
        level: &str,
        event_type: &str,
        summary: impl Into<String>,
        duration_ms: Option<u64>,
        details: Option<String>,
    ) -> Result<(), String> {
        let _guard = lock_unpoison(&self.io_lock);
        let _xproc = acquire_cross_process_lock(&self.process_lock_name);
        let mut logs: Vec<AuditEvent> = self.read_json_unlocked("audit_log.json");

        // Load or create key ring BEFORE constructing/persisting any new record (never downgrade)
        let ring = match self.load_or_create_audit_keyring_unlocked(&logs) {
            Ok(r) => r,
            Err(e) => {
                let mut h = lock_unpoison(&self.health);
                h.audit_write_failures += 1;
                return Err(e);
            }
        };
        let key_hex = ring
            .keys
            .get(&ring.active_key_id)
            .ok_or_else(|| {
                let mut h = lock_unpoison(&self.health);
                h.audit_write_failures += 1;
                "Active HMAC key missing from key ring".to_string()
            })?;

        let id = Uuid::new_v4().to_string();
        let timestamp = Utc::now().to_rfc3339();
        let summary_clean = redact_secrets(&summary.into());
        let details_clean = details.map(|d| redact_secrets(&d));
        let prev_hash = logs
            .first()
            .map(|e| {
                if e.entry_hash.is_empty() {
                    "GENESIS".to_string()
                } else {
                    e.entry_hash.clone()
                }
            })
            .unwrap_or_else(|| "GENESIS".to_string());
        let entry_hash = compute_audit_hash(
            &prev_hash,
            &id,
            &timestamp,
            level,
            event_type,
            &summary_clean,
            duration_ms,
            details_clean.as_deref(),
        );
        let hmac = compute_audit_hmac(key_hex, &ring.active_key_id, &entry_hash, &prev_hash);

        logs.insert(
            0,
            AuditEvent {
                id,
                timestamp,
                level: level.to_string(),
                event_type: event_type.to_string(),
                summary: summary_clean,
                duration_ms,
                details: details_clean,
                prev_hash,
                entry_hash,
                key_id: ring.active_key_id,
                hmac,
            },
        );
        logs.truncate(200);
        if let Err(e) = self.write_json_atomic_unlocked("audit_log.json", &logs) {
            let mut h = lock_unpoison(&self.health);
            h.audit_write_failures += 1;
            return Err(e);
        }
        Ok(())
    }

    pub fn append_audit(
        &self,
        level: &str,
        event_type: &str,
        summary: impl Into<String>,
        duration_ms: Option<u64>,
        details: Option<String>,
    ) {
        let _ = self.try_append_audit(level, event_type, summary, duration_ms, details);
    }

    pub fn verify_audit_chain(&self) -> AuditChainStatus {
        let audit_path = self.dir.join("audit_log.json");
        let mut corrupted_log_quarantined = false;
        let logs: Vec<AuditEvent> = if audit_path.is_file() {
            match fs::read_to_string(&audit_path) {
                Ok(raw) => match serde_json::from_str::<Vec<AuditEvent>>(&raw) {
                    Ok(v) => v,
                    Err(_) => {
                        corrupted_log_quarantined = true;
                        let q_path = self.dir.join("audit_log.json.corrupt");
                        let _ = fs::rename(&audit_path, &q_path);
                        return AuditChainStatus {
                            valid: false,
                            total_entries: 0,
                            verified_entries: 0,
                            hmac_verified_entries: 0,
                            hash_only_entries: 0,
                            legacy_entries: 0,
                            active_key_id: String::new(),
                            corrupted_log_quarantined,
                            broken_at_id: None,
                            reason: Some("audit_log.json was corrupted and quarantined".into()),
                        };
                    }
                },
                Err(e) => {
                    return AuditChainStatus {
                        valid: false,
                        total_entries: 0,
                        verified_entries: 0,
                        hmac_verified_entries: 0,
                        hash_only_entries: 0,
                        legacy_entries: 0,
                        active_key_id: String::new(),
                        corrupted_log_quarantined: false,
                        broken_at_id: None,
                        reason: Some(format!("Failed reading audit_log.json: {e}")),
                    };
                }
            }
        } else {
            Vec::new()
        };

        let keyring_state = {
            let _guard = lock_unpoison(&self.io_lock);
            let _xproc = acquire_cross_process_lock(&self.process_lock_name);
            self.inspect_audit_keyring_unlocked()
        };
        let keyring = match keyring_state {
            KeyRingLoadState::Valid(r) => Some(r),
            KeyRingLoadState::Absent => None,
            KeyRingLoadState::CorruptedOrUnreadable(reason) => {
                return AuditChainStatus {
                    valid: false,
                    total_entries: logs.len(),
                    verified_entries: 0,
                    hmac_verified_entries: 0,
                    hash_only_entries: 0,
                    legacy_entries: 0,
                    active_key_id: String::new(),
                    corrupted_log_quarantined,
                    broken_at_id: None,
                    reason: Some(format!("Audit HMAC key ring corrupted or unreadable: {reason}")),
                };
            }
        };
        let active_key_id = keyring
            .as_ref()
            .map(|r| r.active_key_id.clone())
            .unwrap_or_default();

        let total = logs.len();
        let mut verified = 0usize;
        let mut hmac_verified = 0usize;
        let mut hash_only = 0usize;
        let mut legacy = 0usize;
        let mut saw_hmac_entry = false;
        let mut expected_prev: Option<String> = None;

        for e in logs.iter().rev() {
            if e.entry_hash.is_empty() && e.prev_hash.is_empty() {
                if expected_prev.is_some() {
                    return AuditChainStatus {
                        valid: false,
                        total_entries: total,
                        verified_entries: verified,
                        hmac_verified_entries: hmac_verified,
                        hash_only_entries: hash_only,
                        legacy_entries: legacy,
                        active_key_id,
                        corrupted_log_quarantined,
                        broken_at_id: Some(e.id.clone()),
                        reason: Some("Unchained legacy entry found after chained entries".into()),
                    };
                }
                legacy += 1;
                continue;
            }

            if let Some(ref exp_prev) = expected_prev {
                if e.prev_hash != *exp_prev {
                    return AuditChainStatus {
                        valid: false,
                        total_entries: total,
                        verified_entries: verified,
                        hmac_verified_entries: hmac_verified,
                        hash_only_entries: hash_only,
                        legacy_entries: legacy,
                        active_key_id,
                        corrupted_log_quarantined,
                        broken_at_id: Some(e.id.clone()),
                        reason: Some("Audit prev_hash mismatch (chain broken or reordered)".into()),
                    };
                }
            } else {
                // First chained entry: prev_hash must be "GENESIS" or a valid 64-hex SHA-256 (if truncated at 200)
                let valid_anchor = e.prev_hash == "GENESIS"
                    || (e.prev_hash.len() == 64
                        && e.prev_hash.bytes().all(|b| b.is_ascii_hexdigit()));
                if !valid_anchor {
                    return AuditChainStatus {
                        valid: false,
                        total_entries: total,
                        verified_entries: verified,
                        hmac_verified_entries: hmac_verified,
                        hash_only_entries: hash_only,
                        legacy_entries: legacy,
                        active_key_id,
                        corrupted_log_quarantined,
                        broken_at_id: Some(e.id.clone()),
                        reason: Some("Invalid genesis/anchor prev_hash".into()),
                    };
                }
            }

            let recomputed = compute_audit_hash(
                &e.prev_hash,
                &e.id,
                &e.timestamp,
                &e.level,
                &e.event_type,
                &e.summary,
                e.duration_ms,
                e.details.as_deref(),
            );
            if recomputed != e.entry_hash {
                return AuditChainStatus {
                    valid: false,
                    total_entries: total,
                    verified_entries: verified,
                    hmac_verified_entries: hmac_verified,
                    hash_only_entries: hash_only,
                    legacy_entries: legacy,
                    active_key_id,
                    corrupted_log_quarantined,
                    broken_at_id: Some(e.id.clone()),
                    reason: Some("Audit entry_hash mismatch (tampering detected)".into()),
                };
            }

            if e.hmac.is_empty() != e.key_id.is_empty() {
                return AuditChainStatus {
                    valid: false,
                    total_entries: total,
                    verified_entries: verified,
                    hmac_verified_entries: hmac_verified,
                    hash_only_entries: hash_only,
                    legacy_entries: legacy,
                    active_key_id,
                    corrupted_log_quarantined,
                    broken_at_id: Some(e.id.clone()),
                    reason: Some("Incomplete audit HMAC metadata (hmac/key_id mismatch)".into()),
                };
            }

            if !e.hmac.is_empty() && !e.key_id.is_empty() {
                if let Some(ref ring) = keyring {
                    if let Some(k) = ring.keys.get(&e.key_id) {
                        let expected_mac = compute_audit_hmac(k, &e.key_id, &e.entry_hash, &e.prev_hash);
                        if !ct_eq_hmac(e.hmac.as_bytes(), expected_mac.as_bytes()) {
                            return AuditChainStatus {
                                valid: false,
                                total_entries: total,
                                verified_entries: verified,
                                hmac_verified_entries: hmac_verified,
                                hash_only_entries: hash_only,
                                legacy_entries: legacy,
                                active_key_id,
                                corrupted_log_quarantined,
                                broken_at_id: Some(e.id.clone()),
                                reason: Some("Audit HMAC mismatch (forged or tampered entry)".into()),
                            };
                        }
                        saw_hmac_entry = true;
                        hmac_verified += 1;
                    } else {
                        return AuditChainStatus {
                            valid: false,
                            total_entries: total,
                            verified_entries: verified,
                            hmac_verified_entries: hmac_verified,
                            hash_only_entries: hash_only,
                            legacy_entries: legacy,
                            active_key_id,
                            corrupted_log_quarantined,
                            broken_at_id: Some(e.id.clone()),
                            reason: Some(format!("Unknown audit HMAC key_id '{}'", e.key_id)),
                        };
                    }
                } else {
                    return AuditChainStatus {
                        valid: false,
                        total_entries: total,
                        verified_entries: verified,
                        hmac_verified_entries: hmac_verified,
                        hash_only_entries: hash_only,
                        legacy_entries: legacy,
                        active_key_id,
                        corrupted_log_quarantined,
                        broken_at_id: Some(e.id.clone()),
                        reason: Some("Audit HMAC key ring missing or unreadable".into()),
                    };
                }
            } else {
                if saw_hmac_entry {
                    return AuditChainStatus {
                        valid: false,
                        total_entries: total,
                        verified_entries: verified,
                        hmac_verified_entries: hmac_verified,
                        hash_only_entries: hash_only,
                        legacy_entries: legacy,
                        active_key_id,
                        corrupted_log_quarantined,
                        broken_at_id: Some(e.id.clone()),
                        reason: Some("HMAC security downgrade detected: unsigned entry after HMAC-authenticated entries".into()),
                    };
                }
                hash_only += 1;
            }

            expected_prev = Some(e.entry_hash.clone());
            verified += 1;
        }

        AuditChainStatus {
            valid: true,
            total_entries: total,
            verified_entries: verified,
            hmac_verified_entries: hmac_verified,
            hash_only_entries: hash_only,
            legacy_entries: legacy,
            active_key_id,
            corrupted_log_quarantined,
            broken_at_id: None,
            reason: None,
        }
    }
}
