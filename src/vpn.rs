use crate::core_check::detect_single_core;
use crate::latency::{probe_psiphon_endpoint, probe_quic, probe_tls_sni_handshake};
use crate::masque::data::{resolve_nodes, sni_for_index};
use crate::masque::generator::build_clash_masque_proxy_yaml;
use crate::mixed::adblock::{
    ANTI_ADBLOCK_BAIT_DOMAINS, PERSIAN_AD_DOMAINS, TELEMETRY_DOMAINS,
};
use crate::mixed::exit_pin::{
    expand_country_preference, flag_for_country, infer_country_from_text, is_google_friendly,
    is_loopback_host, pin_domains, region_id_for_country,
};
use crate::mixed::{
    apply_sni_spoof_clash, build_psiphon_singbox_outbound, outbound_to_clash_yaml, psiphon_label,
    yaml_quote,
};
use crate::models::{CustomNode, LanternPayload, MasqueKey, MixedSettings};
use crate::security::{hex_lower, redact_secrets, zeroize_bytes};
use crate::win_native::{
    apply_proxy_restore_plan, clear_proxy_guard, compute_proxy_restore_plan,
    enable_windows_system_proxy, find_wintun_dll, is_elevated_admin, load_proxy_guard,
    read_windows_system_proxy_snapshot, recover_network_state,
    restrict_and_verify_path_to_current_user, restore_windows_system_proxy,
    save_proxy_guard_detailed, ChildJobObject, SystemProxySnapshot,
};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;

pub const AUTO_BEST_GROUP: &str = "⚡ Auto-Best";
pub const AUTO_FALLBACK_GROUP: &str = "🛡️ Auto-Fallback";

fn default_core_engine() -> String {
    "mihomo".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct VpnConnectRequest {
    pub server_name: Option<String>,
    pub mode: String,         // system_proxy | tun | local_only
    pub routing_mode: String, // rule | global | direct
    #[serde(default = "default_core_engine")]
    pub core_engine: String,  // mihomo | xray
    pub chain_enabled: bool,
    pub chain_preset: String, // custom_2hop | pre_chain | post_chain | custom_3hop
    pub chain_front_name: Option<String>,
    pub chain_mid_name: Option<String>,
    pub chain_exit_name: Option<String>,
    pub mixed_port: u16,
    pub allow_lan: bool,
    pub auto_failover: bool,
    #[serde(default)]
    pub exit_pin_country: Option<String>,
    #[serde(default)]
    pub tun_stack: Option<String>, // mixed | gvisor | system
    #[serde(default)]
    pub tun_mtu: Option<u16>,
    #[serde(default)]
    pub strict_route: Option<bool>,
}

impl Default for VpnConnectRequest {
    fn default() -> Self {
        Self {
            server_name: None,
            mode: "system_proxy".into(),
            routing_mode: "rule".into(),
            core_engine: default_core_engine(),
            chain_enabled: false,
            chain_preset: "custom_2hop".into(),
            chain_front_name: None,
            chain_mid_name: None,
            chain_exit_name: None,
            mixed_port: 17890,
            allow_lan: false,
            auto_failover: true,
            exit_pin_country: None,
            tun_stack: None,
            tun_mtu: None,
            strict_route: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VpnServerOption {
    pub name: String,
    pub protocol: String,
    pub group: String,
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub port: u16,
    #[serde(default)]
    pub country_code: String,
    #[serde(default)]
    pub flag: String,
    #[serde(default)]
    pub region: String,
    #[serde(default)]
    pub sni: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VpnPingResult {
    pub name: String,
    pub protocol: String,
    pub group: String,
    pub ping_ms: Option<u64>,
    pub ok: bool,
    pub grade: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VpnStatus {
    pub state: String, // disconnected | connecting | connected | error
    pub mode: String,
    pub routing_mode: String,
    pub server_name: Option<String>,
    pub server_protocol: Option<String>,
    #[serde(default)]
    pub resolved_server: Option<String>,
    pub chain_enabled: bool,
    pub chain_summary: Option<String>,
    pub mixed_port: u16,
    #[serde(default)]
    pub socks_port: u16,
    pub controller_port: u16,
    #[serde(default)]
    pub dns_port: u16,
    pub up_bps: u64,
    pub down_bps: u64,
    pub up_total: u64,
    pub down_total: u64,
    pub ping_ms: Option<u64>,
    pub exit_ip: Option<String>,
    pub exit_country: Option<String>,
    pub warp_status: Option<String>,
    pub uptime_secs: u64,
    pub is_admin: bool,
    pub wintun_available: bool,
    pub available_servers: Vec<VpnServerOption>,
    pub health_grade: Option<String>,
    pub failover_count: u32,
    pub auto_failover: bool,
    pub traffic_history: Vec<(u64, u64)>,
    #[serde(default)]
    pub exit_pin_active: bool,
    #[serde(default)]
    pub exit_pin_country: Option<String>,
    #[serde(default)]
    pub exit_pin_target: Option<String>,
    #[serde(default)]
    pub exit_pin_status: String,
    #[serde(default)]
    pub exit_pin_notice: Option<String>,
    #[serde(default)]
    pub adblock_active: bool,
    #[serde(default)]
    pub sni_spoof_active: bool,
    #[serde(default)]
    pub chain_preset: String,
    #[serde(default)]
    pub chain_hops: Vec<String>,
    #[serde(default)]
    pub tun_stack: String,
    #[serde(default)]
    pub tun_mtu: u16,
    #[serde(default)]
    pub strict_route: bool,
    #[serde(default)]
    pub active_connections_count: usize,
    #[serde(default = "default_core_engine")]
    pub core_engine: String,
    #[serde(default)]
    pub xray_available: bool,
    #[serde(default)]
    pub engine_pid: Option<u32>,
    #[serde(default)]
    pub engine_alive: bool,
    #[serde(default)]
    pub health_state: String, // disconnected | connecting | active | degraded | recovering | failed
    #[serde(default)]
    pub job_object_active: bool,
    pub error: Option<String>,
    pub error_code: Option<String>,
}

impl Default for VpnStatus {
    fn default() -> Self {
        Self {
            state: "disconnected".into(),
            mode: "system_proxy".into(),
            routing_mode: "rule".into(),
            server_name: None,
            server_protocol: None,
            resolved_server: None,
            chain_enabled: false,
            chain_summary: None,
            mixed_port: 17890,
            socks_port: 0,
            controller_port: 0,
            dns_port: 0,
            up_bps: 0,
            down_bps: 0,
            up_total: 0,
            down_total: 0,
            ping_ms: None,
            exit_ip: None,
            exit_country: None,
            warp_status: None,
            uptime_secs: 0,
            is_admin: is_elevated_admin(),
            wintun_available: find_wintun_dll().is_some(),
            available_servers: Vec::new(),
            health_grade: None,
            failover_count: 0,
            auto_failover: true,
            traffic_history: Vec::new(),
            exit_pin_active: false,
            exit_pin_country: None,
            exit_pin_target: None,
            exit_pin_status: "off".into(),
            exit_pin_notice: None,
            adblock_active: false,
            sni_spoof_active: false,
            chain_preset: "custom_2hop".into(),
            chain_hops: Vec::new(),
            tun_stack: "mixed".into(),
            tun_mtu: 1500,
            strict_route: true,
            active_connections_count: 0,
            core_engine: default_core_engine(),
            xray_available: false,
            engine_pid: None,
            engine_alive: false,
            health_state: "disconnected".into(),
            job_object_active: false,
            error: None,
            error_code: None,
        }
    }
}

struct VpnRuntime {
    status: VpnStatus,
    child: Option<Child>,
    job_object: Option<ChildJobObject>,
    proxy_snapshot: Option<SystemProxySnapshot>,
    controller_secret: String,
    data_dir: Option<PathBuf>,
    config_path: Option<PathBuf>,
    connected_instant: Option<Instant>,
    logs: VecDeque<String>,
    stop_flag: Arc<AtomicBool>,
    force_reprobe: Arc<AtomicBool>,
}

impl Default for VpnRuntime {
    fn default() -> Self {
        Self {
            status: VpnStatus::default(),
            child: None,
            job_object: None,
            proxy_snapshot: None,
            controller_secret: String::new(),
            data_dir: None,
            config_path: None,
            connected_instant: None,
            logs: VecDeque::with_capacity(200),
            stop_flag: Arc::new(AtomicBool::new(false)),
            force_reprobe: Arc::new(AtomicBool::new(false)),
        }
    }
}

pub struct VpnManager {
    runtime: Arc<Mutex<VpnRuntime>>,
    connect_lock: tokio::sync::Mutex<()>,
}

impl Default for VpnManager {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for VpnManager {
    fn drop(&mut self) {
        self.disconnect_sync();
    }
}

fn generate_controller_secret() -> String {
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    let out = hex_lower(&bytes);
    zeroize_bytes(&mut bytes);
    out
}

fn compute_health_grade(ping_ms: Option<u64>, fail_streak: u32) -> Option<String> {
    if fail_streak >= 2 {
        return Some("Degraded".into());
    }
    match ping_ms {
        Some(ms) if ms <= 180 => Some("A+".into()),
        Some(ms) if ms <= 380 => Some("A".into()),
        Some(ms) if ms <= 750 => Some("B".into()),
        Some(_) => Some("C".into()),
        None => None,
    }
}

impl VpnManager {
    pub fn new() -> Self {
        Self {
            runtime: Arc::new(Mutex::new(VpnRuntime::default())),
            connect_lock: tokio::sync::Mutex::new(()),
        }
    }

    fn push_log(rt: &mut VpnRuntime, msg: impl Into<String>) {
        let ts = chrono::Local::now().format("%H:%M:%S");
        if rt.logs.len() >= 200 {
            rt.logs.pop_front();
        }
        let safe = redact_secrets(&msg.into());
        rt.logs.push_back(format!("[{ts}] {safe}"));
    }

    pub fn status(&self) -> VpnStatus {
        let mut crashed_cleanup: Option<(Option<SystemProxySnapshot>, Option<PathBuf>)> = None;
        let out = {
            let mut rt = self.runtime.lock().unwrap_or_else(|p| p.into_inner());
            rt.status.is_admin = is_elevated_admin();
            rt.status.wintun_available = find_wintun_dll().is_some();

            if let Some(child) = rt.child.as_mut() {
                match child.try_wait() {
                    Ok(Some(exit_status)) => {
                        let msg = format!("VPN engine exited unexpectedly ({exit_status})");
                        rt.child = None;
                        rt.job_object = None;
                        rt.connected_instant = None;
                        rt.status.state = "error".into();
                        rt.status.engine_alive = false;
                        rt.status.engine_pid = None;
                        rt.status.uptime_secs = 0;
                        rt.status.error = Some(msg.clone());
                        if !rt.controller_secret.is_empty() {
                            let mut bytes = std::mem::take(&mut rt.controller_secret).into_bytes();
                            zeroize_bytes(&mut bytes);
                        }
                        Self::push_log(&mut rt, &msg);
                        crashed_cleanup = Some((rt.proxy_snapshot.take(), rt.data_dir.take()));
                    }
                    Ok(None) => {
                        let pid = child.id();
                        rt.status.engine_alive = true;
                        rt.status.engine_pid = Some(pid);
                    }
                    Err(_) => {
                        rt.status.engine_alive = false;
                    }
                }
            } else {
                rt.status.engine_alive = false;
                rt.status.engine_pid = None;
            }

            if rt.status.state == "connected" && rt.status.engine_alive {
                if let Some(t) = rt.connected_instant {
                    rt.status.uptime_secs = t.elapsed().as_secs();
                }
            } else {
                rt.status.uptime_secs = 0;
            }
            rt.status.clone()
        };
        if let Some((snap, dd)) = crashed_cleanup {
            if let Some(s) = snap {
                let _ = restore_windows_system_proxy(&s);
            }
            if let Some(d) = dd {
                clear_proxy_guard(&d);
            }
            crate::win_native::invalidate_physical_egress_cache();
        }
        out
    }

    pub fn logs(&self) -> Vec<String> {
        let rt = self.runtime.lock().unwrap_or_else(|p| p.into_inner());
        rt.logs.iter().cloned().collect()
    }

    pub fn disconnect_sync(&self) {
        let (child, job_object, snapshot, data_dir, config_path) = {
            let mut rt = self.runtime.lock().unwrap_or_else(|p| p.into_inner());
            rt.stop_flag.store(true, Ordering::SeqCst);
            let child = rt.child.take();
            let job_object = rt.job_object.take();
            let snapshot = rt.proxy_snapshot.take();
            let data_dir = rt.data_dir.take();
            let config_path = rt.config_path.take();
            if !rt.controller_secret.is_empty() {
                let mut bytes = std::mem::take(&mut rt.controller_secret).into_bytes();
                zeroize_bytes(&mut bytes);
            }
            rt.connected_instant = None;
            rt.status.state = "disconnected".into();
            rt.status.health_state = "disconnected".into();
            rt.status.job_object_active = false;
            rt.status.engine_alive = false;
            rt.status.engine_pid = None;
            rt.status.resolved_server = None;
            rt.status.socks_port = 0;
            rt.status.dns_port = 0;
            rt.status.up_bps = 0;
            rt.status.down_bps = 0;
            rt.status.ping_ms = None;
            rt.status.exit_ip = None;
            rt.status.exit_country = None;
            rt.status.warp_status = None;
            rt.status.uptime_secs = 0;
            rt.status.health_grade = None;
            rt.status.traffic_history.clear();
            rt.status.active_connections_count = 0;
            rt.status.chain_hops.clear();
            rt.status.error = None;
            rt.status.error_code = None;
            Self::push_log(&mut rt, "VPN disconnected and runtime secrets wiped.");
            (child, job_object, snapshot, data_dir, config_path)
        };

        if let Some(mut c) = child {
            let _ = c.kill();
            let _ = c.wait();
        }
        if let Some(job) = job_object {
            let _ = job.terminate(0);
            drop(job);
        }
        if let Some(cfg) = config_path {
            let _ = std::fs::remove_file(cfg);
        }
        if let Some(snap) = snapshot {
            if let Some(ref dd) = data_dir {
                if let Some(rec) = load_proxy_guard(dd) {
                    let current = read_windows_system_proxy_snapshot();
                    let plan = compute_proxy_restore_plan(&rec, &current);
                    let _ = apply_proxy_restore_plan(&plan);
                } else {
                    let _ = crate::win_native::restore_windows_system_proxy(&snap);
                }
            } else {
                let _ = crate::win_native::restore_windows_system_proxy(&snap);
            }
        }
        if let Some(dd) = data_dir {
            clear_proxy_guard(&dd);
        }
        crate::win_native::invalidate_physical_egress_cache();
    }

    pub async fn connect(
        &self,
        req: VpnConnectRequest,
        data_dir: &Path,
        custom_core_dir: Option<&str>,
        key: Option<&MasqueKey>,
        lantern: &LanternPayload,
        custom_nodes: &[CustomNode],
        mixed_settings: &MixedSettings,
    ) -> Result<VpnStatus, (String, Option<String>)> {
        let _connect_guard = self.connect_lock.lock().await;
        self.disconnect_sync();
        let _ = recover_network_state(data_dir);
        crate::win_native::invalidate_physical_egress_cache();

        let mode = match req.mode.trim().to_ascii_lowercase().as_str() {
            "tun" => "tun".to_string(),
            "local_only" | "local" => "local_only".to_string(),
            _ => "system_proxy".to_string(),
        };
        let routing_mode = match req.routing_mode.trim().to_ascii_lowercase().as_str() {
            "global" => "global".to_string(),
            "direct" => "direct".to_string(),
            _ => "rule".to_string(),
        };

        if mode == "tun" && !is_elevated_admin() {
            let msg = "TUN Mode requires Administrator privileges. Click 'Relaunch as Admin' to elevate.".to_string();
            let mut rt = self.runtime.lock().unwrap_or_else(|p| p.into_inner());
            rt.status.state = "error".into();
            rt.status.error = Some(msg.clone());
            rt.status.error_code = Some("ADMIN_REQUIRED".into());
            Self::push_log(&mut rt, &msg);
            return Err((msg, Some("ADMIN_REQUIRED".into())));
        }

        let engine = if req.core_engine.trim().eq_ignore_ascii_case("xray") {
            "xray"
        } else {
            "mihomo"
        };

        if engine == "xray" {
            let Some(xray_info) = detect_single_core("xray", custom_core_dir).await else {
                let msg = "Xray-core binary (xray.exe) not found. Configure core directory in Settings or switch to Mihomo.".to_string();
                let mut rt = self.runtime.lock().unwrap_or_else(|p| p.into_inner());
                rt.status.state = "error".into();
                rt.status.core_engine = "xray".into();
                rt.status.xray_available = false;
                rt.status.error = Some(msg.clone());
                rt.status.error_code = Some("XRAY_CORE_MISSING".into());
                Self::push_log(&mut rt, &msg);
                return Err((msg, Some("XRAY_CORE_MISSING".into())));
            };

            let runtime_dir = data_dir.join("vpn_runtime");
            let _ = std::fs::create_dir_all(&runtime_dir);
            let requested_mixed = if req.mixed_port == 0 { 17890 } else { req.mixed_port };
            let http_port = pick_available_mixed_port(requested_mixed);
            let socks_port = pick_free_local_port().unwrap_or(http_port.saturating_add(1));

            let built_x = build_vpn_xray_config(
                key,
                lantern,
                custom_nodes,
                mixed_settings,
                &req,
                &mode,
                &routing_mode,
                http_port,
                socks_port,
            )?;

            let cfg_path = runtime_dir.join("xray-config.json");
            restrict_and_verify_path_to_current_user(&runtime_dir)
                .map_err(|e| (format!("Failed enforcing ACL on vpn_runtime dir: {e}"), Some("ACL_ENFORCEMENT_FAILED".into())))?;
            std::fs::write(&cfg_path, &built_x.json)
                .map_err(|e| (format!("Failed to write Xray runtime config: {e}"), None))?;
            if let Err(e) = restrict_and_verify_path_to_current_user(&cfg_path) {
                let _ = std::fs::remove_file(&cfg_path);
                return Err((format!("Failed enforcing ACL on Xray runtime config: {e}"), Some("ACL_ENFORCEMENT_FAILED".into())));
            }

            let log_path = runtime_dir.join("xray.log");
            let log_file = std::fs::File::create(&log_path).ok();
            let mut cmd = Command::new(&xray_info.path);
            cmd.arg("run").arg("-c").arg(&cfg_path).stdin(Stdio::null());
            if let Some(lf) = log_file {
                if let Ok(lf_err) = lf.try_clone() {
                    cmd.stdout(Stdio::from(lf)).stderr(Stdio::from(lf_err));
                }
            } else {
                cmd.stdout(Stdio::null()).stderr(Stdio::null());
            }
            #[cfg(windows)]
            {
                use std::os::windows::process::CommandExt;
                const CREATE_NO_WINDOW: u32 = 0x0800_0000;
                cmd.creation_flags(CREATE_NO_WINDOW);
            }
            let job_obj = match ChildJobObject::new_kill_on_close() {
                Ok(j) => Some(j),
                Err(e) => {
                    #[cfg(windows)]
                    {
                        return Err((
                            format!("Failed to create Win32 Job Object for Xray supervision: {e}"),
                            Some("JOB_OBJECT_FAILED".into()),
                        ));
                    }
                    #[cfg(not(windows))]
                    {
                        let _ = e;
                        None
                    }
                }
            };
            let mut child = cmd
                .spawn()
                .map_err(|e| (format!("Failed to launch xray: {e}"), None))?;
            let child_pid = child.id();
            #[cfg(windows)]
            if let Some(ref j) = job_obj {
                if let Err(e) = j.assign_child(&child) {
                    let _ = child.kill();
                    let _ = child.wait();
                    drop(job_obj);
                    return Err((
                        format!("Failed to assign Xray child process to Win32 Job Object: {e}"),
                        Some("JOB_OBJECT_ASSIGN_FAILED".into()),
                    ));
                }
            }
            let pre_snap = read_windows_system_proxy_snapshot();
            if mode == "system_proxy" {
                if let Err(e) = save_proxy_guard_detailed(
                    data_dir,
                    &pre_snap,
                    child_pid,
                    "xray",
                    &xray_info.path,
                    &mode,
                    http_port,
                ) {
                    let _ = child.kill();
                    let _ = child.wait();
                    drop(job_obj);
                    return Err((
                        format!("Fail-closed: could not persist proxy_guard.json before changing system proxy: {e}"),
                        Some("PROXY_GUARD_PERSIST_FAILED".into()),
                    ));
                }
            } else {
                let _ = save_proxy_guard_detailed(
                    data_dir,
                    &pre_snap,
                    child_pid,
                    "xray",
                    &xray_info.path,
                    &mode,
                    http_port,
                );
            }

            let mut ready = false;
            let mut early_exit: Option<String> = None;
            for _ in 0..20 {
                if let Ok(Some(st)) = child.try_wait() {
                    early_exit = Some(format!("Xray-core exited prematurely ({st})"));
                    break;
                }
                if tokio::net::TcpStream::connect(("127.0.0.1", http_port)).await.is_ok() {
                    ready = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            if !ready {
                let mut c = child;
                let _ = c.kill();
                let _ = c.wait();
                if let Some(j) = job_obj {
                    let _ = j.terminate(0);
                    drop(j);
                }
                clear_proxy_guard(data_dir);
                let msg = early_exit
                    .unwrap_or_else(|| "Xray-core did not open local proxy port in time.".to_string());
                let mut rt = self.runtime.lock().unwrap_or_else(|p| p.into_inner());
                rt.status.state = "error".into();
                rt.status.health_state = "failed".into();
                rt.status.job_object_active = false;
                rt.status.core_engine = "xray".into();
                rt.status.engine_alive = false;
                rt.status.engine_pid = None;
                rt.status.error = Some(msg.clone());
                Self::push_log(&mut rt, &msg);
                return Err((msg, None));
            }

            // Real HTTP 204 health check through the Xray local HTTP proxy
            let xray_health_ok = if routing_mode == "direct" {
                true
            } else if let Ok(px) = reqwest::Proxy::all(format!("http://127.0.0.1:{http_port}")) {
                if let Ok(c) = reqwest::Client::builder()
                    .proxy(px)
                    .timeout(Duration::from_secs(4))
                    .build()
                {
                    c.get("http://www.gstatic.com/generate_204")
                        .send()
                        .await
                        .map(|r| r.status().is_success() || r.status().as_u16() == 204)
                        .unwrap_or(false)
                } else {
                    false
                }
            } else {
                false
            };

            let snap = if mode == "system_proxy" {
                match enable_windows_system_proxy(http_port) {
                    Ok(s) => Some(s),
                    Err(e) => {
                        let mut c = child;
                        let _ = c.kill();
                        let _ = c.wait();
                        if let Some(j) = job_obj {
                            let _ = j.terminate(0);
                            drop(j);
                        }
                        clear_proxy_guard(data_dir);
                        return Err((format!("Failed to enable Windows System Proxy: {e}"), None));
                    }
                }
            } else {
                None
            };

            let stop_flag = Arc::new(AtomicBool::new(false));
            let has_job = job_obj.is_some();
            let status_out = {
                let mut rt = self.runtime.lock().unwrap_or_else(|p| p.into_inner());
                rt.child = Some(child);
                rt.job_object = job_obj;
                rt.stop_flag = stop_flag.clone();
                rt.proxy_snapshot = snap;
                rt.data_dir = Some(data_dir.to_path_buf());
                rt.config_path = Some(cfg_path);
                rt.connected_instant = Some(Instant::now());
                rt.status.state = "connected".into();
                rt.status.health_state = if xray_health_ok {
                    "active".into()
                } else {
                    "degraded".into()
                };
                rt.status.job_object_active = has_job;
                rt.status.core_engine = "xray".into();
                rt.status.xray_available = true;
                rt.status.engine_alive = true;
                rt.status.engine_pid = Some(child_pid);
                rt.status.mode = mode.clone();
                rt.status.routing_mode = routing_mode.clone();
                rt.status.server_name = Some(built_x.selected_name.clone());
                rt.status.server_protocol = Some(built_x.selected_protocol.clone());
                rt.status.socks_port = socks_port;
                rt.status.chain_enabled = req.chain_enabled && built_x.chain_summary.is_some();
                rt.status.chain_summary = built_x.chain_summary.clone();
                rt.status.chain_hops = built_x.chain_hops.clone();
                rt.status.mixed_port = http_port;
                rt.status.adblock_active = mixed_settings.ad_block;
                rt.status.sni_spoof_active = mixed_settings.sni_spoof.enabled;
                rt.status.error = None;
                rt.status.error_code = None;
                Self::push_log(
                    &mut rt,
                    format!(
                        "Connected via Xray-core v26 ({mode}, {routing_mode}, pid={child_pid}) on 127.0.0.1:{http_port}, target={}",
                        built_x.selected_name
                    ),
                );
                rt.status.clone()
            };

            let sup_rt = self.runtime.clone();
            tokio::spawn(async move {
                while !stop_flag.load(Ordering::SeqCst) {
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    if stop_flag.load(Ordering::SeqCst) {
                        break;
                    }
                    let cleanup = {
                        let mut rt = sup_rt.lock().unwrap_or_else(|p| p.into_inner());
                        if let Some(ch) = rt.child.as_mut() {
                            match ch.try_wait() {
                                Ok(Some(exit_st)) => {
                                    let msg = format!("Xray-core exited unexpectedly ({exit_st})");
                                    rt.child = None;
                                    rt.job_object = None;
                                    rt.connected_instant = None;
                                    rt.status.state = "error".into();
                                    rt.status.engine_alive = false;
                                    rt.status.engine_pid = None;
                                    rt.status.error = Some(msg.clone());
                                    Self::push_log(&mut rt, &msg);
                                    Some((rt.proxy_snapshot.take(), rt.data_dir.take()))
                                }
                                Ok(None) => None,
                                Err(_) => None,
                            }
                        } else {
                            break;
                        }
                    };
                    if let Some((snap, dd)) = cleanup {
                        if let Some(s) = snap {
                            let _ = restore_windows_system_proxy(&s);
                        }
                        if let Some(d) = dd {
                            clear_proxy_guard(&d);
                        }
                        crate::win_native::invalidate_physical_egress_cache();
                        break;
                    }
                }
            });
            return Ok(status_out);
        }

        let Some(mihomo_info) = detect_single_core("mihomo", custom_core_dir).await else {
            let msg = "Mihomo core binary (mihomo.exe) not found. Configure core directory in Settings.".to_string();
            let mut rt = self.runtime.lock().unwrap_or_else(|p| p.into_inner());
            rt.status.state = "error".into();
            rt.status.error = Some(msg.clone());
            rt.status.error_code = Some("CORE_MISSING".into());
            Self::push_log(&mut rt, &msg);
            return Err((msg, Some("CORE_MISSING".into())));
        };

        let mihomo_path = PathBuf::from(&mihomo_info.path);
        let runtime_dir = data_dir.join("vpn_runtime");
        let _ = std::fs::create_dir_all(&runtime_dir);

        if mode == "tun" {
            let target_wintun = runtime_dir.join("wintun.dll");
            if !target_wintun.is_file() {
                if let Some(src_wintun) = find_wintun_dll() {
                    let _ = std::fs::copy(&src_wintun, &target_wintun);
                } else {
                    let msg = "wintun.dll is required for TUN Mode and was not found.".to_string();
                    let mut rt = self.runtime.lock().unwrap_or_else(|p| p.into_inner());
                    rt.status.state = "error".into();
                    rt.status.error = Some(msg.clone());
                    rt.status.error_code = Some("WINTUN_MISSING".into());
                    Self::push_log(&mut rt, &msg);
                    return Err((msg, Some("WINTUN_MISSING".into())));
                }
            }
        }

        let ctrl_port = pick_free_local_port().ok_or_else(|| {
            ("Unable to allocate free local controller port".to_string(), None)
        })?;
        let dns_port = pick_free_local_port().ok_or_else(|| {
            ("Unable to allocate free local DNS port".to_string(), None)
        })?;
        let requested_mixed = if req.mixed_port == 0 { 17890 } else { req.mixed_port };
        let mixed_port = pick_available_mixed_port(requested_mixed);
        let geoip_available = runtime_dir.join("geoip.metadb").is_file();

        let built = build_vpn_clash_config_with_options(
            key,
            lantern,
            custom_nodes,
            mixed_settings,
            &req,
            &mode,
            &routing_mode,
            mixed_port,
            ctrl_port,
            dns_port,
            geoip_available,
        )?;

        let cfg_path = runtime_dir.join("config.yaml");
        restrict_and_verify_path_to_current_user(&runtime_dir)
            .map_err(|e| (format!("Failed enforcing ACL on vpn_runtime dir: {e}"), Some("ACL_ENFORCEMENT_FAILED".into())))?;
        std::fs::write(&cfg_path, &built.yaml)
            .map_err(|e| (format!("Failed to write VPN runtime config: {e}"), None))?;
        if let Err(e) = restrict_and_verify_path_to_current_user(&cfg_path) {
            let _ = std::fs::remove_file(&cfg_path);
            return Err((format!("Failed enforcing ACL on Mihomo runtime config: {e}"), Some("ACL_ENFORCEMENT_FAILED".into())));
        }

        let log_path = runtime_dir.join("mihomo.log");
        let log_file = std::fs::File::create(&log_path).ok();

        let mut cmd = Command::new(&mihomo_path);
        cmd.arg("-d")
            .arg(&runtime_dir)
            .arg("-f")
            .arg(&cfg_path)
            .stdin(Stdio::null());
        if let Some(lf) = log_file {
            if let Ok(lf_err) = lf.try_clone() {
                cmd.stdout(Stdio::from(lf)).stderr(Stdio::from(lf_err));
            }
        } else {
            cmd.stdout(Stdio::null()).stderr(Stdio::null());
        }
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }

        let mihomo_job = match ChildJobObject::new_kill_on_close() {
            Ok(j) => Some(j),
            Err(e) => {
                #[cfg(windows)]
                {
                    return Err((
                        format!("Failed to create Win32 Job Object for Mihomo supervision: {e}"),
                        Some("JOB_OBJECT_FAILED".into()),
                    ));
                }
                #[cfg(not(windows))]
                {
                    let _ = e;
                    None
                }
            }
        };
        let mut child = cmd
            .spawn()
            .map_err(|e| (format!("Failed to launch mihomo: {e}"), None))?;
        let child_pid = child.id();
        #[cfg(windows)]
        if let Some(ref j) = mihomo_job {
            if let Err(e) = j.assign_child(&child) {
                let _ = child.kill();
                let _ = child.wait();
                drop(mihomo_job);
                return Err((
                    format!("Failed to assign Mihomo child process to Win32 Job Object: {e}"),
                    Some("JOB_OBJECT_ASSIGN_FAILED".into()),
                ));
            }
        }
        let pre_snap = read_windows_system_proxy_snapshot();
        if mode == "system_proxy" {
            if let Err(e) = save_proxy_guard_detailed(
                data_dir,
                &pre_snap,
                child_pid,
                "mihomo",
                &mihomo_info.path,
                &mode,
                mixed_port,
            ) {
                let _ = child.kill();
                let _ = child.wait();
                drop(mihomo_job);
                return Err((
                    format!("Fail-closed: could not persist proxy_guard.json before changing system proxy: {e}"),
                    Some("PROXY_GUARD_PERSIST_FAILED".into()),
                ));
            }
        } else {
            let _ = save_proxy_guard_detailed(
                data_dir,
                &pre_snap,
                child_pid,
                "mihomo",
                &mihomo_info.path,
                &mode,
                mixed_port,
            );
        }

        let stop_flag = Arc::new(AtomicBool::new(false));
        let force_reprobe = Arc::new(AtomicBool::new(false));
        let ctrl_secret = built.controller_secret.clone();
        let has_mihomo_job = mihomo_job.is_some();
        {
            let mut rt = self.runtime.lock().unwrap_or_else(|p| p.into_inner());
            rt.child = Some(child);
            rt.job_object = mihomo_job;
            rt.status.engine_alive = true;
            rt.status.engine_pid = Some(child_pid);
            rt.status.health_state = "connecting".into();
            rt.status.job_object_active = has_mihomo_job;
            rt.status.core_engine = "mihomo".into();
            rt.stop_flag = stop_flag.clone();
            rt.force_reprobe = force_reprobe.clone();
            rt.controller_secret = ctrl_secret.clone();
            rt.data_dir = Some(data_dir.to_path_buf());
            rt.config_path = Some(cfg_path);
            rt.status.state = "connecting".into();
            rt.status.mode = mode.clone();
            rt.status.routing_mode = routing_mode.clone();
            rt.status.server_name = Some(built.selected_server.clone());
            rt.status.server_protocol = Some(built.selected_protocol.clone());
            rt.status.resolved_server = None;
            rt.status.chain_enabled = built.chain_active;
            rt.status.chain_summary = built.chain_summary.clone();
            rt.status.mixed_port = mixed_port;
            rt.status.socks_port = mixed_port;
            rt.status.controller_port = ctrl_port;
            rt.status.dns_port = dns_port;
            rt.status.available_servers = built.servers.clone();
            rt.status.auto_failover = req.auto_failover;
            rt.status.failover_count = 0;
            rt.status.traffic_history.clear();
            rt.status.exit_pin_active = built.exit_pin_active;
            rt.status.exit_pin_country = built.exit_pin_country.clone();
            rt.status.exit_pin_target = built.exit_pin_target.clone();
            rt.status.exit_pin_status = built.exit_pin_status.clone();
            rt.status.exit_pin_notice = built.exit_pin_notice.clone();
            rt.status.adblock_active = built.adblock_active;
            rt.status.sni_spoof_active = built.sni_spoof_active;
            rt.status.chain_preset = built.chain_preset.clone();
            rt.status.chain_hops = built.chain_hops.clone();
            rt.status.tun_stack = built.tun_stack.clone();
            rt.status.tun_mtu = built.tun_mtu;
            rt.status.strict_route = built.strict_route;
            rt.status.active_connections_count = 0;
            rt.status.error = None;
            rt.status.error_code = None;
            if mixed_port != requested_mixed {
                Self::push_log(&mut rt, format!("Mixed port {requested_mixed} busy -> switched to {mixed_port}"));
            }
            Self::push_log(
                &mut rt,
                format!(
                    "Launching Mihomo ({mode}, {routing_mode}, dns=:{dns_port}, auth=Bearer) on 127.0.0.1:{mixed_port}, target={}",
                    built.selected_server
                ),
            );
        }

        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(3))
            .no_proxy()
            .build()
            .unwrap_or_default();
        let ctrl_base = format!("http://127.0.0.1:{ctrl_port}");
        let mut ready = false;
        for _ in 0..30 {
            let exited_early = {
                let mut rt = self.runtime.lock().unwrap_or_else(|p| p.into_inner());
                rt.child
                    .as_mut()
                    .and_then(|c| c.try_wait().ok().flatten())
                    .is_some()
            };
            if exited_early {
                break;
            }
            if let Ok(resp) = client
                .get(format!("{ctrl_base}/version"))
                .bearer_auth(&ctrl_secret)
                .send()
                .await
            {
                if resp.status().is_success() {
                    ready = true;
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }

        if !ready {
            let log_tail = std::fs::read_to_string(&log_path).unwrap_or_default();
            let err_line = log_tail
                .lines()
                .rev()
                .find(|l| !l.trim().is_empty())
                .unwrap_or("Mihomo controller did not respond in time")
                .to_string();
            self.disconnect_sync();
            let mut rt = self.runtime.lock().unwrap_or_else(|p| p.into_inner());
            rt.status.state = "error".into();
            rt.status.health_state = "failed".into();
            rt.status.error = Some(err_line.clone());
            Self::push_log(&mut rt, format!("Startup failed: {err_line}"));
            return Err((err_line, None));
        }

        // Select target proxy in PROXY selector and bind GLOBAL -> PROXY
        let mut active_server = built.selected_server.clone();
        let _ = client
            .put(format!("{ctrl_base}/proxies/PROXY"))
            .bearer_auth(&ctrl_secret)
            .json(&json!({ "name": active_server }))
            .send()
            .await;
        let _ = client
            .put(format!("{ctrl_base}/proxies/GLOBAL"))
            .bearer_auth(&ctrl_secret)
            .json(&json!({ "name": "PROXY" }))
            .send()
            .await;

        let resolved_now = resolve_group_now(&client, &ctrl_base, &ctrl_secret, &active_server).await;
        let resolved_init = resolved_now.clone();

        // Post-connect 204 handshake verification + auto-failover if selected node is dead (skipped in direct mode)
        let mut initial_ping: Option<u64> = if routing_mode == "direct" {
            None
        } else {
            probe_controller_delay(&client, &ctrl_base, &ctrl_secret, &active_server).await
        };
        if routing_mode != "direct" && initial_ping.is_none() && req.auto_failover && !built.servers.is_empty() {
            if let Some((best_srv, best_ms)) = find_fastest_live_proxy(&client, &ctrl_base, &ctrl_secret, &built.servers, &active_server).await {
                let _ = client
                    .put(format!("{ctrl_base}/proxies/PROXY"))
                    .bearer_auth(&ctrl_secret)
                    .json(&json!({ "name": best_srv }))
                    .send()
                    .await;
                let _ = client
                    .put(format!("{ctrl_base}/proxies/GLOBAL"))
                    .bearer_auth(&ctrl_secret)
                    .json(&json!({ "name": "PROXY" }))
                    .send()
                    .await;
                active_server = best_srv;
                initial_ping = Some(best_ms);
                let mut rt = self.runtime.lock().unwrap_or_else(|p| p.into_inner());
                rt.status.server_name = Some(active_server.clone());
                rt.status.resolved_server = None;
                rt.status.failover_count += 1;
                Self::push_log(&mut rt, format!("Initial target timed out -> auto-switched to {active_server} ({best_ms}ms)"));
            }
        }

        // Enable Windows System Proxy with crash-resilient proxy guard
        let mut proxy_snapshot = None;
        if mode == "system_proxy" {
            match enable_windows_system_proxy(mixed_port) {
                Ok(snap) => {
                    proxy_snapshot = Some(snap);
                }
                Err(e) => {
                    self.disconnect_sync();
                    return Err((format!("Failed to enable Windows System Proxy: {e}"), None));
                }
            }
        }

        {
            let mut rt = self.runtime.lock().unwrap_or_else(|p| p.into_inner());
            rt.proxy_snapshot = proxy_snapshot;
            rt.connected_instant = Some(Instant::now());
            rt.status.state = "connected".into();
            rt.status.health_state = if routing_mode == "direct" || initial_ping.is_some() {
                "active".into()
            } else {
                "degraded".into()
            };
            rt.status.ping_ms = initial_ping;
            rt.status.resolved_server = if rt.status.failover_count == 0 { resolved_init } else { None };
            rt.status.health_grade = compute_health_grade(initial_ping, 0);
            Self::push_log(
                &mut rt,
                format!("Connected via {active_server} ({mode})"),
            );
        }

        let rt_arc = self.runtime.clone();
        let servers_for_poll = built.servers.clone();
        let auto_fo = req.auto_failover;
        tokio::spawn(async move {
            poll_vpn_telemetry(
                rt_arc,
                stop_flag,
                force_reprobe,
                ctrl_port,
                ctrl_secret,
                mixed_port,
                active_server,
                servers_for_poll,
                auto_fo,
            )
            .await;
        });

        Ok(self.status())
    }

    pub async fn set_routing_mode(&self, mode: &str) -> Result<VpnStatus, String> {
        let normalized = match mode.trim().to_ascii_lowercase().as_str() {
            "global" => "global",
            "direct" => "direct",
            _ => "rule",
        };
        let (ctrl_port, ctrl_secret, force_reprobe) = {
            let rt = self.runtime.lock().unwrap_or_else(|p| p.into_inner());
            if rt.status.state != "connected" || rt.status.controller_port == 0 {
                return Err("VPN is not connected".into());
            }
            (
                rt.status.controller_port,
                rt.controller_secret.clone(),
                rt.force_reprobe.clone(),
            )
        };
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(3))
            .no_proxy()
            .build()
            .map_err(|e| e.to_string())?;
        let resp = client
            .patch(format!("http://127.0.0.1:{ctrl_port}/configs"))
            .bearer_auth(&ctrl_secret)
            .json(&json!({ "mode": normalized }))
            .send()
            .await
            .map_err(|e| e.to_string())?;
        if !resp.status().is_success() {
            return Err(format!("Controller returned {}", resp.status()));
        }
        if normalized == "global" {
            let _ = client
                .put(format!("http://127.0.0.1:{ctrl_port}/proxies/GLOBAL"))
                .bearer_auth(&ctrl_secret)
                .json(&json!({ "name": "PROXY" }))
                .send()
                .await;
        }
        force_reprobe.store(true, Ordering::SeqCst);
        {
            let mut rt = self.runtime.lock().unwrap_or_else(|p| p.into_inner());
            rt.status.routing_mode = normalized.to_string();
            rt.status.exit_ip = None;
            Self::push_log(&mut rt, format!("Routing mode switched to {normalized}"));
        }
        Ok(self.status())
    }

    pub async fn select_server(&self, server_name: &str) -> Result<VpnStatus, String> {
        let (ctrl_port, ctrl_secret, routing_mode, force_reprobe) = {
            let rt = self.runtime.lock().unwrap_or_else(|p| p.into_inner());
            if rt.status.state != "connected" || rt.status.controller_port == 0 {
                return Err("VPN is not connected".into());
            }
            (
                rt.status.controller_port,
                rt.controller_secret.clone(),
                rt.status.routing_mode.clone(),
                rt.force_reprobe.clone(),
            )
        };
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(3))
            .no_proxy()
            .build()
            .map_err(|e| e.to_string())?;
        let resp = client
            .put(format!("http://127.0.0.1:{ctrl_port}/proxies/PROXY"))
            .bearer_auth(&ctrl_secret)
            .json(&json!({ "name": server_name }))
            .send()
            .await
            .map_err(|e| e.to_string())?;
        if !resp.status().is_success() {
            return Err(format!("Controller returned {}", resp.status()));
        }
        if routing_mode == "global" {
            let _ = client
                .put(format!("http://127.0.0.1:{ctrl_port}/proxies/GLOBAL"))
                .bearer_auth(&ctrl_secret)
                .json(&json!({ "name": "PROXY" }))
                .send()
                .await;
        }
        let resolved_now = resolve_group_now(
            &client,
            &format!("http://127.0.0.1:{ctrl_port}"),
            &ctrl_secret,
            server_name,
        )
        .await;
        force_reprobe.store(true, Ordering::SeqCst);
        {
            let mut rt = self.runtime.lock().unwrap_or_else(|p| p.into_inner());
            rt.status.server_name = Some(server_name.to_string());
            rt.status.resolved_server = resolved_now;
            if let Some(found) = rt.status.available_servers.iter().find(|s| s.name == server_name) {
                rt.status.server_protocol = Some(found.protocol.clone());
            } else if server_name == AUTO_BEST_GROUP || server_name == AUTO_FALLBACK_GROUP {
                rt.status.server_protocol = Some("auto".into());
            }
            rt.status.ping_ms = None;
            rt.status.exit_ip = None;
            Self::push_log(&mut rt, format!("Switched active server to {server_name}"));
        }
        Ok(self.status())
    }

    pub async fn ping_all_servers(&self, candidates: Vec<VpnServerOption>) -> Vec<VpnPingResult> {
        let (connected, ctrl_port, ctrl_secret) = {
            let rt = self.runtime.lock().unwrap_or_else(|p| p.into_inner());
            (
                rt.status.state == "connected" && rt.status.controller_port > 0,
                rt.status.controller_port,
                rt.controller_secret.clone(),
            )
        };

        let sem = Arc::new(Semaphore::new(8));
        let client = Arc::new(
            reqwest::Client::builder()
                .timeout(Duration::from_secs(4))
                .no_proxy()
                .build()
                .unwrap_or_default(),
        );
        let ctrl_base = format!("http://127.0.0.1:{ctrl_port}");
        let mut handles = Vec::with_capacity(candidates.len());

        for srv in candidates {
            let permit = sem.clone();
            let cl = client.clone();
            let base = ctrl_base.clone();
            let sec = ctrl_secret.clone();
            handles.push(tokio::spawn(async move {
                let _guard = permit.acquire().await.ok();
                let ping_ms = if connected {
                    probe_controller_delay(&cl, &base, &sec, &srv.name).await
                } else if !srv.host.is_empty() && srv.port > 0 {
                    probe_server_disconnected(&srv).await
                } else {
                    None
                };
                let ok = ping_ms.is_some();
                let grade = match ping_ms {
                    Some(ms) if ms <= 180 => "A+",
                    Some(ms) if ms <= 380 => "A",
                    Some(ms) if ms <= 750 => "B",
                    Some(_) => "C",
                    None => "F",
                }
                .to_string();
                VpnPingResult {
                    name: srv.name,
                    protocol: srv.protocol,
                    group: srv.group,
                    ping_ms,
                    ok,
                    grade,
                }
            }));
        }

        let mut results = Vec::new();
        for h in handles {
            if let Ok(r) = h.await {
                results.push(r);
            }
        }
        results.sort_by(|a, b| {
            b.ok.cmp(&a.ok).then_with(|| {
                a.ping_ms
                    .unwrap_or(99999)
                    .cmp(&b.ping_ms.unwrap_or(99999))
            })
        });
        results
    }

    fn controller_creds(&self) -> Result<(u16, String, u16, String, String, Arc<AtomicBool>), String> {
        let rt = self.runtime.lock().unwrap_or_else(|p| p.into_inner());
        if rt.status.state != "connected" || rt.status.controller_port == 0 {
            return Err("VPN is not connected".into());
        }
        Ok((
            rt.status.controller_port,
            rt.controller_secret.clone(),
            rt.status.mixed_port,
            rt.status.server_name.clone().unwrap_or_else(|| AUTO_BEST_GROUP.into()),
            rt.status.routing_mode.clone(),
            rt.force_reprobe.clone(),
        ))
    }

    pub async fn get_connections(&self) -> Result<Value, String> {
        let (ctrl_port, ctrl_secret, _, _, _, _) = self.controller_creds()?;
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(3))
            .no_proxy()
            .build()
            .map_err(|e| e.to_string())?;
        let resp = client
            .get(format!("http://127.0.0.1:{ctrl_port}/connections"))
            .bearer_auth(&ctrl_secret)
            .send()
            .await
            .map_err(|e| e.to_string())?;
        if !resp.status().is_success() {
            return Err(format!("Controller returned {}", resp.status()));
        }
        let mut val = resp.json::<Value>().await.map_err(|e| e.to_string())?;
        if let Some(arr) = val.get_mut("connections").and_then(|v| v.as_array_mut()) {
            if arr.len() > 120 {
                arr.truncate(120);
            }
        }
        Ok(val)
    }

    pub async fn close_connections(&self, id: Option<&str>) -> Result<(), String> {
        let (ctrl_port, ctrl_secret, _, _, _, _) = self.controller_creds()?;
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(3))
            .no_proxy()
            .build()
            .map_err(|e| e.to_string())?;
        let url = match id.map(str::trim).filter(|s| !s.is_empty()) {
            Some(cid) => format!("http://127.0.0.1:{ctrl_port}/connections/{}", url_encode_segment(cid)),
            None => format!("http://127.0.0.1:{ctrl_port}/connections"),
        };
        let resp = client
            .delete(&url)
            .bearer_auth(&ctrl_secret)
            .send()
            .await
            .map_err(|e| e.to_string())?;
        if !resp.status().is_success() {
            return Err(format!("Controller returned {}", resp.status()));
        }
        let mut rt = self.runtime.lock().unwrap_or_else(|p| p.into_inner());
        if id.is_none() {
            rt.status.active_connections_count = 0;
            Self::push_log(&mut rt, "Closed all active VPN connections.");
        } else {
            Self::push_log(&mut rt, format!("Closed connection {}", id.unwrap_or("")));
        }
        Ok(())
    }

    pub async fn flush_fakeip_dns(&self) -> Result<(), String> {
        let (ctrl_port, ctrl_secret, _, _, _, _) = self.controller_creds()?;
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(3))
            .no_proxy()
            .build()
            .map_err(|e| e.to_string())?;
        let resp = client
            .post(format!("http://127.0.0.1:{ctrl_port}/cache/fakeip/flush"))
            .bearer_auth(&ctrl_secret)
            .send()
            .await
            .map_err(|e| e.to_string())?;
        if !resp.status().is_success() {
            return Err(format!("Controller returned {}", resp.status()));
        }
        let mut rt = self.runtime.lock().unwrap_or_else(|p| p.into_inner());
        Self::push_log(&mut rt, "Flushed Mihomo Fake-IP DNS cache.");
        Ok(())
    }

    pub async fn recheck_now(&self) -> Result<VpnStatus, String> {
        let (ctrl_port, ctrl_secret, mixed_port, server_name, routing_mode, force_reprobe) =
            self.controller_creds()?;
        force_reprobe.store(true, Ordering::SeqCst);
        let ctrl_base = format!("http://127.0.0.1:{ctrl_port}");
        let ctrl_client = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .no_proxy()
            .build()
            .map_err(|e| e.to_string())?;
        let proxy_client = reqwest::Proxy::all(format!("http://127.0.0.1:{mixed_port}"))
            .ok()
            .and_then(|p| {
                reqwest::Client::builder()
                    .proxy(p)
                    .timeout(Duration::from_secs(5))
                    .build()
                    .ok()
            });

        let delay_fut = async {
            if routing_mode == "direct" {
                None
            } else {
                probe_controller_delay(&ctrl_client, &ctrl_base, &ctrl_secret, &server_name).await
            }
        };
        let resolved_fut = resolve_group_now(&ctrl_client, &ctrl_base, &ctrl_secret, &server_name);
        let ip_fut = async {
            if let Some(ref pc) = proxy_client {
                fetch_exit_ip_via_proxy(pc).await
            } else {
                None
            }
        };
        let (ping_ms, resolved_now, ip_info) = tokio::join!(delay_fut, resolved_fut, ip_fut);

        {
            let mut rt = self.runtime.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(ms) = ping_ms {
                rt.status.ping_ms = Some(ms);
                rt.status.health_grade = compute_health_grade(Some(ms), 0);
            }
            if resolved_now.is_some() {
                rt.status.resolved_server = resolved_now;
            }
            if let Some((ip, loc, warp)) = ip_info {
                rt.status.exit_ip = Some(ip);
                rt.status.exit_country = loc;
                rt.status.warp_status = warp;
            }
            Self::push_log(&mut rt, "Manual re-probe completed (ping + exit IP).");
        }
        Ok(self.status())
    }
}

async fn probe_controller_delay(
    client: &reqwest::Client,
    ctrl_base: &str,
    secret: &str,
    proxy_name: &str,
) -> Option<u64> {
    let encoded_name = url_encode_segment(proxy_name);
    let url = format!(
        "{ctrl_base}/proxies/{encoded_name}/delay?timeout=5000&url=http://www.gstatic.com/generate_204"
    );
    let resp = client.get(&url).bearer_auth(secret).send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let val = resp.json::<Value>().await.ok()?;
    val.get("delay").and_then(|v| v.as_u64()).filter(|&d| d > 0)
}

pub async fn find_fastest_delay_urls(
    client: &reqwest::Client,
    targets: Vec<(String, String)>,
) -> Option<(String, u64)> {
    let mut set = tokio::task::JoinSet::new();
    for (name, url) in targets {
        let c = client.clone();
        set.spawn(async move {
            let resp = c.get(&url).send().await.ok()?;
            if !resp.status().is_success() {
                return None;
            }
            let val = resp.json::<Value>().await.ok()?;
            let ms = val.get("delay").and_then(|v| v.as_u64()).filter(|&d| d > 0)?;
            Some((name, ms))
        });
    }
    let mut best: Option<(String, u64)> = None;
    while let Some(res) = set.join_next().await {
        if let Ok(Some((name, ms))) = res {
            if best.as_ref().map(|(_, b)| ms < *b).unwrap_or(true) {
                best = Some((name, ms));
            }
        }
    }
    best
}

async fn find_fastest_live_proxy(
    client: &reqwest::Client,
    ctrl_base: &str,
    secret: &str,
    servers: &[VpnServerOption],
    exclude_name: &str,
) -> Option<(String, u64)> {
    let mut set = tokio::task::JoinSet::new();
    for srv in servers.iter().filter(|s| s.name != exclude_name).take(8) {
        let c = client.clone();
        let base = ctrl_base.to_string();
        let sec = secret.to_string();
        let name = srv.name.clone();
        set.spawn(async move {
            let ms = probe_controller_delay(&c, &base, &sec, &name).await?;
            Some((name, ms))
        });
    }
    let mut best: Option<(String, u64)> = None;
    while let Some(res) = set.join_next().await {
        if let Ok(Some((name, ms))) = res {
            if best.as_ref().map(|(_, b)| ms < *b).unwrap_or(true) {
                best = Some((name, ms));
            }
        }
    }
    best
}

async fn probe_server_disconnected(srv: &VpnServerOption) -> Option<u64> {
    let p = srv.protocol.trim().to_ascii_lowercase();
    if matches!(p.as_str(), "hysteria2" | "hysteria2x" | "hysteria" | "tuic") {
        return probe_quic(&srv.host, srv.port, 2200).await.ok();
    }
    if p == "masque" {
        if srv.name.contains("(H3)") {
            if let Ok(ms) = probe_quic(&srv.host, srv.port, 2200).await {
                return Some(ms);
            }
        }
        let sni = if srv.sni.trim().is_empty() {
            "consumer-masque.cloudflareclient.com"
        } else {
            srv.sni.trim()
        };
        let res = probe_tls_sni_handshake(&srv.host, srv.port, sni, 2200).await;
        return if res["ok"].as_bool().unwrap_or(false) {
            res["rtt_ms"].as_u64()
        } else {
            None
        };
    }
    if matches!(p.as_str(), "socks5" | "socks" | "http") {
        let res = probe_psiphon_endpoint(&srv.host, srv.port, &p, 4500).await;
        return if res.ok { res.http_204_ms } else { None };
    }
    if p == "wireguard" {
        return probe_quic(&srv.host, srv.port, 1800).await.ok();
    }
    // TCP protocols (vless, vmess, trojan, ss, shadowsocks, http, https): direct TCP RTT
    let addr_target = format!("{}:{}", srv.host.trim(), srv.port);
    let timeout_ms = if crate::latency::is_harsh_network_mode() {
        3400
    } else {
        2200
    };
    let direct_bypass = crate::latency::is_direct_probe_bypass();
    let t0 = Instant::now();
    if crate::latency::connect_tcp_probe(&addr_target, timeout_ms, direct_bypass)
        .await
        .is_ok()
    {
        return Some(t0.elapsed().as_millis().max(1) as u64);
    }
    None
}

async fn resolve_group_now(
    client: &reqwest::Client,
    ctrl_base: &str,
    secret: &str,
    proxy_name: &str,
) -> Option<String> {
    if proxy_name != AUTO_BEST_GROUP && proxy_name != AUTO_FALLBACK_GROUP {
        return None;
    }
    let encoded = url_encode_segment(proxy_name);
    let resp = client
        .get(format!("{ctrl_base}/proxies/{encoded}"))
        .bearer_auth(secret)
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let val = resp.json::<Value>().await.ok()?;
    val.get("now")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

pub async fn fetch_exit_ip_from_urls(
    pc: &reqwest::Client,
    urls: &[String],
) -> Option<(String, Option<String>, Option<String>)> {
    let mut set = tokio::task::JoinSet::new();
    for u in urls {
        let c = pc.clone();
        let url = u.clone();
        set.spawn(async move {
            let resp = c.get(&url).send().await.ok()?;
            if !resp.status().is_success() {
                return None;
            }
            let txt = resp.text().await.ok()?;
            if txt.contains("ip=") && txt.contains("loc=") {
                let mut ip = None;
                let mut loc = None;
                let mut warp = None;
                for line in txt.lines() {
                    if let Some(v) = line.strip_prefix("ip=") {
                        ip = Some(v.trim().to_string());
                    } else if let Some(v) = line.strip_prefix("loc=") {
                        loc = Some(v.trim().to_string());
                    } else if let Some(v) = line.strip_prefix("warp=") {
                        warp = Some(v.trim().to_string());
                    }
                }
                if let Some(ip_val) = ip.filter(|s| !s.is_empty()) {
                    return Some((ip_val, loc, warp));
                }
            }
            if let Ok(val) = serde_json::from_str::<Value>(&txt) {
                if let Some(ip_val) = val.get("ip").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
                    let cc = val.get("country_code").and_then(|v| v.as_str()).map(|s| s.to_string());
                    return Some((ip_val.to_string(), cc, None));
                }
            }
            None
        });
    }
    while let Some(res) = set.join_next().await {
        if let Ok(Some(found)) = res {
            set.abort_all();
            return Some(found);
        }
    }
    None
}

async fn fetch_exit_ip_via_proxy(pc: &reqwest::Client) -> Option<(String, Option<String>, Option<String>)> {
    let urls = vec![
        "https://www.cloudflare.com/cdn-cgi/trace".to_string(),
        "https://ipwho.is/".to_string(),
        "https://api.ipify.org?format=json".to_string(),
    ];
    fetch_exit_ip_from_urls(pc, &urls).await
}

async fn poll_vpn_telemetry(
    rt_arc: Arc<Mutex<VpnRuntime>>,
    stop_flag: Arc<AtomicBool>,
    force_reprobe: Arc<AtomicBool>,
    ctrl_port: u16,
    ctrl_secret: String,
    mixed_port: u16,
    initial_server: String,
    servers: Vec<VpnServerOption>,
    auto_failover: bool,
) {
    let ctrl_client = reqwest::Client::builder()
        .timeout(Duration::from_secs(3))
        .no_proxy()
        .build()
        .unwrap_or_default();
    let proxy_client = reqwest::Proxy::all(format!("http://127.0.0.1:{mixed_port}"))
        .ok()
        .and_then(|p| {
            reqwest::Client::builder()
                .proxy(p)
                .timeout(Duration::from_secs(5))
                .build()
                .ok()
        });

    let ctrl_base = format!("http://127.0.0.1:{ctrl_port}");
    let mut prev_up: u64 = 0;
    let mut prev_down: u64 = 0;
    let mut tick: u64 = 0;
    let mut active_server = initial_server;
    let mut fail_streak: u32 = 0;

    while !stop_flag.load(Ordering::SeqCst) {
        let routing_mode_now: String;
        let mut exited_cleanup: Option<(Option<SystemProxySnapshot>, Option<PathBuf>)> = None;
        {
            let mut rt = rt_arc.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(child) = rt.child.as_mut() {
                if let Ok(Some(exit_st)) = child.try_wait() {
                    let snap = rt.proxy_snapshot.take();
                    let dd = rt.data_dir.take();
                    rt.child = None;
                    rt.job_object = None;
                    rt.status.state = "error".into();
                    rt.status.health_state = "failed".into();
                    rt.status.engine_alive = false;
                    rt.status.engine_pid = None;
                    rt.status.job_object_active = false;
                    rt.status.error = Some(format!("Mihomo exited unexpectedly ({exit_st})"));
                    VpnManager::push_log(&mut rt, format!("Mihomo exited unexpectedly ({exit_st})"));
                    exited_cleanup = Some((snap, dd));
                }
            } else {
                break;
            }
            if exited_cleanup.is_some() {
                routing_mode_now = String::new();
            } else {
                if let Some(srv) = rt.status.server_name.clone() {
                    active_server = srv;
                }
                routing_mode_now = rt.status.routing_mode.clone();
            }
        }
        // Perform blocking proxy restoration & file cleanup outside the Mutex lock
        if let Some((snap, dd)) = exited_cleanup {
            if let Some(s) = snap {
                if let Some(ref d) = dd {
                    if let Some(rec) = load_proxy_guard(d) {
                        let current = read_windows_system_proxy_snapshot();
                        let plan = compute_proxy_restore_plan(&rec, &current);
                        let _ = apply_proxy_restore_plan(&plan);
                    } else {
                        let _ = crate::win_native::restore_windows_system_proxy(&s);
                    }
                } else {
                    let _ = crate::win_native::restore_windows_system_proxy(&s);
                }
            }
            if let Some(d) = dd {
                clear_proxy_guard(&d);
            }
            crate::win_native::invalidate_physical_egress_cache();
            break;
        }

        let immediate = force_reprobe.swap(false, Ordering::SeqCst);

        // Poll /connections for uploadTotal/downloadTotal
        if let Ok(resp) = ctrl_client
            .get(format!("{ctrl_base}/connections"))
            .bearer_auth(&ctrl_secret)
            .send()
            .await
        {
            if let Ok(val) = resp.json::<Value>().await {
                let up = val.get("uploadTotal").and_then(|v| v.as_u64()).unwrap_or(prev_up);
                let down = val.get("downloadTotal").and_then(|v| v.as_u64()).unwrap_or(prev_down);
                let conn_cnt = val
                    .get("connections")
                    .and_then(|v| v.as_array())
                    .map(|a| a.len())
                    .unwrap_or(0);
                let up_bps = up.saturating_sub(prev_up) / 2;
                let down_bps = down.saturating_sub(prev_down) / 2;
                prev_up = up;
                prev_down = down;
                let mut rt = rt_arc.lock().unwrap_or_else(|p| p.into_inner());
                rt.status.up_total = up;
                rt.status.down_total = down;
                rt.status.up_bps = up_bps;
                rt.status.down_bps = down_bps;
                rt.status.active_connections_count = conn_cnt;
                if rt.status.traffic_history.len() >= 30 {
                    rt.status.traffic_history.remove(0);
                }
                rt.status.traffic_history.push((down_bps, up_bps));
            }
        }

        // Update resolved_server if active_server is an auto group
        if immediate || tick % 2 == 0 {
            let now_srv = resolve_group_now(&ctrl_client, &ctrl_base, &ctrl_secret, &active_server).await;
            let mut rt = rt_arc.lock().unwrap_or_else(|p| p.into_inner());
            rt.status.resolved_server = now_srv;
        }

        // Poll 204 delay every 6 seconds (or immediately on switch) + Self-Healing Failover Watchdog
        if routing_mode_now != "direct" && (immediate || tick % 3 == 0) {
            if let Some(delay) = probe_controller_delay(&ctrl_client, &ctrl_base, &ctrl_secret, &active_server).await {
                fail_streak = 0;
                let mut rt = rt_arc.lock().unwrap_or_else(|p| p.into_inner());
                rt.status.ping_ms = Some(delay);
                rt.status.health_grade = compute_health_grade(Some(delay), fail_streak);
            } else {
                fail_streak += 1;
                {
                    let mut rt = rt_arc.lock().unwrap_or_else(|p| p.into_inner());
                    rt.status.health_grade = compute_health_grade(rt.status.ping_ms, fail_streak);
                }
                if auto_failover && fail_streak >= 3 && servers.len() > 1 {
                    if let Some((best_srv, best_ms)) = find_fastest_live_proxy(
                        &ctrl_client,
                        &ctrl_base,
                        &ctrl_secret,
                        &servers,
                        &active_server,
                    )
                    .await
                    {
                        let _ = ctrl_client
                            .put(format!("{ctrl_base}/proxies/PROXY"))
                            .bearer_auth(&ctrl_secret)
                            .json(&json!({ "name": best_srv }))
                            .send()
                            .await;
                        if routing_mode_now == "global" {
                            let _ = ctrl_client
                                .put(format!("{ctrl_base}/proxies/GLOBAL"))
                                .bearer_auth(&ctrl_secret)
                                .json(&json!({ "name": "PROXY" }))
                                .send()
                                .await;
                        }
                        active_server = best_srv.clone();
                        fail_streak = 0;
                        let mut rt = rt_arc.lock().unwrap_or_else(|p| p.into_inner());
                        rt.status.server_name = Some(best_srv.clone());
                        rt.status.resolved_server = None;
                        rt.status.ping_ms = Some(best_ms);
                        rt.status.failover_count += 1;
                        rt.status.health_grade = compute_health_grade(Some(best_ms), 0);
                        VpnManager::push_log(
                            &mut rt,
                            format!("Watchdog auto-failover -> {best_srv} ({best_ms}ms)"),
                        );
                    }
                }
            }
        }

        // Poll exit IP via multi-provider lookup every 14 seconds (or first tick / switch)
        if (immediate || tick == 1 || tick % 7 == 0) && proxy_client.is_some() {
            if let Some(ref pc) = proxy_client {
                if let Some((ip, loc, warp)) = fetch_exit_ip_via_proxy(pc).await {
                    let mut rt = rt_arc.lock().unwrap_or_else(|p| p.into_inner());
                    rt.status.exit_ip = Some(ip);
                    rt.status.exit_country = loc;
                    rt.status.warp_status = warp;
                }
            }
        }

        tick += 1;
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

fn url_encode_segment(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.as_bytes() {
        match *b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(*b as char);
            }
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

fn pick_free_local_port() -> Option<u16> {
    let l = TcpListener::bind("127.0.0.1:0").ok()?;
    Some(l.local_addr().ok()?.port())
}

fn pick_available_mixed_port(preferred: u16) -> u16 {
    if TcpListener::bind(("127.0.0.1", preferred)).is_ok() {
        return preferred;
    }
    for offset in 1..=50u16 {
        if let Some(cand) = preferred.checked_add(offset) {
            if TcpListener::bind(("127.0.0.1", cand)).is_ok() {
                return cand;
            }
        }
    }
    pick_free_local_port().unwrap_or(preferred)
}

pub struct BuiltVpnConfig {
    pub yaml: String,
    pub controller_secret: String,
    pub selected_server: String,
    pub selected_protocol: String,
    pub chain_active: bool,
    pub chain_summary: Option<String>,
    pub servers: Vec<VpnServerOption>,
    pub exit_pin_active: bool,
    pub exit_pin_country: Option<String>,
    pub exit_pin_target: Option<String>,
    pub exit_pin_status: String,
    pub exit_pin_notice: Option<String>,
    pub adblock_active: bool,
    pub sni_spoof_active: bool,
    pub chain_preset: String,
    pub chain_hops: Vec<String>,
    pub tun_stack: String,
    pub tun_mtu: u16,
    pub strict_route: bool,
}

struct NodeCandidate {
    name: String,
    protocol: String,
    group: String,
    host: String,
    port: u16,
    country_code: String,
    flag: String,
    region: String,
    sni: String,
    yaml_without_dialer: String,
    build_chained_yaml: Box<dyn Fn(&str, &str) -> String + Send>,
}

pub fn build_vpn_clash_config(
    key: Option<&MasqueKey>,
    lantern: &LanternPayload,
    custom_nodes: &[CustomNode],
    mixed_settings: &MixedSettings,
    req: &VpnConnectRequest,
    mode: &str,
    routing_mode: &str,
    mixed_port: u16,
    ctrl_port: u16,
) -> Result<BuiltVpnConfig, (String, Option<String>)> {
    build_vpn_clash_config_with_options(
        key,
        lantern,
        custom_nodes,
        mixed_settings,
        req,
        mode,
        routing_mode,
        mixed_port,
        ctrl_port,
        15353,
        false,
    )
}

pub fn build_vpn_clash_config_with_options(
    key: Option<&MasqueKey>,
    lantern: &LanternPayload,
    custom_nodes: &[CustomNode],
    mixed_settings: &MixedSettings,
    req: &VpnConnectRequest,
    mode: &str,
    routing_mode: &str,
    mixed_port: u16,
    ctrl_port: u16,
    dns_port: u16,
    geoip_available: bool,
) -> Result<BuiltVpnConfig, (String, Option<String>)> {
    let mut candidates: Vec<NodeCandidate> = Vec::new();
    let mut used_names = std::collections::HashSet::new();
    let mut unique_name = |raw: String| -> String {
        let mut base = raw.trim().to_string();
        if base.is_empty() {
            base = "Server".into();
        }
        if used_names.insert(base.clone()) {
            return base;
        }
        let mut idx = 2usize;
        loop {
            let cand = format!("{base} #{idx}");
            if used_names.insert(cand.clone()) {
                return cand;
            }
            idx += 1;
        }
    };

    // 1. MASQUE nodes (respect full count 1..=10 & pinned_endpoints)
    let valid_masque_key = key.filter(|k| !crate::win_native::is_dpapi_ciphertext(&k.private_key));
    if let Some(k) = valid_masque_key {
        let nodes = resolve_nodes(&mixed_settings.masque);
        let total = nodes.len().max(1);
        let mode_lbl = if mixed_settings.masque.l4 {
            "H3-L4"
        } else if mixed_settings.masque.mode.eq_ignore_ascii_case("h3") {
            "H3"
        } else {
            "H2"
        };
        for (i, node) in nodes.into_iter().enumerate() {
            let sni = sni_for_index(&mixed_settings.masque.sni, i, total);
            let is_pinned = node.prefix.to_ascii_lowercase().contains("pinned");
            let name = if is_pinned {
                unique_name(format!("MASQUE-{} · Pinned {}:{} ({mode_lbl})", i + 1, node.server, node.port))
            } else {
                unique_name(format!("MASQUE-{} · {}:{} ({mode_lbl})", i + 1, node.server, node.port))
            };
            let (cc, flag, region) = infer_country_from_text(&node.prefix)
                .unwrap_or_else(|| (String::new(), "☁️".into(), "global".into()));
            let k_c = k.clone();
            let ms_c = mixed_settings.masque.clone();
            let node_c = node.clone();
            let sni_c = sni.clone();
            let yaml_plain = build_clash_masque_proxy_yaml(&k_c, &ms_c, &node_c, &name, &sni_c, None);
            candidates.push(NodeCandidate {
                name,
                protocol: "masque".into(),
                group: "MASQUE".into(),
                host: node.server.clone(),
                port: node.port.parse::<u16>().unwrap_or(443),
                country_code: cc,
                flag,
                region,
                sni,
                yaml_without_dialer: yaml_plain,
                build_chained_yaml: Box::new(move |cname, dialer| {
                    build_clash_masque_proxy_yaml(&k_c, &ms_c, &node_c, cname, &sni_c, Some(dialer))
                }),
            });
        }
    }

    // 2. Custom nodes (all enabled, including aether:// MASQUE, SubChain entry_proxy, http/https/vless/vmess/trojan/ss/hy2/hy/tuic/wg/socks5)
    for c in custom_nodes.iter().filter(|n| n.enabled) {
        if let Some(ob) = &c.parsed_outbound {
            let clean_lbl = crate::lantern::strip_at_handle(&c.name);
            let lbl = if clean_lbl.is_empty() { c.name.as_str() } else { clean_lbl.as_str() };

            // Case A: aether:// MASQUE URI node
            if ob.get("type").and_then(|t| t.as_str()) == Some("aether_masque") {
                if let Some(k) = valid_masque_key {
                    let mut ms_a = mixed_settings.masque.clone();
                    let tr = ob.get("transport").and_then(|v| v.as_str()).unwrap_or("h2");
                    ms_a.mode = if tr.eq_ignore_ascii_case("h3") { "h3".into() } else { "h2".into() };
                    ms_a.l4 = false;
                    let eff_sni = ob
                        .get("sni")
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.trim().is_empty())
                        .unwrap_or("chatgpt.com")
                        .to_string();
                    ms_a.sni = eff_sni.clone();
                    if let Some(fp) = ob.get("fingerprint").and_then(|v| v.as_str()) {
                        ms_a.fingerprint = fp.to_string();
                    }
                    if let Some(ipm) = ob.get("ip_mode").and_then(|v| v.as_str()) {
                        ms_a.with_v6 = !ipm.eq_ignore_ascii_case("v4");
                    }
                    let node_a = crate::masque::data::MasqueNode {
                        server: c.host.clone(),
                        port: c.port.to_string(),
                        prefix: "Aether".into(),
                        suffix: eff_sni.clone(),
                    };
                    let name = unique_name(format!("Aether | {lbl}"));
                    let k_c = k.clone();
                    let ms_c = ms_a.clone();
                    let node_c = node_a.clone();
                    let sni_c = eff_sni.clone();
                    let yaml_plain = build_clash_masque_proxy_yaml(&k_c, &ms_c, &node_c, &name, &sni_c, None);
                    candidates.push(NodeCandidate {
                        name,
                        protocol: "masque".into(),
                        group: "MASQUE".into(),
                        host: c.host.clone(),
                        port: c.port,
                        country_code: String::new(),
                        flag: "🛡️".into(),
                        region: "global".into(),
                        sni: eff_sni,
                        yaml_without_dialer: yaml_plain,
                        build_chained_yaml: Box::new(move |cname, dialer| {
                            build_clash_masque_proxy_yaml(&k_c, &ms_c, &node_c, cname, &sni_c, Some(dialer))
                        }),
                    });
                }
                continue;
            }

            // Case B: Standard custom / Regional / SubChain node
            let resolved_dialer: Option<String> = c
                .entry_proxy
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("direct"))
                .and_then(|ep| {
                    if is_loopback_host(&c.host) {
                        return None;
                    }
                    if ep.eq_ignore_ascii_case("AUTO:MASQUE-H2") || ep.eq_ignore_ascii_case("AUTO:MASQUE") {
                        candidates
                            .iter()
                            .find(|cand| cand.group == "MASQUE")
                            .map(|cand| cand.name.clone())
                    } else {
                        candidates
                            .iter()
                            .find(|cand| cand.name == ep)
                            .map(|cand| cand.name.clone())
                    }
                });

            let is_regional = c.id.starts_with("reg-") || c.name.starts_with("Regional |");
            let is_subchain = resolved_dialer.is_some();
            let name = if is_regional {
                unique_name(lbl.to_string())
            } else if is_subchain {
                unique_name(format!("SubChain | {lbl}"))
            } else {
                unique_name(format!("Custom | {lbl}"))
            };
            if let Some(block) = outbound_to_clash_yaml(ob, &name, resolved_dialer.as_deref()) {
                let (cc, flag, region) = infer_country_from_text(&format!("{} {}", c.name, c.host))
                    .unwrap_or_else(|| (String::new(), "🌐".into(), "global".into()));
                let ob_c = ob.clone();
                candidates.push(NodeCandidate {
                    name,
                    protocol: c.protocol.clone(),
                    group: if is_regional {
                        "Regional".into()
                    } else if is_subchain {
                        "SubChain".into()
                    } else {
                        "Custom".into()
                    },
                    host: c.host.clone(),
                    port: c.port,
                    country_code: cc,
                    flag,
                    region,
                    sni: c.host.clone(),
                    yaml_without_dialer: block,
                    build_chained_yaml: Box::new(move |cname, dialer| {
                        outbound_to_clash_yaml(&ob_c, cname, Some(dialer)).unwrap_or_default()
                    }),
                });
            }
        }
    }

    // 3. Lantern entries (up to 60 from merged cache, preserving regional/country flags)
    for entry in lantern.entries.iter().take(60) {
        if entry.protocol.eq_ignore_ascii_case("samizdat") {
            continue;
        }
        if let Some(ob) = &entry.raw_outbound {
            let raw_label = if entry.name.trim().is_empty() {
                entry.tag.clone()
            } else {
                crate::lantern::strip_at_handle(entry.name.split('@').next().unwrap_or(&entry.name))
            };
            let label_final = if raw_label.is_empty() { entry.tag.clone() } else { raw_label };
            let name = unique_name(format!("Lantern | {label_final}"));
            if let Some(block) = outbound_to_clash_yaml(ob, &name, None) {
                let proto = ob.get("type").and_then(|v| v.as_str()).unwrap_or("lantern").to_string();
                let mut cc = entry.country_code.trim().to_ascii_uppercase();
                let mut flag = if !entry.flag.trim().is_empty() && entry.flag.trim() != "🌐" {
                    entry.flag.trim().to_string()
                } else {
                    flag_for_country(&cc)
                };
                let mut region = region_id_for_country(&cc);
                if cc.is_empty() {
                    if let Some((inf_cc, inf_flag, inf_reg)) = infer_country_from_text(&format!(
                        "{} {} {} {}",
                        entry.name, entry.country_name, entry.city, entry.host
                    )) {
                        cc = inf_cc;
                        flag = inf_flag;
                        region = inf_reg;
                    }
                }
                let ob_c = ob.clone();
                candidates.push(NodeCandidate {
                    name,
                    protocol: proto,
                    group: "Lantern".into(),
                    host: entry.host.clone(),
                    port: entry.port.parse::<u16>().unwrap_or(443),
                    country_code: cc,
                    flag,
                    region,
                    sni: entry.host.clone(),
                    yaml_without_dialer: block,
                    build_chained_yaml: Box::new(move |cname, dialer| {
                        outbound_to_clash_yaml(&ob_c, cname, Some(dialer)).unwrap_or_default()
                    }),
                });
            }
        }
    }

    // 4. Psiphon
    if mixed_settings.psiphon.enabled
        && !mixed_settings.psiphon.socks_host.trim().is_empty()
        && mixed_settings.psiphon.socks_port > 0
    {
        let ps_ob = build_psiphon_singbox_outbound(&mixed_settings.psiphon);
        let reg_up = mixed_settings.psiphon.region.trim().to_ascii_uppercase();
        let cc = if reg_up.len() == 2 && reg_up != "AUTO" {
            reg_up.clone()
        } else {
            String::new()
        };
        let flag = if cc.is_empty() { "🌀".into() } else { flag_for_country(&cc) };
        let region = region_id_for_country(&cc);
        let name = unique_name(format!("Psiphon | {flag} {}", psiphon_label(&mixed_settings.psiphon)));
        let ps_proto = if mixed_settings.psiphon.mode.trim().eq_ignore_ascii_case("local_http") {
            "http"
        } else {
            "socks5"
        };
        if let Some(block) = outbound_to_clash_yaml(&ps_ob, &name, None) {
            let ob_c = ps_ob.clone();
            candidates.push(NodeCandidate {
                name,
                protocol: ps_proto.into(),
                group: "Psiphon".into(),
                host: mixed_settings.psiphon.socks_host.clone(),
                port: mixed_settings.psiphon.socks_port,
                country_code: cc,
                flag,
                region,
                sni: String::new(),
                yaml_without_dialer: block,
                build_chained_yaml: Box::new(move |cname, dialer| {
                    outbound_to_clash_yaml(&ob_c, cname, Some(dialer)).unwrap_or_default()
                }),
            });
        }
    }

    if candidates.is_empty() {
        return Err((
            "No VPN servers available. Generate a MASQUE key, fetch Lantern servers, or add a Custom node first.".into(),
            Some("NO_SERVERS".into()),
        ));
    }

    let servers: Vec<VpnServerOption> = candidates
        .iter()
        .map(|c| VpnServerOption {
            name: c.name.clone(),
            protocol: c.protocol.clone(),
            group: c.group.clone(),
            host: c.host.clone(),
            port: c.port,
            country_code: c.country_code.clone(),
            flag: c.flag.clone(),
            region: c.region.clone(),
            sni: c.sni.clone(),
        })
        .collect();

    let mut proxy_blocks: Vec<String> = candidates.iter().map(|c| c.yaml_without_dialer.clone()).collect();
    let raw_proxy_names: Vec<String> = candidates.iter().map(|c| c.name.clone()).collect();
    let mut select_names: Vec<String> = Vec::new();

    let mut chain_active = false;
    let mut chain_summary = None;
    let mut chain_hops: Vec<String> = Vec::new();
    let chain_preset = match req.chain_preset.trim().to_ascii_lowercase().as_str() {
        "pre_chain" => "pre_chain".to_string(),
        "post_chain" => "post_chain".to_string(),
        "custom_3hop" => "custom_3hop".to_string(),
        _ => "custom_2hop".to_string(),
    };
    let req_srv = req.server_name.as_deref().map(str::trim).unwrap_or("");
    let mut selected_server = if req_srv.eq_ignore_ascii_case("auto") || req_srv.is_empty() {
        AUTO_BEST_GROUP.to_string()
    } else if req_srv == AUTO_BEST_GROUP || req_srv == AUTO_FALLBACK_GROUP || raw_proxy_names.iter().any(|p| p == req_srv) {
        req_srv.to_string()
    } else {
        AUTO_BEST_GROUP.to_string()
    };
    let mut selected_protocol = if selected_server == AUTO_BEST_GROUP || selected_server == AUTO_FALLBACK_GROUP {
        "auto".into()
    } else {
        candidates
            .iter()
            .find(|c| c.name == selected_server)
            .map(|c| c.protocol.clone())
            .unwrap_or_else(|| "proxy".into())
    };

    if req.chain_enabled {
        if chain_preset == "custom_3hop" {
            if candidates.len() < 3 {
                return Err((
                    "3-Hop Chain requires at least 3 distinct servers (Entry -> Relay -> Exit).".into(),
                    Some("CHAIN_SAME_SERVER".into()),
                ));
            }
            let front = req
                .chain_front_name
                .as_deref()
                .and_then(|f| candidates.iter().find(|c| c.name == f))
                .or_else(|| candidates.first());
            let mid = req
                .chain_mid_name
                .as_deref()
                .and_then(|m| candidates.iter().find(|c| c.name == m))
                .or_else(|| candidates.get(1));
            let exit = req
                .chain_exit_name
                .as_deref()
                .and_then(|e| candidates.iter().find(|c| c.name == e))
                .or_else(|| candidates.get(2));
            let (Some(f), Some(m), Some(e)) = (front, mid, exit) else {
                return Err((
                    "3-Hop Chain requires valid Entry, Relay, and Exit servers.".into(),
                    Some("CHAIN_SAME_SERVER".into()),
                ));
            };
            if f.name == m.name || m.name == e.name || f.name == e.name {
                return Err((
                    "3-Hop Chain Hop 1 (Entry), Hop 2 (Relay), and Hop 3 (Exit) must be three distinct servers.".into(),
                    Some("CHAIN_SAME_SERVER".into()),
                ));
            }
            if is_loopback_host(&m.host) || is_loopback_host(&e.host) {
                return Err((
                    "Cannot chain a remote hop into a local loopback (127.0.0.1) Relay or Exit server.".into(),
                    Some("CHAIN_LOOPBACK_EXIT".into()),
                ));
            }
            let relay_name = unique_name(format!("Relay | {} -> {}", f.name, m.name));
            let relay_block = (m.build_chained_yaml)(&relay_name, &f.name);
            let chain_name = unique_name(format!("Chain3 | {} -> {} -> {}", f.name, m.name, e.name));
            let chain_block = (e.build_chained_yaml)(&chain_name, &relay_name);
            if !relay_block.trim().is_empty() && !chain_block.trim().is_empty() {
                proxy_blocks.insert(0, relay_block);
                proxy_blocks.insert(0, chain_block);
                select_names.push(chain_name.clone());
                selected_server = chain_name;
                selected_protocol = format!("chain3:{}+{}+{}", f.protocol, m.protocol, e.protocol);
                chain_active = true;
                chain_summary = Some(format!("{} -> {} -> {}", f.name, m.name, e.name));
                chain_hops = vec![f.name.clone(), m.name.clone(), e.name.clone()];
            }
        } else {
            if candidates.len() < 2 {
                return Err((
                    "Chain VPN requires at least two distinct servers (Hop 1 Entry and Hop 2 Exit).".into(),
                    Some("CHAIN_SAME_SERVER".into()),
                ));
            }
            let (front, exit) = if chain_preset == "pre_chain" {
                let f = req
                    .chain_front_name
                    .as_deref()
                    .and_then(|n| candidates.iter().find(|c| c.name == n))
                    .filter(|c| c.group == "MASQUE")
                    .or_else(|| candidates.iter().find(|c| c.group == "MASQUE"))
                    .or_else(|| candidates.first());
                let e = req
                    .chain_exit_name
                    .as_deref()
                    .and_then(|n| candidates.iter().find(|c| c.name == n))
                    .filter(|c| f.map(|x| x.name != c.name).unwrap_or(true))
                    .or_else(|| {
                        candidates
                            .iter()
                            .find(|c| c.group != "MASQUE" && f.map(|x| x.name != c.name).unwrap_or(true))
                    })
                    .or_else(|| candidates.iter().find(|c| f.map(|x| x.name != c.name).unwrap_or(true)));
                (f, e)
            } else if chain_preset == "post_chain" {
                let f = req
                    .chain_front_name
                    .as_deref()
                    .and_then(|n| candidates.iter().find(|c| c.name == n))
                    .filter(|c| c.group != "MASQUE")
                    .or_else(|| candidates.iter().find(|c| c.group != "MASQUE"))
                    .or_else(|| candidates.first());
                let e = req
                    .chain_exit_name
                    .as_deref()
                    .and_then(|n| candidates.iter().find(|c| c.name == n))
                    .filter(|c| f.map(|x| x.name != c.name).unwrap_or(true))
                    .or_else(|| {
                        candidates
                            .iter()
                            .find(|c| c.group == "MASQUE" && f.map(|x| x.name != c.name).unwrap_or(true))
                    })
                    .or_else(|| candidates.iter().find(|c| f.map(|x| x.name != c.name).unwrap_or(true)));
                (f, e)
            } else {
                let f = req
                    .chain_front_name
                    .as_deref()
                    .and_then(|f| candidates.iter().find(|c| c.name == f))
                    .or_else(|| candidates.first());
                let e = req
                    .chain_exit_name
                    .as_deref()
                    .and_then(|e| candidates.iter().find(|c| c.name == e))
                    .or_else(|| candidates.get(1));
                (f, e)
            };

            let (Some(f), Some(e)) = (front, exit) else {
                return Err((
                    "Chain VPN requires valid Hop 1 (Entry) and Hop 2 (Exit) servers.".into(),
                    Some("CHAIN_SAME_SERVER".into()),
                ));
            };
            if f.name == e.name {
                return Err((
                    "Chain VPN Hop 1 (Entry) and Hop 2 (Exit) cannot be the same server.".into(),
                    Some("CHAIN_SAME_SERVER".into()),
                ));
            }
            if is_loopback_host(&e.host) {
                return Err((
                    "Cannot chain a remote Hop 1 into a local loopback Hop 2 (127.0.0.1). Select a remote server as Hop 2 or use Psiphon directly.".into(),
                    Some("CHAIN_LOOPBACK_EXIT".into()),
                ));
            }

            let chain_name = unique_name(format!("Chain | {} -> {}", f.name, e.name));
            let chain_block = (e.build_chained_yaml)(&chain_name, &f.name);
            if !chain_block.trim().is_empty() {
                proxy_blocks.insert(0, chain_block);
                select_names.push(chain_name.clone());
                selected_server = chain_name;
                selected_protocol = format!("chain:{}+{}", f.protocol, e.protocol);
                chain_active = true;
                chain_summary = Some(format!("{} -> {}", f.name, e.name));
                chain_hops = vec![f.name.clone(), e.name.clone()];
            }
        }
    }

    select_names.push(AUTO_BEST_GROUP.into());
    select_names.push(AUTO_FALLBACK_GROUP.into());
    select_names.extend(raw_proxy_names.clone());

    // Regional Pinned-Exit resolution across Custom + Lantern + Psiphon
    let effective_pin_country = req
        .exit_pin_country
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .or_else(|| {
            mixed_settings
                .exit_pin
                .country
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string())
        });
    let exit_pin_active = mixed_settings.exit_pin.enabled
        || req
            .exit_pin_country
            .as_deref()
            .map(|s| !s.trim().is_empty())
            .unwrap_or(false);

    let mut exit_pin_status = "off".to_string();
    let mut exit_pin_target: Option<String> = None;
    let mut exit_pin_notice: Option<String> = None;
    let mut pinned_group_yaml = String::new();
    let mut pin_rules: Vec<String> = Vec::new();
    let mut has_pinned_group = false;

    if exit_pin_active {
        let exit_pool: Vec<&NodeCandidate> = candidates
            .iter()
            .filter(|c| c.group != "MASQUE")
            .collect();
        let mut chosen_exit: Option<&NodeCandidate> = None;

        if let Some(ref pref_str) = effective_pin_country {
            let prefs = expand_country_preference(pref_str);
            let primary_cc = prefs.first().cloned().unwrap_or_default();
            if let Some(hit) = exit_pool
                .iter()
                .find(|c| !primary_cc.is_empty() && c.country_code.eq_ignore_ascii_case(&primary_cc))
                .copied()
            {
                chosen_exit = Some(hit);
                exit_pin_status = "matched_exact".into();
            } else if let Some(hit) = prefs.iter().skip(1).find_map(|sib| {
                exit_pool
                    .iter()
                    .find(|c| c.country_code.eq_ignore_ascii_case(sib))
                    .copied()
            }) {
                chosen_exit = Some(hit);
                exit_pin_status = "matched_region".into();
                exit_pin_notice = Some(format!(
                    "No {primary_cc} server in pool — using regional sibling {} ({}).",
                    hit.name, hit.country_code
                ));
            }
        }

        if chosen_exit.is_none() {
            if let Some(hit) = exit_pool
                .iter()
                .find(|c| is_google_friendly(&c.country_code))
                .copied()
                .or_else(|| exit_pool.first().copied())
            {
                chosen_exit = Some(hit);
                exit_pin_status = "fallback".into();
                if let Some(ref pref_str) = effective_pin_country {
                    exit_pin_notice = Some(format!(
                        "No verified {pref_str} server in pool yet (closest cached: {}) — click 'Discover {pref_str}' to scan real live servers.",
                        if hit.country_code.is_empty() { &hit.name } else { &hit.country_code }
                    ));
                }
            } else if let Some(m_hit) = candidates.first() {
                chosen_exit = Some(m_hit);
                exit_pin_status = "fallback".into();
                if let Some(ref pref_str) = effective_pin_country {
                    exit_pin_notice = Some(format!(
                        "No {pref_str} or non-MASQUE exit server cached — falling back to {}.",
                        m_hit.name
                    ));
                }
            } else {
                exit_pin_status = "missing".into();
            }
        }

        if let Some(ex) = chosen_exit {
            exit_pin_target = Some(ex.name.clone());
            let first_masque = candidates.iter().find(|c| c.group == "MASQUE");
            let mut pin_members: Vec<String> = Vec::new();
            if mixed_settings.exit_pin.via_masque
                && ex.group != "MASQUE"
                && !is_loopback_host(&ex.host)
            {
                if let Some(m_front) = first_masque {
                    let p_name = unique_name(format!("📌 Exit | {} -> {}", m_front.name, ex.name));
                    let p_block = (ex.build_chained_yaml)(&p_name, &m_front.name);
                    if !p_block.trim().is_empty() {
                        proxy_blocks.push(p_block);
                        pin_members.push(yaml_quote(&p_name));
                    }
                }
            }
            pin_members.push(yaml_quote(&ex.name));
            if !mixed_settings.exit_pin.strict {
                pin_members.push("\"PROXY\"".into());
            } else {
                pin_members.push("REJECT-DROP".into());
            }
            pinned_group_yaml = format!(
                "\n  - name: \"Pinned-Exit\"\n    type: fallback\n    url: \"http://www.gstatic.com/generate_204\"\n    interval: 120\n    proxies: [{}]",
                pin_members.join(", ")
            );
            for dom in pin_domains(&mixed_settings.exit_pin) {
                pin_rules.push(format!("  - DOMAIN-SUFFIX,{dom},Pinned-Exit"));
            }
            has_pinned_group = true;
        }
    }

    let allow_lan_bool = if req.allow_lan { "true" } else { "false" };
    let dns_listen_ip = if req.allow_lan { "0.0.0.0" } else { "127.0.0.1" };
    let has_v6 = mixed_settings.masque.with_v6 || candidates.iter().any(|c| c.host.contains(':'));
    let ipv6_bool = if has_v6 { "true" } else { "false" };

    let eff_tun_stack = match req
        .tun_stack
        .as_deref()
        .unwrap_or(mixed_settings.tunnel.tun_stack.as_str())
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "gvisor" => "gvisor".to_string(),
        "system" => "system".to_string(),
        _ => "mixed".to_string(),
    };
    let eff_tun_mtu = req.tun_mtu.unwrap_or(1500).clamp(1280, 9000);
    let eff_strict_route = req.strict_route.unwrap_or(true);

    let tun_block = if mode == "tun" {
        format!(
            r#"
tun:
  enable: true
  stack: {eff_tun_stack}
  mtu: {eff_tun_mtu}
  dns-hijack:
    - any:53
    - tcp://any:53
  auto-route: true
  strict-route: {eff_strict_route}
  endpoint-independent-nat: true
  auto-detect-interface: true
"#
        )
    } else {
        String::new()
    };

    let quoted_select = select_names
        .iter()
        .map(|n| yaml_quote(n))
        .collect::<Vec<_>>()
        .join(", ");
    let quoted_raw = raw_proxy_names
        .iter()
        .map(|n| yaml_quote(n))
        .collect::<Vec<_>>()
        .join(", ");

    // Build full Stealth AdBlock rules
    let mut rule_lines: Vec<String> = Vec::new();
    if mixed_settings.ad_block {
        let block_action = if mixed_settings.adblock.silent_drop && mixed_settings.adblock.mode != "strict" {
            "REJECT-DROP"
        } else {
            "REJECT"
        };
        if mixed_settings.adblock.anti_adblock_bypass && mixed_settings.adblock.mode != "strict" {
            for &d in ANTI_ADBLOCK_BAIT_DOMAINS {
                rule_lines.push(format!("  - DOMAIN,{d},PROXY"));
            }
        }
        for raw_w in &mixed_settings.adblock.custom_whitelist {
            let w = raw_w.trim().to_ascii_lowercase();
            if !w.is_empty() && !w.contains(',') {
                rule_lines.push(format!("  - DOMAIN-SUFFIX,{w},PROXY"));
            }
        }
        for d in [
            "doubleclick.net",
            "googlesyndication.com",
            "googleadservices.com",
            "adservice.google.com",
            "ads.yahoo.com",
            "adnxs.com",
            "taboola.com",
            "outbrain.com",
        ] {
            rule_lines.push(format!("  - DOMAIN-SUFFIX,{d},{block_action}"));
        }
        if mixed_settings.adblock.providers.iter().any(|p| p == "iran_persian_ads") {
            for &d in PERSIAN_AD_DOMAINS {
                rule_lines.push(format!("  - DOMAIN-SUFFIX,{d},{block_action}"));
            }
        }
        if mixed_settings.adblock.providers.iter().any(|p| p == "telemetry_spy") {
            for &d in TELEMETRY_DOMAINS {
                rule_lines.push(format!("  - DOMAIN-SUFFIX,{d},{block_action}"));
            }
        }
        for raw_b in &mixed_settings.adblock.custom_blacklist {
            let b = raw_b.trim().to_ascii_lowercase();
            if !b.is_empty() && !b.contains(',') {
                rule_lines.push(format!("  - DOMAIN-SUFFIX,{b},{block_action}"));
            }
        }
    }

    // Custom rules
    let blk_act = if mixed_settings.adblock.silent_drop && mixed_settings.adblock.mode != "strict" {
        "REJECT-DROP"
    } else {
        "REJECT"
    };
    for cr in &mixed_settings.custom_rules {
        if !cr.enabled {
            continue;
        }
        let val = cr.value.trim();
        if val.is_empty() || val.contains(',') || val.contains('\n') || val.contains('\r') {
            continue;
        }
        let action = match cr.action.as_str() {
            "direct" => "DIRECT",
            "block" => blk_act,
            "pinned_exit" => {
                if has_pinned_group {
                    "Pinned-Exit"
                } else {
                    "PROXY"
                }
            }
            _ => "PROXY",
        };
        let rule_type = match cr.match_type.as_str() {
            "domain" => "DOMAIN",
            "domain_keyword" => "DOMAIN-KEYWORD",
            "ip_cidr" => "IP-CIDR",
            _ => "DOMAIN-SUFFIX",
        };
        if rule_type == "IP-CIDR" {
            rule_lines.push(format!("  - {rule_type},{val},{action},no-resolve"));
        } else {
            rule_lines.push(format!("  - {rule_type},{val},{action}"));
        }
    }

    // Pinned-Exit domain rules
    rule_lines.extend(pin_rules);

    // Block QUIC if enabled
    if mixed_settings.block_quic {
        rule_lines.push("  - AND,((NETWORK,UDP),(DST-PORT,443)),REJECT-DROP".into());
    }

    // Private & Domestic IR bypass (in rule mode)
    if routing_mode != "global" {
        rule_lines.push("  - DOMAIN-SUFFIX,ir,DIRECT".into());
        for ir_dom in [
            "digikala.com",
            "aparat.com",
            "snapp.ir",
            "shaparak.ir",
            "torob.com",
            "divar.ir",
            "varzesh3.com",
            "bale.ai",
            "rubika.ir",
            "cafebazaar.ir",
            "alibaba.ir",
            "soft98.ir",
            "nobitex.ir",
            "arvancloud.ir",
        ] {
            rule_lines.push(format!("  - DOMAIN-SUFFIX,{ir_dom},DIRECT"));
        }
        if geoip_available {
            rule_lines.push("  - GEOIP,IR,DIRECT,no-resolve".into());
        }
    }
    for cidr in [
        "127.0.0.0/8",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
    ] {
        rule_lines.push(format!("  - IP-CIDR,{cidr},DIRECT,no-resolve"));
    }
    rule_lines.push("  - MATCH,PROXY".into());

    let controller_secret = generate_controller_secret();

    let mut yaml = format!(
        r#"mixed-port: {mixed_port}
allow-lan: {allow_lan_bool}
mode: {routing_mode}
log-level: info
ipv6: {ipv6_bool}
tcp-concurrent: true
unified-delay: true
external-controller: 127.0.0.1:{ctrl_port}
secret: "{controller_secret}"
{tun_block}
sniffer:
  enable: true
  parse-pure-ip: true
  override-destination: true
  sniff:
    HTTP:
      ports: [80, 8080-8880]
    TLS:
      ports: [443, 8443]
    QUIC:
      ports: [443, 8443]

dns:
  enable: true
  listen: {dns_listen_ip}:{dns_port}
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  fake-ip-filter:
    - "*.lan"
    - "*.local"
    - "*.arpa"
    - "*.ir"
    - "time.windows.com"
    - "time.apple.com"
    - "www.msftconnecttest.com"
    - "*.msftncsi.com"
    - "+.ntp.org"
    - "+.push.apple.com"
  respect-rules: true
  default-nameserver:
    - 1.1.1.1
    - 8.8.8.8
  proxy-server-nameserver:
    - system
    - 1.1.1.1
    - 8.8.8.8
    - https://1.1.1.1/dns-query
  nameserver:
    - https://1.1.1.1/dns-query
    - https://dns.google/dns-query
    - tls://1.1.1.1:853
  fallback:
    - https://dns.cloudflare.com/dns-query
    - tls://8.8.8.8:853

proxies:
{nodes}

proxy-groups:
  - name: "PROXY"
    type: select
    proxies: [{quoted_select}]
  - name: "{AUTO_BEST_GROUP}"
    type: url-test
    url: "http://www.gstatic.com/generate_204"
    interval: 120
    tolerance: 50
    lazy: false
    proxies: [{quoted_raw}]
  - name: "{AUTO_FALLBACK_GROUP}"
    type: fallback
    url: "http://www.gstatic.com/generate_204"
    interval: 60
    proxies: [{quoted_raw}]{pinned_group_yaml}

rules:
{rules}
"#,
        nodes = proxy_blocks.join("\n\n"),
        rules = rule_lines.join("\n"),
    );

    yaml = apply_sni_spoof_clash(yaml, &mixed_settings.sni_spoof);

    Ok(BuiltVpnConfig {
        yaml,
        controller_secret,
        selected_server,
        selected_protocol,
        chain_active,
        chain_summary,
        servers,
        exit_pin_active,
        exit_pin_country: effective_pin_country,
        exit_pin_target,
        exit_pin_status,
        exit_pin_notice,
        adblock_active: mixed_settings.ad_block,
        sni_spoof_active: mixed_settings.sni_spoof.enabled,
        chain_preset,
        chain_hops,
        tun_stack: eff_tun_stack,
        tun_mtu: eff_tun_mtu,
        strict_route: eff_strict_route,
    })
}

pub struct BuiltVpnXrayConfig {
    pub json: String,
    pub selected_name: String,
    pub selected_protocol: String,
    pub chain_summary: Option<String>,
    pub chain_hops: Vec<String>,
}

/// Compiles a complete Xray-core v26.x runtime JSON config supporting `system_proxy`, `tun`,
/// `local_only`, optional 2-hop `dialerProxy` chaining, Stealth AdBlock, and native `finalmask`.
pub fn build_vpn_xray_config(
    key: Option<&MasqueKey>,
    lantern: &LanternPayload,
    custom_nodes: &[CustomNode],
    mixed_settings: &MixedSettings,
    req: &VpnConnectRequest,
    mode: &str,
    routing_mode: &str,
    http_port: u16,
    socks_port: u16,
) -> Result<BuiltVpnXrayConfig, (String, Option<String>)> {
    let mut candidates: Vec<(String, String, Value)> = Vec::new();

    if let Some(k) = key {
        let mut ms = mixed_settings.masque.clone();
        if ms.sni.trim().is_empty() {
            ms.sni = "chatgpt.com".into();
        }
        let node = crate::masque::data::MasqueNode {
            prefix: "WARP".into(),
            server: "162.159.198.1".into(),
            port: "443".into(),
            suffix: "MASQUE".into(),
        };
        let dns_arr = vec!["1.1.1.1".to_string(), "1.0.0.1".to_string()];
        let ob = crate::masque::generator::build_xray_outbound(
            k,
            &ms,
            &node,
            "WARP-MASQUE",
            &ms.sni,
            &dns_arr,
        );
        candidates.push(("WARP-MASQUE".into(), "masque".into(), ob));
    }

    for cn in custom_nodes.iter().filter(|c| c.enabled) {
        if let Some(raw_ob) = &cn.parsed_outbound {
            if let Some(xob) = crate::mixed::singbox_to_xray_outbound_pub(raw_ob, &cn.name) {
                candidates.push((cn.name.clone(), cn.protocol.clone(), xob));
            }
        }
    }

    for entry in &lantern.entries {
        if let Some(raw_ob) = &entry.raw_outbound {
            let label = if entry.tag.trim().is_empty() {
                format!("{}:{}", entry.host, entry.port)
            } else {
                entry.tag.clone()
            };
            if let Some(xob) = crate::mixed::singbox_to_xray_outbound_pub(raw_ob, &label) {
                let proto = raw_ob
                    .get("type")
                    .and_then(|v| v.as_str())
                    .unwrap_or("proxy")
                    .to_string();
                candidates.push((label, proto, xob));
            }
        }
    }

    if candidates.is_empty() {
        return Err((
            "No Xray-core v26 compatible servers available (add VLESS, Hysteria2, MASQUE, Trojan, VMess, or SS).".into(),
            Some("NO_SERVERS".into()),
        ));
    }

    let pick_idx = req
        .server_name
        .as_deref()
        .and_then(|want| candidates.iter().position(|(n, _, _)| n == want))
        .unwrap_or(0);

    let (selected_name, selected_protocol, mut primary_ob) = candidates[pick_idx].clone();
    let mut outbounds: Vec<Value> = Vec::new();
    let mut chain_summary: Option<String> = None;
    let mut chain_hops: Vec<String> = vec![selected_name.clone()];

    if req.chain_enabled {
        if let Some(front_name) = req.chain_front_name.as_deref().filter(|s| !s.trim().is_empty()) {
            if front_name != selected_name {
                if let Some((_, _, front_ob)) = candidates.iter().find(|(n, _, _)| n == front_name) {
                    if let Some(ss) = primary_ob
                        .as_object_mut()
                        .and_then(|o| o.entry("streamSettings").or_insert_with(|| json!({})).as_object_mut())
                    {
                        ss.entry("sockopt")
                            .or_insert_with(|| json!({}))
                            .as_object_mut()
                            .map(|so| so.insert("dialerProxy".into(), json!(front_name)));
                    }
                    outbounds.push(front_ob.clone());
                    chain_summary = Some(format!("{front_name} → {selected_name}"));
                    chain_hops = vec![front_name.to_string(), selected_name.clone()];
                }
            }
        }
    }

    outbounds.insert(0, primary_ob);
    outbounds.push(json!({ "tag": "direct", "protocol": "freedom" }));
    outbounds.push(json!({ "tag": "block", "protocol": "blackhole" }));
    outbounds.push(json!({ "tag": "dns-out", "protocol": "dns" }));

    crate::mixed::apply_sni_spoof_xray(&mut outbounds, &mixed_settings.sni_spoof);

    let listen_ip = if req.allow_lan { "0.0.0.0" } else { "127.0.0.1" };
    let mut inbounds = vec![
        json!({
            "tag": "http-in",
            "listen": listen_ip,
            "port": http_port,
            "protocol": "http",
            "sniffing": { "enabled": true, "destOverride": ["http", "tls", "quic"] }
        }),
        json!({
            "tag": "socks-in",
            "listen": listen_ip,
            "port": socks_port,
            "protocol": "socks",
            "settings": { "auth": "noauth", "udp": true },
            "sniffing": { "enabled": true, "destOverride": ["http", "tls", "quic"] }
        }),
    ];

    if mode == "tun" {
        let mtu = req.tun_mtu.unwrap_or(1500).clamp(1280, 9000);
        inbounds.push(json!({
            "tag": "tun-in",
            "protocol": "tun",
            "settings": {
                "name": "echelon-xray-tun",
                "mtu": mtu,
                "gateway": ["10.0.0.1/16"],
                "dns": ["1.1.1.1", "8.8.8.8"],
                "autoSystemRoutingTable": ["0.0.0.0/0", "::/0"],
                "autoOutboundsInterface": "auto"
            }
        }));
    }

    let mut rules: Vec<Value> = vec![json!({
        "type": "field",
        "inboundTag": ["tun-in"],
        "port": 53,
        "outboundTag": "dns-out"
    })];
    match routing_mode {
        "direct" => {
            rules.push(json!({ "type": "field", "network": "tcp,udp", "outboundTag": "direct" }));
        }
        "rule" => {
            rules.push(json!({
                "type": "field",
                "ip": ["geoip:private"],
                "outboundTag": "direct"
            }));
            if mixed_settings.ad_block {
                let (ab_rules, _) = crate::mixed::adblock::build_xray_adblock_parts(
                    mixed_settings,
                    &selected_name,
                    &[],
                );
                rules.extend(ab_rules);
            }
            rules.push(json!({
                "type": "field",
                "network": "tcp,udp",
                "outboundTag": selected_name
            }));
        }
        _ => {
            rules.push(json!({
                "type": "field",
                "network": "tcp,udp",
                "outboundTag": selected_name
            }));
        }
    }

    let doc = json!({
        "log": { "loglevel": "warning" },
        "dns": {
            "servers": ["https://1.1.1.1/dns-query", "8.8.8.8"]
        },
        "inbounds": inbounds,
        "outbounds": outbounds,
        "routing": {
            "domainStrategy": "IPIfNonMatch",
            "rules": rules
        }
    });

    Ok(BuiltVpnXrayConfig {
        json: serde_json::to_string_pretty(&doc).unwrap_or_default(),
        selected_name,
        selected_protocol,
        chain_summary,
        chain_hops,
    })
}
