use crate::core_check::detect_single_core;
use crate::masque::data::{resolve_nodes, sni_for_index};
use crate::masque::generator::build_clash_masque_proxy_yaml;
use crate::mixed::{
    apply_sni_spoof_clash, build_psiphon_singbox_outbound, outbound_to_clash_yaml, psiphon_label,
    yaml_quote,
};
use crate::models::{CustomNode, LanternPayload, MasqueKey, MixedSettings};
use crate::win_native::{
    enable_windows_system_proxy, find_wintun_dll, is_elevated_admin,
    restore_windows_system_proxy, SystemProxySnapshot,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct VpnConnectRequest {
    pub server_name: Option<String>,
    pub mode: String,         // system_proxy | tun | local_only
    pub routing_mode: String, // rule | global | direct
    pub chain_enabled: bool,
    pub chain_front_name: Option<String>,
    pub chain_exit_name: Option<String>,
    pub mixed_port: u16,
    pub allow_lan: bool,
}

impl Default for VpnConnectRequest {
    fn default() -> Self {
        Self {
            server_name: None,
            mode: "system_proxy".into(),
            routing_mode: "rule".into(),
            chain_enabled: false,
            chain_front_name: None,
            chain_exit_name: None,
            mixed_port: 17890,
            allow_lan: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VpnServerOption {
    pub name: String,
    pub protocol: String,
    pub group: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VpnStatus {
    pub state: String, // disconnected | connecting | connected | error
    pub mode: String,
    pub routing_mode: String,
    pub server_name: Option<String>,
    pub server_protocol: Option<String>,
    pub chain_enabled: bool,
    pub chain_summary: Option<String>,
    pub mixed_port: u16,
    pub controller_port: u16,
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
            chain_enabled: false,
            chain_summary: None,
            mixed_port: 17890,
            controller_port: 0,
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
            error: None,
            error_code: None,
        }
    }
}

struct VpnRuntime {
    status: VpnStatus,
    child: Option<Child>,
    proxy_snapshot: Option<SystemProxySnapshot>,
    connected_instant: Option<Instant>,
    logs: VecDeque<String>,
    stop_flag: Arc<AtomicBool>,
}

impl Default for VpnRuntime {
    fn default() -> Self {
        Self {
            status: VpnStatus::default(),
            child: None,
            proxy_snapshot: None,
            connected_instant: None,
            logs: VecDeque::with_capacity(200),
            stop_flag: Arc::new(AtomicBool::new(false)),
        }
    }
}

pub struct VpnManager {
    runtime: Arc<Mutex<VpnRuntime>>,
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

impl VpnManager {
    pub fn new() -> Self {
        Self {
            runtime: Arc::new(Mutex::new(VpnRuntime::default())),
        }
    }

    fn push_log(rt: &mut VpnRuntime, msg: impl Into<String>) {
        let ts = chrono::Local::now().format("%H:%M:%S");
        if rt.logs.len() >= 200 {
            rt.logs.pop_front();
        }
        rt.logs.push_back(format!("[{ts}] {}", msg.into()));
    }

    pub fn status(&self) -> VpnStatus {
        let mut rt = self.runtime.lock().unwrap_or_else(|p| p.into_inner());
        rt.status.is_admin = is_elevated_admin();
        rt.status.wintun_available = find_wintun_dll().is_some();
        if rt.status.state == "connected" {
            if let Some(t) = rt.connected_instant {
                rt.status.uptime_secs = t.elapsed().as_secs();
            }
        } else {
            rt.status.uptime_secs = 0;
        }
        rt.status.clone()
    }

    pub fn logs(&self) -> Vec<String> {
        let rt = self.runtime.lock().unwrap_or_else(|p| p.into_inner());
        rt.logs.iter().cloned().collect()
    }

    pub fn disconnect_sync(&self) {
        let (child, snapshot) = {
            let mut rt = self.runtime.lock().unwrap_or_else(|p| p.into_inner());
            rt.stop_flag.store(true, Ordering::SeqCst);
            let child = rt.child.take();
            let snapshot = rt.proxy_snapshot.take();
            rt.connected_instant = None;
            rt.status.state = "disconnected".into();
            rt.status.up_bps = 0;
            rt.status.down_bps = 0;
            rt.status.ping_ms = None;
            rt.status.exit_ip = None;
            rt.status.exit_country = None;
            rt.status.warp_status = None;
            rt.status.uptime_secs = 0;
            rt.status.error = None;
            rt.status.error_code = None;
            Self::push_log(&mut rt, "VPN disconnected and cleaned up.");
            (child, snapshot)
        };

        if let Some(mut c) = child {
            let _ = c.kill();
            let _ = c.wait();
        }
        if let Some(snap) = snapshot {
            let _ = restore_windows_system_proxy(&snap);
        }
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
        // Disconnect any previous active session cleanly first
        self.disconnect_sync();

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
        let mixed_port = if req.mixed_port == 0 { 17890 } else { req.mixed_port };

        let built = build_vpn_clash_config(
            key,
            lantern,
            custom_nodes,
            mixed_settings,
            &req,
            &mode,
            &routing_mode,
            mixed_port,
            ctrl_port,
        )?;

        let cfg_path = runtime_dir.join("config.yaml");
        std::fs::write(&cfg_path, &built.yaml)
            .map_err(|e| (format!("Failed to write VPN runtime config: {e}"), None))?;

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

        let child = cmd
            .spawn()
            .map_err(|e| (format!("Failed to launch mihomo: {e}"), None))?;

        let stop_flag = Arc::new(AtomicBool::new(false));
        {
            let mut rt = self.runtime.lock().unwrap_or_else(|p| p.into_inner());
            rt.child = Some(child);
            rt.stop_flag = stop_flag.clone();
            rt.status.state = "connecting".into();
            rt.status.mode = mode.clone();
            rt.status.routing_mode = routing_mode.clone();
            rt.status.server_name = Some(built.selected_server.clone());
            rt.status.server_protocol = Some(built.selected_protocol.clone());
            rt.status.chain_enabled = built.chain_active;
            rt.status.chain_summary = built.chain_summary.clone();
            rt.status.mixed_port = mixed_port;
            rt.status.controller_port = ctrl_port;
            rt.status.available_servers = built.servers.clone();
            rt.status.error = None;
            rt.status.error_code = None;
            Self::push_log(
                &mut rt,
                format!(
                    "Launching Mihomo ({mode}, {routing_mode}) on 127.0.0.1:{mixed_port}, target={}",
                    built.selected_server
                ),
            );
        }

        // Wait for controller readiness
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(2))
            .no_proxy()
            .build()
            .unwrap_or_default();
        let ctrl_base = format!("http://127.0.0.1:{ctrl_port}");
        let mut ready = false;
        for _ in 0..30 {
            if let Ok(resp) = client.get(format!("{ctrl_base}/version")).send().await {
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
            rt.status.error = Some(err_line.clone());
            Self::push_log(&mut rt, format!("Startup failed: {err_line}"));
            return Err((err_line, None));
        }

        // Select requested proxy in PROXY selector
        let _ = client
            .put(format!("{ctrl_base}/proxies/PROXY"))
            .json(&json!({ "name": built.selected_server }))
            .send()
            .await;

        // Enable Windows System Proxy if requested
        let mut proxy_snapshot = None;
        if mode == "system_proxy" {
            match enable_windows_system_proxy(mixed_port) {
                Ok(snap) => proxy_snapshot = Some(snap),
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
            Self::push_log(
                &mut rt,
                format!("Connected via {} ({})", built.selected_server, mode),
            );
        }

        // Spawn background telemetry poller
        let rt_arc = self.runtime.clone();
        tokio::spawn(async move {
            poll_vpn_telemetry(rt_arc, stop_flag, ctrl_port, mixed_port, built.selected_server).await;
        });

        Ok(self.status())
    }

    pub async fn set_routing_mode(&self, mode: &str) -> Result<VpnStatus, String> {
        let normalized = match mode.trim().to_ascii_lowercase().as_str() {
            "global" => "global",
            "direct" => "direct",
            _ => "rule",
        };
        let ctrl_port = {
            let rt = self.runtime.lock().unwrap_or_else(|p| p.into_inner());
            if rt.status.state != "connected" || rt.status.controller_port == 0 {
                return Err("VPN is not connected".into());
            }
            rt.status.controller_port
        };
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(3))
            .no_proxy()
            .build()
            .map_err(|e| e.to_string())?;
        let resp = client
            .patch(format!("http://127.0.0.1:{ctrl_port}/configs"))
            .json(&json!({ "mode": normalized }))
            .send()
            .await
            .map_err(|e| e.to_string())?;
        if !resp.status().is_success() {
            return Err(format!("Controller returned {}", resp.status()));
        }
        {
            let mut rt = self.runtime.lock().unwrap_or_else(|p| p.into_inner());
            rt.status.routing_mode = normalized.to_string();
            Self::push_log(&mut rt, format!("Routing mode switched to {normalized}"));
        }
        Ok(self.status())
    }

    pub async fn select_server(&self, server_name: &str) -> Result<VpnStatus, String> {
        let ctrl_port = {
            let rt = self.runtime.lock().unwrap_or_else(|p| p.into_inner());
            if rt.status.state != "connected" || rt.status.controller_port == 0 {
                return Err("VPN is not connected".into());
            }
            rt.status.controller_port
        };
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(3))
            .no_proxy()
            .build()
            .map_err(|e| e.to_string())?;
        let resp = client
            .put(format!("http://127.0.0.1:{ctrl_port}/proxies/PROXY"))
            .json(&json!({ "name": server_name }))
            .send()
            .await
            .map_err(|e| e.to_string())?;
        if !resp.status().is_success() {
            return Err(format!("Controller returned {}", resp.status()));
        }
        {
            let mut rt = self.runtime.lock().unwrap_or_else(|p| p.into_inner());
            rt.status.server_name = Some(server_name.to_string());
            rt.status.ping_ms = None;
            rt.status.exit_ip = None;
            Self::push_log(&mut rt, format!("Switched active server to {server_name}"));
        }
        Ok(self.status())
    }
}

async fn poll_vpn_telemetry(
    rt_arc: Arc<Mutex<VpnRuntime>>,
    stop_flag: Arc<AtomicBool>,
    ctrl_port: u16,
    mixed_port: u16,
    initial_server: String,
) {
    let ctrl_client = reqwest::Client::builder()
        .timeout(Duration::from_secs(2))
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

    let mut prev_up: u64 = 0;
    let mut prev_down: u64 = 0;
    let mut tick: u64 = 0;
    let mut active_server = initial_server;

    while !stop_flag.load(Ordering::SeqCst) {
        // Check if child exited unexpectedly
        {
            let mut rt = rt_arc.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(child) = rt.child.as_mut() {
                if let Ok(Some(exit_st)) = child.try_wait() {
                    let snap = rt.proxy_snapshot.take();
                    rt.child = None;
                    rt.status.state = "error".into();
                    rt.status.error = Some(format!("Mihomo exited unexpectedly ({exit_st})"));
                    VpnManager::push_log(&mut rt, format!("Mihomo exited unexpectedly ({exit_st})"));
                    if let Some(s) = snap {
                        let _ = restore_windows_system_proxy(&s);
                    }
                    break;
                }
            } else {
                break;
            }
            if let Some(srv) = rt.status.server_name.clone() {
                active_server = srv;
            }
        }

        // Poll /connections for uploadTotal/downloadTotal
        if let Ok(resp) = ctrl_client
            .get(format!("http://127.0.0.1:{ctrl_port}/connections"))
            .send()
            .await
        {
            if let Ok(val) = resp.json::<Value>().await {
                let up = val.get("uploadTotal").and_then(|v| v.as_u64()).unwrap_or(prev_up);
                let down = val.get("downloadTotal").and_then(|v| v.as_u64()).unwrap_or(prev_down);
                let up_bps = up.saturating_sub(prev_up) / 2;
                let down_bps = down.saturating_sub(prev_down) / 2;
                prev_up = up;
                prev_down = down;
                let mut rt = rt_arc.lock().unwrap_or_else(|p| p.into_inner());
                rt.status.up_total = up;
                rt.status.down_total = down;
                rt.status.up_bps = up_bps;
                rt.status.down_bps = down_bps;
            }
        }

        // Poll delay every 6 seconds
        if tick % 3 == 0 {
            let encoded_name: String = url_encode_segment(&active_server);
            let url = format!(
                "http://127.0.0.1:{ctrl_port}/proxies/{encoded_name}/delay?timeout=3500&url=http://www.gstatic.com/generate_204"
            );
            if let Ok(resp) = ctrl_client.get(&url).send().await {
                if let Ok(val) = resp.json::<Value>().await {
                    if let Some(delay) = val.get("delay").and_then(|v| v.as_u64()) {
                        let mut rt = rt_arc.lock().unwrap_or_else(|p| p.into_inner());
                        rt.status.ping_ms = Some(delay);
                    }
                }
            }
        }

        // Poll exit IP via cloudflare trace every 14 seconds (or first tick)
        if (tick == 1 || tick % 7 == 0) && proxy_client.is_some() {
            if let Some(ref pc) = proxy_client {
                if let Ok(resp) = pc.get("https://www.cloudflare.com/cdn-cgi/trace").send().await {
                    if let Ok(txt) = resp.text().await {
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
                        if ip.is_some() {
                            let mut rt = rt_arc.lock().unwrap_or_else(|p| p.into_inner());
                            rt.status.exit_ip = ip;
                            rt.status.exit_country = loc;
                            rt.status.warp_status = warp;
                        }
                    }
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

pub struct BuiltVpnConfig {
    pub yaml: String,
    pub selected_server: String,
    pub selected_protocol: String,
    pub chain_active: bool,
    pub chain_summary: Option<String>,
    pub servers: Vec<VpnServerOption>,
}

struct NodeCandidate {
    name: String,
    protocol: String,
    group: String,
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

    // 1. MASQUE nodes
    if let Some(k) = key.filter(|k| !crate::win_native::is_dpapi_ciphertext(&k.private_key)) {
        let nodes: Vec<_> = resolve_nodes(&mixed_settings.masque).into_iter().take(6).collect();
        let total = nodes.len().max(1);
        for (i, node) in nodes.into_iter().enumerate() {
            let sni = sni_for_index(&mixed_settings.masque.sni, i, total);
            let name = unique_name(format!("MASQUE-{}", i + 1));
            let k_c = k.clone();
            let ms_c = mixed_settings.masque.clone();
            let node_c = node.clone();
            let sni_c = sni.clone();
            let yaml_plain = build_clash_masque_proxy_yaml(&k_c, &ms_c, &node_c, &name, &sni_c, None);
            candidates.push(NodeCandidate {
                name,
                protocol: "masque".into(),
                group: "MASQUE".into(),
                yaml_without_dialer: yaml_plain,
                build_chained_yaml: Box::new(move |cname, dialer| {
                    build_clash_masque_proxy_yaml(&k_c, &ms_c, &node_c, cname, &sni_c, Some(dialer))
                }),
            });
        }
    }

    // 2. Custom nodes
    for c in custom_nodes.iter().filter(|n| n.enabled) {
        if let Some(ob) = &c.parsed_outbound {
            let name = unique_name(format!("Custom | {}", c.name));
            if let Some(block) = outbound_to_clash_yaml(ob, &name, None) {
                let ob_c = ob.clone();
                candidates.push(NodeCandidate {
                    name,
                    protocol: c.protocol.clone(),
                    group: "Custom".into(),
                    yaml_without_dialer: block,
                    build_chained_yaml: Box::new(move |cname, dialer| {
                        outbound_to_clash_yaml(&ob_c, cname, Some(dialer)).unwrap_or_default()
                    }),
                });
            }
        }
    }

    // 3. Lantern entries
    for entry in lantern.entries.iter().take(40) {
        if let Some(ob) = &entry.raw_outbound {
            let raw_label = if entry.name.trim().is_empty() {
                entry.tag.clone()
            } else {
                entry.name.split('@').next().unwrap_or(&entry.name).trim().to_string()
            };
            let name = unique_name(format!("Lantern | {raw_label}"));
            if let Some(block) = outbound_to_clash_yaml(ob, &name, None) {
                let proto = ob.get("type").and_then(|v| v.as_str()).unwrap_or("lantern").to_string();
                let ob_c = ob.clone();
                candidates.push(NodeCandidate {
                    name,
                    protocol: proto,
                    group: "Lantern".into(),
                    yaml_without_dialer: block,
                    build_chained_yaml: Box::new(move |cname, dialer| {
                        outbound_to_clash_yaml(&ob_c, cname, Some(dialer)).unwrap_or_default()
                    }),
                });
            }
        }
    }

    // 4. Psiphon
    if mixed_settings.psiphon.enabled {
        let ps_ob = build_psiphon_singbox_outbound(&mixed_settings.psiphon);
        let name = unique_name(format!("Psiphon | {}", psiphon_label(&mixed_settings.psiphon)));
        if let Some(block) = outbound_to_clash_yaml(&ps_ob, &name, None) {
            let ob_c = ps_ob.clone();
            candidates.push(NodeCandidate {
                name,
                protocol: "socks5".into(),
                group: "Psiphon".into(),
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
        })
        .collect();

    let mut proxy_blocks: Vec<String> = candidates.iter().map(|c| c.yaml_without_dialer.clone()).collect();
    let mut proxy_names: Vec<String> = candidates.iter().map(|c| c.name.clone()).collect();

    let mut chain_active = false;
    let mut chain_summary = None;
    let mut selected_server = req
        .server_name
        .as_deref()
        .filter(|n| proxy_names.iter().any(|p| p == n))
        .map(|s| s.to_string())
        .unwrap_or_else(|| proxy_names[0].clone());
    let mut selected_protocol = candidates
        .iter()
        .find(|c| c.name == selected_server)
        .map(|c| c.protocol.clone())
        .unwrap_or_else(|| "proxy".into());

    if req.chain_enabled {
        let front = req
            .chain_front_name
            .as_deref()
            .and_then(|f| candidates.iter().find(|c| c.name == f))
            .or_else(|| candidates.first());
        let exit = req
            .chain_exit_name
            .as_deref()
            .and_then(|e| candidates.iter().find(|c| c.name == e))
            .or_else(|| candidates.get(1));

        if let (Some(f), Some(e)) = (front, exit) {
            if f.name != e.name {
                let chain_name = unique_name(format!("Chain | {} -> {}", f.name, e.name));
                let chain_block = (e.build_chained_yaml)(&chain_name, &f.name);
                if !chain_block.trim().is_empty() {
                    proxy_blocks.insert(0, chain_block);
                    proxy_names.insert(0, chain_name.clone());
                    selected_server = chain_name.clone();
                    selected_protocol = format!("chain:{}+{}", f.protocol, e.protocol);
                    chain_active = true;
                    chain_summary = Some(format!("{} -> {}", f.name, e.name));
                }
            }
        }
    }

    let allow_lan_bool = if req.allow_lan { "true" } else { "false" };
    let tun_block = if mode == "tun" {
        r#"
tun:
  enable: true
  stack: mixed
  dns-hijack:
    - any:53
    - tcp://any:53
  auto-route: true
  auto-detect-interface: true
"#
    } else {
        ""
    };

    let quoted_proxies = proxy_names
        .iter()
        .map(|n| yaml_quote(n))
        .collect::<Vec<_>>()
        .join(", ");

    let mut yaml = format!(
        r#"mixed-port: {mixed_port}
allow-lan: {allow_lan_bool}
mode: {routing_mode}
log-level: info
ipv6: false
external-controller: 127.0.0.1:{ctrl_port}
{tun_block}
dns:
  enable: true
  listen: 0.0.0.0:1053
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  nameserver:
    - 1.1.1.1
    - 8.8.8.8
  fallback:
    - https://1.1.1.1/dns-query
    - https://8.8.8.8/dns-query

proxies:
{nodes}

proxy-groups:
  - name: "PROXY"
    type: select
    proxies: [{quoted_proxies}]

rules:
  - IP-CIDR,127.0.0.0/8,DIRECT,no-resolve
  - IP-CIDR,10.0.0.0/8,DIRECT,no-resolve
  - IP-CIDR,172.16.0.0/12,DIRECT,no-resolve
  - IP-CIDR,192.168.0.0/16,DIRECT,no-resolve
  - MATCH,PROXY
"#,
        nodes = proxy_blocks.join("\n\n"),
    );

    yaml = apply_sni_spoof_clash(yaml, &mixed_settings.sni_spoof);

    Ok(BuiltVpnConfig {
        yaml,
        selected_server,
        selected_protocol,
        chain_active,
        chain_summary,
        servers,
    })
}
