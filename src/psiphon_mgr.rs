use crate::core_check::detect_psiphon_binaries;
use crate::latency::{discover_windows_psiphon_ports, probe_psiphon_endpoint};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PsiphonBridgeStatus {
    pub running: bool,
    pub pid: Option<u32>,
    pub kind: Option<String>,
    pub host: String,
    pub port: u16,
    pub protocol: String,
    pub region: String,
    pub detail: String,
}

struct PsiphonRuntime {
    child: Option<Child>,
    job_object: Option<crate::win_native::ChildJobObject>,
    status: PsiphonBridgeStatus,
}

impl Default for PsiphonRuntime {
    fn default() -> Self {
        Self {
            child: None,
            job_object: None,
            status: PsiphonBridgeStatus {
                host: "127.0.0.1".into(),
                port: 1080,
                protocol: "socks5".into(),
                region: "DE".into(),
                detail: "Idle".into(),
                ..Default::default()
            },
        }
    }
}

pub struct PsiphonManager {
    runtime: Arc<Mutex<PsiphonRuntime>>,
    start_lock: Arc<tokio::sync::Mutex<()>>,
}

impl Default for PsiphonManager {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for PsiphonManager {
    fn drop(&mut self) {
        self.stop_sync();
    }
}

impl PsiphonManager {
    pub fn new() -> Self {
        Self {
            runtime: Arc::new(Mutex::new(PsiphonRuntime::default())),
            start_lock: Arc::new(tokio::sync::Mutex::new(())),
        }
    }

    pub fn status(&self) -> PsiphonBridgeStatus {
        let mut rt = self.runtime.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(child) = rt.child.as_mut() {
            if let Ok(Some(_)) = child.try_wait() {
                rt.child = None;
                rt.status.running = false;
                rt.status.pid = None;
                rt.status.detail = "Psiphon process exited".into();
            }
        }
        rt.status.clone()
    }

    pub fn stop_sync(&self) -> PsiphonBridgeStatus {
        let (child, job_obj) = {
            let mut rt = self.runtime.lock().unwrap_or_else(|p| p.into_inner());
            let c = rt.child.take();
            let j = rt.job_object.take();
            rt.status.running = false;
            rt.status.pid = None;
            rt.status.detail = "Stopped".into();
            (c, j)
        };
        if let Some(mut c) = child {
            let _ = c.kill();
            let _ = c.wait();
        }
        if let Some(j) = job_obj {
            let _ = j.terminate(0);
            drop(j);
        }
        self.status()
    }

    pub async fn start(
        &self,
        binary_path: Option<&str>,
        custom_core_dir: Option<&str>,
        region: &str,
        preferred_port: u16,
        data_dir: &Path,
    ) -> Result<PsiphonBridgeStatus, String> {
        let _guard = self.start_lock.lock().await;
        self.stop_sync();

        let (kind, bin_path) = if let Some(p) = binary_path.map(str::trim).filter(|s| !s.is_empty()) {
            let pb = std::path::PathBuf::from(p);
            if !pb.is_file() {
                return Err(format!("Configured Psiphon binary not found: {p}"));
            }
            let lower = p.to_ascii_lowercase();
            let k = if lower.contains("warp-plus") {
                "warp-plus"
            } else if lower.contains("tunnel-core") {
                "psiphon-tunnel-core"
            } else {
                "psiphon3"
            };
            (k.to_string(), pb)
        } else {
            let bins = detect_psiphon_binaries(custom_core_dir).await;
            let Some(first) = bins.into_iter().next() else {
                return Err(
                    "No Psiphon binary found (psiphon3.exe, warp-plus.exe, or psiphon-tunnel-core.exe). Place one in your Core Binaries folder or launch Psiphon 3 Desktop, then click Auto-Detect."
                        .into(),
                );
            };
            (first.kind, std::path::PathBuf::from(first.path))
        };

        let port = if preferred_port == 0 { 1080 } else { preferred_port };
        let clean_reg = region.trim().to_ascii_uppercase();
        let runtime_dir = data_dir.join("psiphon_runtime");
        let _ = std::fs::create_dir_all(&runtime_dir);

        let mut cmd = Command::new(&bin_path);
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            if kind != "psiphon3" {
                cmd.creation_flags(CREATE_NO_WINDOW);
            }
        }

        match kind.as_str() {
            "warp-plus" => {
                cmd.arg("--cfon").arg("--bind").arg(format!("127.0.0.1:{port}"));
                if !clean_reg.is_empty() && clean_reg != "AUTO" {
                    cmd.arg("--country").arg(&clean_reg);
                }
            }
            "psiphon-tunnel-core" => {
                let cfg_path = runtime_dir.join("psiphon.config");
                let mut cfg = serde_json::json!({
                    "ClientPlatform": "Windows",
                    "ClientVersion": "1",
                    "LocalSocksProxyPort": port,
                    "DataStoreDirectory": runtime_dir.display().to_string(),
                });
                if !clean_reg.is_empty() && clean_reg != "AUTO" {
                    if let Some(obj) = cfg.as_object_mut() {
                        obj.insert("EgressRegion".into(), serde_json::json!(clean_reg));
                    }
                }
                let _ = std::fs::write(&cfg_path, serde_json::to_string_pretty(&cfg).unwrap_or_default());
                cmd.arg("-config").arg(&cfg_path);
            }
            _ => {
                // psiphon3.exe desktop client
            }
        }

        let job_obj = crate::win_native::ChildJobObject::new_kill_on_close().ok();
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("Failed to launch {kind}: {e}"))?;
        let pid = child.id();
        #[cfg(windows)]
        if let Some(ref j) = job_obj {
            if let Err(e) = j.assign_child(&child) {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("Failed to assign {kind} to Win32 Job Object: {e}"));
            }
        }

        {
            let mut rt = self.runtime.lock().unwrap_or_else(|p| p.into_inner());
            rt.child = Some(child);
            rt.job_object = job_obj;
            rt.status = PsiphonBridgeStatus {
                running: true,
                pid: Some(pid),
                kind: Some(kind.clone()),
                host: "127.0.0.1".into(),
                port,
                protocol: "socks5".into(),
                region: if clean_reg.is_empty() { "AUTO".into() } else { clean_reg.clone() },
                detail: format!("Starting {kind} (PID {pid})..."),
            };
        }

        let deadline = Instant::now() + Duration::from_secs(10);
        let mut active_port = port;
        let mut active_proto = "socks5".to_string();
        let mut connected = false;

        while Instant::now() < deadline {
            if let Some(exit_msg) = {
                let mut rt = self.runtime.lock().unwrap_or_else(|p| p.into_inner());
                if let Some(c) = rt.child.as_mut() {
                    c.try_wait().ok().flatten().map(|s| format!("{kind} exited ({s})"))
                } else {
                    Some("Stopped".into())
                }
            } {
                let _ = self.stop_sync();
                return Err(exit_msg);
            }

            let mut candidate_ports = vec![port];
            if kind == "psiphon3" {
                for (dp, _) in discover_windows_psiphon_ports().await {
                    if dp > 0 && !candidate_ports.contains(&dp) {
                        candidate_ports.push(dp);
                    }
                }
            }
            for cp in candidate_ports {
                let p = probe_psiphon_endpoint("127.0.0.1", cp, "socks5", 2200).await;
                if p.ok {
                    active_port = cp;
                    active_proto = if p.protocol.is_empty() {
                        "socks5".into()
                    } else {
                        p.protocol
                    };
                    connected = true;
                    break;
                }
            }
            if connected {
                break;
            }
            tokio::time::sleep(Duration::from_millis(600)).await;
        }

        let mut rt = self.runtime.lock().unwrap_or_else(|p| p.into_inner());
        rt.status.port = active_port;
        rt.status.protocol = active_proto.clone();
        rt.status.detail = if connected {
            format!("{kind} connected on 127.0.0.1:{active_port} ({active_proto})")
        } else {
            format!("{kind} launched (PID {pid}) — tunnel still warming up, click Auto-Detect in a few seconds")
        };
        Ok(rt.status.clone())
    }
}
