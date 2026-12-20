use crate::models::{CoreBinaryInfo, CoreVerifyResult};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::process::Command;

const MAX_OUTPUT_BYTES: usize = 64 * 1024;

struct TempFileGuard(PathBuf);

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn cap_bytes(bytes: &[u8]) -> String {
    let slice = &bytes[..bytes.len().min(MAX_OUTPUT_BYTES)];
    let mut s = String::from_utf8_lossy(slice).into_owned();
    if bytes.len() > MAX_OUTPUT_BYTES {
        s.push_str("\n...[truncated to 64KB]");
    }
    s
}

fn candidate_dirs(custom_dir: Option<&str>) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(d) = custom_dir.map(str::trim).filter(|s| !s.is_empty()) {
        return vec![PathBuf::from(d)];
    }
    if let Ok(env_dir) = std::env::var("ECHELON_CORE_DIR") {
        let trimmed = env_dir.trim();
        if !trimmed.is_empty() {
            dirs.push(PathBuf::from(trimmed));
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(exe_dir) = exe.parent() {
            dirs.push(exe_dir.to_path_buf());
            dirs.push(exe_dir.join("core"));
            dirs.push(exe_dir.join("bin"));
            for bin_sub in ["mihomo", "sing_box", "Xray", "clash_meta", "clash"] {
                dirs.push(exe_dir.join("bin").join(bin_sub));
                dirs.push(exe_dir.join("core").join(bin_sub));
            }
        }
    }
    if let Ok(path_var) = std::env::var("PATH") {
        for p in std::env::split_paths(&path_var) {
            dirs.push(p);
        }
    }
    for env_key in ["LOCALAPPDATA", "APPDATA", "ProgramFiles", "ProgramFiles(x86)"] {
        if let Ok(base) = std::env::var(env_key) {
            for sub in [
                "v2rayN",
                "V2RayN",
                "Clash Verge",
                "Hiddify",
                "Throne",
                "mihomo",
                "sing-box",
                "Aethon",
                "Psiphon",
                "warp-plus",
                "nekoray",
                "NekoBox",
            ] {
                dirs.push(Path::new(&base).join(sub));
                dirs.push(Path::new(&base).join(sub).join("bin"));
                for bin_sub in ["mihomo", "sing_box", "Xray", "clash_meta", "clash"] {
                    dirs.push(Path::new(&base).join(sub).join("bin").join(bin_sub));
                }
            }
        }
    }
    if let Ok(home) = std::env::var("USERPROFILE") {
        for sub in ["Downloads", "Desktop", "Psiphon"] {
            dirs.push(Path::new(&home).join(sub));
        }
    }
    dirs
}

async fn run_version_cmd(bin: &Path, args: &[&str]) -> Option<String> {
    let mut cmd = Command::new(bin);
    cmd.args(args).kill_on_drop(true);
    #[cfg(windows)]
    {
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    let out = tokio::time::timeout(Duration::from_secs(3), cmd.output())
        .await
        .ok()?
        .ok()?;
    let txt = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let first = txt.lines().next().unwrap_or("").trim().to_string();
    if first.is_empty() {
        Some("detected".into())
    } else {
        Some(first)
    }
}

pub async fn detect_single_core(kind: &str, custom_dir: Option<&str>) -> Option<CoreBinaryInfo> {
    let (exe_name, ver_args): (&str, &[&str]) = match kind {
        "mihomo" => ("mihomo.exe", &["-v"]),
        "sing-box" => ("sing-box.exe", &["version"]),
        "hiddify" => ("HiddifyCore.exe", &["version"]),
        "xray" => ("xray.exe", &["version"]),
        _ => return None,
    };
    for dir in candidate_dirs(custom_dir) {
        let p = dir.join(exe_name);
        if p.is_file() {
            if let Some(ver) = run_version_cmd(&p, ver_args).await {
                return Some(CoreBinaryInfo {
                    kind: kind.into(),
                    path: p.display().to_string(),
                    version: ver,
                });
            }
        }
    }
    None
}

pub async fn detect_cores(custom_dir: Option<&str>) -> Vec<CoreBinaryInfo> {
    let mut found = Vec::new();
    for kind in ["mihomo", "sing-box", "hiddify", "xray"] {
        if let Some(info) = detect_single_core(kind, custom_dir).await {
            found.push(info);
        }
    }
    found
}

pub async fn detect_psiphon_binaries(custom_dir: Option<&str>) -> Vec<CoreBinaryInfo> {
    let mut found = Vec::new();
    let dirs = candidate_dirs(custom_dir);
    let specs: &[(&str, &str, Option<&[&str]>)] = &[
        ("psiphon-tunnel-core", "psiphon-tunnel-core.exe", Some(&["-version"])),
        ("psiphon3", "psiphon3.exe", None),
        ("warp-plus", "warp-plus.exe", Some(&["version"])),
    ];
    for (kind, exe_name, ver_args) in specs {
        for dir in &dirs {
            let p = dir.join(exe_name);
            if p.is_file() {
                let ver = if let Some(args) = ver_args {
                    run_version_cmd(&p, args).await.unwrap_or_else(|| "detected".into())
                } else {
                    "Psiphon 3 Desktop".into()
                };
                found.push(CoreBinaryInfo {
                    kind: (*kind).into(),
                    path: p.display().to_string(),
                    version: ver,
                });
                break;
            }
        }
    }
    found
}

pub async fn verify_with_core(
    format: &str,
    content: &str,
    custom_dir: Option<&str>,
) -> CoreVerifyResult {
    let (kind, ext, effective_content): (&str, &str, std::borrow::Cow<'_, str>) = match format {
        "clash" | "yaml" => ("mihomo", "yaml", std::borrow::Cow::Borrowed(content)),
        "singbox_std" => ("sing-box", "json", std::borrow::Cow::Borrowed(content)),
        "singbox" | "hiddify" => {
            if detect_single_core("hiddify", custom_dir).await.is_some() {
                ("hiddify", "json", std::borrow::Cow::Borrowed(content))
            } else {
                ("sing-box", "json", std::borrow::Cow::Borrowed(content))
            }
        }
        "xray_pc" => ("xray", "json", std::borrow::Cow::Borrowed(content)),
        "xray_mobile" => {
            let extracted = serde_json::from_str::<serde_json::Value>(content)
                .ok()
                .and_then(|v| v.as_array().and_then(|arr| arr.first()).cloned())
                .and_then(|first| serde_json::to_string_pretty(&first).ok());
            match extracted {
                Some(single) => ("xray", "json", std::borrow::Cow::Owned(single)),
                None => ("xray", "json", std::borrow::Cow::Borrowed(content)),
            }
        }
        other => {
            return CoreVerifyResult {
                ok: true,
                available: false,
                kind: other.into(),
                binary_path: None,
                version: None,
                exit_code: None,
                stdout: String::new(),
                stderr: format!("External core verification not applicable for format '{other}'"),
            };
        }
    };

    let Some(core) = detect_single_core(kind, custom_dir).await else {
        return CoreVerifyResult {
            ok: true,
            available: false,
            kind: kind.into(),
            binary_path: None,
            version: None,
            exit_code: None,
            stdout: String::new(),
            stderr: format!(
                "{kind}.exe not found in PATH or configured core folder; built-in v7.0 validator passed."
            ),
        };
    };

    let tmp_path = std::env::temp_dir().join(format!("mls-verify-{}.{ext}", uuid::Uuid::new_v4()));
    let _guard = TempFileGuard(tmp_path.clone());
    if let Err(e) = std::fs::write(&tmp_path, effective_content.as_bytes()) {
        return CoreVerifyResult {
            ok: false,
            available: true,
            kind: kind.into(),
            binary_path: Some(core.path),
            version: Some(core.version),
            exit_code: None,
            stdout: String::new(),
            stderr: format!("Failed to write temp file: {e}"),
        };
    }

    let tmp_str = tmp_path.display().to_string();
    let mut cmd = Command::new(&core.path);
    match kind {
        "mihomo" => {
            cmd.args(["-t", "-f", &tmp_str]);
        }
        "hiddify" => {
            cmd.args(["build", "-c", &tmp_str]);
        }
        "sing-box" => {
            cmd.args(["check", "-c", &tmp_str]);
        }
        _ => {
            cmd.args(["run", "-test", "-c", &tmp_str]);
        }
    }
    cmd.kill_on_drop(true);
    #[cfg(windows)]
    {
        cmd.creation_flags(0x0800_0000);
    }

    let out = tokio::time::timeout(Duration::from_secs(10), cmd.output()).await;

    match out {
        Ok(Ok(o)) => CoreVerifyResult {
            ok: o.status.success(),
            available: true,
            kind: kind.into(),
            binary_path: Some(core.path),
            version: Some(core.version),
            exit_code: o.status.code(),
            stdout: cap_bytes(&o.stdout),
            stderr: cap_bytes(&o.stderr),
        },
        Ok(Err(e)) => CoreVerifyResult {
            ok: false,
            available: true,
            kind: kind.into(),
            binary_path: Some(core.path),
            version: Some(core.version),
            exit_code: None,
            stdout: String::new(),
            stderr: e.to_string(),
        },
        Err(_) => CoreVerifyResult {
            ok: false,
            available: true,
            kind: kind.into(),
            binary_path: Some(core.path),
            version: Some(core.version),
            exit_code: None,
            stdout: String::new(),
            stderr: format!("{kind}.exe verification timed out after 10s (process killed)."),
        },
    }
}

fn free_loopback_port() -> Option<u16> {
    std::net::TcpListener::bind("127.0.0.1:0")
        .ok()
        .and_then(|l| l.local_addr().ok())
        .map(|a| a.port())
}

pub fn prepare_clash_live_test(content: &str, socks_port: u16) -> Result<String, String> {
    let mut doc: serde_yaml::Value =
        serde_yaml::from_str(content).map_err(|e| format!("Invalid Clash YAML: {e}"))?;
    let map = doc.as_mapping_mut().ok_or("Clash YAML root is not a mapping")?;
    map.insert(
        serde_yaml::Value::String("mode".into()),
        serde_yaml::Value::String("rule".into()),
    );
    map.insert(
        serde_yaml::Value::String("mixed-port".into()),
        serde_yaml::Value::Number((socks_port as u64).into()),
    );
    map.insert(
        serde_yaml::Value::String("allow-lan".into()),
        serde_yaml::Value::Bool(false),
    );
    map.insert(
        serde_yaml::Value::String("bind-address".into()),
        serde_yaml::Value::String("127.0.0.1".into()),
    );
    map.insert(
        serde_yaml::Value::String("log-level".into()),
        serde_yaml::Value::String("warning".into()),
    );
    for k in [
        "external-controller",
        "external-ui",
        "external-ui-url",
        "geodata-mode",
        "geodata-loader",
        "geox-url",
        "rule-providers",
        "dns",
        "tun",
        "sniffer",
    ] {
        map.remove(&serde_yaml::Value::String(k.into()));
    }
    let primary_group = map
        .get(&serde_yaml::Value::String("proxy-groups".into()))
        .and_then(|v| v.as_sequence())
        .and_then(|seq| seq.first())
        .and_then(|g| g.get("name"))
        .and_then(|n| n.as_str())
        .unwrap_or("Proxy-Select")
        .to_string();
    map.insert(
        serde_yaml::Value::String("rules".into()),
        serde_yaml::Value::Sequence(vec![serde_yaml::Value::String(format!(
            "MATCH,{primary_group}"
        ))]),
    );
    serde_yaml::to_string(&doc).map_err(|e| format!("Failed to serialize Clash YAML: {e}"))
}

pub fn prepare_singbox_live_test(content: &str, socks_port: u16) -> Result<String, String> {
    let mut doc: serde_json::Value =
        serde_json::from_str(content).map_err(|e| format!("Invalid sing-box JSON: {e}"))?;
    let obj = doc.as_object_mut().ok_or("sing-box JSON root is not an object")?;
    obj.insert(
        "inbounds".into(),
        serde_json::json!([{
            "type": "mixed",
            "tag": "mixed-in",
            "listen": "127.0.0.1",
            "listen_port": socks_port
        }]),
    );
    if let Some(serde_json::Value::Array(obs)) = obj.get_mut("outbounds") {
        for ob in obs.iter_mut() {
            if let Some(ob_obj) = ob.as_object_mut() {
                let typ = ob_obj.get("type").and_then(|v| v.as_str()).unwrap_or("");
                if matches!(typ, "selector" | "urltest") {
                    let is_empty = ob_obj
                        .get("outbounds")
                        .and_then(|v| v.as_array())
                        .map(|a| a.is_empty())
                        .unwrap_or(true);
                    if is_empty {
                        if typ == "urltest" {
                            ob_obj.insert("type".into(), serde_json::json!("selector"));
                            ob_obj.remove("url");
                            ob_obj.remove("interval");
                            ob_obj.remove("tolerance");
                        }
                        ob_obj.insert("outbounds".into(), serde_json::json!(["direct"]));
                    }
                }
            }
        }
    }
    if let Some(serde_json::Value::Object(route)) = obj.get_mut("route") {
        route.remove("rule_set");
        route.insert("rules".into(), serde_json::json!([{ "action": "sniff" }]));
    }
    serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())
}

fn prepare_xray_live_test(content: &str, socks_port: u16) -> Result<String, String> {
    let mut raw: serde_json::Value =
        serde_json::from_str(content).map_err(|e| format!("Invalid Xray JSON: {e}"))?;
    let mut doc = if let Some(arr) = raw.as_array() {
        arr.first().cloned().ok_or("Empty Xray mobile array")?
    } else {
        raw.take()
    };
    let obj = doc.as_object_mut().ok_or("Xray JSON root is not an object")?;
    obj.remove("metrics");
    obj.insert(
        "inbounds".into(),
        serde_json::json!([{
            "tag": "socks-in",
            "listen": "127.0.0.1",
            "port": socks_port,
            "protocol": "socks",
            "settings": { "auth": "noauth", "udp": true }
        }]),
    );
    serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())
}

/// Launch a real local core on an ephemeral loopback port and verify real HTTP 204 + Cloudflare trace.
pub async fn live_tunnel_test(
    format: &str,
    content: &str,
    custom_dir: Option<&str>,
) -> serde_json::Value {
    let kind = match format {
        "clash" | "yaml" => "mihomo",
        "singbox" | "hiddify" => "hiddify",
        "singbox_std" => {
            if content.contains("\"type\": \"masque\"") || content.contains("\"type\":\"masque\"") {
                "hiddify"
            } else {
                "sing-box"
            }
        }
        "xray_pc" | "xray_mobile" | "xray" => "xray",
        other => {
            return serde_json::json!({
                "ok": false,
                "available": false,
                "core": other,
                "detail": format!("Live tunnel test requires clash, singbox, singbox_std, or xray_pc format (got '{other}')")
            });
        }
    };

    let core = match detect_single_core(kind, custom_dir).await {
        Some(c) => c,
        None if kind == "hiddify" => match detect_single_core("sing-box", custom_dir).await {
            Some(c) => c,
            None => {
                return serde_json::json!({
                    "ok": false,
                    "available": false,
                    "core": kind,
                    "detail": "HiddifyCore.exe / sing-box.exe not found on this PC; install Hiddify or v2rayN or set Core Folder in Settings."
                });
            }
        },
        None => {
            return serde_json::json!({
                "ok": false,
                "available": false,
                "core": kind,
                "detail": format!("{kind}.exe not found on this PC; install v2rayN / Clash Verge or set Core Folder in Settings.")
            });
        }
    };

    let Some(port) = free_loopback_port() else {
        return serde_json::json!({
            "ok": false,
            "available": true,
            "core": kind,
            "detail": "Failed to bind ephemeral loopback port"
        });
    };

    let prepared = match kind {
        "mihomo" => prepare_clash_live_test(content, port),
        "sing-box" | "hiddify" => prepare_singbox_live_test(content, port),
        _ => prepare_xray_live_test(content, port),
    };
    let cfg_text = match prepared {
        Ok(s) => s,
        Err(e) => {
            return serde_json::json!({
                "ok": false,
                "available": true,
                "core": kind,
                "version": core.version,
                "detail": e
            });
        }
    };

    let tmp_dir = std::env::temp_dir().join(format!("mls-live-{}", uuid::Uuid::new_v4()));
    if let Err(e) = std::fs::create_dir_all(&tmp_dir) {
        return serde_json::json!({
            "ok": false,
            "available": true,
            "core": kind,
            "detail": format!("Failed to create temp dir: {e}")
        });
    }
    let _dir_guard = TempDirGuard(tmp_dir.clone());
    let ext = if kind == "mihomo" { "yaml" } else { "json" };
    let cfg_path = tmp_dir.join(format!("config.{ext}"));
    if let Err(e) = std::fs::write(&cfg_path, cfg_text.as_bytes()) {
        return serde_json::json!({
            "ok": false,
            "available": true,
            "core": kind,
            "detail": format!("Failed to write temp config: {e}")
        });
    }

    let cfg_str = cfg_path.display().to_string();
    let dir_str = tmp_dir.display().to_string();
    let err_log_path = tmp_dir.join("core.err.log");
    let log_file = std::fs::File::create(&err_log_path).ok();
    let out_stdio = log_file
        .as_ref()
        .and_then(|f| f.try_clone().ok())
        .map(std::process::Stdio::from)
        .unwrap_or_else(std::process::Stdio::null);
    let err_stdio = log_file
        .map(std::process::Stdio::from)
        .unwrap_or_else(std::process::Stdio::null);
    let mut cmd = Command::new(&core.path);
    match kind {
        "mihomo" => {
            cmd.args(["-d", &dir_str, "-f", &cfg_str]);
        }
        "sing-box" | "hiddify" => {
            cmd.args(["run", "-c", &cfg_str]);
        }
        _ => {
            cmd.args(["run", "-c", &cfg_str]);
        }
    }
    cmd.stdout(out_stdio)
        .stderr(err_stdio)
        .kill_on_drop(true);
    #[cfg(windows)]
    {
        cmd.creation_flags(0x0800_0000);
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            return serde_json::json!({
                "ok": false,
                "available": true,
                "core": kind,
                "version": core.version,
                "detail": format!("Failed to spawn {kind}: {e}")
            });
        }
    };

    // Wait up to 4.5s for SOCKS/Mixed port to start listening
    let mut ready = false;
    for _ in 0..30 {
        if let Ok(Some(st)) = child.try_wait() {
            let err_tail = std::fs::read_to_string(&err_log_path)
                .ok()
                .and_then(|s| s.lines().rev().find(|l| !l.trim().is_empty()).map(str::to_string))
                .unwrap_or_default();
            let detail = if err_tail.is_empty() {
                format!("{kind} exited prematurely ({st}) — check config compatibility")
            } else {
                format!("{kind} exited prematurely ({st}): {err_tail}")
            };
            return serde_json::json!({
                "ok": false,
                "available": true,
                "core": kind,
                "version": core.version,
                "detail": detail
            });
        }
        if tokio::net::TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
    }

    if !ready {
        let _ = child.kill().await;
        return serde_json::json!({
            "ok": false,
            "available": true,
            "core": kind,
            "version": core.version,
            "detail": format!("{kind} did not open local SOCKS5 port within 4.5s")
        });
    }

    let res_204 = crate::latency::socks5_http_get(
        "127.0.0.1",
        port,
        "connectivitycheck.gstatic.com",
        80,
        "/generate_204",
        6500,
    )
    .await;

    let mut exit_ip: Option<String> = None;
    let mut exit_loc: Option<String> = None;
    let mut warp_state: Option<String> = None;
    let mut colo_code: Option<String> = None;
    if let Ok((200, body, _)) = crate::latency::socks5_http_get(
        "127.0.0.1",
        port,
        "cp.cloudflare.com",
        80,
        "/cdn-cgi/trace",
        5000,
    )
    .await
    {
        for line in body.lines() {
            if let Some(v) = line.strip_prefix("ip=") {
                exit_ip = Some(v.trim().to_string());
            } else if let Some(v) = line.strip_prefix("loc=") {
                exit_loc = Some(v.trim().to_string());
            } else if let Some(v) = line.strip_prefix("warp=") {
                warp_state = Some(v.trim().to_string());
            } else if let Some(v) = line.strip_prefix("colo=") {
                colo_code = Some(v.trim().to_string());
            }
        }
    }

    let _ = child.kill().await;
    let _ = child.wait().await;

    match res_204 {
        Ok((code, _, ms)) => {
            let ok = code == 204 || (200..400).contains(&code);
            serde_json::json!({
                "ok": ok,
                "available": true,
                "core": kind,
                "version": core.version,
                "http_status": code,
                "latency_ms": ms,
                "exit_ip": exit_ip,
                "exit_loc": exit_loc,
                "warp": warp_state,
                "colo": colo_code,
                "detail": if ok {
                    format!("{kind} live tunnel HTTP {code} in {ms}ms")
                } else {
                    format!("{kind} returned HTTP {code} in {ms}ms")
                }
            })
        }
        Err(e) => serde_json::json!({
            "ok": false,
            "available": true,
            "core": kind,
            "version": core.version,
            "exit_ip": exit_ip,
            "exit_loc": exit_loc,
            "warp": warp_state,
            "colo": colo_code,
            "detail": format!("Tunnel 204 failed: {e}")
        }),
    }
}
