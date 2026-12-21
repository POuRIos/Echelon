use crate::models::WindowGeometry;
use serde::{Deserialize, Serialize};
use std::ffi::OsStr;
#[cfg(windows)]
use std::os::windows::ffi::OsStrExt;

#[cfg(windows)]
use windows_sys::Win32::{
    Foundation::{CloseHandle, ERROR_ALREADY_EXISTS, GetLastError, HANDLE, HWND, RECT},
    Graphics::Dwm::{DwmSetWindowAttribute, DWMWA_USE_IMMERSIVE_DARK_MODE},
    System::Registry::{
        RegCloseKey, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
        HKEY_CURRENT_USER, KEY_READ, KEY_WRITE, REG_DWORD, REG_SZ,
    },
    UI::HiDpi::{
        GetDpiForSystem, SetProcessDpiAwarenessContext,
        DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2,
    },
    UI::WindowsAndMessaging::{
        GetSystemMetrics, SystemParametersInfoW, SM_CXVIRTUALSCREEN, SM_CYVIRTUALSCREEN,
        SM_XVIRTUALSCREEN, SM_YVIRTUALSCREEN, SPI_GETWORKAREA,
    },
};

#[cfg(windows)]
extern "system" {
    fn CreateMutexW(
        lp_mutex_attributes: *const core::ffi::c_void,
        b_initial_owner: i32,
        lp_name: *const u16,
    ) -> HANDLE;
    fn CreateJobObjectW(
        lp_job_attributes: *const core::ffi::c_void,
        lp_name: *const u16,
    ) -> HANDLE;
    fn SetInformationJobObject(
        h_job: HANDLE,
        job_object_information_class: u32,
        lp_job_object_information: *const core::ffi::c_void,
        cb_job_object_information_length: u32,
    ) -> i32;
    fn AssignProcessToJobObject(h_job: HANDLE, h_process: HANDLE) -> i32;
    fn TerminateJobObject(h_job: HANDLE, u_exit_code: u32) -> i32;
    fn OpenProcess(dw_desired_access: u32, b_inherit_handle: i32, dw_process_id: u32) -> HANDLE;
    fn TerminateProcess(h_process: HANDLE, u_exit_code: u32) -> i32;
    fn GetExitCodeProcess(h_process: HANDLE, lp_exit_code: *mut u32) -> i32;
    fn QueryFullProcessImageNameW(
        h_process: HANDLE,
        dw_flags: u32,
        lp_exe_name: *mut u16,
        lpdw_size: *mut u32,
    ) -> i32;
    fn SetConsoleCtrlHandler(
        handler_routine: Option<unsafe extern "system" fn(u32) -> i32>,
        add: i32,
    ) -> i32;
}

/// Win32 Job Object configured with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`.
/// Guarantees supervised `mihomo.exe` / `xray.exe` / `psiphon` child processes (and indirect
/// descendants) are terminated by the OS kernel immediately if Echelon crashes or exits abruptly.
pub struct ChildJobObject {
    #[cfg(windows)]
    handle: HANDLE,
}

#[cfg(windows)]
unsafe impl Send for ChildJobObject {}
#[cfg(windows)]
unsafe impl Sync for ChildJobObject {}

impl ChildJobObject {
    pub fn new_kill_on_close() -> Result<Self, String> {
        #[cfg(windows)]
        unsafe {
            #[repr(C)]
            #[derive(Default)]
            struct JobObjectBasicLimitInformation {
                per_process_user_time_limit: i64,
                per_job_user_time_limit: i64,
                limit_flags: u32,
                minimum_working_set_size: usize,
                maximum_working_set_size: usize,
                active_process_limit: u32,
                affinity: usize,
                priority_class: u32,
                scheduling_class: u32,
            }
            #[repr(C)]
            #[derive(Default)]
            struct IoCounters {
                read_operation_count: u64,
                write_operation_count: u64,
                other_operation_count: u64,
                read_transfer_count: u64,
                write_transfer_count: u64,
                other_transfer_count: u64,
            }
            #[repr(C)]
            #[derive(Default)]
            struct JobObjectExtendedLimitInformation {
                basic_limit_information: JobObjectBasicLimitInformation,
                io_info: IoCounters,
                process_memory_limit: usize,
                job_memory_limit: usize,
                peak_process_memory_used: usize,
                peak_job_memory_used: usize,
            }
            const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS: u32 = 9;
            const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x2000;

            let handle = CreateJobObjectW(std::ptr::null(), std::ptr::null());
            if handle.is_null() {
                return Err(format!(
                    "CreateJobObjectW failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
            let mut info = JobObjectExtendedLimitInformation::default();
            info.basic_limit_information.limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            let ok = SetInformationJobObject(
                handle,
                JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
                (&info as *const JobObjectExtendedLimitInformation).cast(),
                std::mem::size_of::<JobObjectExtendedLimitInformation>() as u32,
            );
            if ok == 0 {
                let err = std::io::Error::last_os_error();
                CloseHandle(handle);
                return Err(format!("SetInformationJobObject failed: {err}"));
            }
            Ok(Self { handle })
        }
        #[cfg(not(windows))]
        {
            Err("Win32 Job Objects are not available on this platform".into())
        }
    }

    pub fn assign_child(&self, child: &std::process::Child) -> Result<(), String> {
        #[cfg(windows)]
        unsafe {
            use std::os::windows::io::AsRawHandle;
            if self.handle.is_null() {
                return Err("Job Object handle is null".into());
            }
            let proc_handle = child.as_raw_handle() as HANDLE;
            if AssignProcessToJobObject(self.handle, proc_handle) == 0 {
                return Err(format!(
                    "AssignProcessToJobObject failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
            Ok(())
        }
        #[cfg(not(windows))]
        {
            let _ = child;
            Err("Win32 Job Objects are not available on this platform".into())
        }
    }

    pub fn terminate(&self, exit_code: u32) -> Result<(), String> {
        #[cfg(windows)]
        unsafe {
            if self.handle.is_null() {
                return Err("Job Object handle is null".into());
            }
            if TerminateJobObject(self.handle, exit_code) == 0 {
                return Err(format!(
                    "TerminateJobObject failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
            Ok(())
        }
        #[cfg(not(windows))]
        {
            let _ = exit_code;
            Err("Win32 Job Objects are not available on this platform".into())
        }
    }
}

impl Drop for ChildJobObject {
    fn drop(&mut self) {
        #[cfg(windows)]
        unsafe {
            if !self.handle.is_null() {
                CloseHandle(self.handle);
                self.handle = std::ptr::null_mut();
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProcessTerminationOutcome {
    NotChecked,
    ProcessNotFound,
    AccessDenied,
    OpenFailed,
    InspectFailed,
    SkippedIdentityMismatch,
    Terminated,
    TerminateFailed,
    TerminationTimedOut,
    TerminationUnverified,
}

impl Default for ProcessTerminationOutcome {
    fn default() -> Self {
        Self::NotChecked
    }
}

/// Classifies an `OpenProcess` failure OS error code into an unambiguous outcome.
pub fn classify_open_process_error(raw_os_error: Option<i32>) -> ProcessTerminationOutcome {
    match raw_os_error {
        // ERROR_INVALID_PARAMETER (87) or ERROR_NOT_FOUND (1168) => PID does not exist
        Some(87) | Some(1168) => ProcessTerminationOutcome::ProcessNotFound,
        // ERROR_ACCESS_DENIED (5) => process exists or is protected, cannot inspect/terminate
        Some(5) => ProcessTerminationOutcome::AccessDenied,
        _ => ProcessTerminationOutcome::OpenFailed,
    }
}

/// Validates `WaitForSingleObject` return value together with `GetExitCodeProcess`.
pub fn classify_wait_and_exit(
    wait_result: u32,
    exit_code_ok: bool,
    exit_code: u32,
) -> ProcessTerminationOutcome {
    const WAIT_OBJECT_0: u32 = 0;
    const WAIT_TIMEOUT: u32 = 0x0000_0102;
    const STILL_ACTIVE: u32 = 259;

    match wait_result {
        WAIT_OBJECT_0 => {
            if exit_code_ok && exit_code != STILL_ACTIVE {
                ProcessTerminationOutcome::Terminated
            } else {
                ProcessTerminationOutcome::TerminationUnverified
            }
        }
        WAIT_TIMEOUT => ProcessTerminationOutcome::TerminationTimedOut,
        _ => ProcessTerminationOutcome::TerminationUnverified,
    }
}

/// Returns `true` when process state could not be definitively proven exited or unrelated.
pub fn is_process_outcome_unresolved(outcome: &ProcessTerminationOutcome) -> bool {
    matches!(
        outcome,
        ProcessTerminationOutcome::AccessDenied
            | ProcessTerminationOutcome::OpenFailed
            | ProcessTerminationOutcome::InspectFailed
            | ProcessTerminationOutcome::TerminateFailed
            | ProcessTerminationOutcome::TerminationTimedOut
            | ProcessTerminationOutcome::TerminationUnverified
    )
}

/// Strictly compares an executable path against the expected engine identity and/or full path.
/// Never uses substring matching (`contains`), preventing accidental termination of unrelated
/// binaries such as `my-xray-viewer.exe`.
pub fn image_path_matches_expected(
    image_path: &str,
    expected_engine: &str,
    expected_exe_path: &str,
) -> bool {
    let norm_img = image_path.trim().replace('/', "\\").to_ascii_lowercase();
    if norm_img.is_empty() {
        return false;
    }
    let norm_exp_path = expected_exe_path.trim().replace('/', "\\").to_ascii_lowercase();
    if !norm_exp_path.is_empty() {
        return norm_img == norm_exp_path;
    }
    let base = std::path::Path::new(&norm_img)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    let exp = expected_engine.trim().to_ascii_lowercase();
    match exp.as_str() {
        "mihomo" => matches!(base, "mihomo.exe" | "mihomo" | "clash-meta.exe" | "clash-meta"),
        "xray" => matches!(base, "xray.exe" | "xray"),
        "sing-box" | "singbox" => matches!(base, "sing-box.exe" | "sing-box"),
        "psiphon" => matches!(
            base,
            "psiphon3.exe" | "psiphon-tunnel-core.exe" | "warp-plus.exe"
        ),
        "" => matches!(
            base,
            "mihomo.exe"
                | "mihomo"
                | "clash-meta.exe"
                | "clash-meta"
                | "xray.exe"
                | "xray"
                | "sing-box.exe"
                | "sing-box"
        ),
        other => base == other || base == format!("{other}.exe"),
    }
}

/// Verifies that a live OS PID still belongs to the expected VPN engine using exact image matching.
pub fn process_image_matches_engine(pid: u32, expected_engine: &str) -> bool {
    if pid == 0 {
        return false;
    }
    #[cfg(windows)]
    unsafe {
        const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return false;
        }
        let mut buf = vec![0u16; 1024];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len);
        CloseHandle(h);
        if ok == 0 || len == 0 {
            return false;
        }
        let path_str = String::from_utf16_lossy(&buf[..len as usize]);
        image_path_matches_expected(&path_str, expected_engine, "")
    }
    #[cfg(not(windows))]
    {
        let _ = (pid, expected_engine);
        false
    }
}

/// Race-free PID verification and termination using a SINGLE Win32 process handle.
/// Distinguishes `ProcessNotFound` from `AccessDenied`/`OpenFailed` and validates both
/// `WaitForSingleObject` and `GetExitCodeProcess` before reporting `Terminated`.
pub fn verify_and_terminate_engine_process_with_timeout(
    pid: u32,
    expected_engine: &str,
    expected_exe_path: &str,
    wait_timeout_ms: u32,
) -> (ProcessTerminationOutcome, Option<String>) {
    if pid == 0 {
        return (ProcessTerminationOutcome::NotChecked, None);
    }
    #[cfg(windows)]
    unsafe {
        const PROCESS_TERMINATE: u32 = 0x0001;
        const SYNCHRONIZE: u32 = 0x0010_0000;
        const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
        let h = OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE | SYNCHRONIZE,
            0,
            pid,
        );
        if h.is_null() {
            let err = std::io::Error::last_os_error();
            let outcome = classify_open_process_error(err.raw_os_error());
            return (outcome, Some(format!("OpenProcess({pid}) failed: {err}")));
        }
        let mut buf = vec![0u16; 1024];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len);
        if ok == 0 || len == 0 {
            let err = std::io::Error::last_os_error();
            CloseHandle(h);
            return (
                ProcessTerminationOutcome::InspectFailed,
                Some(format!("QueryFullProcessImageNameW({pid}) failed: {err}")),
            );
        }
        let path_str = String::from_utf16_lossy(&buf[..len as usize]);
        if !image_path_matches_expected(&path_str, expected_engine, expected_exe_path) {
            CloseHandle(h);
            return (ProcessTerminationOutcome::SkippedIdentityMismatch, None);
        }
        let term_ok = TerminateProcess(h, 1);
        if term_ok == 0 {
            let err = std::io::Error::last_os_error();
            CloseHandle(h);
            return (
                ProcessTerminationOutcome::TerminateFailed,
                Some(format!("TerminateProcess({pid}) failed: {err}")),
            );
        }
        let wait_rc = WaitForSingleObject(h, wait_timeout_ms);
        let mut exit_code: u32 = 0;
        let exit_ok = GetExitCodeProcess(h, &mut exit_code) != 0;
        let outcome = classify_wait_and_exit(wait_rc, exit_ok, exit_code);
        CloseHandle(h);
        let err_msg = match outcome {
            ProcessTerminationOutcome::Terminated => None,
            ProcessTerminationOutcome::TerminationTimedOut => {
                Some(format!("WaitForSingleObject({pid}) timed out after {wait_timeout_ms}ms"))
            }
            _ => Some(format!(
                "Could not verify termination of PID {pid} (wait_rc={wait_rc}, exit_ok={exit_ok}, exit_code={exit_code})"
            )),
        };
        (outcome, err_msg)
    }
    #[cfg(not(windows))]
    {
        let _ = (pid, expected_engine, expected_exe_path, wait_timeout_ms);
        (ProcessTerminationOutcome::ProcessNotFound, None)
    }
}

pub fn verify_and_terminate_engine_process(
    pid: u32,
    expected_engine: &str,
    expected_exe_path: &str,
) -> (ProcessTerminationOutcome, Option<String>) {
    verify_and_terminate_engine_process_with_timeout(pid, expected_engine, expected_exe_path, 3000)
}

/// Registers a Windows console control handler (CTRL_C, CTRL_BREAK, CTRL_CLOSE, CTRL_SHUTDOWN)
/// that invokes `on_ctrl` once before exiting.
#[cfg(windows)]
static CONSOLE_CTRL_CB: std::sync::OnceLock<std::sync::Mutex<Option<Box<dyn Fn() + Send + Sync>>>> =
    std::sync::OnceLock::new();

#[cfg(windows)]
unsafe extern "system" fn console_ctrl_trampoline(_ctrl_type: u32) -> i32 {
    if let Some(m) = CONSOLE_CTRL_CB.get() {
        if let Ok(mut guard) = m.lock() {
            if let Some(cb) = guard.take() {
                cb();
            }
        }
    }
    0 // allow default termination after cleanup
}

pub fn install_console_ctrl_handler(cb: impl Fn() + Send + Sync + 'static) {
    #[cfg(windows)]
    {
        let slot = CONSOLE_CTRL_CB.get_or_init(|| std::sync::Mutex::new(None));
        if let Ok(mut guard) = slot.lock() {
            *guard = Some(Box::new(cb));
        }
        unsafe {
            let _ = SetConsoleCtrlHandler(Some(console_ctrl_trampoline), 1);
        }
    }
    #[cfg(not(windows))]
    {
        let _ = cb;
    }
}

#[cfg(windows)]
fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

pub struct SingleInstanceGuard {
    #[cfg(windows)]
    handle: HANDLE,
}

#[cfg(windows)]
unsafe impl Send for SingleInstanceGuard {}
#[cfg(windows)]
unsafe impl Sync for SingleInstanceGuard {}

impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        #[cfg(windows)]
        unsafe {
            if !self.handle.is_null() {
                CloseHandle(self.handle);
            }
        }
    }
}

/// Acquire a Windows named mutex. Returns `Ok(Some(guard))` if we are the primary instance,
/// or `Ok(None)` if another instance is already running.
pub fn acquire_single_instance(mutex_name: &str) -> Option<SingleInstanceGuard> {
    #[cfg(windows)]
    unsafe {
        let wide = to_wide(mutex_name);
        let handle = CreateMutexW(std::ptr::null(), 0, wide.as_ptr());
        if handle.is_null() {
            return Some(SingleInstanceGuard { handle });
        }
        if GetLastError() == ERROR_ALREADY_EXISTS {
            CloseHandle(handle);
            return None;
        }
        Some(SingleInstanceGuard { handle })
    }
    #[cfg(not(windows))]
    {
        let _ = mutex_name;
        Some(SingleInstanceGuard {})
    }
}

/// Enable Windows 11 dark title bar and rounded window corners.
pub fn apply_windows_dwm(hwnd_raw: isize, dark: bool) {
    #[cfg(windows)]
    unsafe {
        let hwnd = hwnd_raw as HWND;
        let val: i32 = if dark { 1 } else { 0 };
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_USE_IMMERSIVE_DARK_MODE as u32,
            &val as *const i32 as *const _,
            std::mem::size_of::<i32>() as u32,
        );
        // DWMWA_WINDOW_CORNER_PREFERENCE = 33, DWMWCP_ROUND = 2 (silently ignored on Win10)
        let corner: i32 = 2;
        let _ = DwmSetWindowAttribute(
            hwnd,
            33,
            &corner as *const i32 as *const _,
            std::mem::size_of::<i32>() as u32,
        );
    }
    #[cfg(not(windows))]
    {
        let _ = (hwnd_raw, dark);
    }
}

pub fn open_folder_in_explorer(path: &std::path::Path) -> Result<(), String> {
    #[cfg(windows)]
    {
        std::process::Command::new("explorer.exe")
            .arg(path)
            .spawn()
            .map_err(|e| e.to_string())?;
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        Ok(())
    }
}

const RUN_KEY: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Run";
const APP_REG_NAME: &str = "MasqueLanternStudio";

pub fn is_autostart_enabled() -> bool {
    #[cfg(windows)]
    unsafe {
        let subkey = to_wide(RUN_KEY);
        let val_name = to_wide(APP_REG_NAME);
        let mut hkey = std::ptr::null_mut();
        if RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_READ, &mut hkey) != 0 {
            return false;
        }
        let mut size: u32 = 0;
        let res = RegQueryValueExW(
            hkey,
            val_name.as_ptr(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut size,
        );
        RegCloseKey(hkey);
        res == 0 && size > 0
    }
    #[cfg(not(windows))]
    false
}

pub fn set_autostart(enabled: bool) -> Result<(), String> {
    #[cfg(windows)]
    unsafe {
        let subkey = to_wide(RUN_KEY);
        let val_name = to_wide(APP_REG_NAME);
        let mut hkey = std::ptr::null_mut();
        let rc = RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_WRITE, &mut hkey);
        if rc != 0 {
            return Err(format!("Failed to open HKCU Run key (code {rc})"));
        }
        let res = if enabled {
            let exe = std::env::current_exe().map_err(|e| e.to_string())?;
            let cmd = format!("\"{}\" --minimized", exe.display());
            let wide_cmd = to_wide(&cmd);
            let bytes_len = (wide_cmd.len() * 2) as u32;
            RegSetValueExW(
                hkey,
                val_name.as_ptr(),
                0,
                REG_SZ,
                wide_cmd.as_ptr() as *const u8,
                bytes_len,
            )
        } else {
            let r = RegDeleteValueW(hkey, val_name.as_ptr());
            if r == 2 { 0 } else { r } // ERROR_FILE_NOT_FOUND is fine
        };
        RegCloseKey(hkey);
        if res == 0 {
            Ok(())
        } else {
            Err(format!("Registry write failed (code {res})"))
        }
    }
    #[cfg(not(windows))]
    {
        let _ = enabled;
        Ok(())
    }
}

/// Enable Windows Per-Monitor DPI v2 awareness before creating any windows or event loops.
pub fn enable_per_monitor_dpi_v2() {
    #[cfg(windows)]
    unsafe {
        let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    }
}

/// Query the primary Windows system DPI (96 = 100%, 144 = 150%, 192 = 200%).
pub fn get_system_dpi() -> u32 {
    #[cfg(windows)]
    unsafe {
        let dpi = GetDpiForSystem();
        if (72..=480).contains(&dpi) {
            dpi
        } else {
            96
        }
    }
    #[cfg(not(windows))]
    96
}

/// Return the primary monitor work area in logical (96-DPI-scaled) pixels.
pub fn get_primary_work_area_logical() -> (u32, u32) {
    #[cfg(windows)]
    unsafe {
        let mut rect = RECT {
            left: 0,
            top: 0,
            right: 0,
            bottom: 0,
        };
        let scale = (get_system_dpi() as f64 / 96.0).max(1.0);
        if SystemParametersInfoW(SPI_GETWORKAREA, 0, &mut rect as *mut RECT as *mut _, 0) != 0 {
            let phys_w = (rect.right - rect.left).max(640) as f64;
            let phys_h = (rect.bottom - rect.top).max(480) as f64;
            let log_w = (phys_w / scale).round() as u32;
            let log_h = (phys_h / scale).round() as u32;
            return (log_w.clamp(640, 3840), log_h.clamp(480, 2160));
        }
        (1280, 800)
    }
    #[cfg(not(windows))]
    (1280, 800)
}

/// Validate saved window geometry against current DPI-scaled virtual desktop bounds.
pub fn sanitize_geometry(g: WindowGeometry) -> WindowGeometry {
    let (work_w, work_h) = get_primary_work_area_logical();
    let max_w = work_w.max(640);
    let max_h = work_h.max(480);
    let width = g.width.clamp(420, max_w);
    let height = g.height.clamp(380, max_h);
    #[cfg(windows)]
    unsafe {
        let scale = (get_system_dpi() as f64 / 96.0).max(1.0);
        let vx = (GetSystemMetrics(SM_XVIRTUALSCREEN) as f64 / scale).round() as i32;
        let vy = (GetSystemMetrics(SM_YVIRTUALSCREEN) as f64 / scale).round() as i32;
        let vw = ((GetSystemMetrics(SM_CXVIRTUALSCREEN).max(1280) as f64) / scale).round() as i32;
        let vh = ((GetSystemMetrics(SM_CYVIRTUALSCREEN).max(720) as f64) / scale).round() as i32;
        let x = if g.x < vx - 100 || g.x > vx + vw - 120 {
            100
        } else {
            g.x
        };
        let y = if g.y < vy - 40 || g.y > vy + vh - 120 {
            80
        } else {
            g.y
        };
        WindowGeometry {
            x,
            y,
            width,
            height,
            maximized: g.maximized,
        }
    }
    #[cfg(not(windows))]
    WindowGeometry {
        x: g.x.max(0),
        y: g.y.max(0),
        width,
        height,
        maximized: g.maximized,
    }
}

fn is_virtual_adapter_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    [
        "vethernet",
        "wsl",
        "docker",
        "hyper-v",
        "loopback",
        "virtual",
        "tun",
        "tap",
        "wintun",
        "wireguard",
        "sing-box",
        "meta",
        "tailscale",
        "zerotier",
        "nordlynx",
        "clash",
        "mihomo",
        "vmware",
        "vbox",
        "npcap",
        "warp",
        "cloudflare",
        "psiphon",
        "v2ray",
        "hiddify",
        "nekobox",
        "outline",
        "sing",
    ]
    .iter()
    .any(|kw| lower.contains(kw))
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, Default)]
pub struct PhysicalEgressInfo {
    pub adapter_name: String,
    pub ipv4: Option<String>,
    pub if_index: Option<u32>,
    pub virtual_adapters_skipped: Vec<String>,
}

#[cfg(windows)]
fn query_best_if_index_for_ipv4(ip: std::net::Ipv4Addr) -> Option<u32> {
    #[link(name = "iphlpapi")]
    extern "system" {
        fn GetBestInterface(dw_dest_addr: u32, pdw_best_if_index: *mut u32) -> u32;
    }
    let o = ip.octets();
    let on_link_peer = std::net::Ipv4Addr::new(o[0], o[1], o[2], if o[3] == 1 { 2 } else { 1 });
    let dest_addr = u32::from_ne_bytes(on_link_peer.octets());
    let mut best_if: u32 = 0;
    let rc = unsafe { GetBestInterface(dest_addr, &mut best_if) };
    if rc == 0 && best_if != 0 {
        Some(best_if)
    } else {
        None
    }
}

#[cfg(not(windows))]
fn query_best_if_index_for_ipv4(_ip: std::net::Ipv4Addr) -> Option<u32> {
    None
}

#[cfg(windows)]
pub fn bind_socket_to_physical_if(raw_sock: std::os::windows::io::RawSocket, if_index: u32) {
    #[link(name = "ws2_32")]
    extern "system" {
        fn setsockopt(s: usize, level: i32, optname: i32, optval: *const u8, optlen: i32) -> i32;
    }
    const IPPROTO_IP: i32 = 0;
    const IP_UNICAST_IF: i32 = 31;
    let net_idx = if_index.to_be();
    unsafe {
        let _ = setsockopt(
            raw_sock as usize,
            IPPROTO_IP,
            IP_UNICAST_IF,
            &net_idx as *const u32 as *const u8,
            std::mem::size_of::<u32>() as i32,
        );
    }
}

#[cfg(not(windows))]
pub fn bind_socket_to_physical_if(_raw_sock: usize, _if_index: u32) {}

static EGRESS_CACHE: std::sync::OnceLock<
    std::sync::RwLock<Option<(std::time::Instant, PhysicalEgressInfo)>>,
> = std::sync::OnceLock::new();

const EGRESS_CACHE_TTL: std::time::Duration = std::time::Duration::from_secs(15);

pub fn invalidate_physical_egress_cache() {
    if let Some(lock) = EGRESS_CACHE.get() {
        if let Ok(mut w) = lock.write() {
            *w = None;
        }
    }
    crate::latency::clear_dns_cache();
}

pub fn detect_physical_egress() -> PhysicalEgressInfo {
    let cache = EGRESS_CACHE.get_or_init(|| std::sync::RwLock::new(None));
    if let Ok(r) = cache.read() {
        if let Some((ts, ref info)) = *r {
            if ts.elapsed() < EGRESS_CACHE_TTL {
                return info.clone();
            }
        }
    }
    detect_physical_egress_fresh()
}

pub fn detect_physical_egress_fresh() -> PhysicalEgressInfo {
    let info = compute_physical_egress();
    let cache = EGRESS_CACHE.get_or_init(|| std::sync::RwLock::new(None));
    if let Ok(mut w) = cache.write() {
        *w = Some((std::time::Instant::now(), info.clone()));
    }
    info
}

fn compute_physical_egress() -> PhysicalEgressInfo {
    let mut skipped: Vec<String> = Vec::new();
    let mut candidates: Vec<(u8, String, std::net::Ipv4Addr)> = Vec::new();
    if let Ok(ifaces) = local_ip_address::list_afinet_netifas() {
        for (name, ip) in ifaces {
            let std::net::IpAddr::V4(v4) = ip else { continue };
            if v4.is_loopback() || v4.is_link_local() || v4.is_unspecified() {
                continue;
            }
            if is_virtual_adapter_name(&name) {
                if !skipped.contains(&name) {
                    skipped.push(name);
                }
                continue;
            }
            let o = v4.octets();
            if (o[0] == 100 && (o[1] & 0xC0) == 64)
                || (o[0] == 10 && o[1] == 10 && o[2] == 1 && o[3] == 1)
                || (o[0] == 172 && (o[1] == 16 || o[1] == 19) && o[2] == 0)
                || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
            {
                if !skipped.contains(&name) {
                    skipped.push(name);
                }
                continue;
            }
            let prio = if o[0] == 192 && o[1] == 168 {
                0
            } else if o[0] == 10 {
                1
            } else if o[0] == 172 && (16..=31).contains(&o[1]) {
                2
            } else {
                3
            };
            candidates.push((prio, name, v4));
        }
    }
    candidates.sort_by_key(|(p, _, _)| *p);
    if let Some((_, adapter_name, v4)) = candidates.into_iter().next() {
        let if_index = query_best_if_index_for_ipv4(v4);
        return PhysicalEgressInfo {
            adapter_name,
            ipv4: Some(v4.to_string()),
            if_index,
            virtual_adapters_skipped: skipped,
        };
    }
    PhysicalEgressInfo {
        adapter_name: String::new(),
        ipv4: get_lan_ipv4_uncached(),
        if_index: None,
        virtual_adapters_skipped: skipped,
    }
}

pub fn get_lan_ipv4() -> Option<String> {
    if let Some(ip) = detect_physical_egress().ipv4 {
        return Some(ip);
    }
    get_lan_ipv4_uncached()
}

fn get_lan_ipv4_uncached() -> Option<String> {
    if let Ok(ifaces) = local_ip_address::list_afinet_netifas() {
        let mut candidates: Vec<(u8, String)> = Vec::new();
        for (name, ip) in ifaces {
            let std::net::IpAddr::V4(v4) = ip else { continue };
            if v4.is_loopback() || v4.is_link_local() || v4.is_unspecified() {
                continue;
            }
            if is_virtual_adapter_name(&name) {
                continue;
            }
            let o = v4.octets();
            // Skip CGNAT (100.64.0.0/10) and common virtual TUN/VPN adapters
            if (o[0] == 100 && (o[1] & 0xC0) == 64)
                || (o[0] == 10 && o[1] == 10 && o[2] == 1 && o[3] == 1)
                || (o[0] == 172 && (o[1] == 16 || o[1] == 19) && o[2] == 0)
                || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
            {
                continue;
            }
            let prio = if o[0] == 192 && o[1] == 168 {
                0
            } else if o[0] == 10 {
                1
            } else if o[0] == 172 && (16..=31).contains(&o[1]) {
                2
            } else {
                3
            };
            candidates.push((prio, v4.to_string()));
        }
        candidates.sort_by_key(|(p, _)| *p);
        if let Some((_, best)) = candidates.into_iter().next() {
            return Some(best);
        }
    }
    local_ip_address::local_ip().ok().and_then(|ip| {
        if ip.is_ipv4() && !ip.is_loopback() {
            Some(ip.to_string())
        } else {
            None
        }
    })
}

/// Return the embedded 64x64 RGBA flagship app/tray icon.
pub fn generate_app_icon_rgba() -> (Vec<u8>, u32, u32) {
    let bytes: &[u8] = include_bytes!("../assets/icon_64.rgba");
    (bytes.to_vec(), 64, 64)
}

#[cfg(windows)]
#[repr(C)]
struct CryptoApiBlob {
    cb_data: u32,
    pb_data: *mut u8,
}

#[cfg(windows)]
#[link(name = "crypt32")]
extern "system" {
    fn CryptProtectData(
        p_data_in: *const CryptoApiBlob,
        sz_data_descr: *const u16,
        p_optional_entropy: *const CryptoApiBlob,
        pv_reserved: *mut core::ffi::c_void,
        p_prompt_struct: *mut core::ffi::c_void,
        dw_flags: u32,
        p_data_out: *mut CryptoApiBlob,
    ) -> i32;

    fn CryptUnprotectData(
        p_data_in: *const CryptoApiBlob,
        ppsz_data_descr: *mut *mut u16,
        p_optional_entropy: *const CryptoApiBlob,
        pv_reserved: *mut core::ffi::c_void,
        p_prompt_struct: *mut core::ffi::c_void,
        dw_flags: u32,
        p_data_out: *mut CryptoApiBlob,
    ) -> i32;
}

#[cfg(windows)]
#[link(name = "kernel32")]
extern "system" {
    fn LocalFree(hmem: *mut core::ffi::c_void) -> *mut core::ffi::c_void;
    fn MoveFileExW(lp_existing_file_name: *const u16, lp_new_file_name: *const u16, dw_flags: u32) -> i32;
    fn WaitForSingleObject(h_handle: HANDLE, dw_milliseconds: u32) -> u32;
    fn ReleaseMutex(h_mutex: HANDLE) -> i32;
}

const DPAPI_PREFIX: &str = "enc:dpapi:";
#[cfg(windows)]
const DPAPI_ENTROPY: &[u8] = b"MasqueLanternStudio-DPAPI-v4";
#[cfg(windows)]
const CRYPTPROTECT_UI_FORBIDDEN: u32 = 0x1;

pub fn is_dpapi_available() -> bool {
    cfg!(windows)
}

pub fn is_dpapi_ciphertext(s: &str) -> bool {
    s.starts_with(DPAPI_PREFIX)
}

pub struct CrossProcessLock {
    #[cfg(windows)]
    handle: HANDLE,
}

#[cfg(windows)]
unsafe impl Send for CrossProcessLock {}
#[cfg(windows)]
unsafe impl Sync for CrossProcessLock {}

impl Drop for CrossProcessLock {
    fn drop(&mut self) {
        #[cfg(windows)]
        unsafe {
            if !self.handle.is_null() {
                ReleaseMutex(self.handle);
                CloseHandle(self.handle);
            }
        }
    }
}

pub fn acquire_cross_process_lock(name: &str) -> Option<CrossProcessLock> {
    #[cfg(windows)]
    unsafe {
        let wide = to_wide(name);
        let handle = CreateMutexW(std::ptr::null(), 0, wide.as_ptr());
        if handle.is_null() {
            return None;
        }
        // Wait up to 5 seconds; WAIT_OBJECT_0 (0) or WAIT_ABANDONED (0x80) both grant ownership
        let wait_res = WaitForSingleObject(handle, 5000);
        if wait_res == 0 || wait_res == 0x80 {
            Some(CrossProcessLock { handle })
        } else {
            CloseHandle(handle);
            None
        }
    }
    #[cfg(not(windows))]
    {
        let _ = name;
        Some(CrossProcessLock {})
    }
}

pub fn dpapi_encrypt_string(plain: &str) -> Result<String, String> {
    if plain.is_empty() || plain.starts_with(DPAPI_PREFIX) {
        return Ok(plain.to_string());
    }
    #[cfg(windows)]
    {
        use base64::{engine::general_purpose::STANDARD, Engine as _};
        let mut in_bytes = plain.as_bytes().to_vec();
        let mut entropy_bytes = DPAPI_ENTROPY.to_vec();
        let in_blob = CryptoApiBlob {
            cb_data: in_bytes.len() as u32,
            pb_data: in_bytes.as_mut_ptr(),
        };
        let entropy_blob = CryptoApiBlob {
            cb_data: entropy_bytes.len() as u32,
            pb_data: entropy_bytes.as_mut_ptr(),
        };
        let mut out_blob = CryptoApiBlob {
            cb_data: 0,
            pb_data: std::ptr::null_mut(),
        };
        let ok = unsafe {
            CryptProtectData(
                &in_blob,
                std::ptr::null(),
                &entropy_blob,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            )
        };
        crate::security::zeroize_bytes(&mut in_bytes);
        crate::security::zeroize_bytes(&mut entropy_bytes);
        if ok == 0 || out_blob.pb_data.is_null() {
            return Err("DPAPI CryptProtectData failed".into());
        }
        let cipher = unsafe {
            let slice = std::slice::from_raw_parts_mut(out_blob.pb_data, out_blob.cb_data as usize);
            let copy = slice.to_vec();
            crate::security::zeroize_bytes(slice);
            LocalFree(out_blob.pb_data as *mut core::ffi::c_void);
            copy
        };
        Ok(format!("{DPAPI_PREFIX}{}", STANDARD.encode(&cipher)))
    }
    #[cfg(not(windows))]
    {
        Ok(plain.to_string())
    }
}

pub fn dpapi_decrypt_string(stored: &str) -> Result<String, String> {
    let Some(b64) = stored.strip_prefix(DPAPI_PREFIX) else {
        return Ok(stored.to_string());
    };
    #[cfg(windows)]
    {
        use base64::{engine::general_purpose::STANDARD, Engine as _};
        let mut cipher = STANDARD
            .decode(b64.trim())
            .map_err(|e| format!("Invalid DPAPI base64 payload: {e}"))?;
        let mut entropy_bytes = DPAPI_ENTROPY.to_vec();
        let in_blob = CryptoApiBlob {
            cb_data: cipher.len() as u32,
            pb_data: cipher.as_mut_ptr(),
        };
        let entropy_blob = CryptoApiBlob {
            cb_data: entropy_bytes.len() as u32,
            pb_data: entropy_bytes.as_mut_ptr(),
        };
        let mut out_blob = CryptoApiBlob {
            cb_data: 0,
            pb_data: std::ptr::null_mut(),
        };
        let ok = unsafe {
            CryptUnprotectData(
                &in_blob,
                std::ptr::null_mut(),
                &entropy_blob,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            )
        };
        crate::security::zeroize_bytes(&mut entropy_bytes);
        if ok == 0 || out_blob.pb_data.is_null() {
            return Err("DPAPI CryptUnprotectData failed".into());
        }
        let plain_bytes = unsafe {
            let slice = std::slice::from_raw_parts_mut(out_blob.pb_data, out_blob.cb_data as usize);
            let copy = slice.to_vec();
            crate::security::zeroize_bytes(slice);
            LocalFree(out_blob.pb_data as *mut core::ffi::c_void);
            copy
        };
        let res = String::from_utf8(plain_bytes).map_err(|e| format!("Invalid UTF-8 from DPAPI: {e}"));
        res
    }
    #[cfg(not(windows))]
    {
        let _ = b64;
        Err("DPAPI encrypted secret cannot be decrypted on non-Windows host".into())
    }
}

pub fn atomic_replace_file(src: &std::path::Path, dst: &std::path::Path) -> Result<(), String> {
    #[cfg(windows)]
    {
        const MOVEFILE_REPLACE_EXISTING: u32 = 0x1;
        const MOVEFILE_WRITE_THROUGH: u32 = 0x8;
        let w_src = to_wide(&src.to_string_lossy());
        let w_dst = to_wide(&dst.to_string_lossy());
        let ok = unsafe {
            MoveFileExW(
                w_src.as_ptr(),
                w_dst.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        };
        if ok != 0 {
            Ok(())
        } else {
            Err(format!("MoveFileExW failed: {}", std::io::Error::last_os_error()))
        }
    }
    #[cfg(not(windows))]
    {
        std::fs::rename(src, dst).map_err(|e| e.to_string())
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SystemProxySnapshot {
    pub proxy_enable: u32,
    pub proxy_server: String,
    pub proxy_override: String,
}

pub const ECHELON_PROXY_OVERRIDE: &str = "localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*;<local>";

fn default_guard_schema() -> u32 {
    3
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProxyGuardRecord {
    #[serde(default = "default_guard_schema")]
    pub schema_version: u32,
    pub pid: u32,
    pub snapshot: SystemProxySnapshot,
    #[serde(default)]
    pub applied_proxy_enable: Option<u32>,
    #[serde(default)]
    pub applied_proxy_server: Option<String>,
    #[serde(default)]
    pub applied_proxy_override: Option<String>,
    #[serde(default)]
    pub engine_name: String,
    #[serde(default)]
    pub exe_path: String,
    #[serde(default)]
    pub mode: String,
    #[serde(default)]
    pub listen_port: u16,
    #[serde(default)]
    pub created_at_unix: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyRestorePlan {
    pub restore_enable: bool,
    pub restore_server: bool,
    pub restore_override: bool,
    pub user_modified_enable: bool,
    pub user_modified_server: bool,
    pub user_modified_override: bool,
    pub target_snapshot: SystemProxySnapshot,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NetworkRecoveryReport {
    pub proxy_guard_found: bool,
    #[serde(default)]
    pub proxy_guard_corrupted: bool,
    pub pid_checked: Option<u32>,
    pub pid_terminated: bool,
    pub pid_skipped_mismatch: bool,
    #[serde(default)]
    pub pid_termination_outcome: ProcessTerminationOutcome,
    pub proxy_restored: bool,
    #[serde(default)]
    pub proxy_restored_fields: Vec<String>,
    #[serde(default)]
    pub proxy_restore_skipped_user_modified: bool,
    #[serde(default)]
    pub proxy_user_modified_fields: Vec<String>,
    pub stale_configs_removed: usize,
    pub egress_cache_invalidated: bool,
    #[serde(default)]
    pub recovery_unresolved: bool,
    #[serde(default)]
    pub degraded: bool,
    #[serde(default)]
    pub errors: Vec<String>,
}

fn proxy_guard_path(data_dir: &std::path::Path) -> std::path::PathBuf {
    data_dir.join("vpn_runtime").join("proxy_guard.json")
}

#[cfg(windows)]
fn current_user_sid_string() -> Result<String, String> {
    unsafe {
        #[link(name = "advapi32")]
        extern "system" {
            fn ConvertSidToStringSidW(
                sid: *const core::ffi::c_void,
                string_sid: *mut *mut u16,
            ) -> i32;
        }
        const TOKEN_QUERY: u32 = 0x0008;
        const TOKEN_USER_CLASS: u32 = 1;

        let mut token: isize = 0;
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return Err("OpenProcessToken failed".into());
        }
        let mut needed: u32 = 0;
        let _ = GetTokenInformation(token, TOKEN_USER_CLASS, std::ptr::null_mut(), 0, &mut needed);
        if needed == 0 {
            CloseHandle(token as HANDLE);
            return Err("GetTokenInformation size query failed".into());
        }
        let mut buf = vec![0u8; needed as usize];
        let ok = GetTokenInformation(
            token,
            TOKEN_USER_CLASS,
            buf.as_mut_ptr().cast(),
            needed,
            &mut needed,
        );
        CloseHandle(token as HANDLE);
        if ok == 0 {
            return Err("GetTokenInformation(TokenUser) failed".into());
        }
        let psid = *(buf.as_ptr() as *const *const core::ffi::c_void);
        if psid.is_null() {
            return Err("Current user SID pointer is null".into());
        }
        let mut sid_str_ptr: *mut u16 = std::ptr::null_mut();
        if ConvertSidToStringSidW(psid, &mut sid_str_ptr) == 0 || sid_str_ptr.is_null() {
            return Err("ConvertSidToStringSidW failed".into());
        }
        let mut sid_len = 0usize;
        while *sid_str_ptr.add(sid_len) != 0 {
            sid_len += 1;
        }
        let user_sid = String::from_utf16_lossy(std::slice::from_raw_parts(sid_str_ptr, sid_len));
        LocalFree(sid_str_ptr.cast());
        Ok(user_sid)
    }
}

/// Restricts a file or directory DACL on Windows to the current user SID and SYSTEM only.
pub fn restrict_path_to_current_user(path: &std::path::Path) -> Result<(), String> {
    #[cfg(windows)]
    unsafe {
        #[link(name = "advapi32")]
        extern "system" {
            fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
                string_sd: *const u16,
                string_sd_revision: u32,
                security_descriptor: *mut *mut core::ffi::c_void,
                security_descriptor_size: *mut u32,
            ) -> i32;
            fn GetSecurityDescriptorDacl(
                sd: *const core::ffi::c_void,
                dacl_present: *mut i32,
                dacl: *mut *mut core::ffi::c_void,
                dacl_defaulted: *mut i32,
            ) -> i32;
            fn SetNamedSecurityInfoW(
                object_name: *mut u16,
                object_type: u32,
                security_info: u32,
                owner: *mut core::ffi::c_void,
                group: *mut core::ffi::c_void,
                dacl: *mut core::ffi::c_void,
                sacl: *mut core::ffi::c_void,
            ) -> u32;
        }
        const SDDL_REVISION_1: u32 = 1;
        const SE_FILE_OBJECT: u32 = 1;
        const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
        const PROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x8000_0000;

        let user_sid = current_user_sid_string()?;
        let sddl = format!("D:P(A;OICI;FA;;;{user_sid})(A;OICI;FA;;;SY)");
        let w_sddl = to_wide(&sddl);
        let mut sd_ptr: *mut core::ffi::c_void = std::ptr::null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            w_sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut sd_ptr,
            std::ptr::null_mut(),
        ) == 0
            || sd_ptr.is_null()
        {
            return Err("ConvertStringSecurityDescriptorToSecurityDescriptorW failed".into());
        }
        let mut dacl_present: i32 = 0;
        let mut dacl_ptr: *mut core::ffi::c_void = std::ptr::null_mut();
        let mut dacl_defaulted: i32 = 0;
        let dacl_ok =
            GetSecurityDescriptorDacl(sd_ptr, &mut dacl_present, &mut dacl_ptr, &mut dacl_defaulted);
        if dacl_ok == 0 || dacl_present == 0 || dacl_ptr.is_null() {
            LocalFree(sd_ptr);
            return Err("GetSecurityDescriptorDacl failed".into());
        }
        let mut w_path = to_wide(&path.to_string_lossy());
        let rc = SetNamedSecurityInfoW(
            w_path.as_mut_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            dacl_ptr,
            std::ptr::null_mut(),
        );
        LocalFree(sd_ptr);
        if rc != 0 {
            return Err(format!("SetNamedSecurityInfoW failed (code {rc})"));
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        Ok(())
    }
}

/// Reads back the live Win32 NTFS security descriptor on `path` and verifies that:
/// 1. The DACL is present and protected (`SE_DACL_PROTECTED`).
/// 2. The current user SID is explicitly present.
/// 3. Every ACE grants access ONLY to the current user SID or `LOCAL_SYSTEM` (`S-1-5-18`).
pub fn verify_path_restricted_to_current_user(path: &std::path::Path) -> Result<(), String> {
    #[cfg(windows)]
    unsafe {
        #[repr(C)]
        struct AclSizeInformation {
            ace_count: u32,
            acl_bytes_in_use: u32,
            acl_bytes_free: u32,
        }
        #[repr(C)]
        struct AceHeader {
            ace_type: u8,
            ace_flags: u8,
            ace_size: u16,
        }
        #[link(name = "advapi32")]
        extern "system" {
            fn GetNamedSecurityInfoW(
                object_name: *const u16,
                object_type: u32,
                security_info: u32,
                owner: *mut *mut core::ffi::c_void,
                group: *mut *mut core::ffi::c_void,
                dacl: *mut *mut core::ffi::c_void,
                sacl: *mut *mut core::ffi::c_void,
                security_descriptor: *mut *mut core::ffi::c_void,
            ) -> u32;
            fn GetSecurityDescriptorControl(
                sd: *const core::ffi::c_void,
                control: *mut u16,
                revision: *mut u32,
            ) -> i32;
            fn GetAclInformation(
                acl: *const core::ffi::c_void,
                acl_info: *mut core::ffi::c_void,
                acl_info_len: u32,
                acl_info_class: u32,
            ) -> i32;
            fn GetAce(
                acl: *const core::ffi::c_void,
                ace_index: u32,
                ace: *mut *mut core::ffi::c_void,
            ) -> i32;
            fn ConvertSidToStringSidW(
                sid: *const core::ffi::c_void,
                string_sid: *mut *mut u16,
            ) -> i32;
        }
        const SE_FILE_OBJECT: u32 = 1;
        const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
        const SE_DACL_PROTECTED: u16 = 0x1000;
        const ACL_SIZE_INFORMATION_CLASS: u32 = 2;

        let user_sid = current_user_sid_string()?;
        let w_path = to_wide(&path.to_string_lossy());
        let mut dacl_ptr: *mut core::ffi::c_void = std::ptr::null_mut();
        let mut sd_ptr: *mut core::ffi::c_void = std::ptr::null_mut();
        let rc = GetNamedSecurityInfoW(
            w_path.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut dacl_ptr,
            std::ptr::null_mut(),
            &mut sd_ptr,
        );
        if rc != 0 || sd_ptr.is_null() {
            return Err(format!("GetNamedSecurityInfoW failed (code {rc})"));
        }
        let mut control: u16 = 0;
        let mut rev: u32 = 0;
        if GetSecurityDescriptorControl(sd_ptr, &mut control, &mut rev) == 0 {
            LocalFree(sd_ptr);
            return Err("GetSecurityDescriptorControl failed".into());
        }
        if (control & SE_DACL_PROTECTED) == 0 {
            LocalFree(sd_ptr);
            return Err(format!("DACL is not protected on '{}'", path.display()));
        }
        if dacl_ptr.is_null() {
            LocalFree(sd_ptr);
            return Err(format!("Null DACL (everyone allowed) on '{}'", path.display()));
        }
        let mut size_info = AclSizeInformation {
            ace_count: 0,
            acl_bytes_in_use: 0,
            acl_bytes_free: 0,
        };
        if GetAclInformation(
            dacl_ptr,
            (&mut size_info as *mut AclSizeInformation).cast(),
            std::mem::size_of::<AclSizeInformation>() as u32,
            ACL_SIZE_INFORMATION_CLASS,
        ) == 0
        {
            LocalFree(sd_ptr);
            return Err("GetAclInformation failed".into());
        }
        if size_info.ace_count == 0 {
            LocalFree(sd_ptr);
            return Err(format!("Empty DACL on '{}'", path.display()));
        }
        let mut found_user = false;
        for i in 0..size_info.ace_count {
            let mut ace_ptr: *mut core::ffi::c_void = std::ptr::null_mut();
            if GetAce(dacl_ptr, i, &mut ace_ptr) == 0 || ace_ptr.is_null() {
                LocalFree(sd_ptr);
                return Err(format!("GetAce({i}) failed"));
            }
            let hdr = &*(ace_ptr as *const AceHeader);
            // ACCESS_ALLOWED_ACE (0) / ACCESS_DENIED_ACE (1): SID starts at byte offset 8
            if hdr.ace_type != 0 && hdr.ace_type != 1 {
                LocalFree(sd_ptr);
                return Err(format!("Unexpected ACE type {} on '{}'", hdr.ace_type, path.display()));
            }
            let sid_ptr = (ace_ptr as *const u8).add(8) as *const core::ffi::c_void;
            let mut sid_str_ptr: *mut u16 = std::ptr::null_mut();
            if ConvertSidToStringSidW(sid_ptr, &mut sid_str_ptr) == 0 || sid_str_ptr.is_null() {
                LocalFree(sd_ptr);
                return Err("ConvertSidToStringSidW failed on ACE SID".into());
            }
            let mut len = 0usize;
            while *sid_str_ptr.add(len) != 0 {
                len += 1;
            }
            let sid_str = String::from_utf16_lossy(std::slice::from_raw_parts(sid_str_ptr, len));
            LocalFree(sid_str_ptr.cast());
            if sid_str.eq_ignore_ascii_case(&user_sid) {
                found_user = true;
            } else if sid_str != "S-1-5-18" {
                LocalFree(sd_ptr);
                return Err(format!(
                    "Unexpected principal SID '{sid_str}' in DACL of '{}'",
                    path.display()
                ));
            }
        }
        LocalFree(sd_ptr);
        if !found_user {
            return Err(format!(
                "Current user SID '{user_sid}' missing from DACL of '{}'",
                path.display()
            ));
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        Ok(())
    }
}

/// Applies the protected user+SYSTEM DACL and immediately verifies the live descriptor.
pub fn restrict_and_verify_path_to_current_user(path: &std::path::Path) -> Result<(), String> {
    restrict_path_to_current_user(path)?;
    verify_path_restricted_to_current_user(path)
}

pub fn save_proxy_guard(
    data_dir: &std::path::Path,
    snapshot: &SystemProxySnapshot,
    pid: u32,
) -> Result<(), String> {
    save_proxy_guard_detailed(data_dir, snapshot, pid, "", "", "system_proxy", 0)
}

pub fn save_proxy_guard_detailed(
    data_dir: &std::path::Path,
    snapshot: &SystemProxySnapshot,
    pid: u32,
    engine_name: &str,
    exe_path: &str,
    mode: &str,
    listen_port: u16,
) -> Result<(), String> {
    let applied_proxy_server = if mode == "system_proxy" && listen_port > 0 {
        Some(format!("127.0.0.1:{listen_port}"))
    } else {
        None
    };
    save_proxy_guard_with_applied(
        data_dir,
        snapshot,
        applied_proxy_server,
        pid,
        engine_name,
        exe_path,
        mode,
        listen_port,
    )
}

pub fn save_proxy_guard_with_applied(
    data_dir: &std::path::Path,
    snapshot: &SystemProxySnapshot,
    applied_proxy_server: Option<String>,
    pid: u32,
    engine_name: &str,
    exe_path: &str,
    mode: &str,
    listen_port: u16,
) -> Result<(), String> {
    let (applied_proxy_enable, applied_proxy_override) = if applied_proxy_server.is_some() {
        (Some(1), Some(ECHELON_PROXY_OVERRIDE.to_string()))
    } else {
        (None, None)
    };
    let path = proxy_guard_path(data_dir);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("Failed to create vpn_runtime dir: {e}"))?;
        restrict_and_verify_path_to_current_user(parent)?;
    }
    let created_at_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let rec = ProxyGuardRecord {
        schema_version: 3,
        pid,
        snapshot: snapshot.clone(),
        applied_proxy_enable,
        applied_proxy_server,
        applied_proxy_override,
        engine_name: engine_name.to_string(),
        exe_path: exe_path.to_string(),
        mode: mode.to_string(),
        listen_port,
        created_at_unix,
    };
    let bytes = serde_json::to_vec_pretty(&rec).map_err(|e| e.to_string())?;
    let tmp = path.with_extension("json.tmp");
    {
        use std::io::Write;
        let mut f = std::fs::File::create(&tmp).map_err(|e| e.to_string())?;
        f.write_all(&bytes).map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
    }
    if let Err(e) = restrict_and_verify_path_to_current_user(&tmp) {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("Failed enforcing ACL on proxy_guard temp file: {e}"));
    }
    if let Err(e) = atomic_replace_file(&tmp, &path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    restrict_and_verify_path_to_current_user(&path)?;
    Ok(())
}

pub fn load_proxy_guard(data_dir: &std::path::Path) -> Option<ProxyGuardRecord> {
    let raw = std::fs::read_to_string(proxy_guard_path(data_dir)).ok()?;
    serde_json::from_str::<ProxyGuardRecord>(&raw).ok()
}

pub fn clear_proxy_guard(data_dir: &std::path::Path) {
    let _ = std::fs::remove_file(proxy_guard_path(data_dir));
}

/// Evaluates `ProxyEnable`, `ProxyServer`, and `ProxyOverride` independently against what
/// Echelon actually applied so unrelated user changes are never overwritten during recovery
/// or normal disconnect.
pub fn compute_proxy_restore_plan(
    rec: &ProxyGuardRecord,
    current: &SystemProxySnapshot,
) -> ProxyRestorePlan {
    let mut plan = ProxyRestorePlan {
        target_snapshot: rec.snapshot.clone(),
        ..Default::default()
    };

    let applied_server = rec.applied_proxy_server.clone().or_else(|| {
        if (rec.mode.is_empty() || rec.mode == "system_proxy") && rec.listen_port > 0 {
            Some(format!("127.0.0.1:{}", rec.listen_port))
        } else {
            None
        }
    });
    let Some(expected_srv) = applied_server else {
        return plan;
    };
    let expected_enable = rec.applied_proxy_enable.unwrap_or(1);
    let expected_override = rec
        .applied_proxy_override
        .as_deref()
        .unwrap_or(ECHELON_PROXY_OVERRIDE);

    // 1. ProxyServer
    if current.proxy_server.trim().eq_ignore_ascii_case(expected_srv.trim()) {
        plan.restore_server = true;
    } else if current.proxy_server.trim() != rec.snapshot.proxy_server.trim() {
        plan.user_modified_server = true;
    }

    // 2. ProxyOverride
    if current.proxy_override.trim() == expected_override.trim() {
        plan.restore_override = true;
    } else if current.proxy_override.trim() != rec.snapshot.proxy_override.trim() {
        plan.user_modified_override = true;
    }

    // 3. ProxyEnable — keep enabled if the user switched ProxyServer to their own proxy
    if current.proxy_enable == expected_enable {
        if plan.user_modified_server && current.proxy_enable == 1 {
            plan.user_modified_enable = true;
        } else {
            plan.restore_enable = true;
        }
    } else if current.proxy_enable != rec.snapshot.proxy_enable {
        plan.user_modified_enable = true;
    }

    plan
}

pub fn should_restore_proxy_guard(
    rec: &ProxyGuardRecord,
    current: &SystemProxySnapshot,
) -> bool {
    let plan = compute_proxy_restore_plan(rec, current);
    plan.restore_enable || plan.restore_server || plan.restore_override
}

/// Applies ONLY the proxy fields marked `restore_*` in `plan`.
/// Returns `Ok(true)` if any field was written, or `Ok(false)` if no restoration was needed.
pub fn apply_proxy_restore_plan(plan: &ProxyRestorePlan) -> Result<bool, String> {
    if !plan.restore_enable && !plan.restore_server && !plan.restore_override {
        return Ok(false);
    }
    #[cfg(windows)]
    {
        let subkey = to_wide(INET_SETTINGS_KEY);
        let mut hkey = std::ptr::null_mut();
        let rc = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_WRITE, &mut hkey) };
        if rc != 0 {
            return Err(format!("RegOpenKeyExW Internet Settings failed (code {rc})"));
        }
        let mut res = Ok(());
        if plan.restore_enable {
            res = res.and_then(|_| reg_write_dword(hkey, "ProxyEnable", plan.target_snapshot.proxy_enable));
        }
        if plan.restore_server {
            res = res.and_then(|_| reg_write_sz(hkey, "ProxyServer", &plan.target_snapshot.proxy_server));
        }
        if plan.restore_override && res.is_ok() {
            if !plan.target_snapshot.proxy_override.is_empty() {
                res = reg_write_sz(hkey, "ProxyOverride", &plan.target_snapshot.proxy_override);
            } else {
                let _ = unsafe { RegDeleteValueW(hkey, to_wide("ProxyOverride").as_ptr()) };
            }
        }
        unsafe { RegCloseKey(hkey); }
        res?;
        notify_wininet_proxy_changed();
        Ok(true)
    }
    #[cfg(not(windows))]
    {
        let _ = plan;
        Ok(false)
    }
}

pub fn recover_network_state(data_dir: &std::path::Path) -> NetworkRecoveryReport {
    let mut report = NetworkRecoveryReport::default();
    let path = proxy_guard_path(data_dir);
    let mut keep_guard_file = false;
    let mut process_unresolved = false;
    if path.is_file() {
        report.proxy_guard_found = true;
        match std::fs::read_to_string(&path) {
            Ok(raw) => match serde_json::from_str::<ProxyGuardRecord>(&raw) {
                Ok(rec) => {
                    if rec.pid > 0 {
                        report.pid_checked = Some(rec.pid);
                        let (outcome, err) = verify_and_terminate_engine_process(
                            rec.pid,
                            &rec.engine_name,
                            &rec.exe_path,
                        );
                        report.pid_terminated = outcome == ProcessTerminationOutcome::Terminated;
                        report.pid_skipped_mismatch =
                            outcome == ProcessTerminationOutcome::SkippedIdentityMismatch;
                        if is_process_outcome_unresolved(&outcome) {
                            process_unresolved = true;
                            report.recovery_unresolved = true;
                            report.degraded = true;
                            keep_guard_file = true;
                        }
                        report.pid_termination_outcome = outcome;
                        if let Some(e) = err {
                            report.errors.push(e);
                        }
                    }
                    if rec.mode.is_empty()
                        || rec.mode == "system_proxy"
                        || rec.applied_proxy_server.is_some()
                    {
                        let current = read_windows_system_proxy_snapshot();
                        let plan = compute_proxy_restore_plan(&rec, &current);
                        if plan.user_modified_enable {
                            report.proxy_user_modified_fields.push("ProxyEnable".into());
                        }
                        if plan.user_modified_server {
                            report.proxy_user_modified_fields.push("ProxyServer".into());
                        }
                        if plan.user_modified_override {
                            report.proxy_user_modified_fields.push("ProxyOverride".into());
                        }
                        if !report.proxy_user_modified_fields.is_empty() {
                            report.proxy_restore_skipped_user_modified = true;
                        }
                        match apply_proxy_restore_plan(&plan) {
                            Ok(true) => {
                                report.proxy_restored = true;
                                if plan.restore_enable {
                                    report.proxy_restored_fields.push("ProxyEnable".into());
                                }
                                if plan.restore_server {
                                    report.proxy_restored_fields.push("ProxyServer".into());
                                }
                                if plan.restore_override {
                                    report.proxy_restored_fields.push("ProxyOverride".into());
                                }
                            }
                            Ok(false) => {}
                            Err(e) => {
                                report.degraded = true;
                                report.errors.push(format!("Proxy restore failed: {e}"));
                                keep_guard_file = true;
                            }
                        }
                    }
                }
                Err(e) => {
                    report.proxy_guard_corrupted = true;
                    report.degraded = true;
                    report.errors.push(format!("Corrupt proxy_guard.json: {e}"));
                    let corrupt_dst = path.with_extension("json.corrupt");
                    let _ = std::fs::rename(&path, &corrupt_dst);
                    keep_guard_file = true;
                }
            },
            Err(e) => {
                report.degraded = true;
                report.recovery_unresolved = true;
                report.errors.push(format!("Failed reading proxy_guard.json: {e}"));
                keep_guard_file = true;
            }
        }
        if !keep_guard_file {
            let _ = std::fs::remove_file(&path);
        }
    }

    // Do NOT delete runtime configs while engine process status is uncertain/unresolved
    if !process_unresolved {
        let rt_dir = data_dir.join("vpn_runtime");
        for fname in ["config.yaml", "xray-config.json"] {
            let p = rt_dir.join(fname);
            if p.is_file() && std::fs::remove_file(&p).is_ok() {
                report.stale_configs_removed += 1;
            }
        }
    }
    invalidate_physical_egress_cache();
    report.egress_cache_invalidated = true;
    report
}

pub fn recover_orphaned_proxy_guard(data_dir: &std::path::Path) -> bool {
    recover_network_state(data_dir).proxy_guard_found
}

#[cfg(windows)]
#[link(name = "wininet")]
extern "system" {
    fn InternetSetOptionW(
        h_internet: *mut core::ffi::c_void,
        dw_option: u32,
        lp_buffer: *mut core::ffi::c_void,
        dw_buffer_length: u32,
    ) -> i32;
}

#[cfg(windows)]
#[link(name = "advapi32")]
extern "system" {
    fn OpenProcessToken(
        process_handle: isize,
        desired_access: u32,
        token_handle: *mut isize,
    ) -> i32;
    fn GetTokenInformation(
        token_handle: isize,
        token_information_class: u32,
        token_information: *mut core::ffi::c_void,
        token_information_length: u32,
        return_length: *mut u32,
    ) -> i32;
}

#[cfg(windows)]
#[link(name = "shell32")]
extern "system" {
    fn ShellExecuteW(
        hwnd: isize,
        lp_operation: *const u16,
        lp_file: *const u16,
        lp_parameters: *const u16,
        lp_directory: *const u16,
        n_show_cmd: i32,
    ) -> isize;
}

#[cfg(windows)]
#[link(name = "kernel32")]
extern "system" {
    fn GetCurrentProcess() -> isize;
}

pub fn is_elevated_admin() -> bool {
    #[cfg(windows)]
    unsafe {
        const TOKEN_QUERY: u32 = 0x0008;
        const TOKEN_ELEVATION_CLASS: u32 = 20;
        let mut token: isize = 0;
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elevation: u32 = 0;
        let mut ret_len: u32 = 0;
        let ok = GetTokenInformation(
            token,
            TOKEN_ELEVATION_CLASS,
            (&mut elevation as *mut u32).cast::<core::ffi::c_void>(),
            std::mem::size_of::<u32>() as u32,
            &mut ret_len,
        );
        CloseHandle(token as HANDLE);
        ok != 0 && elevation != 0
    }
    #[cfg(not(windows))]
    {
        false
    }
}

pub fn relaunch_as_admin() -> Result<(), String> {
    #[cfg(windows)]
    {
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let args: Vec<String> = std::env::args().skip(1).collect();
        let arg_str = args.join(" ");
        let w_verb = to_wide("runas");
        let w_exe = to_wide(&exe.to_string_lossy());
        let w_args = to_wide(&arg_str);
        let rc = unsafe {
            ShellExecuteW(
                0,
                w_verb.as_ptr(),
                w_exe.as_ptr(),
                if arg_str.is_empty() {
                    core::ptr::null()
                } else {
                    w_args.as_ptr()
                },
                core::ptr::null(),
                1,
            )
        };
        if rc > 32 {
            Ok(())
        } else {
            Err(format!("UAC elevation declined or failed (code {rc})"))
        }
    }
    #[cfg(not(windows))]
    {
        Err("Admin elevation is only supported on Windows".into())
    }
}

#[cfg(windows)]
fn notify_wininet_proxy_changed() {
    unsafe {
        const INTERNET_OPTION_REFRESH: u32 = 37;
        const INTERNET_OPTION_SETTINGS_CHANGED: u32 = 39;
        InternetSetOptionW(core::ptr::null_mut(), INTERNET_OPTION_SETTINGS_CHANGED, core::ptr::null_mut(), 0);
        InternetSetOptionW(core::ptr::null_mut(), INTERNET_OPTION_REFRESH, core::ptr::null_mut(), 0);
    }
}

#[cfg(windows)]
const INET_SETTINGS_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";

#[cfg(windows)]
fn reg_read_dword(hkey: *mut core::ffi::c_void, name: &str) -> Option<u32> {
    let w_name = to_wide(name);
    let mut reg_type: u32 = 0;
    let mut val: u32 = 0;
    let mut size: u32 = std::mem::size_of::<u32>() as u32;
    let rc = unsafe {
        RegQueryValueExW(
            hkey,
            w_name.as_ptr(),
            std::ptr::null_mut(),
            &mut reg_type,
            (&mut val as *mut u32).cast::<u8>(),
            &mut size,
        )
    };
    if rc == 0 && reg_type == REG_DWORD && size == 4 {
        Some(val)
    } else {
        None
    }
}

#[cfg(windows)]
fn reg_read_sz(hkey: *mut core::ffi::c_void, name: &str) -> Option<String> {
    let w_name = to_wide(name);
    let mut reg_type: u32 = 0;
    let mut size: u32 = 0;
    let rc0 = unsafe {
        RegQueryValueExW(
            hkey,
            w_name.as_ptr(),
            std::ptr::null_mut(),
            &mut reg_type,
            std::ptr::null_mut(),
            &mut size,
        )
    };
    if rc0 != 0 || size == 0 {
        return None;
    }
    let mut buf = vec![0u16; (size as usize).div_ceil(2) + 1];
    let mut actual = (buf.len() * 2) as u32;
    let rc1 = unsafe {
        RegQueryValueExW(
            hkey,
            w_name.as_ptr(),
            std::ptr::null_mut(),
            &mut reg_type,
            buf.as_mut_ptr().cast::<u8>(),
            &mut actual,
        )
    };
    if rc1 != 0 {
        return None;
    }
    let chars = (actual as usize / 2).min(buf.len());
    let slice = &buf[..chars];
    let trimmed_end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    Some(String::from_utf16_lossy(&slice[..trimmed_end]))
}

#[cfg(windows)]
fn reg_write_dword(hkey: *mut core::ffi::c_void, name: &str, value: u32) -> Result<(), String> {
    let w_name = to_wide(name);
    let rc = unsafe {
        RegSetValueExW(
            hkey,
            w_name.as_ptr(),
            0,
            REG_DWORD,
            (&value as *const u32).cast::<u8>(),
            std::mem::size_of::<u32>() as u32,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(format!("RegSetValueExW({name}) failed (code {rc})"))
    }
}

#[cfg(windows)]
fn reg_write_sz(hkey: *mut core::ffi::c_void, name: &str, value: &str) -> Result<(), String> {
    let w_name = to_wide(name);
    let w_val = to_wide(value);
    let bytes_len = (w_val.len() * 2) as u32;
    let rc = unsafe {
        RegSetValueExW(
            hkey,
            w_name.as_ptr(),
            0,
            REG_SZ,
            w_val.as_ptr().cast::<u8>(),
            bytes_len,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(format!("RegSetValueExW({name}) failed (code {rc})"))
    }
}

pub fn read_windows_system_proxy_snapshot() -> SystemProxySnapshot {
    #[cfg(windows)]
    unsafe {
        let subkey = to_wide(INET_SETTINGS_KEY);
        let mut hkey = std::ptr::null_mut();
        if RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_READ, &mut hkey) != 0 {
            return SystemProxySnapshot::default();
        }
        let proxy_enable = reg_read_dword(hkey, "ProxyEnable").unwrap_or(0);
        let proxy_server = reg_read_sz(hkey, "ProxyServer").unwrap_or_default();
        let proxy_override = reg_read_sz(hkey, "ProxyOverride").unwrap_or_default();
        RegCloseKey(hkey);
        SystemProxySnapshot {
            proxy_enable,
            proxy_server,
            proxy_override,
        }
    }
    #[cfg(not(windows))]
    {
        SystemProxySnapshot::default()
    }
}

pub fn enable_windows_system_proxy(listen_port: u16) -> Result<SystemProxySnapshot, String> {
    #[cfg(windows)]
    {
        let snapshot = read_windows_system_proxy_snapshot();
        let subkey = to_wide(INET_SETTINGS_KEY);
        let mut hkey = std::ptr::null_mut();
        let rc = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_WRITE, &mut hkey) };
        if rc != 0 {
            return Err(format!("RegOpenKeyExW Internet Settings failed (code {rc})"));
        }
        let server_str = format!("127.0.0.1:{listen_port}");
        let res = reg_write_dword(hkey, "ProxyEnable", 1)
            .and_then(|_| reg_write_sz(hkey, "ProxyServer", &server_str))
            .and_then(|_| reg_write_sz(hkey, "ProxyOverride", ECHELON_PROXY_OVERRIDE));
        unsafe { RegCloseKey(hkey); }
        res?;
        notify_wininet_proxy_changed();
        Ok(snapshot)
    }
    #[cfg(not(windows))]
    {
        let _ = listen_port;
        Ok(SystemProxySnapshot::default())
    }
}

pub fn restore_windows_system_proxy(snapshot: &SystemProxySnapshot) -> Result<(), String> {
    #[cfg(windows)]
    {
        let subkey = to_wide(INET_SETTINGS_KEY);
        let mut hkey = std::ptr::null_mut();
        let rc = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_WRITE, &mut hkey) };
        if rc != 0 {
            return Err(format!("RegOpenKeyExW Internet Settings failed (code {rc})"));
        }
        let mut res = reg_write_dword(hkey, "ProxyEnable", snapshot.proxy_enable)
            .and_then(|_| reg_write_sz(hkey, "ProxyServer", &snapshot.proxy_server));
        if res.is_ok() {
            if !snapshot.proxy_override.is_empty() {
                res = reg_write_sz(hkey, "ProxyOverride", &snapshot.proxy_override);
            } else {
                let _ = unsafe { RegDeleteValueW(hkey, to_wide("ProxyOverride").as_ptr()) };
            }
        }
        unsafe { RegCloseKey(hkey); }
        res?;
        notify_wininet_proxy_changed();
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = snapshot;
        Ok(())
    }
}

pub fn find_wintun_dll() -> Option<std::path::PathBuf> {
    let mut candidates: Vec<std::path::PathBuf> = Vec::new();
    if let Ok(env_dir) = std::env::var("ECHELON_CORE_DIR") {
        let trimmed = env_dir.trim();
        if !trimmed.is_empty() {
            let p = std::path::PathBuf::from(trimmed);
            candidates.push(p.join("wintun.dll"));
            candidates.push(p.join("bin").join("wintun.dll"));
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join("wintun.dll"));
            candidates.push(dir.join("bin").join("wintun.dll"));
            candidates.push(dir.join("core").join("wintun.dll"));
            candidates.push(dir.join("data").join("wintun.dll"));
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        candidates.push(cwd.join("wintun.dll"));
        candidates.push(cwd.join("data").join("wintun.dll"));
    }
    if let Ok(path_var) = std::env::var("PATH") {
        for p in std::env::split_paths(&path_var) {
            candidates.push(p.join("wintun.dll"));
        }
    }
    candidates.into_iter().find(|p| p.is_file())
}
