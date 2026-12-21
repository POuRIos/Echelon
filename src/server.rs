use crate::builder::build_protocol_node;
use crate::core_check::{detect_cores, detect_single_core, live_tunnel_test, verify_with_core};
use crate::lantern::{
    is_udp_protocol, parse_clash_yaml_proxies, parse_custom_link, LanternClient,
};
use crate::latency::{
    check_ipv6_availability, detect_psiphon_status, is_direct_probe_bypass, is_harsh_network_mode,
    probe_outbounds_with_xray_core, probe_psiphon_endpoint, run_connectivity_suite,
    run_connectivity_suite_with_proto, run_deep_network_check, run_ip_leak_audit,
    run_latency_probes, run_network_trace, run_precision_latency_probes, scan_clean_cloudflare_ips,
    scan_cloudflare_sni_and_ports, set_direct_probe_bypass, set_harsh_network_mode,
};
use crate::masque::data::{
    generate_deep_clean_ip_candidates, generate_masque_scan_candidates, is_verified_white_sni,
    pem_body, resolve_nodes, single_endpoints, sni_catalog, AUTO_IRAN_WHITE_SNI,
    AUTO_OFFICIAL_SNI, AUTO_PATTNG_SNI, AUTO_WHITELIST_SNI, CF_CDN_WHITE_HTTP_PORTS,
    CF_CDN_WHITE_HTTPS_PORTS, DNSES, H2_VERIFIED_PORTS, MASQUE_APIS, PATTNG_BYPASS_SNIS, PORTS,
    SNIS, WHITE_HTTPS_PORTS,
};
use crate::masque::generator::{
    build_aether_share_link, collect_masque_server_items, generate_masque_config,
};
use crate::masque::{export_usque_json, parse_key_json, MasqueClient};
use crate::mixed::exit_pin::{is_google_friendly, is_xray_compatible_outbound, simulate_route};
use crate::mixed::{
    collect_mixed_server_items, compile_identity_bundle, generate_mixed_config,
    identity_compile_fingerprint,
};
use crate::models::{
    AppBackup, AppSettings, AutoOptimizeResult, BuilderSpec, ChainMode, ChainedSubscription,
    CompiledServerItem, ConfigSnapshot, CustomNode, LanternPayload, LatencyTarget, MasqueKey,
    MasqueSettings, MixedSettings, RegionalNode, SelfTestItem, SelfTestReport, UserIdentity,
    WorkspaceProfile,
};
use crate::psiphon_mgr::PsiphonManager;
use crate::region_discovery::{
    discover_regional_servers_with_feed_proxy, regional_node_to_custom,
    regional_node_to_lantern_entry,
};
use crate::security::{
    ct_eq_hmac, hex_lower, hmac_sha256_hex, redact_secrets, sha256_hex, AuthRateLimiter,
    RuntimeMetrics,
};
use crate::storage::AppStorage;
use crate::sync_util::{ct_eq, fnv1a_128_hex, lock_unpoison, read_unpoison, write_unpoison};
use crate::validator::validate_output;
use crate::vpn::{build_vpn_clash_config, VpnConnectRequest, VpnManager};
use crate::win_native::{
    dpapi_decrypt_string, dpapi_encrypt_string, get_lan_ipv4, is_autostart_enabled,
    is_dpapi_available, is_dpapi_ciphertext, open_folder_in_explorer, recover_network_state,
    recover_orphaned_proxy_guard, relaunch_as_admin, set_autostart,
};
use axum::{
    body::Body,
    extract::{ConnectInfo, DefaultBodyLimit, Path, Query, State},
    http::{header, HeaderMap, HeaderValue, Method, Request, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{delete, get, post},
    Json, Router,
};
use base64::{engine::general_purpose, Engine as _};
use chrono::Utc;
use rand::Rng;
use serde::Deserialize;
use serde_json::{json, Value};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};
use tower_http::cors::{AllowOrigin, CorsLayer};

pub const UI_HTML: &str = include_str!("ui/index.html");
pub const UI_CSS: &str = include_str!("ui/styles.css");
pub const UI_JS: &str = include_str!("ui/app.js");

struct CompressedAsset {
    gzip: Vec<u8>,
    etag: String,
}

fn build_compressed_asset(raw: &str) -> CompressedAsset {
    use flate2::{write::GzEncoder, Compression};
    use std::io::Write;
    let mut enc = GzEncoder::new(Vec::with_capacity(raw.len() / 3), Compression::best());
    let _ = enc.write_all(raw.as_bytes());
    let gzip = enc.finish().unwrap_or_else(|_| raw.as_bytes().to_vec());
    let hash = crate::security::sha256_hex(raw.as_bytes());
    let etag = format!("\"{}\"", &hash[..24]);
    CompressedAsset { gzip, etag }
}

fn serve_cached_asset(
    headers: &HeaderMap,
    raw: &'static str,
    content_type: &'static str,
    cell: &OnceLock<CompressedAsset>,
) -> Response {
    let asset = cell.get_or_init(|| build_compressed_asset(raw));
    if let Some(inm) = headers.get(header::IF_NONE_MATCH).and_then(|v| v.to_str().ok()) {
        if inm.trim() == asset.etag {
            return (
                StatusCode::NOT_MODIFIED,
                [
                    (header::ETAG, asset.etag.as_str()),
                    (header::VARY, "Accept-Encoding"),
                    (header::CACHE_CONTROL, "no-cache"),
                ],
            )
                .into_response();
        }
    }
    let accepts_gzip = headers
        .get(header::ACCEPT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_ascii_lowercase().contains("gzip"))
        .unwrap_or(false);
    if accepts_gzip {
        return (
            [
                (header::CONTENT_TYPE, content_type),
                (header::CONTENT_ENCODING, "gzip"),
                (header::VARY, "Accept-Encoding"),
                (header::ETAG, asset.etag.as_str()),
                (header::CACHE_CONTROL, "no-cache"),
            ],
            asset.gzip.clone(),
        )
            .into_response();
    }
    (
        [
            (header::CONTENT_TYPE, content_type),
            (header::VARY, "Accept-Encoding"),
            (header::ETAG, asset.etag.as_str()),
            (header::CACHE_CONTROL, "no-cache"),
        ],
        raw,
    )
        .into_response()
}

static GZIP_CSS: OnceLock<CompressedAsset> = OnceLock::new();
static GZIP_JS: OnceLock<CompressedAsset> = OnceLock::new();

type CompiledCacheMap =
    std::collections::HashMap<String, (Instant, crate::models::GeneratedOutput, Vec<crate::models::CompiledServerItem>)>;

/// Lock acquisition order (strictly obey to prevent deadlocks):
/// identities -> vault -> custom_nodes -> profiles -> snapshots -> last_mixed_settings -> last_masque_settings -> settings
pub struct AppState {
    pub storage: AppStorage,
    pub masque_client: MasqueClient,
    pub lantern_client: LanternClient,
    pub settings: Mutex<AppSettings>,
    pub vault: Mutex<Vec<MasqueKey>>,
    pub custom_nodes: Mutex<Vec<CustomNode>>,
    pub regional_nodes: Mutex<Vec<RegionalNode>>,
    pub subscriptions: Mutex<Vec<ChainedSubscription>>,
    pub profiles: Mutex<Vec<WorkspaceProfile>>,
    pub snapshots: Mutex<Vec<ConfigSnapshot>>,
    pub identities: Mutex<Vec<UserIdentity>>,
    pub last_masque_settings: Mutex<MasqueSettings>,
    pub last_mixed_settings: Mutex<MixedSettings>,
    pub last_forensics: Mutex<Option<crate::models::IspForensicsReport>>,
    pub compiled_cache: RwLock<CompiledCacheMap>,
    pub runtime_port: AtomicU16,
    pub session_csrf_token: RwLock<String>,
    pub focus_token: String,
    pub rate_limiter: AuthRateLimiter,
    pub api_rate_limiter: AuthRateLimiter,
    pub metrics: RuntimeMetrics,
    pub vpn: Arc<VpnManager>,
    pub psiphon: Arc<PsiphonManager>,
    pub identities_dirty: AtomicBool,
    pub started_at: Instant,
    pub focus_tx: Option<Arc<dyn Fn() + Send + Sync>>,
    pub theme_tx: Option<Arc<dyn Fn(bool) + Send + Sync>>,
    pub quit_cb: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
}

impl AppState {
    pub fn new(
        focus_tx: Option<Arc<dyn Fn() + Send + Sync>>,
        theme_tx: Option<Arc<dyn Fn(bool) + Send + Sync>>,
    ) -> Arc<Self> {
        Self::new_with_storage(AppStorage::new(), focus_tx, theme_tx)
    }

    pub fn new_with_storage(
        storage: AppStorage,
        focus_tx: Option<Arc<dyn Fn() + Send + Sync>>,
        theme_tx: Option<Arc<dyn Fn(bool) + Send + Sync>>,
    ) -> Arc<Self> {
        let _ = recover_orphaned_proxy_guard(storage.data_dir());
        let mut settings = storage.load_settings();
        settings.autostart = is_autostart_enabled();
        set_direct_probe_bypass(settings.direct_probe_bypass);
        set_harsh_network_mode(settings.harsh_network_mode);
        let vault = storage.load_vault();
        let custom_nodes = storage.load_custom_nodes();
        let regional_nodes = storage.load_regional_nodes();
        let subscriptions = storage.load_subscriptions();
        let profiles = storage.load_profiles();
        let snapshots = storage.load_snapshots();
        let identities = storage.load_identities();
        let mixed_settings = storage.load_mixed_settings();
        let initial_port = settings.port;
        let lantern_client = LanternClient::new();
        if let Some(cached) = storage.load_lantern_cache() {
            lantern_client.seed_cache(cached);
        }
        lantern_client.seed_radiance_account(storage.load_lantern_account());
        lantern_client.set_custom_worker_url(settings.custom_lantern_url.clone());
        let mut csrf_bytes = [0u8; 32];
        let mut focus_bytes = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut csrf_bytes);
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut focus_bytes);
        let session_csrf_token = hex_lower(&csrf_bytes);
        let focus_token = hex_lower(&focus_bytes);
        Arc::new(Self {
            storage,
            masque_client: MasqueClient::new(),
            lantern_client,
            settings: Mutex::new(settings),
            vault: Mutex::new(vault),
            custom_nodes: Mutex::new(custom_nodes),
            regional_nodes: Mutex::new(regional_nodes),
            subscriptions: Mutex::new(subscriptions),
            profiles: Mutex::new(profiles),
            snapshots: Mutex::new(snapshots),
            identities: Mutex::new(identities),
            last_masque_settings: Mutex::new(MasqueSettings::default()),
            last_mixed_settings: Mutex::new(mixed_settings),
            last_forensics: Mutex::new(None),
            compiled_cache: RwLock::new(std::collections::HashMap::new()),
            runtime_port: AtomicU16::new(initial_port),
            session_csrf_token: RwLock::new(session_csrf_token),
            focus_token,
            rate_limiter: AuthRateLimiter::default_limiter(),
            api_rate_limiter: AuthRateLimiter::new(20, 60),
            metrics: RuntimeMetrics::default(),
            vpn: Arc::new(VpnManager::new()),
            psiphon: Arc::new(PsiphonManager::new()),
            identities_dirty: AtomicBool::new(false),
            started_at: Instant::now(),
            focus_tx,
            theme_tx,
            quit_cb: Mutex::new(None),
        })
    }

    pub fn current_csrf_token(&self) -> String {
        read_unpoison(&self.session_csrf_token).clone()
    }

    pub fn rotate_csrf_token(&self) -> String {
        let mut bytes = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut bytes);
        let next = hex_lower(&bytes);
        *write_unpoison(&self.session_csrf_token) = next.clone();
        next
    }

    pub fn set_quit_callback(&self, cb: Arc<dyn Fn() + Send + Sync>) {
        *lock_unpoison(&self.quit_cb) = Some(cb);
    }

    pub fn invalidate_compiled_cache(&self) {
        if let Ok(mut w) = self.compiled_cache.write() {
            w.clear();
        }
    }

    pub fn combined_custom_nodes(&self) -> Vec<CustomNode> {
        let mut out = lock_unpoison(&self.custom_nodes).clone();
        let mut seen: std::collections::HashSet<(String, String, u16)> = out
            .iter()
            .map(|c| (c.protocol.to_ascii_lowercase(), c.host.to_ascii_lowercase(), c.port))
            .collect();
        for rn in lock_unpoison(&self.regional_nodes).iter() {
            let key = (rn.protocol.to_ascii_lowercase(), rn.host.to_ascii_lowercase(), rn.port);
            if seen.insert(key) {
                out.push(regional_node_to_custom(rn));
            }
        }
        out
    }

    pub fn combined_lantern_payload(&self, mut base: LanternPayload) -> LanternPayload {
        let mut seen: std::collections::HashSet<(String, String)> = base
            .entries
            .iter()
            .map(|e| (e.host.to_ascii_lowercase(), e.port.clone()))
            .collect();
        for rn in lock_unpoison(&self.regional_nodes).iter() {
            let key = (rn.host.to_ascii_lowercase(), rn.port.to_string());
            if seen.insert(key) {
                base.entries.push(regional_node_to_lantern_entry(rn));
            }
        }
        base
    }

    pub fn flush_dirty_identities(&self) {
        if self
            .identities_dirty
            .compare_exchange(true, false, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            let list = lock_unpoison(&self.identities);
            let _ = self.storage.save_identities(&list);
        }
    }

    pub fn active_key(&self) -> Option<MasqueKey> {
        let vault = lock_unpoison(&self.vault);
        let active_id = lock_unpoison(&self.settings).active_key_id.clone();
        if let Some(id) = active_id {
            if let Some(k) = vault.iter().find(|k| k.id == id) {
                return Some(k.clone());
            }
        }
        vault.first().cloned()
    }

    pub fn add_or_activate_key(&self, key: MasqueKey) {
        let mut vault = lock_unpoison(&self.vault);
        if let Some(existing) = vault.iter_mut().find(|k| k.private_key == key.private_key) {
            *existing = key.clone();
        } else {
            vault.insert(0, key.clone());
            vault.truncate(50);
        }
        let _ = self.storage.save_vault(&vault);
        drop(vault);

        let mut settings = lock_unpoison(&self.settings);
        settings.active_key_id = Some(key.id);
        let _ = self.storage.save_settings(&settings);
    }
}

fn is_sensitive_read_path(path: &str) -> bool {
    path.starts_with("/api/vault")
        || path.starts_with("/api/backup/export")
        || path.starts_with("/api/settings")
        || path.starts_with("/api/identities")
        || path == "/api/diagnostics"
        || path == "/api/audit/verify"
        || path == "/api/metrics"
        || path == "/api/vpn/logs"
        || path == "/api/vpn/connections"
        || path == "/api/security/posture"
}

fn parse_host_and_port(host_raw: &str) -> (String, Option<u16>) {
    let trimmed = host_raw.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some((addr, after)) = rest.split_once(']') {
            let port = after.strip_prefix(':').and_then(|p| p.parse::<u16>().ok());
            return (addr.to_ascii_lowercase(), port);
        }
        return (rest.to_ascii_lowercase(), None);
    }
    if let Some((h, p_str)) = trimmed.rsplit_once(':') {
        if let Ok(port) = p_str.parse::<u16>() {
            return (h.to_ascii_lowercase(), Some(port));
        }
    }
    (trimmed.to_ascii_lowercase(), None)
}

fn is_trusted_host_header(host_raw: &str, is_sub_get: bool, runtime_port: u16) -> bool {
    let (lower, parsed_port) = parse_host_and_port(host_raw);
    if runtime_port > 0 {
        match parsed_port {
            Some(p) if p != runtime_port => return false,
            None if runtime_port != 80 => return false,
            _ => {}
        }
    }
    if matches!(lower.as_str(), "127.0.0.1" | "localhost" | "::1") {
        return true;
    }
    if is_sub_get {
        if let Some(lan_ip) = get_lan_ipv4() {
            if lower == lan_ip {
                return true;
            }
        }
        if let Ok(IpAddr::V4(v4)) = lower.parse::<IpAddr>() {
            if v4.is_private() {
                return true;
            }
        }
    }
    false
}

fn is_exact_loopback_origin(origin_raw: &str, port: u16) -> bool {
    if port == 0 {
        return false;
    }
    let o = origin_raw.trim().to_ascii_lowercase();
    o == format!("http://127.0.0.1:{port}")
        || o == format!("http://localhost:{port}")
        || o == format!("http://[::1]:{port}")
}

fn is_exact_loopback_referer(ref_raw: &str, port: u16) -> bool {
    if port == 0 {
        return false;
    }
    let r = ref_raw.trim().to_ascii_lowercase();
    r.starts_with(&format!("http://127.0.0.1:{port}/"))
        || r.starts_with(&format!("http://localhost:{port}/"))
        || r.starts_with(&format!("http://[::1]:{port}/"))
        || r == format!("http://127.0.0.1:{port}")
        || r == format!("http://localhost:{port}")
        || r == format!("http://[::1]:{port}")
}

async fn security_guard_middleware(
    State(state): State<Arc<AppState>>,
    req: Request<Body>,
    next: Next,
) -> Response {
    state.metrics.http_requests.fetch_add(1, Ordering::Relaxed);
    let path = req.uri().path().to_string();
    let runtime_port = state.runtime_port.load(Ordering::Relaxed);
    let peer_addr = req.extensions().get::<ConnectInfo<SocketAddr>>().map(|c| c.0);
    let is_live_socket = peer_addr.is_some();
    let is_sub_get = req.method() == Method::GET
        && (matches!(
            path.as_str(),
            "/sub" | "/config" | "/health" | "/api/download/mixed"
        ) || path.starts_with("/u/"));

    match req.headers().get(header::HOST) {
        Some(hv) => match hv.to_str() {
            Ok(host_hdr) if is_trusted_host_header(host_hdr, is_sub_get, runtime_port) => {}
            _ => {
                return (
                    StatusCode::FORBIDDEN,
                    Json(json!({ "ok": false, "error": "Untrusted Host header (DNS rebinding protection)" })),
                )
                    .into_response();
            }
        },
        None if is_live_socket => {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({ "ok": false, "error": "Missing Host header" })),
            )
                .into_response();
        }
        None => {}
    }

    if let Some(addr) = peer_addr {
        if !addr.ip().is_loopback() && !is_sub_get {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({ "ok": false, "error": "LAN clients may only access subscription endpoints" })),
            )
                .into_response();
        }
    }

    let sfs_hdr = req
        .headers()
        .get("Sec-Fetch-Site")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_ascii_lowercase());
    let origin_hdr = req
        .headers()
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    let referer_hdr = req
        .headers()
        .get(header::REFERER)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    let is_browser_ctx = origin_hdr.is_some()
        || referer_hdr.is_some()
        || sfs_hdr.is_some()
        || req.headers().contains_key("Sec-Fetch-Mode");

    let provided_csrf = req
        .headers()
        .get("X-Echelon-Token")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let active_csrf = state.current_csrf_token();
    let csrf_valid = !provided_csrf.is_empty()
        && ct_eq_hmac(provided_csrf.as_bytes(), active_csrf.as_bytes());

    let is_mutating = matches!(
        *req.method(),
        Method::POST | Method::PUT | Method::DELETE | Method::PATCH
    );
    if is_mutating {
        if let Some(ref s) = sfs_hdr {
            if s != "same-origin" && s != "none" {
                return (
                    StatusCode::FORBIDDEN,
                    Json(json!({ "ok": false, "error": "Cross-site mutating request blocked" })),
                )
                    .into_response();
            }
        }
        if let Some(ref origin) = origin_hdr {
            if !is_exact_loopback_origin(origin, runtime_port) {
                return (
                    StatusCode::FORBIDDEN,
                    Json(json!({ "ok": false, "error": "Untrusted Origin on mutating request" })),
                )
                    .into_response();
            }
        } else if let Some(ref referer) = referer_hdr {
            if !is_exact_loopback_referer(referer, runtime_port) {
                return (
                    StatusCode::FORBIDDEN,
                    Json(json!({ "ok": false, "error": "Untrusted Referer on mutating request" })),
                )
                    .into_response();
            }
        }

        if path == "/api/internal/focus" {
            if is_live_socket {
                let ft = req
                    .headers()
                    .get("X-Echelon-Focus-Token")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                if ft.is_empty() || !ct_eq_hmac(ft.as_bytes(), state.focus_token.as_bytes()) {
                    return (
                        StatusCode::FORBIDDEN,
                        Json(json!({ "ok": false, "error": "Invalid internal focus token" })),
                    )
                        .into_response();
                }
            }
        } else if is_browser_ctx || is_live_socket {
            let client_ip = peer_addr
                .map(|a| a.ip())
                .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
            if let Some(retry) = state.api_rate_limiter.check_blocked(client_ip) {
                state.metrics.rate_limited.fetch_add(1, Ordering::Relaxed);
                return (
                    StatusCode::TOO_MANY_REQUESTS,
                    [("Retry-After", retry.to_string())],
                    Json(json!({ "ok": false, "error": "Too many unauthorized API attempts" })),
                )
                    .into_response();
            }
            if !csrf_valid {
                state.api_rate_limiter.record_failure(client_ip);
                state.metrics.auth_failures.fetch_add(1, Ordering::Relaxed);
                return (
                    StatusCode::FORBIDDEN,
                    Json(json!({ "ok": false, "error": "Missing or invalid X-Echelon-Token CSRF header" })),
                )
                    .into_response();
            }
            state.api_rate_limiter.record_success(client_ip);
        }
    } else if req.method() == Method::GET && is_sensitive_read_path(&path) && is_browser_ctx {
        if let Some(ref s) = sfs_hdr {
            if s != "same-origin" && s != "none" {
                return (
                    StatusCode::FORBIDDEN,
                    Json(json!({ "ok": false, "error": "Cross-site read of sensitive endpoint blocked" })),
                )
                    .into_response();
            }
        }
        if let Some(ref origin) = origin_hdr {
            if !is_exact_loopback_origin(origin, runtime_port) {
                return (
                    StatusCode::FORBIDDEN,
                    Json(json!({ "ok": false, "error": "Untrusted Origin on sensitive read" })),
                )
                    .into_response();
            }
        }
        if !csrf_valid {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({ "ok": false, "error": "Missing or invalid X-Echelon-Token on sensitive read" })),
            )
                .into_response();
        }
    }

    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    headers.insert("X-Content-Type-Options", HeaderValue::from_static("nosniff"));
    headers.insert("X-Frame-Options", HeaderValue::from_static("DENY"));
    headers.insert("Referrer-Policy", HeaderValue::from_static("no-referrer"));
    headers.insert(
        "Permissions-Policy",
        HeaderValue::from_static("geolocation=(), microphone=(), camera=(), payment=()"),
    );
    headers.insert("Cross-Origin-Resource-Policy", HeaderValue::from_static("same-origin"));
    headers.insert("Cross-Origin-Opener-Policy", HeaderValue::from_static("same-origin"));
    if path.starts_with("/api/") {
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store, private"));
    }
    if path == "/" {
        headers.insert(
            "Content-Security-Policy",
            HeaderValue::from_static("default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self'"),
        );
    }
    resp
}

pub fn build_router(state: Arc<AppState>) -> Router {
    let cors_state = state.clone();
    let cors = CorsLayer::new()
        .allow_origin(AllowOrigin::predicate(move |origin: &HeaderValue, _| {
            let Ok(s) = origin.to_str() else {
                return false;
            };
            let port = cors_state.runtime_port.load(Ordering::Relaxed);
            is_exact_loopback_origin(s, port)
        }))
        .allow_methods([Method::GET, Method::POST, Method::DELETE, Method::OPTIONS])
        .allow_headers([
            header::CONTENT_TYPE,
            header::AUTHORIZATION,
            axum::http::header::HeaderName::from_static("x-echelon-token"),
        ]);

    Router::new()
        .route("/", get(serve_index))
        .route("/styles.css", get(serve_css))
        .route("/app.js", get(serve_js))
        .route("/logo.png", get(serve_logo_png))
        .route("/favicon.ico", get(serve_favicon_ico))
        .route("/health", get(get_health))
        .route("/sub", get(get_sub))
        .route("/u/:slug", get(get_user_sub))
        .route("/u/:slug/download", get(get_user_download))
        .route("/config", get(get_config))
        .route("/api/download/mixed", get(get_download_mixed))
        .route("/api/sub/verify", post(post_sub_verify))
        .route("/api/identities", get(get_identities).post(post_identities))
        .route("/api/identities/:id", delete(delete_identity))
        .route("/api/identities/:id/update", post(post_identity_update))
        .route("/api/identities/:id/compile", post(post_identity_compile))
        .route("/api/identities/:id/rotate-token", post(post_identity_rotate_token))
        .route("/api/identities/:id/toggle", post(post_identity_toggle))
        .route("/api/meta", get(get_meta))
        .route("/api/masque/register", post(post_masque_register))
        .route("/api/masque/list-import", post(post_masque_list_import))
        .route("/api/masque/import-json", post(post_masque_import_json))
        .route("/api/masque/generate", post(post_masque_generate))
        .route("/api/masque/scan", post(post_masque_scan))
        .route("/api/masque/scan-sni-ports", post(post_masque_scan_sni_ports))
        .route("/api/masque/reroll", post(post_masque_reroll))
        .route("/api/vault", get(get_vault).post(post_vault))
        .route("/api/vault/:id", delete(delete_vault))
        .route("/api/vault/:id/export", get(get_vault_export))
        .route("/api/vault/select", post(post_vault_select))
        .route("/api/vault/rename", post(post_vault_rename))
        .route("/api/lantern/fetch", get(get_lantern_fetch))
        .route("/api/lantern/sources", get(get_lantern_sources))
        .route("/api/lantern/renew-account", post(post_lantern_renew_account))
        .route("/api/exit/candidates", get(get_exit_candidates))
        .route("/api/mixed/settings", get(get_mixed_settings))
        .route("/api/mixed/generate", post(post_mixed_generate))
        .route("/api/mixed/export-bundle", post(post_mixed_export_bundle))
        .route("/api/route/simulate", post(post_route_simulate))
        .route("/api/builder/build", post(post_builder_build))
        .route("/api/builder/add", post(post_builder_add))
        .route("/api/profiles", get(get_profiles).post(post_profiles))
        .route("/api/profiles/:id", delete(delete_profile))
        .route("/api/profiles/:id/load", post(post_profile_load))
        .route("/api/latency/test", post(post_latency_test))
        .route("/api/latency/connectivity", post(post_latency_connectivity))
        .route("/api/psiphon/detect", get(get_psiphon_detect))
        .route("/api/psiphon/probe", post(post_psiphon_probe))
        .route("/api/psiphon/start", post(post_psiphon_start))
        .route("/api/psiphon/stop", post(post_psiphon_stop))
        .route("/api/psiphon/status", get(get_psiphon_bridge_status))
        .route("/api/network/trace", get(get_network_trace))
        .route("/api/network/deep-check", post(post_network_deep_check))
        .route("/api/network/ip-leak-audit", post(post_network_ip_leak_audit))
        .route("/api/network/auto-optimize", post(post_network_auto_optimize))
        .route("/api/snapshots", get(get_snapshots))
        .route("/api/snapshots/:id/restore", post(post_snapshot_restore))
        .route("/api/snapshots/:id", delete(delete_snapshot))
        .route("/api/mixed/audit", post(post_mixed_audit))
        .route("/api/core/detect", get(get_core_detect))
        .route("/api/vpn/status", get(get_vpn_status))
        .route("/api/vpn/connect", post(post_vpn_connect))
        .route("/api/vpn/disconnect", post(post_vpn_disconnect))
        .route("/api/vpn/mode", post(post_vpn_mode))
        .route("/api/vpn/select", post(post_vpn_select))
        .route("/api/vpn/elevate", post(post_vpn_elevate))
        .route("/api/vpn/logs", get(get_vpn_logs))
        .route("/api/vpn/ping-all", post(post_vpn_ping_all))
        .route("/api/vpn/sync", post(post_vpn_sync))
        .route("/api/vpn/connections", get(get_vpn_connections).delete(delete_vpn_connections))
        .route("/api/vpn/connections/:id", delete(delete_vpn_connection_by_id))
        .route("/api/vpn/flush-dns", post(post_vpn_flush_dns))
        .route("/api/vpn/recover-network", post(post_vpn_recover_network))
        .route("/api/security/posture", get(get_security_posture))
        .route("/api/security/rotate-csrf", post(post_security_rotate_csrf))
        .route("/api/vpn/recheck", post(post_vpn_recheck))
        .route("/api/core/verify", post(post_core_verify))
        .route("/api/core/live-test", post(post_core_live_test))
        .route("/api/custom", get(get_custom).post(post_custom))
        .route("/api/custom/import-sub", post(post_custom_import_sub))
        .route("/api/custom/:id", delete(delete_custom))
        .route("/api/custom/:id/toggle", post(post_custom_toggle))
        .route("/api/settings", get(get_settings).post(post_settings))
        .route("/api/native/save-file", post(post_native_save_file))
        .route("/api/native/open-file", post(post_native_open_file))
        .route("/api/native/copy", post(post_native_copy))
        .route("/api/native/open-data-dir", post(post_native_open_data_dir))
        .route("/api/backup/export", get(get_backup_export))
        .route("/api/backup/import", post(post_backup_import))
        .route("/api/audit/clear", post(post_audit_clear))
        .route("/api/audit/verify", get(get_audit_verify))
        .route("/api/metrics", get(get_metrics))
        .route("/api/selftest", post(post_selftest))
        .route("/api/diagnostics", get(get_diagnostics))
        .route("/api/qr", get(get_qr))
        .route("/api/regions/status", get(get_regions_status))
        .route("/api/regions/discover", post(post_regions_discover))
        .route("/api/regions/nodes", delete(delete_regions_nodes))
        .route("/api/network/ipv6-check", get(get_ipv6_check))
        .route("/api/network/egress-info", get(get_egress_info))
        .route("/api/network/probe-mode", post(post_probe_mode))
        .route("/api/network/isp-forensics", post(post_isp_forensics))
        .route("/api/network/forensics-report", get(get_forensics_report))
        .route("/api/wizard/synthesize", post(post_wizard_synthesize))
        .route("/api/masque/apply-bypass-preset", post(post_masque_apply_bypass_preset))
        .route("/api/subscriptions", get(get_subscriptions).post(post_subscriptions))
        .route("/api/subscriptions/:id", delete(delete_subscription))
        .route("/api/subscriptions/:id/update", post(post_subscription_update))
        .route("/api/app/exit", post(post_app_exit))
        .route("/api/internal/focus", post(post_internal_focus))
        .layer(DefaultBodyLimit::max(4 * 1024 * 1024))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            security_guard_middleware,
        ))
        .layer(cors)
        .with_state(state)
}

async fn serve_index(State(state): State<Arc<AppState>>) -> Response {
    let meta = format!(
        "<meta name=\"echelon-csrf\" content=\"{}\">\n</head>",
        state.current_csrf_token()
    );
    let injected = UI_HTML.replace("</head>", &meta);
    (
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store, private"),
        ],
        injected,
    )
        .into_response()
}

async fn serve_css(headers: HeaderMap) -> Response {
    serve_cached_asset(&headers, UI_CSS, "text/css; charset=utf-8", &GZIP_CSS)
}

async fn serve_js(headers: HeaderMap) -> Response {
    serve_cached_asset(
        &headers,
        UI_JS,
        "application/javascript; charset=utf-8",
        &GZIP_JS,
    )
}

async fn serve_logo_png() -> Response {
    let bytes: &'static [u8] = include_bytes!("../assets/logo.png");
    (
        [
            (header::CONTENT_TYPE, "image/png"),
            (header::CACHE_CONTROL, "public, max-age=86400"),
        ],
        bytes,
    )
        .into_response()
}

async fn serve_favicon_ico() -> Response {
    let bytes: &'static [u8] = include_bytes!("../assets/icon.ico");
    (
        [
            (header::CONTENT_TYPE, "image/x-icon"),
            (header::CACHE_CONTROL, "public, max-age=86400"),
        ],
        bytes,
    )
        .into_response()
}

async fn get_health(
    State(state): State<Arc<AppState>>,
    connect_info: Option<ConnectInfo<SocketAddr>>,
) -> Json<Value> {
    if let Some(ConnectInfo(addr)) = connect_info {
        if !addr.ip().is_loopback() {
            return Json(json!({
                "ok": true,
                "app": "Echelon",
                "version": env!("CARGO_PKG_VERSION"),
                "time": Utc::now().to_rfc3339()
            }));
        }
    }

    let settings = lock_unpoison(&state.settings).clone();
    let port = state.runtime_port.load(Ordering::Relaxed);
    let key = state
        .active_key()
        .filter(|k| !is_dpapi_ciphertext(&k.private_key));
    let lantern_cached = state.lantern_client.cached_default();
    let lan_ip = get_lan_ipv4();
    let local_url = format!("http://127.0.0.1:{port}");
    let lan_url = lan_ip.as_ref().map(|ip| format!("http://{ip}:{port}"));

    let profile_count = lock_unpoison(&state.profiles).len();
    let snapshot_count = lock_unpoison(&state.snapshots).len();
    let identity_count = lock_unpoison(&state.identities).len();
    let has_sub_token = settings
        .sub_token
        .as_deref()
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false);
    let storage_health = state.storage.health_snapshot();
    let audit_chain = state.storage.verify_audit_chain();

    Json(json!({
        "ok": true,
        "app": "Echelon",
        "version": env!("CARGO_PKG_VERSION"),
        "uptime_secs": state.started_at.elapsed().as_secs(),
        "has_masque_key": key.is_some(),
        "active_key_label": key.as_ref().map(|k| k.label.clone()),
        "lantern_cached": lantern_cached.as_ref().map(|l| l.entries.len()).unwrap_or(0),
        "port": port,
        "configured_port": settings.port,
        "lan_share": settings.lan_share,
        "has_sub_token": has_sub_token,
        "dpapi_protected": is_dpapi_available(),
        "storage_health": storage_health,
        "audit_chain_valid": audit_chain.valid,
        "metrics": state.metrics.snapshot(),
        "snapshot_count": snapshot_count,
        "identity_count": identity_count,
        "profile_count": profile_count,
        "local_url": local_url,
        "lan_url": lan_url,
        "data_dir": state.storage.data_dir().display().to_string(),
        "time": Utc::now().to_rfc3339()
    }))
}

async fn get_meta(State(state): State<Arc<AppState>>) -> Json<Value> {
    let idx = lock_unpoison(&state.settings).masque_api_idx;
    let chips = state.masque_client.chip_statuses(idx, None);
    Json(json!({
        "ok": true,
        "apis": MASQUE_APIS,
        "api_chips": chips,
        "ports": PORTS,
        "h2_verified_ports": H2_VERIFIED_PORTS,
        "white_https_ports": WHITE_HTTPS_PORTS,
        "cf_cdn_https_ports": CF_CDN_WHITE_HTTPS_PORTS,
        "cf_cdn_http_ports": CF_CDN_WHITE_HTTP_PORTS,
        "snis": SNIS,
        "sni_catalog": sni_catalog(),
        "pattng_bypass_snis": PATTNG_BYPASS_SNIS,
        "auto_pattng_sni": AUTO_PATTNG_SNI,
        "auto_sni_modes": [AUTO_WHITELIST_SNI, AUTO_IRAN_WHITE_SNI, AUTO_OFFICIAL_SNI, AUTO_PATTNG_SNI],
        "dnses": DNSES,
        "singles": single_endpoints(),
        "region_catalog": crate::mixed::exit_pin::region_catalog(),
        "adblock_providers": crate::mixed::adblock::provider_catalog(),
    }))
}

#[derive(Debug, Deserialize, Default)]
struct SubQuery {
    mode: Option<String>,    // mixed | masque | lantern
    format: Option<String>,  // links | singbox | clash | xray
    encode: Option<String>,  // base64
    chain: Option<String>,   // none | masque-to-lantern | lantern-to-masque | both
    country: Option<String>,
    city: Option<String>,
    refresh: Option<String>,
    profile: Option<String>,
    token: Option<String>,
}

fn client_ip_from_opt(ci: Option<&ConnectInfo<SocketAddr>>) -> Option<IpAddr> {
    ci.map(|ConnectInfo(addr)| addr.ip())
}

fn rate_limited_response(retry_after: u64) -> Response {
    let mut resp = (
        StatusCode::TOO_MANY_REQUESTS,
        Json(json!({ "ok": false, "error": "Too many authentication failures; try again later", "retry_after_secs": retry_after })),
    )
        .into_response();
    if let Ok(v) = HeaderValue::from_str(&retry_after.to_string()) {
        resp.headers_mut().insert(header::RETRY_AFTER, v);
    }
    resp
}

fn check_sub_auth(
    state: &AppState,
    req_headers: &HeaderMap,
    query_token: Option<&str>,
    client_ip: Option<IpAddr>,
) -> Result<(), Response> {
    if let Some(ip) = client_ip.filter(|ip| !ip.is_loopback()) {
        if let Some(retry_after) = state.rate_limiter.check_blocked(ip) {
            state.metrics.rate_limited.fetch_add(1, Ordering::Relaxed);
            return Err(rate_limited_response(retry_after));
        }
    }

    let req_tok_opt = {
        let settings = lock_unpoison(&state.settings);
        settings
            .sub_token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };
    let Some(req_tok) = req_tok_opt else {
        return Ok(());
    };
    let bearer = req_headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer ").or_else(|| s.strip_prefix("bearer ")))
        .map(str::trim);
    let provided = query_token.or(bearer).unwrap_or("");
    if !ct_eq_hmac(provided.as_bytes(), req_tok.as_bytes()) {
        state.metrics.auth_failures.fetch_add(1, Ordering::Relaxed);
        if let Some(ip) = client_ip.filter(|ip| !ip.is_loopback()) {
            state.rate_limiter.record_failure(ip);
        }
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({ "ok": false, "error": "Invalid or missing subscription token" })),
        )
            .into_response());
    }
    if let Some(ip) = client_ip.filter(|ip| !ip.is_loopback()) {
        state.rate_limiter.record_success(ip);
    }
    Ok(())
}

fn resolve_auto_format(requested: Option<&str>, headers: &HeaderMap) -> &'static str {
    let req = requested.unwrap_or("auto").trim().to_ascii_lowercase();
    match req.as_str() {
        "clash" | "yaml" => return "clash",
        "singbox" | "hiddify" => return "singbox",
        "singbox_std" | "nekobox" => return "singbox_std",
        "xray" | "xray_pc" => return "xray_pc",
        "links_std" => return "links_std",
        "links_std_b64" | "v2ray" => return "links_std_b64",
        "links" => return "links",
        "links_b64" => return "links_b64",
        "" | "auto" => {}
        _ => return "links",
    }
    let ua = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();
    if ua.contains("clash")
        || ua.contains("mihomo")
        || ua.contains("stash")
        || ua.contains("flclash")
        || ua.contains("verge")
        || ua.contains("meta")
        || ua.contains("sparkle")
    {
        "clash"
    } else if ua.contains("hiddify") {
        "singbox"
    } else if ua.contains("sing-box")
        || ua.contains("sfa")
        || ua.contains("sfi")
        || ua.contains("karing")
        || ua.contains("nekobox")
    {
        "singbox_std"
    } else if ua.contains("mahsa") {
        "links_b64"
    } else if ua.contains("v2rayn")
        || ua.contains("v2rayng")
        || ua.contains("happ")
        || ua.contains("shadowrocket")
        || ua.contains("streisand")
        || ua.contains("foxray")
        || ua.contains("v2box")
        || ua.contains("nekoray")
    {
        "links_std_b64"
    } else {
        "links_b64"
    }
}

fn sanitize_ascii_filename(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches('_');
    if trimmed.is_empty() {
        "config.txt".into()
    } else {
        trimmed.to_string()
    }
}

fn sub_response(
    state: &AppState,
    req_headers: &HeaderMap,
    body: String,
    filename: &str,
    content_type: &str,
    title: &str,
    server_count: Option<usize>,
    as_attachment: bool,
) -> Response {
    let etag_val = format!("\"{}\"", fnv1a_128_hex(body.as_bytes()));
    if let Some(inm) = req_headers.get(header::IF_NONE_MATCH).and_then(|v| v.to_str().ok()) {
        if inm.split(',').map(str::trim).any(|tag| tag == etag_val || tag == "*") {
            state.metrics.sub_304_hits.fetch_add(1, Ordering::Relaxed);
            let mut headers = HeaderMap::new();
            if let Ok(ev) = HeaderValue::from_str(&etag_val) {
                headers.insert(header::ETAG, ev);
            }
            headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
            return (StatusCode::NOT_MODIFIED, headers).into_response();
        }
    }

    state.metrics.sub_served.fetch_add(1, Ordering::Relaxed);
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_str(content_type)
            .unwrap_or(HeaderValue::from_static("text/plain; charset=utf-8")),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    if let Ok(ev) = HeaderValue::from_str(&etag_val) {
        headers.insert(header::ETAG, ev);
    }
    let safe_fname = sanitize_ascii_filename(filename);
    let disp_kind = if as_attachment { "attachment" } else { "inline" };
    if let Ok(v) = HeaderValue::from_str(&format!("{disp_kind}; filename=\"{safe_fname}\"")) {
        headers.insert(header::CONTENT_DISPOSITION, v);
    }
    let title_header_val = if title.is_ascii() {
        title.to_string()
    } else {
        format!("base64:{}", general_purpose::STANDARD.encode(title.as_bytes()))
    };
    if let Ok(v) = HeaderValue::from_str(&title_header_val) {
        headers.insert("Profile-Title", v);
    }
    headers.insert("Profile-Update-Interval", HeaderValue::from_static("6"));
    headers.insert(
        "Subscription-Userinfo",
        HeaderValue::from_static("upload=0; download=0; total=10737418240000; expire=0"),
    );
    if let Some(cnt) = server_count {
        if let Ok(v) = HeaderValue::from_str(&cnt.to_string()) {
            headers.insert("X-Server-Count", v);
        }
    }
    (StatusCode::OK, headers, body).into_response()
}

async fn get_sub(
    State(state): State<Arc<AppState>>,
    connect_info: Option<ConnectInfo<SocketAddr>>,
    req_headers: HeaderMap,
    Query(q): Query<SubQuery>,
) -> Response {
    let client_ip = client_ip_from_opt(connect_info.as_ref());
    if let Err(resp) = check_sub_auth(&state, &req_headers, q.token.as_deref(), client_ip) {
        return resp;
    }

    let mode = q.mode.as_deref().unwrap_or("mixed");
    let raw_fmt_req = if q.encode.as_deref() == Some("base64") && q.format.is_none() {
        Some("links_b64")
    } else {
        q.format.as_deref()
    };
    let format = resolve_auto_format(raw_fmt_req, &req_headers);
    let refresh = q.refresh.as_deref() == Some("1");

    let mut mixed_settings = if let Some(ref prof_q) = q.profile {
        let profiles = lock_unpoison(&state.profiles);
        let found = profiles.iter().find(|p| {
            p.id == *prof_q || p.name.eq_ignore_ascii_case(prof_q.trim())
        });
        match found {
            Some(p) => p.mixed.clone(),
            None => {
                return (
                    StatusCode::NOT_FOUND,
                    Json(json!({ "ok": false, "error": format!("Profile '{prof_q}' not found") })),
                )
                    .into_response();
            }
        }
    } else {
        lock_unpoison(&state.last_mixed_settings).clone()
    };

    let need_lantern = mode == "lantern" || (mode != "masque" && mixed_settings.include_lantern);
    let lantern = if need_lantern {
        match state
            .lantern_client
            .fetch(q.country.as_deref(), q.city.as_deref(), refresh)
            .await
        {
            Ok(p) => p,
            Err(e) => {
                if mode == "lantern" {
                    return (StatusCode::BAD_GATEWAY, Json(json!({ "ok": false, "error": e }))).into_response();
                }
                state.lantern_client.cached_default().unwrap_or_default()
            }
        }
    } else {
        LanternPayload::default()
    };

    let active_key = state
        .active_key()
        .filter(|k| !is_dpapi_ciphertext(&k.private_key));
    let custom_nodes = state.combined_custom_nodes();
    if let Some(ref ch) = q.chain {
        mixed_settings.chain_mode = ChainMode::from_str_loose(ch);
    }

    match mode {
        "masque" => {
            let Some(key) = state.active_key() else {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "ok": false, "error": "No active MASQUE key. Generate or import one in MASQUE Studio first." })),
                )
                    .into_response();
            };
            if is_dpapi_ciphertext(&key.private_key) {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({ "ok": false, "error": "Active MASQUE key could not be decrypted by Windows DPAPI" })),
                )
                    .into_response();
            }
            let mut ms = lock_unpoison(&state.last_masque_settings).clone();
            ms.client = match format {
                "clash" => "clash".into(),
                "singbox" | "hiddify" => "hiddify".into(),
                "xray" | "xray_pc" => "pc".into(),
                "xray_mobile" => "phone".into(),
                _ => "mahsa".into(),
            };
            if ms.client == "mahsa" {
                ms.mahsa_fmt = "link".into();
            }
            let out = generate_masque_config(&key, &ms);
            let want_b64 = format == "links_b64"
                || (ms.client == "mahsa" && q.encode.as_deref() == Some("base64"));
            let body_text = if want_b64 {
                general_purpose::STANDARD.encode(out.text.as_bytes())
            } else {
                out.text
            };
            let ct = if out.ext == "json" {
                "application/json; charset=utf-8"
            } else if out.ext == "yaml" {
                "application/yaml; charset=utf-8"
            } else {
                "text/plain; charset=utf-8"
            };
            sub_response(
                &state,
                &req_headers,
                body_text,
                &format!("masque-sub.{}", out.ext),
                ct,
                "MASQUE Studio",
                Some(out.validation.node_count),
                false,
            )
        }
        "lantern" => {
            if matches!(format, "singbox" | "singbox_std") {
                mixed_settings.include_masque = false;
                mixed_settings.include_lantern = true;
                mixed_settings.include_custom = false;
                mixed_settings.chain_mode = ChainMode::None;
                mixed_settings.output_format = format.into();
                let out = generate_mixed_config(None, &lantern, &[], &mixed_settings);
                sub_response(
                    &state,
                    &req_headers,
                    out.text,
                    "lantern-singbox.json",
                    "application/json; charset=utf-8",
                    "Lantern",
                    Some(out.validation.node_count),
                    false,
                )
            } else {
                let count = lantern.links.len();
                let raw = lantern.links.join("\n");
                let body = if matches!(format, "links_b64" | "links_std_b64")
                    || q.encode.as_deref() == Some("base64")
                {
                    general_purpose::STANDARD.encode(raw.as_bytes())
                } else {
                    raw
                };
                sub_response(
                    &state,
                    &req_headers,
                    body,
                    "lantern-sub.txt",
                    "text/plain; charset=utf-8",
                    "Lantern",
                    Some(count),
                    false,
                )
            }
        }
        _ => {
            // mixed
            let mut eff_fmt = match format {
                "clash" => "clash".to_string(),
                "singbox" | "hiddify" => "singbox".to_string(),
                "singbox_std" => "singbox_std".to_string(),
                "xray" | "xray_pc" => "xray_pc".to_string(),
                "links_std" => "links_std".to_string(),
                "links_std_b64" => "links_std_b64".to_string(),
                "links_b64" => "links_b64".to_string(),
                _ => {
                    if q.encode.as_deref() == Some("base64") {
                        "links_b64".to_string()
                    } else {
                        "links".to_string()
                    }
                }
            };
            mixed_settings.output_format = eff_fmt.clone();
            let cache_key = format!(
                "sub|{}|{}|{}|{}|{}",
                eff_fmt,
                active_key.as_ref().map(|k| k.id.as_str()).unwrap_or(""),
                lantern.fetched_at,
                custom_nodes.len(),
                serde_json::to_string(&mixed_settings).unwrap_or_default()
            );
            let mut cached_hit = None;
            if let Ok(r) = state.compiled_cache.read() {
                if let Some((ts, out, _)) = r.get(&cache_key) {
                    if ts.elapsed() < Duration::from_secs(60) {
                        cached_hit = Some(out.clone());
                    }
                }
            }
            let mut out = if let Some(hit) = cached_hit {
                hit
            } else {
                let generated = generate_mixed_config(
                    active_key.as_ref(),
                    &lantern,
                    &custom_nodes,
                    &mixed_settings,
                );
                if let Ok(mut w) = state.compiled_cache.write() {
                    if w.len() >= 64 {
                        w.clear();
                    }
                    w.insert(cache_key.clone(), (Instant::now(), generated.clone(), Vec::new()));
                }
                generated
            };
            // If UA selected links_std_b64 / singbox_std but user disabled Lantern/Custom (0 standard nodes),
            // fall back so client doesn't receive 0 bytes when MASQUE is available.
            if out.validation.node_count == 0 && eff_fmt == "links_std_b64" {
                eff_fmt = "links_b64".into();
                mixed_settings.output_format = eff_fmt;
                out = generate_mixed_config(
                    active_key.as_ref(),
                    &lantern,
                    &custom_nodes,
                    &mixed_settings,
                );
            }
            let ct = if out.ext == "json" {
                "application/json; charset=utf-8"
            } else if out.ext == "yaml" {
                "application/yaml; charset=utf-8"
            } else {
                "text/plain; charset=utf-8"
            };
            sub_response(
                &state,
                &req_headers,
                out.text,
                &format!("echelon-mixed.{}", out.ext),
                ct,
                "Echelon Mixed",
                Some(out.validation.node_count),
                false,
            )
        }
    }
}

async fn get_config(
    State(state): State<Arc<AppState>>,
    connect_info: Option<ConnectInfo<SocketAddr>>,
    req_headers: HeaderMap,
    Query(q): Query<SubQuery>,
) -> Response {
    let client_ip = client_ip_from_opt(connect_info.as_ref());
    if let Err(resp) = check_sub_auth(&state, &req_headers, q.token.as_deref(), client_ip) {
        return resp;
    }
    let fmt = q.format.as_deref().unwrap_or("json");
    if fmt == "links" || fmt == "singbox" {
        return get_sub(
            State(state),
            connect_info,
            req_headers,
            Query(SubQuery {
                mode: Some(q.mode.unwrap_or_else(|| "lantern".into())),
                format: Some(fmt.into()),
                ..q
            }),
        )
        .await;
    }

    let refresh = q.refresh.as_deref() == Some("1");
    match state
        .lantern_client
        .fetch(q.country.as_deref(), q.city.as_deref(), refresh)
        .await
    {
        Ok(p) => (StatusCode::OK, Json(json!(p))).into_response(),
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "ok": false, "error": e })),
        )
            .into_response(),
    }
}

async fn post_masque_register(State(state): State<Arc<AppState>>) -> Response {
    let t0 = Instant::now();
    let start_idx = lock_unpoison(&state.settings).masque_api_idx;
    match state.masque_client.register_key(start_idx).await {
        Ok((key, next_idx, chips)) => {
            {
                let mut s = lock_unpoison(&state.settings);
                s.masque_api_idx = next_idx;
                let _ = state.storage.save_settings(&s);
            }
            state.add_or_activate_key(key.clone());
            state.storage.append_audit(
                "info",
                "masque_register",
                format!("Registered WARP MASQUE key ({})", key.label),
                Some(t0.elapsed().as_millis() as u64),
                None,
            );
            (
                StatusCode::OK,
                Json(json!({ "ok": true, "key": key, "api_chips": chips })),
            )
                .into_response()
        }
        Err(err) => {
            let chips = state.masque_client.chip_statuses(start_idx, None);
            state.storage.append_audit(
                "error",
                "masque_register",
                "MASQUE key registration failed",
                Some(t0.elapsed().as_millis() as u64),
                Some(err.clone()),
            );
            (
                StatusCode::BAD_GATEWAY,
                Json(json!({ "ok": false, "error": err, "api_chips": chips })),
            )
                .into_response()
        }
    }
}

async fn post_masque_list_import(State(state): State<Arc<AppState>>) -> Response {
    let fallback_pub = state.active_key().map(|k| k.endpoint_pub_key);
    match state
        .masque_client
        .import_from_list(fallback_pub.as_deref())
        .await
    {
        Ok(key) => {
            state.add_or_activate_key(key.clone());
            state.storage.append_audit(
                "info",
                "masque_list_import",
                format!("Imported key from public list ({})", key.label),
                None,
                None,
            );
            (StatusCode::OK, Json(json!({ "ok": true, "key": key }))).into_response()
        }
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": err })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct ImportJsonReq {
    json_text: String,
    label: Option<String>,
}

async fn post_masque_import_json(
    State(state): State<Arc<AppState>>,
    Json(req): Json<ImportJsonReq>,
) -> Response {
    let val: Value = match serde_json::from_str(&req.json_text) {
        Ok(v) => v,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "ok": false, "error": format!("Invalid JSON: {e}") })),
            )
                .into_response()
        }
    };
    match parse_key_json(&val, "imported") {
        Ok(mut key) => {
            if let Some(l) = req.label.filter(|s| !s.trim().is_empty()) {
                key.label = l;
            }
            state.add_or_activate_key(key.clone());
            (StatusCode::OK, Json(json!({ "ok": true, "key": key }))).into_response()
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": e })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct MasqueGenerateReq {
    key: Option<MasqueKey>,
    settings: MasqueSettings,
}

async fn post_masque_generate(
    State(state): State<Arc<AppState>>,
    Json(req): Json<MasqueGenerateReq>,
) -> Response {
    *lock_unpoison(&state.last_masque_settings) = req.settings.clone();
    let key = req.key.or_else(|| state.active_key());
    let Some(k) = key else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "No MASQUE key available" })),
        )
            .into_response();
    };
    if is_dpapi_ciphertext(&k.private_key) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "Key private_key is undecrypted DPAPI ciphertext" })),
        )
            .into_response();
    }
    if k.private_key.trim().is_empty() || pem_body(&k.endpoint_pub_key).is_empty() || k.ipv4.trim().is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "Key is missing private_key, endpoint_pub_key, or ipv4" })),
        )
            .into_response();
    }
    let out = generate_masque_config(&k, &req.settings);
    let server_links = collect_masque_server_items(&k, &req.settings);
    let resolved = resolve_nodes(&req.settings);
    let total_r = resolved.len().max(1);
    let first_sni = crate::masque::data::sni_for_index(&req.settings.sni, 0, total_r);
    let mut aether_links = vec![build_aether_share_link(&req.settings, None, &first_sni)];
    for (i, n) in resolved.iter().enumerate() {
        let sni_i = crate::masque::data::sni_for_index(&req.settings.sni, i, total_r);
        aether_links.push(build_aether_share_link(&req.settings, Some(n), &sni_i));
    }
    (
        StatusCode::OK,
        Json(json!({ "ok": true, "output": out, "server_links": server_links, "aether_links": aether_links })),
    )
        .into_response()
}

async fn get_vault(State(state): State<Arc<AppState>>) -> Json<Value> {
    let vault = lock_unpoison(&state.vault).clone();
    let active_id = lock_unpoison(&state.settings).active_key_id.clone();
    Json(json!({ "ok": true, "keys": vault, "active_key_id": active_id }))
}

async fn post_vault(
    State(state): State<Arc<AppState>>,
    Json(mut key): Json<MasqueKey>,
) -> Json<Value> {
    if key.id.trim().is_empty() {
        key.id = uuid::Uuid::new_v4().to_string();
    }
    if key.created_at.trim().is_empty() {
        key.created_at = Utc::now().to_rfc3339();
    }
    state.add_or_activate_key(key.clone());
    let vault = lock_unpoison(&state.vault).clone();
    Json(json!({ "ok": true, "key": key, "keys": vault }))
}

async fn delete_vault(State(state): State<Arc<AppState>>, Path(id): Path<String>) -> Json<Value> {
    let mut vault = lock_unpoison(&state.vault);
    vault.retain(|k| k.id != id);
    let _ = state.storage.save_vault(&vault);
    let new_first = vault.first().map(|k| k.id.clone());
    let keys_out = vault.clone();
    drop(vault);

    let mut settings = lock_unpoison(&state.settings);
    if settings.active_key_id.as_deref() == Some(id.as_str()) {
        settings.active_key_id = new_first;
        let _ = state.storage.save_settings(&settings);
    }
    Json(json!({ "ok": true, "keys": keys_out, "active_key_id": settings.active_key_id }))
}

#[derive(Deserialize)]
struct SelectKeyReq {
    id: String,
}

async fn post_vault_select(
    State(state): State<Arc<AppState>>,
    Json(req): Json<SelectKeyReq>,
) -> Response {
    let exists = {
        let vault = lock_unpoison(&state.vault);
        vault.iter().any(|k| k.id == req.id)
    };
    if !exists {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "ok": false, "error": "Key not found in vault" })),
        )
            .into_response();
    }
    let mut settings = lock_unpoison(&state.settings);
    settings.active_key_id = Some(req.id);
    let _ = state.storage.save_settings(&settings);
    drop(settings);
    let key = state.active_key();
    (StatusCode::OK, Json(json!({ "ok": true, "key": key }))).into_response()
}

#[derive(Deserialize, Default)]
struct LanternQuery {
    country: Option<String>,
    city: Option<String>,
    refresh: Option<String>,
    source: Option<String>,
}

async fn get_lantern_fetch(
    State(state): State<Arc<AppState>>,
    Query(q): Query<LanternQuery>,
) -> Response {
    let t0 = Instant::now();
    let refresh = q.refresh.as_deref() == Some("1");
    let default_src = lock_unpoison(&state.settings).lantern_source.clone();
    let src = q
        .source
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(if default_src.is_empty() { "all" } else { &default_src });
    match state
        .lantern_client
        .fetch_with_source(q.country.as_deref(), q.city.as_deref(), refresh, src)
        .await
    {
        Ok(payload) => {
            if let Some(acc) = state.lantern_client.get_radiance_account() {
                let _ = state.storage.save_lantern_account(&acc);
            }
            let merged = state.lantern_client.cached_all_merged();
            let _ = state.storage.save_lantern_cache(&merged);
            state.storage.append_audit(
                "info",
                "lantern_fetch",
                format!(
                    "Fetched {} Lantern servers ({}, src={})",
                    payload.entries.len(),
                    payload.country,
                    payload.source
                ),
                Some(t0.elapsed().as_millis() as u64),
                None,
            );
            (StatusCode::OK, Json(json!(payload))).into_response()
        }
        Err(err) => {
            state.storage.append_audit(
                "error",
                "lantern_fetch",
                "Failed to fetch Lantern servers",
                Some(t0.elapsed().as_millis() as u64),
                Some(err.clone()),
            );
            (
                StatusCode::BAD_GATEWAY,
                Json(json!({ "ok": false, "error": err })),
            )
                .into_response()
        }
    }
}

async fn get_lantern_sources(State(state): State<Arc<AppState>>) -> Json<Value> {
    let settings = lock_unpoison(&state.settings).clone();
    let acc = state.lantern_client.get_radiance_account();
    let cached = state.lantern_client.cached_all_merged();
    Json(json!({
        "ok": true,
        "default_source": if settings.lantern_source.is_empty() { "all" } else { &settings.lantern_source },
        "custom_worker_url": settings.custom_lantern_url,
        "radiance_registered": acc.is_some(),
        "radiance_user_id": acc.as_ref().map(|a| a.user_id.clone()),
        "cached_total": cached.entries.len(),
        "sources_used": cached.sources_used,
        "source_counts": cached.source_counts,
        "sources": [
            { "id": "all", "name": "All Merged (Official Radiance + Worker)", "description": "Combines Official Lantern Radiance API and Cloudflare Worker mirror with automatic deduplication" },
            { "id": "radiance", "name": "Official Lantern Radiance API", "description": "Direct getlantern/radiance config-new endpoint with automatic device registration" },
            { "id": "worker", "name": "Worker Mirror", "description": "Edge Cloudflare Worker proxy feed (or Custom Worker URL)" }
        ]
    }))
}

async fn post_lantern_renew_account(State(state): State<Arc<AppState>>) -> Response {
    let _ = state.storage.clear_lantern_account();
    match state.lantern_client.renew_radiance_account().await {
        Ok(acc) => {
            let _ = state.storage.save_lantern_account(&acc);
            state.storage.append_audit(
                "info",
                "lantern_renew",
                format!("Renewed Lantern Radiance device identity (userId={})", acc.user_id),
                None,
                None,
            );
            (
                StatusCode::OK,
                Json(json!({
                    "ok": true,
                    "user_id": acc.user_id,
                    "device_id": acc.device_id,
                    "created_at": acc.created_at
                })),
            )
                .into_response()
        }
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "ok": false, "error": e })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct MixedGenerateReq {
    settings: MixedSettings,
    key: Option<MasqueKey>,
}

fn build_client_compatibility_summary(
    server_links: &[CompiledServerItem],
    ms: &MixedSettings,
) -> Value {
    let masque_nodes = server_links.iter().filter(|s| s.source == "masque").count();
    let standard_link_nodes = server_links
        .iter()
        .filter(|s| {
            !s.link.trim().is_empty()
                && !s.link.trim_start().starts_with("masque://")
                && !s.protocol.eq_ignore_ascii_case("samizdat")
        })
        .count();
    let clash_nodes = server_links
        .iter()
        .filter(|s| !s.protocol.eq_ignore_ascii_case("samizdat"))
        .count();
    let hiddify_nodes = server_links.len();
    let singbox_std_nodes = server_links
        .iter()
        .filter(|s| s.source != "masque" && !s.protocol.eq_ignore_ascii_case("samizdat"))
        .count();

    let mut warnings = Vec::new();
    let sni_low = ms.masque.sni.trim().to_ascii_lowercase();
    if ms.include_masque && !sni_low.is_empty() && !is_verified_white_sni(&sni_low) {
        warnings.push(format!(
            "SNI '{}' تاییدشده نیست؛ از consumer-masque.cloudflareclient.com یا SNIهای سفید (varzesh3.com / digikala.com) استفاده کنید.",
            ms.masque.sni
        ));
    }
    if standard_link_nodes == 0 && !ms.include_lantern {
        warnings.push(
            "Lantern خاموش است؛ کلاینت‌های v2rayNG / v2rayN / Happ / sing-box استاندارد لینک masque:// را پشتیبانی نمی‌کنند و ۰ سرور لود می‌کنند."
                .into(),
        );
    }

    json!({
        "clash_nodes": clash_nodes,
        "hiddify_nodes": hiddify_nodes,
        "singbox_std_nodes": singbox_std_nodes,
        "standard_link_nodes": standard_link_nodes,
        "masque_nodes": masque_nodes,
        "warnings": warnings,
    })
}

async fn post_mixed_generate(
    State(state): State<Arc<AppState>>,
    Json(req): Json<MixedGenerateReq>,
) -> Response {
    let t0 = Instant::now();
    let settings_json = serde_json::to_string(&req.settings).unwrap_or_default();
    let settings_changed = {
        let mut guard = lock_unpoison(&state.last_mixed_settings);
        let prev_json = serde_json::to_string(&*guard).unwrap_or_default();
        if prev_json != settings_json {
            *guard = req.settings.clone();
            true
        } else {
            false
        }
    };
    if settings_changed {
        let _ = state.storage.save_mixed_settings(&req.settings);
    }
    let key = req
        .key
        .or_else(|| state.active_key())
        .filter(|k| !is_dpapi_ciphertext(&k.private_key));
    let lantern_raw = if req.settings.include_lantern {
        state
            .lantern_client
            .fetch(
                req.settings.lantern_country.as_deref(),
                req.settings.lantern_city.as_deref(),
                false,
            )
            .await
            .unwrap_or_else(|_| state.lantern_client.cached_all_merged())
    } else {
        LanternPayload::default()
    };
    let lantern = state.combined_lantern_payload(lantern_raw);
    let custom_nodes = state.combined_custom_nodes();
    let cache_key = format!(
        "gen|{}|{}|{}|{}",
        key.as_ref().map(|k| k.id.as_str()).unwrap_or(""),
        lantern.fetched_at,
        custom_nodes.len(),
        settings_json
    );
    let mut cached_pair = None;
    if let Ok(r) = state.compiled_cache.read() {
        if let Some((ts, out, items)) = r.get(&cache_key) {
            if ts.elapsed() < Duration::from_secs(60) && !items.is_empty() {
                cached_pair = Some((out.clone(), items.clone()));
            }
        }
    }
    let (out, server_links) = if let Some(pair) = cached_pair {
        pair
    } else {
        let out = generate_mixed_config(key.as_ref(), &lantern, &custom_nodes, &req.settings);
        let server_links = collect_mixed_server_items(key.as_ref(), &lantern, &custom_nodes, &req.settings);
        if let Ok(mut w) = state.compiled_cache.write() {
            if w.len() >= 64 {
                w.clear();
            }
            w.insert(cache_key, (Instant::now(), out.clone(), server_links.clone()));
        }
        (out, server_links)
    };
    state.metrics.configs_generated.fetch_add(1, Ordering::Relaxed);
    state
        .metrics
        .config_gen_total_us
        .fetch_add(t0.elapsed().as_micros() as u64, Ordering::Relaxed);
    {
        let mut snaps = lock_unpoison(&state.snapshots);
        let hash = out.validation.content_hash.clone();
        if snaps.first().map(|s| s.content_hash != hash).unwrap_or(true) {
            snaps.insert(
                0,
                ConfigSnapshot {
                    id: uuid::Uuid::new_v4().to_string(),
                    created_at: Utc::now().to_rfc3339(),
                    format: req.settings.output_format.clone(),
                    summary: out.summary.clone(),
                    content_hash: hash,
                    score: out.validation.score,
                    node_count: out.validation.node_count,
                    settings: req.settings.clone(),
                    preview: out.text.lines().take(600).collect::<Vec<_>>().join("\n"),
                },
            );
            snaps.truncate(20);
            let _ = state.storage.save_snapshots(&snaps);
        }
    }
    let compatibility = build_client_compatibility_summary(&server_links, &req.settings);
    state.storage.append_audit(
        if out.validation.valid { "info" } else { "warn" },
        "mixed_generate",
        out.summary.clone(),
        Some(t0.elapsed().as_millis() as u64),
        None,
    );
    (
        StatusCode::OK,
        Json(json!({
            "ok": true,
            "output": out,
            "server_links": server_links,
            "compatibility": compatibility
        })),
    )
        .into_response()
}

#[derive(Deserialize, Default)]
struct LatencyReq {
    masque_settings: Option<MasqueSettings>,
    probe_mode: Option<String>, // precision | real_delay
    test_url: Option<String>,
    include_psiphon: Option<bool>,
    direct_bypass: Option<bool>,
    harsh_mode: Option<bool>,
}

async fn post_latency_test(
    State(state): State<Arc<AppState>>,
    Json(req): Json<LatencyReq>,
) -> Json<Value> {
    if let Some(d) = req.direct_bypass {
        set_direct_probe_bypass(d);
    }
    if let Some(h) = req.harsh_mode {
        set_harsh_network_mode(h);
    }
    let t0 = Instant::now();
    let ms = req
        .masque_settings
        .unwrap_or_else(|| lock_unpoison(&state.last_masque_settings).clone());
    let mixed = lock_unpoison(&state.last_mixed_settings).clone();
    let core_dir = lock_unpoison(&state.settings).core_bin_dir.clone();
    let test_url = req
        .test_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("http://connectivitycheck.gstatic.com/generate_204")
        .to_string();
    let mut targets = Vec::new();
    let mut xray_candidates: Vec<(String, Value)> = Vec::new();

    let masque_transport = if ms.mode == "h3" { "udp" } else { "tcp" };
    for n in resolve_nodes(&ms) {
        if let Ok(port) = n.port.parse::<u16>() {
            targets.push(LatencyTarget {
                id: format!("masque:{}:{}", n.server, port),
                name: format!("MASQUE · {}", n.with_flag_prefix()),
                host: n.server,
                port,
                source: "masque".into(),
                protocol: format!("masque-{}", ms.mode),
                transport: masque_transport.into(),
            });
        }
    }

    if let Some(lantern) = state.lantern_client.cached_default() {
        for e in lantern.entries {
            if let Ok(port) = e.port.parse::<u16>() {
                let tr = if is_udp_protocol(&e.protocol) { "udp" } else { "tcp" };
                if let Some(ref ob) = e.raw_outbound {
                    if let Some(xob) = crate::mixed::singbox_to_xray_outbound_pub(ob, &e.tag) {
                        xray_candidates.push((e.tag.clone(), xob));
                    }
                }
                targets.push(LatencyTarget {
                    id: e.tag.clone(),
                    name: e.name.clone(),
                    host: e.host,
                    port,
                    source: "lantern".into(),
                    protocol: e.protocol,
                    transport: tr.into(),
                });
            }
        }
    }

    for cn in lock_unpoison(&state.custom_nodes).iter() {
        let tr = if is_udp_protocol(&cn.protocol) { "udp" } else { "tcp" };
        if let Some(ref ob) = cn.parsed_outbound {
            if let Some(xob) = crate::mixed::singbox_to_xray_outbound_pub(ob, &cn.id) {
                xray_candidates.push((cn.id.clone(), xob));
            }
        }
        targets.push(LatencyTarget {
            id: cn.id.clone(),
            name: cn.name.clone(),
            host: cn.host.clone(),
            port: cn.port,
            source: "custom".into(),
            protocol: cn.protocol.clone(),
            transport: tr.into(),
        });
    }

    let mut active_psiphon_socks: Option<(String, u16)> = None;
    if mixed.psiphon.enabled || req.include_psiphon.unwrap_or(false) {
        let ph = if mixed.psiphon.socks_host.trim().is_empty() {
            "127.0.0.1".to_string()
        } else {
            mixed.psiphon.socks_host.trim().to_string()
        };
        let pp = if mixed.psiphon.socks_port == 0 {
            1080
        } else {
            mixed.psiphon.socks_port
        };
        active_psiphon_socks = Some((ph.clone(), pp));
        let mut proto = if mixed.psiphon.mode.trim().eq_ignore_ascii_case("local_http") {
            "http".into()
        } else {
            "socks5".into()
        };
        if let Some(ref ps_live) = state.psiphon.status().running.then(|| state.psiphon.status()) {
            if !ps_live.protocol.is_empty() {
                proto = ps_live.protocol.clone();
            }
        }
        targets.push(LatencyTarget {
            id: "psiphon-exit".into(),
            name: format!("🌀 Psiphon Exit ({})", mixed.psiphon.region),
            host: ph,
            port: pp,
            source: "psiphon".into(),
            protocol: proto,
            transport: "socks5".into(),
        });
    }

    let mut results = run_precision_latency_probes(targets, &test_url).await;
    let mut xray_real_delay_used = false;
    if req.probe_mode.as_deref() == Some("real_delay") && !xray_candidates.is_empty() {
        if let Some(xray_info) = detect_single_core("xray", core_dir.as_deref()).await {
            let real_map =
                probe_outbounds_with_xray_core(xray_candidates, &xray_info.path, &test_url).await;
            if !real_map.is_empty() {
                xray_real_delay_used = true;
                for r in &mut results {
                    if let Some(&(ms_real, code)) = real_map.get(&r.id) {
                        r.real_delay_ms = Some(ms_real);
                        r.http_status = Some(code);
                        r.probe_method = "core_204".into();
                        r.ok = true;
                        r.grade = crate::latency::compute_quality_grade(
                            true,
                            Some(ms_real),
                            r.jitter_ms,
                            r.loss_pct,
                        );
                    }
                }
                results.sort_by_key(|r| (!r.ok, r.real_delay_ms.or(r.latency_ms).unwrap_or(u64::MAX)));
            }
        }
    }

    let psiphon_live_ok = results
        .iter()
        .any(|r| r.id == "psiphon-exit" && r.ok);
    let connectivity = run_connectivity_suite(
        Some(&test_url),
        if psiphon_live_ok {
            active_psiphon_socks
                .as_ref()
                .map(|(h, p)| (h.as_str(), *p))
        } else {
            None
        },
    )
    .await;

    state.storage.append_audit(
        "info",
        "latency_test",
        format!("Precision-probed {} endpoints ({})", results.len(), test_url),
        Some(t0.elapsed().as_millis() as u64),
        None,
    );
    Json(json!({
        "ok": true,
        "results": results,
        "connectivity": connectivity,
        "xray_real_delay_used": xray_real_delay_used,
        "test_url": test_url,
    }))
}

#[derive(Deserialize, Default)]
struct ConnectivityReq {
    test_url: Option<String>,
    socks_host: Option<String>,
    socks_port: Option<u16>,
    proxy_protocol: Option<String>,
    use_active_vpn: Option<bool>,
}

async fn post_latency_connectivity(
    State(state): State<Arc<AppState>>,
    Json(req): Json<ConnectivityReq>,
) -> Json<Value> {
    let vpn_st = state.vpn.status();
    let sp = if req.use_active_vpn.unwrap_or(false) && vpn_st.state == "connected" && vpn_st.mixed_port > 0 {
        Some(("127.0.0.1".to_string(), vpn_st.mixed_port, "http".to_string()))
    } else {
        req.socks_port.filter(|&p| p > 0).map(|p| {
            let h = req
                .socks_host
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("127.0.0.1")
                .to_string();
            let proto = req
                .proxy_protocol
                .as_deref()
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| s == "http" || s == "socks5")
                .unwrap_or_else(|| "socks5".into());
            (h, p, proto)
        })
    };
    let probes = run_connectivity_suite_with_proto(
        req.test_url.as_deref(),
        sp.as_ref().map(|(h, p, pr)| (h.as_str(), *p, pr.as_str())),
    )
    .await;
    let ok_count = probes.iter().filter(|p| p.ok).count();
    Json(json!({
        "ok": ok_count > 0,
        "passed": ok_count,
        "total": probes.len(),
        "probes": probes,
    }))
}

async fn get_psiphon_detect(State(state): State<Arc<AppState>>) -> Json<Value> {
    let mixed = lock_unpoison(&state.last_mixed_settings).clone();
    let core_dir = lock_unpoison(&state.settings).core_bin_dir.clone();
    let host = if mixed.psiphon.socks_host.trim().is_empty() {
        "127.0.0.1"
    } else {
        mixed.psiphon.socks_host.trim()
    };
    let port = if mixed.psiphon.socks_port == 0 {
        1080
    } else {
        mixed.psiphon.socks_port
    };
    let mut report = detect_psiphon_status(host, port, core_dir.as_deref()).await;
    let bridge = state.psiphon.status();
    report.managed_running = bridge.running;
    report.managed_pid = bridge.pid;
    Json(json!(report))
}

#[derive(Deserialize, Default)]
struct PsiphonProbeReq {
    host: Option<String>,
    port: Option<u16>,
    protocol: Option<String>,
    auto_enable: Option<bool>,
}

async fn post_psiphon_probe(
    State(state): State<Arc<AppState>>,
    Json(req): Json<PsiphonProbeReq>,
) -> Json<Value> {
    let mixed = lock_unpoison(&state.last_mixed_settings).clone();
    let host = req
        .host
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            if mixed.psiphon.socks_host.trim().is_empty() {
                "127.0.0.1"
            } else {
                mixed.psiphon.socks_host.trim()
            }
        })
        .to_string();
    let port = req.port.filter(|&p| p > 0).unwrap_or(if mixed.psiphon.socks_port == 0 {
        1080
    } else {
        mixed.psiphon.socks_port
    });
    let pref = req
        .protocol
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| s == "http" || s == "socks5")
        .unwrap_or_else(|| {
            if mixed.psiphon.mode.eq_ignore_ascii_case("local_http") {
                "http".into()
            } else {
                "socks5".into()
            }
        });
    let probe = probe_psiphon_endpoint(&host, port, &pref, 4500).await;
    let mut synced = false;
    if probe.ok && req.auto_enable.unwrap_or(false) {
        let mut ms = lock_unpoison(&state.last_mixed_settings);
        ms.psiphon.enabled = true;
        ms.psiphon.socks_host = probe.host.clone();
        ms.psiphon.socks_port = probe.port;
        ms.psiphon.mode = if probe.protocol == "http" {
            "local_http".into()
        } else {
            "local_socks".into()
        };
        let _ = state.storage.save_mixed_settings(&ms);
        synced = true;
    }
    Json(json!({ "ok": probe.ok, "probe": probe, "synced": synced }))
}

#[derive(Deserialize, Default)]
struct PsiphonStartReq {
    region: Option<String>,
    port: Option<u16>,
    binary_path: Option<String>,
}

async fn post_psiphon_start(
    State(state): State<Arc<AppState>>,
    body: Option<Json<PsiphonStartReq>>,
) -> Response {
    let req = body.map(|b| b.0).unwrap_or_default();
    let core_dir = lock_unpoison(&state.settings).core_bin_dir.clone();
    let (def_reg, def_port, def_bin) = {
        let ms = lock_unpoison(&state.last_mixed_settings);
        (
            ms.psiphon.region.clone(),
            ms.psiphon.socks_port,
            ms.psiphon.binary_path.clone(),
        )
    };
    let region = req.region.unwrap_or(def_reg);
    let port = req.port.filter(|&p| p > 0).unwrap_or(def_port);
    let bin = req.binary_path.or(def_bin);
    match state
        .psiphon
        .start(
            bin.as_deref(),
            core_dir.as_deref(),
            &region,
            port,
            state.storage.data_dir(),
        )
        .await
    {
        Ok(st) => {
            {
                let mut ms = lock_unpoison(&state.last_mixed_settings);
                ms.psiphon.enabled = true;
                ms.psiphon.socks_host = st.host.clone();
                ms.psiphon.socks_port = st.port;
                ms.psiphon.mode = if st.protocol == "http" {
                    "local_http".into()
                } else {
                    "local_socks".into()
                };
                ms.psiphon.region = st.region.clone();
                let _ = state.storage.save_mixed_settings(&ms);
            }
            (StatusCode::OK, Json(json!({ "ok": true, "status": st }))).into_response()
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": e, "status": state.psiphon.status() })),
        )
            .into_response(),
    }
}

async fn post_psiphon_stop(State(state): State<Arc<AppState>>) -> Json<Value> {
    let st = state.psiphon.stop_sync();
    Json(json!({ "ok": true, "status": st }))
}

async fn get_psiphon_bridge_status(State(state): State<Arc<AppState>>) -> Json<Value> {
    Json(json!({ "ok": true, "status": state.psiphon.status() }))
}

#[derive(Deserialize, Default)]
struct IpLeakAuditReq {
    hop1_socks_host: Option<String>,
    hop1_socks_port: Option<u16>,
    hop2_socks_host: Option<String>,
    hop2_socks_port: Option<u16>,
    use_active_vpn: Option<bool>,
    settings: Option<MixedSettings>,
}

async fn post_network_ip_leak_audit(
    State(state): State<Arc<AppState>>,
    Json(req): Json<IpLeakAuditReq>,
) -> Json<Value> {
    let t0 = Instant::now();
    let mixed = req
        .settings
        .unwrap_or_else(|| lock_unpoison(&state.last_mixed_settings).clone());
    let vpn_st = state.vpn.status();
    let hop1 = req
        .hop1_socks_port
        .filter(|&p| p > 0)
        .map(|p| {
            let h = req
                .hop1_socks_host
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("127.0.0.1")
                .to_string();
            (h, p)
        })
        .or_else(|| {
            if req.use_active_vpn.unwrap_or(false)
                && vpn_st.state == "connected"
                && vpn_st.mixed_port > 0
            {
                Some(("127.0.0.1".to_string(), vpn_st.mixed_port))
            } else {
                None
            }
        });
    let hop2 = req
        .hop2_socks_port
        .filter(|&p| p > 0)
        .map(|p| {
            let h = req
                .hop2_socks_host
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("127.0.0.1")
                .to_string();
            (h, p)
        })
        .or_else(|| {
            if mixed.psiphon.enabled && mixed.psiphon.socks_port > 0 {
                let h = if mixed.psiphon.socks_host.trim().is_empty() {
                    "127.0.0.1".to_string()
                } else {
                    mixed.psiphon.socks_host.trim().to_string()
                };
                Some((h, mixed.psiphon.socks_port))
            } else {
                None
            }
        });

    let report = run_ip_leak_audit(hop1, hop2, &mixed).await;
    state.storage.append_audit(
        if report.ok { "info" } else { "warn" },
        "ip_leak_audit",
        format!("IP Leak Audit verdict: {} (score {})", report.verdict, report.clean_score),
        Some(t0.elapsed().as_millis() as u64),
        None,
    );
    Json(json!(report))
}

async fn get_custom(State(state): State<Arc<AppState>>) -> Json<Value> {
    let nodes = lock_unpoison(&state.custom_nodes).clone();
    Json(json!({ "ok": true, "nodes": nodes }))
}

#[derive(Deserialize)]
struct AddCustomReq {
    links: String,
}

async fn post_custom(
    State(state): State<Arc<AppState>>,
    Json(req): Json<AddCustomReq>,
) -> Response {
    let mut added = Vec::new();
    let mut errors = Vec::new();
    if req.links.contains("proxies:") {
        match parse_clash_yaml_proxies(&req.links) {
            Ok(yaml_nodes) => added.extend(yaml_nodes),
            Err(e) => errors.push(e),
        }
    }
    if added.is_empty() {
        for line in req.links.lines() {
            let l = line.trim();
            if l.is_empty() {
                continue;
            }
            match parse_custom_link(l) {
                Ok(node) => added.push(node),
                Err(e) => errors.push(format!("{l}: {e}")),
            }
        }
    }
    let mut nodes = lock_unpoison(&state.custom_nodes);
    for n in &added {
        nodes.insert(0, n.clone());
    }
    let _ = state.storage.save_custom_nodes(&nodes);
    state.invalidate_compiled_cache();
    Json(json!({ "ok": true, "added": added.len(), "errors": errors, "nodes": nodes.clone() })).into_response()
}

async fn delete_custom(State(state): State<Arc<AppState>>, Path(id): Path<String>) -> Json<Value> {
    let mut nodes = lock_unpoison(&state.custom_nodes);
    nodes.retain(|n| n.id != id);
    let _ = state.storage.save_custom_nodes(&nodes);
    state.invalidate_compiled_cache();
    Json(json!({ "ok": true, "nodes": nodes.clone() }))
}

async fn get_settings(State(state): State<Arc<AppState>>) -> Json<Value> {
    let settings = lock_unpoison(&state.settings).clone();
    Json(json!({ "ok": true, "settings": settings }))
}

async fn post_settings(
    State(state): State<Arc<AppState>>,
    Json(mut new_settings): Json<AppSettings>,
) -> Response {
    if new_settings.port == 0 {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "Local server port must be between 1 and 65535" })),
        )
            .into_response();
    }
    new_settings.sub_token = new_settings
        .sub_token
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    new_settings.appearance = if new_settings.appearance.eq_ignore_ascii_case("static") {
        "static".into()
    } else {
        "liquid_glass".into()
    };
    new_settings.theme = match new_settings.theme.trim().to_ascii_lowercase().as_str() {
        "light" => "light".into(),
        "amoled" => "amoled".into(),
        "system" => "system".into(),
        _ => "dark".into(),
    };
    new_settings.lantern_source = match new_settings.lantern_source.trim().to_ascii_lowercase().as_str() {
        "radiance" | "official" => "radiance".into(),
        "worker" | "mirror" => "worker".into(),
        _ => "all".into(),
    };
    new_settings.custom_lantern_url = match new_settings
        .custom_lantern_url
        .map(|s| s.trim().trim_end_matches('/').to_string())
        .filter(|s| !s.is_empty())
    {
        None => None,
        Some(u) => match crate::lantern::validate_external_url_syntax(&u) {
            Ok(_) => Some(u),
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "ok": false, "error": format!("Invalid custom_lantern_url: {e}") })),
                )
                    .into_response();
            }
        },
    };
    new_settings.ui_scale = match new_settings.ui_scale.trim() {
        "90" | "100" | "110" | "125" => new_settings.ui_scale.trim().to_string(),
        _ => "auto".into(),
    };
    state
        .lantern_client
        .set_custom_worker_url(new_settings.custom_lantern_url.clone());
    let prev = lock_unpoison(&state.settings).clone();
    if new_settings.autostart != prev.autostart {
        if let Err(e) = set_autostart(new_settings.autostart) {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "ok": false, "error": e })),
            )
                .into_response();
        }
    }
    if let Some(ref theme_fn) = state.theme_tx {
        let dark = new_settings.theme != "light";
        theme_fn(dark);
    }
    *lock_unpoison(&state.settings) = new_settings.clone();
    let _ = state.storage.save_settings(&new_settings);
    set_direct_probe_bypass(new_settings.direct_probe_bypass);
    set_harsh_network_mode(new_settings.harsh_network_mode);
    state.storage.append_audit(
        "info",
        "settings",
        "Updated application settings",
        None,
        None,
    );
    (StatusCode::OK, Json(json!({ "ok": true, "settings": new_settings }))).into_response()
}

#[derive(Deserialize)]
struct SaveFileReq {
    filename: String,
    content: String,
}

async fn post_native_save_file(Json(req): Json<SaveFileReq>) -> Response {
    let filename = req.filename;
    let content = req.content;
    let res = tokio::task::spawn_blocking(move || {
        let dialog = rfd::FileDialog::new().set_file_name(&filename);
        if let Some(path) = dialog.save_file() {
            std::fs::write(&path, content.as_bytes())
                .map(|_| Some(path.display().to_string()))
                .map_err(|e| e.to_string())
        } else {
            Ok(None)
        }
    })
    .await
    .unwrap_or_else(|e| Err(e.to_string()));

    match res {
        Ok(Some(path)) => (StatusCode::OK, Json(json!({ "ok": true, "path": path }))).into_response(),
        Ok(None) => (StatusCode::OK, Json(json!({ "ok": true, "cancelled": true }))).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "ok": false, "error": e }))).into_response(),
    }
}

async fn post_native_open_file() -> Response {
    let res = tokio::task::spawn_blocking(|| {
        let dialog = rfd::FileDialog::new().add_filter("JSON / Config", &["json", "txt"]);
        if let Some(path) = dialog.pick_file() {
            std::fs::read_to_string(&path)
                .map(|content| Some((path.display().to_string(), content)))
                .map_err(|e| e.to_string())
        } else {
            Ok(None)
        }
    })
    .await
    .unwrap_or_else(|e| Err(e.to_string()));

    match res {
        Ok(Some((path, content))) => (
            StatusCode::OK,
            Json(json!({ "ok": true, "path": path, "content": content })),
        )
            .into_response(),
        Ok(None) => (StatusCode::OK, Json(json!({ "ok": true, "cancelled": true }))).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "ok": false, "error": e }))).into_response(),
    }
}

#[derive(Deserialize)]
struct CopyReq {
    text: String,
}

async fn post_native_copy(Json(req): Json<CopyReq>) -> Response {
    let text = req.text;
    let res = tokio::task::spawn_blocking(move || {
        let mut cb = arboard::Clipboard::new().map_err(|e| e.to_string())?;
        cb.set_text(text).map_err(|e| e.to_string())
    })
    .await
    .unwrap_or_else(|e| Err(e.to_string()));

    match res {
        Ok(()) => (StatusCode::OK, Json(json!({ "ok": true }))).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "ok": false, "error": e }))).into_response(),
    }
}

async fn get_diagnostics(State(state): State<Arc<AppState>>) -> Json<Value> {
    let logs = state.storage.load_audit_log();
    let settings = lock_unpoison(&state.settings).clone();
    let vault_count = lock_unpoison(&state.vault).len();
    let custom_count = lock_unpoison(&state.custom_nodes).len();
    let snapshot_count = lock_unpoison(&state.snapshots).len();
    let identity_count = lock_unpoison(&state.identities).len();
    let storage_health = state.storage.health_snapshot();
    let audit_chain = state.storage.verify_audit_chain();
    let redacted_settings = json!({
        "theme": settings.theme,
        "appearance": settings.appearance,
        "lang": settings.lang,
        "port": settings.port,
        "lan_share": settings.lan_share,
        "close_to_tray": settings.close_to_tray,
        "autostart": settings.autostart,
        "vault_key_count": vault_count,
        "custom_node_count": custom_count,
        "snapshot_count": snapshot_count,
        "identity_count": identity_count,
        "dpapi_protected": is_dpapi_available(),
    });
    Json(json!({
        "ok": true,
        "settings": redacted_settings,
        "storage_health": storage_health,
        "audit_chain": audit_chain,
        "metrics": state.metrics.snapshot(),
        "audit_logs": logs,
        "uptime_secs": state.started_at.elapsed().as_secs(),
    }))
}

#[derive(Deserialize)]
struct QrQuery {
    text: String,
}

async fn get_qr(Query(q): Query<QrQuery>) -> Response {
    if q.text.len() > 4096 {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "QR payload exceeds 4096-byte limit" })),
        )
            .into_response();
    }
    match qrcode::QrCode::new(q.text.as_bytes()) {
        Ok(code) => {
            let svg = code
                .render::<qrcode::render::svg::Color>()
                .min_dimensions(180, 180)
                .dark_color(qrcode::render::svg::Color("#0f172a"))
                .light_color(qrcode::render::svg::Color("#ffffff"))
                .build();
            ([(header::CONTENT_TYPE, "image/svg+xml; charset=utf-8")], svg).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, format!("QR error: {e}")).into_response(),
    }
}

async fn post_internal_focus(State(state): State<Arc<AppState>>) -> Json<Value> {
    if let Some(ref f) = state.focus_tx {
        f();
    }
    Json(json!({ "ok": true }))
}

#[derive(Deserialize, Default)]
struct ScanReq {
    include_v6: Option<bool>,
    mode: Option<String>,
    count: Option<usize>,
    sni: Option<String>,
    white_ports_only: Option<bool>,
    direct_bypass: Option<bool>,
    harsh_mode: Option<bool>,
}

async fn post_masque_scan(
    State(state): State<Arc<AppState>>,
    Json(req): Json<ScanReq>,
) -> Json<Value> {
    if let Some(d) = req.direct_bypass {
        set_direct_probe_bypass(d);
    }
    if let Some(h) = req.harsh_mode {
        set_harsh_network_mode(h);
    }
    let t0 = Instant::now();
    let include_v6 = req.include_v6.unwrap_or(false);
    let mode = req.mode.unwrap_or_else(|| "h2".into());
    let count = req.count.unwrap_or(96).clamp(16, 256);
    let white_ports_only = req.white_ports_only.unwrap_or(true);
    let sni = req
        .sni
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.starts_with("auto:"))
        .unwrap_or("consumer-masque.cloudflareclient.com")
        .to_string();

    let targets = generate_deep_clean_ip_candidates(count, include_v6, &mode, white_ports_only);
    let _ = generate_masque_scan_candidates;
    let report = scan_clean_cloudflare_ips(targets, &mode, &sni).await;
    let clean_found = report["clean_found"].as_u64().unwrap_or(0);
    state.storage.append_audit(
        "info",
        "masque_scan",
        format!("Scanned {count} Cloudflare IPs ({mode}) -> {clean_found} clean survivors"),
        Some(t0.elapsed().as_millis() as u64),
        None,
    );
    Json(report)
}

#[derive(Deserialize, Default)]
struct ScanSniPortsReq {
    endpoint: Option<String>,
    mode: Option<String>,
    direct_bypass: Option<bool>,
    harsh_mode: Option<bool>,
}

async fn post_masque_scan_sni_ports(
    State(state): State<Arc<AppState>>,
    Json(req): Json<ScanSniPortsReq>,
) -> Json<Value> {
    if let Some(d) = req.direct_bypass {
        set_direct_probe_bypass(d);
    }
    if let Some(h) = req.harsh_mode {
        set_harsh_network_mode(h);
    }
    let t0 = Instant::now();
    let mode = req.mode.as_deref().unwrap_or("h2");
    let report = scan_cloudflare_sni_and_ports(req.endpoint.as_deref(), mode).await;
    state.storage.append_audit(
        if report["ok"].as_bool().unwrap_or(false) { "info" } else { "warn" },
        "masque_sni_port_scan",
        report["summary"].as_str().unwrap_or("SNI/Port scan completed").to_string(),
        Some(t0.elapsed().as_millis() as u64),
        None,
    );
    Json(report)
}

async fn post_masque_reroll(State(state): State<Arc<AppState>>) -> Json<Value> {
    let seed: u64 = rand::random();
    let mut ms = lock_unpoison(&state.last_masque_settings);
    ms.random_seed = seed.max(1);
    Json(json!({ "ok": true, "random_seed": ms.random_seed }))
}

#[derive(Deserialize)]
struct RenameKeyReq {
    id: String,
    label: String,
}

async fn post_vault_rename(
    State(state): State<Arc<AppState>>,
    Json(req): Json<RenameKeyReq>,
) -> Json<Value> {
    let mut vault = lock_unpoison(&state.vault);
    if let Some(k) = vault.iter_mut().find(|k| k.id == req.id) {
        if !req.label.trim().is_empty() {
            k.label = req.label.trim().to_string();
        }
    }
    let _ = state.storage.save_vault(&vault);
    Json(json!({ "ok": true, "keys": vault.clone() }))
}

async fn get_vault_export(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Response {
    let vault = lock_unpoison(&state.vault);
    if let Some(key) = vault.iter().find(|k| k.id == id) {
        let val = export_usque_json(key);
        (StatusCode::OK, Json(json!({ "ok": true, "usque": val }))).into_response()
    } else {
        (
            StatusCode::NOT_FOUND,
            Json(json!({ "ok": false, "error": "Key not found" })),
        )
            .into_response()
    }
}

#[derive(Deserialize)]
struct ImportSubReq {
    url: String,
    #[serde(default)]
    mirror_urls: Vec<String>,
    #[serde(default)]
    use_active_vpn: Option<bool>,
    #[serde(default)]
    entry_proxy: Option<String>,
}

async fn post_custom_import_sub(
    State(state): State<Arc<AppState>>,
    Json(req): Json<ImportSubReq>,
) -> Response {
    let mut urls = vec![req.url.clone()];
    for m in &req.mirror_urls {
        if !m.trim().is_empty() {
            urls.push(m.clone());
        }
    }
    let st_vpn = state.vpn.status();
    let active_socks = if st_vpn.socks_port > 0 {
        st_vpn.socks_port
    } else {
        st_vpn.mixed_port
    };
    let proxy_url = if req.use_active_vpn.unwrap_or(true) && st_vpn.state == "connected" && active_socks > 0 {
        Some(format!("socks5://127.0.0.1:{active_socks}"))
    } else {
        None
    };
    match state
        .lantern_client
        .fetch_external_subscription_with_proxy(&urls, proxy_url.as_deref())
        .await
    {
        Ok((imported, used_url)) => {
            let count = imported.len();
            let entry_opt = req
                .entry_proxy
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("direct"))
                .map(str::to_string);
            let mut nodes = lock_unpoison(&state.custom_nodes);
            for mut n in imported.into_iter().rev() {
                n.entry_proxy = entry_opt.clone();
                if !nodes.iter().any(|existing| existing.link == n.link) {
                    nodes.insert(0, n);
                }
            }
            let _ = state.storage.save_custom_nodes(&nodes);
    state.invalidate_compiled_cache();
            let nodes_out = nodes.clone();
            drop(nodes);
            state.storage.append_audit(
                "info",
                "custom_import_sub",
                format!("Imported {count} node(s) from subscription URL ({used_url})"),
                None,
                None,
            );
            (
                StatusCode::OK,
                Json(json!({ "ok": true, "added": count, "used_url": used_url, "nodes": nodes_out })),
            )
                .into_response()
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": e })),
        )
            .into_response(),
    }
}

async fn post_custom_toggle(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Json<Value> {
    let mut nodes = lock_unpoison(&state.custom_nodes);
    if let Some(n) = nodes.iter_mut().find(|n| n.id == id) {
        n.enabled = !n.enabled;
    }
    let _ = state.storage.save_custom_nodes(&nodes);
    state.invalidate_compiled_cache();
    Json(json!({ "ok": true, "nodes": nodes.clone() }))
}

async fn get_network_trace() -> Json<Value> {
    let trace = run_network_trace().await;
    Json(json!(trace))
}

async fn post_native_open_data_dir(State(state): State<Arc<AppState>>) -> Response {
    match open_folder_in_explorer(state.storage.data_dir()) {
        Ok(()) => (StatusCode::OK, Json(json!({ "ok": true }))).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "ok": false, "error": e })),
        )
            .into_response(),
    }
}

async fn get_backup_export(State(state): State<Arc<AppState>>) -> Json<Value> {
    let mut backup = AppBackup {
        version: env!("CARGO_PKG_VERSION").to_string(),
        exported_at: Utc::now().to_rfc3339(),
        settings: lock_unpoison(&state.settings).clone(),
        vault: lock_unpoison(&state.vault).clone(),
        custom_nodes: lock_unpoison(&state.custom_nodes).clone(),
        mixed_settings: Some(lock_unpoison(&state.last_mixed_settings).clone()),
        profiles: lock_unpoison(&state.profiles).clone(),
        identities: lock_unpoison(&state.identities).clone(),
        subscriptions: lock_unpoison(&state.subscriptions).clone(),
        schema_version: 7,
        sha256: None,
    };
    let canonical = serde_json::to_string(&backup).unwrap_or_default();
    backup.sha256 = Some(sha256_hex(canonical.as_bytes()));
    state.metrics.backup_exports.fetch_add(1, Ordering::Relaxed);
    Json(json!({ "ok": true, "backup": backup }))
}

async fn post_backup_import(
    State(state): State<Arc<AppState>>,
    Json(backup): Json<AppBackup>,
) -> Response {
    if backup.settings.port == 0 {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "Invalid backup: port must be 1..=65535" })),
        )
            .into_response();
    }
    if let Some(ref expected_sha) = backup.sha256 {
        let mut verify_copy = backup.clone();
        verify_copy.sha256 = None;
        let canonical = serde_json::to_string(&verify_copy).unwrap_or_default();
        let actual = sha256_hex(canonical.as_bytes());
        if !ct_eq(actual.as_bytes(), expected_sha.trim().as_bytes()) {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "ok": false, "error": "Backup SHA-256 integrity check failed (file tampered or corrupted)" })),
            )
                .into_response();
        }
    }

    *lock_unpoison(&state.settings) = backup.settings.clone();
    *lock_unpoison(&state.vault) = backup.vault.clone();
    *lock_unpoison(&state.custom_nodes) = backup.custom_nodes.clone();
    let _ = state.storage.save_settings(&backup.settings);
    let _ = state.storage.save_vault(&backup.vault);
    let _ = state.storage.save_custom_nodes(&backup.custom_nodes);
    if let Some(ref ms) = backup.mixed_settings {
        *lock_unpoison(&state.last_mixed_settings) = ms.clone();
        let _ = state.storage.save_mixed_settings(ms);
    }
    if !backup.profiles.is_empty() {
        *lock_unpoison(&state.profiles) = backup.profiles.clone();
        let _ = state.storage.save_profiles(&backup.profiles);
    }
    if !backup.identities.is_empty() {
        *lock_unpoison(&state.identities) = backup.identities.clone();
        let _ = state.storage.save_identities(&backup.identities);
    }
    if !backup.subscriptions.is_empty() {
        *lock_unpoison(&state.subscriptions) = backup.subscriptions.clone();
        let _ = state.storage.save_subscriptions(&backup.subscriptions);
    }
    state.metrics.backup_imports.fetch_add(1, Ordering::Relaxed);
    state.storage.append_audit(
        "info",
        "backup_import",
        format!(
            "Restored backup ({} keys, {} custom nodes, {} profiles, {} identities)",
            backup.vault.len(),
            backup.custom_nodes.len(),
            backup.profiles.len(),
            backup.identities.len()
        ),
        None,
        None,
    );
    (StatusCode::OK, Json(json!({ "ok": true }))).into_response()
}

async fn post_audit_clear(State(state): State<Arc<AppState>>) -> Json<Value> {
    let _ = state.storage.clear_audit();
    Json(json!({ "ok": true }))
}

#[derive(Deserialize, Default)]
struct ExitCandidatesQuery {
    probe: Option<String>,
}

async fn get_exit_candidates(
    State(state): State<Arc<AppState>>,
    Query(q): Query<ExitCandidatesQuery>,
) -> Json<Value> {
    let base_payload = state
        .lantern_client
        .fetch(None, None, false)
        .await
        .unwrap_or_else(|_| state.lantern_client.cached_all_merged());
    let payload = state.combined_lantern_payload(base_payload);

    let mut probe_map = std::collections::HashMap::new();
    if q.probe.as_deref() == Some("1") && !payload.entries.is_empty() {
        let mut targets = Vec::new();
        for e in &payload.entries {
            if let Ok(port) = e.port.parse::<u16>() {
                let tr = if is_udp_protocol(&e.protocol) { "udp" } else { "tcp" };
                targets.push(LatencyTarget {
                    id: e.tag.clone(),
                    name: e.name.clone(),
                    host: e.host.clone(),
                    port,
                    source: "lantern".into(),
                    protocol: e.protocol.clone(),
                    transport: tr.into(),
                });
            }
        }
        for r in run_latency_probes(targets).await {
            probe_map.insert(r.id.clone(), r);
        }
    }

    let entries: Vec<Value> = payload
        .entries
        .iter()
        .map(|e| {
            let tr = if is_udp_protocol(&e.protocol) { "udp" } else { "tcp" };
            let google_ok = is_google_friendly(&e.country_code);
            let xray_compatible = e
                .raw_outbound
                .as_ref()
                .map(is_xray_compatible_outbound)
                .unwrap_or(false);
            let pr = probe_map.get(&e.tag);
            json!({
                "tag": e.tag,
                "name": e.name,
                "flag": e.flag,
                "country_code": e.country_code,
                "host": e.host,
                "port": e.port,
                "protocol": e.protocol,
                "transport": tr,
                "google_ok": google_ok,
                "xray_compatible": xray_compatible,
                "latency_ms": pr.and_then(|r| r.latency_ms),
                "ok": pr.map(|r| r.ok),
                "error": pr.and_then(|r| r.error.clone()),
            })
        })
        .collect();

    Json(json!({
        "ok": payload.ok,
        "entries": entries
    }))
}

async fn get_mixed_settings(State(state): State<Arc<AppState>>) -> Json<Value> {
    let ms = lock_unpoison(&state.last_mixed_settings).clone();
    Json(json!({ "ok": true, "settings": ms }))
}

#[derive(Deserialize)]
struct RouteSimulateReq {
    targets: Vec<String>,
    settings: Option<MixedSettings>,
}

async fn post_route_simulate(
    State(state): State<Arc<AppState>>,
    Json(req): Json<RouteSimulateReq>,
) -> Json<Value> {
    let ms = req
        .settings
        .unwrap_or_else(|| lock_unpoison(&state.last_mixed_settings).clone());
    let lantern = match state.lantern_client.cached_default() {
        Some(p) => p,
        None if ms.include_lantern => state
            .lantern_client
            .fetch(None, None, false)
            .await
            .unwrap_or_default(),
        None => LanternPayload::default(),
    };
    let has_masque = state.active_key().is_some();
    let results = crate::mixed::exit_pin::simulate_routes_batch(&req.targets, &ms, &lantern, has_masque);
    Json(json!({ "ok": true, "results": results }))
}

async fn post_wizard_synthesize(
    State(state): State<Arc<AppState>>,
    Json(req): Json<crate::models::WizardGoalRequest>,
) -> Json<Value> {
    let t0 = Instant::now();
    let base = lock_unpoison(&state.last_mixed_settings).clone();
    let (new_ms, applied_features, recommended_tunnel_mode, summary_en, summary_fa) =
        crate::mixed::exit_pin::synthesize_goal_profile(&req, &base);
    let recommended_routing_mode = if req.direct_domestic { "rule" } else { "global" }.to_string();

    *lock_unpoison(&state.last_mixed_settings) = new_ms.clone();
    let _ = state.storage.save_mixed_settings(&new_ms);
    state.invalidate_compiled_cache();

    let key = state.active_key();
    let lantern = state.combined_lantern_payload(state.lantern_client.cached_default().unwrap_or_default());
    let all_custom = state.combined_custom_nodes();

    let out = generate_mixed_config(key.as_ref(), &lantern, &all_custom, &new_ms);
    let server_links_count =
        lantern.entries.len() + all_custom.len() + usize::from(key.is_some());
    let validation_score = out.validation.score;

    state.storage.append_audit(
        "info",
        "wizard",
        format!(
            "Synthesized goal profile ({} features, exit={})",
            applied_features.len(),
            if req.country.trim().is_empty() { "AUTO" } else { req.country.trim() }
        ),
        Some(t0.elapsed().as_millis() as u64),
        None,
    );

    let sub_url_path = format!(
        "/sub?mode=mixed&format={}",
        urlencoding::encode(&new_ms.output_format)
    );
    let resp = crate::models::WizardSynthesisResponse {
        ok: true,
        synthesis_ms: t0.elapsed().as_millis() as u64,
        recommended_tunnel_mode,
        recommended_routing_mode,
        applied_features,
        summary_en,
        summary_fa,
        sub_url_path,
        validation_score,
        server_links_count,
        settings: new_ms,
    };
    Json(serde_json::to_value(resp).unwrap_or_else(|_| json!({ "ok": true })))
}

async fn post_builder_build(Json(spec): Json<BuilderSpec>) -> Response {
    match build_protocol_node(&spec) {
        Ok(output) => {
            let cn = &output.custom_node;
            let server_links = vec![CompiledServerItem {
                id: cn.id.clone(),
                name: cn.name.clone(),
                protocol: cn.protocol.clone(),
                source: "builder".into(),
                host: cn.host.clone(),
                port: cn.port.to_string(),
                link: cn.link.clone(),
            }];
            (StatusCode::OK, Json(json!({ "ok": true, "output": output, "server_links": server_links }))).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "ok": false, "error": e }))).into_response(),
    }
}

async fn post_builder_add(
    State(state): State<Arc<AppState>>,
    Json(spec): Json<BuilderSpec>,
) -> Response {
    match build_protocol_node(&spec) {
        Ok(output) => {
            let node = output.custom_node.clone();
            let server_links = vec![CompiledServerItem {
                id: node.id.clone(),
                name: node.name.clone(),
                protocol: node.protocol.clone(),
                source: "builder".into(),
                host: node.host.clone(),
                port: node.port.to_string(),
                link: node.link.clone(),
            }];
            let mut nodes = lock_unpoison(&state.custom_nodes);
            nodes.retain(|n| n.link != node.link);
            nodes.insert(0, node.clone());
            let _ = state.storage.save_custom_nodes(&nodes);
    state.invalidate_compiled_cache();
            let nodes_out = nodes.clone();
            drop(nodes);
            state.storage.append_audit(
                "info",
                "builder_add",
                format!("Built & added {} node ({})", node.protocol, node.name),
                None,
                None,
            );
            (
                StatusCode::OK,
                Json(json!({ "ok": true, "node": node, "nodes": nodes_out, "output": output, "server_links": server_links })),
            )
                .into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "ok": false, "error": e }))).into_response(),
    }
}

async fn get_profiles(State(state): State<Arc<AppState>>) -> Json<Value> {
    let profiles = lock_unpoison(&state.profiles).clone();
    Json(json!({ "ok": true, "profiles": profiles }))
}

#[derive(Deserialize)]
struct SaveProfileReq {
    id: Option<String>,
    name: String,
    description: Option<String>,
    mixed: MixedSettings,
}

async fn post_profiles(
    State(state): State<Arc<AppState>>,
    Json(req): Json<SaveProfileReq>,
) -> Response {
    let name = req.name.trim();
    if name.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "Profile name is required" })),
        )
            .into_response();
    }
    let now = Utc::now().to_rfc3339();
    let mut profiles = lock_unpoison(&state.profiles);
    let saved = if let Some(id) = req.id.as_deref().filter(|s| !s.trim().is_empty()) {
        if let Some(existing) = profiles.iter_mut().find(|p| p.id == id) {
            existing.name = name.to_string();
            existing.description = req.description.unwrap_or_default();
            existing.updated_at = now.clone();
            existing.mixed = req.mixed;
            existing.clone()
        } else {
            let p = WorkspaceProfile {
                id: id.to_string(),
                name: name.to_string(),
                description: req.description.unwrap_or_default(),
                created_at: now.clone(),
                updated_at: now,
                mixed: req.mixed,
            };
            profiles.insert(0, p.clone());
            p
        }
    } else if let Some(existing) = profiles.iter_mut().find(|p| p.name.eq_ignore_ascii_case(name)) {
        existing.description = req.description.unwrap_or_default();
        existing.updated_at = now;
        existing.mixed = req.mixed;
        existing.clone()
    } else {
        let p = WorkspaceProfile {
            id: uuid::Uuid::new_v4().to_string(),
            name: name.to_string(),
            description: req.description.unwrap_or_default(),
            created_at: now.clone(),
            updated_at: now,
            mixed: req.mixed,
        };
        profiles.insert(0, p.clone());
        p
    };
    let _ = state.storage.save_profiles(&profiles);
    let list = profiles.clone();
    drop(profiles);
    (StatusCode::OK, Json(json!({ "ok": true, "profile": saved, "profiles": list }))).into_response()
}

async fn delete_profile(State(state): State<Arc<AppState>>, Path(id): Path<String>) -> Json<Value> {
    let mut profiles = lock_unpoison(&state.profiles);
    profiles.retain(|p| p.id != id);
    let _ = state.storage.save_profiles(&profiles);
    Json(json!({ "ok": true, "profiles": profiles.clone() }))
}

async fn post_profile_load(State(state): State<Arc<AppState>>, Path(id): Path<String>) -> Response {
    let profiles = lock_unpoison(&state.profiles);
    if let Some(p) = profiles.iter().find(|p| p.id == id).cloned() {
        drop(profiles);
        *lock_unpoison(&state.last_mixed_settings) = p.mixed.clone();
        let _ = state.storage.save_mixed_settings(&p.mixed);
        (StatusCode::OK, Json(json!({ "ok": true, "profile": p }))).into_response()
    } else {
        (
            StatusCode::NOT_FOUND,
            Json(json!({ "ok": false, "error": "Profile not found" })),
        )
            .into_response()
    }
}

#[derive(Deserialize, Default)]
struct BundleReq {
    settings: Option<MixedSettings>,
    key: Option<MasqueKey>,
}

async fn post_mixed_export_bundle(
    State(state): State<Arc<AppState>>,
    Json(req): Json<BundleReq>,
) -> Response {
    let chosen = tokio::task::spawn_blocking(|| rfd::FileDialog::new().pick_folder())
        .await
        .ok()
        .flatten();
    let Some(base_dir) = chosen else {
        return (StatusCode::OK, Json(json!({ "ok": true, "cancelled": true }))).into_response();
    };
    let bundle_dir = base_dir.join("echelon-bundle");
    if let Err(e) = std::fs::create_dir_all(&bundle_dir) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "ok": false, "error": e.to_string() })),
        )
            .into_response();
    }

    let mut ms = req
        .settings
        .unwrap_or_else(|| lock_unpoison(&state.last_mixed_settings).clone());
    let key = req
        .key
        .or_else(|| state.active_key())
        .filter(|k| !is_dpapi_ciphertext(&k.private_key));
    let lantern = if ms.include_lantern {
        state
            .lantern_client
            .fetch(ms.lantern_country.as_deref(), ms.lantern_city.as_deref(), false)
            .await
            .unwrap_or_else(|_| state.lantern_client.cached_all_merged())
    } else {
        LanternPayload::default()
    };
    let custom_nodes = state.combined_custom_nodes();

    let targets = [
        ("clash", "clash-mihomo.yaml"),
        ("singbox", "singbox-hiddify.json"),
        ("xray_pc", "xray-pc.json"),
        ("xray_mobile", "xray-mobile.json"),
        ("links", "share-links.txt"),
    ];
    let mut reports = Vec::new();
    let mut files = Vec::new();
    for (fmt, fname) in targets {
        ms.output_format = fmt.into();
        let out = generate_mixed_config(key.as_ref(), &lantern, &custom_nodes, &ms);
        let path = bundle_dir.join(fname);
        if let Err(e) = std::fs::write(&path, out.text.as_bytes()) {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "ok": false, "error": e.to_string() })),
            )
                .into_response();
        }
        files.push(fname.to_string());
        reports.push(json!({
            "format": fmt,
            "file": fname,
            "summary": out.summary,
            "validation": out.validation,
        }));
    }
    let _ = std::fs::write(
        bundle_dir.join("validation-report.json"),
        serde_json::to_string_pretty(&reports).unwrap_or_default(),
    );
    files.push("validation-report.json".into());

    (
        StatusCode::OK,
        Json(json!({
            "ok": true,
            "dir": bundle_dir.display().to_string(),
            "files": files
        })),
    )
        .into_response()
}

async fn post_network_deep_check() -> Json<Value> {
    let report = run_deep_network_check().await;
    Json(json!(report))
}

async fn get_core_detect(State(state): State<Arc<AppState>>) -> Json<Value> {
    let custom_dir = lock_unpoison(&state.settings).core_bin_dir.clone();
    let cores = detect_cores(custom_dir.as_deref()).await;
    Json(json!({ "ok": true, "cores": cores }))
}

#[derive(Deserialize)]
struct CoreVerifyReq {
    format: String,
    content: String,
}

async fn post_core_verify(
    State(state): State<Arc<AppState>>,
    Json(req): Json<CoreVerifyReq>,
) -> Json<Value> {
    let custom_dir = lock_unpoison(&state.settings).core_bin_dir.clone();
    let res = verify_with_core(&req.format, &req.content, custom_dir.as_deref()).await;
    Json(json!(res))
}

async fn post_core_live_test(
    State(state): State<Arc<AppState>>,
    Json(req): Json<CoreVerifyReq>,
) -> Json<Value> {
    let custom_dir = lock_unpoison(&state.settings).core_bin_dir.clone();
    let res = live_tunnel_test(&req.format, &req.content, custom_dir.as_deref()).await;
    Json(res)
}

async fn get_snapshots(State(state): State<Arc<AppState>>) -> Json<Value> {
    let snaps = lock_unpoison(&state.snapshots).clone();
    Json(json!({ "ok": true, "snapshots": snaps }))
}

async fn post_snapshot_restore(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Response {
    let found = {
        let snaps = lock_unpoison(&state.snapshots);
        snaps.iter().find(|s| s.id == id).cloned()
    };
    let Some(snap) = found else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "ok": false, "error": "Snapshot not found" })),
        )
            .into_response();
    };
    *lock_unpoison(&state.last_mixed_settings) = snap.settings.clone();
    let _ = state.storage.save_mixed_settings(&snap.settings);
    (StatusCode::OK, Json(json!({ "ok": true, "snapshot": snap }))).into_response()
}

async fn delete_snapshot(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Json<Value> {
    let mut snaps = lock_unpoison(&state.snapshots);
    snaps.retain(|s| s.id != id);
    let _ = state.storage.save_snapshots(&snaps);
    Json(json!({ "ok": true }))
}

#[derive(Deserialize)]
struct AuditReq {
    format: String,
    content: String,
    expected_nodes: Option<usize>,
}

async fn post_mixed_audit(Json(req): Json<AuditReq>) -> Json<Value> {
    let report = validate_output(&req.format, &req.content, req.expected_nodes.unwrap_or(1));
    Json(json!({ "ok": true, "validation": report }))
}

async fn post_network_auto_optimize(State(state): State<Arc<AppState>>) -> Json<Value> {
    let (deep_check, lantern_res) = tokio::join!(
        run_deep_network_check(),
        state.lantern_client.fetch(None, None, false)
    );
    let lantern = lantern_res.unwrap_or_else(|_| state.lantern_client.cached_default().unwrap_or_default());

    let mut rec = lock_unpoison(&state.last_mixed_settings).clone();
    let mut actions = Vec::new();

    if !deep_check.udp_quic_open {
        rec.masque.mode = "h2".into();
        rec.masque.hd_mode = "h2".into();
        rec.masque.port = "white".into();
        rec.masque.fragment = true;
        rec.masque.l4 = false;
        actions.push("UDP/QUIC filtered -> switched MASQUE to H2 (TCP) + White HTTPS Ports (443/8443/4443) + Fragment Masking".into());
    } else {
        rec.masque.mode = "h3".into();
        rec.masque.hd_mode = "h3".into();
        rec.masque.l4 = true;
        rec.masque.fragment = false;
        actions.push("UDP/QUIC open -> enabled MASQUE H3 + L4 low-latency mode".into());
    }

    if let Some(best_exit) = lantern.entries.iter().find(|e| is_google_friendly(&e.country_code)) {
        rec.exit_pin.enabled = true;
        rec.exit_pin.lantern_tag = Some(best_exit.tag.clone());
        rec.exit_pin.via_masque = true;
        rec.tunnel.strict_exit_dns = true;
        actions.push(format!(
            "Pinned Google/Antigravity exit to {} {} ({}) via MASQUE + Strict Exit DNS",
            best_exit.flag, best_exit.country_code, best_exit.host
        ));
    } else {
        actions.push("No Google-friendly Lantern exit cached; kept existing exit pin settings".into());
    }

    rec.block_quic = true;
    rec.ad_block = true;
    *lock_unpoison(&state.last_mixed_settings) = rec.clone();
    let _ = state.storage.save_mixed_settings(&rec);

    let summary = actions.join(" | ");
    Json(json!(AutoOptimizeResult {
        ok: true,
        deep_check,
        recommended_settings: rec,
        actions_taken: actions,
        summary,
    }))
}

// ── v5.0 Direct Download, Sub Verifier & Multi-User Identities ─────────────────────────────────

fn make_random_hex_token(byte_len: usize) -> String {
    let mut rng = rand::thread_rng();
    (0..byte_len)
        .map(|_| format!("{:02x}", rng.gen::<u8>()))
        .collect::<Vec<_>>()
        .join("")
}

fn slugify_name(name: &str, existing: &[UserIdentity]) -> String {
    let mut base: String = name
        .trim()
        .to_ascii_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    while base.contains("--") {
        base = base.replace("--", "-");
    }
    base = base.trim_matches('-').to_string();
    if base.is_empty() {
        base = format!("user-{}", &make_random_hex_token(3));
    }
    let mut candidate = base.clone();
    let mut idx = 2usize;
    while existing.iter().any(|u| u.slug == candidate) {
        candidate = format!("{base}-{idx}");
        idx += 1;
    }
    candidate
}

fn key_for_identity(state: &AppState, key_id: Option<&str>) -> Option<MasqueKey> {
    if let Some(id) = key_id.map(str::trim).filter(|s| !s.is_empty()) {
        let vault = lock_unpoison(&state.vault);
        if let Some(found) = vault.iter().find(|k| k.id == id) {
            return Some(found.clone());
        }
    }
    state.active_key()
}

#[derive(Deserialize, Default)]
struct DownloadMixedQuery {
    format: Option<String>,
    token: Option<String>,
}

async fn get_download_mixed(
    State(state): State<Arc<AppState>>,
    connect_info: Option<ConnectInfo<SocketAddr>>,
    req_headers: HeaderMap,
    Query(q): Query<DownloadMixedQuery>,
) -> Response {
    let client_ip = client_ip_from_opt(connect_info.as_ref());
    if let Err(resp) = check_sub_auth(&state, &req_headers, q.token.as_deref(), client_ip) {
        return resp;
    }
    let mut ms = lock_unpoison(&state.last_mixed_settings).clone();
    if let Some(ref f) = q.format {
        ms.output_format = match f.trim().to_ascii_lowercase().as_str() {
            "clash" | "yaml" => "clash".into(),
            "singbox" | "hiddify" => "singbox".into(),
            "xray" | "xray_pc" => "xray_pc".into(),
            "links_b64" => "links_b64".into(),
            _ => "links".into(),
        };
    }
    let lantern = if ms.include_lantern {
        state
            .lantern_client
            .fetch(ms.lantern_country.as_deref(), ms.lantern_city.as_deref(), false)
            .await
            .unwrap_or_else(|_| state.lantern_client.cached_all_merged())
    } else {
        LanternPayload::default()
    };
    let key = state
        .active_key()
        .filter(|k| !is_dpapi_ciphertext(&k.private_key));
    let custom_nodes = state.combined_custom_nodes();
    let out = generate_mixed_config(key.as_ref(), &lantern, &custom_nodes, &ms);
    let ct = if out.ext == "json" {
        "application/json; charset=utf-8"
    } else if out.ext == "yaml" {
        "application/yaml; charset=utf-8"
    } else {
        "text/plain; charset=utf-8"
    };
    sub_response(
        &state,
        &req_headers,
        out.text,
        &format!("echelon-mixed.{}", out.ext),
        ct,
        "Echelon Mixed",
        Some(out.validation.node_count),
        true,
    )
}

async fn get_identities(State(state): State<Arc<AppState>>) -> Json<Value> {
    let list = lock_unpoison(&state.identities).clone();
    Json(json!({ "ok": true, "identities": list }))
}

#[derive(Deserialize)]
struct CreateIdentityReq {
    name: String,
    #[serde(default)]
    note: String,
    #[serde(default)]
    expires_days: Option<u64>,
    #[serde(default)]
    register_new_key: bool,
    #[serde(default)]
    masque_key_id: Option<String>,
    #[serde(default)]
    mixed_settings: Option<MixedSettings>,
    #[serde(default)]
    selected_custom_ids: Vec<String>,
}

async fn post_identities(
    State(state): State<Arc<AppState>>,
    Json(req): Json<CreateIdentityReq>,
) -> Response {
    let name = req.name.trim();
    if name.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "Identity name is required" })),
        )
            .into_response();
    }

    let mut chosen_key_id = req.masque_key_id.clone();
    if req.register_new_key {
        let start_idx = lock_unpoison(&state.settings).masque_api_idx;
        let new_key_res = match state.masque_client.register_key(start_idx).await {
            Ok((k, next_idx, _)) => {
                let mut s = lock_unpoison(&state.settings);
                s.masque_api_idx = next_idx;
                let _ = state.storage.save_settings(&s);
                Ok(k)
            }
            Err(_) => state.masque_client.import_from_list(None).await,
        };
        if let Ok(mut k) = new_key_res {
            k.label = format!("User · {name}");
            chosen_key_id = Some(k.id.clone());
            state.add_or_activate_key(k);
        }
    }

    let ms = req
        .mixed_settings
        .unwrap_or_else(|| lock_unpoison(&state.last_mixed_settings).clone());
    let lantern = if ms.include_lantern {
        state
            .lantern_client
            .fetch(ms.lantern_country.as_deref(), ms.lantern_city.as_deref(), false)
            .await
            .unwrap_or_else(|_| state.lantern_client.cached_all_merged())
    } else {
        LanternPayload::default()
    };
    let key = key_for_identity(&state, chosen_key_id.as_deref());
    let all_custom = lock_unpoison(&state.custom_nodes).clone();

    let now = Utc::now();
    let expires_at = req
        .expires_days
        .filter(|&d| d > 0)
        .map(|d| (now + chrono::Duration::days(d as i64)).to_rfc3339());

    let mut identities = lock_unpoison(&state.identities);
    let slug = slugify_name(name, &identities);
    let mut identity = UserIdentity {
        id: uuid::Uuid::new_v4().to_string(),
        name: name.to_string(),
        slug,
        token: make_random_hex_token(12),
        enabled: true,
        note: req.note,
        created_at: now.to_rfc3339(),
        updated_at: now.to_rfc3339(),
        expires_at,
        masque_key_id: chosen_key_id.or_else(|| key.as_ref().map(|k| k.id.clone())),
        mixed_settings: ms,
        selected_custom_ids: req.selected_custom_ids,
        compiled_servers: Vec::new(),
        compiled_clash: String::new(),
        compiled_singbox: String::new(),
        compiled_singbox_std: String::new(),
        compiled_xray: String::new(),
        compiled_links: String::new(),
        compiled_links_std: String::new(),
        last_compiled_at: None,
        sub_hits: 0,
        revision: 1,
        compiled_fingerprint: String::new(),
        last_accessed_at: None,
        last_client_ua: None,
    };

    compile_identity_bundle(&mut identity, key.as_ref(), &lantern, &all_custom);
    state.metrics.identities_compiled.fetch_add(1, Ordering::Relaxed);
    identities.insert(0, identity.clone());
    let _ = state.storage.save_identities(&identities);
    state.identities_dirty.store(false, Ordering::Release);
    drop(identities);

    state.storage.append_audit(
        "info",
        "identity_create",
        format!(
            "Created identity '{}' ({} compiled servers)",
            identity.name,
            identity.compiled_servers.len()
        ),
        None,
        None,
    );

    (StatusCode::OK, Json(json!({ "ok": true, "identity": identity }))).into_response()
}

#[derive(Deserialize, Default)]
struct UpdateIdentityReq {
    name: Option<String>,
    note: Option<String>,
    enabled: Option<bool>,
    expires_at: Option<Option<String>>,
    masque_key_id: Option<Option<String>>,
    mixed_settings: Option<MixedSettings>,
    selected_custom_ids: Option<Vec<String>>,
}

async fn post_identity_update(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(req): Json<UpdateIdentityReq>,
) -> Response {
    let mut list = lock_unpoison(&state.identities);
    let Some(u) = list.iter_mut().find(|x| x.id == id || x.slug == id) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "ok": false, "error": "Identity not found" })),
        )
            .into_response();
    };
    if let Some(n) = req.name.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) {
        u.name = n;
    }
    if let Some(note) = req.note {
        u.note = note;
    }
    if let Some(en) = req.enabled {
        u.enabled = en;
    }
    if let Some(exp) = req.expires_at {
        u.expires_at = exp;
    }
    if let Some(mk) = req.masque_key_id {
        u.masque_key_id = mk;
    }
    if let Some(ms) = req.mixed_settings {
        u.mixed_settings = ms;
    }
    if let Some(sc) = req.selected_custom_ids {
        u.selected_custom_ids = sc;
    }
    u.revision = u.revision.saturating_add(1);
    u.updated_at = Utc::now().to_rfc3339();
    let updated = u.clone();
    let _ = state.storage.save_identities(&list);
    state.identities_dirty.store(false, Ordering::Release);
    (StatusCode::OK, Json(json!({ "ok": true, "identity": updated }))).into_response()
}

async fn post_identity_compile(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Response {
    let (ms, key_id) = {
        let list = lock_unpoison(&state.identities);
        let Some(u) = list.iter().find(|x| x.id == id || x.slug == id) else {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({ "ok": false, "error": "Identity not found" })),
            )
                .into_response();
        };
        (u.mixed_settings.clone(), u.masque_key_id.clone())
    };

    let lantern = if ms.include_lantern {
        state
            .lantern_client
            .fetch(ms.lantern_country.as_deref(), ms.lantern_city.as_deref(), false)
            .await
            .unwrap_or_else(|_| state.lantern_client.cached_all_merged())
    } else {
        LanternPayload::default()
    };
    let key = key_for_identity(&state, key_id.as_deref());
    let all_custom = lock_unpoison(&state.custom_nodes).clone();

    let mut list = lock_unpoison(&state.identities);
    let Some(u) = list.iter_mut().find(|x| x.id == id || x.slug == id) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "ok": false, "error": "Identity not found" })),
        )
            .into_response();
    };
    let links = compile_identity_bundle(u, key.as_ref(), &lantern, &all_custom);
    u.revision = u.revision.saturating_add(1);
    let updated = u.clone();
    let _ = state.storage.save_identities(&list);
    state.identities_dirty.store(false, Ordering::Release);
    state.metrics.identities_compiled.fetch_add(1, Ordering::Relaxed);
    (
        StatusCode::OK,
        Json(json!({ "ok": true, "identity": updated, "server_links": links })),
    )
        .into_response()
}

async fn post_identity_rotate_token(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Response {
    let mut list = lock_unpoison(&state.identities);
    let Some(u) = list.iter_mut().find(|x| x.id == id || x.slug == id) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "ok": false, "error": "Identity not found" })),
        )
            .into_response();
    };
    u.token = make_random_hex_token(12);
    u.revision = u.revision.saturating_add(1);
    u.updated_at = Utc::now().to_rfc3339();
    let updated = u.clone();
    let _ = state.storage.save_identities(&list);
    state.identities_dirty.store(false, Ordering::Release);
    (StatusCode::OK, Json(json!({ "ok": true, "identity": updated }))).into_response()
}

async fn post_identity_toggle(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Response {
    let mut list = lock_unpoison(&state.identities);
    let Some(u) = list.iter_mut().find(|x| x.id == id || x.slug == id) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "ok": false, "error": "Identity not found" })),
        )
            .into_response();
    };
    u.enabled = !u.enabled;
    u.revision = u.revision.saturating_add(1);
    u.updated_at = Utc::now().to_rfc3339();
    let updated = u.clone();
    let _ = state.storage.save_identities(&list);
    state.identities_dirty.store(false, Ordering::Release);
    (StatusCode::OK, Json(json!({ "ok": true, "identity": updated }))).into_response()
}

async fn delete_identity(State(state): State<Arc<AppState>>, Path(id): Path<String>) -> Json<Value> {
    let mut list = lock_unpoison(&state.identities);
    list.retain(|x| x.id != id && x.slug != id);
    let _ = state.storage.save_identities(&list);
    state.identities_dirty.store(false, Ordering::Release);
    Json(json!({ "ok": true }))
}

fn check_identity_access(
    identity: &UserIdentity,
    req_headers: &HeaderMap,
    query_token: Option<&str>,
) -> Result<(), Response> {
    if is_dpapi_ciphertext(&identity.token) {
        return Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "ok": false, "error": "User identity token could not be decrypted by Windows DPAPI" })),
        )
            .into_response());
    }
    let bearer = req_headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer ").or_else(|| s.strip_prefix("bearer ")))
        .map(str::trim);
    let provided = query_token.or(bearer).unwrap_or("");
    if !ct_eq(provided.as_bytes(), identity.token.as_bytes()) {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({ "ok": false, "error": "Invalid or missing user subscription token" })),
        )
            .into_response());
    }
    if !identity.enabled {
        return Err((
            StatusCode::FORBIDDEN,
            Json(json!({ "ok": false, "error": "User identity is disabled" })),
        )
            .into_response());
    }
    if let Some(ref exp) = identity.expires_at {
        if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(exp) {
            if dt.with_timezone(&Utc) < Utc::now() {
                return Err((
                    StatusCode::FORBIDDEN,
                    Json(json!({ "ok": false, "error": "User subscription has expired" })),
                )
                    .into_response());
            }
        }
    }
    Ok(())
}

async fn serve_user_identity_sub(
    state: &Arc<AppState>,
    slug: &str,
    client_ip: Option<IpAddr>,
    req_headers: &HeaderMap,
    q: &SubQuery,
    as_attachment: bool,
) -> Response {
    let is_remote = client_ip.map(|ip| !ip.is_loopback()).unwrap_or(false);
    if is_remote {
        if let Some(ip) = client_ip {
            if let Some(retry_after) = state.rate_limiter.check_blocked(ip) {
                state.metrics.rate_limited.fetch_add(1, Ordering::Relaxed);
                return rate_limited_response(retry_after);
            }
        }
    }

    let snapshot = {
        let list = lock_unpoison(&state.identities);
        list.iter()
            .find(|u| u.slug.eq_ignore_ascii_case(slug) || u.id == slug)
            .cloned()
    };
    let Some(mut identity) = snapshot else {
        if is_remote {
            state.metrics.auth_failures.fetch_add(1, Ordering::Relaxed);
            if let Some(ip) = client_ip {
                state.rate_limiter.record_failure(ip);
            }
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({ "ok": false, "error": "Invalid or missing user subscription token" })),
            )
                .into_response();
        }
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "ok": false, "error": format!("User identity '{slug}' not found") })),
        )
            .into_response();
    };
    if let Err(resp) = check_identity_access(&identity, req_headers, q.token.as_deref()) {
        if resp.status() == StatusCode::UNAUTHORIZED {
            state.metrics.auth_failures.fetch_add(1, Ordering::Relaxed);
            if let Some(ip) = client_ip.filter(|ip| !ip.is_loopback()) {
                state.rate_limiter.record_failure(ip);
            }
        }
        return resp;
    }
    if let Some(ip) = client_ip.filter(|ip| !ip.is_loopback()) {
        state.rate_limiter.record_success(ip);
    }

    let snapshot_rev = identity.revision;
    let raw_fmt = if q.encode.as_deref() == Some("base64") && q.format.is_none() {
        Some("links_b64")
    } else {
        q.format.as_deref()
    };
    let fmt = resolve_auto_format(raw_fmt, req_headers);

    let mut recompiled = false;
    let force_refresh = q.refresh.as_deref() == Some("1");
    let lantern = if identity.mixed_settings.include_lantern {
        state
            .lantern_client
            .fetch(
                identity.mixed_settings.lantern_country.as_deref(),
                identity.mixed_settings.lantern_city.as_deref(),
                force_refresh,
            )
            .await
            .unwrap_or_else(|_| state.lantern_client.cached_all_merged())
    } else {
        LanternPayload::default()
    };
    let key = key_for_identity(state, identity.masque_key_id.as_deref());
    let all_custom = lock_unpoison(&state.custom_nodes).clone();
    let new_fp = identity_compile_fingerprint(&identity, key.as_ref(), &lantern, &all_custom);
    let slot_empty = match fmt {
        "clash" => identity.compiled_clash.trim().is_empty(),
        "singbox" => identity.compiled_singbox.trim().is_empty(),
        "singbox_std" => identity.compiled_singbox_std.trim().is_empty(),
        "xray_pc" => identity.compiled_xray.trim().is_empty(),
        "links_std" | "links_std_b64" => identity.compiled_links_std.trim().is_empty() && identity.compiled_links.trim().is_empty(),
        _ => identity.compiled_links.trim().is_empty(),
    };
    if force_refresh || slot_empty || identity.compiled_fingerprint != new_fp {
        compile_identity_bundle(&mut identity, key.as_ref(), &lantern, &all_custom);
        state.metrics.identities_compiled.fetch_add(1, Ordering::Relaxed);
        recompiled = true;
    }

    let eff_fmt = if matches!(fmt, "links_std" | "links_std_b64")
        && identity.compiled_links_std.trim().is_empty()
        && !identity.compiled_links.trim().is_empty()
    {
        if fmt == "links_std_b64" { "links_b64" } else { "links" }
    } else {
        fmt
    };

    let (body, ext, ct) = match eff_fmt {
        "clash" => (
            identity.compiled_clash.clone(),
            "yaml",
            "application/yaml; charset=utf-8",
        ),
        "singbox" => (
            identity.compiled_singbox.clone(),
            "json",
            "application/json; charset=utf-8",
        ),
        "singbox_std" => (
            identity.compiled_singbox_std.clone(),
            "json",
            "application/json; charset=utf-8",
        ),
        "xray_pc" => (
            identity.compiled_xray.clone(),
            "json",
            "application/json; charset=utf-8",
        ),
        "links_std" => (
            identity.compiled_links_std.clone(),
            "txt",
            "text/plain; charset=utf-8",
        ),
        "links_std_b64" => (
            general_purpose::STANDARD.encode(identity.compiled_links_std.as_bytes()),
            "txt",
            "text/plain; charset=utf-8",
        ),
        "links_b64" => (
            general_purpose::STANDARD.encode(identity.compiled_links.as_bytes()),
            "txt",
            "text/plain; charset=utf-8",
        ),
        _ => (
            identity.compiled_links.clone(),
            "txt",
            "text/plain; charset=utf-8",
        ),
    };

    let srv_count = identity.compiled_servers.len();
    let ua_short = req_headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.chars().take(64).collect::<String>());
    {
        let mut list = lock_unpoison(&state.identities);
        if let Some(u) = list.iter_mut().find(|x| x.id == identity.id) {
            if recompiled && u.revision == snapshot_rev {
                u.compiled_servers = identity.compiled_servers;
                u.compiled_clash = identity.compiled_clash;
                u.compiled_singbox = identity.compiled_singbox;
                u.compiled_singbox_std = identity.compiled_singbox_std;
                u.compiled_xray = identity.compiled_xray;
                u.compiled_links = identity.compiled_links;
                u.compiled_links_std = identity.compiled_links_std;
                u.compiled_fingerprint = identity.compiled_fingerprint;
                u.last_compiled_at = identity.last_compiled_at;
            }
            u.sub_hits = u.sub_hits.saturating_add(1);
            u.last_accessed_at = Some(Utc::now().to_rfc3339());
            if ua_short.is_some() {
                u.last_client_ua = ua_short;
            }
            state.identities_dirty.store(true, Ordering::Release);
        }
    }

    sub_response(
        state,
        req_headers,
        body,
        &format!("{}-{}.{ext}", identity.slug, eff_fmt),
        ct,
        &format!("Echelon - {}", identity.name),
        Some(srv_count),
        as_attachment,
    )
}

async fn get_user_sub(
    State(state): State<Arc<AppState>>,
    connect_info: Option<ConnectInfo<SocketAddr>>,
    Path(slug): Path<String>,
    req_headers: HeaderMap,
    Query(q): Query<SubQuery>,
) -> Response {
    let client_ip = client_ip_from_opt(connect_info.as_ref());
    serve_user_identity_sub(&state, &slug, client_ip, &req_headers, &q, false).await
}

async fn get_user_download(
    State(state): State<Arc<AppState>>,
    connect_info: Option<ConnectInfo<SocketAddr>>,
    Path(slug): Path<String>,
    req_headers: HeaderMap,
    Query(q): Query<SubQuery>,
) -> Response {
    let client_ip = client_ip_from_opt(connect_info.as_ref());
    serve_user_identity_sub(&state, &slug, client_ip, &req_headers, &q, true).await
}

#[derive(Deserialize, Default)]
struct SubVerifyReq {
    url: Option<String>,
    mode: Option<String>,
    format: Option<String>,
    identity_id: Option<String>,
    user_agent: Option<String>,
}

async fn post_sub_verify(
    State(state): State<Arc<AppState>>,
    Json(req): Json<SubVerifyReq>,
) -> Response {
    let mut headers = HeaderMap::new();
    if let Some(ref ua) = req.user_agent {
        if let Ok(v) = HeaderValue::from_str(ua) {
            headers.insert(header::USER_AGENT, v);
        }
    }

    let mut req_mode = req.mode.clone();
    let mut req_format = req.format.clone();
    let mut req_identity = req.identity_id.clone();

    if let Some(ref raw_url) = req.url.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        if let Ok(parsed) = reqwest::Url::parse(raw_url) {
            let path = parsed.path();
            if let Some(rest) = path.strip_prefix("/u/") {
                let slug = rest.split('/').next().unwrap_or("").trim();
                if !slug.is_empty() && req_identity.is_none() {
                    req_identity = Some(slug.to_string());
                }
            }
            for (k, v) in parsed.query_pairs() {
                match k.as_ref() {
                    "mode" if req_mode.is_none() => req_mode = Some(v.into_owned()),
                    "format" if req_format.is_none() => req_format = Some(v.into_owned()),
                    _ => {}
                }
            }
        }
    }

    let resolved_fmt = resolve_auto_format(req_format.as_deref(), &headers);

    if let Some(ref id_or_slug) = req_identity.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let mut identity = {
            let list = lock_unpoison(&state.identities);
            match list.iter().find(|u| u.id == *id_or_slug || u.slug == *id_or_slug) {
                Some(u) => u.clone(),
                None => {
                    return (
                        StatusCode::NOT_FOUND,
                        Json(json!({ "ok": false, "error": "Identity not found" })),
                    )
                        .into_response();
                }
            }
        };
        if identity.mixed_settings.include_lantern {
            if let Ok(lantern) = state
                .lantern_client
                .fetch(
                    identity.mixed_settings.lantern_country.as_deref(),
                    identity.mixed_settings.lantern_city.as_deref(),
                    false,
                )
                .await
            {
                if !lantern.entries.is_empty() {
                    let key = key_for_identity(&state, identity.masque_key_id.as_deref());
                    let all_custom = lock_unpoison(&state.custom_nodes).clone();
                    compile_identity_bundle(&mut identity, key.as_ref(), &lantern, &all_custom);
                }
            }
        }
        let body = match resolved_fmt {
            "clash" => identity.compiled_clash.clone(),
            "singbox" => identity.compiled_singbox.clone(),
            "singbox_std" => identity.compiled_singbox_std.clone(),
            "xray_pc" => identity.compiled_xray.clone(),
            "links_std" => identity.compiled_links_std.clone(),
            "links_std_b64" => general_purpose::STANDARD.encode(identity.compiled_links_std.as_bytes()),
            "links_b64" => general_purpose::STANDARD.encode(identity.compiled_links.as_bytes()),
            _ => identity.compiled_links.clone(),
        };
        let preview = body.lines().take(25).collect::<Vec<_>>().join("\n");
        let compatibility = build_client_compatibility_summary(&identity.compiled_servers, &identity.mixed_settings);
        return (
            StatusCode::OK,
            Json(json!({
                "ok": !body.trim().is_empty(),
                "status": 200,
                "resolved_format": resolved_fmt,
                "server_count": identity.compiled_servers.len(),
                "byte_len": body.len(),
                "preview": preview,
                "server_links": identity.compiled_servers,
                "compatibility": compatibility,
            })),
        )
            .into_response();
    }

    let mut ms = lock_unpoison(&state.last_mixed_settings).clone();
    let mode = req_mode.as_deref().unwrap_or("mixed");
    if mode == "lantern" {
        ms.include_masque = false;
        ms.include_lantern = true;
        ms.include_custom = false;
        ms.chain_mode = ChainMode::None;
    } else if mode == "masque" {
        ms.include_masque = true;
        ms.include_lantern = false;
        ms.include_custom = false;
        ms.chain_mode = ChainMode::None;
    }
    ms.output_format = resolved_fmt.into();

    let lantern = if ms.include_lantern {
        state
            .lantern_client
            .fetch(ms.lantern_country.as_deref(), ms.lantern_city.as_deref(), false)
            .await
            .unwrap_or_else(|_| state.lantern_client.cached_all_merged())
    } else {
        LanternPayload::default()
    };
    let key = state
        .active_key()
        .filter(|k| !is_dpapi_ciphertext(&k.private_key));
    let custom_nodes = state.combined_custom_nodes();
    let out = generate_mixed_config(key.as_ref(), &lantern, &custom_nodes, &ms);
    let server_links = collect_mixed_server_items(key.as_ref(), &lantern, &custom_nodes, &ms);
    let preview = out.text.lines().take(25).collect::<Vec<_>>().join("\n");
    let compatibility = build_client_compatibility_summary(&server_links, &ms);

    (
        StatusCode::OK,
        Json(json!({
            "ok": !out.text.trim().is_empty(),
            "status": 200,
            "resolved_format": resolved_fmt,
            "server_count": server_links.len(),
            "byte_len": out.text.len(),
            "preview": preview,
            "server_links": server_links,
            "compatibility": compatibility,
        })),
    )
        .into_response()
}

async fn get_metrics(State(state): State<Arc<AppState>>) -> Json<Value> {
    Json(json!({
        "ok": true,
        "metrics": state.metrics.snapshot(),
        "storage_health": state.storage.health_snapshot(),
        "audit_chain": state.storage.verify_audit_chain(),
        "rate_limiter": {
            "active_buckets": state.rate_limiter.active_buckets(),
            "total_blocks": state.rate_limiter.total_blocks(),
        }
    }))
}

async fn get_audit_verify(State(state): State<Arc<AppState>>) -> Json<Value> {
    Json(json!({
        "ok": true,
        "chain": state.storage.verify_audit_chain(),
    }))
}

async fn post_selftest(State(state): State<Arc<AppState>>) -> Json<Value> {
    state.metrics.selftests_run.fetch_add(1, Ordering::Relaxed);
    let suite_t0 = Instant::now();
    let mut items = Vec::new();

    // 1. NIST SHA-256 & RFC 4231 HMAC-SHA256
    {
        let t = Instant::now();
        let sha_ok = sha256_hex(b"abc")
            == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        let hmac_ok = hmac_sha256_hex(&[0x0b; 20], b"Hi There")
            == "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7";
        items.push(SelfTestItem {
            name: "NIST SHA-256 & RFC 4231 HMAC".into(),
            passed: sha_ok && hmac_ok,
            duration_ms: t.elapsed().as_millis() as u64,
            detail: if sha_ok && hmac_ok {
                "Vectors verified".into()
            } else {
                "Crypto vector mismatch".into()
            },
        });
    }

    // 2. Constant-time comparison
    {
        let t = Instant::now();
        let passed = ct_eq(b"tok-alpha", b"tok-alpha")
            && !ct_eq(b"tok-alpha", b"tok-bravo")
            && !ct_eq(b"tok", b"tok-alpha");
        items.push(SelfTestItem {
            name: "Constant-Time Auth Compare".into(),
            passed,
            duration_ms: t.elapsed().as_millis() as u64,
            detail: "HMAC-blinded equality".into(),
        });
    }

    // 3. Secret Redactor
    {
        let t = Instant::now();
        let sample = "GET /u/ali?token=secret123 Authorization: Bearer topsec vless://uuid99@1.2.3.4:443 {\"private_key\":\"privABC\"}";
        let red = redact_secrets(sample);
        let passed = !red.contains("secret123")
            && !red.contains("topsec")
            && !red.contains("uuid99")
            && !red.contains("privABC");
        items.push(SelfTestItem {
            name: "Log Secret Redaction".into(),
            passed,
            duration_ms: t.elapsed().as_millis() as u64,
            detail: "Tokens, Bearer, URIs & JSON redacted".into(),
        });
    }

    // 4. YAML Injection Immunity
    {
        let t = Instant::now();
        let q = crate::mixed::yaml_quote("evil\"\n  - name: injected\r\n");
        let passed = !q.contains('\n') && !q.contains('\r') && q.starts_with('"') && q.ends_with('"');
        items.push(SelfTestItem {
            name: "YAML Injection Immunity".into(),
            passed,
            duration_ms: t.elapsed().as_millis() as u64,
            detail: "Control chars & newlines stripped".into(),
        });
    }

    // 5. Multi-Format Validator Round-trip
    {
        let t = Instant::now();
        let b64_ok = validate_output("links_b64", &general_purpose::STANDARD.encode("vless://11111111-1111-1111-1111-111111111111@1.1.1.1:443#ok"), 1).valid;
        let b64_bad = !validate_output("links_b64", "!!!not-base64!!!", 1).valid;
        let passed = b64_ok && b64_bad;
        items.push(SelfTestItem {
            name: "Multi-Format Config Validator".into(),
            passed,
            duration_ms: t.elapsed().as_millis() as u64,
            detail: "links_b64 strict decode + URI checks".into(),
        });
    }

    // 6. Routing Cycle Detection
    {
        let t = Instant::now();
        let cyc_json = json!({
            "outbounds": [
                { "type": "selector", "tag": "A", "outbounds": ["B"] },
                { "type": "selector", "tag": "B", "outbounds": ["A"] }
            ],
            "route": { "final": "A" }
        })
        .to_string();
        let rep = validate_output("singbox", &cyc_json, 2);
        let passed = !rep.valid && rep.checks.iter().any(|c| c.name == "Acyclic Graph" && !c.passed);
        items.push(SelfTestItem {
            name: "Routing Cycle Detection".into(),
            passed,
            duration_ms: t.elapsed().as_millis() as u64,
            detail: "A->B->A cycle rejected".into(),
        });
    }

    // 7. Windows DPAPI Round-Trip
    {
        let t = Instant::now();
        let secret = "dpapi-selftest-secret-v6";
        let passed = match dpapi_encrypt_string(secret).and_then(|c| dpapi_decrypt_string(&c)) {
            Ok(p) => p == secret,
            Err(_) => !is_dpapi_available(),
        };
        items.push(SelfTestItem {
            name: "DPAPI Encryption Round-Trip".into(),
            passed,
            duration_ms: t.elapsed().as_millis() as u64,
            detail: if is_dpapi_available() { "Win32 CryptProtect/Unprotect OK".into() } else { "Non-Windows fallback".into() },
        });
    }

    // 8. Atomic Storage + .bak Recovery (temp dir)
    {
        let t = Instant::now();
        let tmp_dir = std::env::temp_dir().join(format!("mls_selftest_st_{}", uuid::Uuid::new_v4()));
        let st = AppStorage::with_dir(tmp_dir.clone());
        let mut s1 = AppSettings::default();
        s1.port = 9191;
        let _ = st.save_settings(&s1);
        let mut s2 = s1.clone();
        s2.port = 9292;
        let _ = st.save_settings(&s2); // creates .bak with 9191
        let _ = std::fs::write(tmp_dir.join("settings.json"), "{corrupt-json");
        let recovered = st.load_settings();
        let h = st.health_snapshot();
        let passed = recovered.port == 9191 && h.backup_recoveries >= 1 && !h.quarantined_files.is_empty();
        let _ = std::fs::remove_dir_all(tmp_dir);
        items.push(SelfTestItem {
            name: "Atomic Storage & .bak Recovery".into(),
            passed,
            duration_ms: t.elapsed().as_millis() as u64,
            detail: "Corrupt primary quarantined & .bak restored".into(),
        });
    }

    // 9. Audit Hash-Chain Tamper Detection (temp dir)
    {
        let t = Instant::now();
        let tmp_dir = std::env::temp_dir().join(format!("mls_selftest_au_{}", uuid::Uuid::new_v4()));
        let st = AppStorage::with_dir(tmp_dir.clone());
        st.append_audit("info", "selftest", "first", Some(1), None);
        st.append_audit("info", "selftest", "second", Some(2), None);
        let ok_before = st.verify_audit_chain().valid;
        let p = tmp_dir.join("audit_log.json");
        let raw = std::fs::read_to_string(&p).unwrap_or_default().replacen("second", "tamper", 1);
        let _ = std::fs::write(&p, raw);
        let bad_after = !st.verify_audit_chain().valid;
        let _ = std::fs::remove_dir_all(tmp_dir);
        let passed = ok_before && bad_after;
        items.push(SelfTestItem {
            name: "Audit Chain Tamper Detection".into(),
            passed,
            duration_ms: t.elapsed().as_millis() as u64,
            detail: "Valid chain verified; 1-byte tamper detected".into(),
        });
    }

    // 10. Route Simulator (Google / Antigravity)
    {
        let t = Instant::now();
        let mut ms = MixedSettings::default();
        ms.exit_pin.enabled = true;
        let res = simulate_route("antigravity.google", &ms, &LanternPayload::default(), true);
        let passed = res.rule_source == "pinned_exit_unmet" || res.rule_source == "pinned_exit";
        items.push(SelfTestItem {
            name: "Route Simulator (Antigravity)".into(),
            passed,
            duration_ms: t.elapsed().as_millis() as u64,
            detail: format!("Matched rule: {}", res.matched_rule),
        });
    }

    let passed = items.iter().filter(|i| i.passed).count();
    let failed = items.len().saturating_sub(passed);
    Json(json!(SelfTestReport {
        ok: failed == 0,
        passed,
        failed,
        duration_ms: suite_t0.elapsed().as_millis() as u64,
        items,
    }))
}

async fn get_vpn_status(State(state): State<Arc<AppState>>) -> Json<Value> {
    let mut st = state.vpn.status();
    if st.available_servers.is_empty() || st.state == "disconnected" {
        let key = state.active_key();
        let mut lantern = state.lantern_client.cached_all_merged();
        if lantern.entries.is_empty() && st.state == "disconnected" {
            if let Ok(Ok(fetched)) = tokio::time::timeout(
                std::time::Duration::from_secs(4),
                state.lantern_client.fetch(None, None, false),
            )
            .await
            {
                let _ = state.storage.save_lantern_cache(&fetched);
                lantern = state.lantern_client.cached_all_merged();
            }
        }
        let custom = state.combined_custom_nodes();
        let mixed = lock_unpoison(&state.last_mixed_settings).clone();
        if let Ok(built) = build_vpn_clash_config(
            key.as_ref(),
            &lantern,
            &custom,
            &mixed,
            &VpnConnectRequest::default(),
            &st.mode,
            &st.routing_mode,
            st.mixed_port,
            19090,
        ) {
            st.available_servers = built.servers;
            st.exit_pin_active = built.exit_pin_active;
            st.exit_pin_country = built.exit_pin_country;
            st.exit_pin_target = built.exit_pin_target;
            st.exit_pin_status = built.exit_pin_status;
            st.exit_pin_notice = built.exit_pin_notice;
            st.adblock_active = built.adblock_active;
            st.sni_spoof_active = built.sni_spoof_active;
        }
    }
    Json(json!({ "ok": true, "status": st }))
}

async fn post_vpn_connect(
    State(state): State<Arc<AppState>>,
    Json(req): Json<VpnConnectRequest>,
) -> (StatusCode, Json<Value>) {
    let custom_core_dir = lock_unpoison(&state.settings).core_bin_dir.clone();
    let key = state.active_key();
    let mut lantern = state.lantern_client.cached_all_merged();
    if lantern.entries.is_empty() {
        if let Ok(Ok(fetched)) = tokio::time::timeout(
            std::time::Duration::from_secs(4),
            state.lantern_client.fetch(None, None, false),
        )
        .await
        {
            let _ = state.storage.save_lantern_cache(&fetched);
            lantern = state.lantern_client.cached_all_merged();
        }
    }
    let custom = state.combined_custom_nodes();
    let mixed = lock_unpoison(&state.last_mixed_settings).clone();

    match state
        .vpn
        .connect(
            req,
            state.storage.data_dir(),
            custom_core_dir.as_deref(),
            key.as_ref(),
            &lantern,
            &custom,
            &mixed,
        )
        .await
    {
        Ok(st) => (StatusCode::OK, Json(json!({ "ok": true, "status": st }))),
        Err((err, code)) => (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "ok": false,
                "error": err,
                "error_code": code,
                "status": state.vpn.status(),
            })),
        ),
    }
}

async fn post_vpn_disconnect(State(state): State<Arc<AppState>>) -> Json<Value> {
    state.vpn.disconnect_sync();
    Json(json!({ "ok": true, "status": state.vpn.status() }))
}

async fn post_vpn_recover_network(State(state): State<Arc<AppState>>) -> Json<Value> {
    state.vpn.disconnect_sync();
    let report = recover_network_state(state.storage.data_dir());
    state.storage.append_audit(
        "info",
        "network_recover",
        format!(
            "Network recovery executed (guard={}, proxy_restored={}, stale_removed={})",
            report.proxy_guard_found, report.proxy_restored, report.stale_configs_removed
        ),
        None,
        None,
    );
    Json(json!({ "ok": true, "report": report, "status": state.vpn.status() }))
}

async fn get_security_posture(State(state): State<Arc<AppState>>) -> Json<Value> {
    let st = state.vpn.status();
    let audit = state.storage.verify_audit_chain();
    Json(json!({
        "ok": true,
        "version": env!("CARGO_PKG_VERSION"),
        "csrf_token_active": !state.current_csrf_token().is_empty(),
        "csrf_rotation_supported": true,
        "focus_token_active": !state.focus_token.is_empty(),
        "exact_port_cors": true,
        "host_port_validation": true,
        "strict_port_required_on_host": true,
        "ssrf_dns_pinning": true,
        "subscription_mime_magic_check": true,
        "job_object_isolation": cfg!(windows),
        "job_object_active": st.job_object_active,
        "pid_image_verification": cfg!(windows),
        "proxy_guard_active": true,
        "api_cache_no_store": true,
        "audit_chain_ok": audit.valid,
        "engine_alive": st.engine_alive,
        "engine_pid": st.engine_pid,
        "health_state": st.health_state,
    }))
}

async fn post_security_rotate_csrf(State(state): State<Arc<AppState>>) -> Json<Value> {
    let next = state.rotate_csrf_token();
    Json(json!({ "ok": true, "csrf_token": next }))
}

#[derive(Deserialize)]
struct VpnModeBody {
    mode: String,
}

async fn post_vpn_mode(
    State(state): State<Arc<AppState>>,
    Json(body): Json<VpnModeBody>,
) -> (StatusCode, Json<Value>) {
    match state.vpn.set_routing_mode(&body.mode).await {
        Ok(st) => (StatusCode::OK, Json(json!({ "ok": true, "status": st }))),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": e, "status": state.vpn.status() })),
        ),
    }
}

#[derive(Deserialize)]
struct VpnSelectBody {
    server_name: String,
}

async fn post_vpn_select(
    State(state): State<Arc<AppState>>,
    Json(body): Json<VpnSelectBody>,
) -> (StatusCode, Json<Value>) {
    match state.vpn.select_server(&body.server_name).await {
        Ok(st) => (StatusCode::OK, Json(json!({ "ok": true, "status": st }))),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": e, "status": state.vpn.status() })),
        ),
    }
}

async fn post_vpn_elevate(State(state): State<Arc<AppState>>) -> (StatusCode, Json<Value>) {
    state.vpn.disconnect_sync();
    state.storage.remove_runtime_port();
    state.storage.remove_runtime_token();
    match relaunch_as_admin() {
        Ok(()) => {
            tokio::spawn(async {
                tokio::time::sleep(std::time::Duration::from_millis(450)).await;
                std::process::exit(0);
            });
            (
                StatusCode::OK,
                Json(json!({ "ok": true, "message": "Relaunching with Administrator privileges..." })),
            )
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "ok": false, "error": e }))),
    }
}

async fn get_vpn_logs(State(state): State<Arc<AppState>>) -> Json<Value> {
    Json(json!({ "ok": true, "logs": state.vpn.logs() }))
}

#[derive(Deserialize, Default)]
struct VpnPingAllReq {
    direct_bypass: Option<bool>,
    harsh_mode: Option<bool>,
}

async fn post_vpn_ping_all(
    State(state): State<Arc<AppState>>,
    body: Option<Json<VpnPingAllReq>>,
) -> Json<Value> {
    if let Some(Json(req)) = body {
        if let Some(d) = req.direct_bypass {
            set_direct_probe_bypass(d);
        }
        if let Some(h) = req.harsh_mode {
            set_harsh_network_mode(h);
        }
    }
    let st = state.vpn.status();
    let candidates = if !st.available_servers.is_empty() {
        st.available_servers
    } else {
        let key = state.active_key();
        let lantern = state.lantern_client.cached_all_merged();
        let custom = state.combined_custom_nodes();
        let mixed = lock_unpoison(&state.last_mixed_settings).clone();
        build_vpn_clash_config(
            key.as_ref(),
            &lantern,
            &custom,
            &mixed,
            &VpnConnectRequest::default(),
            &st.mode,
            &st.routing_mode,
            st.mixed_port,
            19090,
        )
        .map(|b| b.servers)
        .unwrap_or_default()
    };
    let results = state.vpn.ping_all_servers(candidates).await;
    Json(json!({ "ok": true, "results": results }))
}

#[derive(Deserialize, Default)]
struct VpnSyncBody {
    #[serde(default)]
    refresh_lantern: bool,
}

async fn post_vpn_sync(
    State(state): State<Arc<AppState>>,
    body: Option<Json<VpnSyncBody>>,
) -> Json<Value> {
    let refresh = body.map(|b| b.refresh_lantern).unwrap_or(false);
    let mut lantern = state.lantern_client.cached_all_merged();
    if refresh || lantern.entries.is_empty() {
        if let Ok(Ok(fetched)) = tokio::time::timeout(
            std::time::Duration::from_secs(6),
            state.lantern_client.fetch(None, None, refresh),
        )
        .await
        {
            let _ = state.storage.save_lantern_cache(&fetched);
            lantern = state.lantern_client.cached_all_merged();
        }
    }
    let key = state.active_key();
    let custom = state.combined_custom_nodes();
    let mixed = lock_unpoison(&state.last_mixed_settings).clone();
    let mut st = state.vpn.status();
    if let Ok(built) = build_vpn_clash_config(
        key.as_ref(),
        &lantern,
        &custom,
        &mixed,
        &VpnConnectRequest::default(),
        &st.mode,
        &st.routing_mode,
        st.mixed_port,
        19090,
    ) {
        st.available_servers = built.servers;
        st.exit_pin_active = built.exit_pin_active;
        st.exit_pin_country = built.exit_pin_country;
        st.exit_pin_target = built.exit_pin_target;
        st.exit_pin_status = built.exit_pin_status;
        st.exit_pin_notice = built.exit_pin_notice;
        st.adblock_active = built.adblock_active;
        st.sni_spoof_active = built.sni_spoof_active;
    }
    let total = st.available_servers.len();
    let masque_cnt = st.available_servers.iter().filter(|s| s.group == "MASQUE").count();
    let lantern_cnt = st.available_servers.iter().filter(|s| s.group == "Lantern").count();
    let regional_cnt = st.available_servers.iter().filter(|s| s.group == "Regional").count();
    let subchain_cnt = st.available_servers.iter().filter(|s| s.group == "SubChain").count();
    let custom_cnt = st.available_servers.iter().filter(|s| s.group == "Custom").count();
    let psiphon_cnt = st.available_servers.iter().filter(|s| s.group == "Psiphon").count();
    Json(json!({
        "ok": true,
        "status": st,
        "counts": {
            "total": total,
            "masque": masque_cnt,
            "lantern": lantern_cnt,
            "regional": regional_cnt,
            "subchain": subchain_cnt,
            "custom": custom_cnt,
            "psiphon": psiphon_cnt,
        }
    }))
}

async fn get_vpn_connections(State(state): State<Arc<AppState>>) -> (StatusCode, Json<Value>) {
    match state.vpn.get_connections().await {
        Ok(data) => (StatusCode::OK, Json(json!({ "ok": true, "data": data }))),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": e })),
        ),
    }
}

async fn delete_vpn_connections(State(state): State<Arc<AppState>>) -> (StatusCode, Json<Value>) {
    match state.vpn.close_connections(None).await {
        Ok(()) => (StatusCode::OK, Json(json!({ "ok": true }))),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": e })),
        ),
    }
}

async fn delete_vpn_connection_by_id(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> (StatusCode, Json<Value>) {
    match state.vpn.close_connections(Some(&id)).await {
        Ok(()) => (StatusCode::OK, Json(json!({ "ok": true }))),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": e })),
        ),
    }
}

async fn post_vpn_flush_dns(State(state): State<Arc<AppState>>) -> (StatusCode, Json<Value>) {
    match state.vpn.flush_fakeip_dns().await {
        Ok(()) => (StatusCode::OK, Json(json!({ "ok": true }))),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": e })),
        ),
    }
}

async fn post_vpn_recheck(State(state): State<Arc<AppState>>) -> (StatusCode, Json<Value>) {
    match state.vpn.recheck_now().await {
        Ok(st) => (StatusCode::OK, Json(json!({ "ok": true, "status": st }))),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": e, "status": state.vpn.status() })),
        ),
    }
}

fn compute_country_counts(state: &Arc<AppState>) -> std::collections::HashMap<String, usize> {
    let mut counts: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    let mut seen: std::collections::HashSet<(String, u16)> = std::collections::HashSet::new();

    for rn in lock_unpoison(&state.regional_nodes).iter() {
        let cc = rn.country_code.trim().to_ascii_uppercase();
        if !cc.is_empty() && seen.insert((rn.host.to_ascii_lowercase(), rn.port)) {
            *counts.entry(cc).or_insert(0) += 1;
        }
    }
    let lantern = state.lantern_client.cached_all_merged();
    for e in &lantern.entries {
        let port = e.port.parse::<u16>().unwrap_or(0);
        let cc = e.country_code.trim().to_ascii_uppercase();
        if !cc.is_empty() && seen.insert((e.host.to_ascii_lowercase(), port)) {
            *counts.entry(cc).or_insert(0) += 1;
        }
    }
    for cn in lock_unpoison(&state.custom_nodes).iter().filter(|n| n.enabled) {
        if let Some((cc, _, _)) = crate::mixed::exit_pin::infer_country_from_text(&format!("{} {}", cn.name, cn.host)) {
            if !cc.is_empty() && seen.insert((cn.host.to_ascii_lowercase(), cn.port)) {
                *counts.entry(cc).or_insert(0) += 1;
            }
        }
    }
    counts
}

async fn get_regions_status(State(state): State<Arc<AppState>>) -> Json<Value> {
    let regional_nodes = lock_unpoison(&state.regional_nodes).clone();
    let country_counts = compute_country_counts(&state);
    let catalog = crate::mixed::exit_pin::region_catalog();
    Json(json!({
        "ok": true,
        "regional_count": regional_nodes.len(),
        "country_counts": country_counts,
        "regional_nodes": regional_nodes,
        "region_catalog": catalog,
    }))
}

#[derive(Deserialize)]
struct RegionDiscoverReq {
    #[serde(default = "default_discover_cc")]
    country_code: String,
    #[serde(default)]
    max_results: Option<usize>,
    #[serde(default)]
    direct_bypass: Option<bool>,
    #[serde(default)]
    harsh_mode: Option<bool>,
}

fn default_discover_cc() -> String {
    "AE".into()
}

async fn post_regions_discover(
    State(state): State<Arc<AppState>>,
    Json(req): Json<RegionDiscoverReq>,
) -> Json<Value> {
    if let Some(d) = req.direct_bypass {
        set_direct_probe_bypass(d);
    }
    if let Some(h) = req.harsh_mode {
        set_harsh_network_mode(h);
    }
    let max_res = req.max_results.unwrap_or(12).clamp(1, 30);
    let mut report =
        discover_regional_servers_with_feed_proxy(&req.country_code, max_res, None).await;
    if report.fetched_candidates == 0 && is_harsh_network_mode() {
        let st_vpn = state.vpn.status();
        if st_vpn.state != "connected" {
            if let Some(k) = state.active_key().filter(|k| !is_dpapi_ciphertext(&k.private_key)) {
                let mut tmp_mixed = lock_unpoison(&state.last_mixed_settings).clone();
                tmp_mixed.include_masque = true;
                tmp_mixed.masque.mode = "h2".into();
                tmp_mixed.masque.l4 = false;
                tmp_mixed.masque.sni = "chatgpt.com".into();
                tmp_mixed.masque.fingerprint = "firefox".into();
                let custom_core_dir = lock_unpoison(&state.settings).core_bin_dir.clone();
                let conn_req = VpnConnectRequest {
                    mode: "local_only".into(),
                    routing_mode: "rule".into(),
                    ..Default::default()
                };
                if let Ok(tmp_st) = state
                    .vpn
                    .connect(
                        conn_req,
                        state.storage.data_dir(),
                        custom_core_dir.as_deref(),
                        Some(&k),
                        &LanternPayload::default(),
                        &[],
                        &tmp_mixed,
                    )
                    .await
                {
                    let tmp_socks = if tmp_st.socks_port > 0 {
                        tmp_st.socks_port
                    } else {
                        tmp_st.mixed_port
                    };
                    let proxy_url = format!("socks5://127.0.0.1:{tmp_socks}");
                    let via_tmp = discover_regional_servers_with_feed_proxy(
                        &req.country_code,
                        max_res,
                        Some(&proxy_url),
                    )
                    .await;
                    state.vpn.disconnect_sync();
                    if via_tmp.fetched_candidates > 0 {
                        report = via_tmp;
                    }
                }
            }
        }
    }

    if !report.nodes.is_empty() {
        let mut stored = lock_unpoison(&state.regional_nodes);
        let mut by_id: std::collections::HashMap<String, RegionalNode> =
            stored.drain(..).map(|n| (n.id.clone(), n)).collect();
        for n in &report.nodes {
            by_id.insert(n.id.clone(), n.clone());
        }
        let mut merged: Vec<RegionalNode> = by_id.into_values().collect();
        merged.sort_by_key(|n| {
            (
                if n.geo_verified { 0u8 } else { 1u8 },
                n.ping_ms.unwrap_or(9999),
            )
        });
        merged.truncate(120);
        let _ = state.storage.save_regional_nodes(&merged);
        state.invalidate_compiled_cache();
        *stored = merged;
    }

    let sync_res = post_vpn_sync(State(state.clone()), None).await;
    let country_counts = compute_country_counts(&state);

    Json(json!({
        "ok": report.ok,
        "report": report,
        "country_counts": country_counts,
        "vpn_status": sync_res.0.get("status").cloned().unwrap_or(Value::Null),
    }))
}

async fn delete_regions_nodes(State(state): State<Arc<AppState>>) -> Json<Value> {
    {
        let mut stored = lock_unpoison(&state.regional_nodes);
        stored.clear();
        let _ = state.storage.save_regional_nodes(&stored);
        state.invalidate_compiled_cache();
    }
    let sync_res = post_vpn_sync(State(state.clone()), None).await;
    Json(json!({
        "ok": true,
        "country_counts": compute_country_counts(&state),
        "vpn_status": sync_res.0.get("status").cloned().unwrap_or(Value::Null),
    }))
}

async fn post_app_exit(State(state): State<Arc<AppState>>) -> Json<Value> {
    state.vpn.disconnect_sync();
    state.psiphon.stop_sync();
    state.flush_dirty_identities();
    state.storage.remove_runtime_port();
    state.storage.remove_runtime_token();

    let cb = lock_unpoison(&state.quit_cb).clone();
    if let Some(quit_fn) = cb {
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(120)).await;
            quit_fn();
        });
    }
    Json(json!({ "ok": true, "exiting": true }))
}

async fn get_ipv6_check() -> Json<Value> {
    Json(check_ipv6_availability().await)
}

async fn post_isp_forensics(State(state): State<Arc<AppState>>) -> Json<Value> {
    let report = crate::latency::run_isp_forensics_audit().await;
    *lock_unpoison(&state.last_forensics) = Some(report.clone());
    Json(json!({
        "ok": true,
        "report": report,
    }))
}

#[derive(Deserialize, Default)]
struct ForensicsReportQuery {
    lang: Option<String>,
    redact: Option<bool>,
}

async fn get_forensics_report(
    State(state): State<Arc<AppState>>,
    Query(q): Query<ForensicsReportQuery>,
) -> Response {
    let cached = lock_unpoison(&state.last_forensics).clone();
    let report = match cached {
        Some(r) => r,
        None => {
            let fresh = crate::latency::run_isp_forensics_audit().await;
            *lock_unpoison(&state.last_forensics) = Some(fresh.clone());
            fresh
        }
    };
    let lang = q.lang.as_deref().unwrap_or("en");
    let redact = q.redact.unwrap_or(true);
    let html = crate::latency::render_forensics_html_report(&report, lang, redact);
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"echelon-forensics-report.html\"",
            ),
        ],
        html,
    )
        .into_response()
}

async fn get_egress_info() -> Json<Value> {
    let egress = crate::win_native::detect_physical_egress();
    Json(json!({
        "ok": true,
        "direct_probe_bypass": is_direct_probe_bypass(),
        "harsh_network_mode": is_harsh_network_mode(),
        "egress": egress,
    }))
}

#[derive(Deserialize, Default)]
struct ProbeModeReq {
    direct_probe_bypass: Option<bool>,
    harsh_network_mode: Option<bool>,
    harsh_mode: Option<bool>,
}

async fn post_probe_mode(
    State(state): State<Arc<AppState>>,
    Json(req): Json<ProbeModeReq>,
) -> Json<Value> {
    let mut settings = lock_unpoison(&state.settings).clone();
    if let Some(d) = req.direct_probe_bypass {
        set_direct_probe_bypass(d);
        settings.direct_probe_bypass = d;
    }
    if let Some(h) = req.harsh_network_mode.or(req.harsh_mode) {
        set_harsh_network_mode(h);
        settings.harsh_network_mode = h;
    }
    let _ = state.storage.save_settings(&settings);
    *lock_unpoison(&state.settings) = settings;
    crate::win_native::invalidate_physical_egress_cache();
    state.invalidate_compiled_cache();
    Json(json!({
        "ok": true,
        "direct_probe_bypass": is_direct_probe_bypass(),
        "harsh_network_mode": is_harsh_network_mode(),
        "egress": crate::win_native::detect_physical_egress(),
    }))
}

#[derive(Deserialize)]
struct BypassPresetReq {
    #[serde(default = "default_bypass_sni_req")]
    sni: String,
    #[serde(default = "default_bypass_fp_req")]
    fingerprint: String,
    #[serde(default = "default_bypass_mode_req")]
    mode: String,
    #[serde(default)]
    with_v6: Option<bool>,
    #[serde(default)]
    endpoint: Option<String>,
}

fn default_bypass_sni_req() -> String {
    "chatgpt.com".into()
}
fn default_bypass_fp_req() -> String {
    "firefox".into()
}
fn default_bypass_mode_req() -> String {
    "h2".into()
}

async fn post_masque_apply_bypass_preset(
    State(state): State<Arc<AppState>>,
    Json(req): Json<BypassPresetReq>,
) -> Json<Value> {
    let eff_sni = if req.sni.trim().is_empty() {
        "chatgpt.com".to_string()
    } else {
        req.sni.trim().to_string()
    };
    let eff_fp = if req.fingerprint.trim().is_empty() {
        "firefox".to_string()
    } else {
        req.fingerprint.trim().to_string()
    };
    let eff_mode = if req.mode.trim().eq_ignore_ascii_case("h3") {
        "h3".to_string()
    } else {
        "h2".to_string()
    };

    let updated_masque = {
        let mut ms = lock_unpoison(&state.last_mixed_settings);
        ms.include_masque = true;
        ms.masque.sni = eff_sni.clone();
        ms.masque.fingerprint = eff_fp.clone();
        ms.masque.mode = eff_mode.clone();
        ms.masque.l4 = false;
        if let Some(v6) = req.with_v6 {
            ms.masque.with_v6 = v6;
        }
        if let Some(ep) = req.endpoint.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            ms.masque.endpoint = ep.to_string();
        }
        let _ = state.storage.save_mixed_settings(&ms);
        ms.masque.clone()
    };
    *lock_unpoison(&state.last_masque_settings) = updated_masque.clone();

    let resolved = resolve_nodes(&updated_masque);
    let total_r = resolved.len().max(1);
    let first_sni = crate::masque::data::sni_for_index(&updated_masque.sni, 0, total_r);
    let mut aether_links = vec![build_aether_share_link(&updated_masque, None, &first_sni)];
    for (i, n) in resolved.iter().enumerate() {
        let sni_i = crate::masque::data::sni_for_index(&updated_masque.sni, i, total_r);
        aether_links.push(build_aether_share_link(&updated_masque, Some(n), &sni_i));
    }

    let sync_res = post_vpn_sync(State(state.clone()), None).await;
    Json(json!({
        "ok": true,
        "masque": updated_masque,
        "aether_links": aether_links,
        "vpn_status": sync_res.0.get("status").cloned().unwrap_or(Value::Null),
    }))
}

#[derive(Deserialize)]
struct SubscriptionUpsertReq {
    #[serde(default)]
    id: Option<String>,
    name: String,
    url: String,
    #[serde(default)]
    mirror_urls: Vec<String>,
    #[serde(default)]
    entry_proxy: Option<String>,
    #[serde(default)]
    preferred_sni: Option<String>,
    #[serde(default)]
    fetch_via_proxy: Option<bool>,
    #[serde(default)]
    preset: Option<String>,
}

async fn get_subscriptions(State(state): State<Arc<AppState>>) -> Json<Value> {
    let subs = lock_unpoison(&state.subscriptions).clone();
    Json(json!({ "ok": true, "subscriptions": subs }))
}

async fn post_subscriptions(
    State(state): State<Arc<AppState>>,
    Json(req): Json<SubscriptionUpsertReq>,
) -> (StatusCode, Json<Value>) {
    let url = req.url.trim().to_string();
    if let Err(e) = crate::lantern::validate_external_url_syntax(&url) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": e })),
        );
    }
    let name = if req.name.trim().is_empty() {
        "Chained Subscription".to_string()
    } else {
        req.name.trim().to_string()
    };
    let entry_proxy = req
        .entry_proxy
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("AUTO:MASQUE-H2")
        .to_string();
    let preferred_sni = req
        .preferred_sni
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("chatgpt.com")
        .to_string();
    let mut mirrors: Vec<String> = Vec::new();
    for raw_m in req.mirror_urls {
        let m = raw_m.trim().to_string();
        if m.is_empty() {
            continue;
        }
        if let Err(e) = crate::lantern::validate_external_url_syntax(&m) {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "ok": false, "error": format!("Invalid mirror URL: {e}") })),
            );
        }
        mirrors.push(m);
    }

    let id = req
        .id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());

    let mut subs = lock_unpoison(&state.subscriptions);
    let sub = if let Some(existing) = subs.iter_mut().find(|s| s.id == id) {
        existing.name = name;
        existing.url = url;
        existing.mirror_urls = mirrors;
        existing.entry_proxy = entry_proxy;
        existing.preferred_sni = preferred_sni;
        existing.fetch_via_proxy = req.fetch_via_proxy.unwrap_or(true);
        existing.preset = req.preset.unwrap_or_else(|| "custom".into());
        existing.clone()
    } else {
        let item = ChainedSubscription {
            id,
            name,
            url,
            mirror_urls: mirrors,
            entry_proxy,
            preferred_sni,
            fetch_via_proxy: req.fetch_via_proxy.unwrap_or(true),
            preset: req.preset.unwrap_or_else(|| "custom".into()),
            last_updated: String::new(),
            last_url_used: String::new(),
            last_error: None,
            node_count: 0,
        };
        subs.insert(0, item.clone());
        item
    };
    let _ = state.storage.save_subscriptions(&subs);
    let list = subs.clone();
    drop(subs);

    (
        StatusCode::OK,
        Json(json!({ "ok": true, "subscription": sub, "subscriptions": list })),
    )
}

async fn delete_subscription(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Json<Value> {
    {
        let mut subs = lock_unpoison(&state.subscriptions);
        subs.retain(|s| s.id != id);
        let _ = state.storage.save_subscriptions(&subs);
    }
    {
        let mut nodes = lock_unpoison(&state.custom_nodes);
        nodes.retain(|n| n.sub_id.as_deref() != Some(id.as_str()));
        let _ = state.storage.save_custom_nodes(&nodes);
    state.invalidate_compiled_cache();
    }
    let sync_res = post_vpn_sync(State(state.clone()), None).await;
    let subs = lock_unpoison(&state.subscriptions).clone();
    Json(json!({
        "ok": true,
        "subscriptions": subs,
        "vpn_status": sync_res.0.get("status").cloned().unwrap_or(Value::Null),
    }))
}

async fn post_subscription_update(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> (StatusCode, Json<Value>) {
    let sub = {
        let subs = lock_unpoison(&state.subscriptions);
        subs.iter().find(|s| s.id == id).cloned()
    };
    let Some(mut sub) = sub else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "ok": false, "error": "Subscription not found" })),
        );
    };

    let mut urls = vec![sub.url.clone()];
    for m in &sub.mirror_urls {
        if !m.trim().is_empty() {
            urls.push(m.clone());
        }
    }

    let st_vpn = state.vpn.status();
    let active_socks = if st_vpn.socks_port > 0 {
        st_vpn.socks_port
    } else {
        st_vpn.mixed_port
    };
    let mut result: Result<(Vec<CustomNode>, String), String> = if sub.fetch_via_proxy
        && st_vpn.state == "connected"
        && active_socks > 0
    {
        let proxy_url = format!("socks5://127.0.0.1:{active_socks}");
        state
            .lantern_client
            .fetch_external_subscription_with_proxy(&urls, Some(&proxy_url))
            .await
    } else {
        let direct = state
            .lantern_client
            .fetch_external_subscription_with_proxy(&urls, None)
            .await;
        if direct.is_err() && sub.fetch_via_proxy && st_vpn.state != "connected" {
            // Automatic ephemeral local_only MASQUE-H2 tunnel to fetch filtered subscription URLs
            if let Some(k) = state.active_key().filter(|k| !is_dpapi_ciphertext(&k.private_key)) {
                let mut tmp_mixed = lock_unpoison(&state.last_mixed_settings).clone();
                tmp_mixed.include_masque = true;
                tmp_mixed.masque.mode = "h2".into();
                tmp_mixed.masque.l4 = false;
                tmp_mixed.masque.sni = if sub.preferred_sni.trim().is_empty() {
                    "chatgpt.com".into()
                } else {
                    sub.preferred_sni.clone()
                };
                tmp_mixed.masque.fingerprint = "firefox".into();
                let custom_core_dir = lock_unpoison(&state.settings).core_bin_dir.clone();
                let req = VpnConnectRequest {
                    mode: "local_only".into(),
                    routing_mode: "rule".into(),
                    ..Default::default()
                };
                if let Ok(tmp_st) = state
                    .vpn
                    .connect(
                        req,
                        state.storage.data_dir(),
                        custom_core_dir.as_deref(),
                        Some(&k),
                        &LanternPayload::default(),
                        &[],
                        &tmp_mixed,
                    )
                    .await
                {
                    let tmp_socks = if tmp_st.socks_port > 0 {
                        tmp_st.socks_port
                    } else {
                        tmp_st.mixed_port
                    };
                    let proxy_url = format!("socks5://127.0.0.1:{tmp_socks}");
                    let via_tmp = state
                        .lantern_client
                        .fetch_external_subscription_with_proxy(&urls, Some(&proxy_url))
                        .await;
                    state.vpn.disconnect_sync();
                    via_tmp
                } else {
                    direct
                }
            } else {
                direct
            }
        } else {
            direct
        }
    };

    match &mut result {
        Ok((imported, used_url)) => {
            let entry_opt = if sub.entry_proxy.trim().is_empty()
                || sub.entry_proxy.eq_ignore_ascii_case("direct")
            {
                None
            } else {
                Some(sub.entry_proxy.clone())
            };
            let count = imported.len();
            {
                let mut nodes = lock_unpoison(&state.custom_nodes);
                nodes.retain(|n| n.sub_id.as_deref() != Some(sub.id.as_str()));
                for mut n in imported.drain(..).rev() {
                    n.sub_id = Some(sub.id.clone());
                    n.entry_proxy = entry_opt.clone();
                    nodes.insert(0, n);
                }
                let _ = state.storage.save_custom_nodes(&nodes);
    state.invalidate_compiled_cache();
            }
            sub.last_updated = Utc::now().to_rfc3339();
            sub.last_url_used = used_url.clone();
            sub.last_error = None;
            sub.node_count = count;
            {
                let mut subs = lock_unpoison(&state.subscriptions);
                if let Some(s) = subs.iter_mut().find(|s| s.id == sub.id) {
                    *s = sub.clone();
                }
                let _ = state.storage.save_subscriptions(&subs);
            }
            let sync_res = post_vpn_sync(State(state.clone()), None).await;
            let subs = lock_unpoison(&state.subscriptions).clone();
            (
                StatusCode::OK,
                Json(json!({
                    "ok": true,
                    "added": count,
                    "used_url": used_url,
                    "subscription": sub,
                    "subscriptions": subs,
                    "vpn_status": sync_res.0.get("status").cloned().unwrap_or(Value::Null),
                })),
            )
        }
        Err(err) => {
            sub.last_error = Some(err.clone());
            {
                let mut subs = lock_unpoison(&state.subscriptions);
                if let Some(s) = subs.iter_mut().find(|s| s.id == sub.id) {
                    *s = sub.clone();
                }
                let _ = state.storage.save_subscriptions(&subs);
            }
            (
                StatusCode::BAD_REQUEST,
                Json(json!({ "ok": false, "error": err, "subscription": sub })),
            )
        }
    }
}
