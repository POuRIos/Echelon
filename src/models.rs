use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MasqueKey {
    pub id: String,
    pub label: String,
    pub private_key: String,
    pub endpoint_pub_key: String,
    pub ipv4: String,
    #[serde(default)]
    pub ipv6: String,
    #[serde(default)]
    pub license: Option<String>,
    #[serde(default)]
    pub access_token: Option<String>,
    pub created_at: String,
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PinnedEndpoint {
    pub server: String,
    pub port: String,
    #[serde(default = "default_pinned_prefix")]
    pub prefix: String,
    #[serde(default)]
    pub latency_ms: Option<u64>,
}

fn default_pinned_prefix() -> String {
    "Pinned Clean".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct MasqueSettings {
    pub os: String,          // windows | android | ios
    pub client: String,      // pc | phone | mahsa | streisand | rocket | hiddify | clash
    pub mode: String,        // h2 | h3
    pub hd_mode: String,     // auto | h3 | h2
    pub count: usize,        // 1..=10
    pub region: String,      // ir | cn
    pub endpoint: String,    // rnd4 | rnd6 | rnd | all | ... | single IP/host
    pub port: String,        // random | 8095 | 443 | ...
    pub sni: String,         // tgju.org | ...
    pub dns: String,         // "1.1.1.1, 8.8.8.8"
    pub node_name: String,   // WARP-MASQUE
    pub with_v6: bool,
    pub fragment: bool,
    pub geo_source: String,  // metacubexIr | ...
    pub l4: bool,
    pub mahsa_fmt: String,   // link | json
    pub noise: String,       // "" | quic | quicv1 | quicinit | random
    pub mtu: String,         // "1280"
    pub keep_alive: String,  // "5"
    pub pinned_endpoints: Vec<PinnedEndpoint>,
    pub random_seed: u64,
    #[serde(default = "default_masque_fp")]
    pub fingerprint: String, // firefox | chrome | safari | randomized | none
}

fn default_masque_fp() -> String {
    "firefox".into()
}

impl Default for MasqueSettings {
    fn default() -> Self {
        Self {
            os: "android".into(),
            client: "phone".into(),
            mode: "h2".into(),
            hd_mode: "auto".into(),
            count: 3,
            region: "ir".into(),
            endpoint: "all3".into(),
            port: "random".into(),
            sni: "consumer-masque.cloudflareclient.com".into(),
            dns: "1.1.1.1, 8.8.8.8".into(),
            node_name: "WARP-MASQUE".into(),
            with_v6: true,
            fragment: false,
            geo_source: "metacubexIr".into(),
            l4: false,
            mahsa_fmt: "link".into(),
            noise: String::new(),
            mtu: "1280".into(),
            keep_alive: "5".into(),
            pinned_endpoints: Vec::new(),
            random_seed: 0,
            fingerprint: default_masque_fp(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LanternEntry {
    pub tag: String,
    #[serde(default)]
    pub kind: String,
    pub protocol: String,
    pub host: String,
    pub port: String,
    #[serde(default)]
    pub country_code: String,
    #[serde(default)]
    pub country_name: String,
    #[serde(default)]
    pub flag: String,
    #[serde(default)]
    pub city: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub link: String,
    #[serde(default)]
    pub raw_outbound: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct LanternPayload {
    pub ok: bool,
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub fetched_at: String,
    #[serde(default)]
    pub country: String,
    #[serde(default)]
    pub entries: Vec<LanternEntry>,
    #[serde(default)]
    pub links: Vec<String>,
    #[serde(default)]
    pub outbounds_raw: Vec<Value>,
    #[serde(default)]
    pub singbox_raw: Option<Value>,
    #[serde(default)]
    pub account_level: Option<String>,
    #[serde(default)]
    pub stale: bool,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub sources_used: Vec<String>,
    #[serde(default)]
    pub source_counts: std::collections::HashMap<String, usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct LanternRadianceAccount {
    pub device_id: String,
    pub user_id: String,
    pub pro_token: String,
    pub created_at: String,
}

fn default_true() -> bool {
    true
}

fn default_entry_masque() -> String {
    "AUTO:MASQUE-H2".into()
}

fn default_bypass_sni() -> String {
    "chatgpt.com".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustomNode {
    pub id: String,
    pub name: String,
    pub protocol: String,
    pub link: String,
    pub host: String,
    pub port: u16,
    #[serde(default)]
    pub parsed_outbound: Option<Value>,
    pub added_at: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub sub_id: Option<String>,
    #[serde(default)]
    pub entry_proxy: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChainedSubscription {
    pub id: String,
    pub name: String,
    pub url: String,
    #[serde(default)]
    pub mirror_urls: Vec<String>,
    #[serde(default = "default_entry_masque")]
    pub entry_proxy: String, // "AUTO:MASQUE-H2" | "direct" | exact server name
    #[serde(default = "default_bypass_sni")]
    pub preferred_sni: String,
    #[serde(default = "default_true")]
    pub fetch_via_proxy: bool,
    #[serde(default)]
    pub preset: String, // "freesocks" | "custom"
    #[serde(default)]
    pub last_updated: String,
    #[serde(default)]
    pub last_url_used: String,
    #[serde(default)]
    pub last_error: Option<String>,
    #[serde(default)]
    pub node_count: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChainMode {
    None,
    MasqueToLantern,
    LanternToMasque,
    Both,
}

impl Default for ChainMode {
    fn default() -> Self {
        Self::MasqueToLantern
    }
}

impl ChainMode {
    pub fn from_str_loose(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "none" | "off" => Self::None,
            "masque_to_lantern" | "masque-to-lantern" | "m2l" => Self::MasqueToLantern,
            "lantern_to_masque" | "lantern-to-masque" | "l2m" => Self::LanternToMasque,
            "both" | "all" => Self::Both,
            _ => Self::MasqueToLantern,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ExitPinSettings {
    pub enabled: bool,
    pub lantern_tag: Option<String>,
    pub lantern_host: Option<String>,
    pub country: Option<String>,
    pub via_masque: bool,
    pub strict: bool,
    pub services: Vec<String>,
    pub custom_domains: Vec<String>,
}

impl Default for ExitPinSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            lantern_tag: None,
            lantern_host: None,
            country: None,
            via_masque: true,
            strict: false,
            services: vec!["google".into(), "antigravity".into(), "gemini".into()],
            custom_domains: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustomRule {
    pub id: String,
    pub match_type: String, // domain_suffix | domain_keyword | domain | ip_cidr
    pub value: String,
    pub action: String, // proxy | direct | block | pinned_exit
    #[serde(default = "default_true")]
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SniSpoofSettings {
    pub enabled: bool,
    pub spoof_sni: String,
    pub replace_sni: bool,
    pub tls_fragment: bool,
    pub record_fragment: bool,
    pub padding_noise: bool,
    pub utls_fingerprint: String,
    pub fragment_length: String,
    pub fragment_interval: String,
    pub allow_insecure: bool,
    pub apply_to_masque: bool,
    pub apply_to_proxies: bool,
    #[serde(default)]
    pub ech_enabled: bool,
    #[serde(default)]
    pub ech_config: String,
    #[serde(default)]
    pub xray_finalmask: bool,
}

impl Default for SniSpoofSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            spoof_sni: "www.cloudflare.com".into(),
            replace_sni: false,
            tls_fragment: true,
            record_fragment: false,
            padding_noise: true,
            utls_fingerprint: "chrome".into(),
            fragment_length: "20-80".into(),
            fragment_interval: "10-20".into(),
            allow_insecure: false,
            apply_to_masque: true,
            apply_to_proxies: true,
            ech_enabled: false,
            ech_config: String::new(),
            xray_finalmask: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct TunnelOptions {
    pub tun_enabled: bool,
    pub tun_stack: String, // mixed | system | gvisor
    pub clash_mixed_port: u16,
    pub singbox_mixed_port: u16,
    pub allow_lan: bool,
    pub dns_strategy: String, // prefer_ipv4 | ipv4_only | prefer_ipv6 | as_is
    pub clash_dashboard: String, // metacubexd | zashboard | yacd
    pub url_test_interval: u64,
    pub strict_exit_dns: bool,
}

impl Default for TunnelOptions {
    fn default() -> Self {
        Self {
            tun_enabled: false,
            tun_stack: "mixed".into(),
            clash_mixed_port: 7890,
            singbox_mixed_port: 2080,
            allow_lan: true,
            dns_strategy: "prefer_ipv4".into(),
            clash_dashboard: "metacubexd".into(),
            url_test_interval: 300,
            strict_exit_dns: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct PsiphonSettings {
    pub enabled: bool,
    pub use_as_exit: bool,
    pub mode: String, // local_socks | remote_socks
    pub socks_host: String,
    pub socks_port: u16,
    pub http_port: u16,
    pub region: String, // AUTO | DE | US | NL | GB | CA | FR | JP | SG | ...
    pub binary_path: Option<String>,
}

impl Default for PsiphonSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            use_as_exit: false,
            mode: "local_socks".into(),
            socks_host: "127.0.0.1".into(),
            socks_port: 1080,
            http_port: 8080,
            region: "DE".into(),
            binary_path: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AdBlockSettings {
    pub mode: String,              // stealth | balanced | strict
    pub anti_adblock_bypass: bool, // allow anti-adblock/consent bait scripts cleanly
    pub silent_drop: bool,         // REJECT-DROP / blackhole none (no RST)
    pub dns_stealth_noerror: bool, // NOERROR stealth DNS handling on sing-box
    pub providers: Vec<String>,    // category_ads | adguard | oisd | hagezi_pro | iran_persian_ads | telemetry_spy | malware_phishing | cryptominers | loyalsoldier_reject
    pub custom_lists: Vec<String>,
    pub custom_whitelist: Vec<String>,
    pub custom_blacklist: Vec<String>,
}

impl Default for AdBlockSettings {
    fn default() -> Self {
        Self {
            mode: "stealth".into(),
            anti_adblock_bypass: true,
            silent_drop: true,
            dns_stealth_noerror: true,
            providers: vec![
                "category_ads".into(),
                "adguard".into(),
                "oisd".into(),
                "hagezi_pro".into(),
                "iran_persian_ads".into(),
            ],
            custom_lists: Vec::new(),
            custom_whitelist: Vec::new(),
            custom_blacklist: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CountryInfo {
    pub code: String,
    pub name_en: String,
    pub name_fa: String,
    pub flag: String,
    pub google_clean: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegionGroupInfo {
    pub id: String,
    pub token: String,
    pub name_en: String,
    pub name_fa: String,
    pub countries: Vec<CountryInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct MixedSettings {
    pub masque: MasqueSettings,
    pub include_masque: bool,
    pub include_lantern: bool,
    pub include_custom: bool,
    pub chain_mode: ChainMode,
    pub output_format: String, // clash | singbox | xray_pc | xray_mobile | links | links_b64
    pub selected_lantern_tags: Option<Vec<String>>,
    pub lantern_country: Option<String>,
    pub lantern_city: Option<String>,
    pub ad_block: bool,
    #[serde(default)]
    pub adblock: AdBlockSettings,
    pub routing_mode: String, // bypass_local | global
    pub block_quic: bool,
    pub exit_pin: ExitPinSettings,
    #[serde(default)]
    pub psiphon: PsiphonSettings,
    pub custom_rules: Vec<CustomRule>,
    pub tunnel: TunnelOptions,
    pub sni_spoof: SniSpoofSettings,
}

impl Default for MixedSettings {
    fn default() -> Self {
        Self {
            masque: MasqueSettings::default(),
            include_masque: true,
            include_lantern: true,
            include_custom: true,
            chain_mode: ChainMode::MasqueToLantern,
            output_format: "clash".into(),
            selected_lantern_tags: None,
            lantern_country: None,
            lantern_city: None,
            ad_block: true,
            adblock: AdBlockSettings::default(),
            routing_mode: "bypass_local".into(),
            block_quic: false,
            exit_pin: ExitPinSettings::default(),
            psiphon: PsiphonSettings::default(),
            custom_rules: Vec::new(),
            tunnel: TunnelOptions::default(),
            sni_spoof: SniSpoofSettings::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceProfile {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub created_at: String,
    pub updated_at: String,
    pub mixed: MixedSettings,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct BuilderSpec {
    pub protocol: String, // hysteria2 | hysteria | tuic | anytls | amneziawg
    pub name: String,
    pub host: String,
    pub port: u16,
    pub port_hopping: String,
    pub hop_interval: u64,
    pub password: String,
    pub uuid: String,
    pub obfs: String,
    pub obfs_password: String,
    pub sni: String,
    pub alpn: String,
    pub up_mbps: u64,
    pub down_mbps: u64,
    pub insecure: bool,
    pub fast_open: bool,
    pub congestion_control: String,
    pub udp_relay_mode: String,
    pub zero_rtt: bool,
    #[serde(default = "default_builder_fp")]
    pub fingerprint: String,
    #[serde(default)]
    pub private_key: String,
    #[serde(default)]
    pub public_key: String,
    #[serde(default = "default_awg_addr")]
    pub local_address: String,
    #[serde(default = "default_awg_mtu")]
    pub mtu: u16,
    #[serde(default)]
    pub awg_jc: u16,
    #[serde(default)]
    pub awg_jmin: u16,
    #[serde(default)]
    pub awg_jmax: u16,
    #[serde(default)]
    pub awg_s1: u16,
    #[serde(default)]
    pub awg_s2: u16,
    #[serde(default)]
    pub awg_h1: u32,
    #[serde(default)]
    pub awg_h2: u32,
    #[serde(default)]
    pub awg_h3: u32,
    #[serde(default)]
    pub awg_h4: u32,
}

fn default_builder_fp() -> String {
    "chrome".into()
}

fn default_awg_addr() -> String {
    "10.8.1.2/32".into()
}

fn default_awg_mtu() -> u16 {
    1280
}

impl Default for BuilderSpec {
    fn default() -> Self {
        Self {
            protocol: "hysteria2".into(),
            name: String::new(),
            host: String::new(),
            port: 443,
            port_hopping: String::new(),
            hop_interval: 30,
            password: String::new(),
            uuid: String::new(),
            obfs: String::new(),
            obfs_password: String::new(),
            sni: String::new(),
            alpn: String::new(),
            up_mbps: 50,
            down_mbps: 100,
            insecure: false,
            fast_open: false,
            congestion_control: "bbr".into(),
            udp_relay_mode: "native".into(),
            zero_rtt: false,
            fingerprint: default_builder_fp(),
            private_key: String::new(),
            public_key: String::new(),
            local_address: default_awg_addr(),
            mtu: default_awg_mtu(),
            awg_jc: 5,
            awg_jmin: 40,
            awg_jmax: 70,
            awg_s1: 30,
            awg_s2: 40,
            awg_h1: 104729,
            awg_h2: 209441,
            awg_h3: 314159,
            awg_h4: 418879,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IspForensicsProbe {
    pub category: String, // domestic | international | protocol_dpi
    pub label: String,
    pub target: String,
    pub protocol: String, // tcp | quic | dot | dns | ipv6
    pub ok: bool,
    pub rtt_ms: Option<u64>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FaultAttributionCard {
    pub key: String, // local_link | domestic_congestion | isp_filtering_dpi
    pub title_en: String,
    pub title_fa: String,
    pub severity: String, // ok | warn | critical
    pub confidence_pct: u8,
    pub summary_en: String,
    pub summary_fa: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IspForensicsReport {
    pub generated_at: String,
    pub direct_bypass: bool,
    pub egress_ip: Option<String>,
    pub egress_adapter: Option<String>,
    pub domestic_avg_ms: Option<u64>,
    pub international_avg_ms: Option<u64>,
    pub throttling_ratio: Option<f64>,
    pub dns_poisoned: bool,
    pub quic_blocked: bool,
    pub dot_blocked: bool,
    pub ipv6_available: bool,
    pub probes: Vec<IspForensicsProbe>,
    pub attributions: Vec<FaultAttributionCard>,
    pub recommended_preset: String,
    pub recommended_summary_en: String,
    pub recommended_summary_fa: String,
    pub sha256_digest: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct WizardGoalRequest {
    pub goals: Vec<String>,      // gaming | ai_dev | streaming | privacy | share_phone
    pub country: String,         // "" = auto fastest, or ISO code like AE, DE, NL, US
    pub adblock: bool,
    pub direct_domestic: bool,
    pub whole_system: bool,
    pub stealth_shield: bool,
    pub target_device: String,   // pc | android | ios | all
}

impl Default for WizardGoalRequest {
    fn default() -> Self {
        Self {
            goals: vec!["ai_dev".into()],
            country: String::new(),
            adblock: true,
            direct_domestic: true,
            whole_system: false,
            stealth_shield: true,
            target_device: "pc".into(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WizardSynthesisResponse {
    pub ok: bool,
    pub synthesis_ms: u64,
    pub recommended_tunnel_mode: String,
    pub recommended_routing_mode: String,
    pub applied_features: Vec<String>,
    pub summary_en: String,
    pub summary_fa: String,
    pub sub_url_path: String,
    pub validation_score: u8,
    pub server_links_count: usize,
    pub settings: MixedSettings,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteSimulationResult {
    pub target: String,
    pub matched_rule: String,
    pub rule_source: String,
    pub action: String,
    pub outbound_label: String,
    pub hop_path: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WindowGeometry {
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
    pub maximized: bool,
}

fn default_appearance() -> String {
    "liquid_glass".into()
}

fn default_lantern_source() -> String {
    "all".into()
}

fn default_ui_scale() -> String {
    "auto".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AppSettings {
    pub theme: String, // system | dark | light | amoled
    #[serde(default = "default_appearance")]
    pub appearance: String, // liquid_glass | static
    pub lang: String,  // fa | en
    pub port: u16,
    pub lan_share: bool,
    pub close_to_tray: bool,
    pub autostart: bool,
    pub start_minimized: bool,
    pub auto_refresh_mins: u64,
    pub window_geometry: Option<WindowGeometry>,
    pub active_key_id: Option<String>,
    pub masque_api_idx: usize,
    #[serde(default)]
    pub sub_token: Option<String>,
    #[serde(default)]
    pub core_bin_dir: Option<String>,
    #[serde(default = "default_lantern_source")]
    pub lantern_source: String, // all | radiance | worker
    #[serde(default)]
    pub custom_lantern_url: Option<String>,
    #[serde(default = "default_ui_scale")]
    pub ui_scale: String, // auto | 90 | 100 | 110 | 125
    #[serde(default = "default_true")]
    pub direct_probe_bypass: bool,
    #[serde(default = "default_true")]
    pub harsh_network_mode: bool,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            theme: "system".into(),
            appearance: default_appearance(),
            lang: "fa".into(),
            port: 8787,
            lan_share: false,
            close_to_tray: false,
            autostart: false,
            start_minimized: false,
            auto_refresh_mins: 15,
            window_geometry: None,
            active_key_id: None,
            masque_api_idx: 0,
            sub_token: None,
            core_bin_dir: None,
            lantern_source: default_lantern_source(),
            custom_lantern_url: None,
            ui_scale: default_ui_scale(),
            direct_probe_bypass: true,
            harsh_network_mode: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegionalNode {
    pub id: String,
    pub name: String,
    pub protocol: String,
    pub host: String,
    pub port: u16,
    pub country_code: String,
    pub flag: String,
    #[serde(default)]
    pub city: String,
    #[serde(default)]
    pub isp: String,
    pub link: String,
    pub source: String,
    #[serde(default)]
    pub ping_ms: Option<u64>,
    #[serde(default)]
    pub geo_verified: bool,
    #[serde(default)]
    pub checked_at: String,
    #[serde(default)]
    pub parsed_outbound: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegionalDiscoveryReport {
    pub ok: bool,
    pub requested: String,
    pub target_countries: Vec<String>,
    pub fetched_candidates: usize,
    pub probed_candidates: usize,
    pub alive_count: usize,
    pub verified_exact: usize,
    pub sources_used: Vec<String>,
    pub nodes: Vec<RegionalNode>,
    pub note: String,
    pub elapsed_ms: u64,
}

fn default_tcp() -> String {
    "tcp".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LatencyTarget {
    pub id: String,
    pub name: String,
    pub host: String,
    pub port: u16,
    pub source: String,
    pub protocol: String,
    #[serde(default = "default_tcp")]
    pub transport: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LatencyResult {
    pub id: String,
    pub name: String,
    pub host: String,
    pub port: u16,
    pub source: String,
    pub protocol: String,
    #[serde(default = "default_tcp")]
    pub transport: String,
    pub latency_ms: Option<u64>,
    pub ok: bool,
    pub error: Option<String>,
    #[serde(default)]
    pub min_ms: Option<u64>,
    #[serde(default)]
    pub jitter_ms: Option<u64>,
    #[serde(default)]
    pub attempts: u8,
    #[serde(default)]
    pub p95_ms: Option<u64>,
    #[serde(default)]
    pub loss_pct: u8,
    #[serde(default)]
    pub http_status: Option<u16>,
    #[serde(default)]
    pub real_delay_ms: Option<u64>,
    #[serde(default)]
    pub probe_method: String,
    #[serde(default)]
    pub grade: String,
    #[serde(default)]
    pub exit_ip: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectivityProbeResult {
    pub name: String,
    pub url: String,
    pub ok: bool,
    pub status_code: Option<u16>,
    pub latency_ms: Option<u64>,
    pub via: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PsiphonPortProbe {
    pub host: String,
    pub port: u16,
    pub ok: bool,
    pub http_204_ms: Option<u64>,
    pub http_status: Option<u16>,
    pub exit_ip: Option<String>,
    pub exit_loc: Option<String>,
    pub detail: String,
    #[serde(default)]
    pub protocol: String,
    #[serde(default)]
    pub process_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PsiphonDetectReport {
    pub ok: bool,
    pub active_socks: Option<PsiphonPortProbe>,
    #[serde(default)]
    pub active_http: Option<PsiphonPortProbe>,
    pub scanned_ports: Vec<PsiphonPortProbe>,
    pub binaries: Vec<CoreBinaryInfo>,
    pub regions: Vec<String>,
    pub recommendation: String,
    #[serde(default)]
    pub managed_running: bool,
    #[serde(default)]
    pub managed_pid: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct IpCheckerSample {
    pub provider: String,
    pub ok: bool,
    pub ip: Option<String>,
    pub country: Option<String>,
    pub city: Option<String>,
    pub isp: Option<String>,
    pub asn: Option<String>,
    pub colo: Option<String>,
    pub is_proxy: Option<bool>,
    pub is_hosting: Option<bool>,
    pub latency_ms: Option<u64>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct HopIpCheck {
    pub label: String,
    pub via: String,
    pub reachable: bool,
    pub ip: Option<String>,
    pub loc: Option<String>,
    pub colo: Option<String>,
    pub warp: Option<String>,
    pub generate_204_ok: bool,
    pub generate_204_ms: Option<u64>,
    pub generate_204_status: Option<u16>,
    pub google_clean: bool,
    pub leaks_direct_ip: bool,
    pub same_as_hop1: bool,
    pub detail: String,
    #[serde(default)]
    pub checkers: Vec<IpCheckerSample>,
    #[serde(default)]
    pub consensus_ok: bool,
    #[serde(default)]
    pub isp: Option<String>,
    #[serde(default)]
    pub asn: Option<String>,
    #[serde(default)]
    pub city: Option<String>,
    #[serde(default)]
    pub is_hosting: Option<bool>,
    #[serde(default)]
    pub is_proxy_flagged: Option<bool>,
    #[serde(default)]
    pub multi_site_passed: usize,
    #[serde(default)]
    pub multi_site_total: usize,
    #[serde(default)]
    pub hygiene_score: u8,
    #[serde(default)]
    pub hygiene_grade: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpLeakAuditReport {
    pub ok: bool,
    pub verdict: String,
    pub clean_score: u8,
    pub direct: HopIpCheck,
    pub hop1: Option<HopIpCheck>,
    pub hop2: Option<HopIpCheck>,
    pub config_leak_checks: Vec<ValidationCheck>,
    pub summary: String,
    #[serde(default)]
    pub direct_all_ips: Vec<String>,
    #[serde(default)]
    pub dns_poison_detected: bool,
    #[serde(default)]
    pub dns_poison_details: Vec<String>,
    #[serde(default)]
    pub protocol_checks: Vec<DeepCheckProbe>,
    #[serde(default)]
    pub site_checks: Vec<ConnectivityProbeResult>,
    #[serde(default)]
    pub hop1_clean: Option<bool>,
    #[serde(default)]
    pub hop2_clean: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkTrace {
    pub ok: bool,
    pub ip: Option<String>,
    pub loc: Option<String>,
    pub colo: Option<String>,
    pub warp: Option<String>,
    pub http: Option<String>,
    pub tls: Option<String>,
    pub latency_ms: Option<u64>,
    pub error: Option<String>,
}

fn default_check_status() -> String {
    "pass".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ValidationCheck {
    pub name: String,
    pub passed: bool,
    pub detail: String,
    #[serde(default = "default_check_status")]
    pub status: String, // pass | warn | fail
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ValidationReport {
    pub valid: bool,
    pub format: String,
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
    pub node_count: usize,
    pub byte_len: usize,
    #[serde(default)]
    pub score: u8,
    #[serde(default)]
    pub checks: Vec<ValidationCheck>,
    #[serde(default)]
    pub content_hash: String,
    #[serde(default)]
    pub sha256: String,
    #[serde(default)]
    pub security_warnings: Vec<String>,
    #[serde(default)]
    pub unreachable_nodes: Vec<String>,
    #[serde(default)]
    pub shadowed_rules: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeepCheckProbe {
    pub name: String,
    pub target: String,
    pub transport: String,
    pub ok: bool,
    pub latency_ms: Option<u64>,
    pub detail: String,
    #[serde(default)]
    pub tls_verified: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeepCheckReport {
    pub ok: bool,
    pub trace: NetworkTrace,
    pub probes: Vec<DeepCheckProbe>,
    pub udp_quic_open: bool,
    pub google_direct_ok: bool,
    pub antigravity_direct_ok: bool,
    pub recommendation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoreBinaryInfo {
    pub kind: String,
    pub path: String,
    pub version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoreVerifyResult {
    pub ok: bool,
    pub available: bool,
    pub kind: String,
    pub binary_path: Option<String>,
    pub version: Option<String>,
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeneratedOutput {
    pub text: String,
    pub ext: String,
    pub summary: String,
    pub validation: ValidationReport,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEvent {
    pub id: String,
    pub timestamp: String,
    pub level: String,      // info | warn | error
    pub event_type: String, // masque_register | lantern_fetch | mixed_generate | latency_test | settings
    pub summary: String,
    pub duration_ms: Option<u64>,
    pub details: Option<String>,
    #[serde(default)]
    pub prev_hash: String,
    #[serde(default)]
    pub entry_hash: String,
    #[serde(default)]
    pub key_id: String,
    #[serde(default)]
    pub hmac: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppBackup {
    pub version: String,
    pub exported_at: String,
    pub settings: AppSettings,
    pub vault: Vec<MasqueKey>,
    pub custom_nodes: Vec<CustomNode>,
    #[serde(default)]
    pub mixed_settings: Option<MixedSettings>,
    #[serde(default)]
    pub profiles: Vec<WorkspaceProfile>,
    #[serde(default)]
    pub identities: Vec<UserIdentity>,
    #[serde(default)]
    pub subscriptions: Vec<ChainedSubscription>,
    #[serde(default)]
    pub schema_version: u32,
    #[serde(default)]
    pub sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigSnapshot {
    pub id: String,
    pub created_at: String,
    pub format: String,
    pub summary: String,
    pub content_hash: String,
    pub score: u8,
    pub node_count: usize,
    pub settings: MixedSettings,
    pub preview: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AutoOptimizeResult {
    pub ok: bool,
    pub deep_check: DeepCheckReport,
    pub recommended_settings: MixedSettings,
    pub actions_taken: Vec<String>,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompiledServerItem {
    pub id: String,
    pub name: String,
    pub protocol: String,
    pub source: String, // masque | lantern | custom | builder
    pub host: String,
    pub port: String,
    pub link: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserIdentity {
    pub id: String,
    pub name: String,
    pub slug: String,
    pub token: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub note: String,
    pub created_at: String,
    pub updated_at: String,
    #[serde(default)]
    pub expires_at: Option<String>,
    #[serde(default)]
    pub masque_key_id: Option<String>,
    #[serde(default)]
    pub mixed_settings: MixedSettings,
    #[serde(default)]
    pub selected_custom_ids: Vec<String>,
    #[serde(default)]
    pub compiled_servers: Vec<CompiledServerItem>,
    #[serde(default)]
    pub compiled_clash: String,
    #[serde(default)]
    pub compiled_singbox: String,
    #[serde(default)]
    pub compiled_singbox_std: String,
    #[serde(default)]
    pub compiled_xray: String,
    #[serde(default)]
    pub compiled_links: String,
    #[serde(default)]
    pub compiled_links_std: String,
    #[serde(default)]
    pub last_compiled_at: Option<String>,
    #[serde(default)]
    pub sub_hits: u64,
    #[serde(default)]
    pub revision: u64,
    #[serde(default)]
    pub compiled_fingerprint: String,
    #[serde(default)]
    pub last_accessed_at: Option<String>,
    #[serde(default)]
    pub last_client_ua: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct StorageHealth {
    pub dpapi_available: bool,
    pub dpapi_decrypt_failures: Vec<String>,
    pub backup_recoveries: u64,
    pub quarantined_files: Vec<String>,
    pub orphan_tmps_cleaned: u64,
    #[serde(default)]
    pub audit_write_failures: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditChainStatus {
    pub valid: bool,
    pub total_entries: usize,
    pub verified_entries: usize,
    #[serde(default)]
    pub hmac_verified_entries: usize,
    #[serde(default)]
    pub hash_only_entries: usize,
    pub legacy_entries: usize,
    #[serde(default)]
    pub active_key_id: String,
    #[serde(default)]
    pub corrupted_log_quarantined: bool,
    pub broken_at_id: Option<String>,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SelfTestItem {
    pub name: String,
    pub passed: bool,
    pub duration_ms: u64,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SelfTestReport {
    pub ok: bool,
    pub passed: usize,
    pub failed: usize,
    pub duration_ms: u64,
    pub items: Vec<SelfTestItem>,
}
