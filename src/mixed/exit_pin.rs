use crate::models::{
    ChainMode, CountryInfo, ExitPinSettings, LanternEntry, LanternPayload, MixedSettings,
    RegionGroupInfo, RouteSimulationResult,
};
use serde_json::Value;
use std::collections::HashSet;

pub const GOOGLE_DOMAINS: &[&str] = &[
    "google",
    "goog",
    "google.com",
    "googleapis.com",
    "gstatic.com",
    "googleusercontent.com",
    "ggpht.com",
    "gvt1.com",
    "gvt2.com",
    "gvt3.com",
    "withgoogle.com",
    "google.dev",
    "recaptcha.net",
    "gmail.com",
    "googlemail.com",
    "googlesource.com",
    "appspot.com",
    "firebaseio.com",
    "firebaseapp.com",
    "g.co",
    "goo.gl",
    "android.com",
];

pub const ANTIGRAVITY_DOMAINS: &[&str] = &[
    "antigravity.google",
    "antigravity-pa.googleapis.com",
    "cloudcode-pa.googleapis.com",
    "daily-cloudcode-pa.googleapis.com",
    "oauth2.googleapis.com",
    "accounts.google.com",
    "www.googleapis.com",
    "play.googleapis.com",
    "firebaselogging-pa.googleapis.com",
    "lh3.googleusercontent.com",
    "open-vsx.org",
    "codeium.com",
];

pub const GEMINI_DOMAINS: &[&str] = &[
    "gemini.google.com",
    "aistudio.google.com",
    "generativelanguage.googleapis.com",
    "makersuite.google.com",
    "ai.google.dev",
    "notebooklm.google.com",
    "deepmind.google",
    "labs.google",
    "bard.google.com",
];

pub const YOUTUBE_DOMAINS: &[&str] = &[
    "youtube.com",
    "googlevideo.com",
    "ytimg.com",
    "youtu.be",
    "youtube-nocookie.com",
    "youtubei.googleapis.com",
];

pub const GOOGLE_UNSUPPORTED_COUNTRIES: &[&str] = &[
    "IR", "CN", "RU", "KP", "SY", "CU", "BY", "HK", "MO",
];

pub fn is_google_friendly(cc: &str) -> bool {
    let norm = cc.trim().to_ascii_uppercase();
    !norm.is_empty() && !GOOGLE_UNSUPPORTED_COUNTRIES.contains(&norm.as_str())
}

pub fn is_loopback_host(host: &str) -> bool {
    let h = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    if matches!(h.as_str(), "127.0.0.1" | "::1" | "localhost" | "0.0.0.0") {
        return true;
    }
    h.parse::<std::net::IpAddr>()
        .map(|ip| ip.is_loopback() || ip.is_unspecified())
        .unwrap_or(false)
}

pub fn psiphon_exit_active(settings: &MixedSettings) -> bool {
    settings.exit_pin.enabled
        && settings.psiphon.enabled
        && settings.psiphon.use_as_exit
        && !settings.psiphon.socks_host.trim().is_empty()
        && settings.psiphon.socks_port > 0
}

pub fn psiphon_fallback_available(settings: &MixedSettings) -> bool {
    settings.exit_pin.enabled
        && settings.psiphon.enabled
        && !settings.psiphon.socks_host.trim().is_empty()
        && settings.psiphon.socks_port > 0
}

pub fn is_xray_compatible_outbound(ob: &Value) -> bool {
    matches!(
        ob.get("type").and_then(|v| v.as_str()).unwrap_or(""),
        "vless" | "vmess" | "shadowsocks" | "trojan" | "hysteria2" | "hysteria2x"
    )
}

fn domain_matches_suffix(host: &str, suffix: &str) -> bool {
    let h = host.trim().to_ascii_lowercase();
    let s = suffix
        .trim()
        .to_ascii_lowercase()
        .trim_start_matches("*.")
        .trim_start_matches('.')
        .to_string();
    if s.is_empty() {
        return false;
    }
    h == s || h.ends_with(&format!(".{s}"))
}

fn normalize_sim_target(raw: &str) -> String {
    let mut s = raw.trim().to_ascii_lowercase();
    for scheme in ["https://", "http://", "wss://", "ws://"] {
        if let Some(rest) = s.strip_prefix(scheme) {
            s = rest.to_string();
            break;
        }
    }
    if let Some((h, _)) = s.split_once('/') {
        s = h.to_string();
    }
    if s.starts_with('[') {
        if let Some(end) = s.find(']') {
            s = s[1..end].to_string();
        }
    } else if s.parse::<std::net::IpAddr>().is_err() {
        if let Some((h, _)) = s.rsplit_once(':') {
            s = h.to_string();
        }
    }
    s.trim_end_matches('.').to_string()
}

pub fn simulate_route(
    raw_target: &str,
    settings: &MixedSettings,
    lantern: &LanternPayload,
    has_masque: bool,
) -> RouteSimulationResult {
    let target = normalize_sim_target(raw_target);
    let need_xray = settings.output_format.starts_with("xray");
    let resolved_exit = if settings.exit_pin.enabled && settings.include_lantern {
        resolve_exit_entry(&lantern.entries, &settings.exit_pin, need_xray)
    } else {
        None
    };

    let format_exit_hop = |e: &LanternEntry| -> String {
        format!(
            "Lantern Exit ({} {} · {}:{})",
            e.flag, e.country_code, e.host, e.port
        )
    };
    let psiphon_primary = psiphon_exit_active(settings);
    let psiphon_fallback = psiphon_fallback_available(settings);
    let psiphon_hop_label = || -> String {
        let reg = settings.psiphon.region.trim().to_ascii_uppercase();
        let r = if reg.is_empty() { "AUTO" } else { reg.as_str() };
        format!(
            "Psiphon Exit ({} · {}:{})",
            r,
            settings.psiphon.socks_host.trim(),
            settings.psiphon.socks_port
        )
    };
    let psiphon_is_local = is_loopback_host(&settings.psiphon.socks_host);

    // 1. Custom Rules (highest precedence)
    for rule in &settings.custom_rules {
        if !rule.enabled || rule.value.trim().is_empty() {
            continue;
        }
        let v = rule.value.trim().to_ascii_lowercase();
        let matched = match rule.match_type.as_str() {
            "domain" => target == v,
            "domain_suffix" => domain_matches_suffix(&target, &v),
            "domain_keyword" => target.contains(&v),
            "ip_cidr" => {
                if let Ok(ip) = target.parse::<std::net::IpAddr>() {
                    crate::sync_util::ip_in_cidr(ip, &v)
                } else {
                    let prefix = v.split('/').next().unwrap_or(&v);
                    target == prefix
                }
            }
            _ => false,
        };
        if matched {
            let (outbound_label, hop_path) = match rule.action.as_str() {
                "direct" => (
                    "DIRECT".into(),
                    vec!["Device".into(), "Direct ISP".into(), target.clone()],
                ),
                "block" => (
                    "REJECT / Block".into(),
                    vec!["Device".into(), "Blocked".into()],
                ),
                "pinned_exit" => {
                    if psiphon_primary {
                        let mut hops = vec!["Device".to_string()];
                        if settings.exit_pin.via_masque
                            && has_masque
                            && settings.include_masque
                            && !psiphon_is_local
                        {
                            hops.push("Cloudflare MASQUE (H2/H3)".into());
                        }
                        hops.push(psiphon_hop_label());
                        hops.push(target.clone());
                        ("Pinned-Exit (Psiphon)".into(), hops)
                    } else if let Some(e) = resolved_exit {
                        let mut hops = vec!["Device".to_string()];
                        if settings.exit_pin.via_masque && has_masque && settings.include_masque {
                            hops.push("Cloudflare MASQUE (H2/H3)".into());
                        }
                        hops.push(format_exit_hop(e));
                        hops.push(target.clone());
                        ("Pinned-Exit".into(), hops)
                    } else if psiphon_fallback {
                        let mut hops = vec!["Device".to_string()];
                        if settings.exit_pin.via_masque
                            && has_masque
                            && settings.include_masque
                            && !psiphon_is_local
                        {
                            hops.push("Cloudflare MASQUE (H2/H3)".into());
                        }
                        hops.push(psiphon_hop_label());
                        hops.push(target.clone());
                        ("Pinned-Exit (Psiphon)".into(), hops)
                    } else {
                        (
                            "Proxy-Select".into(),
                            vec!["Device".into(), "Proxy Pool".into(), target.clone()],
                        )
                    }
                }
                _ => (
                    "Proxy-Select".into(),
                    vec!["Device".into(), "Proxy Pool".into(), target.clone()],
                ),
            };
            return RouteSimulationResult {
                target,
                matched_rule: format!("{}:{}", rule.match_type, rule.value),
                rule_source: "custom_rule".into(),
                action: rule.action.clone(),
                outbound_label,
                hop_path,
            };
        }
    }

    // 2. Pinned Exit
    if settings.exit_pin.enabled && (settings.include_lantern || settings.psiphon.enabled) {
        let doms = pin_domains(&settings.exit_pin);
        if let Some(matched_dom) = doms.iter().find(|d| domain_matches_suffix(&target, d)) {
            if psiphon_primary || (resolved_exit.is_none() && psiphon_fallback) {
                let mut hops = vec!["Device".to_string()];
                if settings.exit_pin.via_masque
                    && has_masque
                    && settings.include_masque
                    && !psiphon_is_local
                {
                    hops.push("Cloudflare MASQUE (H2/H3)".into());
                }
                hops.push(psiphon_hop_label());
                hops.push(target.clone());
                let reg = settings.psiphon.region.trim().to_ascii_uppercase();
                let r = if reg.is_empty() { "AUTO" } else { reg.as_str() };
                return RouteSimulationResult {
                    target,
                    matched_rule: format!("DOMAIN-SUFFIX,{matched_dom}"),
                    rule_source: "pinned_exit".into(),
                    action: "pinned_exit".into(),
                    outbound_label: if settings.exit_pin.strict {
                        format!("Pinned-Exit (Strict · Psiphon {r})")
                    } else {
                        format!("Pinned-Exit (Psiphon {r})")
                    },
                    hop_path: hops,
                };
            } else if let Some(e) = resolved_exit {
                let mut hops = vec!["Device".to_string()];
                if settings.exit_pin.via_masque && has_masque && settings.include_masque {
                    hops.push("Cloudflare MASQUE (H2/H3)".into());
                }
                hops.push(format_exit_hop(e));
                hops.push(target.clone());
                return RouteSimulationResult {
                    target,
                    matched_rule: format!("DOMAIN-SUFFIX,{matched_dom}"),
                    rule_source: "pinned_exit".into(),
                    action: "pinned_exit".into(),
                    outbound_label: if settings.exit_pin.strict {
                        format!("Pinned-Exit (Strict · {} {})", e.country_code, e.host)
                    } else {
                        format!("Pinned-Exit ({} {})", e.country_code, e.host)
                    },
                    hop_path: hops,
                };
            } else {
                return RouteSimulationResult {
                    target: target.clone(),
                    matched_rule: format!("DOMAIN-SUFFIX,{matched_dom}"),
                    rule_source: "pinned_exit_unmet".into(),
                    action: if settings.exit_pin.strict { "block" } else { "proxy" }.into(),
                    outbound_label: "Pinned-Exit (No Google-friendly Lantern server cached)".into(),
                    hop_path: vec![
                        "Device".into(),
                        "⚠️ No Lantern Exit Server Available".into(),
                        target,
                    ],
                };
            }
        }
    }

    // 3. AdBlock (Stealth Anti-Detection + Multi-Engine)
    if settings.ad_block {
        let is_whitelisted = settings.adblock.custom_whitelist.iter().any(|w| {
            let clean = w.trim().to_ascii_lowercase();
            !clean.is_empty() && domain_matches_suffix(&target, &clean)
        });
        let is_bait = settings.adblock.anti_adblock_bypass
            && settings.adblock.mode != "strict"
            && crate::mixed::adblock::ANTI_ADBLOCK_BAIT_DOMAINS
                .iter()
                .any(|d| domain_matches_suffix(&target, d));
        if is_whitelisted || is_bait {
            return RouteSimulationResult {
                target: target.clone(),
                matched_rule: if is_bait {
                    "anti-adblock-bait-bypass".into()
                } else {
                    "adblock-whitelist".into()
                },
                rule_source: "adblock_stealth_bypass".into(),
                action: "proxy".into(),
                outbound_label: "Stealth Anti-AdBlock Bypass (Proxy-Select)".into(),
                hop_path: vec!["Device".into(), "Stealth Bypass".into(), "Proxy Pool".into(), target],
            };
        }

        let ad_doms = [
            "doubleclick.net",
            "googlesyndication.com",
            "googleadservices.com",
            "adservice.google.com",
        ];
        let is_persian_ad = settings
            .adblock
            .providers
            .iter()
            .any(|p| p == "iran_persian_ads")
            && crate::mixed::adblock::PERSIAN_AD_DOMAINS
                .iter()
                .any(|d| domain_matches_suffix(&target, d));
        let is_telemetry = settings
            .adblock
            .providers
            .iter()
            .any(|p| p == "telemetry_spy")
            && crate::mixed::adblock::TELEMETRY_DOMAINS
                .iter()
                .any(|d| domain_matches_suffix(&target, d));
        let is_custom_blk = settings.adblock.custom_blacklist.iter().any(|b| {
            let clean = b.trim().to_ascii_lowercase();
            !clean.is_empty() && domain_matches_suffix(&target, &clean)
        });

        if ad_doms.iter().any(|d| domain_matches_suffix(&target, d))
            || target.starts_with("ads.")
            || is_persian_ad
            || is_telemetry
            || is_custom_blk
        {
            let silent = settings.adblock.silent_drop && settings.adblock.mode != "strict";
            return RouteSimulationResult {
                target,
                matched_rule: if is_persian_ad {
                    "iran-persian-ads".into()
                } else if is_telemetry {
                    "telemetry-spy".into()
                } else {
                    "category-ads-all".into()
                },
                rule_source: "ad_block".into(),
                action: "block".into(),
                outbound_label: if silent {
                    "Global-Block (REJECT-DROP Silent Stealth)".into()
                } else {
                    "Global-Block (REJECT)".into()
                },
                hop_path: vec![
                    "Device".into(),
                    if silent {
                        "Stealth AdBlock (REJECT-DROP)".into()
                    } else {
                        "AdBlock (REJECT)".into()
                    },
                ],
            };
        }
    }

    // 4. Regional Bypass
    if settings.routing_mode == "bypass_local" {
        let is_priv = target == "localhost"
            || target.ends_with(".local")
            || target.starts_with("127.")
            || target.starts_with("10.")
            || target.starts_with("192.168.");
        let is_ir = settings.masque.region == "ir"
            && (target.ends_with(".ir")
                || ["digikala.com", "aparat.com", "shaparak.ir", "snapp.ir"]
                    .iter()
                    .any(|d| domain_matches_suffix(&target, d)));
        let is_cn = settings.masque.region == "cn"
            && (target.ends_with(".cn")
                || ["baidu.com", "qq.com", "taobao.com", "bilibili.com"]
                    .iter()
                    .any(|d| domain_matches_suffix(&target, d)));
        if is_priv || is_ir || is_cn {
            return RouteSimulationResult {
                target: target.clone(),
                matched_rule: if is_priv {
                    "private".into()
                } else if is_ir {
                    "geosite:category-ir".into()
                } else {
                    "geosite:cn".into()
                },
                rule_source: "regional_bypass".into(),
                action: "direct".into(),
                outbound_label: "Domestic-Direct".into(),
                hop_path: vec!["Device".into(), "Direct ISP".into(), target],
            };
        }
    }

    // 5. Default Proxy Pool
    let mut hops = vec!["Device".to_string()];
    match settings.chain_mode {
        ChainMode::MasqueToLantern if has_masque && settings.include_masque && settings.include_lantern => {
            hops.push("Cloudflare MASQUE".into());
            hops.push("Lantern Pool".into());
        }
        ChainMode::LanternToMasque if has_masque && settings.include_masque && settings.include_lantern => {
            hops.push("Lantern Entry".into());
            hops.push("Cloudflare MASQUE".into());
        }
        ChainMode::Both if has_masque && settings.include_masque && settings.include_lantern => {
            hops.push("Dual-Hop (MASQUE ⇄ Lantern)".into());
        }
        _ => {
            if has_masque && settings.include_masque {
                hops.push("Cloudflare MASQUE".into());
            } else if settings.include_lantern {
                hops.push("Lantern Pool".into());
            } else {
                hops.push("Custom / Direct".into());
            }
        }
    }
    hops.push(target.clone());

    RouteSimulationResult {
        target,
        matched_rule: "MATCH".into(),
        rule_source: "default".into(),
        action: "proxy".into(),
        outbound_label: "Proxy-Select / Mixed-Auto".into(),
        hop_path: hops,
    }
}

pub fn pin_domains(s: &ExitPinSettings) -> Vec<String> {
    let mut raw: Vec<String> = Vec::new();
    for svc in &s.services {
        match svc.trim().to_ascii_lowercase().as_str() {
            "google" => raw.extend(GOOGLE_DOMAINS.iter().map(|d| (*d).to_string())),
            "antigravity" => raw.extend(ANTIGRAVITY_DOMAINS.iter().map(|d| (*d).to_string())),
            "gemini" => raw.extend(GEMINI_DOMAINS.iter().map(|d| (*d).to_string())),
            "youtube" => raw.extend(YOUTUBE_DOMAINS.iter().map(|d| (*d).to_string())),
            _ => {}
        }
    }
    raw.extend(s.custom_domains.iter().cloned());

    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for item in raw {
        let cleaned = item
            .trim()
            .to_ascii_lowercase()
            .trim_start_matches("*.")
            .trim_start_matches('.')
            .to_string();
        if !cleaned.is_empty() && seen.insert(cleaned.clone()) {
            out.push(cleaned);
        }
    }
    out
}

pub fn region_catalog() -> Vec<RegionGroupInfo> {
    let c = |code: &str, en: &str, fa: &str, flag: &str| CountryInfo {
        code: code.into(),
        name_en: en.into(),
        name_fa: fa.into(),
        flag: flag.into(),
        google_clean: is_google_friendly(code),
    };
    vec![
        RegionGroupInfo {
            id: "arab_gulf".into(),
            token: "REGION:ARAB".into(),
            name_en: "Arab Gulf & MENA".into(),
            name_fa: "کشورهای عربی و خاورمیانه".into(),
            countries: vec![
                c("QA", "Qatar (Doha)", "قطر (دوحه)", "🇶🇦"),
                c("OM", "Oman (Muscat)", "عمان (مسقط)", "🇴🇲"),
                c("AE", "UAE (Dubai)", "امارات (دبی)", "🇦🇪"),
                c("SA", "Saudi Arabia (Riyadh)", "عربستان (ریاض)", "🇸🇦"),
                c("BH", "Bahrain (Manama)", "بحرین (منامه)", "🇧🇭"),
                c("KW", "Kuwait", "کویت", "🇰🇼"),
                c("JO", "Jordan", "اردن", "🇯🇴"),
                c("TR", "Turkey", "ترکیه", "🇹🇷"),
            ],
        },
        RegionGroupInfo {
            id: "europe".into(),
            token: "REGION:EU".into(),
            name_en: "Europe".into(),
            name_fa: "اروپا".into(),
            countries: vec![
                c("DE", "Germany", "آلمان", "🇩🇪"),
                c("NL", "Netherlands", "هلند", "🇳🇱"),
                c("GB", "United Kingdom", "انگلیس", "🇬🇧"),
                c("FR", "France", "فرانسه", "🇫🇷"),
                c("CH", "Switzerland", "سوئیس", "🇨🇭"),
                c("SE", "Sweden", "سوئد", "🇸🇪"),
                c("FI", "Finland", "فنلاند", "🇫🇮"),
                c("AT", "Austria", "اتریش", "🇦🇹"),
                c("NO", "Norway", "نروژ", "🇳🇴"),
                c("PL", "Poland", "لهستان", "🇵🇱"),
                c("IT", "Italy", "ایتالیا", "🇮🇹"),
                c("ES", "Spain", "اسپانیا", "🇪🇸"),
                c("IE", "Ireland", "ایرلند", "🇮🇪"),
            ],
        },
        RegionGroupInfo {
            id: "americas".into(),
            token: "REGION:AMERICAS".into(),
            name_en: "Americas".into(),
            name_fa: "آمریکا و کانادا".into(),
            countries: vec![
                c("US", "United States", "آمریکا", "🇺🇸"),
                c("CA", "Canada", "کانادا", "🇨🇦"),
                c("BR", "Brazil", "برزیل", "🇧🇷"),
            ],
        },
        RegionGroupInfo {
            id: "asia_pacific".into(),
            token: "REGION:ASIA".into(),
            name_en: "Asia-Pacific".into(),
            name_fa: "آسیا و اقیانوسیه".into(),
            countries: vec![
                c("JP", "Japan", "ژاپن", "🇯🇵"),
                c("SG", "Singapore", "سنگاپور", "🇸🇬"),
                c("KR", "South Korea", "کره جنوبی", "🇰🇷"),
                c("AU", "Australia", "استرالیا", "🇦🇺"),
                c("TW", "Taiwan", "تایوان", "🇹🇼"),
                c("IN", "India", "هند", "🇮🇳"),
            ],
        },
    ]
}

pub fn expand_country_preference(raw: &str) -> Vec<String> {
    let catalog = region_catalog();
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut push_code = |code: &str| {
        let norm = code.trim().to_ascii_uppercase();
        if !norm.is_empty() && seen.insert(norm.clone()) {
            out.push(norm);
        }
    };

    let tokens: Vec<&str> = raw
        .split(|c: char| c == ',' || c == ';' || c.is_whitespace())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();

    for tok in &tokens {
        let up = tok.to_ascii_uppercase();
        if let Some(grp) = catalog
            .iter()
            .find(|g| g.token.eq_ignore_ascii_case(&up) || g.id.eq_ignore_ascii_case(&up))
        {
            for country in &grp.countries {
                push_code(&country.code);
            }
        } else {
            push_code(&up);
        }
    }

    // If user requested a single country code (e.g. "QA"), add sibling countries in the same
    // region group as soft fallbacks after the primary country so Gulf stays in Gulf, EU in EU.
    if tokens.len() == 1 && !tokens[0].to_ascii_uppercase().starts_with("REGION:") {
        let single = tokens[0].to_ascii_uppercase();
        if let Some(grp) = catalog
            .iter()
            .find(|g| g.countries.iter().any(|c| c.code == single))
        {
            for country in &grp.countries {
                push_code(&country.code);
            }
        }
    }
    out
}

pub fn resolve_exit_entry<'a>(
    entries: &'a [LanternEntry],
    s: &ExitPinSettings,
    need_xray: bool,
) -> Option<&'a LanternEntry> {
    let candidates: Vec<&'a LanternEntry> = entries
        .iter()
        .filter(|e| {
            let Some(ob) = e.raw_outbound.as_ref() else {
                return false;
            };
            let typ = ob.get("type").and_then(|v| v.as_str()).unwrap_or("");
            if typ.is_empty() || typ == "samizdat" {
                return false;
            }
            if need_xray && !is_xray_compatible_outbound(ob) {
                return false;
            }
            true
        })
        .collect();

    if let Some(tag) = s.lantern_tag.as_deref().map(str::trim).filter(|t| !t.is_empty()) {
        if let Some(hit) = candidates.iter().find(|e| e.tag == tag) {
            return Some(*hit);
        }
    }

    if let Some(host) = s.lantern_host.as_deref().map(str::trim).filter(|h| !h.is_empty()) {
        if let Some(hit) = candidates.iter().find(|e| e.host == host) {
            return Some(*hit);
        }
    }

    if let Some(cc) = s.country.as_deref().map(str::trim).filter(|c| !c.is_empty()) {
        for pref in expand_country_preference(cc) {
            if let Some(hit) = candidates
                .iter()
                .find(|e| e.country_code.eq_ignore_ascii_case(&pref))
            {
                return Some(*hit);
            }
        }
    }

    candidates
        .iter()
        .find(|e| is_google_friendly(&e.country_code))
        .copied()
}

pub fn resolve_exit_entries_with_backups<'a>(
    entries: &'a [LanternEntry],
    s: &ExitPinSettings,
    need_xray: bool,
    max_backups: usize,
) -> Vec<&'a LanternEntry> {
    let Some(primary) = resolve_exit_entry(entries, s, need_xray) else {
        return Vec::new();
    };
    let mut out = vec![primary];
    let mut used_hosts = HashSet::new();
    let mut used_countries = HashSet::new();
    used_hosts.insert(primary.host.clone());
    used_countries.insert(primary.country_code.to_ascii_uppercase());

    let eligible: Vec<&'a LanternEntry> = entries
        .iter()
        .filter(|e| {
            let Some(ob) = e.raw_outbound.as_ref() else {
                return false;
            };
            let typ = ob.get("type").and_then(|v| v.as_str()).unwrap_or("");
            if typ.is_empty() || typ == "samizdat" {
                return false;
            }
            if need_xray && !is_xray_compatible_outbound(ob) {
                return false;
            }
            is_google_friendly(&e.country_code) && !used_hosts.contains(&e.host)
        })
        .collect();

    // First pass: prefer distinct countries for geographic resilience
    for e in &eligible {
        if out.len() >= 1 + max_backups {
            break;
        }
        let cc = e.country_code.to_ascii_uppercase();
        if used_hosts.insert(e.host.clone()) && used_countries.insert(cc) {
            out.push(*e);
        }
    }
    // Second pass: fill remaining backup slots from any distinct Google-friendly host
    for e in &eligible {
        if out.len() >= 1 + max_backups {
            break;
        }
        if used_hosts.insert(e.host.clone()) {
            out.push(*e);
        }
    }
    out
}

pub fn region_id_for_country(cc: &str) -> String {
    let norm = cc.trim().to_ascii_uppercase();
    if norm.is_empty() {
        return "global".into();
    }
    for grp in region_catalog() {
        if grp.countries.iter().any(|c| c.code.eq_ignore_ascii_case(&norm)) {
            return grp.id;
        }
    }
    if norm == "HK" {
        return "asia_pacific".into();
    }
    "global".into()
}

pub fn flag_for_country(cc: &str) -> String {
    let norm = cc.trim().to_ascii_uppercase();
    for grp in region_catalog() {
        if let Some(c) = grp.countries.iter().find(|c| c.code.eq_ignore_ascii_case(&norm)) {
            return c.flag.clone();
        }
    }
    match norm.as_str() {
        "HK" => "🇭🇰".into(),
        _ => "🌐".into(),
    }
}

fn contains_ascii_token(haystack_lower: &str, token_lower: &str) -> bool {
    let h = haystack_lower.as_bytes();
    let t = token_lower.as_bytes();
    if t.is_empty() || h.len() < t.len() {
        return false;
    }
    for i in 0..=(h.len() - t.len()) {
        if &h[i..i + t.len()] == t {
            let left_ok = i == 0 || !h[i - 1].is_ascii_alphanumeric();
            let right_ok = i + t.len() == h.len() || !h[i + t.len()].is_ascii_alphanumeric();
            if left_ok && right_ok {
                return true;
            }
        }
    }
    false
}

/// Infer `(country_code, flag, region_id)` from node names, remarks, or hostnames
/// across English, Persian, ISO codes, city names, and flag emojis.
pub fn infer_country_from_text(text: &str) -> Option<(String, String, String)> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();

    struct CountryPattern {
        code: &'static str,
        flag: &'static str,
        region: &'static str,
        iso_tokens: &'static [&'static str],
        substrings: &'static [&'static str],
    }

    const PATTERNS: &[CountryPattern] = &[
        // Arab Gulf & MENA
        CountryPattern { code: "AE", flag: "🇦🇪", region: "arab_gulf", iso_tokens: &["ae", "uae", "dxb"], substrings: &["🇦🇪", "emirates", "dubai", "abu dhabi", "abudhabi", "امارات", "دبی", "دبي"] },
        CountryPattern { code: "QA", flag: "🇶🇦", region: "arab_gulf", iso_tokens: &["qa", "doh"], substrings: &["🇶🇦", "qatar", "doha", "قطر", "دوحه"] },
        CountryPattern { code: "OM", flag: "🇴🇲", region: "arab_gulf", iso_tokens: &["om", "mct"], substrings: &["🇴🇲", "oman", "muscat", "عمان", "مسقط"] },
        CountryPattern { code: "SA", flag: "🇸🇦", region: "arab_gulf", iso_tokens: &["sa", "ksa", "ruh"], substrings: &["🇸🇦", "saudi", "riyadh", "jeddah", "عربستان", "ریاض", "سعودی"] },
        CountryPattern { code: "BH", flag: "🇧🇭", region: "arab_gulf", iso_tokens: &["bh", "bah"], substrings: &["🇧🇭", "bahrain", "manama", "بحرین", "منامه"] },
        CountryPattern { code: "KW", flag: "🇰🇼", region: "arab_gulf", iso_tokens: &["kw", "kwi"], substrings: &["🇰🇼", "kuwait", "کویت"] },
        CountryPattern { code: "JO", flag: "🇯🇴", region: "arab_gulf", iso_tokens: &["jo", "amm"], substrings: &["🇯🇴", "jordan", "amman", "اردن", "امان"] },
        CountryPattern { code: "TR", flag: "🇹🇷", region: "arab_gulf", iso_tokens: &["tr", "ist"], substrings: &["🇹🇷", "turkey", "turkiye", "istanbul", "ankara", "ترکیه", "استانبول"] },
        // Europe
        CountryPattern { code: "DE", flag: "🇩🇪", region: "europe", iso_tokens: &["de", "fra", "ger"], substrings: &["🇩🇪", "germany", "deutschland", "frankfurt", "berlin", "munich", "آلمان", "فرانکفورت"] },
        CountryPattern { code: "NL", flag: "🇳🇱", region: "europe", iso_tokens: &["nl", "ams"], substrings: &["🇳🇱", "netherlands", "holland", "amsterdam", "هلند", "آمستردام"] },
        CountryPattern { code: "GB", flag: "🇬🇧", region: "europe", iso_tokens: &["gb", "uk", "lon", "lhr"], substrings: &["🇬🇧", "united kingdom", "britain", "england", "london", "manchester", "انگلیس", "لندن", "بریتانیا"] },
        CountryPattern { code: "FR", flag: "🇫🇷", region: "europe", iso_tokens: &["fr", "par", "cdg"], substrings: &["🇫🇷", "france", "paris", "marseille", "فرانسه", "پاریس"] },
        CountryPattern { code: "CH", flag: "🇨🇭", region: "europe", iso_tokens: &["ch", "zrh"], substrings: &["🇨🇭", "switzerland", "swiss", "zurich", "geneva", "سوئیس", "زوریخ"] },
        CountryPattern { code: "SE", flag: "🇸🇪", region: "europe", iso_tokens: &["se", "sto", "arn"], substrings: &["🇸🇪", "sweden", "stockholm", "سوئد", "استکهلم"] },
        CountryPattern { code: "FI", flag: "🇫🇮", region: "europe", iso_tokens: &["fi", "hel"], substrings: &["🇫🇮", "finland", "helsinki", "فنلاند", "هلسینکی"] },
        CountryPattern { code: "AT", flag: "🇦🇹", region: "europe", iso_tokens: &["at", "vie"], substrings: &["🇦🇹", "austria", "vienna", "اتریش", "وین"] },
        CountryPattern { code: "NO", flag: "🇳🇴", region: "europe", iso_tokens: &["no", "osl"], substrings: &["🇳🇴", "norway", "oslo", "نروژ", "اسلو"] },
        CountryPattern { code: "PL", flag: "🇵🇱", region: "europe", iso_tokens: &["pl", "waw"], substrings: &["🇵🇱", "poland", "warsaw", "لهستان", "ورشو"] },
        CountryPattern { code: "IT", flag: "🇮🇹", region: "europe", iso_tokens: &["it", "mil"], substrings: &["🇮🇹", "italy", "milan", "rome", "ایتالیا", "میلان"] },
        CountryPattern { code: "ES", flag: "🇪🇸", region: "europe", iso_tokens: &["es", "mad"], substrings: &["🇪🇸", "spain", "madrid", "barcelona", "اسپانیا", "مادرید"] },
        CountryPattern { code: "IE", flag: "🇮🇪", region: "europe", iso_tokens: &["ie", "dub"], substrings: &["🇮🇪", "ireland", "dublin", "ایرلند", "دوبلین"] },
        // Americas
        CountryPattern { code: "US", flag: "🇺🇸", region: "americas", iso_tokens: &["us", "usa", "nyc", "lax", "dfw", "iad", "sjc", "ord", "mia"], substrings: &["🇺🇸", "united states", "america", "new york", "los angeles", "dallas", "ashburn", "chicago", "miami", "seattle", "آمریکا", "نیویورک"] },
        CountryPattern { code: "CA", flag: "🇨🇦", region: "americas", iso_tokens: &["ca", "yyz", "yul"], substrings: &["🇨🇦", "canada", "toronto", "montreal", "vancouver", "کانادا", "تورنتو"] },
        CountryPattern { code: "BR", flag: "🇧🇷", region: "americas", iso_tokens: &["br", "gru"], substrings: &["🇧🇷", "brazil", "sao paulo", "برزیل"] },
        // Asia-Pacific
        CountryPattern { code: "JP", flag: "🇯🇵", region: "asia_pacific", iso_tokens: &["jp", "nrt", "tyo"], substrings: &["🇯🇵", "japan", "tokyo", "osaka", "ژاپن", "توکیو"] },
        CountryPattern { code: "SG", flag: "🇸🇬", region: "asia_pacific", iso_tokens: &["sg", "sin"], substrings: &["🇸🇬", "singapore", "سنگاپور"] },
        CountryPattern { code: "KR", flag: "🇰🇷", region: "asia_pacific", iso_tokens: &["kr", "icn"], substrings: &["🇰🇷", "korea", "seoul", "کره", "سئول"] },
        CountryPattern { code: "AU", flag: "🇦🇺", region: "asia_pacific", iso_tokens: &["au", "syd", "mel"], substrings: &["🇦🇺", "australia", "sydney", "melbourne", "استرالیا", "سیدنی"] },
        CountryPattern { code: "TW", flag: "🇹🇼", region: "asia_pacific", iso_tokens: &["tw", "tpe"], substrings: &["🇹🇼", "taiwan", "taipei", "تایوان"] },
        CountryPattern { code: "IN", flag: "🇮🇳", region: "asia_pacific", iso_tokens: &["in", "bom"], substrings: &["🇮🇳", "india", "mumbai", "هند"] },
        CountryPattern { code: "HK", flag: "🇭🇰", region: "asia_pacific", iso_tokens: &["hk", "hkg"], substrings: &["🇭🇰", "hong kong", "hongkong", "هنگ‌کنگ", "هنگ کنگ"] },
    ];

    for pat in PATTERNS {
        if pat.substrings.iter().any(|s| trimmed.contains(s) || lower.contains(s))
            || pat.iso_tokens.iter().any(|tok| contains_ascii_token(&lower, tok))
        {
            return Some((pat.code.into(), pat.flag.into(), pat.region.into()));
        }
    }
    None
}

// ── v3.0.0 High-Throughput Compiled Route Engine & Goal Synthesis ───────────

/// Pre-compiled O(labels) / O(1) route simulator for batch evaluations.
pub struct CompiledRouteEngine {
    settings: MixedSettings,
    has_masque: bool,
    exact_custom: std::collections::HashMap<String, usize>,
    suffix_custom: std::collections::HashMap<String, usize>,
    keyword_custom: Vec<(String, usize)>,
    cidr_custom: Vec<(std::net::IpAddr, u8, String, usize)>,
    pin_suffixes: HashSet<String>,
    whitelist_suffixes: HashSet<String>,
    bait_suffixes: HashSet<String>,
    block_suffixes: HashSet<String>,
    blacklist_suffixes: HashSet<String>,
    domestic_suffixes: HashSet<&'static str>,
    exit_label: Option<(String, String)>, // (country_code, full_hop_label)
    psiphon_primary: bool,
    psiphon_fallback: bool,
    psiphon_is_local: bool,
    psiphon_region: String,
    psiphon_hop: String,
}

fn suffix_set_hit(host: &str, set: &HashSet<String>) -> Option<String> {
    if set.is_empty() {
        return None;
    }
    if set.contains(host) {
        return Some(host.to_string());
    }
    let mut rest = host;
    while let Some(dot) = rest.find('.') {
        rest = &rest[dot + 1..];
        if set.contains(rest) {
            return Some(rest.to_string());
        }
    }
    None
}

fn suffix_map_hit(host: &str, map: &std::collections::HashMap<String, usize>) -> Option<usize> {
    if map.is_empty() {
        return None;
    }
    if let Some(&idx) = map.get(host) {
        return Some(idx);
    }
    let mut best: Option<usize> = None;
    let mut rest = host;
    while let Some(dot) = rest.find('.') {
        rest = &rest[dot + 1..];
        if let Some(&idx) = map.get(rest) {
            best = Some(match best {
                Some(b) => b.min(idx),
                None => idx,
            });
        }
    }
    best
}

fn static_suffix_hit(host: &str, set: &HashSet<&'static str>) -> bool {
    if set.is_empty() {
        return false;
    }
    if set.contains(host) {
        return true;
    }
    let mut rest = host;
    while let Some(dot) = rest.find('.') {
        rest = &rest[dot + 1..];
        if set.contains(rest) {
            return true;
        }
    }
    false
}

impl CompiledRouteEngine {
    pub fn new(settings: &MixedSettings, lantern: &LanternPayload, has_masque: bool) -> Self {
        let mut exact_custom = std::collections::HashMap::new();
        let mut suffix_custom = std::collections::HashMap::new();
        let mut keyword_custom = Vec::new();
        let mut cidr_custom = Vec::new();

        for (idx, rule) in settings.custom_rules.iter().enumerate() {
            if !rule.enabled {
                continue;
            }
            let v = rule.value.trim().to_ascii_lowercase();
            if v.is_empty() {
                continue;
            }
            match rule.match_type.as_str() {
                "domain" => {
                    exact_custom.entry(v).or_insert(idx);
                }
                "domain_suffix" => {
                    suffix_custom.entry(v).or_insert(idx);
                }
                "domain_keyword" => {
                    keyword_custom.push((v, idx));
                }
                "ip_cidr" => {
                    if let Some((ip_s, pref_s)) = v.split_once('/') {
                        if let (Ok(ip), Ok(pref)) =
                            (ip_s.trim().parse::<std::net::IpAddr>(), pref_s.trim().parse::<u8>())
                        {
                            cidr_custom.push((ip, pref, v.clone(), idx));
                        }
                    } else if let Ok(ip) = v.parse::<std::net::IpAddr>() {
                        let pref = if ip.is_ipv4() { 32 } else { 128 };
                        cidr_custom.push((ip, pref, v.clone(), idx));
                    }
                }
                _ => {}
            }
        }

        let mut pin_suffixes = HashSet::new();
        if settings.exit_pin.enabled {
            for svc in &settings.exit_pin.services {
                let s = svc.trim().to_ascii_lowercase();
                if s == "google" || s == "gemini" {
                    for d in GOOGLE_DOMAINS {
                        pin_suffixes.insert((*d).to_ascii_lowercase());
                    }
                }
                if s == "antigravity" {
                    for d in ANTIGRAVITY_DOMAINS {
                        pin_suffixes.insert((*d).to_ascii_lowercase());
                    }
                }
            }
            for d in &settings.exit_pin.custom_domains {
                let clean = d.trim().to_ascii_lowercase();
                if !clean.is_empty() {
                    pin_suffixes.insert(clean);
                }
            }
        }

        let mut whitelist_suffixes = HashSet::new();
        let mut bait_suffixes = HashSet::new();
        let mut block_suffixes = HashSet::new();
        let mut blacklist_suffixes = HashSet::new();

        if settings.ad_block {
            for w in &settings.adblock.custom_whitelist {
                let clean = w.trim().to_ascii_lowercase();
                if !clean.is_empty() {
                    whitelist_suffixes.insert(clean);
                }
            }
            if settings.adblock.anti_adblock_bypass && settings.adblock.mode != "strict" {
                for &d in crate::mixed::adblock::ANTI_ADBLOCK_BAIT_DOMAINS {
                    bait_suffixes.insert(d.to_ascii_lowercase());
                }
            }
            for d in [
                "doubleclick.net",
                "googlesyndication.com",
                "googleadservices.com",
                "adservice.google.com",
            ] {
                block_suffixes.insert(d.to_string());
            }
            if settings.adblock.providers.iter().any(|p| p == "iran_persian_ads") {
                for &d in crate::mixed::adblock::PERSIAN_AD_DOMAINS {
                    block_suffixes.insert(d.to_ascii_lowercase());
                }
            }
            if settings.adblock.providers.iter().any(|p| p == "telemetry_spy") {
                for &d in crate::mixed::adblock::TELEMETRY_DOMAINS {
                    block_suffixes.insert(d.to_ascii_lowercase());
                }
            }
            for b in &settings.adblock.custom_blacklist {
                let clean = b.trim().to_ascii_lowercase();
                if !clean.is_empty() {
                    blacklist_suffixes.insert(clean);
                }
            }
        }

        let mut domestic_suffixes = HashSet::new();
        if settings.routing_mode == "bypass_local" || settings.routing_mode == "rule" {
            if settings.masque.region == "ir" {
                for d in ["digikala.com", "aparat.com", "shaparak.ir", "snapp.ir"] {
                    domestic_suffixes.insert(d);
                }
            } else if settings.masque.region == "cn" {
                for d in ["baidu.com", "qq.com", "taobao.com", "bilibili.com"] {
                    domestic_suffixes.insert(d);
                }
            }
        }

        let need_xray = settings.output_format.starts_with("xray");
        let exit_label = if settings.exit_pin.enabled && settings.include_lantern {
            resolve_exit_entry(&lantern.entries, &settings.exit_pin, need_xray).map(|e| {
                (
                    format!("{} {}", e.country_code, e.host),
                    format!("Lantern Exit ({} {} · {}:{})", e.flag, e.country_code, e.host, e.port),
                )
            })
        } else {
            None
        };

        let reg = settings.psiphon.region.trim().to_ascii_uppercase();
        let psiphon_region = if reg.is_empty() { "AUTO".into() } else { reg };
        let psiphon_hop = format!(
            "Psiphon Exit ({} · {}:{})",
            psiphon_region,
            settings.psiphon.socks_host.trim(),
            settings.psiphon.socks_port
        );

        Self {
            settings: settings.clone(),
            has_masque,
            exact_custom,
            suffix_custom,
            keyword_custom,
            cidr_custom,
            pin_suffixes,
            whitelist_suffixes,
            bait_suffixes,
            block_suffixes,
            blacklist_suffixes,
            domestic_suffixes,
            exit_label,
            psiphon_primary: psiphon_exit_active(settings),
            psiphon_fallback: psiphon_fallback_available(settings),
            psiphon_is_local: is_loopback_host(&settings.psiphon.socks_host),
            psiphon_region,
            psiphon_hop,
        }
    }

    pub fn simulate_one(&self, raw_target: &str) -> RouteSimulationResult {
        let target = normalize_sim_target(raw_target);
        let target_ip = target.parse::<std::net::IpAddr>().ok();

        // 1. Custom Rules (find earliest rule index matching target)
        let mut best_idx: Option<usize> = self.exact_custom.get(&target).copied();
        if let Some(s_idx) = suffix_map_hit(&target, &self.suffix_custom) {
            best_idx = Some(best_idx.map_or(s_idx, |b| b.min(s_idx)));
        }
        for (kw, idx) in &self.keyword_custom {
            if best_idx.map_or(true, |b| *idx < b) && target.contains(kw.as_str()) {
                best_idx = Some(*idx);
            }
        }
        if let Some(ip) = target_ip {
            for (net, pref, _, idx) in &self.cidr_custom {
                if best_idx.map_or(true, |b| *idx < b) && ip_matches_net(ip, *net, *pref) {
                    best_idx = Some(*idx);
                }
            }
        }

        if let Some(idx) = best_idx {
            let rule = &self.settings.custom_rules[idx];
            let (outbound_label, hop_path) = match rule.action.as_str() {
                "direct" => ("DIRECT".into(), vec!["Device".into(), "Direct ISP".into(), target.clone()]),
                "block" => ("REJECT / Block".into(), vec!["Device".into(), "Blocked".into()]),
                "pinned_exit" => self.build_pinned_hop_path(&target),
                _ => ("Proxy Pool".into(), vec!["Device".into(), "Proxy Pool".into(), target.clone()]),
            };
            return RouteSimulationResult {
                target,
                matched_rule: format!("{}:{}", rule.match_type, rule.value),
                rule_source: "custom_rule".into(),
                action: rule.action.clone(),
                outbound_label,
                hop_path,
            };
        }

        // 2. Pinned Exit Domains
        if let Some(matched_dom) = suffix_set_hit(&target, &self.pin_suffixes) {
            let (outbound_label, hop_path) = self.build_pinned_hop_path(&target);
            return RouteSimulationResult {
                target,
                matched_rule: format!("DOMAIN-SUFFIX,{matched_dom}"),
                rule_source: if self.exit_label.is_some() || self.psiphon_primary || self.psiphon_fallback {
                    "pinned_exit".into()
                } else {
                    "pinned_exit_unmet".into()
                },
                action: if self.exit_label.is_none() && !self.psiphon_primary && !self.psiphon_fallback {
                    if self.settings.exit_pin.strict { "block" } else { "proxy" }
                } else {
                    "pinned_exit"
                }
                .into(),
                outbound_label,
                hop_path,
            };
        }

        // 3. AdBlock Stealth
        if self.settings.ad_block {
            if let Some(_) = suffix_set_hit(&target, &self.whitelist_suffixes) {
                return RouteSimulationResult {
                    target: target.clone(),
                    matched_rule: "adblock-whitelist".into(),
                    rule_source: "adblock_stealth_bypass".into(),
                    action: "proxy".into(),
                    outbound_label: "Stealth Anti-AdBlock Bypass (Proxy-Select)".into(),
                    hop_path: vec!["Device".into(), "Stealth Bypass".into(), "Proxy Pool".into(), target],
                };
            }
            if suffix_set_hit(&target, &self.bait_suffixes).is_some() {
                return RouteSimulationResult {
                    target: target.clone(),
                    matched_rule: "anti-adblock-bait-bypass".into(),
                    rule_source: "adblock_stealth_bypass".into(),
                    action: "proxy".into(),
                    outbound_label: "Stealth Anti-AdBlock Bypass (Proxy-Select)".into(),
                    hop_path: vec!["Device".into(), "Stealth Bypass".into(), "Proxy Pool".into(), target],
                };
            }
            if let Some(d) = suffix_set_hit(&target, &self.block_suffixes)
                .or_else(|| suffix_set_hit(&target, &self.blacklist_suffixes))
            {
                let silent = self.settings.adblock.silent_drop && self.settings.adblock.mode != "strict";
                return RouteSimulationResult {
                    target,
                    matched_rule: format!("DOMAIN-SUFFIX,{d}"),
                    rule_source: "adblock".into(),
                    action: "block".into(),
                    outbound_label: if silent {
                        "REJECT-DROP (Stealth Silent Drop)".into()
                    } else {
                        "REJECT (AdBlock)".into()
                    },
                    hop_path: vec!["Device".into(), "AdBlock Shield".into()],
                };
            }
        }

        // 4. Regional Bypass
        if self.settings.routing_mode == "bypass_local" || self.settings.routing_mode == "rule" {
            let is_priv = target == "localhost"
                || target.ends_with(".local")
                || target.starts_with("127.")
                || target.starts_with("10.")
                || target.starts_with("192.168.");
            let is_reg = (self.settings.masque.region == "ir" && target.ends_with(".ir"))
                || (self.settings.masque.region == "cn" && target.ends_with(".cn"))
                || static_suffix_hit(&target, &self.domestic_suffixes);
            if is_priv || is_reg {
                return RouteSimulationResult {
                    target: target.clone(),
                    matched_rule: if is_priv {
                        "private".into()
                    } else if self.settings.masque.region == "ir" {
                        "geosite:category-ir".into()
                    } else {
                        "geosite:cn".into()
                    },
                    rule_source: "regional_bypass".into(),
                    action: "direct".into(),
                    outbound_label: "Domestic-Direct".into(),
                    hop_path: vec!["Device".into(), "Direct ISP".into(), target],
                };
            }
        }

        // 5. Default Proxy Pool
        let mut hops = vec!["Device".to_string()];
        match self.settings.chain_mode {
            ChainMode::MasqueToLantern
                if self.has_masque && self.settings.include_masque && self.settings.include_lantern =>
            {
                hops.push("Cloudflare MASQUE".into());
                hops.push("Lantern Pool".into());
            }
            ChainMode::LanternToMasque
                if self.has_masque && self.settings.include_masque && self.settings.include_lantern =>
            {
                hops.push("Lantern Entry".into());
                hops.push("Cloudflare MASQUE".into());
            }
            ChainMode::Both
                if self.has_masque && self.settings.include_masque && self.settings.include_lantern =>
            {
                hops.push("Dual-Hop (MASQUE ⇄ Lantern)".into());
            }
            _ => {
                if self.has_masque && self.settings.include_masque {
                    hops.push("Cloudflare MASQUE".into());
                } else if self.settings.include_lantern {
                    hops.push("Lantern Pool".into());
                } else {
                    hops.push("Custom / Direct".into());
                }
            }
        }
        hops.push(target.clone());
        RouteSimulationResult {
            target,
            matched_rule: "MATCH".into(),
            rule_source: "default".into(),
            action: "proxy".into(),
            outbound_label: "Proxy-Select / Mixed-Auto".into(),
            hop_path: hops,
        }
    }

    fn build_pinned_hop_path(&self, target: &str) -> (String, Vec<String>) {
        if self.psiphon_primary || self.psiphon_fallback {
            let mut hops = vec!["Device".to_string()];
            if self.settings.exit_pin.via_masque
                && self.has_masque
                && self.settings.include_masque
                && !self.psiphon_is_local
            {
                hops.push("Cloudflare MASQUE (H2/H3)".into());
            }
            hops.push(self.psiphon_hop.clone());
            hops.push(target.to_string());
            let lbl = if self.settings.exit_pin.strict {
                format!("Pinned-Exit (Strict · Psiphon {})", self.psiphon_region)
            } else {
                format!("Pinned-Exit (Psiphon {})", self.psiphon_region)
            };
            (lbl, hops)
        } else if let Some((ref cc_host, ref full_hop)) = self.exit_label {
            let mut hops = vec!["Device".to_string()];
            if self.settings.exit_pin.via_masque && self.has_masque && self.settings.include_masque {
                hops.push("Cloudflare MASQUE (H2/H3)".into());
            }
            hops.push(full_hop.clone());
            hops.push(target.to_string());
            let lbl = if self.settings.exit_pin.strict {
                format!("Pinned-Exit (Strict · {cc_host})")
            } else {
                format!("Pinned-Exit ({cc_host})")
            };
            (lbl, hops)
        } else {
            (
                "Pinned-Exit (No Google-friendly Lantern server cached)".into(),
                vec![
                    "Device".into(),
                    "⚠️ No Lantern Exit Server Available".into(),
                    target.to_string(),
                ],
            )
        }
    }
}

fn ip_matches_net(ip: std::net::IpAddr, net: std::net::IpAddr, prefix: u8) -> bool {
    match (ip, net) {
        (std::net::IpAddr::V4(a), std::net::IpAddr::V4(b)) => {
            let p = prefix.min(32);
            if p == 0 {
                true
            } else {
                let mask = u32::MAX << (32 - p);
                (u32::from(a) & mask) == (u32::from(b) & mask)
            }
        }
        (std::net::IpAddr::V6(a), std::net::IpAddr::V6(b)) => {
            let p = prefix.min(128);
            if p == 0 {
                true
            } else {
                let mask = u128::MAX << (128 - p);
                (u128::from(a) & mask) == (u128::from(b) & mask)
            }
        }
        _ => false,
    }
}

pub fn simulate_routes_batch(
    targets: &[String],
    settings: &MixedSettings,
    lantern: &LanternPayload,
    has_masque: bool,
) -> Vec<RouteSimulationResult> {
    let engine = CompiledRouteEngine::new(settings, lantern, has_masque);
    targets
        .iter()
        .filter(|t| !t.trim().is_empty())
        .map(|t| engine.simulate_one(t))
        .collect()
}

/// Synthesizes a complete, validated Echelon configuration from plain-language user goals.
pub fn synthesize_goal_profile(
    req: &crate::models::WizardGoalRequest,
    base: &MixedSettings,
) -> (MixedSettings, Vec<String>, String, String, String) {
    let mut s = base.clone();
    let mut applied = Vec::new();
    let goals: HashSet<String> = req
        .goals
        .iter()
        .map(|g| g.trim().to_ascii_lowercase())
        .collect();

    let is_gaming = goals.contains("gaming");
    let is_ai = goals.contains("ai_dev") || goals.contains("ai");
    let is_privacy = goals.contains("privacy");
    let is_streaming = goals.contains("streaming");
    let is_phone = goals.contains("share_phone");

    s.include_masque = true;
    s.include_lantern = true;
    s.include_custom = true;

    if is_gaming {
        s.masque.mode = "h3".into();
        s.masque.l4 = true;
        s.block_quic = false;
        s.tunnel.tun_enabled = true;
        applied.push("Low-Latency QUIC / H3-L4 Gaming Engine".into());
    }
    if is_ai {
        s.exit_pin.enabled = true;
        s.exit_pin.via_masque = true;
        s.tunnel.strict_exit_dns = true;
        s.exit_pin.services = vec!["google".into(), "antigravity".into(), "gemini".into()];
        for dom in ["openai.com", "chatgpt.com", "claude.ai", "anthropic.com", "github.com"] {
            if !s.exit_pin.custom_domains.iter().any(|d| d == dom) {
                s.exit_pin.custom_domains.push(dom.into());
            }
        }
        applied.push("Pinned AI & Dev Exit + Strict Exit DNS".into());
    }
    if is_privacy {
        s.chain_mode = ChainMode::MasqueToLantern;
        s.sni_spoof.enabled = true;
        s.sni_spoof.tls_fragment = true;
        s.sni_spoof.padding_noise = true;
        s.sni_spoof.ech_enabled = true;
        for prov in ["telemetry_spy", "malware_phishing", "cryptominers"] {
            if !s.adblock.providers.iter().any(|p| p == prov) {
                s.adblock.providers.push(prov.into());
            }
        }
        applied.push("Double-Hop Chain + ECH + Tracker/Malware Shield".into());
    }
    if is_streaming {
        s.block_quic = false;
        applied.push("High-Throughput Streaming Profile".into());
    }
    if is_phone || req.target_device == "android" || req.target_device == "ios" {
        s.tunnel.allow_lan = true;
        if req.target_device == "ios" {
            s.output_format = "singbox_std".into();
        } else {
            s.output_format = "clash".into();
        }
        applied.push("Mobile-Ready LAN Sharing & Subscription Format".into());
    }

    let cc = req.country.trim().to_ascii_uppercase();
    if !cc.is_empty() && cc.len() == 2 {
        s.exit_pin.enabled = true;
        s.exit_pin.country = Some(cc.clone());
        s.exit_pin.via_masque = true;
        applied.push(format!("Pinned Exit Country: {cc}"));
    } else if !is_ai {
        s.exit_pin.country = None;
    }

    s.ad_block = req.adblock;
    if req.adblock {
        s.adblock.mode = "stealth".into();
        s.adblock.silent_drop = true;
        s.adblock.anti_adblock_bypass = true;
        s.adblock.dns_stealth_noerror = true;
        if req.direct_domestic && !s.adblock.providers.iter().any(|p| p == "iran_persian_ads") {
            s.adblock.providers.push("iran_persian_ads".into());
        }
        applied.push("Invisible Stealth AdBlock (REJECT-DROP + NOERROR)".into());
    }

    s.routing_mode = if req.direct_domestic {
        applied.push("Domestic Sites & Banking Kept Direct".into());
        "bypass_local".into()
    } else {
        applied.push("Global Tunnel Routing (All Traffic)".into());
        "global".into()
    };

    if req.stealth_shield {
        s.sni_spoof.enabled = true;
        s.sni_spoof.tls_fragment = true;
        s.sni_spoof.utls_fingerprint = "firefox".into();
        s.sni_spoof.apply_to_masque = true;
        s.sni_spoof.apply_to_proxies = true;
        s.sni_spoof.xray_finalmask = true;
        if !is_gaming {
            s.masque.mode = "h2".into();
            s.masque.sni = "chatgpt.com".into();
            s.masque.fingerprint = "firefox".into();
        }
        applied.push("Anti-DPI Stealth Shield (uTLS Firefox + TLS Fragment)".into());
    }

    let rec_tunnel = if req.whole_system || is_gaming {
        "tun".to_string()
    } else {
        "system_proxy".to_string()
    };

    let cc_txt = if cc.is_empty() {
        "Auto Fastest".to_string()
    } else {
        cc.clone()
    };
    let summary_en = format!(
        "Configured {} optimizations · Exit: {} · Tunnel: {}",
        applied.len(),
        cc_txt,
        if rec_tunnel == "tun" { "TUN (Whole System)" } else { "System Proxy" }
    );
    let summary_fa = format!(
        "{} بهینه‌سازی خودکار اعمال شد · خروجی: {} · حالت: {}",
        applied.len(),
        cc_txt,
        if rec_tunnel == "tun" { "TUN (کل سیستم)" } else { "پروکسی سیستم" }
    );

    (s, applied, rec_tunnel, summary_en, summary_fa)
}
