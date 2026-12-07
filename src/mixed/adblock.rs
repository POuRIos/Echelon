use crate::models::{AdBlockSettings, MixedSettings};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashSet;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdBlockProviderInfo {
    pub id: String,
    pub name_en: String,
    pub name_fa: String,
    pub category: String,
    pub clash_url: Option<String>,
    pub clash_format: String,
    pub clash_behavior: String,
    pub singbox_url: Option<String>,
    pub description: String,
}

/// Anti-AdBlock / Consent / Captcha bait domains that should resolve & load cleanly
/// when Stealth Anti-Detection mode is active so websites do not detect an adblocker.
pub const ANTI_ADBLOCK_BAIT_DOMAINS: &[&str] = &[
    "fundingchoicesmessages.google.com",
    "imasdk.googleapis.com",
    "cdn.cookielaw.org",
    "consent.cookiebot.com",
    "consent.trustarc.com",
    "challenges.cloudflare.com",
    "recaptcha.net",
    "hcaptcha.com",
    "static.cloudflareinsights.com",
    "sdk.privacy-center.org",
];

/// Major Persian / Iranian ad & tracker networks.
pub const PERSIAN_AD_DOMAINS: &[&str] = &[
    "yektanet.com",
    "sabavision.com",
    "tapsell.ir",
    "najva.com",
    "mediaad.org",
    "kaprila.com",
    "anetwork.ir",
    "sanjagh.com",
    "adro.co",
    "adtrace.io",
    "magnetadservices.com",
    "adivery.com",
    "adivery.ir",
    "dezh.net",
];

/// OS / Mobile telemetry & spyware endpoints.
pub const TELEMETRY_DOMAINS: &[&str] = &[
    "telemetry.microsoft.com",
    "vortex.data.microsoft.com",
    "data.mistat.xiaomi.com",
    "metrics.icloud.com",
    "app-measurement.com",
];

pub fn provider_catalog() -> Vec<AdBlockProviderInfo> {
    vec![
        AdBlockProviderInfo {
            id: "category_ads".into(),
            name_en: "MetaCubeX Category Ads".into(),
            name_fa: "لیست جامع تبلیغات MetaCubeX".into(),
            category: "ads".into(),
            clash_url: Some("https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/category-ads-all.mrs".into()),
            clash_format: "mrs".into(),
            clash_behavior: "domain".into(),
            singbox_url: Some("https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geosite/category-ads-all.srs".into()),
            description: "Core global ad & tracker geosite ruleset".into(),
        },
        AdBlockProviderInfo {
            id: "adguard".into(),
            name_en: "AdGuard DNS Filter".into(),
            name_fa: "فیلتر AdGuard DNS".into(),
            category: "ads".into(),
            clash_url: Some("https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/adguard.mrs".into()),
            clash_format: "mrs".into(),
            clash_behavior: "domain".into(),
            singbox_url: Some("https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geosite/adguard.srs".into()),
            description: "AdGuard mobile & web tracker protection".into(),
        },
        AdBlockProviderInfo {
            id: "oisd".into(),
            name_en: "OISD Big Blocklist".into(),
            name_fa: "لیست حرفه‌ای OISD Big".into(),
            category: "ads".into(),
            clash_url: Some("https://big.oisd.nl/domainswild2".into()),
            clash_format: "text".into(),
            clash_behavior: "domain".into(),
            singbox_url: Some("https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-adguard.srs".into()),
            description: "Zero-breakage stealth blocklist (212k+ domains)".into(),
        },
        AdBlockProviderInfo {
            id: "hagezi_pro".into(),
            name_en: "HaGeZi Multi PRO".into(),
            name_fa: "فیلتر پیشرفته HaGeZi Multi PRO".into(),
            category: "privacy".into(),
            clash_url: Some("https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/pro-onlydomains.txt".into()),
            clash_format: "text".into(),
            clash_behavior: "domain".into(),
            singbox_url: Some("https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-ads-all.srs".into()),
            description: "Extended ads, telemetry, metrics & scam defense".into(),
        },
        AdBlockProviderInfo {
            id: "iran_persian_ads".into(),
            name_en: "Persian & Iran Ads".into(),
            name_fa: "تبلیغات فارسی و ایرانی (یکتانت/تپسل/صباسل)".into(),
            category: "regional".into(),
            clash_url: Some("https://raw.githubusercontent.com/Chocolate4U/Iran-clash-rules/release/ads.yaml".into()),
            clash_format: "yaml".into(),
            clash_behavior: "domain".into(),
            singbox_url: Some("https://raw.githubusercontent.com/Chocolate4U/Iran-sing-box-rules/rule-set/geosite-ads.srs".into()),
            description: "Persian web/app ad networks & trackers".into(),
        },
        AdBlockProviderInfo {
            id: "telemetry_spy".into(),
            name_en: "Windows & OEM Telemetry".into(),
            name_fa: "تله‌متری و جاسوس‌افزار سیستم‌عامل".into(),
            category: "privacy".into(),
            clash_url: Some("https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/win-spy.mrs".into()),
            clash_format: "mrs".into(),
            clash_behavior: "domain".into(),
            singbox_url: Some("https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geosite/win-spy.srs".into()),
            description: "Blocks background OS telemetry beacons".into(),
        },
        AdBlockProviderInfo {
            id: "malware_phishing".into(),
            name_en: "Malware & Phishing Shield".into(),
            name_fa: "محافظ بدافزار و فیشینگ".into(),
            category: "security".into(),
            clash_url: Some("https://raw.githubusercontent.com/Chocolate4U/Iran-clash-rules/release/malware.yaml".into()),
            clash_format: "yaml".into(),
            clash_behavior: "domain".into(),
            singbox_url: Some("https://raw.githubusercontent.com/Chocolate4U/Iran-sing-box-rules/rule-set/geosite-malware.srs".into()),
            description: "Blocks known malware & phishing domains".into(),
        },
        AdBlockProviderInfo {
            id: "cryptominers".into(),
            name_en: "Cryptominer Blocker".into(),
            name_fa: "ضد استخراج ارز دیجیتال (Cryptojacking)".into(),
            category: "security".into(),
            clash_url: Some("https://raw.githubusercontent.com/Chocolate4U/Iran-clash-rules/release/cryptominers.yaml".into()),
            clash_format: "yaml".into(),
            clash_behavior: "domain".into(),
            singbox_url: Some("https://raw.githubusercontent.com/Chocolate4U/Iran-sing-box-rules/rule-set/geosite-cryptominers.srs".into()),
            description: "Blocks browser & background cryptominers".into(),
        },
        AdBlockProviderInfo {
            id: "loyalsoldier_reject".into(),
            name_en: "Loyalsoldier Reject".into(),
            name_fa: "لیست Reject کلاسیک Loyalsoldier".into(),
            category: "ads".into(),
            clash_url: Some("https://raw.githubusercontent.com/Loyalsoldier/clash-rules/release/reject.txt".into()),
            clash_format: "yaml".into(),
            clash_behavior: "domain".into(),
            singbox_url: None,
            description: "Classic curated ad-reject ruleset".into(),
        },
    ]
}

pub fn stealth_score(s: &AdBlockSettings, enabled: bool) -> u8 {
    if !enabled {
        return 0;
    }
    let mut score: u8 = 0;
    if s.silent_drop && s.mode != "strict" {
        score += 35;
    }
    if s.anti_adblock_bypass && s.mode != "strict" {
        score += 30;
    }
    if s.dns_stealth_noerror && s.mode != "strict" {
        score += 20;
    }
    if !s.providers.is_empty() || !s.custom_lists.is_empty() {
        score += 15;
    }
    score.min(100)
}

pub fn validate_custom_list_url(raw: &str) -> Option<String> {
    let t = raw.trim();
    if !t.starts_with("https://") || t.len() > 512 {
        return None;
    }
    if t.chars()
        .any(|c| c.is_whitespace() || matches!(c, '"' | '\'' | '\\' | '<' | '>' | '\0'))
    {
        return None;
    }
    Some(t.to_string())
}

fn sanitize_domain_entry(raw: &str) -> Option<String> {
    let clean = raw
        .trim()
        .to_ascii_lowercase()
        .trim_start_matches("*.")
        .trim_start_matches('.')
        .trim_end_matches('/')
        .to_string();
    if clean.is_empty()
        || !clean.contains('.')
        || clean
            .chars()
            .any(|c| !(c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_')))
    {
        return None;
    }
    Some(clean)
}

fn collect_bypass_domains(s: &MixedSettings, pin_domains: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let is_covered_by_pin = |dom: &str| {
        pin_domains
            .iter()
            .any(|p| dom == p || dom.ends_with(&format!(".{p}")))
    };

    if s.adblock.anti_adblock_bypass && s.adblock.mode != "strict" {
        for &d in ANTI_ADBLOCK_BAIT_DOMAINS {
            if !is_covered_by_pin(d) && seen.insert(d.to_string()) {
                out.push(d.to_string());
            }
        }
    }
    for raw in &s.adblock.custom_whitelist {
        if let Some(d) = sanitize_domain_entry(raw) {
            if !is_covered_by_pin(&d) && seen.insert(d.clone()) {
                out.push(d);
            }
        }
    }
    out
}

fn active_provider_ids(s: &AdBlockSettings) -> Vec<String> {
    if s.providers.is_empty() {
        vec!["category_ads".into()]
    } else {
        s.providers.clone()
    }
}

/// Returns `(extra_rule_providers_yaml_lines, adblock_rules_yaml_lines, keep_default_category_ads)`.
pub fn build_clash_adblock_parts(
    s: &MixedSettings,
    pin_domains: &[String],
) -> (Vec<String>, Vec<String>, bool) {
    if !s.ad_block {
        return (Vec::new(), Vec::new(), false);
    }

    let catalog = provider_catalog();
    let active = active_provider_ids(&s.adblock);
    let keep_default_category_ads = active.iter().any(|id| id == "category_ads");

    let mut providers_yaml = Vec::new();
    let mut rules_yaml = Vec::new();
    let mut seen_tags: HashSet<String> = ["category-ads-all", "ad_ip"]
        .iter()
        .map(|x| (*x).to_string())
        .collect();

    // 1. Stealth Anti-AdBlock Bait Bypass + Custom Whitelist BEFORE any block rules
    for dom in collect_bypass_domains(s, pin_domains) {
        rules_yaml.push(format!("  - DOMAIN,{dom},Proxy-Select"));
    }

    // 2. Selected Multi-Engine Rule Providers (excluding category_ads which is already in CLASH_TEMPLATE)
    for pid in &active {
        if pid == "category_ads" {
            continue;
        }
        if let Some(info) = catalog.iter().find(|p| p.id == *pid) {
            if let Some(ref url) = info.clash_url {
                let tag = format!("ab_{}", info.id);
                if seen_tags.insert(tag.clone()) {
                    let behavior = info.clash_behavior.as_str();
                    providers_yaml.push(format!(
                        "  {tag}: {{type: http, interval: 86400, behavior: {behavior}, format: {}, path: ./ruleset/{tag}.{}, url: \"{url}\"}}",
                        info.clash_format,
                        if info.clash_format == "yaml" { "yaml" } else if info.clash_format == "text" { "txt" } else { "mrs" }
                    ));
                    rules_yaml.push(format!("  - RULE-SET,{tag},Global-Block"));
                }
            }
        }
    }

    // 3. Extra phishing list when malware_phishing is active
    if active.iter().any(|id| id == "malware_phishing") && seen_tags.insert("ab_phishing".into()) {
        providers_yaml.push(
            "  ab_phishing: {type: http, interval: 86400, behavior: domain, format: yaml, path: ./ruleset/ab_phishing.yaml, url: \"https://raw.githubusercontent.com/Chocolate4U/Iran-clash-rules/release/phishing.yaml\"}".into()
        );
        rules_yaml.push("  - RULE-SET,ab_phishing,Global-Block".into());
    }

    // 4. Custom HTTPS Blocklists
    for (idx, raw_url) in s.adblock.custom_lists.iter().enumerate() {
        if let Some(url) = validate_custom_list_url(raw_url) {
            let tag = format!("ab_custom_{idx}");
            if seen_tags.insert(tag.clone()) {
                let fmt = if url.ends_with(".mrs") {
                    "mrs"
                } else if url.ends_with(".yaml") || url.ends_with(".yml") {
                    "yaml"
                } else {
                    "text"
                };
                let behavior = if fmt == "yaml" { "classical" } else { "domain" };
                providers_yaml.push(format!(
                    "  {tag}: {{type: http, interval: 86400, behavior: {behavior}, format: {fmt}, path: ./ruleset/{tag}.{fmt}, url: \"{url}\"}}"
                ));
                rules_yaml.push(format!("  - RULE-SET,{tag},Global-Block"));
            }
        }
    }

    // 5. Inline Persian Ads & Custom Blacklist domains
    if active.iter().any(|id| id == "iran_persian_ads") {
        for &d in PERSIAN_AD_DOMAINS {
            rules_yaml.push(format!("  - DOMAIN-SUFFIX,{d},Global-Block"));
        }
    }
    for raw in &s.adblock.custom_blacklist {
        if let Some(d) = sanitize_domain_entry(raw) {
            rules_yaml.push(format!("  - DOMAIN-SUFFIX,{d},Global-Block"));
        }
    }

    (providers_yaml, rules_yaml, keep_default_category_ads)
}

/// Returns `(ad_route_rules, ad_rule_sets, ad_dns_rules)` for sing-box.
pub fn build_singbox_adblock_parts(
    s: &MixedSettings,
    main_proxy: &str,
    pin_domains: &[String],
) -> (Vec<Value>, Vec<Value>, Vec<Value>) {
    if !s.ad_block {
        return (Vec::new(), Vec::new(), Vec::new());
    }

    let catalog = provider_catalog();
    let active = active_provider_ids(&s.adblock);
    let mut route_rules = Vec::new();
    let mut rule_sets = Vec::new();
    let mut dns_rules = Vec::new();
    let mut rs_tags: Vec<String> = Vec::new();
    let mut seen_rs = HashSet::new();

    // 1. Stealth Anti-AdBlock Bait Bypass + Custom Whitelist
    let bypasses = collect_bypass_domains(s, pin_domains);
    if !bypasses.is_empty() {
        route_rules.push(json!({
            "domain": bypasses,
            "outbound": main_proxy
        }));
    }

    // 2. Provider SRS rule-sets
    for pid in &active {
        if let Some(info) = catalog.iter().find(|p| p.id == *pid) {
            if let Some(ref url) = info.singbox_url {
                let tag = if pid == "category_ads" {
                    "geosite-category-ads".to_string()
                } else {
                    format!("geosite-ab-{}", info.id)
                };
                if seen_rs.insert(tag.clone()) {
                    rs_tags.push(tag.clone());
                    rule_sets.push(json!({
                        "type": "remote",
                        "tag": tag,
                        "url": url,
                        "update_interval": "24h0m0s",
                        "download_detour": "direct"
                    }));
                }
            }
        }
    }

    if active.iter().any(|id| id == "malware_phishing")
        && seen_rs.insert("geosite-ab-phishing".into())
    {
        rs_tags.push("geosite-ab-phishing".into());
        rule_sets.push(json!({
            "type": "remote",
            "tag": "geosite-ab-phishing",
            "url": "https://raw.githubusercontent.com/Chocolate4U/Iran-sing-box-rules/rule-set/geosite-phishing.srs",
            "update_interval": "24h0m0s",
            "download_detour": "direct"
        }));
    }

    // 3. Reject rule (Silent Drop in stealth/balanced mode)
    let use_drop = s.adblock.silent_drop && s.adblock.mode != "strict";
    let mut inline_domains: Vec<String> = Vec::new();
    if active.iter().any(|id| id == "iran_persian_ads") {
        inline_domains.extend(PERSIAN_AD_DOMAINS.iter().map(|d| (*d).to_string()));
    }
    if active.iter().any(|id| id == "telemetry_spy") {
        inline_domains.extend(TELEMETRY_DOMAINS.iter().map(|d| (*d).to_string()));
    }
    for raw in &s.adblock.custom_blacklist {
        if let Some(d) = sanitize_domain_entry(raw) {
            inline_domains.push(d);
        }
    }

    if !rs_tags.is_empty() {
        let mut rule = serde_json::Map::new();
        rule.insert("rule_set".into(), json!(rs_tags));
        rule.insert("action".into(), json!("reject"));
        if use_drop {
            rule.insert("method".into(), json!("drop"));
        }
        route_rules.push(Value::Object(rule));

        if s.adblock.dns_stealth_noerror && s.adblock.mode != "strict" {
            dns_rules.push(json!({
                "rule_set": rs_tags,
                "action": "predefined",
                "rcode": "NOERROR"
            }));
        }
    }

    if !inline_domains.is_empty() {
        let mut rule = serde_json::Map::new();
        rule.insert("domain_suffix".into(), json!(inline_domains));
        rule.insert("action".into(), json!("reject"));
        if use_drop {
            rule.insert("method".into(), json!("drop"));
        }
        route_rules.push(Value::Object(rule));
    }

    (route_rules, rule_sets, dns_rules)
}

/// Returns `(xray_ad_rules, blackhole_outbound)` for Xray PC / Mobile.
pub fn build_xray_adblock_parts(
    s: &MixedSettings,
    default_proxy_tag: &str,
    pin_domains: &[String],
) -> (Vec<Value>, Value) {
    let silent = s.adblock.silent_drop && s.adblock.mode != "strict";
    let blackhole = if silent {
        json!({ "tag": "block", "protocol": "blackhole", "settings": { "response": { "type": "none" } } })
    } else {
        json!({ "tag": "block", "protocol": "blackhole", "settings": { "response": { "type": "http" } } })
    };

    if !s.ad_block {
        return (Vec::new(), blackhole);
    }

    let mut rules = Vec::new();
    let bypasses = collect_bypass_domains(s, pin_domains);
    if !bypasses.is_empty() {
        let doms: Vec<String> = bypasses.into_iter().map(|d| format!("full:{d}")).collect();
        rules.push(json!({
            "type": "field",
            "domain": doms,
            "outboundTag": default_proxy_tag
        }));
    }

    let active = active_provider_ids(&s.adblock);
    let mut block_doms: Vec<String> = [
        "doubleclick.net",
        "googlesyndication.com",
        "googleadservices.com",
        "adservice.google.com",
        "pagead2.googlesyndication.com",
        "adnxs.com",
        "taboola.com",
        "outbrain.com",
        "criteo.com",
        "scorecardresearch.com",
        "ads.yahoo.com",
        "ads-twitter.com",
        "analytics.tiktok.com",
    ]
    .iter()
    .map(|d| format!("domain:{d}"))
    .collect();
    if active.iter().any(|id| id == "iran_persian_ads") {
        block_doms.extend(PERSIAN_AD_DOMAINS.iter().map(|d| format!("domain:{d}")));
    }
    if active.iter().any(|id| id == "telemetry_spy") {
        block_doms.extend(TELEMETRY_DOMAINS.iter().map(|d| format!("domain:{d}")));
    }
    for raw in &s.adblock.custom_blacklist {
        if let Some(d) = sanitize_domain_entry(raw) {
            block_doms.push(format!("domain:{d}"));
        }
    }
    rules.push(json!({
        "type": "field",
        "domain": block_doms,
        "outboundTag": "block"
    }));

    (rules, blackhole)
}
