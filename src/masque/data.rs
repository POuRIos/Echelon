use crate::models::{LatencyTarget, MasqueSettings};
use rand::{rngs::StdRng, Rng, SeedableRng};
use std::collections::HashMap;

pub const MASQUE_APIS: &[&str] = &[
    "https://masque.configwireguard.workers.dev/",
    "https://masque.configwireguard2.workers.dev/",
    "https://masque.configwireguard3.workers.dev/",
    "https://masque.configwireguard4.workers.dev/",
];

pub const MASQUE_LIST_URL: &str = "https://masque.configwireguard1.workers.dev/api/list";

pub const PORTS: &[&str] = &["443", "8443", "4443", "8095", "500", "1701", "4500"];
pub const H2_VERIFIED_PORTS: &[&str] = &["443", "8443", "4443", "8095", "500", "1701"];
pub const WHITE_HTTPS_PORTS: &[&str] = &["443", "8443", "4443"];
pub const CF_CDN_WHITE_HTTPS_PORTS: &[&str] = &["443", "2053", "2083", "2087", "2096", "8443"];
pub const CF_CDN_WHITE_HTTP_PORTS: &[&str] = &["80", "8080", "8880", "2052", "2082", "2086", "2095"];
pub const AUTO_WHITELIST_SNI: &str = "auto:whitelist";
pub const AUTO_IRAN_WHITE_SNI: &str = "auto:iran_white";
pub const AUTO_OFFICIAL_SNI: &str = "auto:official";
pub const AUTO_PATTNG_SNI: &str = "auto:pattng_bypass";
pub const KNOWN_BAD_MASQUE_SNIS: &[&str] = &["www.amd.com"];

pub const PATTNG_BYPASS_SNIS: &[&str] = &[
    "chatgpt.com",
    "www.chatgpt.com",
    "chat.openai.com",
    "ws.chatgpt.com",
    "android.chat.openai.com",
    "tcr9i.chat.openai.com",
    "openai.com",
    "grok.com",
    "cloudflareinsights.com",
    "chess.com",
    "hcaptcha.com",
    "ilovepdf.com",
    "app.hubspot.com",
    "qaraati.ir",
    "iranva.ir",
    "masterwow.ir",
    "tgju.org",
    "elsevier.com",
    "sciencedirect.com",
    "researchgate.net",
    "scopus.com",
    "tandfonline.com",
    "github.com",
    "npmjs.com",
    "sourceforge.net",
    "speedtest.net",
    "speedtest.org",
    "hyundai.com",
    "verizon.com",
    "yahoo.com",
];
pub const SUFFIX: &str = "MASQUE Nav";
pub const SITE_URL: &str = "https://darknessshade.github.io/Masque-Generator/";
pub const TG_URL: &str = "https://t.me/ConfigWireguard";

pub const OFF4: &[(&str, &str)] = &[("162.159.198.2", "Official"), ("162.159.199.2", "Official")];
pub const OFF6: &[(&str, &str)] = &[
    ("2606:4700:103::2", "Official IPv6"),
    ("2606:4700:104::2", "Official IPv6"),
];

pub const US_ENDPOINTS: &[&str] = &[
    "us.v6.free.bestcf.eu.cc",
    "2602:fc59:b0:64::a29f:c601",
    "2602:fc59:b0:64::a29f:c602",
    "2602:fc59:b0:64::a29f:c701",
    "2602:fc59:b0:64::a29f:c702",
    "2a14:7583:f764:64::a29f:c601",
    "2a14:7583:f764:64::a29f:c602",
    "2a14:7583:f764:64::a29f:c701",
    "2a14:7583:f764:64::a29f:c702",
];

pub const DE_ENDPOINTS: &[&str] = &[
    "de.v6.free.bestcf.eu.cc",
    "2001:67c:2960:6464::a29f:c601",
    "2001:67c:2960:6464::a29f:c602",
    "2001:67c:2960:6464::a29f:c701",
    "2001:67c:2960:6464::a29f:c702",
];

pub const FI_ENDPOINTS: &[&str] = &[
    "fi.v6.free.bestcf.eu.cc",
    "2001:67c:2b0:db32::a29f:c601",
    "2001:67c:2b0:db32::a29f:c602",
    "2001:67c:2b0:db32::a29f:c701",
    "2001:67c:2b0:db32::a29f:c702",
];

pub const BK4_ENDPOINTS: &[&str] = &["masque1.bestcf.eu.cc", "masque2.bestcf.eu.cc"];
pub const BK6_ENDPOINTS: &[&str] = &["masque3.bestcf.eu.cc", "masque4.bestcf.eu.cc"];

pub fn single_endpoints() -> Vec<(String, String)> {
    let mut list = vec![
        ("162.159.198.2".into(), "Official | 162.159.198.2 (primary IPv4)".into()),
        ("162.159.199.2".into(), "Official | 162.159.199.2 (backup IPv4)".into()),
        ("2606:4700:103::2".into(), "Official | 2606:4700:103::2 (primary IPv6)".into()),
        ("2606:4700:104::2".into(), "Official | 2606:4700:104::2 (backup IPv6)".into()),
        ("masque1.bestcf.eu.cc".into(), "Backup | masque1.bestcf.eu.cc (IPv4)".into()),
        ("masque2.bestcf.eu.cc".into(), "Backup | masque2.bestcf.eu.cc (IPv4)".into()),
        ("masque3.bestcf.eu.cc".into(), "Backup | masque3.bestcf.eu.cc (IPv6)".into()),
        ("masque4.bestcf.eu.cc".into(), "Backup | masque4.bestcf.eu.cc (IPv6)".into()),
        ("162.159.198.75".into(), "PattNG | 162.159.198.75 (IPv4 H2)".into()),
    ];
    for s in US_ENDPOINTS {
        list.push(((*s).into(), format!("US | {s}")));
    }
    for s in DE_ENDPOINTS {
        list.push(((*s).into(), format!("Germany | {s}")));
    }
    for s in FI_ENDPOINTS {
        list.push(((*s).into(), format!("Finland | {s}")));
    }
    list
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct SniCatalogItem {
    pub domain: &'static str,
    pub label: &'static str,
    pub category: &'static str,
    pub tier: &'static str,
    pub verified_warp: bool,
}

pub fn sni_catalog() -> Vec<SniCatalogItem> {
    vec![
        // Tier 1: Official Cloudflare MASQUE & Infrastructure
        SniCatalogItem { domain: "consumer-masque.cloudflareclient.com", label: "Official MASQUE · consumer-masque.cloudflareclient.com", category: "Official MASQUE", tier: "official", verified_warp: true },
        SniCatalogItem { domain: "zt-masque.cloudflareclient.com", label: "Official ZeroTrust · zt-masque.cloudflareclient.com", category: "Official MASQUE", tier: "official", verified_warp: true },
        SniCatalogItem { domain: "engage.cloudflareclient.com", label: "Cloudflare WARP Engage · engage.cloudflareclient.com", category: "Official MASQUE", tier: "official", verified_warp: true },
        SniCatalogItem { domain: "speed.cloudflare.com", label: "Cloudflare Speed · speed.cloudflare.com", category: "Official MASQUE", tier: "official", verified_warp: true },
        SniCatalogItem { domain: "one.one.one.one", label: "Cloudflare 1.1.1.1 · one.one.one.one", category: "Official MASQUE", tier: "official", verified_warp: true },
        SniCatalogItem { domain: "cloudflare-dns.com", label: "Cloudflare DoH · cloudflare-dns.com", category: "Official MASQUE", tier: "official", verified_warp: true },
        SniCatalogItem { domain: "cdnjs.cloudflare.com", label: "Cloudflare CDNJS · cdnjs.cloudflare.com", category: "Official MASQUE", tier: "official", verified_warp: true },
        SniCatalogItem { domain: "time.cloudflare.com", label: "Cloudflare Time · time.cloudflare.com", category: "Official MASQUE", tier: "official", verified_warp: true },
        SniCatalogItem { domain: "dash.cloudflare.com", label: "Cloudflare Dash · dash.cloudflare.com", category: "Official MASQUE", tier: "official", verified_warp: true },
        SniCatalogItem { domain: "research.cloudflare.com", label: "Cloudflare Research · research.cloudflare.com", category: "Official MASQUE", tier: "official", verified_warp: true },
        SniCatalogItem { domain: "cloudflare.dev", label: "Cloudflare Workers · cloudflare.dev", category: "Official MASQUE", tier: "official", verified_warp: true },
        SniCatalogItem { domain: "www.cloudflare.com", label: "Cloudflare Main · www.cloudflare.com", category: "Official MASQUE", tier: "official", verified_warp: true },
        // Tier 2: Iran Whitelisted / Unfiltered Domestic & Infrastructure
        SniCatalogItem { domain: "varzesh3.com", label: "Iran White · varzesh3.com (Sports)", category: "Iran Whitelisted", tier: "iran_white", verified_warp: true },
        SniCatalogItem { domain: "digikala.com", label: "Iran White · digikala.com (E-Commerce)", category: "Iran Whitelisted", tier: "iran_white", verified_warp: true },
        SniCatalogItem { domain: "aparat.com", label: "Iran White · aparat.com (Media)", category: "Iran Whitelisted", tier: "iran_white", verified_warp: true },
        SniCatalogItem { domain: "shaparak.ir", label: "Iran White · shaparak.ir (Banking)", category: "Iran Whitelisted", tier: "iran_white", verified_warp: true },
        SniCatalogItem { domain: "snapp.ir", label: "Iran White · snapp.ir (Transport)", category: "Iran Whitelisted", tier: "iran_white", verified_warp: true },
        SniCatalogItem { domain: "divar.ir", label: "Iran White · divar.ir (Classifieds)", category: "Iran Whitelisted", tier: "iran_white", verified_warp: true },
        SniCatalogItem { domain: "torob.com", label: "Iran White · torob.com (Shopping)", category: "Iran Whitelisted", tier: "iran_white", verified_warp: true },
        SniCatalogItem { domain: "bale.ai", label: "Iran White · bale.ai (Messenger)", category: "Iran Whitelisted", tier: "iran_white", verified_warp: true },
        SniCatalogItem { domain: "arvancloud.ir", label: "Iran White · arvancloud.ir (Domestic CDN)", category: "Iran Whitelisted", tier: "iran_white", verified_warp: true },
        SniCatalogItem { domain: "rubika.ir", label: "Iran White · rubika.ir (Domestic)", category: "Iran Whitelisted", tier: "iran_white", verified_warp: true },
        SniCatalogItem { domain: "cafebazaar.ir", label: "Iran White · cafebazaar.ir (App Store)", category: "Iran Whitelisted", tier: "iran_white", verified_warp: true },
        SniCatalogItem { domain: "alibaba.ir", label: "Iran White · alibaba.ir (Travel)", category: "Iran Whitelisted", tier: "iran_white", verified_warp: true },
        SniCatalogItem { domain: "soft98.ir", label: "Iran White · soft98.ir (Software)", category: "Iran Whitelisted", tier: "iran_white", verified_warp: true },
        SniCatalogItem { domain: "my.gov.ir", label: "Iran White · my.gov.ir (Gov Portal)", category: "Iran Whitelisted", tier: "iran_white", verified_warp: true },
        SniCatalogItem { domain: "bmi.ir", label: "Iran White · bmi.ir (Bank Melli)", category: "Iran Whitelisted", tier: "iran_white", verified_warp: true },
        SniCatalogItem { domain: "irancell.ir", label: "Iran White · irancell.ir (ISP)", category: "Iran Whitelisted", tier: "iran_white", verified_warp: true },
        SniCatalogItem { domain: "mci.ir", label: "Iran White · mci.ir (Hamrah Aval)", category: "Iran Whitelisted", tier: "iran_white", verified_warp: true },
        SniCatalogItem { domain: "shatel.ir", label: "Iran White · shatel.ir (ISP)", category: "Iran Whitelisted", tier: "iran_white", verified_warp: true },
        SniCatalogItem { domain: "nobitex.ir", label: "Iran White · nobitex.ir (Exchange)", category: "Iran Whitelisted", tier: "iran_white", verified_warp: true },
        SniCatalogItem { domain: "zula.ir", label: "Iran White · zula.ir (Gaming)", category: "Iran Whitelisted", tier: "iran_white", verified_warp: true },
        // Tier 3: Global Whitelisted / Essential Tech & CDN
        SniCatalogItem { domain: "www.nvidia.com", label: "Global White · www.nvidia.com", category: "Global Whitelisted", tier: "global_white", verified_warp: true },
        SniCatalogItem { domain: "www.deepseek.com", label: "Global White · www.deepseek.com", category: "Global Whitelisted", tier: "global_white", verified_warp: true },
        SniCatalogItem { domain: "www.apple.com", label: "Global White · www.apple.com", category: "Global Whitelisted", tier: "global_white", verified_warp: true },
        SniCatalogItem { domain: "www.microsoft.com", label: "Global White · www.microsoft.com", category: "Global Whitelisted", tier: "global_white", verified_warp: true },
        SniCatalogItem { domain: "store.steampowered.com", label: "Global White · store.steampowered.com", category: "Global Whitelisted", tier: "global_white", verified_warp: true },
        SniCatalogItem { domain: "repo.steampowered.com", label: "Global White · repo.steampowered.com", category: "Global Whitelisted", tier: "global_white", verified_warp: true },
        SniCatalogItem { domain: "www.intel.com", label: "Global White · www.intel.com", category: "Global Whitelisted", tier: "global_white", verified_warp: true },
        SniCatalogItem { domain: "www.samsung.com", label: "Global White · www.samsung.com", category: "Global Whitelisted", tier: "global_white", verified_warp: true },
        SniCatalogItem { domain: "www.oracle.com", label: "Global White · www.oracle.com", category: "Global Whitelisted", tier: "global_white", verified_warp: true },
        SniCatalogItem { domain: "www.cisco.com", label: "Global White · www.cisco.com", category: "Global Whitelisted", tier: "global_white", verified_warp: true },
        SniCatalogItem { domain: "www.kimi.ai", label: "Global White · www.kimi.ai", category: "Global Whitelisted", tier: "global_white", verified_warp: true },
        SniCatalogItem { domain: "cdn.jsdelivr.net", label: "Global White · cdn.jsdelivr.net", category: "Global Whitelisted", tier: "global_white", verified_warp: true },
        SniCatalogItem { domain: "www.speedtest.net", label: "Global White · www.speedtest.net", category: "Global Whitelisted", tier: "global_white", verified_warp: true },
        SniCatalogItem { domain: "www.visa.com", label: "Global White · www.visa.com", category: "Global Whitelisted", tier: "global_white", verified_warp: true },
        SniCatalogItem { domain: "www.ox.ac.uk", label: "Global White · www.ox.ac.uk", category: "Global Whitelisted", tier: "global_white", verified_warp: true },
        SniCatalogItem { domain: "www.mit.edu", label: "Global White · www.mit.edu", category: "Global Whitelisted", tier: "global_white", verified_warp: true },
        SniCatalogItem { domain: "www.stanford.edu", label: "Global White · www.stanford.edu", category: "Global Whitelisted", tier: "global_white", verified_warp: true },
        // Tier 4: PattNG Anti-Filter Bypass SNIs (ChatGPT / OpenAI / Grok / Academic / Tech / IR)
        SniCatalogItem { domain: "chatgpt.com", label: "PattNG Bypass · chatgpt.com", category: "PattNG Anti-Filter Bypass", tier: "pattng_bypass", verified_warp: true },
        SniCatalogItem { domain: "www.chatgpt.com", label: "PattNG Bypass · www.chatgpt.com", category: "PattNG Anti-Filter Bypass", tier: "pattng_bypass", verified_warp: true },
        SniCatalogItem { domain: "chat.openai.com", label: "PattNG Bypass · chat.openai.com", category: "PattNG Anti-Filter Bypass", tier: "pattng_bypass", verified_warp: true },
        SniCatalogItem { domain: "ws.chatgpt.com", label: "PattNG Bypass · ws.chatgpt.com", category: "PattNG Anti-Filter Bypass", tier: "pattng_bypass", verified_warp: true },
        SniCatalogItem { domain: "android.chat.openai.com", label: "PattNG Bypass · android.chat.openai.com", category: "PattNG Anti-Filter Bypass", tier: "pattng_bypass", verified_warp: true },
        SniCatalogItem { domain: "tcr9i.chat.openai.com", label: "PattNG Bypass · tcr9i.chat.openai.com", category: "PattNG Anti-Filter Bypass", tier: "pattng_bypass", verified_warp: true },
        SniCatalogItem { domain: "openai.com", label: "PattNG Bypass · openai.com", category: "PattNG Anti-Filter Bypass", tier: "pattng_bypass", verified_warp: true },
        SniCatalogItem { domain: "grok.com", label: "PattNG Bypass · grok.com", category: "PattNG Anti-Filter Bypass", tier: "pattng_bypass", verified_warp: true },
        SniCatalogItem { domain: "cloudflareinsights.com", label: "PattNG Bypass · cloudflareinsights.com", category: "PattNG Anti-Filter Bypass", tier: "pattng_bypass", verified_warp: true },
        SniCatalogItem { domain: "chess.com", label: "PattNG Bypass · chess.com", category: "PattNG Anti-Filter Bypass", tier: "pattng_bypass", verified_warp: true },
        SniCatalogItem { domain: "hcaptcha.com", label: "PattNG Bypass · hcaptcha.com", category: "PattNG Anti-Filter Bypass", tier: "pattng_bypass", verified_warp: true },
        SniCatalogItem { domain: "ilovepdf.com", label: "PattNG Bypass · ilovepdf.com", category: "PattNG Anti-Filter Bypass", tier: "pattng_bypass", verified_warp: true },
        SniCatalogItem { domain: "app.hubspot.com", label: "PattNG Bypass · app.hubspot.com", category: "PattNG Anti-Filter Bypass", tier: "pattng_bypass", verified_warp: true },
        SniCatalogItem { domain: "qaraati.ir", label: "PattNG Bypass · qaraati.ir", category: "PattNG Anti-Filter Bypass", tier: "pattng_bypass", verified_warp: true },
        SniCatalogItem { domain: "iranva.ir", label: "PattNG Bypass · iranva.ir", category: "PattNG Anti-Filter Bypass", tier: "pattng_bypass", verified_warp: true },
        SniCatalogItem { domain: "masterwow.ir", label: "PattNG Bypass · masterwow.ir", category: "PattNG Anti-Filter Bypass", tier: "pattng_bypass", verified_warp: true },
        SniCatalogItem { domain: "elsevier.com", label: "PattNG Bypass · elsevier.com", category: "PattNG Anti-Filter Bypass", tier: "pattng_bypass", verified_warp: true },
        SniCatalogItem { domain: "sciencedirect.com", label: "PattNG Bypass · sciencedirect.com", category: "PattNG Anti-Filter Bypass", tier: "pattng_bypass", verified_warp: true },
        SniCatalogItem { domain: "researchgate.net", label: "PattNG Bypass · researchgate.net", category: "PattNG Anti-Filter Bypass", tier: "pattng_bypass", verified_warp: true },
        SniCatalogItem { domain: "scopus.com", label: "PattNG Bypass · scopus.com", category: "PattNG Anti-Filter Bypass", tier: "pattng_bypass", verified_warp: true },
        SniCatalogItem { domain: "tandfonline.com", label: "PattNG Bypass · tandfonline.com", category: "PattNG Anti-Filter Bypass", tier: "pattng_bypass", verified_warp: true },
        SniCatalogItem { domain: "github.com", label: "PattNG Bypass · github.com", category: "PattNG Anti-Filter Bypass", tier: "pattng_bypass", verified_warp: true },
        SniCatalogItem { domain: "npmjs.com", label: "PattNG Bypass · npmjs.com", category: "PattNG Anti-Filter Bypass", tier: "pattng_bypass", verified_warp: true },
        SniCatalogItem { domain: "sourceforge.net", label: "PattNG Bypass · sourceforge.net", category: "PattNG Anti-Filter Bypass", tier: "pattng_bypass", verified_warp: true },
        SniCatalogItem { domain: "speedtest.net", label: "PattNG Bypass · speedtest.net", category: "PattNG Anti-Filter Bypass", tier: "pattng_bypass", verified_warp: true },
        SniCatalogItem { domain: "speedtest.org", label: "PattNG Bypass · speedtest.org", category: "PattNG Anti-Filter Bypass", tier: "pattng_bypass", verified_warp: true },
        SniCatalogItem { domain: "hyundai.com", label: "PattNG Bypass · hyundai.com", category: "PattNG Anti-Filter Bypass", tier: "pattng_bypass", verified_warp: true },
        SniCatalogItem { domain: "verizon.com", label: "PattNG Bypass · verizon.com", category: "PattNG Anti-Filter Bypass", tier: "pattng_bypass", verified_warp: true },
        SniCatalogItem { domain: "yahoo.com", label: "PattNG Bypass · yahoo.com", category: "PattNG Anti-Filter Bypass", tier: "pattng_bypass", verified_warp: true },
    ]
}

pub fn is_verified_white_sni(sni: &str) -> bool {
    let low = sni.trim().to_ascii_lowercase();
    if low.is_empty() {
        return false;
    }
    if matches!(
        low.as_str(),
        "auto:whitelist" | "auto:iran_white" | "auto:official" | "auto:pattng_bypass"
    ) || low.ends_with("cloudflareclient.com")
    {
        return true;
    }
    sni_catalog().iter().any(|item| item.domain.eq_ignore_ascii_case(&low))
}

pub const SNIS: &[(&str, &str)] = &[
    ("consumer-masque.cloudflareclient.com", "Official MASQUE | consumer-masque.cloudflareclient.com (Recommended)"),
    ("zt-masque.cloudflareclient.com", "Official ZeroTrust | zt-masque.cloudflareclient.com"),
    ("auto:pattng_bypass", "Auto-Rotate | PattNG Anti-Filter Bypass (ChatGPT / OpenAI / Grok / Qaraati)"),
    ("chatgpt.com", "PattNG Bypass | chatgpt.com (Recommended H2)"),
    ("chat.openai.com", "PattNG Bypass | chat.openai.com"),
    ("openai.com", "PattNG Bypass | openai.com"),
    ("grok.com", "PattNG Bypass | grok.com"),
    ("cloudflareinsights.com", "PattNG Bypass | cloudflareinsights.com"),
    ("chess.com", "PattNG Bypass | chess.com"),
    ("qaraati.ir", "PattNG Bypass | qaraati.ir"),
    ("iranva.ir", "PattNG Bypass | iranva.ir"),
    ("masterwow.ir", "PattNG Bypass | masterwow.ir"),
    ("ilovepdf.com", "PattNG Bypass | ilovepdf.com"),
    ("hcaptcha.com", "PattNG Bypass | hcaptcha.com"),
    ("elsevier.com", "PattNG Bypass | elsevier.com"),
    ("github.com", "PattNG Bypass | github.com"),
    ("speedtest.net", "PattNG Bypass | speedtest.net"),
    ("auto:whitelist", "Auto-Rotate | Whitelist Mix (Official + Iran + Global)"),
    ("auto:iran_white", "Auto-Rotate | Iran Whitelisted (Varzesh3 / Digikala / Shaparak / Aparat)"),
    ("auto:official", "Auto-Rotate | Official Cloudflare MASQUE Pool"),
    ("engage.cloudflareclient.com", "Official WARP | engage.cloudflareclient.com"),
    ("speed.cloudflare.com", "Official CF | speed.cloudflare.com"),
    ("one.one.one.one", "Official CF | one.one.one.one"),
    ("cloudflare-dns.com", "Official CF | cloudflare-dns.com"),
    ("cdnjs.cloudflare.com", "Official CF | cdnjs.cloudflare.com"),
    ("varzesh3.com", "Iran White | varzesh3.com"),
    ("digikala.com", "Iran White | digikala.com"),
    ("aparat.com", "Iran White | aparat.com"),
    ("shaparak.ir", "Iran White | shaparak.ir"),
    ("snapp.ir", "Iran White | snapp.ir"),
    ("divar.ir", "Iran White | divar.ir"),
    ("torob.com", "Iran White | torob.com"),
    ("bale.ai", "Iran White | bale.ai"),
    ("arvancloud.ir", "Iran White | arvancloud.ir"),
    ("my.gov.ir", "Iran White | my.gov.ir"),
    ("www.nvidia.com", "Global White | www.nvidia.com"),
    ("www.deepseek.com", "Global White | www.deepseek.com"),
    ("www.apple.com", "Global White | www.apple.com"),
    ("www.microsoft.com", "Global White | www.microsoft.com"),
    ("store.steampowered.com", "Global White | store.steampowered.com"),
    ("repo.steampowered.com", "Global White | repo.steampowered.com"),
    ("cdn.jsdelivr.net", "Global White | cdn.jsdelivr.net"),
    ("www.speedtest.net", "Global White | www.speedtest.net"),
    ("www.cloudflare.com", "Cloudflare | www.cloudflare.com"),
    ("tgju.org", "TGJU | tgju.org (Legacy — use Official or Iran White)"),
];

pub const DNSES: &[(&str, &str)] = &[
    ("1.1.1.1, 8.8.8.8", "Cloudflare + Google | 1.1.1.1, 8.8.8.8 (default)"),
    ("1.1.1.1, 8.8.8.8, 2606:4700:4700::1111, 2001:4860:4860::8888", "Cloudflare + Google IPv4 + IPv6"),
    ("1.1.1.1, 2606:4700:4700::1111", "Cloudflare IPv4 + IPv6"),
    ("1.1.1.1", "Cloudflare | 1.1.1.1"),
    ("8.8.8.8", "Google | 8.8.8.8"),
    ("9.9.9.9", "Quad9 | 9.9.9.9"),
    ("1.1.1.1, 9.9.9.9", "Cloudflare + Quad9 | 1.1.1.1, 9.9.9.9"),
    ("1.1.1.1, 1.0.0.1", "Cloudflare primary + backup | 1.1.1.1, 1.0.0.1"),
    ("1.1.1.1, 8.8.8.8, 9.9.9.9", "All three | 1.1.1.1, 8.8.8.8, 9.9.9.9"),
    ("1.0.0.1", "Cloudflare (backup) | 1.0.0.1"),
    ("8.8.4.4", "Google (backup) | 8.8.4.4"),
    ("149.112.112.112", "Quad9 (backup) | 149.112.112.112"),
    ("2606:4700:4700::1111", "Cloudflare IPv6 | 2606:4700:4700::1111"),
    ("2001:4860:4860::8888", "Google IPv6 | 2001:4860:4860::8888"),
];

pub fn geo_source_urls(key: &str) -> Vec<(&'static str, &'static str)> {
    match key {
        "loyalsoldier" => vec![
            ("geoip", "https://cdn.jsdelivr.net/gh/Loyalsoldier/v2ray-rules-dat@release/geoip.dat"),
            ("geosite", "https://cdn.jsdelivr.net/gh/Loyalsoldier/v2ray-rules-dat@release/geosite.dat"),
        ],
        "metacubex" => vec![
            ("geoip", "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/geoip-lite.dat"),
            ("geosite", "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/geosite.dat"),
        ],
        "dustinwin" => vec![
            ("geoip", "https://cdn.jsdelivr.net/gh/DustinWin/ruleset_geodata@mihomo-geodata/geoip-lite.dat"),
            ("geosite", "https://cdn.jsdelivr.net/gh/DustinWin/ruleset_geodata@mihomo-geodata/geosite.dat"),
        ],
        "metacubexFull" => vec![
            ("geoip", "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/geoip.dat"),
            ("geosite", "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/geosite.dat"),
            ("mmdb", "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/country-lite.mmdb"),
            ("asn", "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/GeoLite2-ASN.mmdb"),
        ],
        "loyalsoldierGithub" => vec![
            ("geoip", "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat"),
            ("geosite", "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat"),
        ],
        _ => vec![
            // metacubexIr (default)
            ("geoip", "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/geoip.dat"),
            ("geosite", "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/geosite.dat"),
        ],
    }
}

#[derive(Debug, Clone)]
pub struct MasqueNode {
    pub server: String,
    pub port: String,
    pub prefix: String,
    pub suffix: String,
}

impl MasqueNode {
    pub fn is_v6(&self) -> bool {
        self.server.contains(':') || self.prefix.to_ascii_lowercase().contains("ipv6")
    }

    pub fn host_bracketed(&self) -> String {
        if self.server.contains(':') {
            format!("[{}]", self.server)
        } else {
            self.server.clone()
        }
    }

    pub fn with_flag_prefix(&self) -> String {
        if self.prefix.starts_with("US") {
            self.prefix.replacen("US", "US 🇺🇸", 1)
        } else if self.prefix.starts_with("Germany") {
            self.prefix.replacen("Germany", "Germany 🇩🇪", 1)
        } else if self.prefix.starts_with("Finland") {
            self.prefix.replacen("Finland", "Finland 🇫🇮", 1)
        } else {
            self.prefix.clone()
        }
    }

    pub fn tag(&self, mode: &str) -> String {
        format!(
            "{} | {} | {} | {} | {}",
            mode.to_ascii_uppercase(),
            self.with_flag_prefix(),
            self.server,
            self.port,
            self.suffix
        )
    }

    pub fn clash_name(&self) -> String {
        format!(
            "{} | {} | {} | {}",
            self.with_flag_prefix(),
            self.server,
            self.port,
            self.suffix
        )
    }
}

pub fn is_combined_endpoint(ep: &str) -> bool {
    matches!(
        ep,
        "rnd4" | "rnd6" | "rnd" | "all" | "all6" | "all3" | "all2" | "zerotrust"
    )
}

fn diversify(list: Vec<MasqueNode>) -> Vec<MasqueNode> {
    let mut by_server: Vec<(String, Vec<MasqueNode>)> = Vec::new();
    let mut index_map: HashMap<String, usize> = HashMap::new();
    for item in list {
        if let Some(&idx) = index_map.get(&item.server) {
            by_server[idx].1.push(item);
        } else {
            let idx = by_server.len();
            index_map.insert(item.server.clone(), idx);
            by_server.push((item.server.clone(), vec![item]));
        }
    }
    let total: usize = by_server.iter().map(|(_, v)| v.len()).sum();
    let mut out = Vec::with_capacity(total);
    let mut r = 0usize;
    while out.len() < total {
        let mut pushed = false;
        for (_, group) in &by_server {
            if let Some(node) = group.get(r) {
                out.push(node.clone());
                pushed = true;
            }
        }
        if !pushed {
            break;
        }
        r += 1;
    }
    out
}

pub fn resolve_nodes(settings: &MasqueSettings) -> Vec<MasqueNode> {
    let n = settings.count.clamp(1, 10);

    if !settings.pinned_endpoints.is_empty() {
        return settings
            .pinned_endpoints
            .iter()
            .take(n)
            .map(|p| MasqueNode {
                server: p.server.clone(),
                port: p.port.clone(),
                prefix: if p.prefix.trim().is_empty() {
                    "Pinned Clean".into()
                } else {
                    p.prefix.clone()
                },
                suffix: SUFFIX.into(),
            })
            .collect();
    }

    let ep = settings.endpoint.as_str();
    let port_sel = settings.port.as_str();
    let seed = if settings.random_seed != 0 {
        settings.random_seed
    } else {
        0x5EED_CAFE_1234_5678
    };
    let mut rng = StdRng::seed_from_u64(seed);

    if matches!(ep, "rnd" | "rnd4" | "rnd6") {
        let has_v4 = matches!(ep, "rnd" | "rnd4");
        let has_v6 = matches!(ep, "rnd" | "rnd6");
        let a = if has_v4 && has_v6 {
            n.div_ceil(2)
        } else if has_v4 {
            n
        } else {
            0
        };
        let b = n - a;
        let mut used = std::collections::HashSet::new();
        let mut out = Vec::with_capacity(n);

        let active_ports = if settings.mode == "h2" {
            H2_VERIFIED_PORTS
        } else {
            PORTS
        };
        let pick_port = |rng: &mut StdRng| -> String {
            if port_sel == "white" {
                WHITE_HTTPS_PORTS[rng.gen_range(0..WHITE_HTTPS_PORTS.len())].to_string()
            } else if port_sel == "random" {
                active_ports[rng.gen_range(0..active_ports.len())].to_string()
            } else {
                port_sel.to_string()
            }
        };

        for _ in 0..a {
            for _ in 0..1000 {
                let server = format!("162.159.198.{}", rng.gen_range(1..=254));
                if used.insert(server.clone()) {
                    out.push(MasqueNode {
                        server,
                        port: pick_port(&mut rng),
                        prefix: "Official".into(),
                        suffix: SUFFIX.into(),
                    });
                    break;
                }
            }
        }
        for _ in 0..b {
            for _ in 0..1000 {
                let server = format!(
                    "2606:4700:103:0:{:x}:{:x}:{:x}:{:x}",
                    rng.gen_range(0..=65535u16),
                    rng.gen_range(0..=65535u16),
                    rng.gen_range(0..=65535u16),
                    rng.gen_range(0..=65535u16)
                );
                if used.insert(server.clone()) {
                    out.push(MasqueNode {
                        server,
                        port: pick_port(&mut rng),
                        prefix: "Official IPv6".into(),
                        suffix: SUFFIX.into(),
                    });
                    break;
                }
            }
        }
        return out;
    }

    let active_ports = if settings.mode == "h2" {
        H2_VERIFIED_PORTS
    } else {
        PORTS
    };
    let mut all = Vec::new();
    let push_ranged = |all: &mut Vec<MasqueNode>, port_sel: &str, server: &str, prefix: &str| {
        if port_sel == "white" {
            for p in WHITE_HTTPS_PORTS {
                all.push(MasqueNode {
                    server: server.to_string(),
                    port: (*p).to_string(),
                    prefix: prefix.to_string(),
                    suffix: SUFFIX.into(),
                });
            }
        } else if port_sel == "random" {
            for p in active_ports {
                all.push(MasqueNode {
                    server: server.to_string(),
                    port: (*p).to_string(),
                    prefix: prefix.to_string(),
                    suffix: SUFFIX.into(),
                });
            }
        } else {
            all.push(MasqueNode {
                server: server.to_string(),
                port: port_sel.to_string(),
                prefix: prefix.to_string(),
                suffix: SUFFIX.into(),
            });
        }
    };
    fn push_fixed(all: &mut Vec<MasqueNode>, server: &str, port: &str, prefix: &str) {
        all.push(MasqueNode {
            server: server.to_string(),
            port: port.to_string(),
            prefix: prefix.to_string(),
            suffix: SUFFIX.into(),
        });
    }

    match ep {
        "all" => {
            for (s, p) in OFF4.iter().chain(OFF6.iter()) {
                push_ranged(&mut all, port_sel, s, p);
            }
            for s in US_ENDPOINTS {
                push_fixed(&mut all, s, "443", "US IPv6");
            }
            for s in DE_ENDPOINTS {
                push_fixed(&mut all, s, "443", "Germany IPv6");
            }
            for s in FI_ENDPOINTS {
                push_fixed(&mut all, s, "443", "Finland IPv6");
            }
            for s in BK4_ENDPOINTS {
                push_fixed(&mut all, s, "443", "Backup");
            }
            for s in BK6_ENDPOINTS {
                push_fixed(&mut all, s, "443", "Backup IPv6");
            }
        }
        "all6" => {
            for (s, p) in OFF6 {
                push_ranged(&mut all, port_sel, s, p);
            }
            for s in US_ENDPOINTS {
                push_fixed(&mut all, s, "443", "US IPv6");
            }
            for s in DE_ENDPOINTS {
                push_fixed(&mut all, s, "443", "Germany IPv6");
            }
            for s in FI_ENDPOINTS {
                push_fixed(&mut all, s, "443", "Finland IPv6");
            }
            for s in BK6_ENDPOINTS {
                push_fixed(&mut all, s, "443", "Backup IPv6");
            }
        }
        "all3" => {
            for (s, p) in OFF4 {
                push_ranged(&mut all, port_sel, s, p);
            }
        }
        "all2" => {
            for (s, p) in OFF4 {
                push_ranged(&mut all, port_sel, s, p);
            }
            for s in BK4_ENDPOINTS {
                push_fixed(&mut all, s, "443", "Backup");
            }
        }
        "zerotrust" => {
            push_ranged(&mut all, port_sel, "162.159.197.2", "Official");
            push_fixed(&mut all, "43.129.179.241", "8443", "Hong Kong");
            push_fixed(&mut all, "152.175.4.12", "65535", "Hong Kong");
            push_fixed(&mut all, "151.242.164.2", "65534", "Japan");
            push_fixed(&mut all, "158.101.89.186", "443", "Japan");
            push_fixed(&mut all, "45.87.102.254", "65535", "Hong Kong");
            for s in [
                "us.v6.zt.bestcf.eu.cc",
                "2602:fc59:b0:64::a29f:c501",
                "2602:fc59:b0:64::a29f:c502",
            ] {
                push_fixed(&mut all, s, "443", "US IPv6");
            }
            for s in [
                "de.v6.zt.bestcf.eu.cc",
                "2001:67c:2960:6464::a29f:c501",
                "2001:67c:2960:6464::a29f:c502",
            ] {
                push_fixed(&mut all, s, "443", "Germany IPv6");
            }
            for s in [
                "fi.v6.zt.bestcf.eu.cc",
                "2001:67c:2b0:db32::a29f:c501",
                "2001:67c:2b0:db32::a29f:c502",
            ] {
                push_fixed(&mut all, s, "443", "Finland IPv6");
            }
            for p in ["8095", "443", "8443", "4443"] {
                push_fixed(&mut all, "2606:4700:102::2", p, "Official IPv6");
            }
        }
        single => {
            let prefix = if OFF4.iter().any(|(s, _)| *s == single) {
                "Official"
            } else if OFF6.iter().any(|(s, _)| *s == single) {
                "Official IPv6"
            } else if BK4_ENDPOINTS.contains(&single) {
                "Backup"
            } else if BK6_ENDPOINTS.contains(&single) {
                "Backup IPv6"
            } else if US_ENDPOINTS.contains(&single) {
                "US IPv6"
            } else if DE_ENDPOINTS.contains(&single) {
                "Germany IPv6"
            } else if FI_ENDPOINTS.contains(&single) {
                "Finland IPv6"
            } else {
                "MASQUE"
            };
            push_ranged(&mut all, port_sel, single, prefix);
        }
    }

    let v4 = diversify(all.iter().filter(|x| !x.is_v6()).cloned().collect());
    let v6 = diversify(all.iter().filter(|x| x.is_v6()).cloned().collect());

    if v4.is_empty() || v6.is_empty() {
        return if v4.is_empty() { v6 } else { v4 }
            .into_iter()
            .take(n)
            .collect();
    }

    let mut a = n.div_ceil(2);
    let mut b = n - a;
    if a > v4.len() {
        b += a - v4.len();
        a = v4.len();
    }
    if b > v6.len() {
        a += b - v6.len();
        b = v6.len();
    }
    v4.into_iter()
        .take(a)
        .chain(v6.into_iter().take(b))
        .collect()
}

pub fn sni_for_index(base_sni: &str, idx: usize, _total: usize) -> String {
    let trimmed = base_sni.trim();
    match trimmed {
        "" => "consumer-masque.cloudflareclient.com".to_string(),
        AUTO_WHITELIST_SNI => {
            const POOL: &[&str] = &[
                "consumer-masque.cloudflareclient.com",
                "varzesh3.com",
                "speed.cloudflare.com",
                "digikala.com",
                "zt-masque.cloudflareclient.com",
                "aparat.com",
                "www.nvidia.com",
                "shaparak.ir",
                "www.deepseek.com",
                "one.one.one.one",
            ];
            POOL[idx % POOL.len()].to_string()
        }
        AUTO_IRAN_WHITE_SNI => {
            const POOL: &[&str] = &[
                "varzesh3.com",
                "digikala.com",
                "aparat.com",
                "shaparak.ir",
                "snapp.ir",
                "divar.ir",
                "torob.com",
                "bale.ai",
                "arvancloud.ir",
                "my.gov.ir",
            ];
            POOL[idx % POOL.len()].to_string()
        }
        AUTO_OFFICIAL_SNI => {
            const POOL: &[&str] = &[
                "consumer-masque.cloudflareclient.com",
                "zt-masque.cloudflareclient.com",
                "engage.cloudflareclient.com",
                "speed.cloudflare.com",
                "one.one.one.one",
                "cloudflare-dns.com",
            ];
            POOL[idx % POOL.len()].to_string()
        }
        AUTO_PATTNG_SNI => {
            const POOL: &[&str] = &[
                "chatgpt.com",
                "www.chatgpt.com",
                "chat.openai.com",
                "openai.com",
                "grok.com",
                "cloudflareinsights.com",
                "chess.com",
                "qaraati.ir",
                "iranva.ir",
                "ilovepdf.com",
                "elsevier.com",
                "github.com",
                "speedtest.net",
                "hcaptcha.com",
            ];
            POOL[idx % POOL.len()].to_string()
        }
        _ => trimmed.to_string(),
    }
}

pub fn pem_body(v: &str) -> String {
    let mut out = String::with_capacity(v.len());
    for line in v.lines() {
        let t = line.trim();
        if t.starts_with("-----BEGIN ") || t.starts_with("-----END ") {
            continue;
        }
        out.push_str(t);
    }
    out.chars().filter(|c| !c.is_whitespace()).collect()
}

pub fn format_ec_pem(raw_b64: &str) -> String {
    let body = pem_body(raw_b64);
    let label = if body.starts_with("MHcCAQEE") {
        "EC PRIVATE KEY"
    } else {
        "PRIVATE KEY"
    };
    let mut wrapped = String::new();
    for (i, ch) in body.chars().enumerate() {
        if i > 0 && i % 64 == 0 {
            wrapped.push('\n');
        }
        wrapped.push(ch);
    }
    format!("-----BEGIN {label}-----\n{wrapped}\n-----END {label}-----\n")
}

pub fn generate_masque_scan_candidates(include_v6: bool, mode: &str) -> Vec<LatencyTarget> {
    let mut rng = rand::thread_rng();
    let mut targets = Vec::with_capacity(32);
    let mut seen = std::collections::HashSet::new();

    let transport = if mode == "h3" { "udp" } else { "tcp" };

    // Official primary + backup IPv4 across verified white HTTPS + MASQUE ports
    for (host, label) in [
        ("162.159.199.2", "Official Fast"),
        ("162.159.198.2", "Official Primary"),
        ("162.159.197.2", "ZeroTrust"),
        ("masque1.bestcf.eu.cc", "Backup 1"),
        ("masque2.bestcf.eu.cc", "Backup 2"),
    ] {
        for port_str in ["443", "8443", "4443", "8095"] {
            let port: u16 = port_str.parse().unwrap_or(443);
            let key = format!("{host}:{port}");
            if seen.insert(key.clone()) {
                targets.push(LatencyTarget {
                    id: format!("scan:{key}"),
                    name: format!("MASQUE · {label}"),
                    host: host.into(),
                    port,
                    source: "masque-scan".into(),
                    protocol: format!("masque-{mode}"),
                    transport: transport.into(),
                });
            }
        }
    }

    // Random /24 IPv4 candidates from 162.159.198.0/24 and 162.159.199.0/24
    while targets.len() < 28 {
        let third = if targets.len() % 2 == 0 { 198 } else { 199 };
        let fourth = rng.gen_range(1..=254);
        let port_str = PORTS[rng.gen_range(0..PORTS.len())];
        let port: u16 = port_str.parse().unwrap_or(443);
        let host = format!("162.159.{third}.{fourth}");
        let key = format!("{host}:{port}");
        if seen.insert(key.clone()) {
            targets.push(LatencyTarget {
                id: format!("scan:{key}"),
                name: format!("MASQUE · Range .{third}.{fourth}"),
                host,
                port,
                source: "masque-scan".into(),
                protocol: format!("masque-{mode}"),
                transport: transport.into(),
            });
        }
    }

    if include_v6 {
        for host in ["2606:4700:103::2", "2606:4700:104::2", "de.v6.free.bestcf.eu.cc", "fi.v6.free.bestcf.eu.cc"] {
            if targets.len() >= 32 {
                break;
            }
            let key = format!("{host}:443");
            if seen.insert(key.clone()) {
                targets.push(LatencyTarget {
                    id: format!("scan:{key}"),
                    name: format!("MASQUE · IPv6 {host}"),
                    host: host.into(),
                    port: 443,
                    source: "masque-scan".into(),
                    protocol: format!("masque-{mode}"),
                    transport: transport.into(),
                });
            }
        }
    }

    targets
}

pub fn generate_deep_clean_ip_candidates(
    count: usize,
    include_v6: bool,
    mode: &str,
    white_ports_only: bool,
) -> Vec<LatencyTarget> {
    let target_count = count.clamp(16, 256);
    let mut rng = rand::thread_rng();
    let mut targets = Vec::with_capacity(target_count);
    let mut seen = std::collections::HashSet::new();
    let transport = if mode == "h3" { "udp" } else { "tcp" };

    let port_pool: &[&str] = if white_ports_only {
        &["443", "8443", "4443", "8095"]
    } else {
        PORTS
    };

    for (host, label) in [
        ("162.159.199.2", "Official Fast"),
        ("162.159.198.2", "Official Primary"),
        ("162.159.197.2", "ZeroTrust"),
        ("162.159.192.2", "WARP Core 192"),
        ("162.159.193.2", "WARP Core 193"),
        ("162.159.195.2", "WARP Core 195"),
        ("masque1.bestcf.eu.cc", "Backup 1"),
        ("masque2.bestcf.eu.cc", "Backup 2"),
    ] {
        for &port_str in ["443", "8443", "4443"].iter() {
            if targets.len() >= target_count {
                break;
            }
            let port: u16 = port_str.parse().unwrap_or(443);
            let key = format!("{host}:{port}");
            if seen.insert(key.clone()) {
                targets.push(LatencyTarget {
                    id: format!("scan:{key}"),
                    name: format!("MASQUE · {label}"),
                    host: host.into(),
                    port,
                    source: "masque-scan".into(),
                    protocol: format!("masque-{mode}"),
                    transport: transport.into(),
                });
            }
        }
    }

    if include_v6 {
        for host in [
            "2606:4700:103::2",
            "2606:4700:104::2",
            "2606:4700:d0::a29f:c001",
            "2606:4700:d1::a29f:c101",
            "de.v6.free.bestcf.eu.cc",
            "fi.v6.free.bestcf.eu.cc",
        ] {
            if targets.len() >= target_count {
                break;
            }
            let key = format!("{host}:443");
            if seen.insert(key.clone()) {
                targets.push(LatencyTarget {
                    id: format!("scan:{key}"),
                    name: format!("MASQUE · IPv6 {host}"),
                    host: host.into(),
                    port: 443,
                    source: "masque-scan".into(),
                    protocol: format!("masque-{mode}"),
                    transport: transport.into(),
                });
            }
        }
    }

    const CF_PREFIXES: &[&str] = &[
        "162.159.192",
        "162.159.193",
        "162.159.195",
        "162.159.197",
        "162.159.198",
        "162.159.199",
        "188.114.96",
        "188.114.97",
        "188.114.98",
        "188.114.99",
    ];
    let mut attempts = 0usize;
    while targets.len() < target_count && attempts < target_count * 12 {
        let prefix = CF_PREFIXES[(targets.len() + attempts) % CF_PREFIXES.len()];
        let fourth = rng.gen_range(1..=254);
        let port_str = port_pool[rng.gen_range(0..port_pool.len())];
        let port: u16 = port_str.parse().unwrap_or(443);
        let host = format!("{prefix}.{fourth}");
        let key = format!("{host}:{port}");
        if seen.insert(key.clone()) {
            targets.push(LatencyTarget {
                id: format!("scan:{key}"),
                name: format!("CF Anycast · {host}"),
                host,
                port,
                source: "masque-scan".into(),
                protocol: format!("masque-{mode}"),
                transport: transport.into(),
            });
        }
        attempts += 1;
    }

    targets
}
