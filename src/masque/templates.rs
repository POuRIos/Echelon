pub const CLASH_TEMPLATE: &str = r#"__HEADER__

# Basic settings
mode: rule
allow-lan: true
mixed-port: 7890
bind-address: '*'
ipv6: __GLOBAL_IPV6__
unified-delay: true
tcp-concurrent: true
log-level: info
global-ua: clash.meta

# External dashboard
external-controller: 127.0.0.1:9090
external-ui: ui
external-ui-url: "https://github.com/MetaCubeX/metacubexd/archive/refs/heads/gh-pages.zip"

# Geo settings
geodata-mode: true
geox-url:
__GEOX_URL_BLOCK__
geo-auto-update: true
geo-update-interval: 24

# Profile persistence
profile:
  store-selected: true
  store-fake-ip: true

# Traffic sniffing
sniffer:
  enable: true
  sniff:
    HTTP:
      ports: [80, 8080-8880]
      override-destination: true
    TLS:
      ports: [443, 8443]
    QUIC:
      ports: [443, 8443]
  skip-domain:
    - "Mijia Cloud"
    - "+.push.apple.com"

# TUN mode settings
tun:
  enable: false
  stack: mixed
  dns-hijack:
    - "any:53"
    - "tcp://any:53"
  auto-route: true
  auto-redirect: true
  auto-detect-interface: true

# DNS
dns:
  enable: true
  ipv6: __DNS_IPV6__
  listen: 0.0.0.0:1053
  __DNS_ENHANCED_MODE__
  fake-ip-range: 198.18.0.1/16
  fake-ip-filter:
    - geosite:private
    - geosite:cn
    - rule-set:fakeip-filter
    - "*.lan"
    - "*.local"
    - "*.arpa"
    - localhost.ptlogin2.qq.com
    - "*.msftncsi.com"
    - www.msftconnecttest.com
    - "*.ntp.org"
    - time.windows.com
    - time.apple.com
    - ntp.aliyun.com
    - cn.pool.ntp.org
    - +.market.xiaomi.com
    - +.miwifi.com
    - +.push.apple.com
    - +.pub.3gppnetwork.org
  use-hosts: true
  respect-rules: true
  default-nameserver:
    - 223.5.5.5
    - 119.29.29.29
  nameserver:
    - https://dns.alidns.com/dns-query
    - https://doh.pub/dns-query
  nameserver-policy:
    "geosite:cn":
      - https://dns.alidns.com/dns-query
      - https://doh.pub/dns-query
    "geosite:geolocation-!cn":
      - https://cloudflare-dns.com/dns-query#Proxy-Select
      - https://dns.google/dns-query#Proxy-Select
  proxy-server-nameserver:
    - 223.5.5.5
    - 119.29.29.29

# Proxy groups
proxy-groups:
__PROXY_GROUPS__

# MRS
rule-anchor:
  ip: &ip {type: http, interval: 86400, behavior: ipcidr, format: mrs}
  domain: &domain {type: http, interval: 86400, behavior: domain, format: mrs}

rule-providers:
  cn_domain: {<<: *domain, url: "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/cn.mrs"}
  category-media-cn: {<<: *domain, url: "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/category-media-cn.mrs"}
  category-ai-!cn: {<<: *domain, url: "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/category-ai-!cn.mrs"}
  category-social-media-!cn: {<<: *domain, url: "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/category-social-media-!cn.mrs"}
  twitter_domain: {<<: *domain, url: "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/twitter.mrs"}
  bilibili_domain: {<<: *domain, url: "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/bilibili.mrs"}
  youtube_domain: {<<: *domain, url: "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/youtube.mrs"}
  netflix_domain: {<<: *domain, url: "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/netflix.mrs"}
  disney_domain: {<<: *domain, url: "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/disney.mrs"}
  spotify_domain: {<<: *domain, url: "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/spotify.mrs"}
  tiktok_domain: {<<: *domain, url: "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/tiktok.mrs"}
  primevideo_domain: {<<: *domain, url: "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/primevideo.mrs"}
  hbo_domain: {<<: *domain, url: "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/hbo.mrs"}
  emby_domain: {<<: *domain, url: "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/category-emby.mrs"}
  telegram_domain: {<<: *domain, url: "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/telegram.mrs"}
  google_domain: {<<: *domain, url: "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/google.mrs"}
  github_domain: {<<: *domain, url: "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/github.mrs"}
  microsoft_domain: {<<: *domain, url: "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/microsoft.mrs"}
  apple_domain: {<<: *domain, url: "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/apple.mrs"}
  cloudflare_domain: {<<: *domain, url: "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/cloudflare.mrs"}
  steam_domain: {<<: *domain, url: "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/steam.mrs"}
  epicgames_domain: {<<: *domain, url: "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/epicgames.mrs"}
  sony_domain: {<<: *domain, url: "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/sony.mrs"}
  xbox_domain: {<<: *domain, url: "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/xbox.mrs"}
  gfw_domain: {<<: *domain, url: "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/gfw.mrs"}
  geolocation-!cn: {<<: *domain, url: "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/geolocation-!cn.mrs"}
  private_domain: {<<: *domain, url: "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/private.mrs"}
  category-ads-all: {<<: *domain, url: "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/category-ads-all.mrs"}
  private_ip: {<<: *ip, url: "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geoip/private.mrs"}
  netflix_ip: {<<: *ip, url: "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo-lite/geoip/netflix.mrs"}
  telegram_ip: {<<: *ip, url: "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geoip/telegram.mrs"}
  cloudflare_ip: {<<: *ip, url: "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geoip/cloudflare.mrs"}
  cn_ip: {<<: *ip, url: "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo-lite/geoip/cn.mrs"}
  ad_ip: {<<: *ip, url: "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geoip/ad.mrs"}
  google_ip: {<<: *ip, url: "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geoip/google.mrs"}
  twitter_ip: {<<: *ip, url: "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geoip/twitter.mrs"}
  fakeip-filter: {<<: *domain, url: "https://cdn.jsdelivr.net/gh/DustinWin/ruleset_geodata@mihomo-ruleset/fakeip-filter.mrs"}
  ai_domain: {type: http, interval: 86400, behavior: classical, format: text, url: "https://raw.githubusercontent.com/ACL4SSR/ACL4SSR/master/Clash/Ruleset/AI.list"}

# Rules
rules:
  - RULE-SET,category-ads-all,Global-Block
  - RULE-SET,ad_ip,Global-Block,no-resolve
  - RULE-SET,private_domain,Domestic-Direct
  - RULE-SET,private_ip,Domestic-Direct,no-resolve
  - GEOIP,private,Domestic-Direct,no-resolve
  - DOMAIN,robinfrontend-pa.googleapis.com,AI
  - DOMAIN,signaler-pa.googleapis.com,AI
  - DOMAIN,jnn-pa.googleapis.com,AI
  - DOMAIN,waa-pa.clients6.google.com,AI
  - DOMAIN,ogads-pa.clients6.google.com,AI
  - RULE-SET,ai_domain,AI
  - RULE-SET,category-ai-!cn,AI
  - RULE-SET,bilibili_domain,Domestic-Streaming
  - RULE-SET,category-media-cn,Domestic-Streaming
  - RULE-SET,youtube_domain,Foreign-Streaming
  - RULE-SET,netflix_domain,Foreign-Streaming
  - RULE-SET,netflix_ip,Foreign-Streaming,no-resolve
  - RULE-SET,disney_domain,Foreign-Streaming
  - RULE-SET,primevideo_domain,Foreign-Streaming
  - RULE-SET,hbo_domain,Foreign-Streaming
  - RULE-SET,spotify_domain,Foreign-Streaming
  - RULE-SET,tiktok_domain,Foreign-Streaming
  - RULE-SET,emby_domain,Foreign-Streaming
  - RULE-SET,twitter_domain,Social-Media
  - RULE-SET,twitter_ip,Social-Media,no-resolve
  - RULE-SET,category-social-media-!cn,Social-Media
  - RULE-SET,telegram_domain,Telegram
  - RULE-SET,telegram_ip,Telegram,no-resolve
  - DOMAIN-SUFFIX,github.com,Proxy-Select
  - DOMAIN-SUFFIX,githubusercontent.com,Proxy-Select
  - DOMAIN-SUFFIX,githubassets.com,Proxy-Select
  - DOMAIN-SUFFIX,github.io,Proxy-Select
  - DOMAIN-SUFFIX,github.dev,Proxy-Select
  - DOMAIN-SUFFIX,githubcopilot.com,AI
  - RULE-SET,github_domain,Proxy-Select
  - RULE-SET,google_domain,Google
  - RULE-SET,google_ip,Google,no-resolve
  - RULE-SET,microsoft_domain,Microsoft
  - RULE-SET,apple_domain,Apple
  - RULE-SET,cloudflare_domain,Acceleration
  - RULE-SET,cloudflare_ip,Acceleration,no-resolve
  - DOMAIN-SUFFIX,steamserver.net,Domestic-Direct
  - DOMAIN-SUFFIX,cm.steampowered.com,Domestic-Direct
  - RULE-SET,steam_domain,Gaming
  - RULE-SET,epicgames_domain,Gaming
  - RULE-SET,sony_domain,Gaming
  - RULE-SET,xbox_domain,Gaming
  - RULE-SET,cn_domain,Domestic-Direct
  - RULE-SET,cn_ip,Domestic-Direct,no-resolve
  - GEOSITE,cn,Domestic-Direct
  - GEOIP,CN,Domestic-Direct,no-resolve
  - RULE-SET,gfw_domain,Proxy-Select
  - GEOSITE,gfw,Proxy-Select
  - RULE-SET,geolocation-!cn,Foreign-Sites
  - GEOSITE,geolocation-!cn,Foreign-Sites
  - MATCH,Final-Match

proxies:
__NODES__
"#;

pub fn to_iran_clash(mut t: String) -> String {
    let drop = [
        "localhost.ptlogin2.qq.com",
        "ntp.aliyun.com",
        "cn.pool.ntp.org",
        "+.market.xiaomi.com",
        "+.miwifi.com",
        "\"Mijia Cloud\"",
        "bilibili_domain",
        "steamserver.net",
        "cm.steampowered.com",
    ];
    t = t
        .lines()
        .filter(|l| !drop.iter().any(|d| l.contains(d)))
        .collect::<Vec<_>>()
        .join("\n");

    let old_dns = "  default-nameserver:\n    - 223.5.5.5\n    - 119.29.29.29\n  nameserver:\n    - https://dns.alidns.com/dns-query\n    - https://doh.pub/dns-query\n  nameserver-policy:\n    \"geosite:cn\":\n      - https://dns.alidns.com/dns-query\n      - https://doh.pub/dns-query\n    \"geosite:geolocation-!cn\":\n      - https://cloudflare-dns.com/dns-query#Proxy-Select\n      - https://dns.google/dns-query#Proxy-Select\n  proxy-server-nameserver:\n    - 223.5.5.5\n    - 119.29.29.29";
    let new_dns = "  default-nameserver:\n    - 1.1.1.1\n    - 8.8.8.8\n  nameserver:\n    - https://cloudflare-dns.com/dns-query\n    - https://dns.google/dns-query\n  nameserver-policy:\n    \"geosite:category-ir\":\n      - system\n    \"geosite:geolocation-!cn\":\n      - https://cloudflare-dns.com/dns-query#Proxy-Select\n      - https://dns.google/dns-query#Proxy-Select\n  proxy-server-nameserver:\n    - system\n    - 1.1.1.1";

    t = t.replace(old_dns, new_dns);

    let replacements = [
        ("    - geosite:cn\n", "    - geosite:category-ir\n"),
        ("geo/geosite/cn.mrs", "geo/geosite/category-ir.mrs"),
        ("geo-lite/geoip/cn.mrs", "geo/geoip/ir.mrs"),
        ("cn_domain", "ir_domain"),
        ("cn_ip", "ir_ip"),
        ("category-media-cn", "category-media-ir"),
        ("GEOSITE,cn,", "GEOSITE,category-ir,"),
        ("GEOIP,CN,", "GEOIP,IR,"),
        ("bilibili.png", "Domestic.png"),
    ];
    for (a, b) in replacements {
        t = t.replace(a, b);
    }
    t
}

pub fn build_clash_proxy_groups(
    masque_names: &[String],
    lantern_names: &[String],
    chain_names: &[String],
    custom_names: &[String],
) -> String {
    build_clash_proxy_groups_with_pin(masque_names, lantern_names, chain_names, custom_names, false, false)
}

pub fn build_clash_proxy_groups_with_pin(
    masque_names: &[String],
    lantern_names: &[String],
    chain_names: &[String],
    custom_names: &[String],
    pin_google: bool,
    pin_ai: bool,
) -> String {
    let fmt_list = |items: &[String]| -> String {
        if items.is_empty() {
            "[DIRECT]".to_string()
        } else {
            let inner: Vec<String> = items.iter().map(|s| format!("\"{}\"", s.replace('"', "\\\""))).collect();
            format!("[{}]", inner.join(", "))
        }
    };

    let mut all_pool: Vec<String> = Vec::new();
    all_pool.extend(masque_names.iter().cloned());
    all_pool.extend(lantern_names.iter().cloned());
    all_pool.extend(custom_names.iter().cloned());

    let mut select_members = vec!["Mixed-Auto".to_string(), "Mixed-Failover".to_string()];
    if !masque_names.is_empty() {
        select_members.push("MASQUE-Auto".into());
        select_members.push("MASQUE-Manual".into());
    }
    if !lantern_names.is_empty() {
        select_members.push("Lantern-Auto".into());
        select_members.push("Lantern-Manual".into());
    }
    if !chain_names.is_empty() {
        select_members.push("My-Chain".into());
    }
    if !custom_names.is_empty() {
        select_members.push("Custom-Nodes".into());
    }
    select_members.push("DIRECT".into());

    let select_arr = fmt_list(&select_members);
    let mut domestic_members = vec!["Domestic-Direct".to_string()];
    domestic_members.extend(select_members.clone());

    let mut groups = vec![
        format!(
            "  - name: Proxy-Select\n    type: select\n    proxies: {select_arr}\n    icon: \"https://cdn.jsdelivr.net/gh/Koolson/Qure@master/IconSet/Color/Rocket.png\""
        ),
        format!(
            "  - name: Mixed-Auto\n    type: url-test\n    url: https://cloudflare.com/cdn-cgi/trace\n    interval: 300\n    tolerance: 30\n    proxies: {}\n    icon: \"https://cdn.jsdelivr.net/gh/Koolson/Qure@master/IconSet/Color/Auto.png\"",
            fmt_list(&all_pool)
        ),
        format!(
            "  - name: Mixed-Failover\n    type: fallback\n    url: https://cloudflare.com/cdn-cgi/trace\n    interval: 300\n    proxies: {}\n    icon: \"https://cdn.jsdelivr.net/gh/Koolson/Qure@master/IconSet/Color/Proxy.png\"",
            fmt_list(&all_pool)
        ),
    ];

    if !masque_names.is_empty() {
        groups.push(format!(
            "  - name: MASQUE-Auto\n    type: url-test\n    url: https://cloudflare.com/cdn-cgi/trace\n    interval: 300\n    tolerance: 30\n    proxies: {}\n    icon: \"https://cdn.jsdelivr.net/gh/Koolson/Qure@master/IconSet/Color/Cloudflare.png\"",
            fmt_list(masque_names)
        ));
        groups.push(format!(
            "  - name: MASQUE-Manual\n    type: select\n    proxies: {}\n    icon: \"https://cdn.jsdelivr.net/gh/Koolson/Qure@master/IconSet/Color/Static.png\"",
            fmt_list(masque_names)
        ));
        groups.push(format!(
            "  - name: Front-Endpoint\n    type: select\n    proxies: {}\n    icon: \"https://cdn.jsdelivr.net/gh/Koolson/Qure@master/IconSet/Color/Star.png\"",
            fmt_list(masque_names)
        ));
    }

    if !lantern_names.is_empty() {
        groups.push(format!(
            "  - name: Lantern-Auto\n    type: url-test\n    url: https://www.gstatic.com/generate_204\n    interval: 300\n    tolerance: 50\n    proxies: {}\n    icon: \"https://cdn.jsdelivr.net/gh/Koolson/Qure@master/IconSet/Color/Global.png\"",
            fmt_list(lantern_names)
        ));
        groups.push(format!(
            "  - name: Lantern-Manual\n    type: select\n    proxies: {}\n    icon: \"https://cdn.jsdelivr.net/gh/Koolson/Qure@master/IconSet/Color/Domestic.png\"",
            fmt_list(lantern_names)
        ));
        groups.push(format!(
            "  - name: Lantern-Entry\n    type: select\n    proxies: {}\n    icon: \"https://cdn.jsdelivr.net/gh/Koolson/Qure@master/IconSet/Color/Back.png\"",
            fmt_list(lantern_names)
        ));
    }

    if !chain_names.is_empty() {
        groups.push(format!(
            "  - name: My-Chain\n    type: select\n    proxies: {}\n    icon: \"https://cdn.jsdelivr.net/gh/Koolson/Qure@master/IconSet/Color/Round_Robin.png\"",
            fmt_list(chain_names)
        ));
    }

    if !custom_names.is_empty() {
        groups.push(format!(
            "  - name: Custom-Nodes\n    type: select\n    proxies: {}\n    icon: \"https://cdn.jsdelivr.net/gh/Koolson/Qure@master/IconSet/Color/Speedtest.png\"",
            fmt_list(custom_names)
        ));
    }

    let category_groups = [
        ("AI", "https://cdn.jsdelivr.net/gh/Koolson/Qure@master/IconSet/Color/ChatGPT.png", false),
        ("Foreign-Streaming", "https://cdn.jsdelivr.net/gh/Koolson/Qure@master/IconSet/Color/TikTok.png", false),
        ("Domestic-Streaming", "https://cdn.jsdelivr.net/gh/Koolson/Qure@master/IconSet/Color/Domestic.png", true),
        ("Social-Media", "https://cdn.jsdelivr.net/gh/Koolson/Qure@master/IconSet/Color/Twitter.png", false),
        ("Telegram", "https://cdn.jsdelivr.net/gh/Koolson/Qure@master/IconSet/Color/Telegram.png", false),
        ("Google", "https://cdn.jsdelivr.net/gh/Koolson/Qure@master/IconSet/Color/Google_Search.png", false),
        ("Microsoft", "https://cdn.jsdelivr.net/gh/Koolson/Qure@master/IconSet/Color/Microsoft.png", true),
        ("Apple", "https://cdn.jsdelivr.net/gh/Koolson/Qure@master/IconSet/Color/Apple.png", true),
        ("Acceleration", "https://cdn.jsdelivr.net/gh/Koolson/Qure@master/IconSet/Color/Cloudflare.png", false),
        ("Gaming", "https://cdn.jsdelivr.net/gh/Koolson/Qure@master/IconSet/Color/Game.png", false),
        ("Foreign-Sites", "https://cdn.jsdelivr.net/gh/Koolson/Qure@master/IconSet/Color/Global.png", false),
    ];

    for (name, icon, is_domestic) in category_groups {
        let mut arr_items = if is_domestic {
            domestic_members.clone()
        } else {
            let mut v = Vec::new();
            if (name == "Google" && pin_google) || (name == "AI" && pin_ai) {
                v.push("Pinned-Exit".to_string());
            }
            v.push("Proxy-Select".to_string());
            v.extend(select_members.clone());
            v
        };
        arr_items.dedup();
        groups.push(format!(
            "  - name: {name}\n    type: select\n    icon: \"{icon}\"\n    proxies: {}",
            fmt_list(&arr_items)
        ));
    }

    groups.push("  - name: Domestic-Direct\n    type: select\n    proxies: [DIRECT]\n    icon: \"https://cdn.jsdelivr.net/gh/Koolson/Qure@master/IconSet/Color/Direct.png\"".into());
    groups.push("  - name: Global-Block\n    type: select\n    proxies: [REJECT, Proxy-Select, DIRECT]\n    icon: \"https://cdn.jsdelivr.net/gh/Koolson/Qure@master/IconSet/Color/Reject.png\"".into());

    let mut final_items = vec!["Proxy-Select".to_string()];
    final_items.extend(select_members);
    final_items.push("Domestic-Direct".into());
    final_items.dedup();
    groups.push(format!(
        "  - name: Final-Match\n    type: select\n    icon: \"https://cdn.jsdelivr.net/gh/Koolson/Qure@master/IconSet/Color/Final.png\"\n    proxies: {}",
        fmt_list(&final_items)
    ));

    groups.join("\n")
}
