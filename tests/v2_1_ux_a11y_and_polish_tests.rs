use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

#[test]
fn test_v2_1_css_bugfixes_a11y_and_visual_tokens() {
    let css = include_str!("../src/ui/styles.css");

    // Root-cause [hidden] fix & broken var(--text) cleanup
    assert!(css.contains("[hidden] { display: none !important; }"));
    assert!(!css.contains("var(--text)"), "Deprecated var(--text) must be replaced with var(--fg)");

    // 5-button rail-actions symmetry
    assert!(css.contains("grid-template-columns: repeat(5, 1fr)"));

    // Keyboard accessibility, reduced motion, loading states, latency dots
    assert!(css.contains(":focus-visible"));
    assert!(css.contains("@media (prefers-reduced-motion: reduce)"));
    assert!(css.contains(".btn.is-loading"));
    assert!(css.contains(".btn.ghost"));
    assert!(css.contains(".ping-dot.good"));
    assert!(css.contains(".vpn-empty-state"));
    assert!(css.contains(".nav-backdrop") && css.contains("width: 100vw;"));

    // Never reintroduce Chromium svg backdrop-filter regression
    assert!(!css.contains("@supports (backdrop-filter: url(#lg-lens-refract))"));
}

#[test]
fn test_v2_1_html_progressive_disclosure_and_a11y() {
    let html = include_str!("../src/ui/index.html");

    assert!(html.contains("<title>Echelon v2.1.0-pre</title>"));
    assert!(html.contains("v2.1.0-pre"));

    // Progressive disclosure sub-nav inside #tab-vpn
    assert!(html.contains("id=\"vpnSubNav\""));
    assert!(html.contains("data-subnav=\"overview\""));
    assert!(html.contains("data-subnav=\"bypass\""));
    assert!(html.contains("data-subnav=\"inspector\""));
    assert!(html.contains("data-subpane=\"overview\""));
    assert!(html.contains("data-subpane=\"bypass\""));
    assert!(html.contains("data-subpane=\"inspector\""));

    // Live regions & ARIA labels on icon-only controls
    assert!(html.contains("id=\"toast\" role=\"status\" aria-live=\"polite\""));
    assert!(html.contains("id=\"vpnStateBadge\" aria-live=\"polite\""));
    assert!(html.contains("id=\"globalStatus\" aria-live=\"polite\""));
    for btn_id in [
        "id=\"sidebarToggleBtn\"",
        "id=\"cmdPaletteBtn\"",
        "id=\"appearanceToggleBtn\"",
        "id=\"themeToggleBtn\"",
        "id=\"langToggleBtn\"",
        "id=\"appExitBtn\"",
        "id=\"vpnRecheckPingBtn\"",
        "id=\"vpnRecheckIpBtn\"",
        "id=\"vpnPoolReloadBtn\"",
        "id=\"vpnSortPingBtn\"",
        "id=\"nodeModalClose\"",
        "id=\"resultModalClose\"",
    ] {
        let pos = html.find(btn_id).unwrap_or_else(|| panic!("Missing {btn_id}"));
        let start = html[..pos].rfind("<button").unwrap_or(0);
        let end = html[pos..].find('>').map(|o| pos + o + 1).unwrap_or(html.len());
        let snippet = &html[start..end];
        assert!(
            snippet.contains("aria-label="),
            "Icon button {btn_id} must declare aria-label"
        );
    }

    // Zero third-party brand mentions in visible HTML
    for third_party in ["PattNG", "FreeSocks"] {
        assert!(!html.contains(third_party), "Unexpected third-party text {third_party} in HTML");
    }
}

fn extract_i18n_keys(block: &str) -> (Vec<String>, BTreeSet<String>) {
    let mut all = Vec::new();
    let mut set = BTreeSet::new();
    for line in block.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("//") {
            continue;
        }
        if let Some(colon) = trimmed.find(':') {
            let key = trimmed[..colon].trim();
            if !key.is_empty() && key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                all.push(key.to_string());
                set.insert(key.to_string());
            }
        }
    }
    (all, set)
}

#[test]
fn test_v2_1_js_i18n_parity_and_subnav_wiring() {
    let js = include_str!("../src/ui/app.js");

    assert!(js.contains("initSubNav(\"vpnSubNav\", \"tab-vpn\", \"overview\")"));
    assert!(js.contains("aria-selected"));
    assert!(js.contains("function setBtnLoading("));
    assert!(js.contains("ping-dot"));

    // Extract I18N.fa and I18N.en blocks and verify 100% key parity & no duplicates
    let fa_start = js.find("fa: {").expect("I18N.fa start") + 5;
    let en_marker = js[fa_start..].find("    en: {").expect("I18N.en start") + fa_start;
    let i18n_end = js[en_marker..].find("  };").expect("I18N end") + en_marker;

    let (fa_all, fa_set) = extract_i18n_keys(&js[fa_start..en_marker]);
    let (en_all, en_set) = extract_i18n_keys(&js[en_marker + 9..i18n_end]);

    assert_eq!(fa_all.len(), fa_set.len(), "Duplicate keys detected in I18N.fa");
    assert_eq!(en_all.len(), en_set.len(), "Duplicate keys detected in I18N.en");

    let missing_in_en: Vec<_> = fa_set.difference(&en_set).collect();
    let missing_in_fa: Vec<_> = en_set.difference(&fa_set).collect();
    assert!(missing_in_en.is_empty(), "Missing in I18N.en: {missing_in_en:?}");
    assert!(missing_in_fa.is_empty(), "Missing in I18N.fa: {missing_in_fa:?}");

    // Zero third-party brand mentions in I18N or OS_CLIENTS
    let i18n_start = js.find("const I18N = {").expect("I18N start");
    let os_end = js[i18n_start..].find("function applyLang(").expect("applyLang") + i18n_start;
    let ui_copy = &js[i18n_start..os_end];
    for third_party in ["PattNG", "FreeSocks"] {
        assert!(!ui_copy.contains(third_party), "Third-party name {third_party} found in UI copy");
    }
}

#[test]
fn test_v2_1_version_alignment_and_docs_ownership() {
    let cargo = include_str!("../Cargo.toml");
    let rc = include_str!("../assets/app.rc");
    let manifest = include_str!("../assets/app.manifest");

    assert!(cargo.contains("version = \"2.1.0-pre\""));
    assert!(rc.contains("FILEVERSION 2,1,0,0"));
    assert!(rc.contains("PRODUCTVERSION 2,1,0,0"));
    assert!(rc.contains("VALUE \"ProductVersion\", \"2.1.0-pre\""));
    assert!(manifest.contains("version=\"2.1.0.0\""));

    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for doc in [
        "README.md",
        "ARCHITECTURE.md",
        "SECURITY.md",
        "CONTRIBUTING.md",
        "CHANGELOG.md",
        "RELEASE_NOTES_v2.1.0-pre.md",
    ] {
        let path = Path::new(doc);
        if path.exists() {
            let content = std::fs::read_to_string(path).expect("read doc").to_lowercase();
            for forbidden in ["pattng", "freesocks"] {
                let c = content.matches(forbidden).count();
                if c > 0 {
                    *counts.entry(doc).or_default() += c;
                }
            }
        }
    }
    assert!(counts.is_empty(), "Forbidden third-party references in docs: {counts:?}");
}
