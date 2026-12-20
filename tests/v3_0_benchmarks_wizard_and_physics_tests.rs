use masque_lantern_studio::mixed::exit_pin::{
    simulate_route, simulate_routes_batch, synthesize_goal_profile,
};
use masque_lantern_studio::models::{CustomRule, LanternPayload, MixedSettings, WizardGoalRequest};
use std::time::Instant;

#[test]
fn v3_0_version_alignment_across_ui_and_manifest() {
    let cargo = include_str!("../Cargo.toml");
    assert!(cargo.contains("version = \"3.0.0\""));
    let html = include_str!("../src/ui/index.html");
    assert!(html.contains("<title>Echelon v3.0.0</title>"));
    assert_eq!(html.matches("v3.0.0").count(), 3);
    let rc = include_str!("../assets/app.rc");
    assert!(rc.contains("3,0,0,0"));
    let manifest = include_str!("../assets/app.manifest");
    assert!(manifest.contains("version=\"3.0.0.0\""));
}

#[test]
fn v3_0_per_workspace_depth_switchers_and_goal_wizard_present() {
    let html = include_str!("../src/ui/index.html");
    for id in [
        "vpnDepthSeg",
        "mixedDepthSeg",
        "builderDepthSeg",
        "latencyDepthSeg",
        "goalWizardCard",
        "wizardGoalGrid",
        "wizardCountryBar",
        "wizardSynthesizeBtn",
        "wizardSynthesizeConnectBtn",
        "wizardResetBtn",
        "wizardResultBox",
        "latencySimpleCard",
        "latQuickHealthBtn",
    ] {
        assert!(html.contains(&format!("id=\"{id}\"")), "missing element #{id}");
    }
    for goal in ["gaming", "ai_dev", "streaming", "privacy", "share_phone"] {
        assert!(html.contains(&format!("data-goal=\"{goal}\"")), "missing goal {goal}");
    }
    assert!(html.contains("data-min-depth=\"guided\""), "missing guided disclosure");
    assert!(html.contains("data-min-depth=\"expert\""), "missing expert disclosure");
    let css = include_str!("../src/ui/styles.css");
    assert!(css.contains(".depth-hidden"), "missing .depth-hidden CSS");
    let js = include_str!("../src/ui/app.js");
    for sym in [
        "function applyWorkspaceDepth",
        "function initDepthSwitchers",
        "function initGoalWizard",
        "depth-hidden",
        "/api/wizard/synthesize",
    ] {
        assert!(js.contains(sym), "missing JS symbol {sym}");
    }
}

#[test]
fn v3_0_all_10_physics_patterns_and_no_conflicting_hover_overrides() {
    let css = include_str!("../src/ui/styles.css");
    assert!(!css.contains(".srv-card:hover { transform:"));
    assert!(css.contains("--card-ty:"));
    assert!(css.contains(".lh-ring"));
    assert!(css.contains(".btn-prog-check"));
    assert!(css.contains(".btn-prog-pct"));
    assert!(css.contains("holdTension"));
    assert!(css.contains(".depth-switcher"));
    assert!(css.contains(".goal-grid"));
    assert!(css.contains(".goal-card"));
    assert!(css.contains("260px"));
    assert!(css.contains("40px"));

    let js = include_str!("../src/ui/app.js");
    assert!(js.contains("lh-ring"));
    assert!(js.contains("btn-prog-pct"));
    assert!(js.contains("btn-prog-check"));
    assert!(js.contains("holding-hot"));
    assert!(js.contains("cmdPaletteBtn"));
    assert!(js.contains("depth-switcher"));
}

#[test]
fn v3_0_wizard_synthesizes_all_goals_and_country_pins() {
    let base = MixedSettings::default();
    let req = WizardGoalRequest {
        goals: vec![
            "gaming".into(),
            "ai_dev".into(),
            "streaming".into(),
            "privacy".into(),
            "share_phone".into(),
        ],
        country: "AE".into(),
        adblock: true,
        direct_domestic: true,
        whole_system: true,
        stealth_shield: true,
        target_device: "pc".into(),
    };
    let (synth, features, routing_mode, sum_en, sum_fa) = synthesize_goal_profile(&req, &base);
    assert!(!features.is_empty());
    assert!(!routing_mode.is_empty());
    assert!(!sum_en.is_empty());
    assert!(!sum_fa.is_empty());
    assert!(synth.ad_block);
    assert_eq!(synth.adblock.mode, "stealth");
    assert_eq!(synth.exit_pin.country.as_deref(), Some("AE"));
}

#[test]
fn v3_0_compiled_route_engine_parity_and_600pct_speedup() {
    let mut settings = MixedSettings::default();
    settings.ad_block = true;
    settings.adblock.mode = "stealth".into();
    settings.custom_rules = (0..400)
        .map(|i| CustomRule {
            id: format!("r{i}"),
            match_type: "domain_suffix".into(),
            value: format!("rule{i}.example.org"),
            action: "direct".into(),
            enabled: true,
        })
        .collect();

    let lantern = LanternPayload::default();
    let targets: Vec<String> = (0..200)
        .map(|i| {
            if i % 5 == 0 {
                format!("sub.rule{}.example.org", i % 400)
            } else if i % 5 == 1 {
                "google.com".to_string()
            } else {
                format!("host{i}.net")
            }
        })
        .collect();

    let legacy_res: Vec<_> = targets
        .iter()
        .map(|t| simulate_route(t, &settings, &lantern, true))
        .collect();
    let compiled_res = simulate_routes_batch(&targets, &settings, &lantern, true);

    assert_eq!(legacy_res.len(), compiled_res.len());
    for (a, b) in legacy_res.iter().zip(compiled_res.iter()) {
        assert_eq!(a.matched_rule, b.matched_rule, "rule mismatch for {}", a.target);
        assert_eq!(
            a.outbound_label, b.outbound_label,
            "outbound_label mismatch for {}",
            a.target
        );
    }

    let t0 = Instant::now();
    for _ in 0..5 {
        for t in &targets {
            let _ = std::hint::black_box(simulate_route(t, &settings, &lantern, true));
        }
    }
    let legacy_us = t0.elapsed().as_micros().max(1);

    let t1 = Instant::now();
    for _ in 0..5 {
        let _ = std::hint::black_box(simulate_routes_batch(&targets, &settings, &lantern, true));
    }
    let compiled_us = t1.elapsed().as_micros().max(1);
    let speedup = legacy_us as f64 / compiled_us as f64;
    println!(
        "BENCH v3.0.0 CompiledRouteEngine: legacy={}us compiled={}us speedup={:.2}x ({:.0}%)",
        legacy_us,
        compiled_us,
        speedup,
        (speedup - 1.0) * 100.0
    );
    if !cfg!(debug_assertions) {
        assert!(
            speedup >= 7.0,
            "expected >= 7.0x (600%+) release speedup, got {:.2}x",
            speedup
        );
    }
}
