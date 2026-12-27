use super::{critical, isolated};
use diskwarden::foundation::guardian::{
    GuardianRunOptions, GuardianScanMode, GuardianSchedule, InAppGuardian,
};
use diskwarden::foundation::types::{GuardianConfig, RulesConfig};
use std::fs;
use std::time::{Duration, Instant};

#[test]
fn guardian_defaults_monitor_only_and_reload_failures() {
    let (_tmp, cfg) = isolated();
    assert!(!cfg.load_guardian_config_strict().unwrap().auto_purge_l0);
    let mut runner = InAppGuardian::new(cfg.clone(), RulesConfig::builtin(), GuardianConfig::default());
    let mut schedule = GuardianSchedule::new(&cfg);
    let options = GuardianRunOptions { mode: GuardianScanMode::HistoryOnly, ..Default::default() };
    let t = Instant::now();
    let now = t + Duration::from_secs(24 * 3600);
    assert!(runner.background_tick(&mut schedule, &options, t, critical).run_record.is_none());
    assert!(runner.background_tick(&mut schedule, &options, now, critical).run_record.is_none());
    assert_eq!(runner.run_request("manual", &options).scan_mode, "monitor_only");

    let path = cfg.guardian_config_path();
    for (raw, expected) in [
        ("enabled=true\nauto_trash_l1=true", false),
        ("enabled=true\nauto_purge_l0=false", false),
        ("enabled=true\nauto_purge_l0=true", true),
    ] {
        fs::write(&path, raw).unwrap();
        assert_eq!(cfg.load_guardian_config_strict().unwrap().auto_purge_l0, expected);
    }
    let live = cfg.load_guardian_config_strict().unwrap();
    cfg.save_rules(&RulesConfig::builtin()).unwrap();
    let mut active = GuardianSchedule::new(&cfg);
    let first = runner.background_tick(&mut active, &options, t, critical);
    assert!(first.effective_config.auto_purge_l0);
    assert!(first.run_record.is_none());
    for file in [cfg.rules_path(), path.clone()] {
        let original = fs::read(&file).unwrap();
        fs::write(&file, "[bad").unwrap();
        let broken = runner.background_tick(&mut active, &options, now, critical);
        assert!(broken.warning.is_some() && broken.run_record.is_none());
        assert!(!broken.effective_config.auto_purge_l0);
        assert!(cfg.save_guardian_config(&live).is_err());
        assert_eq!(fs::read(&file).unwrap(), b"[bad");
        fs::remove_file(&file).unwrap();
        let missing = runner.background_tick(&mut active, &options, now, critical);
        assert!(missing.warning.is_some() && missing.run_record.is_none());
        assert!(!missing.effective_config.auto_purge_l0);
        fs::write(file, original).unwrap();
    }
}

#[test]
fn rules_upgrade_examples_are_opt_in_and_do_not_replace_user_rules() {
    let (_tmp, cfg) = isolated();
    let defaults = cfg.load_rules_strict().unwrap();
    assert!(defaults.sandbox_roots.is_empty());
    assert!(!defaults.temp_rules.iter().flat_map(|r| &r.globs).any(|g| g.starts_with("foundry-")));
    assert!(defaults.protected_globs.iter().any(|g| g == "*Foundry-Demos*"));
    assert_eq!(cfg.import_legacy_examples(false).unwrap().len(), 4);
    assert!(!cfg.rules_path().exists());
    let raw = "custom_key = 'preserve'\nprotected_globs = ['*local*']\n[[sandbox_roots]]\nid = 'sandbox_h_run'\nname = 'local'\npath = 'D:\\local'\nenabled = false\n";
    fs::write(cfg.rules_path(), raw).unwrap();
    assert_eq!(cfg.import_legacy_examples(true).unwrap().len(), 3);
    let imported = cfg.load_rules_strict().unwrap();
    assert_eq!(imported.sandbox_roots[0].path, "D:\\local");
    assert_eq!(imported.protected_globs, ["*local*"]);
    assert!(imported.sandbox_roots.iter().all(|r| !r.enabled));
    assert!(imported.temp_rules.iter().all(|r| !r.enabled));
    assert!(fs::read_to_string(cfg.rules_path()).unwrap().contains("custom_key"));
    assert!(cfg.import_legacy_examples(true).unwrap().is_empty());
    fs::write(cfg.rules_path(), "[broken").unwrap();
    assert!(cfg.import_legacy_examples(true).is_err());
    assert_eq!(fs::read_to_string(cfg.rules_path()).unwrap(), "[broken");
}

#[test]
fn v6_guardian_stale_draft_cannot_restore_revoked_authorization() {
    let (_tmp, cfg) = isolated();
    let enabled = GuardianConfig { auto_purge_l0: true, ..Default::default() };
    cfg.save_guardian_config(&enabled).unwrap();
    let mut draft = enabled.clone();
    draft.trash_retention_hours += 1;
    let second = cfg.clone();
    second.save_guardian_config(&GuardianConfig::default()).unwrap();
    assert!(cfg.save_guardian_config_checked(&draft, Some(&enabled)).is_err());
    assert!(!cfg.load_guardian_config_strict().unwrap().auto_purge_l0);
    cfg.save_guardian_config_checked(&draft, Some(&GuardianConfig::default())).unwrap();
    assert_eq!(cfg.load_guardian_config_strict().unwrap(), draft);
}

#[test]
fn v6_rules_upgrade_simulated_absent_drive_and_unrelated_same_name_directories() {
    use diskwarden::domains::agent_sprawl::scan_sandbox_roots_with_options;
    use diskwarden::foundation::guard::{
        docker_mount::DockerMountSnapshot, process_lock::ProcessSnapshot,
        ref_and_lease::CrossRefIndex, SafetyGuard,
    };
    let (tmp, cfg) = isolated();
    let guard = SafetyGuard::for_testing(ProcessSnapshot::from_records(vec![]),
        DockerMountSnapshot::default(), &[], CrossRefIndex::default());
    let discover = |rules: &RulesConfig| scan_sandbox_roots_with_options(rules, &guard, 1e10, false, 0);
    let unrelated = tmp.path().join("projects");
    for n in ["run/job/data", "CodexTemp/archive", "rm-p0-art"] {
        let p = unrelated.join(n);
        fs::create_dir_all(&p).unwrap();
        fs::write(p.join("art.dat"), [1u8; 8192]).unwrap();
    }
    assert!(discover(&cfg.load_rules_strict().unwrap()).is_empty());
    cfg.import_legacy_examples(true).unwrap();
    let mut rules = cfg.load_rules_strict().unwrap();
    for root in &mut rules.sandbox_roots {
        let relative = root.path.trim_start_matches("H:\\");
        root.path = unrelated.join(relative).display().to_string();
    }
    assert!(discover(&rules).is_empty(), "导入停用的模板不得接管同名项目");
    for root in &mut rules.sandbox_roots { root.enabled = true; }
    assert!(!discover(&rules).is_empty(), "显式启用时必须命中实际样本");
    for root in &mut rules.sandbox_roots {
        root.path = tmp.path().join("absent-volume").display().to_string();
    }
    assert!(discover(&rules).is_empty());
}
