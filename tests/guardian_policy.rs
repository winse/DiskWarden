mod common;
#[path = "guardian_policy/configuration.rs"]
mod configuration;
#[path = "guardian_policy/scope.rs"]
mod scope;
#[path = "guardian_policy/schedule.rs"]
mod schedule;

use clap::Parser;
use diskwarden::cli::{Cli, Commands};
use diskwarden::config::DiskWardenConfig;
use diskwarden::foundation::guardian::InAppGuardian;
use diskwarden::foundation::types::DriveWatermarkStatus;
use diskwarden::models::DiskDriveInfo;
use tempfile::TempDir;

fn isolated() -> (TempDir, DiskWardenConfig) {
    let tmp = TempDir::new().unwrap();
    let cfg = common::test_config(tmp.path());
    (tmp, cfg)
}

fn critical(_: &InAppGuardian) -> Vec<DriveWatermarkStatus> {
    vec![DriveWatermarkStatus::from_drive(
        &DiskDriveInfo {
            drive: "T:".into(),
            root: "T:\\".into(),
            total_bytes: 100 << 30,
            free_bytes: 1 << 30,
            used_percent: 99.0,
        },
        20,
        10,
    )]
}

#[test]
fn guardian_dry_run_cli_rejects_ambiguous_or_unknown_options() {
    let help = Cli::try_parse_from(["dw", "guard", "--help"]).unwrap_err().to_string();
    for flag in [
        "--once", "--daemon", "--status", "--dry-run", "--rings", "--l0-only",
        "--history-only", "--full-scan", "--drive", "--json",
    ] {
        assert!(help.contains(flag), "missing guard option {flag}");
    }
    for alias in ["all", "c1", "r2", "3", "model_hub"] {
        assert!(Cli::try_parse_from(["dw", "guard", "--once", "--rings", alias]).is_ok());
    }
    let parsed = Cli::try_parse_from([
        "dw", "guard", "--daemon", "--dry-run", "--history-only", "--rings", "c3", "--drive", "d:",
    ]).unwrap();
    let Some(Commands::Guard {
        daemon: true, dry_run: true, history_only: true, rings: Some(rings), drive, ..
    }) = parsed.command else { panic!("演练选项丢失") };
    assert_eq!(rings, ["c3"]);
    assert_eq!(drive.as_deref(), Some("D:"));
    for args in [
        "guard --daemon --once", "guard --status --daemon", "guard --status --once",
        "guard --history-only --full-scan", "guard --rings", "guard --rings c3 typo",
        "guard --rings c5", "guard --drive bad", "scan --rings typo",
    ] {
        assert!(Cli::try_parse_from(["dw"].into_iter().chain(args.split_whitespace())).is_err(), "{args}");
    }
}

#[test]
fn guardian_defaults_cli_respects_explicit_data_directory_and_saved_policy() {
    let (_tmp, cfg) = isolated();
    let run_once = || {
        let cli = Cli::try_parse_from([
            "dw", "--data-dir", cfg.data_dir.to_str().unwrap(), "guard", "--once",
            "--history-only", "--json",
        ]).unwrap();
        diskwarden::cli::run_cli(cli)
    };
    assert_eq!(run_once(), 0);
    let audit = diskwarden::foundation::audit_store::AuditStore::new(cfg.history_db_path());
    assert!(audit.list_guardian_runs(1).is_empty());
    std::fs::write(cfg.guardian_config_path(), "[broken").unwrap();
    assert_eq!(run_once(), 2);
    assert!(audit.list_guardian_runs(1).is_empty());
}
