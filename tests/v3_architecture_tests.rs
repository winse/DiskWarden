use diskwarden::agent_bridge::mcp_stdio::handle_jsonrpc_line;
use diskwarden::agent_bridge::skill_exporter::{merge_mcp_config, render_disk_guardian_skill_md};
use diskwarden::config::DiskWardenConfig;
use diskwarden::domains::agent_sprawl::scan_git_worktrees;
use diskwarden::domains::agent_state::scan_cursor_zombie_workspaces;
use diskwarden::domains::model_hub::ModelHubDomain;
use diskwarden::domains::pattern_and_caches::PatternAndCachesDomain;
use diskwarden::domains::CleanupDomainProvider;
use diskwarden::foundation::action_guide::build_action_playbook;
use diskwarden::foundation::audit_store::AuditStore;
use diskwarden::foundation::discovery::{DiscoveredEnvironment, ModelHubLocation};
use diskwarden::foundation::executor::same_vol_trash::{
    move_to_same_volume_trash, purge_expired_trash, restore_from_same_volume_trash,
};
use diskwarden::foundation::executor::{CleanupExecutor, GovernanceExecRequest};
use diskwarden::foundation::fingerprint::are_already_hardlinked;
use diskwarden::foundation::guard::docker_mount::{
    normalize_docker_host_path, parse_docker_inspect_mounts, DockerMountSnapshot,
};
use diskwarden::foundation::guard::orphan_reaper::is_zombie_orphan_process;
use diskwarden::foundation::guard::process_lock::{ProcessRecord, ProcessSnapshot};
use diskwarden::foundation::guard::ref_and_lease::{
    write_sandbox_lease, CrossRefIndex, KEEP_MARKER_FILE,
};
use diskwarden::foundation::guard::SafetyGuard;
use diskwarden::foundation::guardian::InAppGuardian;
use diskwarden::foundation::scanner::now_unix_secs;
use diskwarden::foundation::types::{
    GovernanceAction, GovernanceNode, GuardianConfig, LockKind, RestoreCostTier, RingKind,
    RulesConfig, SandboxLease, ThermalTier,
};
use chrono::{Duration, Utc};
use serde_json::json;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::Duration as StdDuration;
use tempfile::TempDir;

mod common;
use common::test_config;

// A single test target keeps the original case names and shared headless GUI fixture.
include!("v3_architecture_tests/scanning.rs");
include!("v3_architecture_tests/action_and_paths.rs");
include!("v3_architecture_tests/gui_filters.rs");
include!("v3_architecture_tests/gui_layout.rs");
include!("v3_architecture_tests/audit.rs");
include!("v3_architecture_tests/rules_and_bridge.rs");
include!("v3_architecture_tests/guardian.rs");
include!("v3_architecture_tests/history.rs");
include!("v3_architecture_tests/sandbox.rs");
include!("v3_architecture_tests/client_data.rs");
