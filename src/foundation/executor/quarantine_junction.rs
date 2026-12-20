use crate::config::DiskWardenConfig;
use crate::models::{DiffReport, OptimizationTarget};
use crate::optimizer::InPlaceOptimizer;
use std::path::Path;

/// 复用经 v2 完整集成测试验证的跨盘隔离与 NTFS Junction 迁移/回迁能力
pub fn run_safe_quarantine(
    config: &DiskWardenConfig,
    tool_id: &str,
    path: &Path,
    destination: Option<&str>,
    clear_children_only: bool,
    dry_run: bool,
    skip_preflight: bool,
) -> Result<DiffReport, String> {
    let opt = InPlaceOptimizer::new(config.clone());
    let target = OptimizationTarget {
        path: path.to_string_lossy().into_owned(),
        tool_id: tool_id.to_string(),
        strategy: "safe_quarantine".into(),
        destination: destination.map(String::from),
        clear_children_only,
        estimated_bytes: None,
    };
    opt.execute_with_meta(&[target], dry_run, skip_preflight, false, "", "", "", None)
        .map_err(|e| e.to_string())
}

pub fn run_relocate_junction(
    config: &DiskWardenConfig,
    tool_id: &str,
    path: &Path,
    destination: &str,
    dry_run: bool,
    skip_preflight: bool,
) -> Result<DiffReport, String> {
    let opt = InPlaceOptimizer::new(config.clone());
    let target = OptimizationTarget {
        path: path.to_string_lossy().into_owned(),
        tool_id: tool_id.to_string(),
        strategy: "relocate_junction".into(),
        destination: Some(destination.to_string()),
        clear_children_only: false,
        estimated_bytes: None,
    };
    opt.execute_with_meta(&[target], dry_run, skip_preflight, false, "", "", "", None)
        .map_err(|e| e.to_string())
}
