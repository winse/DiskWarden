use crate::config::DiskWardenConfig;
use crate::models::{DiffReport, OptimizationTarget};
use crate::optimizer::InPlaceOptimizer;
use std::path::Path;

/// 原地 NTFS 透明压缩 / 解压 与 SQLite VACUUM 执行桥接
pub fn run_ntfs_compress(
    config: &DiskWardenConfig,
    tool_id: &str,
    path: &Path,
    dry_run: bool,
    skip_preflight: bool,
) -> Result<DiffReport, String> {
    let opt = InPlaceOptimizer::new(config.clone());
    let target = OptimizationTarget {
        path: path.to_string_lossy().into_owned(),
        tool_id: tool_id.to_string(),
        strategy: "ntfs_compress".into(),
        destination: None,
        clear_children_only: false,
        estimated_bytes: None,
    };
    opt.execute_with_meta(&[target], dry_run, skip_preflight, false, "", "", "", None)
        .map_err(|e| e.to_string())
}

pub fn run_sqlite_vacuum(
    config: &DiskWardenConfig,
    tool_id: &str,
    path: &Path,
    dry_run: bool,
    skip_preflight: bool,
) -> Result<DiffReport, String> {
    let opt = InPlaceOptimizer::new(config.clone());
    let target = OptimizationTarget {
        path: path.to_string_lossy().into_owned(),
        tool_id: tool_id.to_string(),
        strategy: "sqlite_vacuum".into(),
        destination: None,
        clear_children_only: false,
        estimated_bytes: None,
    };
    opt.execute_with_meta(&[target], dry_run, skip_preflight, false, "", "", "", None)
        .map_err(|e| e.to_string())
}
