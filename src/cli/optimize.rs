use crate::config::DiskWardenConfig;
use crate::models::OptimizationTarget;
use crate::optimizer::{InPlaceOptimizer, OptimizerError};

pub(super) fn run(
    cfg: DiskWardenConfig,
    target: OptimizationTarget,
    preflight_only: bool,
    dry_run: bool,
) -> i32 {
    let opt = InPlaceOptimizer::new(cfg);
    if preflight_only {
        let pre = opt.preflight(&[target]);
        println!(
            "{}",
            serde_json::to_string_pretty(&pre).unwrap_or_else(|_| "{}".into())
        );
        return if pre.can_execute { 0 } else { 2 };
    }
    match opt.execute(&[target], dry_run, false) {
        Ok(diff) => {
            println!(
                "{}",
                serde_json::to_string_pretty(&diff).unwrap_or_else(|_| "{}".into())
            );
            0
        }
        Err(OptimizerError::PreflightBlocked(pre)) => {
            let payload = serde_json::json!({
                "error": format!("前置风控未通过 ({} 项阻断)", pre.blocker_count),
                "preflight": pre
            });
            println!(
                "{}",
                serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".into())
            );
            2
        }
        Err(e) => {
            eprintln!("执行失败: {e}");
            1
        }
    }
}

pub(super) fn undo(cfg: DiskWardenConfig, operation_id: String, dry_run: bool) -> i32 {
    let opt = InPlaceOptimizer::new(cfg);
    match opt.undo_operation(&operation_id, dry_run) {
        Ok(diff) => {
            println!(
                "{}",
                serde_json::to_string_pretty(&diff).unwrap_or_else(|_| "{}".into())
            );
            0
        }
        Err(e) => {
            eprintln!("撤销失败: {e}");
            1
        }
    }
}
