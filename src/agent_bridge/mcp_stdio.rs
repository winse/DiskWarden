use crate::config::DiskWardenConfig;
use crate::domains::RingRegistry;
use crate::foundation::audit_store::AuditStore;
use crate::foundation::executor::{CleanupExecutor, ExecAuditContext, GovernanceExecRequest};
use crate::foundation::guard::ref_and_lease::{
    inspect_sandbox_lease, write_sandbox_lease, LeaseStatus,
};
use crate::foundation::guard::SafetyGuard;
use crate::foundation::platform_fs::{format_bytes, list_disk_drives, normalize_path_key};
use crate::foundation::scanner::scan_tree_aggregate;
use crate::foundation::types::{
    DriveWatermarkStatus, GovernanceAction, GovernanceNode, LockKind, RestoreCostTier, RingKind,
    SandboxLease, WatermarkLevel,
};
use crate::models::{AffectedPathDetail, DiffItem};
use chrono::{Duration, Utc};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{self, BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

/// 运行标准 JSON-RPC 2.0 over stdio MCP Server（兼容换行分隔 JSON 与 Content-Length 帧）
pub fn run_mcp_stdio_server(config: DiskWardenConfig) -> i32 {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = BufReader::new(stdin.lock());
    let mut writer = stdout.lock();

    loop {
        match read_next_jsonrpc_message(&mut reader) {
            Ok(Some(raw_msg)) => {
                if let Some(resp) = handle_jsonrpc_line(&raw_msg, &config) {
                    if let Ok(encoded) = serde_json::to_string(&resp) {
                        if writeln!(writer, "{encoded}").is_err() || writer.flush().is_err() {
                            break;
                        }
                    }
                }
            }
            Ok(None) => break, // EOF
            Err(_) => break,
        }
    }
    0
}

fn read_next_jsonrpc_message<R: BufRead>(reader: &mut R) -> io::Result<Option<String>> {
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line)?;
        if n == 0 {
            return Ok(None);
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        // 兼容 LSP / Content-Length 帧格式
        if let Some(rest) = trimmed.strip_prefix("Content-Length:") {
            let content_len: usize = rest.trim().parse().unwrap_or(0);
            // 读完剩余头直到空行
            let mut hdr = String::new();
            loop {
                hdr.clear();
                let hn = reader.read_line(&mut hdr)?;
                if hn == 0 || hdr.trim().is_empty() {
                    break;
                }
            }
            if content_len > 0 {
                let mut buf = vec![0u8; content_len];
                reader.read_exact(&mut buf)?;
                return Ok(Some(String::from_utf8_lossy(&buf).into_owned()));
            }
            continue;
        }
        return Ok(Some(trimmed.to_string()));
    }
}

/// 单条 JSON-RPC 2.0 请求处理（公开便于自动化集成测试直接调用验证）
pub fn handle_jsonrpc_line(raw: &str, config: &DiskWardenConfig) -> Option<Value> {
    let req: Value = match serde_json::from_str(raw) {
        Ok(v) => v,
        Err(e) => {
            return Some(json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": { "code": -32700, "message": format!("Invalid JSON: {e}") }
            }));
        }
    };

    let id = req.get("id").cloned();
    let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");
    let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

    // JSON-RPC Notification（无 id）无需返回响应
    if id.is_none() || method.starts_with("notifications/") {
        return None;
    }
    let req_id = id.unwrap_or(Value::Null);

    let result = match method {
        "initialize" => Ok(json!({
            "protocolVersion": "2024-11-05",
            "capabilities": {
                "tools": {}
            },
            "serverInfo": {
                "name": "diskwarden",
                "version": env!("CARGO_PKG_VERSION")
            },
            "instructions": "DiskWarden MCP Server: 在创建临时实验/构建目录前请查询 disk_guardian_status，并通过 register_scratch_lease 申报 TTL，任务结束调用 reclaim_completed_scratch 安全回收。"
        })),
        "ping" => Ok(json!({})),
        "tools/list" => Ok(json!({ "tools": mcp_tool_definitions() })),
        "tools/call" => {
            let name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
            Ok(dispatch_tool_call(name, &args, config))
        }
        other => Err((-32601, format!("Method not found: {other}"))),
    };

    match result {
        Ok(val) => Some(json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": val
        })),
        Err((code, msg)) => Some(json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "error": { "code": code, "message": msg }
        })),
    }
}

pub fn mcp_tool_definitions() -> Vec<Value> {
    vec![
        json!({
            "name": "disk_guardian_status",
            "description": "查询本机所有磁盘分区剩余空间、水位告警状态 (Healthy/Warning/Critical) 及推荐的临时构建/实验输出盘符。",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        }),
        json!({
            "name": "register_scratch_lease",
            "description": "为 AI Agent 创建的临时实验目录或 Git Worktree 登记 .diskwarden.toml 沙盒租约：有效期内按核心保护 (L3) 锁定，到期后转入手动处理并建议同盘暂存作为备份（自动保留 keep_deliverables 匹配文件）。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "沙盒目录绝对路径" },
                    "owner_agent": { "type": "string", "description": "Agent 标识，如 codex / claude_code / antigravity / cursor" },
                    "purpose": { "type": "string", "description": "本次实验或构建任务的简短用途说明" },
                    "ttl_hours": { "type": "integer", "minimum": 1, "maximum": 720, "default": 24, "description": "租约有效小时数" },
                    "keep_deliverables": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "回收时需要原地保留的交付物 Glob 模式，如 [\"report.md\", \"dist/*.zip\"]"
                    },
                    "on_expire": {
                        "type": "string",
                        "enum": ["same_volume_trash", "fast_purge"],
                        "default": "same_volume_trash"
                    }
                },
                "required": ["path", "owner_agent", "purpose"]
            }
        }),
        json!({
            "name": "reclaim_completed_scratch",
            "description": "安全回收已完成的临时沙盒或构建目录（代替直接运行 rm -rf）。强制经过 DiskWarden SafetyGuard 五维风控校验（活锁/Docker/Git脏状态/.diskwardenkeep/系统路径拒止），默认毫秒级移入同盘 .diskwarden-trash 保留 48h 后悔期并审计落库。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "待回收的临时沙盒或构建目录路径" },
                    "mode": {
                        "type": "string",
                        "enum": ["same_volume_trash", "fast_purge"],
                        "default": "same_volume_trash",
                        "description": "回收方式：默认 same_volume_trash（可 1 秒撤销）"
                    },
                    "force_expire_lease": {
                        "type": "boolean",
                        "default": true,
                        "description": "当目录由 .diskwarden.toml 租约登记且当前任务已完成时，允许提前结束租约回收（仍强制保留 keep_globs 且遵守进程/Docker/Git 锁）"
                    },
                    "dry_run": { "type": "boolean", "default": false }
                },
                "required": ["path"]
            }
        }),
        json!({
            "name": "inspect_reclaimable_bloat",
            "description": "只读查询当前机器五环磁盘空间分布与自动直清 (L0) / 手动处理可回收摘要，辅助存储诊断。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "rings": {
                        "type": "array",
                        "items": {
                            "type": "string",
                            "enum": ["agent_state", "agent_sprawl", "pattern_and_caches", "model_hub", "container_vhdx"]
                        },
                        "description": "可选：限定扫描的环列表；为空时扫描全部五环"
                    }
                }
            }
        }),
    ]
}

fn dispatch_tool_call(name: &str, args: &Value, config: &DiskWardenConfig) -> Value {
    match name {
        "disk_guardian_status" => tool_disk_guardian_status(config),
        "register_scratch_lease" => tool_register_scratch_lease(args, config),
        "reclaim_completed_scratch" => tool_reclaim_completed_scratch(args, config),
        "inspect_reclaimable_bloat" => tool_inspect_reclaimable_bloat(args, config),
        other => mcp_error(format!("未知工具: {other}")),
    }
}

fn tool_disk_guardian_status(config: &DiskWardenConfig) -> Value {
    let gcfg = config.load_guardian_config();
    let drives: Vec<DriveWatermarkStatus> = list_disk_drives()
        .iter()
        .map(|d| DriveWatermarkStatus::from_drive(d, gcfg.warning_free_gb, gcfg.critical_free_gb))
        .collect();

    // 推荐最充裕的非系统盘（若无则选最充裕的任意盘）
    let best_non_c = drives
        .iter()
        .filter(|d| !d.drive.eq_ignore_ascii_case("C:"))
        .max_by_key(|d| d.free_bytes);
    let recommended = best_non_c
        .or_else(|| drives.iter().max_by_key(|d| d.free_bytes))
        .map(|d| d.root.clone())
        .unwrap_or_else(|| "C:\\".into());

    let any_critical = drives.iter().any(|d| d.level == WatermarkLevel::Critical);
    let audit = AuditStore::new(config.history_db_path());
    let staged_trash_count = audit.list_trash_entries(true, 500).len();
    let total_guardian_freed = audit.total_guardian_freed_bytes();

    let payload = json!({
        "status": if any_critical { "critical" } else { "healthy" },
        "recommended_scratch_drive": recommended,
        "guidance": if any_critical {
            format!("检测到低水位分区告警！请勿向低水位分区写入大体积构建/沙盒，优先使用 {}。", recommended)
        } else {
            format!("磁盘水位正常，建议临时构建/实验沙盒优先写入 {} 并调用 register_scratch_lease 登记 TTL。", recommended)
        },
        "drives": drives,
        "staged_trash_count": staged_trash_count,
        "guardian_total_freed_bytes": total_guardian_freed,
        "guardian_total_freed_human": format_bytes(total_guardian_freed),
    });
    mcp_ok(&payload)
}

fn tool_register_scratch_lease(args: &Value, config: &DiskWardenConfig) -> Value {
    let Some(path_str) = args.get("path").and_then(|v| v.as_str()).map(str::trim).filter(|s| !s.is_empty()) else {
        return mcp_error("缺少必填参数 path".into());
    };
    let target = Path::new(path_str);
    if is_forbidden_system_path(target) {
        return mcp_error(format!(
            "安全拒止：禁止在系统关键路径或盘符根目录登记沙盒租约 ({})",
            target.display()
        ));
    }

    let owner = args
        .get("owner_agent")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown_agent")
        .trim()
        .to_string();
    let purpose = args
        .get("purpose")
        .and_then(|v| v.as_str())
        .unwrap_or("agent_scratch")
        .trim()
        .to_string();
    let ttl_hours = args
        .get("ttl_hours")
        .and_then(|v| v.as_i64())
        .unwrap_or(24)
        .clamp(1, 720);
    let on_expire = args
        .get("on_expire")
        .and_then(|v| v.as_str())
        .unwrap_or("same_volume_trash")
        .to_string();
    let keep_globs: Vec<String> = args
        .get("keep_deliverables")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();

    let now = Utc::now();
    let lease = SandboxLease {
        schema_version: 1,
        owner,
        purpose,
        created_at: now.to_rfc3339(),
        expires_at: (now + Duration::hours(ttl_hours)).to_rfc3339(),
        on_expire,
        keep_globs,
    };

    let audit = AuditStore::new(config.history_db_path());
    match write_sandbox_lease(target, &lease) {
        Ok(file_path) => {
            let detail = format!(
                "owner={}, purpose={}, ttl={}h, expires={}, keep={:?}",
                lease.owner, lease.purpose, ttl_hours, lease.expires_at, lease.keep_globs
            );
            let op = audit.record_lease_action(
                "mcp",
                "register_sandbox_lease",
                "MCP 登记沙盒租约 (.diskwarden.toml)",
                target,
                &file_path,
                &format!("MCP 已登记沙盒租约：{} ({}h)", target.display(), ttl_hours),
                &detail,
                true,
            );
            mcp_ok(&json!({
                "registered": true,
                "operation_id": op.operation_id,
                "lease_file": file_path.to_string_lossy(),
                "lease": lease,
            }))
        }
        Err(e) => {
            let _ = audit.record_lease_action(
                "mcp",
                "register_sandbox_lease",
                "MCP 登记沙盒租约（失败）",
                target,
                &lease_file_path(target),
                &format!("MCP 登记沙盒租约失败：{e}"),
                &e.to_string(),
                false,
            );
            mcp_error(format!("写入沙盒租约失败: {e}"))
        }
    }
}

fn tool_reclaim_completed_scratch(args: &Value, config: &DiskWardenConfig) -> Value {
    let Some(path_str) = args.get("path").and_then(|v| v.as_str()).map(str::trim).filter(|s| !s.is_empty()) else {
        return mcp_error("缺少必填参数 path".into());
    };
    let target = Path::new(path_str);
    if !target.exists() {
        return mcp_error(format!("目标路径不存在: {}", target.display()));
    }
    if is_forbidden_system_path(target) {
        return mcp_error(format!(
            "安全拒止：禁止通过 MCP 回收系统路径、盘符根目录或用户主目录 ({})",
            target.display()
        ));
    }

    let mode = args
        .get("mode")
        .and_then(|v| v.as_str())
        .unwrap_or("same_volume_trash");
    let action = if mode == "fast_purge" {
        GovernanceAction::FastPurge
    } else {
        GovernanceAction::SameVolumeTrash
    };
    let force_expire_lease = args
        .get("force_expire_lease")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    let dry_run = args
        .get("dry_run")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    let rules = config.load_rules();
    let gcfg = config.load_guardian_config();
    let guard = SafetyGuard::capture(&rules, true);

    // 强制全维度风控校验（含进程/句柄/Docker/Git脏状态/.diskwardenkeep/白名单）
    let (mut evidence, lease_keep, _) = guard.inspect_path(target, true, true);
    let has_lease = !matches!(inspect_sandbox_lease(target), LeaseStatus::None);
    if force_expire_lease && has_lease {
        // 允许任务完成时主动回收自己登记过租约的目录，但绝不允许绕过其他任何锁（进程/Docker/Git/Keep/白名单）
        for ev in &mut evidence {
            if ev.kind == LockKind::ActiveLease {
                ev.is_hard_blocker = false;
            }
        }
    }

    let hard_blockers: Vec<&crate::foundation::types::LockEvidence> =
        evidence.iter().filter(|e| e.is_hard_blocker).collect();
    if !hard_blockers.is_empty() {
        let agg_b = scan_tree_aggregate(target);
        let audit = AuditStore::new(config.history_db_path());
        let blocker_desc = hard_blockers
            .iter()
            .map(|b| format!("{} ({})", b.summary, b.detail))
            .collect::<Vec<_>>()
            .join("; ");
        let affected = hard_blockers
            .iter()
            .map(|b| AffectedPathDetail {
                path: target.to_string_lossy().into_owned(),
                outcome: "skipped".into(),
                bytes: agg_b.disk_bytes,
                target_path: None,
                note: format!("{} · {}", b.summary, b.detail),
            })
            .collect();
        let item = DiffItem {
            path: target.to_string_lossy().into_owned(),
            tool_id: "mcp_reclaim".into(),
            strategy: action.as_str().into(),
            reversible: action.is_reversible(),
            status: "skipped".into(),
            before_logical_bytes: agg_b.logical_bytes,
            before_disk_bytes: agg_b.disk_bytes,
            after_logical_bytes: agg_b.logical_bytes,
            after_disk_bytes: agg_b.disk_bytes,
            saved_disk_bytes: 0,
            message: format!("SafetyGuard 检测到硬性保护锁，已阻断 MCP 回收：{blocker_desc}"),
            item_name: target
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| target.display().to_string()),
            ring: RingKind::AgentSprawl.code().into(),
            affected_paths: affected,
            ..Default::default()
        };
        let _ = audit.record_event(
            "mcp",
            "mcp:reclaim_completed_scratch",
            "MCP 安全回收被风控阻断",
            &format!("MCP 回收 {} 被风控拦截（{} 条硬锁）", target.display(), hard_blockers.len()),
            dry_run,
            0.0,
            vec![item],
            None,
            None,
        );
        return mcp_error(
            serde_json::to_string_pretty(&json!({
                "blocked": true,
                "reason": "SafetyGuard 检测到硬性保护锁，已阻止回收",
                "blockers": hard_blockers,
            }))
            .unwrap_or_else(|_| "SafetyGuard 阻断回收".into()),
        );
    }

    let agg = scan_tree_aggregate(target);
    let node_name = target
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| target.display().to_string());
    let node = GovernanceNode {
        id: format!("mcp:reclaim:{}", target.display()),
        ring: RingKind::AgentSprawl,
        provider_id: "mcp_reclaim".into(),
        name: node_name.clone(),
        path: target.to_string_lossy().into_owned(),
        logical_bytes: agg.logical_bytes,
        disk_bytes: agg.disk_bytes,
        reclaimable_bytes: agg.disk_bytes,
        cluster_waste_bytes: agg.cluster_waste_bytes,
        file_count: agg.file_count,
        ntfs_compressed: agg.ntfs_compressed,
        deep_latest_mtime: agg.deep_latest_mtime,
        thermal: crate::foundation::types::ThermalTier::Cold,
        initial_tier: RestoreCostTier::L2,
        effective_tier: RestoreCostTier::L2,
        recommended_action: action,
        available_actions: vec![action],
        clear_children_only: false,
        retain_keep_n: None,
        retain_hash_dirs_only: false,
        min_age_hours: 0,
        keep_file_globs: lease_keep,
        member_paths: Vec::new(),
        lock_evidence: Vec::new(),
        notes: "MCP reclaim_completed_scratch".into(),
        warnings: Vec::new(),
        children: Vec::new(),
        metadata: HashMap::new(),
    };

    let executor = CleanupExecutor::new(config.clone(), gcfg);
    // 已完成前置校验（并处理了 force_expire_lease），传入 None 避免 ActiveLease 二次阻断，但其他硬锁均已拦截
    let report = executor.execute_batch_with_context(
        &[GovernanceExecRequest {
            node,
            action,
            destination: None,
        }],
        None,
        dry_run,
        ExecAuditContext {
            source: "mcp".into(),
            trigger_reason: "mcp:reclaim_completed_scratch".into(),
            title: format!(
                "MCP 安全回收沙盒 · {}{}",
                node_name,
                if dry_run { " (演练)" } else { "" }
            ),
            summary: None,
            guardian_run_id: None,
            related_operation_id: None,
            save_to_audit: true,
        },
    );
    mcp_ok(&json!({
        "reclaimed": true,
        "dry_run": dry_run,
        "report": report,
    }))
}

fn tool_inspect_reclaimable_bloat(args: &Value, config: &DiskWardenConfig) -> Value {
    let rules = config.load_rules();
    let gcfg = config.load_guardian_config();
    let filter: Option<Vec<RingKind>> = args.get("rings").and_then(|v| v.as_array()).map(|arr| {
        arr.iter()
            .filter_map(|x| x.as_str().and_then(RingKind::from_code))
            .collect()
    });
    let registry = RingRegistry::default_all(false);
    let report = registry.scan_rings(config, &rules, &gcfg, filter.as_deref(), false);

    // 返回紧凑高信噪比摘要（避免把数千子节点灌爆 Agent 上下文）
    let top_reclaimable: Vec<Value> = report
        .nodes
        .iter()
        .filter(|n| n.reclaimable_bytes > 0)
        .take(20)
        .map(|n| {
            json!({
                "ring": n.ring.code(),
                "name": n.name,
                "path": n.path,
                "tier": n.effective_tier.code(),
                "action": n.recommended_action.as_str(),
                "disk_bytes": n.disk_bytes,
                "reclaimable_bytes": n.reclaimable_bytes,
                "reclaimable_human": format_bytes(n.reclaimable_bytes),
                "locked": n.has_hard_blocker(),
            })
        })
        .collect();

    mcp_ok(&json!({
        "scanned_at": report.scanned_at,
        "duration_seconds": report.duration_seconds,
        "drives": report.drives,
        "ring_summaries": report.ring_summaries,
        "totals": {
            "disk_bytes": report.total_disk_bytes,
            "reclaimable_bytes": report.total_reclaimable_bytes,
            "l0_reclaimable": format_bytes(report.total_l0_reclaimable_bytes),
            "manual_reclaimable": format_bytes(report.total_l2_reclaimable_bytes),
            "l2_reclaimable": format_bytes(report.total_l2_reclaimable_bytes),
            "l3_protected": format_bytes(report.total_l3_protected_bytes),
        },
        "top_reclaimable": top_reclaimable,
    }))
}

fn mcp_ok(val: &Value) -> Value {
    json!({
        "content": [{
            "type": "text",
            "text": serde_json::to_string_pretty(val).unwrap_or_else(|_| "{}".into())
        }],
        "isError": false
    })
}

fn mcp_error(msg: String) -> Value {
    json!({
        "content": [{
            "type": "text",
            "text": msg
        }],
        "isError": true
    })
}

/// 严格拒绝系统关键目录、盘符根目录与裸用户主目录被 MCP 越权操作
pub fn is_forbidden_system_path(target: &Path) -> bool {
    let key = normalize_path_key(target);
    if key.len() <= 3 {
        return true;
    }
    let home = dirs::home_dir().map(|h| normalize_path_key(&h));
    if home.as_deref() == Some(key.as_str()) {
        return true;
    }
    let forbidden_prefixes = [
        "c:\\windows",
        "c:\\program files",
        "c:\\program files (x86)",
        "c:\\programdata",
        "c:\\$recycle.bin",
        "c:\\system volume information",
    ];
    if forbidden_prefixes
        .iter()
        .any(|p| key == *p || key.starts_with(&format!("{p}\\")))
    {
        return true;
    }
    // 禁止对 C:\Users\<user> 直接一级核心文件夹如 Desktop/Documents/Downloads/AppData 整目录操作
    if let Some(h) = &home {
        for protected_child in [
            "desktop",
            "documents",
            "downloads",
            "appdata",
            "pictures",
            "videos",
            ".ssh",
            ".gnupg",
        ] {
            let full = format!("{h}\\{protected_child}");
            if key == full {
                return true;
            }
        }
    }
    false
}

/// 辅助函数：构造 `.diskwarden.toml` 路径
pub fn lease_file_path(dir: &Path) -> PathBuf {
    dir.join(".diskwarden.toml")
}
