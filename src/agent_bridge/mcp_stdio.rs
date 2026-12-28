use crate::config::DiskWardenConfig;
use crate::domains::agent_sprawl::sandbox_caches::{
    discover_sandbox_build_caches, sandbox_cache_stats,
};
use crate::domains::RingRegistry;
use crate::foundation::audit_store::AuditStore;
use crate::foundation::executor::{CleanupExecutor, ExecAuditContext, GovernanceExecRequest};
use crate::foundation::guard::ref_and_lease::{
    inspect_sandbox_lease, write_sandbox_lease, LeaseStatus,
};
use crate::foundation::guard::SafetyGuard;
use crate::foundation::history_index::{build_report_from_history_probe, probe_history_targets};
use crate::foundation::platform_fs::{
    extract_drive_key, format_bytes, list_disk_drives, normalize_path_key,
};
use crate::foundation::rule_manager::{
    list_rules_view, preview_rule, remove_rule, set_rule_enabled, upsert_rule, RuleCategory,
    RuleUpsertInput,
};
use crate::foundation::scanner::{now_unix_secs, scan_tree_aggregate};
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
            "instructions": "DiskWarden MCP Server: (1) 创建大体积临时实验/构建目录前调用 disk_guardian_status 查水位，并用 register_scratch_lease 登记 TTL，任务结束用 reclaim_completed_scratch 安全回收；(2) 如需给 DiskWarden 新增/调整/停用清理或保护规则，先用 list_cleanup_rules 查看现有规则，再用 preview_cleanup_rule 预览命中范围，最后调用 add_cleanup_rule / set_cleanup_rule_enabled / remove_cleanup_rule 写入 rules.toml。"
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
            "description": "安全回收已完成的临时沙盒或构建目录（代替直接运行 rm -rf），也支持 caches_only=true 保留沙盒本身、仅清理其内部构建缓存。强制经过 DiskWarden SafetyGuard 五维风控校验（活锁/Docker/Git脏状态/.diskwardenkeep/系统路径拒止），默认同盘暂存并记录审计，保留期可配置。暂存不立即释放空间，演练不改动目标。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "待回收的临时沙盒或构建目录路径" },
                    "mode": {
                        "type": "string",
                        "enum": ["same_volume_trash", "fast_purge"],
                        "default": "same_volume_trash",
                        "description": "回收方式：默认 same_volume_trash（可请求还原）"
                    },
                    "caches_only": {
                        "type": "boolean",
                        "default": false,
                        "description": "是否仅清理该沙盒内部的构建/临时缓存（如 target/build/.dart_tool/flutter_build/node_modules/gradle caches），完整保留沙盒本身（源码/脚本/交付物）"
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
            "description": "只读查询当前机器可回收磁盘空间摘要。默认采用 history_first 历史优先模式：优先直接探测历史已清理目录与已知热点（优先局部扫描），仅冷启动零历史或显式指定 mode=\"full\" 时才执行全盘五环扫描。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "rings": {
                        "type": "array",
                        "items": {
                            "type": "string",
                            "enum": ["agent_state", "agent_sprawl", "pattern_and_caches", "model_hub", "container_vhdx"]
                        },
                        "description": "可选：限定扫描的环列表；为空时覆盖全部环"
                    },
                    "mode": {
                        "type": "string",
                        "enum": ["history_first", "history_only", "full"],
                        "default": "history_first",
                        "description": "扫描策略：history_first（默认，有历史记录时直接快扫历史目录免全盘扫）、history_only（严格仅查历史清理目录）、full（强制全盘五环探索扫描）"
                    },
                    "drive": {
                        "type": "string",
                        "description": "可选：聚焦或优先检查指定盘符（如 \"C:\" 或 \"D:\"）"
                    }
                }
            }
        }),
        json!({
            "name": "list_cleanup_rules",
            "description": "查询 DiskWarden 当前生效的全部规则（rules.toml），包括 custom / temp / retain / workspace_artifact / sandbox_root / extra_workspace_root / protected_glob 7 大类以及内置规则 ID 清单。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "category": {
                        "type": "string",
                        "enum": ["all", "custom", "temp", "retain", "workspace_artifact", "sandbox_root", "extra_workspace_root", "protected_glob"],
                        "default": "all",
                        "description": "按规则类别过滤，默认 all"
                    },
                    "enabled_only": {
                        "type": "boolean",
                        "default": false,
                        "description": "仅返回当前已启用的规则"
                    }
                }
            }
        }),
        json!({
            "name": "preview_cleanup_rule",
            "description": "在不修改 rules.toml 且不删除任何文件的前提下，校验一条新规则的安全性（系统路径拒止、过宽通配符校验、白名单冲突检测）并只读试扫其当前命中的磁盘项与预计可回收体积。推荐在正式调用 add_cleanup_rule 前先调用预览。",
            "inputSchema": rule_upsert_input_schema(false)
        }),
        json!({
            "name": "add_cleanup_rule",
            "description": "向 DiskWarden (rules.toml) 新增或更新一条清理/裁剪/沙盒/工程根/永久保护白名单规则，立即经由安全风控校验、原子落盘并记录到 operations.db 审计库（运行中的 DiskWarden GUI 会自动同步新规则）。默认采用安全的 L2 手动处理+同盘暂存备份策略，仅当明确确认零恢复成本且提供冷却时间与具体 glob 时才应设为 L0 自动直清。",
            "inputSchema": rule_upsert_input_schema(true)
        }),
        json!({
            "name": "set_cleanup_rule_enabled",
            "description": "启用或停用 DiskWarden 中任意规则（支持内置规则与自定义/Agent 规则），写入 rules.toml 并记录审计日志。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "id": { "type": "string", "description": "规则 ID（可先通过 list_cleanup_rules 查询）" },
                    "enabled": { "type": "boolean", "description": "true 启用 / false 停用" },
                    "category": {
                        "type": "string",
                        "enum": ["custom", "temp", "retain", "workspace_artifact", "sandbox_root"],
                        "description": "可选：限定规则所属类别"
                    },
                    "owner_agent": {
                        "type": "string",
                        "description": "调用方 Agent 标识，如 codex / antigravity / opencode / claude_code / cursor"
                    }
                },
                "required": ["id", "enabled"]
            }
        }),
        json!({
            "name": "remove_cleanup_rule",
            "description": "从 DiskWarden (rules.toml) 中移除一条规则（按 id，或对 extra_workspace_root/protected_glob 按原路径/模式值移除）。内置规则默认受保护禁止删除（推荐用 set_cleanup_rule_enabled 停用；除非显式传 allow_builtin=true）。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "id": { "type": "string", "description": "待删除的规则 ID（对 extra_workspace_root / protected_glob 为路径或通配模式值）" },
                    "category": {
                        "type": "string",
                        "enum": ["custom", "temp", "retain", "workspace_artifact", "sandbox_root", "extra_workspace_root", "protected_glob"],
                        "description": "可选：限定规则所属类别"
                    },
                    "allow_builtin": {
                        "type": "boolean",
                        "default": false,
                        "description": "是否允许删除内置规则（默认 false）"
                    },
                    "owner_agent": {
                        "type": "string",
                        "description": "调用方 Agent 标识，如 codex / antigravity / opencode"
                    }
                },
                "required": ["id"]
            }
        }),
    ]
}

fn rule_upsert_input_schema(include_write_flags: bool) -> Value {
    let mut props = json!({
        "category": {
            "type": "string",
            "enum": ["custom", "temp", "retain", "workspace_artifact", "sandbox_root", "extra_workspace_root", "protected_glob"],
            "description": "规则类别：custom(自定义目录/Glob)、temp(%TEMP%孤儿模式)、retain(工程内保留最新N项)、workspace_artifact(工程产物/Kondo)、sandbox_root(C2 沙盒目录)、extra_workspace_root(额外工程扫描根)、protected_glob(L3永久保护白名单)"
        },
        "id": { "type": "string", "description": "可选唯一规则 ID（仅 ASCII 字母/数字/_/-，留空自动生成）" },
        "name": { "type": "string", "description": "规则易读名称（custom/temp/retain/workspace_artifact/sandbox_root 必填）" },
        "enabled": { "type": "boolean", "default": true, "description": "是否默认启用" },
        "description": { "type": "string", "description": "规则用途说明" },
        "owner_agent": { "type": "string", "description": "添加该规则的 AI Agent 标识，如 codex / antigravity / opencode / claude_code / cursor / workbuddy" },
        "root_dir": { "type": "string", "description": "[custom] 目标绝对目录路径（支持 %LOCALAPPDATA% / ~ 展开，禁止系统目录或盘符根）" },
        "path": { "type": "string", "description": "[sandbox_root / extra_workspace_root / custom别名] 目标绝对目录路径" },
        "globs": {
            "type": "array",
            "items": { "type": "string" },
            "description": "[custom / temp] 文件或子目录匹配 Glob 列表，如 [\"*.log\", \"mytool-tmp-*\"]"
        },
        "min_age_hours": { "type": "integer", "minimum": 0, "maximum": 8760, "description": "冷却保护小时数（L0 规则强制 >= 1；custom 默认 24，temp 默认 4，retain 默认 12，kondo 默认 336）" },
        "keep_latest_n": { "type": "integer", "minimum": 1, "maximum": 1000, "description": "[custom / retain / temp] 保留最新 N 项（必须 >= 1）" },
        "restore_cost": {
            "type": "string",
            "enum": ["L0", "L2", "L3"],
            "default": "L2",
            "description": "恢复成本等级：默认 L2（手动处理+建议48h同盘暂存备份）；L0 仅用于已冷却且无任何运行中进程/句柄引用的零恢复成本孤儿垃圾（允许守护自动清理）"
        },
        "action": {
            "type": "string",
            "enum": ["same_volume_trash", "fast_purge", "retain_latest_n", "manual_only"],
            "description": "推荐动作（留空按等级与类型自动选择安全默认值）"
        },
        "lock_hints": {
            "type": "array",
            "items": { "type": "string" },
            "description": "[temp / custom] 关联可能占用该临时或缓存目录的进程名提示，如 [\"node.exe\", \"python.exe\"]"
        },
        "target_rel_suffix": { "type": "string", "description": "[retain] 工程内目标相对子目录，如 \".dart_tool/flutter_build\" 或 \".cache/builds\"" },
        "hash_dirs_only": { "type": "boolean", "default": false, "description": "[retain / custom] 是否仅裁剪 32 位十六进制哈希目录" },
        "keep_file_globs": {
            "type": "array",
            "items": { "type": "string" },
            "description": "[retain / custom] 原地保留的文件名或相对规则根目录的路径 Glob，如 dist/*.zip"
        },
        "kind": {
            "type": "string",
            "enum": ["subdir_pattern", "rel_path", "kondo_build_dir"],
            "description": "[workspace_artifact] 工程产物规则子类型"
        },
        "parent_dir": { "type": "string", "description": "[workspace_artifact:subdir_pattern] 工程内父目录相对路径，如 \".dart_tool\"" },
        "entry_globs": {
            "type": "array",
            "items": { "type": "string" },
            "description": "[workspace_artifact:subdir_pattern] 父目录下匹配的子项 Glob 列表"
        },
        "rel_path": { "type": "string", "description": "[workspace_artifact:rel_path / kondo_build_dir] 工程内相对路径，如 \"build/test_cache\" 或 \"target\"" },
        "marker_files": {
            "type": "array",
            "items": { "type": "string" },
            "description": "[workspace_artifact] 工程特征标志文件列表，如 [\"Cargo.toml\"]（kondo_build_dir 必填）"
        },
        "entry_glob": { "type": "string", "description": "[sandbox_root] 可选：仅匹配该目录下符合通配符的一级子目录，如 \"rm-p0-*\"" },
        "bucket_depth": { "type": "integer", "minimum": 1, "maximum": 2, "default": 1, "description": "[sandbox_root] 沙盒分桶深度（1 或 2）" },
        "value": { "type": "string", "description": "[extra_workspace_root / protected_glob] 目录路径或保护通配模式" },
        "pattern": { "type": "string", "description": "[protected_glob] 永久保护白名单 Glob 模式，如 \"*MyDataset*\" 或 \"*.safetensors\"" }
    });
    if include_write_flags {
        if let Some(obj) = props.as_object_mut() {
            obj.insert(
                "overwrite".into(),
                json!({ "type": "boolean", "default": false, "description": "若同 ID 规则已存在，是否覆盖更新（默认 false）" }),
            );
            obj.insert(
                "dry_run".into(),
                json!({ "type": "boolean", "default": false, "description": "设为 true 时仅校验并预览命中结果，不写入 rules.toml" }),
            );
            obj.insert(
                "include_preview".into(),
                json!({ "type": "boolean", "description": "可选：保存后是否顺带返回即时试扫命中摘要（对 custom/temp/sandbox_root 默认 true）" }),
            );
        }
    }
    json!({
        "type": "object",
        "properties": props,
        "required": ["category"]
    })
}

fn dispatch_tool_call(name: &str, args: &Value, config: &DiskWardenConfig) -> Value {
    match name {
        "disk_guardian_status" => tool_disk_guardian_status(config),
        "register_scratch_lease" => tool_register_scratch_lease(args, config),
        "reclaim_completed_scratch" => tool_reclaim_completed_scratch(args, config),
        "inspect_reclaimable_bloat" => tool_inspect_reclaimable_bloat(args, config),
        "list_cleanup_rules" => tool_list_cleanup_rules(args, config),
        "preview_cleanup_rule" => tool_preview_cleanup_rule(args, config),
        "add_cleanup_rule" => tool_add_cleanup_rule(args, config),
        "set_cleanup_rule_enabled" => tool_set_cleanup_rule_enabled(args, config),
        "remove_cleanup_rule" => tool_remove_cleanup_rule(args, config),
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
    if let Err(e) = crate::foundation::executor::same_vol_trash::reconcile_interrupted_trash(&audit) {
        return mcp_error(format!("暂存核对失败，无法确认待决统计：{e}"));
    }
    let rules = config.load_rules();
    audit.ensure_history_backfilled(&rules);
    let staged_trash_count = audit.count_staged_trash().0;
    let (pending_trash_count, pending_trash_bytes) = audit.count_pending_trash();
    let total_guardian_freed = audit.total_guardian_freed_bytes();
    let hist_summary = audit.history_target_summary(5);
    let top_hotspots: Vec<Value> = hist_summary
        .top_targets
        .iter()
        .map(|h| {
            json!({
                "drive": h.drive,
                "ring": h.ring,
                "tier": h.tier,
                "name": h.name,
                "path": h.path,
                "clean_count": h.clean_count,
                "total_freed_bytes": h.total_freed_bytes,
                "total_freed_human": format_bytes(h.total_freed_bytes),
            })
        })
        .collect();

    let payload = json!({
        "status": if any_critical { "critical" } else { "healthy" },
        "recommended_scratch_drive": recommended,
        "guidance": if any_critical {
            format!("检测到低水位分区告警！请勿向低水位分区写入大体积构建/沙盒，优先使用 {}；腾空间请优先清理历史清理热点目录（免全盘扫）。", recommended)
        } else {
            format!("磁盘水位正常，建议临时构建/实验沙盒优先写入 {} 并调用 register_scratch_lease 登记 TTL。", recommended)
        },
        "drives": drives,
        "staged_trash_count": staged_trash_count,
        "pending_trash_count": pending_trash_count,
        "pending_trash_bytes": pending_trash_bytes,
        "guardian_total_freed_bytes": total_guardian_freed,
        "guardian_total_freed_human": format_bytes(total_guardian_freed),
        "cleanup_history_hotspots_count": hist_summary.total_targets,
        "cleanup_history_cleaned_count": hist_summary.cleaned_targets,
        "cleanup_history_cumulative_freed_human": crate::platform_fs::format_bytes_signed(hist_summary.cumulative_freed_bytes),
        "top_history_hotspots": top_hotspots,
    });
    mcp_ok(&payload)
}

fn tool_register_scratch_lease(args: &Value, config: &DiskWardenConfig) -> Value {
    let Some(path_str) = args.get("path").and_then(|v| v.as_str()).map(str::trim).filter(|s| !s.is_empty()) else {
        return mcp_error("缺少必填参数 path".into());
    };
    let target = Path::new(path_str);
    if !target.is_absolute() || !target.is_dir() {
        return mcp_error("请指定现有沙盒目录的绝对路径".into());
    }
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
    let keep_globs: Vec<String> = match args.get("keep_deliverables") {
        Some(value) => match serde_json::from_value(value.clone()) {
            Ok(globs) => globs,
            Err(_) => return mcp_error("keep_deliverables 必须是字符串数组".into()),
        },
        None => Vec::new(),
    };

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
    if !target.is_absolute() || !target.is_dir() {
        return mcp_error("请指定现有沙盒目录的绝对路径".into());
    }
    for key in ["dry_run", "caches_only", "force_expire_lease"] {
        if args.get(key).is_some_and(|v| !v.is_boolean()) {
            return mcp_error(format!("{key} 必须是布尔值"));
        }
    }
    if args.get("mode").is_some_and(|v| !matches!(v.as_str(), Some("fast_purge" | "same_volume_trash"))) {
        return mcp_error("mode 应为 fast_purge 或 same_volume_trash".into());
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
    let caches_only = args
        .get("caches_only")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    use crate::foundation::executor::lease_policy::prepare_mcp;
    let rules = match config.load_rules_strict() {
        Ok(value) => value,
        Err(e) => return mcp_error(e),
    };
    let gcfg = match config.load_guardian_config_strict() {
        Ok(value) => value,
        Err(e) => return mcp_error(e),
    };
    let guard = SafetyGuard::capture(&rules, true);

    if caches_only {
        if let Err(e) = crate::foundation::executor::lease_policy::validate_mcp_directory(target, force_expire_lease) {
            return mcp_error(e);
        }
        let node_name = target
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| target.display().to_string());
        let caches = discover_sandbox_build_caches(
            target,
            &node_name,
            false,
            &rules,
            &guard,
            now_unix_secs(),
            0,
        );
        // 受保护项必须进入同一份报告，不能过滤后把混合结果误报为全部成功。
        let reqs: Vec<GovernanceExecRequest> = caches.into_iter().map(|mut node| {
            let blocked = if let Some(ev) = node.lock_evidence.iter().find(|e| e.is_hard_blocker) {
                Some(format!("{} ({})", ev.summary, ev.detail))
            } else if node.recommended_action == GovernanceAction::ManualOnly || node.reclaimable_bytes == 0 {
                Some("当前无可安全回收的缓存，已跳过".to_string())
            } else {
                prepare_mcp(&mut node, target, force_expire_lease).err()
            };
            let selected = if let Some(reason) = blocked {
                node.metadata.insert("mcp_skip_reason".into(), reason);
                GovernanceAction::ManualOnly
            } else if let Err(reason) = choose_cache_action(node.recommended_action, action) {
                node.metadata.insert("mcp_skip_reason".into(), reason.into());
                GovernanceAction::ManualOnly
            } else if node.recommended_action == GovernanceAction::RetainLatestN {
                GovernanceAction::RetainLatestN
            } else {
                action
            };
            GovernanceExecRequest { node, action: selected, destination: None }
        }).collect();
        let cache_count = reqs.len();
        let executor = CleanupExecutor::new(config.clone(), gcfg);
        let report = executor.execute_batch_with_context(
            &reqs,
            Some(&guard),
            dry_run,
            ExecAuditContext {
                source: "mcp".into(),
                trigger_reason: "mcp:reclaim_completed_scratch:caches_only".into(),
                title: format!(
                    "MCP 仅清沙盒构建缓存 · {} ({cache_count} 项){}",
                    node_name,
                    if dry_run { " (演练)" } else { "" }
                ),
                summary: None,
                guardian_run_id: None,
                related_operation_id: None,
                save_to_audit: true,
            },
        );
        return reclaim_response(report, true, cache_count);
    }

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
        let blocked = audit.record_event(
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
                "reclaimed": false,
                "status": "blocked",
                "operation_id": blocked.operation_id,
                "audit_error": blocked.audit_error,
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
    let mut node = GovernanceNode {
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

    if let Err(e) = prepare_mcp(&mut node, target, force_expire_lease) {
        return mcp_error(e);
    }
    let executor = CleanupExecutor::new(config.clone(), gcfg);
    let report = executor.execute_batch_with_context(
        &[GovernanceExecRequest {
            node,
            action,
            destination: None,
        }],
        Some(&guard),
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
    reclaim_response(report, false, 0)
}

fn reclaim_response(report: crate::models::DiffReport, caches_only: bool, cache_count: usize) -> Value {
    let needs_recovery = report.items.iter().flat_map(|i| &i.affected_paths)
        .any(|p| matches!(p.outcome.as_str(), "staged_pending" | "restored_pending" | "needs_recovery"));
    let changed = !report.dry_run && report.items.iter()
        .any(|i| matches!(i.status.as_str(), "success" | "partial"));
    let error = report.audit_error.is_some() || report.items.iter()
        .any(|i| matches!(i.status.as_str(), "failed" | "partial" | "blocked"));
    let skipped = report.items.iter().filter(|i| i.status == "skipped").count();
    let status = if error || (changed && skipped > 0) {
        if changed { "partial" } else { "failed" }
    } else if report.dry_run {
        "dry_run"
    } else if changed {
        "success"
    } else {
        "skipped"
    };
    let mut result = mcp_ok(&json!({
        "status": status,
        "operation_id": report.operation_id,
        "reclaimed": changed,
        "needs_recovery": needs_recovery,
        "caches_only": caches_only,
        "cache_count": cache_count,
        "dry_run": report.dry_run,
        "report": report,
    }));
    result["isError"] = json!(error || status == "partial" || (skipped > 0 && !changed));
    result
}

fn choose_cache_action(
    recommended: GovernanceAction,
    requested: GovernanceAction,
) -> Result<GovernanceAction, &'static str> {
    if recommended == GovernanceAction::RetainLatestN
        && requested == GovernanceAction::SameVolumeTrash
    {
        Err("该缓存需要保留最新项规划，当前仅支持显式 fast_purge，已跳过以避免绕过暂存")
    } else if recommended == GovernanceAction::RetainLatestN {
        Ok(GovernanceAction::RetainLatestN)
    } else {
        Ok(requested)
    }
}

fn tool_inspect_reclaimable_bloat(args: &Value, config: &DiskWardenConfig) -> Value {
    let rules = config.load_rules();
    let gcfg = config.load_guardian_config();
    let filter: Option<Vec<RingKind>> = args.get("rings").and_then(|v| v.as_array()).map(|arr| {
        arr.iter()
            .filter_map(|x| x.as_str().and_then(RingKind::from_code))
            .collect()
    });
    let mode = args
        .get("mode")
        .and_then(|v| v.as_str())
        .unwrap_or("history_first");
    let drive_filter = args
        .get("drive")
        .and_then(|v| v.as_str())
        .and_then(extract_drive_key);

    let report = if mode == "full" {
        let registry = RingRegistry::default_all(false);
        registry.scan_rings(config, &rules, &gcfg, filter.as_deref(), false)
    } else {
        let audit = AuditStore::new(config.history_db_path());
        audit.ensure_history_backfilled(&rules);
        let mut pref_drives: Vec<String> = drive_filter.clone().into_iter().collect();
        for d in list_disk_drives() {
            let st = DriveWatermarkStatus::from_drive(&d, gcfg.warning_free_gb, gcfg.critical_free_gb);
            if st.level == WatermarkLevel::Critical {
                if let Some(dk) = extract_drive_key(&st.drive) {
                    if !pref_drives.contains(&dk) {
                        pref_drives.push(dk);
                    }
                }
            }
        }
        let mut targets =
            audit.list_history_targets_prioritized(&pref_drives, filter.as_deref(), false, 200);
        if let Some(dk) = &drive_filter {
            targets.retain(|t| t.drive == *dk);
        }
        if mode == "history_only" || !targets.is_empty() {
            let guard = SafetyGuard::capture(&rules, false);
            let probe = probe_history_targets(&targets, &rules, &guard, Some(&audit));
            build_report_from_history_probe(&probe, &gcfg, mode)
        } else {
            let registry = RingRegistry::default_all(false);
            registry.scan_rings(config, &rules, &gcfg, filter.as_deref(), false)
        }
    };

    // 返回紧凑高信噪比摘要（避免把数千子节点灌爆 Agent 上下文）
    let top_reclaimable: Vec<Value> = report
        .nodes
        .iter()
        .filter(|n| n.reclaimable_bytes > 0)
        .filter(|n| {
            drive_filter
                .as_deref()
                .map(|df| extract_drive_key(&n.path).as_deref() == Some(df))
                .unwrap_or(true)
        })
        .take(20)
        .map(|n| {
            let (sb_cache_cnt, _, sb_cache_rec, _) = if n.ring == RingKind::AgentSprawl {
                sandbox_cache_stats(n)
            } else {
                (0, 0, 0, 0)
            };
            json!({
                "ring": n.ring.code(),
                "name": n.name,
                "path": n.path,
                "tier": n.effective_tier.code(),
                "action": n.recommended_action.as_str(),
                "disk_bytes": n.disk_bytes,
                "reclaimable_bytes": n.reclaimable_bytes,
                "reclaimable_human": format_bytes(n.reclaimable_bytes),
                "sandbox_cache_count": sb_cache_cnt,
                "sandbox_cache_reclaimable_bytes": sb_cache_rec,
                "sandbox_cache_reclaimable_human": format_bytes(sb_cache_rec),
                "locked": n.has_hard_blocker(),
            })
        })
        .collect();

    mcp_ok(&json!({
        "scanned_at": report.scanned_at,
        "duration_seconds": report.duration_seconds,
        "scan_mode": report.scan_mode,
        "full_scan_skipped": report.full_scan_skipped,
        "history_targets_probed": report.history_targets_probed,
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

fn tool_list_cleanup_rules(args: &Value, config: &DiskWardenConfig) -> Value {
    let category = args.get("category").and_then(|v| v.as_str());
    let enabled_only = args
        .get("enabled_only")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    match list_rules_view(config, category, enabled_only) {
        Ok(view) => mcp_ok(&serde_json::to_value(view).unwrap_or_else(|_| json!({}))),
        Err(e) => mcp_error(e),
    }
}

fn tool_preview_cleanup_rule(args: &Value, config: &DiskWardenConfig) -> Value {
    let input: RuleUpsertInput = match serde_json::from_value(args.clone()) {
        Ok(v) => v,
        Err(e) => return mcp_error(format!("规则参数解析失败: {e}")),
    };
    match preview_rule(config, &input, None, None) {
        Ok(res) => mcp_ok(&serde_json::to_value(res).unwrap_or_else(|_| json!({}))),
        Err(e) => mcp_error(e),
    }
}

fn tool_add_cleanup_rule(args: &Value, config: &DiskWardenConfig) -> Value {
    let mut input: RuleUpsertInput = match serde_json::from_value(args.clone()) {
        Ok(v) => v,
        Err(e) => return mcp_error(format!("规则参数解析失败: {e}")),
    };
    if input.owner_agent.as_deref().map(str::trim).unwrap_or("").is_empty() {
        input.owner_agent = Some("mcp_agent".into());
    }
    let default_preview = matches!(
        RuleCategory::from_str_loose(&input.category),
        Some(
            RuleCategory::Custom
                | RuleCategory::Temp
                | RuleCategory::SandboxRoot
                | RuleCategory::ProtectedGlob
        )
    );
    let include_preview = args
        .get("include_preview")
        .and_then(|v| v.as_bool())
        .unwrap_or(default_preview);

    match upsert_rule(config, &input, "mcp", include_preview) {
        Ok(res) => mcp_ok(&serde_json::to_value(res).unwrap_or_else(|_| json!({}))),
        Err(e) => mcp_error(e),
    }
}

fn tool_set_cleanup_rule_enabled(args: &Value, config: &DiskWardenConfig) -> Value {
    let Some(id) = args
        .get("id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return mcp_error("缺少必填参数 id".into());
    };
    let Some(enabled) = args.get("enabled").and_then(|v| v.as_bool()) else {
        return mcp_error("缺少必填布尔参数 enabled".into());
    };
    let category = args.get("category").and_then(|v| v.as_str());
    let owner = args.get("owner_agent").and_then(|v| v.as_str());
    match set_rule_enabled(config, id, category, enabled, owner, "mcp") {
        Ok(res) => mcp_ok(&serde_json::to_value(res).unwrap_or_else(|_| json!({}))),
        Err(e) => mcp_error(e),
    }
}

fn tool_remove_cleanup_rule(args: &Value, config: &DiskWardenConfig) -> Value {
    let Some(id) = args
        .get("id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return mcp_error("缺少必填参数 id".into());
    };
    let category = args.get("category").and_then(|v| v.as_str());
    let allow_builtin = args
        .get("allow_builtin")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let owner = args.get("owner_agent").and_then(|v| v.as_str());
    match remove_rule(config, id, category, allow_builtin, owner, "mcp") {
        Ok(res) => mcp_ok(&serde_json::to_value(res).unwrap_or_else(|_| json!({}))),
        Err(e) => mcp_error(e),
    }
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

#[cfg(test)]
mod reclaim_response_tests {
    use super::reclaim_response;
    use crate::models::{DiffItem, DiffReport};
    use serde_json::Value;

    #[test]
    fn reclaim_response_distinguishes_changes_from_errors() {
        // 子项结果、演练、审计失败 → status、reclaimed、isError。
        for (items, dry_run, audit_failed, status, reclaimed, is_error) in [
            (&["success"][..], false, false, "success", true, false),
            (&["dry_run"], true, false, "dry_run", false, false),
            (&["success", "failed"], false, false, "partial", true, true),
            (&["success", "skipped"], false, false, "partial", true, true),
            (&["partial"], false, false, "partial", true, true),
            (&["skipped"], false, false, "skipped", false, true),
            (&[], false, false, "skipped", false, false),
            (&["failed"], false, false, "failed", false, true),
            (&["blocked"], false, false, "failed", false, true),
            (&["success"], false, true, "partial", true, true),
            (&["dry_run"], true, true, "failed", false, true),
        ] {
            let report = DiffReport {
                dry_run,
                audit_error: audit_failed.then(|| "模拟审计写入失败".to_owned()),
                items: items.iter().map(|&status| DiffItem {
                    status: status.to_owned(),
                    ..Default::default()
                }).collect(),
                ..Default::default()
            };
            let rpc = reclaim_response(report, true, items.len());
            let body: Value = serde_json::from_str(rpc["content"][0]["text"].as_str().unwrap()).unwrap();
            assert_eq!(body["status"], status, "{rpc}");
            assert_eq!(body["reclaimed"], reclaimed, "{rpc}");
            assert_eq!(rpc["isError"], is_error, "{rpc}");
        }
    }
}

#[cfg(test)]
mod reclaim_action_tests {
    use super::choose_cache_action;
    use crate::foundation::types::GovernanceAction;

    #[test]
    fn retain_cache_cannot_bypass_trash_mode() {
        assert!(choose_cache_action(
            GovernanceAction::RetainLatestN,
            GovernanceAction::SameVolumeTrash
        )
        .is_err());
        assert_eq!(
            choose_cache_action(
                GovernanceAction::RetainLatestN,
                GovernanceAction::FastPurge
            )
            .unwrap(),
            GovernanceAction::RetainLatestN
        );
    }
}
