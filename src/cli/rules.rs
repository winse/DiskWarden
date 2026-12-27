use crate::config::DiskWardenConfig;
use crate::foundation::audit_store::AuditStore;
use crate::foundation::platform_fs::format_bytes;
use crate::foundation::rule_manager::{
    list_rules_view, preview_rule, remove_rule, set_rule_enabled, upsert_rule, RuleCategory,
    RuleUpsertInput,
};
use std::fs;
use super::{RuleSpecCliArgs, RulesCommands};

pub(super) fn run(cfg: DiskWardenConfig, cmd: RulesCommands) -> i32 {
    match cmd {
        RulesCommands::List {
            category,
            enabled_only,
            json,
        } => list(cfg, category, enabled_only, json),
        RulesCommands::Add(args) => add(cfg, args),
        RulesCommands::Preview(args) => preview(cfg, args),
        RulesCommands::Enable {
            id,
            category,
            agent,
            json,
        } => match set_rule_enabled(
            &cfg,
            &id,
            category.as_deref(),
            true,
            agent.as_deref(),
            "cli",
        ) {
            Ok(res) => {
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&res).unwrap_or_else(|_| "{}".into())
                    );
                } else {
                    println!("{}", res.summary);
                }
                0
            }
            Err(e) => {
                if json {
                    println!("{}", serde_json::json!({ "saved": false, "error": e }));
                } else {
                    eprintln!("启用规则失败: {e}");
                }
                1
            }
        },
        RulesCommands::Disable {
            id,
            category,
            agent,
            json,
        } => match set_rule_enabled(
            &cfg,
            &id,
            category.as_deref(),
            false,
            agent.as_deref(),
            "cli",
        ) {
            Ok(res) => {
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&res).unwrap_or_else(|_| "{}".into())
                    );
                } else {
                    println!("{}", res.summary);
                }
                0
            }
            Err(e) => {
                if json {
                    println!("{}", serde_json::json!({ "saved": false, "error": e }));
                } else {
                    eprintln!("停用规则失败: {e}");
                }
                1
            }
        },
        RulesCommands::Remove {
            id,
            category,
            allow_builtin,
            agent,
            json,
        } => match remove_rule(
            &cfg,
            &id,
            category.as_deref(),
            allow_builtin,
            agent.as_deref(),
            "cli",
        ) {
            Ok(res) => {
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&res).unwrap_or_else(|_| "{}".into())
                    );
                } else {
                    println!("{}", res.summary);
                }
                0
            }
            Err(e) => {
                if json {
                    println!("{}", serde_json::json!({ "saved": false, "error": e }));
                } else {
                    eprintln!("移除规则失败: {e}");
                }
                1
            }
        },
        RulesCommands::Export { force } => export(cfg, force),
        RulesCommands::Path => {
            println!("rules.toml    : {}", cfg.rules_path().display());
            println!("guardian.toml : {}", cfg.guardian_config_path().display());
            0
        }
        RulesCommands::ImportLegacyExamples { apply } => import_legacy_examples(cfg, apply),
    }
}

fn list(cfg: DiskWardenConfig, category: Option<String>, enabled_only: bool, json: bool) -> i32 {
    if json {
        match list_rules_view(&cfg, category.as_deref(), enabled_only) {
            Ok(view) => {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&view).unwrap_or_else(|_| "{}".into())
                );
                0
            }
            Err(e) => {
                eprintln!("读取规则库失败: {e}");
                1
            }
        }
    } else {
        let rules = match cfg.load_rules_strict() {
            Ok(rules) => rules,
            Err(e) => {
                eprintln!("读取规则库失败: {e}");
                return 1;
            }
        };
        println!("=== DiskWarden 规则库 ({}) ===", cfg.rules_path().display());
        println!(
            "TEMP 规则: {} 条 | 保留最新 N 项规则: {} 条 | 工程产物规则: {} 条 | 沙盒根: {} 个 | 自定义规则: {} 条 | 额外工程根: {} 个 | 白名单: {} 条",
            rules.temp_rules.len(),
            rules.retain_rules.len(),
            rules.workspace_artifact_rules.len(),
            rules.sandbox_roots.len(),
            rules.custom_rules.len(),
            rules.extra_workspace_roots.len(),
            rules.protected_globs.len()
        );
        let cat_filter = category
            .as_deref()
            .filter(|s| !s.eq_ignore_ascii_case("all"))
            .and_then(RuleCategory::from_str_loose);
        let show_cat = |c: RuleCategory| cat_filter.is_none() || cat_filter == Some(c);
        let show_en = |en: bool| !enabled_only || en;

        if show_cat(RuleCategory::Temp) {
            for r in rules.temp_rules.iter().filter(|r| show_en(r.enabled)) {
                let by = r
                    .created_by
                    .as_deref()
                    .map(|a| format!(" [by:{a}]"))
                    .unwrap_or_default();
                let keep_tag = r
                    .keep_latest_n
                    .map(|n| format!(", 保留最新 {n} 项"))
                    .unwrap_or_default();
                println!(
                    "  [TEMP][{}][{}] {} ({}) {:?}, 冷却 {}h{}{}",
                    if r.enabled { "ON" } else { "OFF" },
                    r.restore_cost,
                    r.id,
                    r.name,
                    r.globs,
                    r.min_age_hours,
                    keep_tag,
                    by
                );
            }
        }
        if show_cat(RuleCategory::Retain) {
            for r in rules.retain_rules.iter().filter(|r| show_en(r.enabled)) {
                let by = r
                    .created_by
                    .as_deref()
                    .map(|a| format!(" [by:{a}]"))
                    .unwrap_or_default();
                println!(
                    "  [RETAIN][{}][{}] {} ({}) {} -> 保留最新 {}{}",
                    if r.enabled { "ON" } else { "OFF" },
                    r.restore_cost,
                    r.id,
                    r.name,
                    r.target_rel_suffix,
                    r.keep_latest_n,
                    by
                );
            }
        }
        if show_cat(RuleCategory::WorkspaceArtifact) {
            for r in rules
                .workspace_artifact_rules
                .iter()
                .filter(|r| show_en(r.enabled))
            {
                let by = r
                    .created_by
                    .as_deref()
                    .map(|a| format!(" [by:{a}]"))
                    .unwrap_or_default();
                println!(
                    "  [WS][{}][{}] {} ({}) kind={} 冷却 {}h{}",
                    if r.enabled { "ON" } else { "OFF" },
                    r.restore_cost,
                    r.id,
                    r.name,
                    r.kind,
                    r.min_age_hours,
                    by
                );
            }
        }
        if show_cat(RuleCategory::SandboxRoot) {
            for r in rules.sandbox_roots.iter().filter(|r| show_en(r.enabled)) {
                let by = r
                    .created_by
                    .as_deref()
                    .map(|a| format!(" [by:{a}]"))
                    .unwrap_or_default();
                println!(
                    "  [SANDBOX][{}] {} ({}) -> {} (depth={}){}",
                    if r.enabled { "ON" } else { "OFF" },
                    r.id,
                    r.name,
                    r.path,
                    r.bucket_depth,
                    by
                );
            }
        }
        if show_cat(RuleCategory::Custom) {
            for r in rules.custom_rules.iter().filter(|r| show_en(r.enabled)) {
                let by = r
                    .created_by
                    .as_deref()
                    .map(|a| format!(" [by:{a}]"))
                    .unwrap_or_default();
                let keep_tag = r
                    .keep_latest_n
                    .map(|n| format!(", 保留最新 {n} 项"))
                    .unwrap_or_default();
                println!(
                    "  [CUSTOM][{}][{}] {} ({}) {} {:?} 冷却 {}h{}{}",
                    if r.enabled { "ON" } else { "OFF" },
                    r.restore_cost,
                    r.id,
                    r.name,
                    r.root_dir,
                    r.globs,
                    r.min_age_hours,
                    keep_tag,
                    by
                );
            }
        }
        if show_cat(RuleCategory::ExtraWorkspaceRoot) {
            for p in &rules.extra_workspace_roots {
                println!("  [WORKSPACE_ROOT] {p}");
            }
        }
        if show_cat(RuleCategory::ProtectedGlob) {
            for p in &rules.protected_globs {
                println!("  [PROTECTED] {p}");
            }
        }
        0
    }
}

fn add(cfg: DiskWardenConfig, args: RuleSpecCliArgs) -> i32 {
    let json_out = args.json;
    match build_rule_upsert_input_from_cli(&args, false) {
        Ok(input) => {
            let default_preview = matches!(
                RuleCategory::from_str_loose(&input.category),
                Some(
                    RuleCategory::Custom
                        | RuleCategory::Temp
                        | RuleCategory::SandboxRoot
                        | RuleCategory::ProtectedGlob
                )
            );
            match upsert_rule(&cfg, &input, "cli", default_preview) {
                Ok(res) => {
                    if json_out {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&res)
                                .unwrap_or_else(|_| "{}".into())
                        );
                    } else {
                        println!("{}", res.summary);
                        println!("  规则文件: {}", res.rules_path);
                        if let Some(op) = &res.operation_id {
                            println!("  审计 ID : {op}");
                        }
                        if let Some(prev) = &res.preview {
                            println!(
                                "  试扫预览: 命中 {} 项，预计可回收 {}",
                                prev.matched_items, prev.reclaimable_human
                            );
                            for w in &prev.warnings {
                                println!("  提示    : {w}");
                            }
                        }
                    }
                    0
                }
                Err(e) => {
                    if json_out {
                        println!(
                            "{}",
                            serde_json::json!({ "saved": false, "error": e })
                        );
                    } else {
                        eprintln!("添加规则失败: {e}");
                    }
                    1
                }
            }
        }
        Err(e) => {
            if json_out {
                println!("{}", serde_json::json!({ "saved": false, "error": e }));
            } else {
                eprintln!("规则参数错误: {e}");
            }
            1
        }
    }
}

fn preview(cfg: DiskWardenConfig, args: RuleSpecCliArgs) -> i32 {
    let json_out = args.json;
    match build_rule_upsert_input_from_cli(&args, true) {
        Ok(input) => match preview_rule(&cfg, &input, None, None) {
            Ok(res) => {
                if json_out {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&res)
                            .unwrap_or_else(|_| "{}".into())
                    );
                } else {
                    println!(
                        "=== 规则试扫预览 [{}] {} ===",
                        res.category, res.rule_id
                    );
                    println!(
                        "校验通过 | 命中节点 {} / 条目 {} | 总占 {} | 预计可回收 {} | 锁定 {}",
                        res.matched_nodes,
                        res.matched_items,
                        format_bytes(res.total_disk_bytes),
                        res.reclaimable_human,
                        res.locked_count
                    );
                    for w in &res.warnings {
                        println!("  提示: {w}");
                    }
                    for s in &res.sample_matches {
                        println!(
                            "  - [{}][{}] {} | 可回收 {} | {}",
                            s.tier, s.action, s.name, s.reclaimable_human, s.path
                        );
                    }
                }
                0
            }
            Err(e) => {
                if json_out {
                    println!("{}", serde_json::json!({ "valid": false, "error": e }));
                } else {
                    eprintln!("规则校验/预览失败: {e}");
                }
                1
            }
        },
        Err(e) => {
            if json_out {
                println!("{}", serde_json::json!({ "valid": false, "error": e }));
            } else {
                eprintln!("规则参数错误: {e}");
            }
            1
        }
    }
}

fn export(cfg: DiskWardenConfig, force: bool) -> i32 {
    let audit = AuditStore::new(cfg.history_db_path());
    match cfg.export_builtin_rules(force) {
        Ok(p) => {
            let summary = format!("已导出内置规则库到 {}", p.display());
            let _ = audit.record_config_save(
                "config_change",
                "export_builtin_rules",
                "CLI 导出内置规则库 (rules.toml)",
                &p,
                &summary,
                &format!("force={force} · 写入路径 {}", p.display()),
                true,
            );
            println!("{summary}");
            0
        }
        Err(e) => {
            let _ = audit.record_config_save(
                "config_change",
                "export_builtin_rules",
                "CLI 导出内置规则库（失败）",
                &cfg.rules_path(),
                &format!("导出规则库失败: {e}"),
                &e.to_string(),
                false,
            );
            eprintln!("导出规则库失败: {e}");
            1
        }
    }
}

fn import_legacy_examples(cfg: DiskWardenConfig, apply: bool) -> i32 {
    match cfg.import_legacy_examples(apply) {
        Ok(ids) => {
            let message = format!(
                "{} {} 条停用示例：{}",
                if apply { "已导入" } else { "预览（--apply 导入）" },
                ids.len(), ids.join(", ")
            );
            if apply && !ids.is_empty() {
                AuditStore::new(cfg.history_db_path()).record_config_save(
                    "config_change", "save_rules_config", "导入停用的旧环境示例",
                    &cfg.rules_path(), &message, &ids.join(", "), true,
                );
            }
            println!("{message}");
            0
        }
        Err(e) => {
            eprintln!("导入失败：{e}");
            1
        }
    }
}

fn build_rule_upsert_input_from_cli(
    args: &RuleSpecCliArgs,
    force_dry_run: bool,
) -> Result<RuleUpsertInput, String> {
    let mut input: RuleUpsertInput = if let Some(raw_json) = &args.json_spec {
        serde_json::from_str(raw_json).map_err(|e| format!("解析 --json-spec 失败: {e}"))?
    } else if let Some(file_path) = &args.from_file {
        let raw = fs::read_to_string(file_path)
            .map_err(|e| format!("读取规则 JSON 文件 {} 失败: {e}", file_path.display()))?;
        serde_json::from_str(&raw).map_err(|e| format!("解析规则 JSON 文件失败: {e}"))?
    } else {
        let category = args
            .category
            .clone()
            .or_else(|| {
                if args.root_dir.is_some() {
                    Some("custom".into())
                } else {
                    None
                }
            })
            .ok_or_else(|| {
                "缺少必填参数 --category（可选: custom / temp / retain / workspace_artifact / sandbox_root / extra_workspace_root / protected_glob），或使用 --json-spec / --from-file"
                    .to_string()
            })?;
        RuleUpsertInput {
            category,
            id: args.id.clone(),
            name: args.name.clone(),
            enabled: Some(!args.disabled),
            description: args.description.clone(),
            owner_agent: args.agent.clone(),
            overwrite: args.overwrite,
            dry_run: args.dry_run || force_dry_run,
            root_dir: args.root_dir.clone(),
            path: args.path.clone(),
            globs: args.globs.clone(),
            min_age_hours: args.min_age_hours,
            keep_latest_n: args.keep_latest_n,
            restore_cost: args.tier.clone(),
            action: args.action.clone(),
            lock_hints: args.lock_hints.clone(),
            target_rel_suffix: args.target_rel_suffix.clone(),
            hash_dirs_only: if args.hash_dirs_only {
                Some(true)
            } else {
                None
            },
            keep_file_globs: args.keep_file_globs.clone(),
            kind: args.kind.clone(),
            parent_dir: args.parent_dir.clone(),
            entry_globs: args.entry_globs.clone(),
            rel_path: args.rel_path.clone(),
            marker_files: args.marker_files.clone(),
            entry_glob: args.entry_glob.clone(),
            bucket_depth: args.bucket_depth,
            value: args.value.clone(),
            pattern: None,
        }
    };

    if let Some(ag) = &args.agent {
        input.owner_agent = Some(ag.clone());
    }
    if args.overwrite {
        input.overwrite = true;
    }
    if args.dry_run || force_dry_run {
        input.dry_run = true;
    }
    if args.disabled {
        input.enabled = Some(false);
    }
    Ok(input)
}
