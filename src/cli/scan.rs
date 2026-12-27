use crate::config::DiskWardenConfig;
use crate::domains::RingRegistry;
use crate::foundation::audit_store::AuditStore;
use crate::foundation::guard::SafetyGuard;
use crate::foundation::history_index::{build_report_from_history_probe, probe_history_targets};
use crate::foundation::platform_fs::{extract_drive_key, format_bytes, list_disk_drives};
use crate::foundation::types::RingKind;
use crate::scanner::AssetScanner;
use std::path::Path;

pub(super) struct Options {
    pub(super) tools: Option<Vec<String>>,
    pub(super) rings: Option<Vec<String>>,
    pub(super) include_optional: bool,
    pub(super) deep_locks: bool,
    pub(super) history_first: bool,
    pub(super) history_only: bool,
    pub(super) drive: Option<String>,
    pub(super) json: bool,
}

pub(super) fn run(cfg: DiskWardenConfig, options: Options) -> i32 {
    let Options {
        tools,
        rings,
        include_optional,
        deep_locks,
        history_first,
        history_only,
        drive,
        json,
    } = options;
    if rings.is_some() || history_first || history_only {
        let ring_args = rings.unwrap_or_default();
        let parsed: Vec<RingKind> = if ring_args.is_empty()
            || ring_args.iter().any(|s| s.eq_ignore_ascii_case("all"))
        {
            Vec::new()
        } else {
            ring_args
                .iter()
                .filter_map(|s| RingKind::from_code(s))
                .collect()
        };
        let rules = cfg.load_rules();
        let gcfg = cfg.load_guardian_config();
        let ring_filter_opt = if parsed.is_empty() {
            None
        } else {
            Some(parsed.as_slice())
        };
        let pref_drives: Vec<String> = drive
            .as_deref()
            .and_then(extract_drive_key)
            .into_iter()
            .collect();

        let report = if history_only || history_first {
            let audit = AuditStore::new(cfg.history_db_path());
            audit.ensure_history_backfilled(&rules);
            let mut targets =
                audit.list_history_targets_prioritized(&pref_drives, ring_filter_opt, false, 200);
            if let Some(dk) = pref_drives.first() {
                targets.retain(|t| t.drive == *dk);
            }
            if history_only || !targets.is_empty() {
                let guard = SafetyGuard::capture(&rules, deep_locks);
                let probe = probe_history_targets(&targets, &rules, &guard, Some(&audit));
                build_report_from_history_probe(
                    &probe,
                    &gcfg,
                    if history_only { "history_only" } else { "history_first" },
                )
            } else {
                let registry = RingRegistry::default_all(include_optional);
                registry.scan_rings(&cfg, &rules, &gcfg, ring_filter_opt, deep_locks)
            }
        } else {
            let registry = RingRegistry::default_all(include_optional);
            registry.scan_rings(&cfg, &rules, &gcfg, ring_filter_opt, deep_locks)
        };
        if json {
            println!(
                "{}",
                serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".into())
            );
            return 0;
        }
        print_v3_report(&report);
        return 0;
    }

    // 向后兼容 v2 AI 客户端盘点输出
    let scanner = AssetScanner::new(cfg);
    let report = scanner.scan_all(tools.as_deref(), include_optional, |_, _| {});
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".into())
        );
        return 0;
    }
    print_v2_report(&report);
    0
}

pub(super) fn drives(cfg: DiskWardenConfig, json: bool) -> i32 {
    let gcfg = cfg.load_guardian_config();
    let drives: Vec<_> = list_disk_drives()
        .iter()
        .map(|d| {
            crate::foundation::types::DriveWatermarkStatus::from_drive(
                d,
                gcfg.warning_free_gb,
                gcfg.critical_free_gb,
            )
        })
        .collect();
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&drives).unwrap_or_else(|_| "[]".into())
        );
    } else {
        println!("=== DiskWarden v3 本机磁盘分区余量与水位 ===");
        for d in drives {
            println!(
                "  {:<4} 总计 {:>10} | 可用 {:>10} | 已用 {:>5.1}% | [{}]",
                d.drive,
                format_bytes(d.total_bytes),
                format_bytes(d.free_bytes),
                d.used_percent,
                d.level.label()
            );
        }
    }
    0
}

fn print_v3_report(report: &crate::foundation::types::FullGovernanceReport) {
    let mode_lbl = match report.scan_mode.as_str() {
        "history_only" => "历史目录快扫 · 免全盘扫",
        "history_first" => "历史优先快扫 · 免全盘扫",
        _ => "五环全景扫描",
    };
    println!(
        "=== DiskWarden v{} 磁盘治理报告 [{}] ({} · 耗时 {:.2}s) ===",
        env!("CARGO_PKG_VERSION"),
        mode_lbl,
        report.platform,
        report.duration_seconds
    );
    println!(
        "总纳管占用: {} | 可回收合计: {} [自动直清 (L0): {} | 手动处理: {}] | 核心保护: {}\n",
        format_bytes(report.total_disk_bytes),
        format_bytes(report.total_reclaimable_bytes),
        format_bytes(report.total_l0_reclaimable_bytes),
        format_bytes(report.total_l2_reclaimable_bytes),
        format_bytes(report.total_l3_protected_bytes),
    );
    println!("分区水位:");
    for d in &report.drives {
        println!(
            "  {:<4} 可用 {:>10} / {:>10} ({:>5.1}% 已用) [{}]",
            d.drive,
            format_bytes(d.free_bytes),
            format_bytes(d.total_bytes),
            d.used_percent,
            d.level.label()
        );
    }
    println!("\n五环空间汇总:");
    for s in &report.ring_summaries {
        let ring_lbl = RingKind::from_code(&s.ring)
            .map(|rk| format!("{} {}", rk.badge_code(), s.label))
            .unwrap_or_else(|| s.label.clone());
        println!(
            "  {:<21} 项数 {:>3} | 总占 {:>10} | 可回收 {:>10} (直清 {} / 手动 {}) | 锁定 {} 项",
            ring_lbl,
            s.node_count,
            format_bytes(s.total_disk_bytes),
            format_bytes(s.total_reclaimable_bytes),
            format_bytes(s.l0_bytes),
            format_bytes(s.l2_bytes),
            s.locked_count
        );
    }
    println!("\n重点治理项 (Top 30):");
    let mut sorted = report.nodes.clone();
    sorted.sort_by(|a, b| {
        b.reclaimable_bytes
            .cmp(&a.reclaimable_bytes)
            .then_with(|| b.disk_bytes.cmp(&a.disk_bytes))
    });
    for n in sorted.iter().take(30) {
        let locks: Vec<String> = n.lock_evidence.iter().map(|e| e.summary.clone()).collect();
        let lock_tag = if locks.is_empty() {
            String::new()
        } else {
            format!(" [锁: {}]", locks.join("; "))
        };
        let cache_tag = if n.ring == RingKind::AgentSprawl && !n.children.is_empty() {
            let (cnt, _, rec, _) =
                crate::domains::agent_sprawl::sandbox_caches::sandbox_cache_stats(n);
            format!(" [含构建缓存 {cnt} 处·可省 {}]", format_bytes(rec))
        } else {
            String::new()
        };
        println!(
            "  [{}][{}] {} | 占 {} / 可省 {} | 建议 {} | {}{}{}",
            n.ring.short_label(),
            n.effective_tier.code(),
            n.name,
            format_bytes(n.disk_bytes),
            format_bytes(n.reclaimable_bytes),
            n.recommended_action.as_str(),
            Path::new(&n.path).display(),
            cache_tag,
            lock_tag
        );
    }
}

fn print_v2_report(report: &crate::models::ScanReport) {
    println!(
        "=== DiskWarden AI 客户端资产盘点报告 ({} · 耗时 {:.2}s) ===",
        report.platform, report.duration_seconds
    );
    println!(
        "总逻辑大小: {} | 总磁盘占用: {} | 第一波可安全清理/隔离: {} | SQLite 空闲页: {} | 异常告警: {} 项\n",
        format_bytes(report.total_logical_bytes),
        format_bytes(report.total_disk_bytes),
        format_bytes(report.total_safe_cleanup_bytes),
        format_bytes(report.total_reclaimable_sqlite_bytes),
        report.bloat_alert_count
    );
    for t in &report.tools {
        let status = if t.exists { "已检测" } else { "未找到" };
        let comp = if t.ntfs_compressed { " [NTFS已压缩]" } else { "" };
        println!(
            "- {} ({}){} : 逻辑 {} / 占用 {} ({} 文件) | {}",
            t.name,
            status,
            comp,
            format_bytes(t.logical_bytes),
            format_bytes(t.disk_bytes),
            t.file_count,
            t.path
        );
        for sub in &t.children {
            if !sub.exists {
                continue;
            }
            let mut tags = Vec::new();
            if sub.cleanup_tier == "safe" {
                tags.push("安全可隔离".to_string());
            }
            if let Some(h) = &sub.sqlite_health {
                if h.error.is_none() {
                    tags.push(format!(
                        "SQLite 空闲页 {} ({:.1}%)",
                        format_bytes(h.reclaimable_bytes),
                        h.reclaimable_ratio * 100.0
                    ));
                    if !h.diagnosis_summary.is_empty()
                        && !sub.bloat_warnings.iter().any(|w| w == &h.diagnosis_summary)
                    {
                        tags.push(h.diagnosis_summary.clone());
                    }
                }
            }
            tags.extend(sub.bloat_warnings.iter().cloned());
            let extra = if tags.is_empty() {
                String::new()
            } else {
                format!(" [{}]", tags.join(" | "))
            };
            println!(
                "    ├─ {} ({}): 逻辑 {} / 占用 {}{}",
                sub.name,
                sub.node_type,
                format_bytes(sub.logical_bytes),
                format_bytes(sub.disk_bytes),
                extra
            );
        }
    }
}
