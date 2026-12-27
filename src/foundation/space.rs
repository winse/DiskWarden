//! Keep source-tree deltas independent from released disk space.
use crate::foundation::platform_fs::extract_drive_key;
use crate::models::{DiffItem, DiffReport};
use crate::platform_fs::{format_bytes, format_bytes_signed};
use std::collections::BTreeMap;

fn add(map: &mut BTreeMap<String, i64>, path: &str, amount: i64) {
    let drive = extract_drive_key(path).unwrap_or_else(|| "?".into());
    let cell = map.entry(drive).or_default();
    *cell = cell.saturating_add(amount);
}

fn percentage(delta: i64, original: u64) -> f64 {
    if original == 0 {
        0.0
    } else {
        (delta as f64 * 10000.0 / original as f64).round() / 100.0
    }
}

impl DiffItem {
    pub fn account_space(&mut self, dry: bool) {
        if !self.space_basis.is_empty() {
            return;
        }
        let mut net = self.saved_disk_bytes;
        let mut basis = "estimate";
        let mut volumes = BTreeMap::new();
        let dry = dry || self.status == "dry_run";
        if matches!(self.status.as_str(), "failed" | "skipped" | "blocked") {
            net = 0;
            basis = if self.status == "failed" {
                "unknown"
            } else {
                "known"
            };
        } else {
            match self.strategy.as_str() {
                "same_volume_trash" | "restore_same_volume_trash" => {
                    net = 0;
                    basis = "known";
                    if self.strategy == "same_volume_trash" && !dry {
                        self.staged_bytes = self
                            .affected_paths
                            .iter()
                            .filter(|p| matches!(p.outcome.as_str(), "trashed" | "staged_pending"))
                            .map(|p| p.bytes)
                            .sum();
                    }
                }
                "cursor_kv_prune_rebuild" => {
                    if let Some(dest) = self.quarantine_path.as_deref() {
                        // New file plus a complete backup. Never credit the original twice.
                        add(
                            &mut volumes,
                            &self.path,
                            self.before_disk_bytes as i64 - self.after_disk_bytes as i64,
                        );
                        add(&mut volumes, dest, -(self.before_disk_bytes as i64));
                        if !dry && self.staged_bytes == 0 {
                            self.staged_bytes = self.before_disk_bytes;
                        }
                        net = -(self.after_disk_bytes as i64);
                    } else if dry {
                        net = 0;
                    } else if self.before_disk_bytes == self.after_disk_bytes {
                        net = 0;
                        basis = "known";
                    } else {
                        basis = "unknown";
                        net = 0;
                    }
                }
                "relocate_junction" | "safe_quarantine" | "restore_quarantine"
                | "restore_junction" => {
                    let dest = self
                        .relocate_target
                        .as_ref()
                        .or(self.quarantine_path.as_ref())
                        .or_else(|| {
                            self.affected_paths
                                .iter()
                                .find_map(|p| p.target_path.as_ref())
                        });
                    if let Some(dest) = dest {
                        add(&mut volumes, &self.path, net);
                        add(&mut volumes, dest, -net);
                        if !dry && self.strategy == "safe_quarantine" {
                            self.staged_bytes = net.max(0) as u64;
                        }
                    } else if !dry {
                        basis = "unknown";
                    }
                    net = 0;
                }
                "purge_expired_trash" => {
                    for p in self.affected_paths.iter().filter(|p| p.outcome == "purged") {
                        add(&mut volumes, &p.path, p.bytes as i64);
                    }
                }
                "fast_purge" if !dry => {
                    let removed: Vec<_> = self
                        .affected_paths
                        .iter()
                        .filter(|p| p.outcome == "deleted")
                        .collect();
                    if removed.iter().map(|p| p.bytes as i64).sum::<i64>() == net {
                        for p in removed {
                            add(&mut volumes, &p.path, p.bytes as i64);
                        }
                    }
                }
                _ => {}
            }
        }
        if dry {
            if self.status == "dry_run" && basis != "unknown" {
                self.estimated_reclaim_bytes
                    .get_or_insert(net.max(0) as u64);
            }
            net = 0;
            self.staged_bytes = 0;
            volumes.clear();
        } else if volumes.is_empty() && net != 0 {
            add(&mut volumes, &self.path, net);
        }
        self.volume_delta_bytes = volumes;
        self.space_basis = basis.to_string();
        self.saved_disk_bytes = net;
        self.saved_percent = percentage(net, self.before_disk_bytes);
    }

    pub fn space_label(&self) -> String {
        if self.space_basis == "unknown" {
            return "待核实".into();
        }
        if self.status == "dry_run" {
            return self
                .estimated_reclaim_bytes
                .map(|n| format!("预计释放 {}", format_bytes(n)))
                .unwrap_or_else(|| "待测".into());
        }
        let stage = if self.staged_bytes > 0 {
            format!("暂存 {} · ", format_bytes(self.staged_bytes))
        } else {
            String::new()
        };
        let label = match self.space_basis.as_str() {
            "known" => "净释放",
            "estimate" => "估计净释放",
            _ => "旧口径",
        };
        format!(
            "{stage}{label} {}",
            format_bytes_signed(self.saved_disk_bytes)
        )
    }
}

impl DiffReport {
    /// The executor, the legacy optimizer and event reports all use this definition.
    pub fn account_space(&mut self) {
        self.accounting_version = 2;
        self.total_saved_disk_bytes = 0;
        self.total_staged_bytes = 0;
        self.estimated_reclaim_bytes = 0;
        self.unknown_items = 0;
        self.volume_delta_bytes.clear();
        for item in &mut self.items {
            item.account_space(self.dry_run);
            self.total_saved_disk_bytes = self
                .total_saved_disk_bytes
                .saturating_add(item.saved_disk_bytes);
            self.total_staged_bytes = self.total_staged_bytes.saturating_add(item.staged_bytes);
            self.estimated_reclaim_bytes = self
                .estimated_reclaim_bytes
                .saturating_add(item.estimated_reclaim_bytes.unwrap_or_default());
            if item.space_basis == "unknown"
                || self.dry_run
                    && item.status == "dry_run"
                    && item.estimated_reclaim_bytes.is_none()
            {
                self.unknown_items += 1;
            }
            for (drive, bytes) in &item.volume_delta_bytes {
                let cell = self.volume_delta_bytes.entry(drive.clone()).or_default();
                *cell = cell.saturating_add(*bytes);
            }
        }
        self.total_saved_percent =
            percentage(self.total_saved_disk_bytes, self.total_before_disk_bytes);
    }

    pub fn space_label(&self) -> String {
        let extra = if self.unknown_items > 0 {
            format!("（另有 {} 项待核实）", self.unknown_items)
        } else {
            String::new()
        };
        if self.accounting_version < 2 {
            return format!(
                "旧口径 {}",
                format_bytes_signed(self.total_saved_disk_bytes)
            );
        }
        if self.dry_run {
            return format!(
                "预计释放 {}{extra}",
                format_bytes(self.estimated_reclaim_bytes)
            );
        }
        let stage = if self.total_staged_bytes > 0 {
            format!("暂存 {} · ", format_bytes(self.total_staged_bytes))
        } else {
            String::new()
        };
        let label = if self
            .items
            .iter()
            .any(|i| i.space_basis == "estimate" && i.saved_disk_bytes != 0)
        {
            "估计净释放"
        } else {
            "净释放"
        };
        format!(
            "{stage}{label} {}{extra}",
            format_bytes_signed(self.total_saved_disk_bytes)
        )
    }
}
