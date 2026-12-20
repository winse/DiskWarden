use crate::models::DiskDriveInfo;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt;

/// 五环治理业务域枚举
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RingKind {
    /// 第一环：AI 编码客户端状态与记忆
    AgentState,
    /// 第二环：Agent 并行派生现场（沙盒 / Worktree / Playwright）
    AgentSprawl,
    /// 第三环：临时模式、工程构建与包缓存
    PatternAndCaches,
    /// 第四环：本地大模型与多模态权重中心
    ModelHub,
    /// 第五环：容器与虚拟磁盘黑洞 (Docker / WSL2 .vhdx)
    ContainerVhdx,
}

impl RingKind {
    pub const ALL: [RingKind; 5] = [
        RingKind::AgentState,
        RingKind::AgentSprawl,
        RingKind::PatternAndCaches,
        RingKind::ModelHub,
        RingKind::ContainerVhdx,
    ];

    pub fn code(&self) -> &'static str {
        match self {
            RingKind::AgentState => "agent_state",
            RingKind::AgentSprawl => "agent_sprawl",
            RingKind::PatternAndCaches => "pattern_and_caches",
            RingKind::ModelHub => "model_hub",
            RingKind::ContainerVhdx => "container_vhdx",
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            RingKind::AgentState => "客户端状态",
            RingKind::AgentSprawl => "Agent 沙盒/Worktree",
            RingKind::PatternAndCaches => "临时与构建缓存",
            RingKind::ModelHub => "本地大模型",
            RingKind::ContainerVhdx => "容器与 VHDX",
        }
    }

    pub fn short_label(&self) -> &'static str {
        match self {
            RingKind::AgentState => "第一环 · 客户端",
            RingKind::AgentSprawl => "第二环 · 沙盒/WT",
            RingKind::PatternAndCaches => "第三环 · 临时/构建",
            RingKind::ModelHub => "第四环 · 大模型",
            RingKind::ContainerVhdx => "第五环 · 容器/VHDX",
        }
    }

    pub fn from_code(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "agent_state" | "r1" | "1" | "clients" => Some(RingKind::AgentState),
            "agent_sprawl" | "r2" | "2" | "sprawl" | "sandboxes" => Some(RingKind::AgentSprawl),
            "pattern_and_caches" | "r3" | "3" | "caches" | "temp" => {
                Some(RingKind::PatternAndCaches)
            }
            "model_hub" | "r4" | "4" | "models" => Some(RingKind::ModelHub),
            "container_vhdx" | "r5" | "5" | "vhdx" | "docker" => Some(RingKind::ContainerVhdx),
            _ => None,
        }
    }
}

impl fmt::Display for RingKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.label())
    }
}

/// 恢复成本四级自治矩阵 (L0 / L1 / L2 / L3)
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum RestoreCostTier {
    /// L0：零恢复成本（纯孤儿垃圾）—— 允许应用内自动守护 fast_purge 极速直删
    L0,
    /// L1：低恢复成本（可瞬时回滚沙盒）—— 允许自动守护移入同盘 .agentvault-trash 暂存区
    L1,
    /// L2：中/高重建成本（重下载/重编译/需停服务）—— 绝不自动动刀，仅提醒与手动执行
    L2,
    /// L3：不可再生资产（核心记忆/正式权重/孤本/活锁）—— 永久保护禁删
    L3,
}

impl Default for RestoreCostTier {
    fn default() -> Self {
        RestoreCostTier::L2
    }
}

impl RestoreCostTier {
    pub fn code(&self) -> &'static str {
        match self {
            RestoreCostTier::L0 => "L0",
            RestoreCostTier::L1 => "L1",
            RestoreCostTier::L2 => "L2",
            RestoreCostTier::L3 => "L3",
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            RestoreCostTier::L0 => "L0 零成本可直清",
            RestoreCostTier::L1 => "L1 建议同盘暂存",
            RestoreCostTier::L2 => "L2 重建缓存/手动",
            RestoreCostTier::L3 => "L3 核心保护/活锁",
        }
    }

    pub fn auto_guardian_allowed(&self) -> bool {
        matches!(self, RestoreCostTier::L0 | RestoreCostTier::L1)
    }

    pub fn from_str_loose(s: &str) -> Self {
        match s.trim().to_ascii_uppercase().as_str() {
            "L0" => RestoreCostTier::L0,
            "L1" => RestoreCostTier::L1,
            "L2" => RestoreCostTier::L2,
            "L3" => RestoreCostTier::L3,
            _ => RestoreCostTier::L2,
        }
    }
}

/// 冷热分层（基于目录树深层 latest_mtime）
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ThermalTier {
    Hot,  // < 24h
    Warm, // 1d - 4d
    Cold, // > 4d
    #[default]
    Unknown,
}

impl ThermalTier {
    pub fn from_age_hours(age_hours: f64, warm_hours: u64, stale_days: u64) -> Self {
        if age_hours < 0.0 || !age_hours.is_finite() {
            return ThermalTier::Unknown;
        }
        if age_hours < warm_hours as f64 {
            ThermalTier::Hot
        } else if age_hours < (stale_days * 24) as f64 {
            ThermalTier::Warm
        } else {
            ThermalTier::Cold
        }
    }

    pub fn badge(&self) -> &'static str {
        match self {
            ThermalTier::Hot => "Hot <24h",
            ThermalTier::Warm => "Warm 1-4d",
            ThermalTier::Cold => "Cold >4d",
            ThermalTier::Unknown => "-",
        }
    }
}

/// 路径级锁与保护证据类型
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LockKind {
    ProcessCmdline,
    RestartManagerHandle,
    OrphanProcess,
    DockerBindMount,
    GitDirtyWorktree,
    CrossScriptRef,
    KeepMarker,
    ActiveLease,
    ProtectedWhitelist,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LockEvidence {
    pub kind: LockKind,
    pub is_hard_blocker: bool,
    pub summary: String,
    pub detail: String,
    #[serde(default)]
    pub pid: Option<u32>,
    #[serde(default)]
    pub parent_pid: Option<u32>,
    #[serde(default)]
    pub process_name: Option<String>,
    #[serde(default)]
    pub command_line: Option<String>,
    #[serde(default)]
    pub is_orphan_reapable: bool,
    #[serde(default)]
    pub container_name: Option<String>,
    #[serde(default)]
    pub container_running: bool,
    #[serde(default)]
    pub ref_file: Option<String>,
    #[serde(default)]
    pub ref_line: Option<usize>,
    #[serde(default)]
    pub ref_snippet: Option<String>,
}

/// 八大空间治理策略 + Worktree 剪枝
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GovernanceAction {
    FastPurge,
    SameVolumeTrash,
    RetainLatestN,
    SafeQuarantine,
    RelocateJunction,
    HardlinkDedup,
    NtfsCompress,
    SqliteVacuum,
    VhdxCompactElevated,
    GitWorktreePrune,
    ManualOnly,
}

impl GovernanceAction {
    pub fn as_str(&self) -> &'static str {
        match self {
            GovernanceAction::FastPurge => "fast_purge",
            GovernanceAction::SameVolumeTrash => "same_volume_trash",
            GovernanceAction::RetainLatestN => "retain_latest_n",
            GovernanceAction::SafeQuarantine => "safe_quarantine",
            GovernanceAction::RelocateJunction => "relocate_junction",
            GovernanceAction::HardlinkDedup => "hardlink_dedup",
            GovernanceAction::NtfsCompress => "ntfs_compress",
            GovernanceAction::SqliteVacuum => "sqlite_vacuum",
            GovernanceAction::VhdxCompactElevated => "vhdx_compact_elevated",
            GovernanceAction::GitWorktreePrune => "git_worktree_prune",
            GovernanceAction::ManualOnly => "manual_only",
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            GovernanceAction::FastPurge => "极速直删 (fast_purge)",
            GovernanceAction::SameVolumeTrash => "同盘瞬移暂存 (48h 可撤销)",
            GovernanceAction::RetainLatestN => "保留最新 N 项裁剪",
            GovernanceAction::SafeQuarantine => "跨盘安全隔离 (可还原)",
            GovernanceAction::RelocateJunction => "跨盘迁移 + Junction",
            GovernanceAction::HardlinkDedup => "同盘硬链接去重",
            GovernanceAction::NtfsCompress => "NTFS 透明压缩 (可逆)",
            GovernanceAction::SqliteVacuum => "SQLite 原地 VACUUM",
            GovernanceAction::VhdxCompactElevated => "VHDX 按需 UAC 紧缩",
            GovernanceAction::GitWorktreePrune => "清理损坏 Worktree 元数据",
            GovernanceAction::ManualOnly => "仅诊断 / 保护",
        }
    }

    pub fn from_str_loose(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "fast_purge" | "direct_delete" => GovernanceAction::FastPurge,
            "same_volume_trash" | "trash" => GovernanceAction::SameVolumeTrash,
            "retain_latest_n" | "retain" => GovernanceAction::RetainLatestN,
            "safe_quarantine" | "quarantine" => GovernanceAction::SafeQuarantine,
            "relocate_junction" | "junction" => GovernanceAction::RelocateJunction,
            "hardlink_dedup" | "dedup" => GovernanceAction::HardlinkDedup,
            "ntfs_compress" | "compress" => GovernanceAction::NtfsCompress,
            "sqlite_vacuum" | "vacuum" => GovernanceAction::SqliteVacuum,
            "vhdx_compact_elevated" | "vhdx_compact" => GovernanceAction::VhdxCompactElevated,
            "git_worktree_prune" => GovernanceAction::GitWorktreePrune,
            _ => GovernanceAction::ManualOnly,
        }
    }

    pub fn is_reversible(&self) -> bool {
        matches!(
            self,
            GovernanceAction::SameVolumeTrash
                | GovernanceAction::SafeQuarantine
                | GovernanceAction::RelocateJunction
                | GovernanceAction::NtfsCompress
        )
    }
}

/// 统一五环治理节点模型
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GovernanceNode {
    pub id: String,
    pub ring: RingKind,
    pub provider_id: String,
    pub name: String,
    pub path: String,
    #[serde(default)]
    pub logical_bytes: u64,
    #[serde(default)]
    pub disk_bytes: u64,
    /// 预计可释放字节（例如 retain_latest_n 旧哈希总大小、vhdx 空洞大小或 dedup 冗余大小）
    #[serde(default)]
    pub reclaimable_bytes: u64,
    /// NTFS 小文件簇膨胀损耗估计字节数
    #[serde(default)]
    pub cluster_waste_bytes: u64,
    #[serde(default)]
    pub file_count: u64,
    #[serde(default)]
    pub ntfs_compressed: bool,
    /// 目录树深层最新 mtime（Unix 秒）
    #[serde(default)]
    pub deep_latest_mtime: f64,
    #[serde(default)]
    pub thermal: ThermalTier,
    #[serde(default)]
    pub initial_tier: RestoreCostTier,
    #[serde(default)]
    pub effective_tier: RestoreCostTier,
    pub recommended_action: GovernanceAction,
    #[serde(default)]
    pub available_actions: Vec<GovernanceAction>,
    #[serde(default)]
    pub clear_children_only: bool,
    #[serde(default)]
    pub retain_keep_n: Option<usize>,
    #[serde(default)]
    pub retain_hash_dirs_only: bool,
    #[serde(default)]
    pub min_age_hours: u64,
    #[serde(default)]
    pub keep_file_globs: Vec<String>,
    /// 批次聚合节点所涵盖的实际成员路径（如 %TEMP%\flutter_tools.* 批次、重复权重副本对等）
    #[serde(default)]
    pub member_paths: Vec<String>,
    #[serde(default)]
    pub lock_evidence: Vec<LockEvidence>,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub warnings: Vec<String>,
    #[serde(default)]
    pub children: Vec<GovernanceNode>,
    #[serde(default)]
    pub metadata: HashMap<String, String>,
}

impl GovernanceNode {
    pub fn has_hard_blocker(&self) -> bool {
        self.lock_evidence.iter().any(|e| e.is_hard_blocker)
    }

    pub fn reapable_orphans(&self) -> Vec<&LockEvidence> {
        self.lock_evidence
            .iter()
            .filter(|e| e.is_orphan_reapable && e.pid.is_some())
            .collect()
    }
}

/// 分区水位状态
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WatermarkLevel {
    Healthy,
    Warning,
    Critical,
}

impl WatermarkLevel {
    pub fn label(&self) -> &'static str {
        match self {
            WatermarkLevel::Healthy => "健康",
            WatermarkLevel::Warning => "关注",
            WatermarkLevel::Critical => "低水位告警",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriveWatermarkStatus {
    pub drive: String,
    pub root: String,
    pub total_bytes: u64,
    pub free_bytes: u64,
    pub used_percent: f64,
    pub level: WatermarkLevel,
    pub warning_threshold_gb: u64,
    pub critical_threshold_gb: u64,
}

impl DriveWatermarkStatus {
    pub fn from_drive(info: &DiskDriveInfo, warn_gb: u64, crit_gb: u64) -> Self {
        let free_gb = info.free_bytes as f64 / (1024.0 * 1024.0 * 1024.0);
        let level = if free_gb <= crit_gb as f64 {
            WatermarkLevel::Critical
        } else if free_gb <= warn_gb as f64 {
            WatermarkLevel::Warning
        } else {
            WatermarkLevel::Healthy
        };
        Self {
            drive: info.drive.clone(),
            root: info.root.clone(),
            total_bytes: info.total_bytes,
            free_bytes: info.free_bytes,
            used_percent: info.used_percent,
            level,
            warning_threshold_gb: warn_gb,
            critical_threshold_gb: crit_gb,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RingSummary {
    pub ring: String,
    pub label: String,
    pub node_count: usize,
    pub total_disk_bytes: u64,
    pub total_reclaimable_bytes: u64,
    pub l0_bytes: u64,
    pub l1_bytes: u64,
    pub l2_bytes: u64,
    pub l3_bytes: u64,
    pub locked_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct FullGovernanceReport {
    pub scanned_at: String,
    pub platform: String,
    pub hostname: String,
    pub duration_seconds: f64,
    pub drives: Vec<DriveWatermarkStatus>,
    pub ring_summaries: Vec<RingSummary>,
    pub total_disk_bytes: u64,
    pub total_reclaimable_bytes: u64,
    pub total_l0_reclaimable_bytes: u64,
    pub total_l1_reclaimable_bytes: u64,
    pub total_l2_reclaimable_bytes: u64,
    pub total_l3_protected_bytes: u64,
    pub discovered_workspace_roots: Vec<String>,
    pub nodes: Vec<GovernanceNode>,
}

// ============================================================================
// 规则库与守护策略配置结构 (rules.toml / guardian.toml / .agentvault.toml)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TempRuleSpec {
    pub id: String,
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub globs: Vec<String>,
    #[serde(default = "default_4")]
    pub min_age_hours: u64,
    #[serde(default = "default_l0")]
    pub restore_cost: String,
    #[serde(default = "default_fast_purge")]
    pub action: String,
    #[serde(default)]
    pub lock_hints: Vec<String>,
    #[serde(default)]
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RetainRuleSpec {
    pub id: String,
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub target_rel_suffix: String,
    #[serde(default)]
    pub hash_dirs_only: bool,
    #[serde(default = "default_1")]
    pub keep_latest_n: usize,
    #[serde(default)]
    pub keep_file_globs: Vec<String>,
    #[serde(default = "default_12")]
    pub min_age_hours: u64,
    #[serde(default = "default_l0")]
    pub restore_cost: String,
    #[serde(default)]
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceArtifactRuleSpec {
    pub id: String,
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// "subdir_pattern" | "rel_path" | "kondo_build_dir"
    pub kind: String,
    #[serde(default)]
    pub parent_dir: Option<String>,
    #[serde(default)]
    pub entry_globs: Vec<String>,
    #[serde(default)]
    pub rel_path: Option<String>,
    #[serde(default)]
    pub marker_files: Vec<String>,
    #[serde(default = "default_24")]
    pub min_age_hours: u64,
    #[serde(default = "default_l2")]
    pub restore_cost: String,
    #[serde(default = "default_fast_purge")]
    pub action: String,
    #[serde(default)]
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxRootSpec {
    pub id: String,
    pub name: String,
    pub path: String,
    #[serde(default)]
    pub entry_glob: Option<String>,
    #[serde(default = "default_1")]
    pub bucket_depth: usize,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub description: String,
}

/// 用户自定义的通用目录/Glob 规则
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustomRuleSpec {
    pub id: String,
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub root_dir: String,
    pub globs: Vec<String>,
    #[serde(default = "default_24")]
    pub min_age_hours: u64,
    #[serde(default)]
    pub keep_latest_n: Option<usize>,
    #[serde(default = "default_l1")]
    pub restore_cost: String,
    #[serde(default = "default_same_vol_trash")]
    pub action: String,
    #[serde(default)]
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct BuiltinTempBundle {
    #[serde(default)]
    pub temp_rules: Vec<TempRuleSpec>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct BuiltinWorkspaceBundle {
    #[serde(default)]
    pub retain_rules: Vec<RetainRuleSpec>,
    #[serde(default)]
    pub workspace_artifact_rules: Vec<WorkspaceArtifactRuleSpec>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct BuiltinSandboxBundle {
    #[serde(default = "default_24")]
    pub warm_hours: u64,
    #[serde(default = "default_4")]
    pub stale_days_l1: u64,
    #[serde(default)]
    pub protected_globs: Vec<String>,
    #[serde(default)]
    pub sandbox_roots: Vec<SandboxRootSpec>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RulesConfig {
    #[serde(default)]
    pub temp_rules: Vec<TempRuleSpec>,
    #[serde(default)]
    pub retain_rules: Vec<RetainRuleSpec>,
    #[serde(default)]
    pub workspace_artifact_rules: Vec<WorkspaceArtifactRuleSpec>,
    #[serde(default)]
    pub sandbox_roots: Vec<SandboxRootSpec>,
    #[serde(default)]
    pub custom_rules: Vec<CustomRuleSpec>,
    #[serde(default)]
    pub extra_workspace_roots: Vec<String>,
    #[serde(default)]
    pub protected_globs: Vec<String>,
    #[serde(default = "default_24")]
    pub warm_hours: u64,
    #[serde(default = "default_4")]
    pub stale_days_l1: u64,
}

impl Default for RulesConfig {
    fn default() -> Self {
        Self::builtin()
    }
}

impl RulesConfig {
    pub fn builtin() -> Self {
        let temp_raw = include_str!("../../rules/builtin_temp_rules.toml");
        let ws_raw = include_str!("../../rules/builtin_workspace_rules.toml");
        let sb_raw = include_str!("../../rules/builtin_runtime_sandboxes.toml");

        let temp: BuiltinTempBundle = toml::from_str(temp_raw).unwrap_or_default();
        let ws: BuiltinWorkspaceBundle = toml::from_str(ws_raw).unwrap_or_default();
        let sb: BuiltinSandboxBundle = toml::from_str(sb_raw).unwrap_or_default();

        Self {
            temp_rules: temp.temp_rules,
            retain_rules: ws.retain_rules,
            workspace_artifact_rules: ws.workspace_artifact_rules,
            sandbox_roots: sb.sandbox_roots,
            custom_rules: Vec::new(),
            extra_workspace_roots: Vec::new(),
            protected_globs: sb.protected_globs,
            warm_hours: sb.warm_hours,
            stale_days_l1: sb.stale_days_l1,
        }
    }
}

/// 应用内守护策略配置 (guardian.toml) — 纯绿色，不写注册表/计划任务
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuardianConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// 磁盘低水位轮询间隔（秒），默认 60s
    #[serde(default = "default_60")]
    pub watermark_poll_seconds: u64,
    /// 定时巡检周期（分钟），默认 360 (6 小时)
    #[serde(default = "default_360")]
    pub sweep_interval_minutes: u64,
    /// 系统盘 / 普通盘关注水位阈值 (GB)
    #[serde(default = "default_20")]
    pub warning_free_gb: u64,
    /// 低水位自动触发阈值 (GB)
    #[serde(default = "default_10")]
    pub critical_free_gb: u64,
    /// 允许自动清理 L0（零恢复成本孤儿垃圾）
    #[serde(default = "default_true")]
    pub auto_purge_l0: bool,
    /// 允许自动移入同盘暂存区 L1（低恢复成本过期沙盒）
    #[serde(default = "default_true")]
    pub auto_trash_l1: bool,
    /// 同盘 .agentvault-trash 后悔期保留小时数（默认 48h）
    #[serde(default = "default_48")]
    pub trash_retention_hours: u64,
    /// 单次自动守护最大清理字节数熔断上限（默认 50 GB）
    #[serde(default = "default_max_auto_bytes")]
    pub max_auto_reclaim_bytes_per_run: u64,
    /// 单次自动守护最大处理条目数熔断上限
    #[serde(default = "default_120")]
    pub max_auto_items_per_run: usize,
}

impl Default for GuardianConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            watermark_poll_seconds: 60,
            sweep_interval_minutes: 360,
            warning_free_gb: 20,
            critical_free_gb: 10,
            auto_purge_l0: true,
            auto_trash_l1: true,
            trash_retention_hours: 48,
            max_auto_reclaim_bytes_per_run: default_max_auto_bytes(),
            max_auto_items_per_run: 120,
        }
    }
}

/// AI 申报的沙盒租约文件 (.agentvault.toml)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxLease {
    #[serde(default = "default_1_u32")]
    pub schema_version: u32,
    pub owner: String,
    pub purpose: String,
    pub created_at: String,
    pub expires_at: String,
    #[serde(default = "default_same_vol_trash")]
    pub on_expire: String,
    #[serde(default)]
    pub keep_globs: Vec<String>,
}

fn default_true() -> bool {
    true
}
fn default_1() -> usize {
    1
}
fn default_1_u32() -> u32 {
    1
}
fn default_4() -> u64 {
    4
}
fn default_10() -> u64 {
    10
}
fn default_12() -> u64 {
    12
}
fn default_20() -> u64 {
    20
}
fn default_24() -> u64 {
    24
}
fn default_48() -> u64 {
    48
}
fn default_60() -> u64 {
    60
}
fn default_120() -> usize {
    120
}
fn default_360() -> u64 {
    360
}
fn default_max_auto_bytes() -> u64 {
    50 * 1024 * 1024 * 1024
}
fn default_l0() -> String {
    "L0".into()
}
fn default_l1() -> String {
    "L1".into()
}
fn default_l2() -> String {
    "L2".into()
}
fn default_fast_purge() -> String {
    "fast_purge".into()
}
fn default_same_vol_trash() -> String {
    "same_volume_trash".into()
}
