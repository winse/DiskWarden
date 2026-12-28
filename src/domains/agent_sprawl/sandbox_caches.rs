use crate::domains::pattern_and_caches::{
    scan_single_retain_target, scan_temp_rules_batch, workspace_policy,
};
use crate::foundation::guard::{NodeGuardContext, SafetyGuard};
use crate::foundation::platform_fs::{
    format_bytes, is_path_same_or_descendant, is_reparse_point, normalize_path_key,
};
use crate::foundation::scanner::{
    compile_globset, estimate_project_source_mtime, scan_tree_aggregate, shallow_mtime,
};
use crate::foundation::types::{
    GovernanceAction, GovernanceNode, RetainRuleSpec, RestoreCostTier, RingKind, RulesConfig,
    TempRuleSpec, ThermalTier, WorkspaceArtifactRuleSpec,
};
use rayon::prelude::*;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

/// 节点元数据键：标识该节点为 Agent 沙盒 / Git Worktree 内部的构建或临时缓存子节点
pub const META_SANDBOX_CACHE: &str = "sandbox_cache";
/// 节点元数据键：所属父沙盒/Worktree 绝对路径
pub const META_SANDBOX_ROOT: &str = "sandbox_root";
/// 节点元数据键：所属父沙盒/Worktree 易读名称
pub const META_SANDBOX_NAME: &str = "sandbox_name";
/// 父沙盒元数据键：内部检测到的构建缓存项数
pub const META_SANDBOX_CACHE_COUNT: &str = "sandbox_cache_count";
/// 父沙盒元数据键：内部构建缓存总物理占用字节
pub const META_SANDBOX_CACHE_DISK_BYTES: &str = "sandbox_cache_disk_bytes";
/// 父沙盒元数据键：内部构建缓存预计可回收字节
pub const META_SANDBOX_CACHE_RECLAIMABLE_BYTES: &str = "sandbox_cache_reclaimable_bytes";
/// 父沙盒元数据键：整沙盒维度自身可回收字节（Cold/Clean L2 = disk_bytes，Warm/Hot/L3 = 0）
pub const META_SANDBOX_WHOLE_RECLAIMABLE_BYTES: &str = "sandbox_whole_reclaimable_bytes";

/// 沙盒内 L2 构建缓存默认最小收录体积（1 MB，避免微小空壳目录刷屏）
pub const DEFAULT_SANDBOX_CACHE_MIN_BYTES: u64 = 1024 * 1024;
/// 沙盒内子目录发现最大深度（项目/缓存容器相对沙盒根的层数）
const SANDBOX_CACHE_MAX_DEPTH: usize = 5;

#[derive(Debug, Clone)]
enum SandboxCacheCandidate {
    RetainRule {
        rule: RetainRuleSpec,
        target_dir: PathBuf,
        project_dir: PathBuf,
    },
    WorkspaceArtifact {
        rule: WorkspaceArtifactRuleSpec,
        target_path: PathBuf,
        project_dir: PathBuf,
    },
    BuiltinDir {
        provider_id: &'static str,
        label: &'static str,
        description: &'static str,
        target_path: PathBuf,
    },
    CodegenRunsDir {
        target_dir: PathBuf,
        project_dir: PathBuf,
    },
    SandboxTempDir {
        temp_dir: PathBuf,
    },
}

impl SandboxCacheCandidate {
    fn primary_path(&self) -> &Path {
        match self {
            SandboxCacheCandidate::RetainRule { target_dir, .. } => target_dir,
            SandboxCacheCandidate::WorkspaceArtifact { target_path, .. } => target_path,
            SandboxCacheCandidate::BuiltinDir { target_path, .. } => target_path,
            SandboxCacheCandidate::CodegenRunsDir { target_dir, .. } => target_dir,
            SandboxCacheCandidate::SandboxTempDir { temp_dir } => temp_dir,
        }
    }
}

/// 扫描单个 Agent 沙盒或 Git Worktree 内部的构建与临时缓存（绝不误伤源码/脚本/证据目录）
pub fn discover_sandbox_build_caches(
    sandbox_root: &Path,
    sandbox_label: &str,
    sandbox_has_active_lease: bool,
    rules: &RulesConfig,
    guard: &SafetyGuard,
    now: f64,
    min_bytes: u64,
) -> Vec<GovernanceNode> {
    if !sandbox_root.is_dir() || is_reparse_point(sandbox_root) {
        return Vec::new();
    }

    let (candidates, py_cache_dirs) = collect_sandbox_cache_candidates(sandbox_root, rules);
    if candidates.is_empty() && py_cache_dirs.is_empty() {
        return Vec::new();
    }

    let enabled_temp_rules: Vec<&TempRuleSpec> =
        rules.temp_rules.iter().filter(|r| r.enabled).collect();
    let small_threshold = min_bytes.min(64 * 1024);

    // 并行评估所有独立缓存候选
    let mut nodes: Vec<GovernanceNode> = candidates
        .into_par_iter()
        .flat_map(|cand| {
            evaluate_candidate(
                cand,
                sandbox_root,
                sandbox_label,
                sandbox_has_active_lease,
                &enabled_temp_rules,
                rules,
                guard,
                now,
                min_bytes,
                small_threshold,
            )
        })
        .collect();

    // 将分散的 Python 字节码/测试缓存（__pycache__ / .pytest_cache / .mypy_cache / .ruff_cache）聚合为单条节点，避免刷屏
    if !py_cache_dirs.is_empty() {
        if let Some(py_node) = build_sandbox_python_cache_batch(
            &py_cache_dirs,
            sandbox_root,
            sandbox_label,
            rules,
            guard,
            now,
            min_bytes,
        ) {
            nodes.push(py_node);
        }
    }

    // 最终去重：确保兄弟缓存节点间不存在祖先/子孙路径重叠（防止双重计费与重复删除）
    let mut deduped = deduplicate_overlapping_cache_nodes(nodes);
    deduped.sort_by(|a, b| {
        b.reclaimable_bytes
            .cmp(&a.reclaimable_bytes)
            .then_with(|| b.disk_bytes.cmp(&a.disk_bytes))
    });
    deduped
}

/// 将发现的内部构建缓存挂载到父沙盒/Worktree 节点，并统一更新汇总元数据与可回收字节
pub fn attach_sandbox_build_caches(
    parent: &mut GovernanceNode,
    children: Vec<GovernanceNode>,
) {
    let whole_reclaim = parent.reclaimable_bytes;
    parent.metadata.insert(
        META_SANDBOX_WHOLE_RECLAIMABLE_BYTES.into(),
        whole_reclaim.to_string(),
    );
    parent.children = children;
    recompute_sandbox_cache_rollup(parent);
    if !parent.children.is_empty() {
        let cache_cnt = parent.children.len();
        let cache_rec: u64 = parent
            .metadata
            .get(META_SANDBOX_CACHE_RECLAIMABLE_BYTES)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let cache_disk: u64 = parent
            .metadata
            .get(META_SANDBOX_CACHE_DISK_BYTES)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let suffix = if cache_rec > 0 {
            format!(
                " | 含 {cache_cnt} 处构建缓存（共 {}，可单独清理 {} 而不删沙盒）",
                format_bytes(cache_disk),
                format_bytes(cache_rec)
            )
        } else {
            format!(
                " | 含 {cache_cnt} 处构建缓存（共 {}，当前受锁保护）",
                format_bytes(cache_disk)
            )
        };
        if !parent.notes.contains("处构建缓存") {
            parent.notes.push_str(&suffix);
        }
    }
}

/// 按当前 `parent.children` 重新汇总父沙盒节点的缓存元数据与 `reclaimable_bytes`（零磁盘 I/O）
pub fn recompute_sandbox_cache_rollup(parent: &mut GovernanceNode) {
    let whole_reclaim = parent
        .metadata
        .get(META_SANDBOX_WHOLE_RECLAIMABLE_BYTES)
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or_else(|| {
            if parent.effective_tier == RestoreCostTier::L3 {
                0
            } else {
                parent.reclaimable_bytes
            }
        })
        .min(parent.disk_bytes);

    if parent.children.is_empty() {
        parent.metadata.remove(META_SANDBOX_CACHE_COUNT);
        parent.metadata.remove(META_SANDBOX_CACHE_DISK_BYTES);
        parent.metadata.remove(META_SANDBOX_CACHE_RECLAIMABLE_BYTES);
        parent.reclaimable_bytes = whole_reclaim;
        return;
    }

    let cache_disk: u64 = parent
        .children
        .iter()
        .map(|c| c.disk_bytes)
        .sum::<u64>()
        .min(parent.disk_bytes);
    let cache_reclaim: u64 = parent
        .children
        .iter()
        .map(|c| c.reclaimable_bytes)
        .sum::<u64>()
        .min(parent.disk_bytes);

    parent
        .metadata
        .insert(META_SANDBOX_CACHE_COUNT.into(), parent.children.len().to_string());
    parent
        .metadata
        .insert(META_SANDBOX_CACHE_DISK_BYTES.into(), cache_disk.to_string());
    parent.metadata.insert(
        META_SANDBOX_CACHE_RECLAIMABLE_BYTES.into(),
        cache_reclaim.to_string(),
    );
    parent.metadata.insert(
        META_SANDBOX_WHOLE_RECLAIMABLE_BYTES.into(),
        whole_reclaim.to_string(),
    );
    parent.reclaimable_bytes = whole_reclaim.max(cache_reclaim).min(parent.disk_bytes);
}

/// 读取父沙盒节点记录的内部构建缓存统计：(缓存项数, 缓存总占字节, 缓存可回收字节, 整沙盒自身可回收字节)
pub fn sandbox_cache_stats(node: &GovernanceNode) -> (usize, u64, u64, u64) {
    let count = node
        .metadata
        .get(META_SANDBOX_CACHE_COUNT)
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(node.children.len());
    let cache_disk = node
        .metadata
        .get(META_SANDBOX_CACHE_DISK_BYTES)
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or_else(|| node.children.iter().map(|c| c.disk_bytes).sum());
    let cache_rec = node
        .metadata
        .get(META_SANDBOX_CACHE_RECLAIMABLE_BYTES)
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or_else(|| node.children.iter().map(|c| c.reclaimable_bytes).sum());
    let whole_rec = node
        .metadata
        .get(META_SANDBOX_WHOLE_RECLAIMABLE_BYTES)
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or_else(|| {
            if node.effective_tier == RestoreCostTier::L3 {
                0
            } else {
                node.reclaimable_bytes
            }
        });
    (count, cache_disk, cache_rec, whole_rec)
}

/// 判断节点是否为沙盒/Worktree 内部的构建缓存子节点
pub fn is_sandbox_cache_node(node: &GovernanceNode) -> bool {
    node.metadata
        .get(META_SANDBOX_CACHE)
        .map(|v| v == "true")
        .unwrap_or(false)
}

/// 剪枝递归发现沙盒内所有经特征验证的构建缓存与临时目录候选
fn collect_sandbox_cache_candidates(
    sandbox_root: &Path,
    rules: &RulesConfig,
) -> (Vec<SandboxCacheCandidate>, Vec<PathBuf>) {
    fn has_reparse_ancestor(root: &Path, candidate: &Path) -> bool {
        let Ok(rel) = candidate.strip_prefix(root) else { return true };
        let mut cur = root.to_path_buf();
        for component in rel.components() {
            cur.push(component.as_os_str());
            if is_reparse_point(&cur) {
                return true;
            }
        }
        false
    }
    let active_retain: Vec<&RetainRuleSpec> =
        rules.retain_rules.iter().filter(|r| r.enabled).collect();
    let active_artifacts: Vec<&WorkspaceArtifactRuleSpec> = rules
        .workspace_artifact_rules
        .iter()
        .filter(|r| r.enabled)
        .collect();

    let mut candidates: Vec<SandboxCacheCandidate> = Vec::new();
    let mut py_cache_dirs: Vec<PathBuf> = Vec::new();
    let mut seen_paths: HashSet<String> = HashSet::new();

    fn push_unique_candidate(
        seen_paths: &mut HashSet<String>,
        out: &mut Vec<SandboxCacheCandidate>,
        cand: SandboxCacheCandidate,
    ) {
        let key = normalize_path_key(cand.primary_path());
        if seen_paths.insert(key) {
            out.push(cand);
        }
    }

    let mut stack: Vec<(PathBuf, usize)> = vec![(sandbox_root.to_path_buf(), 0)];
    while let Some((dir, depth)) = stack.pop() {
        if depth > SANDBOX_CACHE_MAX_DEPTH || is_reparse_point(&dir) {
            continue;
        }

        // 记录当前目录下已作为完整构建缓存被认领的直接子目录，避免后续继续钻入内部
        let mut claimed_child_keys: HashSet<String> = HashSet::new();

        // 1. 检查已启用的 retain_rules（如 .dart_tool/flutter_build、build/test_cache/build、build/codegen-runs）
        for rr in &active_retain {
            let rel_norm = rr
                .target_rel_suffix
                .replace('/', std::path::MAIN_SEPARATOR_STR);
            let cand = dir.join(&rel_norm);
            if cand.is_dir() && !has_reparse_ancestor(sandbox_root, &cand) {
                push_unique_candidate(
                    &mut seen_paths,
                    &mut candidates,
                    SandboxCacheCandidate::RetainRule {
                        rule: (*rr).clone(),
                        target_dir: cand,
                        project_dir: dir.clone(),
                    },
                );
            }
        }

        // 2. 检查已启用的 workspace_artifact_rules（subdir_pattern / rel_path / kondo_build_dir）
        for ar in &active_artifacts {
            let marker_ok = ar.marker_files.is_empty()
                || ar.marker_files.iter().any(|m| dir.join(m).exists());
            if !marker_ok {
                continue;
            }
            match ar.kind.as_str() {
                "rel_path" | "kondo_build_dir" => {
                    if let Some(rel) = &ar.rel_path {
                        let cand = dir.join(rel.replace('/', std::path::MAIN_SEPARATOR_STR));
                        if cand.exists() && !has_reparse_ancestor(sandbox_root, &cand) {
                            let ck = normalize_path_key(&cand);
                            claimed_child_keys.insert(ck);
                            push_unique_candidate(
                                &mut seen_paths,
                                &mut candidates,
                                SandboxCacheCandidate::WorkspaceArtifact {
                                    rule: (*ar).clone(),
                                    target_path: cand,
                                    project_dir: dir.clone(),
                                },
                            );
                        }
                    }
                }
                "subdir_pattern" => {
                    if let Some(parent_rel) = &ar.parent_dir {
                        let parent =
                            dir.join(parent_rel.replace('/', std::path::MAIN_SEPARATOR_STR));
                        if parent.is_dir() && !has_reparse_ancestor(sandbox_root, &parent) {
                            if let Some(gs) = compile_globset(&ar.entry_globs) {
                                if let Ok(rd) = fs::read_dir(&parent) {
                                    for e in rd.flatten() {
                                        let ep = e.path();
                                        if is_reparse_point(&ep)
                                            || has_reparse_ancestor(sandbox_root, &ep)
                                        {
                                            continue;
                                        }
                                        let ename = e.file_name().to_string_lossy().into_owned();
                                        if gs.is_match(&ename) {
                                            push_unique_candidate(
                                                &mut seen_paths,
                                                &mut candidates,
                                                SandboxCacheCandidate::WorkspaceArtifact {
                                                    rule: (*ar).clone(),
                                                    target_path: ep,
                                                    project_dir: dir.clone(),
                                                },
                                            );
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
        }

        // 3. 枚举当前目录的直接子目录，识别经严格特征验证的沙盒构建缓存，并决定是否继续下钻
        let has_pubspec = dir.join("pubspec.yaml").is_file();
        let has_gradle_project = dir.join("build.gradle").is_file()
            || dir.join("build.gradle.kts").is_file()
            || dir.join("settings.gradle").is_file()
            || dir.join("settings.gradle.kts").is_file();
        let has_pom = dir.join("pom.xml").is_file();
        let has_package_json = dir.join("package.json").is_file();
        let has_csproj = dir_has_dotnet_project_file(&dir);
        let is_gradle_home_parent = is_gradle_home_dir(&dir);

        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };

        for entry in rd.flatten() {
            let p = entry.path();
            if !p.is_dir() || is_reparse_point(&p) {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            let low = name.to_ascii_lowercase();
            let pk = normalize_path_key(&p);

            // 永远跳过的系统/版本库/暂存目录
            if matches!(
                low.as_str(),
                ".git" | ".svn" | ".hg" | ".diskwarden-trash" | ".idea" | ".vs" | ".vscode"
            ) {
                continue;
            }

            // 若已被规则层直接认领为整目录构建产物（如 target/node_modules/.gradle/.venv），不再钻入
            if claimed_child_keys.contains(&pk) {
                continue;
            }

            // `.dart_tool`: 绝不整删（含 package_config.json），上面 retain_rules 与 subdir_pattern 已精准检查其内部，跳过下钻
            if low == ".dart_tool" {
                continue;
            }

            // A. Python 字节码与测试缓存目录（聚合统计，跳过下钻）
            if matches!(
                low.as_str(),
                "__pycache__" | ".pytest_cache" | ".mypy_cache" | ".ruff_cache"
            ) {
                if seen_paths.insert(pk) {
                    py_cache_dirs.push(p);
                }
                continue;
            }

            // B. Python 虚拟环境（以 pyvenv.cfg 为硬特征，即使目录名不是 .venv 且无 pyproject.toml 也能精准识别）
            if matches!(low.as_str(), ".venv" | "venv") && p.join("pyvenv.cfg").is_file() {
                push_unique_candidate(
                    &mut seen_paths,
                    &mut candidates,
                    SandboxCacheCandidate::BuiltinDir {
                        provider_id: "sandbox_python_venv",
                        label: "Python 虚拟环境",
                        description: "沙盒内 Python 虚拟环境（含 pyvenv.cfg），可随时重新创建，清理不影响源码与脚本。",
                        target_path: p,
                    },
                );
                continue;
            }

            // C. Flutter / Dart / Gradle / CMake 构建输出 `build/`
            if low == "build" {
                if has_pubspec || is_flutter_build_dir(&p) {
                    push_unique_candidate(
                        &mut seen_paths,
                        &mut candidates,
                        SandboxCacheCandidate::BuiltinDir {
                            provider_id: "sandbox_flutter_build",
                            label: "Flutter 构建输出",
                            description: "沙盒内 Flutter / Dart 编译与打包输出目录（build/），清理不影响源码，下次构建自动重新生成。",
                            target_path: p,
                        },
                    );
                    continue;
                }
                if has_gradle_project {
                    push_unique_candidate(
                        &mut seen_paths,
                        &mut candidates,
                        SandboxCacheCandidate::BuiltinDir {
                            provider_id: "sandbox_gradle_build",
                            label: "Gradle 构建输出",
                            description: "沙盒内 Gradle 工程 build/ 编译产物目录，清理不影响源码，重新构建即可恢复。",
                            target_path: p,
                        },
                    );
                    continue;
                }
                if is_cmake_build_dir(&p) {
                    push_unique_candidate(
                        &mut seen_paths,
                        &mut candidates,
                        SandboxCacheCandidate::BuiltinDir {
                            provider_id: "sandbox_cmake_build",
                            label: "CMake 构建输出",
                            description: "沙盒内 CMake 编译缓存与输出目录（含 CMakeCache.txt），清理不影响源码。",
                            target_path: p,
                        },
                    );
                    continue;
                }
                // 未匹配任何已知构建特征的 build 目录不盲删，但不再盲目深入避免扫描大量构建产物
                if depth < SANDBOX_CACHE_MAX_DEPTH {
                    stack.push((p, depth + 1));
                }
                continue;
            }

            // C2. CMake 常见命名目录 cmake-build-*
            if low.starts_with("cmake-build-") && is_cmake_build_dir(&p) {
                push_unique_candidate(
                    &mut seen_paths,
                    &mut candidates,
                    SandboxCacheCandidate::BuiltinDir {
                        provider_id: "sandbox_cmake_build",
                        label: "CMake 构建输出",
                        description: "沙盒内 CMake 构建目录，可安全清理并在下次构建时重新生成。",
                        target_path: p,
                    },
                );
                continue;
            }

            // D. Rust 独立 CARGO_TARGET_DIR (`target/` 含 .rustc_info.json 或 CACHEDIR.TAG) 与 Maven `target/`
            if low == "target" {
                if is_cargo_target_dir(&p) {
                    push_unique_candidate(
                        &mut seen_paths,
                        &mut candidates,
                        SandboxCacheCandidate::BuiltinDir {
                            provider_id: "sandbox_cargo_target",
                            label: "Rust Cargo 构建产物",
                            description: "沙盒内 Rust/Cargo 编译产物目录（CARGO_TARGET_DIR），清理不影响源码，重新 cargo build 即可恢复。",
                            target_path: p,
                        },
                    );
                    continue;
                }
                if has_pom {
                    push_unique_candidate(
                        &mut seen_paths,
                        &mut candidates,
                        SandboxCacheCandidate::BuiltinDir {
                            provider_id: "sandbox_maven_target",
                            label: "Maven 构建输出",
                            description: "沙盒内 Maven target/ 编译产物目录，可安全清理。",
                            target_path: p,
                        },
                    );
                    continue;
                }
                continue;
            }

            // E. Gradle User Home `caches/`（如 gradle/caches、gradle-home/caches、gradle-user/caches）
            if low == "caches" && (is_gradle_home_parent || is_gradle_caches_dir(&p)) {
                push_unique_candidate(
                    &mut seen_paths,
                    &mut candidates,
                    SandboxCacheCandidate::BuiltinDir {
                        provider_id: "sandbox_gradle_caches",
                        label: "Gradle 沙盒依赖缓存",
                        description: "沙盒隔离 GRADLE_USER_HOME 下的 caches/ 依赖与转换缓存，清理不影响源码与实验结果。",
                        target_path: p,
                    },
                );
                continue;
            }

            // F. Gradle 项目级缓存目录（.gradle/ 或自定义 --project-cache-dir，硬特征：直接包含 buildOutputCleanup）
            if p.join("buildOutputCleanup").is_dir() {
                push_unique_candidate(
                    &mut seen_paths,
                    &mut candidates,
                    SandboxCacheCandidate::BuiltinDir {
                        provider_id: "sandbox_gradle_project_cache",
                        label: "Gradle 工程构建缓存",
                        description: "沙盒内 Gradle 项目构建状态缓存（含 buildOutputCleanup），可安全清理并在下次构建重建。",
                        target_path: p,
                    },
                );
                continue;
            }

            // G. Dart / Flutter Analyzer 缓存目录（硬特征：包含 .analysis-driver）
            if p.join(".analysis-driver").is_dir() {
                push_unique_candidate(
                    &mut seen_paths,
                    &mut candidates,
                    SandboxCacheCandidate::BuiltinDir {
                        provider_id: "sandbox_analysis_cache",
                        label: "Dart Analyzer 分析缓存",
                        description: "沙盒内 Dart/Flutter 静态分析缓存（.analysis-driver），可安全清理并自动重建。",
                        target_path: p,
                    },
                );
                continue;
            }

            // H. 独立 codegen-runs 代码生成历史目录（非 build/codegen-runs 时兜底捕获）
            if low == "codegen-runs" {
                push_unique_candidate(
                    &mut seen_paths,
                    &mut candidates,
                    SandboxCacheCandidate::CodegenRunsDir {
                        target_dir: p,
                        project_dir: dir.clone(),
                    },
                );
                continue;
            }

            // I. 前端框架构建缓存（.next / .nuxt / .vite / .turbo / .parcel-cache / node_modules）
            if has_package_json
                && matches!(
                    low.as_str(),
                    ".next" | ".nuxt" | ".vite" | ".turbo" | ".parcel-cache"
                )
            {
                push_unique_candidate(
                    &mut seen_paths,
                    &mut candidates,
                    SandboxCacheCandidate::BuiltinDir {
                        provider_id: "sandbox_frontend_cache",
                        label: "前端框架构建缓存",
                        description: "沙盒内前端框架编译与打包缓存，清理不影响源码，下次构建自动重建。",
                        target_path: p,
                    },
                );
                continue;
            }
            if low == "node_modules" {
                if has_package_json {
                    push_unique_candidate(
                        &mut seen_paths,
                        &mut candidates,
                        SandboxCacheCandidate::BuiltinDir {
                            provider_id: "sandbox_node_modules",
                            label: "Node.js 依赖目录",
                            description: "沙盒内 node_modules/ 依赖缓存，清理不影响源码，可通过 npm/pnpm install 恢复。",
                            target_path: p,
                        },
                    );
                }
                continue;
            }

            // J. .NET obj/ 中间编译目录
            if low == "obj" && has_csproj {
                push_unique_candidate(
                    &mut seen_paths,
                    &mut candidates,
                    SandboxCacheCandidate::BuiltinDir {
                        provider_id: "sandbox_dotnet_obj",
                        label: ".NET 中间编译缓存",
                        description: "沙盒内 .NET obj/ 中间产物目录，可安全清理。",
                        target_path: p,
                    },
                );
                continue;
            }

            // K. 沙盒内独立 tmp / temp 目录（仅匹配 rules.temp_rules 已知孤儿模式如 flutter_tools* / MSBuildTemp* / NuGetScratch*，不误删未知用户文件）
            if matches!(low.as_str(), "tmp" | "temp") && depth <= 3 {
                push_unique_candidate(
                    &mut seen_paths,
                    &mut candidates,
                    SandboxCacheCandidate::SandboxTempDir { temp_dir: p.clone() },
                );
                // 不必再把 tmp/temp 当普通源码树深度递归，避免扫进海量临时散文件
                continue;
            }

            // 已知巨型依赖/缓存容器或隐藏目录不再继续深钻（但 gradle / .gradle 根目录允许下钻 1 层检查 caches）
            if low.starts_with('.') {
                continue;
            }
            if matches!(
                low.as_str(),
                "pods" | "vendor" | ".pub-cache" | "node_modules" | "dist"
            ) {
                continue;
            }

            if depth < SANDBOX_CACHE_MAX_DEPTH {
                stack.push((p, depth + 1));
            }
        }
    }

    (candidates, py_cache_dirs)
}

#[allow(clippy::too_many_arguments)]
fn evaluate_candidate(
    cand: SandboxCacheCandidate,
    sandbox_root: &Path,
    sandbox_label: &str,
    sandbox_has_active_lease: bool,
    enabled_temp_rules: &[&TempRuleSpec],
    rules: &RulesConfig,
    guard: &SafetyGuard,
    now: f64,
    min_bytes: u64,
    small_threshold: u64,
) -> Vec<GovernanceNode> {
    match cand {
        SandboxCacheCandidate::RetainRule {
            rule,
            target_dir,
            project_dir,
        } => {
            let Some(mut node) =
                scan_single_retain_target(&target_dir, &project_dir, &rule, now, rules, guard)
            else {
                return Vec::new();
            };
            let rel = rel_display(sandbox_root, &target_dir);
            let evict_cnt: usize = node
                .metadata
                .get("evictable_count")
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);

            if evict_cnt > 0 {
                // 在沙盒内，除默认 RetainLatestN 裁剪外，也允许用户手动切换整目录清理/暂存
                node.available_actions = vec![
                    GovernanceAction::RetainLatestN,
                    GovernanceAction::SameVolumeTrash,
                    GovernanceAction::FastPurge,
                ];
                if sandbox_has_active_lease && node.effective_tier == RestoreCostTier::L0 {
                    node.effective_tier = RestoreCostTier::L2;
                    node.warnings.push(
                        "所属沙盒存在有效租约 (.diskwarden.toml)，已降级为手动处理（守护不自动动刀）".into(),
                    );
                }
            } else {
                // 沙盒内即使只剩最新 1 份构建哈希，只要体积达标仍属于可手动清理的 L2 构建缓存
                if node.disk_bytes < min_bytes {
                    return Vec::new();
                }
                node.initial_tier = RestoreCostTier::L2;
                node.effective_tier = if node.has_hard_blocker() {
                    RestoreCostTier::L3
                } else {
                    RestoreCostTier::L2
                };
                node.recommended_action = if node.has_hard_blocker() {
                    GovernanceAction::ManualOnly
                } else {
                    GovernanceAction::FastPurge
                };
                node.available_actions = vec![
                    GovernanceAction::FastPurge,
                    GovernanceAction::SameVolumeTrash,
                ];
                node.reclaimable_bytes = if node.has_hard_blocker() {
                    0
                } else {
                    node.disk_bytes
                };
                node.retain_keep_n = None;
                node.notes = format!(
                    "沙盒内仅含最新 1 份构建哈希，可按需手动整目录清理释放 {}（不影响源码） · {}",
                    format_bytes(node.disk_bytes),
                    rule.description
                );
            }

            node.id = format!("r2:sbcache:retain:{}:{}", rule.id, target_dir.display());
            node.name = format!("[{sandbox_label}] {rel} ({})", rule.name);
            tag_sandbox_cache_metadata(&mut node, sandbox_root, sandbox_label);
            vec![node]
        }

        SandboxCacheCandidate::WorkspaceArtifact {
            rule,
            target_path,
            project_dir,
        } => {
            if !target_path.exists() || is_reparse_point(&target_path) {
                return Vec::new();
            }
            let agg = scan_tree_aggregate(&target_path);
            let min_sz = if rule.kind == "kondo_build_dir" {
                min_bytes
            } else {
                small_threshold
            };
            if agg.disk_bytes < min_sz {
                return Vec::new();
            }
            let eff_mtime = if agg.deep_latest_mtime > 0.0 {
                agg.deep_latest_mtime
            } else {
                estimate_project_source_mtime(&project_dir)
            };
            let age_hours = if eff_mtime > 0.0 {
                (now - eff_mtime).max(0.0) / 3600.0
            } else {
                0.0
            };

            let (mut tier, action, available_actions) = workspace_policy(&rule);
            // 非 kondo 的 L0 规则（如 .dart_tool/*verify*、build/test_cache）仍严格遵守冷却期
            if tier == RestoreCostTier::L0 && rule.kind != "kondo_build_dir" {
                if age_hours < rule.min_age_hours as f64 {
                    // 未满 L0 冷却期：在沙盒内降级为 L2 手动可清理而非隐藏
                    tier = RestoreCostTier::L2;
                }
            }
            if sandbox_has_active_lease && tier == RestoreCostTier::L0 {
                tier = RestoreCostTier::L2;
            }

            let rel = rel_display(sandbox_root, &target_path);

            let mut node = GovernanceNode {
                id: format!("r2:sbcache:ws:{}:{}", rule.id, target_path.display()),
                ring: RingKind::PatternAndCaches,
                provider_id: rule.id.clone(),
                name: format!("[{sandbox_label}] {rel} ({})", rule.name),
                path: target_path.to_string_lossy().into_owned(),
                logical_bytes: agg.logical_bytes,
                disk_bytes: agg.disk_bytes,
                reclaimable_bytes: agg.disk_bytes,
                cluster_waste_bytes: agg.cluster_waste_bytes,
                file_count: agg.file_count,
                ntfs_compressed: agg.ntfs_compressed,
                deep_latest_mtime: eff_mtime,
                thermal: ThermalTier::from_age_hours(age_hours, rules.warm_hours, rules.stale_days),
                initial_tier: tier,
                effective_tier: tier,
                recommended_action: action,
                available_actions,
                clear_children_only: false,
                retain_keep_n: None,
                retain_hash_dirs_only: false,
                min_age_hours: if tier == RestoreCostTier::L0 {
                    rule.min_age_hours
                } else {
                    0
                },
                keep_file_globs: Vec::new(),
                member_paths: Vec::new(),
                lock_evidence: Vec::new(),
                notes: format!(
                    "沙盒内构建缓存（不删沙盒本身） · 末次改动 {:.1} 天前 · {}",
                    age_hours / 24.0,
                    rule.description
                ),
                warnings: Vec::new(),
                children: Vec::new(),
                metadata: HashMap::new(),
            };
            let strict_l0 = tier == RestoreCostTier::L0;
            guard.evaluate_node_with_context(
                &mut node,
                &NodeGuardContext {
                    run_rm_handles: strict_l0,
                    probe_open_handles: strict_l0,
                    parent_workspace_dir: if strict_l0 { Some(&project_dir) } else { None },
                    ..Default::default()
                },
            );
            tag_sandbox_cache_metadata(&mut node, sandbox_root, sandbox_label);
            vec![node]
        }

        SandboxCacheCandidate::BuiltinDir {
            provider_id,
            label,
            description,
            target_path,
        } => {
            if !target_path.exists() || is_reparse_point(&target_path) {
                return Vec::new();
            }
            let agg = scan_tree_aggregate(&target_path);
            if agg.disk_bytes < min_bytes {
                return Vec::new();
            }
            let eff_mtime = if agg.deep_latest_mtime > 0.0 {
                agg.deep_latest_mtime
            } else {
                shallow_mtime(&target_path)
            };
            let age_hours = if eff_mtime > 0.0 {
                (now - eff_mtime).max(0.0) / 3600.0
            } else {
                0.0
            };
            let rel = rel_display(sandbox_root, &target_path);

            let mut node = GovernanceNode {
                id: format!("r2:sbcache:{}:{}", provider_id, target_path.display()),
                ring: RingKind::PatternAndCaches,
                provider_id: provider_id.to_string(),
                name: format!("[{sandbox_label}] {rel} ({label})"),
                path: target_path.to_string_lossy().into_owned(),
                logical_bytes: agg.logical_bytes,
                disk_bytes: agg.disk_bytes,
                reclaimable_bytes: agg.disk_bytes,
                cluster_waste_bytes: agg.cluster_waste_bytes,
                file_count: agg.file_count,
                ntfs_compressed: agg.ntfs_compressed,
                deep_latest_mtime: eff_mtime,
                thermal: ThermalTier::from_age_hours(age_hours, rules.warm_hours, rules.stale_days),
                initial_tier: RestoreCostTier::L2,
                effective_tier: RestoreCostTier::L2,
                recommended_action: GovernanceAction::FastPurge,
                available_actions: vec![
                    GovernanceAction::FastPurge,
                    GovernanceAction::SameVolumeTrash,
                ],
                clear_children_only: false,
                retain_keep_n: None,
                retain_hash_dirs_only: false,
                min_age_hours: 0,
                keep_file_globs: Vec::new(),
                member_paths: Vec::new(),
                lock_evidence: Vec::new(),
                notes: format!(
                    "沙盒内构建缓存（不删沙盒本身） · 末次改动 {:.1} 天前 · {description}",
                    age_hours / 24.0
                ),
                warnings: Vec::new(),
                children: Vec::new(),
                metadata: HashMap::new(),
            };
            guard.evaluate_node(&mut node, false, false);
            tag_sandbox_cache_metadata(&mut node, sandbox_root, sandbox_label);
            vec![node]
        }

        SandboxCacheCandidate::CodegenRunsDir {
            target_dir,
            project_dir,
        } => {
            let synthetic_rule = RetainRuleSpec {
                id: "sandbox_codegen_runs".into(),
                name: "沙盒 codegen-runs 代码生成运行缓存".into(),
                enabled: true,
                target_rel_suffix: "codegen-runs".into(),
                hash_dirs_only: false,
                keep_latest_n: 1,
                keep_file_globs: Vec::new(),
                min_age_hours: 1,
                restore_cost: "L0".into(),
                description: "沙盒内 Conjure/Gradle 代码生成任务产生的历史运行目录，可仅保留最新 1 项或整目录清理。".into(),
                created_by: None,
                updated_at: None,
            };
            evaluate_candidate(
                SandboxCacheCandidate::RetainRule {
                    rule: synthetic_rule,
                    target_dir,
                    project_dir,
                },
                sandbox_root,
                sandbox_label,
                sandbox_has_active_lease,
                enabled_temp_rules,
                rules,
                guard,
                now,
                min_bytes,
                small_threshold,
            )
        }

        SandboxCacheCandidate::SandboxTempDir { temp_dir } => {
            if enabled_temp_rules.is_empty() || !temp_dir.is_dir() {
                return Vec::new();
            }
            let rel = rel_display(sandbox_root, &temp_dir);
            let mut found =
                scan_temp_rules_batch(&temp_dir, enabled_temp_rules, now, rules, guard);
            found.retain(|n| n.disk_bytes >= small_threshold);
            for n in &mut found {
                n.id = format!("r2:sbcache:temp:{}:{}", n.provider_id, temp_dir.display());
                n.name = format!("[{sandbox_label}] {rel} / {}", n.name);
                if sandbox_has_active_lease && n.effective_tier == RestoreCostTier::L0 {
                    n.effective_tier = RestoreCostTier::L2;
                    n.warnings.push(
                        "所属沙盒存在有效租约 (.diskwarden.toml)，已降级为手动处理（守护不自动动刀）".into(),
                    );
                }
                tag_sandbox_cache_metadata(n, sandbox_root, sandbox_label);
            }
            found
        }
    }
}

fn build_sandbox_python_cache_batch(
    dirs: &[PathBuf],
    sandbox_root: &Path,
    sandbox_label: &str,
    rules: &RulesConfig,
    guard: &SafetyGuard,
    now: f64,
    min_bytes: u64,
) -> Option<GovernanceNode> {
    let stats: Vec<(PathBuf, crate::foundation::scanner::TreeAggregate)> = dirs
        .par_iter()
        .filter(|d| d.is_dir() && !is_reparse_point(d))
        .map(|d| (d.clone(), scan_tree_aggregate(d)))
        .filter(|(_, agg)| agg.disk_bytes > 0)
        .collect();
    if stats.is_empty() {
        return None;
    }

    let total_logical: u64 = stats.iter().map(|(_, a)| a.logical_bytes).sum();
    let total_disk: u64 = stats.iter().map(|(_, a)| a.disk_bytes).sum();
    if total_disk < min_bytes {
        return None;
    }
    let total_waste: u64 = stats.iter().map(|(_, a)| a.cluster_waste_bytes).sum();
    let total_files: u64 = stats.iter().map(|(_, a)| a.file_count).sum();
    let latest_mt = stats
        .iter()
        .map(|(_, a)| a.deep_latest_mtime)
        .fold(0.0f64, f64::max);
    let age_hours = if latest_mt > 0.0 {
        (now - latest_mt).max(0.0) / 3600.0
    } else {
        0.0
    };
    let members: Vec<String> = stats
        .iter()
        .map(|(p, _)| p.to_string_lossy().into_owned())
        .collect();

    let mut node = GovernanceNode {
        id: format!("r2:sbcache:sandbox_python_cache:{}", sandbox_root.display()),
        ring: RingKind::PatternAndCaches,
        provider_id: "sandbox_python_cache".into(),
        name: format!(
            "[{sandbox_label}] Python 字节码/测试缓存 ({} 处)",
            members.len()
        ),
        path: sandbox_root.to_string_lossy().into_owned(),
        logical_bytes: total_logical,
        disk_bytes: total_disk,
        reclaimable_bytes: total_disk,
        cluster_waste_bytes: total_waste,
        file_count: total_files,
        ntfs_compressed: false,
        deep_latest_mtime: latest_mt,
        thermal: ThermalTier::from_age_hours(age_hours, rules.warm_hours, rules.stale_days),
        initial_tier: RestoreCostTier::L2,
        effective_tier: RestoreCostTier::L2,
        recommended_action: GovernanceAction::FastPurge,
        available_actions: vec![
            GovernanceAction::FastPurge,
            GovernanceAction::SameVolumeTrash,
        ],
        clear_children_only: false,
        retain_keep_n: None,
        retain_hash_dirs_only: false,
        min_age_hours: 0,
        keep_file_globs: Vec::new(),
        member_paths: members,
        lock_evidence: Vec::new(),
        notes: "沙盒内聚合的 __pycache__ / .pytest_cache / .mypy_cache / .ruff_cache 缓存目录（不删沙盒源码）。".into(),
        warnings: Vec::new(),
        children: Vec::new(),
        metadata: HashMap::new(),
    };
    guard.evaluate_node(&mut node, false, false);
    tag_sandbox_cache_metadata(&mut node, sandbox_root, sandbox_label);
    Some(node)
}

/// 去除存在祖先/子孙包含关系的重复缓存节点，避免同一目录被双重统计与清理：
/// - 同一路径只保留 1 条；
/// - 若整目录 `build/` 已命中且其体积明显大于内部某个子 `retain_rule`（如 `build/test_cache/build` 之外还有 >= 5 MB 其它构建产物），
///   保留覆盖面更全的父 `build/` 目录；反之若 `build/` 基本全由子 `retain_rule` 构成，则保留更精细的 L0 `retain_rule`。
fn deduplicate_overlapping_cache_nodes(nodes: Vec<GovernanceNode>) -> Vec<GovernanceNode> {
    if nodes.len() <= 1 {
        return nodes;
    }

    // 1. 按规范化路径去重（同路径优先保留 retain / 更高可回收体积项）；但聚合批次节点（member_paths 非空且 path 为共享目录）按 id 保留
    let mut single_by_path: HashMap<String, GovernanceNode> = HashMap::new();
    let mut batch_nodes: Vec<GovernanceNode> = Vec::new();
    for n in nodes {
        if !n.member_paths.is_empty() {
            batch_nodes.push(n);
            continue;
        }
        let k = normalize_path_key(Path::new(&n.path));
        match single_by_path.get(&k) {
            None => {
                single_by_path.insert(k, n);
            }
            Some(existing) => {
                let prefer_new = (n.recommended_action == GovernanceAction::RetainLatestN
                    && existing.recommended_action != GovernanceAction::RetainLatestN)
                    || (n.reclaimable_bytes > existing.reclaimable_bytes);
                if prefer_new {
                    single_by_path.insert(k, n);
                }
            }
        }
    }

    let singles: Vec<GovernanceNode> = single_by_path.into_values().collect();
    let mut drop_indices: HashSet<usize> = HashSet::new();

    for i in 0..singles.len() {
        if drop_indices.contains(&i) {
            continue;
        }
        let pi = Path::new(&singles[i].path);
        for j in (i + 1)..singles.len() {
            if drop_indices.contains(&j) {
                continue;
            }
            let pj = Path::new(&singles[j].path);
            let i_contains_j = is_path_same_or_descendant(pj, pi);
            let j_contains_i = is_path_same_or_descendant(pi, pj);
            if !i_contains_j && !j_contains_i {
                continue;
            }
            let (anc_idx, desc_idx) = if i_contains_j { (i, j) } else { (j, i) };
            let anc = &singles[anc_idx];
            let desc = &singles[desc_idx];

            // 若子孙节点是精准的 L0 RetainLatestN，且祖先目录去掉该子孙后的额外体积很小 (< 5 MB)，保留精准子孙
            let extra_in_anc = anc.disk_bytes.saturating_sub(desc.disk_bytes);
            if desc.recommended_action == GovernanceAction::RetainLatestN
                && desc.effective_tier == RestoreCostTier::L0
                && extra_in_anc < 5 * 1024 * 1024
            {
                drop_indices.insert(anc_idx);
            } else {
                // 否则祖先覆盖更完整（例如完整 Flutter build/ 含 windows/ + flutter_assets/ + test_cache/），移除重复子孙
                drop_indices.insert(desc_idx);
            }
        }
    }

    let mut result: Vec<GovernanceNode> = singles
        .into_iter()
        .enumerate()
        .filter_map(|(idx, n)| (!drop_indices.contains(&idx)).then_some(n))
        .collect();

    // 过滤聚合批次节点中已被某个单目录缓存完整涵盖的 member_paths
    let kept_single_paths: Vec<PathBuf> = result.iter().map(|n| PathBuf::from(&n.path)).collect();
    for mut bn in batch_nodes {
        let orig_len = bn.member_paths.len();
        bn.member_paths.retain(|mp| {
            let mp_p = Path::new(mp);
            !kept_single_paths
                .iter()
                .any(|sp| is_path_same_or_descendant(mp_p, sp))
        });
        if bn.member_paths.is_empty() {
            continue;
        }
        if bn.member_paths.len() < orig_len {
            let mut log_sum = 0u64;
            let mut disk_sum = 0u64;
            let mut file_sum = 0u64;
            for mp in &bn.member_paths {
                let agg = scan_tree_aggregate(Path::new(mp));
                log_sum += agg.logical_bytes;
                disk_sum += agg.disk_bytes;
                file_sum += agg.file_count;
            }
            bn.logical_bytes = log_sum;
            bn.disk_bytes = disk_sum;
            bn.file_count = file_sum;
            bn.reclaimable_bytes = if bn.has_hard_blocker() { 0 } else { disk_sum };
        }
        result.push(bn);
    }

    result
}

fn tag_sandbox_cache_metadata(node: &mut GovernanceNode, sandbox_root: &Path, sandbox_label: &str) {
    node.metadata.insert(META_SANDBOX_CACHE.into(), "true".into());
    node.metadata.insert(
        META_SANDBOX_ROOT.into(),
        sandbox_root.to_string_lossy().into_owned(),
    );
    node.metadata
        .insert(META_SANDBOX_NAME.into(), sandbox_label.to_string());
}

fn rel_display(root: &Path, target: &Path) -> String {
    target
        .strip_prefix(root)
        .ok()
        .map(|r| r.to_string_lossy().into_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            target
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| target.display().to_string())
        })
}

fn is_flutter_build_dir(p: &Path) -> bool {
    p.join(".last_build_id").is_file()
        || p.join("flutter_assets").is_dir()
        || p.join("native_assets").is_dir()
        || p.join("unit_test_assets").is_dir()
        || p.join("windows").join("x64").join("CMakeCache.txt").is_file()
        || p.join("windows").join("arm64").join("CMakeCache.txt").is_file()
        || p.join("windows").join("CMakeCache.txt").is_file()
}

fn is_cmake_build_dir(p: &Path) -> bool {
    p.join("CMakeCache.txt").is_file()
        || p.join("windows").join("x64").join("CMakeCache.txt").is_file()
        || p.join("windows").join("arm64").join("CMakeCache.txt").is_file()
        || p.join("windows").join("CMakeCache.txt").is_file()
}

fn is_cargo_target_dir(p: &Path) -> bool {
    if p.join(".rustc_info.json").is_file() {
        return true;
    }
    p.join("CACHEDIR.TAG").is_file()
        && (p.join("debug").is_dir() || p.join("release").is_dir() || p.join("deps").is_dir())
}

fn is_gradle_home_dir(p: &Path) -> bool {
    let mut hits = 0usize;
    for marker in ["daemon", "wrapper", "native", "workers", "init.d"] {
        if p.join(marker).is_dir() {
            hits += 1;
        }
    }
    hits >= 2
}

fn is_gradle_caches_dir(p: &Path) -> bool {
    p.join("modules-2").is_dir()
        || p.join("build-cache-1").is_dir()
        || p.join("transforms-3").is_dir()
        || p.join("transforms-4").is_dir()
        || p.join("jars-9").is_dir()
}

fn dir_has_dotnet_project_file(dir: &Path) -> bool {
    let Ok(rd) = fs::read_dir(dir) else {
        return false;
    };
    for e in rd.flatten().take(40) {
        let name = e.file_name().to_string_lossy().to_ascii_lowercase();
        if name.ends_with(".csproj") || name.ends_with(".fsproj") || name.ends_with(".vbproj") {
            return true;
        }
    }
    false
}
