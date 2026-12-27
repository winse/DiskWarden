use crate::foundation::platform_fs::{format_bytes, is_reparse_point, is_windows};
use crate::foundation::scanner::{now_unix_secs, shallow_mtime};
use crate::optimizer::summarize_compact_output;
use crate::platform_fs::{decode_windows_oem_output, get_file_size_info, has_ntfs_lznt1_attr};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

/// WOF LZX 压缩最小单文件体积（小于 4 KB 文件常驻 MFT，压缩无收益）
const MIN_COMPRESSIBLE_FILE_BYTES: u64 = 4096;
/// 单次 `compact.exe` 批量调用最多附带的文件数（同时受命令行总字符数 <= 22000 约束）
const MAX_FILES_PER_BATCH: usize = 40;
const MAX_CMDLINE_CHARS: usize = 22_000;
/// 并发执行 `compact.exe` 的最大工作线程数（避免同时压榨磁盘与 CPU）
const MAX_LZX_WORKERS: usize = 4;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LzxCompressResult {
    pub dry_run: bool,
    pub before_logical_bytes: u64,
    pub before_disk_bytes: u64,
    pub after_logical_bytes: u64,
    pub after_disk_bytes: u64,
    pub saved_bytes: u64,
    pub lzx_compressed_files: usize,
    pub lzx_upgraded_from_lznt1_files: usize,
    pub lznt1_active_files: usize,
    pub skipped_already_lzx_files: usize,
    pub skipped_volatile_files: usize,
    pub skipped_small_files: usize,
    pub failed_batches: usize,
    pub duration_seconds: f64,
    pub errors: Vec<String>,
    pub message: String,
}

#[derive(Debug, Clone)]
struct FileCandidate {
    path: PathBuf,
    disk_bytes: u64,
}

/// 判断是否为 SQLite 易变运行期附属文件或锁文件（绝不执行 LZX 只读压缩）
fn is_volatile_runtime_file(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let low = name.to_ascii_lowercase();
    low.ends_with("-wal")
        || low.ends_with("-shm")
        || low.ends_with("-journal")
        || low.ends_with(".lock")
        || low.ends_with(".pid")
        || low.ends_with(".tmp")
}

/// 递归收集文件列表（跳过 Junction/符号链接并去重）
fn collect_files(roots: &[PathBuf]) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut stack: Vec<PathBuf> = roots.to_vec();

    while let Some(cur) = stack.pop() {
        if !cur.exists() || is_reparse_point(&cur) {
            continue;
        }
        if cur.is_file() {
            let key = cur.to_string_lossy().to_ascii_lowercase();
            if seen.insert(key) {
                out.push(cur);
            }
            continue;
        }
        let Ok(rd) = fs::read_dir(&cur) else {
            continue;
        };
        for entry in rd.flatten() {
            let p = entry.path();
            if is_reparse_point(&p) {
                continue;
            }
            if p.is_dir() {
                stack.push(p);
            } else if p.is_file() {
                let key = p.to_string_lossy().to_ascii_lowercase();
                if seen.insert(key) {
                    out.push(p);
                }
            }
        }
    }
    out
}

/// 按命令行长度与批大小切分文件路径，最大化复用单个 `compact.exe` 进程
fn chunk_paths_for_compact(paths: &[PathBuf]) -> Vec<Vec<PathBuf>> {
    let mut batches: Vec<Vec<PathBuf>> = Vec::new();
    let mut current: Vec<PathBuf> = Vec::new();
    let mut cur_chars = 64usize;

    for p in paths {
        let len = p.as_os_str().len() + 4;
        if !current.is_empty()
            && (current.len() >= MAX_FILES_PER_BATCH || cur_chars + len > MAX_CMDLINE_CHARS)
        {
            batches.push(std::mem::take(&mut current));
            cur_chars = 64;
        }
        cur_chars += len;
        current.push(p.clone());
    }
    if !current.is_empty() {
        batches.push(current);
    }
    batches
}

fn run_compact_batch(args_prefix: &[&str], files: &[PathBuf]) -> (bool, String) {
    if !is_windows() {
        return (false, "当前操作系统不支持 Windows compact /exe:lzx 命令".into());
    }
    if files.is_empty() {
        return (true, String::new());
    }
    let mut cmd = Command::new("compact");
    for a in args_prefix {
        cmd.arg(a);
    }
    for f in files {
        cmd.arg(f);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x08000000);
    }
    match cmd.output() {
        Ok(out) if out.status.success() => {
            let decoded = decode_windows_oem_output(&out.stdout);
            (true, summarize_compact_output(&decoded))
        }
        Ok(out) => {
            let err = decode_windows_oem_output(&out.stderr);
            let stdout = decode_windows_oem_output(&out.stdout);
            let msg = if !err.trim().is_empty() {
                summarize_compact_output(&err)
            } else {
                summarize_compact_output(&stdout)
            };
            (
                false,
                format!("compact {:?} 返回错误码 {:?}: {msg}", args_prefix, out.status.code()),
            )
        }
        Err(e) => (false, format!("调用 compact 失败: {e}")),
    }
}

fn run_batches_parallel(args_prefix: &[&str], files: &[PathBuf]) -> (usize, Vec<String>) {
    let chunks = chunk_paths_for_compact(files);
    if chunks.is_empty() {
        return (0, Vec::new());
    }
    let workers = MAX_LZX_WORKERS.min(chunks.len()).max(1);
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(workers)
        .build();
    let results: Vec<(bool, String)> = match pool {
        Ok(p) => p.install(|| {
            chunks
                .par_iter()
                .map(|batch| run_compact_batch(args_prefix, batch))
                .collect()
        }),
        Err(_) => chunks
            .iter()
            .map(|batch| run_compact_batch(args_prefix, batch))
            .collect(),
    };
    let mut failed = 0usize;
    let mut errs = Vec::new();
    for (ok, msg) in results {
        if !ok {
            failed += 1;
            if errs.len() < 5 && !msg.is_empty() {
                errs.push(msg);
            }
        }
    }
    (failed, errs)
}

/// 智能 NTFS LZX 高压冷压缩引擎（Windows WOF `compact /c /exe:lzx`）：
/// - 对超过 `cold_min_age_hours` 的冷文件（或来自已筛选 `member_paths` 的旧会话）执行 LZX 高压压缩（典型 4~5 倍压缩率，完整保留只读无感读取）；
/// - 自动升级已采用传统 LZNT1 压缩的冷文件（加 `/f` 升级为 LZX），并跳过已处于 WOF LZX 压缩状态的文件（幂等零重复耗时）；
/// - 对未满冷却期的活跃文件（如近 7 天会话）：当 `compress_active_with_lznt1=true` 时采用写入友好的传统 NTFS LZNT1 (`compact /c`)，否则跳过避免写入时反复解压；
/// - 始终跳过 `-wal` / `-shm` / `-journal` / `.lock` / `.pid` 等易变运行时文件与 `<4KB` 极小文件。
pub fn execute_ntfs_lzx_compress(
    root_path: &Path,
    member_paths: &[String],
    cold_min_age_hours: u64,
    compress_active_with_lznt1: bool,
    dry_run: bool,
) -> Result<LzxCompressResult, String> {
    if !is_windows() && !dry_run {
        return Err("当前操作系统不支持 Windows NTFS LZX 压缩 (compact /exe:lzx)".into());
    }
    let t0 = Instant::now();
    let roots: Vec<PathBuf> = if !member_paths.is_empty() {
        member_paths.iter().map(PathBuf::from).collect()
    } else {
        vec![root_path.to_path_buf()]
    };
    let all_files = collect_files(&roots);
    if all_files.is_empty() {
        return Ok(LzxCompressResult {
            dry_run,
            before_logical_bytes: 0,
            before_disk_bytes: 0,
            after_logical_bytes: 0,
            after_disk_bytes: 0,
            saved_bytes: 0,
            lzx_compressed_files: 0,
            lzx_upgraded_from_lznt1_files: 0,
            lznt1_active_files: 0,
            skipped_already_lzx_files: 0,
            skipped_volatile_files: 0,
            skipped_small_files: 0,
            failed_batches: 0,
            duration_seconds: t0.elapsed().as_secs_f64(),
            errors: Vec::new(),
            message: "目标路径下未找到可压缩文件".into(),
        });
    }

    let now = now_unix_secs();
    let cold_secs = (cold_min_age_hours as f64) * 3600.0;
    // 若通过预筛 member_paths 传入（例如已按 >7天 筛好的迁移会话批次），全部成员均视为冷文件
    let prefiltered_cold = !member_paths.is_empty();

    let mut before_logical = 0u64;
    let mut before_disk = 0u64;
    let mut skipped_volatile = 0usize;
    let mut skipped_small = 0usize;
    let mut skipped_already_lzx = 0usize;

    let mut lzx_fresh: Vec<FileCandidate> = Vec::new();
    let mut lzx_upgrade: Vec<FileCandidate> = Vec::new();
    let mut lznt1_active: Vec<FileCandidate> = Vec::new();
    let mut all_candidates_for_after: Vec<PathBuf> = Vec::new();

    // 并行采集元数据
    let stats: Vec<(PathBuf, u64, u64, bool, f64, bool)> = all_files
        .par_iter()
        .map(|p| {
            let info = get_file_size_info(p);
            let attr_lznt1 = has_ntfs_lznt1_attr(p);
            let mt = shallow_mtime(p);
            let volatile = is_volatile_runtime_file(p);
            (
                p.clone(),
                info.logical_bytes,
                info.disk_bytes,
                attr_lznt1,
                mt,
                volatile,
            )
        })
        .collect();

    for (p, logical, disk, attr_lznt1, mt, volatile) in stats {
        before_logical = before_logical.saturating_add(logical);
        before_disk = before_disk.saturating_add(disk);

        if volatile {
            skipped_volatile += 1;
            continue;
        }
        if logical < MIN_COMPRESSIBLE_FILE_BYTES {
            skipped_small += 1;
            continue;
        }
        // 已是 WOF LZX/XPRESS 压缩状态（无 FILE_ATTRIBUTE_COMPRESSED 且物理占用 < 逻辑大小）
        let already_wof = !attr_lznt1 && disk < logical;
        if already_wof {
            skipped_already_lzx += 1;
            continue;
        }

        let is_cold = prefiltered_cold
            || cold_secs <= 0.0
            || mt <= 0.0
            || (now - mt).max(0.0) >= cold_secs;

        let cand = FileCandidate {
            path: p.clone(),
            disk_bytes: disk,
        };

        if is_cold {
            all_candidates_for_after.push(p);
            if attr_lznt1 {
                lzx_upgrade.push(cand);
            } else {
                lzx_fresh.push(cand);
            }
        } else if compress_active_with_lznt1 && !attr_lznt1 {
            all_candidates_for_after.push(p);
            lznt1_active.push(cand);
        }
    }

    if dry_run {
        // 估算压缩收益：未压缩冷文件按 ~75%（约 4x），LZNT1 升级到 LZX 按 ~45%，活跃文件 LZNT1 按 ~50%
        let est_save_fresh: u64 = lzx_fresh
            .iter()
            .map(|c| (c.disk_bytes as f64 * 0.75) as u64)
            .sum();
        let est_save_upgrade: u64 = lzx_upgrade
            .iter()
            .map(|c| (c.disk_bytes as f64 * 0.45) as u64)
            .sum();
        let est_save_active: u64 = lznt1_active
            .iter()
            .map(|c| (c.disk_bytes as f64 * 0.50) as u64)
            .sum();
        let est_saved = est_save_fresh
            .saturating_add(est_save_upgrade)
            .saturating_add(est_save_active)
            .min(before_disk);
        let est_after = before_disk.saturating_sub(est_saved);
        let lzx_total = lzx_fresh.len() + lzx_upgrade.len();
        let msg = format!(
            "演练模式：预计对 {lzx_total} 个冷文件执行 LZX 高压压缩（含 {} 个从 LZNT1 升级）、{} 个活跃文件执行 LZNT1 压缩，跳过 {} 个已 LZX 压缩文件与 {} 个 WAL/临时文件；预计 {} -> {}（省约 {}）",
            lzx_upgrade.len(),
            lznt1_active.len(),
            skipped_already_lzx,
            skipped_volatile,
            format_bytes(before_disk),
            format_bytes(est_after),
            format_bytes(est_saved)
        );
        return Ok(LzxCompressResult {
            dry_run: true,
            before_logical_bytes: before_logical,
            before_disk_bytes: before_disk,
            after_logical_bytes: before_logical,
            after_disk_bytes: est_after,
            saved_bytes: est_saved,
            lzx_compressed_files: lzx_fresh.len(),
            lzx_upgraded_from_lznt1_files: lzx_upgrade.len(),
            lznt1_active_files: lznt1_active.len(),
            skipped_already_lzx_files: skipped_already_lzx,
            skipped_volatile_files: skipped_volatile,
            skipped_small_files: skipped_small,
            failed_batches: 0,
            duration_seconds: t0.elapsed().as_secs_f64(),
            errors: Vec::new(),
            message: msg,
        });
    }

    // 1. 未压缩冷文件 -> compact /c /exe:lzx /i /q
    let fresh_paths: Vec<PathBuf> = lzx_fresh.iter().map(|c| c.path.clone()).collect();
    let (fail1, mut errs) = run_batches_parallel(&["/c", "/exe:lzx", "/i", "/q"], &fresh_paths);

    // 2. 已 LZNT1 的冷文件 -> compact /c /exe:lzx /f /i /q（强制升级至 LZX）
    let upgrade_paths: Vec<PathBuf> = lzx_upgrade.iter().map(|c| c.path.clone()).collect();
    let (fail2, errs2) = run_batches_parallel(&["/c", "/exe:lzx", "/f", "/i", "/q"], &upgrade_paths);
    errs.extend(errs2);

    // 3. 活跃文件 -> compact /c /i /q（写入友好的常规 LZNT1）
    let active_paths: Vec<PathBuf> = lznt1_active.iter().map(|c| c.path.clone()).collect();
    let (fail3, errs3) = run_batches_parallel(&["/c", "/i", "/q"], &active_paths);
    errs.extend(errs3);

    // 精确复测目标文件压缩后的物理占用差值（仅复测本次实际压缩的文件，避免重扫已跳过项）
    let touched_before: u64 = lzx_fresh
        .iter()
        .chain(lzx_upgrade.iter())
        .chain(lznt1_active.iter())
        .map(|c| c.disk_bytes)
        .sum();
    let touched_after: u64 = all_candidates_for_after
        .par_iter()
        .map(|p| get_file_size_info(p).disk_bytes)
        .sum();
    let untouched_disk = before_disk.saturating_sub(touched_before);
    let after_disk = untouched_disk.saturating_add(touched_after);
    let saved_bytes = before_disk.saturating_sub(after_disk);
    let failed_batches = fail1 + fail2 + fail3;

    let ratio = if after_disk > 0 {
        before_logical as f64 / after_disk as f64
    } else {
        1.0
    };
    let lzx_total = lzx_fresh.len() + lzx_upgrade.len();
    let msg = if lzx_total == 0 && lznt1_active.len() == 0 {
        format!(
            "所有冷文件已处于 LZX 压缩状态（跳过 {skipped_already_lzx} 个已压缩文件），当前总压缩比 {ratio:.1}x（{}）",
            format_bytes(after_disk)
        )
    } else {
        format!(
            "NTFS LZX 高压冷压缩完成：LZX 处理 {lzx_total} 个冷文件{}，常规压缩 {} 个活跃文件，跳过 {skipped_already_lzx} 个已压缩文件；{} -> {}（释放 {}，综合压缩比 {ratio:.1}x，可随时一键解压还原）",
            if lzx_upgrade.is_empty() {
                String::new()
            } else {
                format!("（含 {} 个从 LZNT1 升级）", lzx_upgrade.len())
            },
            lznt1_active.len(),
            format_bytes(before_disk),
            format_bytes(after_disk),
            format_bytes(saved_bytes)
        )
    };

    Ok(LzxCompressResult {
        dry_run: false,
        before_logical_bytes: before_logical,
        before_disk_bytes: before_disk,
        after_logical_bytes: before_logical,
        after_disk_bytes: after_disk,
        saved_bytes,
        lzx_compressed_files: lzx_fresh.len(),
        lzx_upgraded_from_lznt1_files: lzx_upgrade.len(),
        lznt1_active_files: lznt1_active.len(),
        skipped_already_lzx_files: skipped_already_lzx,
        skipped_volatile_files: skipped_volatile,
        skipped_small_files: skipped_small,
        failed_batches,
        duration_seconds: t0.elapsed().as_secs_f64(),
        errors: errs,
        message: msg,
    })
}

/// 一键解压还原 WOF LZX 与传统 NTFS LZNT1 压缩文件（`compact /u /exe` + `compact /u`）
pub fn execute_ntfs_lzx_decompress(
    root_path: &Path,
    member_paths: &[String],
    dry_run: bool,
) -> Result<LzxCompressResult, String> {
    if !is_windows() && !dry_run {
        return Err("当前操作系统不支持 Windows NTFS compact 解压命令".into());
    }
    let t0 = Instant::now();
    let roots: Vec<PathBuf> = if !member_paths.is_empty() {
        member_paths.iter().map(PathBuf::from).collect()
    } else {
        vec![root_path.to_path_buf()]
    };
    let all_files = collect_files(&roots);

    let mut before_logical = 0u64;
    let mut before_disk = 0u64;
    let mut wof_files = Vec::new();
    let mut lznt1_files = Vec::new();

    for p in &all_files {
        let info = get_file_size_info(p);
        let attr_lznt1 = has_ntfs_lznt1_attr(p);
        before_logical = before_logical.saturating_add(info.logical_bytes);
        before_disk = before_disk.saturating_add(info.disk_bytes);
        if attr_lznt1 {
            lznt1_files.push(p.clone());
        } else if info.ntfs_compressed {
            wof_files.push(p.clone());
        }
    }

    if dry_run {
        return Ok(LzxCompressResult {
            dry_run: true,
            before_logical_bytes: before_logical,
            before_disk_bytes: before_disk,
            after_logical_bytes: before_logical,
            after_disk_bytes: before_logical,
            saved_bytes: 0,
            lzx_compressed_files: wof_files.len(),
            lzx_upgraded_from_lznt1_files: 0,
            lznt1_active_files: lznt1_files.len(),
            skipped_already_lzx_files: 0,
            skipped_volatile_files: 0,
            skipped_small_files: 0,
            failed_batches: 0,
            duration_seconds: t0.elapsed().as_secs_f64(),
            errors: Vec::new(),
            message: format!(
                "演练模式：将解压还原 {} 个 LZX 文件与 {} 个 LZNT1 文件（{} -> {}）",
                wof_files.len(),
                lznt1_files.len(),
                format_bytes(before_disk),
                format_bytes(before_logical)
            ),
        });
    }

    let (fail1, mut errs) = run_batches_parallel(&["/u", "/exe", "/i", "/q"], &wof_files);
    let (fail2, errs2) = run_batches_parallel(&["/u", "/i", "/q"], &lznt1_files);
    errs.extend(errs2);

    let after_disk: u64 = all_files
        .par_iter()
        .map(|p| get_file_size_info(p).disk_bytes)
        .sum();
    let msg = format!(
        "NTFS LZX/LZNT1 解压还原完成：共还原 {} 个 LZX 文件与 {} 个 LZNT1 文件（{} -> {}）",
        wof_files.len(),
        lznt1_files.len(),
        format_bytes(before_disk),
        format_bytes(after_disk)
    );
    Ok(LzxCompressResult {
        dry_run: false,
        before_logical_bytes: before_logical,
        before_disk_bytes: before_disk,
        after_logical_bytes: before_logical,
        after_disk_bytes: after_disk,
        saved_bytes: 0,
        lzx_compressed_files: wof_files.len(),
        lzx_upgraded_from_lznt1_files: 0,
        lznt1_active_files: lznt1_files.len(),
        skipped_already_lzx_files: 0,
        skipped_volatile_files: 0,
        skipped_small_files: 0,
        failed_batches: fail1 + fail2,
        duration_seconds: t0.elapsed().as_secs_f64(),
        errors: errs,
        message: msg,
    })
}
