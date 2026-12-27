//! Validate a cleanup against the lease that applies to the path, including cache children.
//! Plan against the same lease snapshot used to build the selected node.
use super::fast_purge::keep_plan::{has_declaration, strict_globs};
use crate::foundation::guard::ref_and_lease::{KEEP_MARKER_FILE, LEASE_FILE};
use crate::foundation::types::{GovernanceNode, SandboxLease};
use chrono::{DateTime, Utc};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

const SNAPSHOT: &str = "lease_snapshot_v32";
const COMPLETED: &str = "mcp_completed_lease";
struct Context {
    root: PathBuf,
    fingerprint: String,
    active: bool,
    keep: Vec<String>,
}

fn lookup(node: &GovernanceNode) -> Result<Option<Context>, String> {
    let paths = std::iter::once(&node.path).chain(node.member_paths.iter());
    lookup_paths(paths.map(Path::new))
}

pub(crate) fn validate_mcp_directory(root: &Path, finish: bool) -> Result<(), String> {
    if let Some(ctx) = lookup_paths(std::iter::once(root))? {
        if ctx.active && (!finish || root != ctx.root) {
            return Err("上层或当前目录的租约仍有效，未回收".into());
        }
    }
    Ok(())
}

fn lookup_paths<'a>(paths: impl Iterator<Item = &'a Path>) -> Result<Option<Context>, String> {
    let mut visited = HashSet::new();
    let mut found: Option<Context> = None;
    for path in paths {
        if !path.is_absolute() {
            continue;
        }
        let base = if path.is_dir() {
            path
        } else {
            path.parent().unwrap_or(path)
        };
        for dir in base.ancestors() {
            if !visited.insert(dir) {
                break;
            }
            if has_declaration(&dir.join(KEEP_MARKER_FILE))? {
                return Err(format!("{} 有永久保护标记", dir.display()));
            }
            let file = dir.join(LEASE_FILE);
            if !has_declaration(&file)? {
                continue;
            }
            if crate::foundation::platform_fs::is_reparse_point(&file) {
                return Err(format!("租约为联接点，无法确认保护范围：{}", file.display()));
            }
            if found.is_some() {
                return Err("涉及多个租约，请分别预览和处理".into());
            }
            let raw = fs::read_to_string(&file)
                .map_err(|e| format!("租约读取失败 {}：{e}", file.display()))?;
            let lease: SandboxLease =
                toml::from_str(&raw).map_err(|e| format!("租约损坏 {}：{e}", file.display()))?;
            if lease.schema_version != 1 {
                return Err("当前版本无法读取该租约，请核对版本".into());
            }
            strict_globs(&lease.keep_globs)?;
            let until =
                DateTime::parse_from_rfc3339(&lease.expires_at).map_err(|_| "租约到期时间无效")?;
            found = Some(Context {
                root: dir.to_owned(),
                fingerprint: format!("{}:{}", file.display(), blake3::hash(raw.as_bytes())),
                active: until.with_timezone(&Utc) > Utc::now(),
                keep: lease.keep_globs,
            });
        }
    }
    Ok(found)
}

pub(crate) fn remember(node: &mut GovernanceNode) {
    node.metadata.remove(COMPLETED);
    let stamp = match lookup(node) {
        Ok(Some(ctx)) => ctx.fingerprint,
        Ok(None) => "absent".into(),
        Err(_) => "unreadable".into(),
    };
    // A later live check must not silently approve a changed preview.
    node.metadata.entry(SNAPSHOT.into()).or_insert(stamp);
}

pub(crate) fn prepare_mcp(
    node: &mut GovernanceNode,
    root: &Path,
    finish: bool,
) -> Result<(), String> {
    if let Some(ctx) = lookup(node)? {
        if ctx.active && (!finish || root != ctx.root) {
            return Err("租约仍有效，未回收".into());
        }
        node.metadata
            .insert(SNAPSHOT.into(), ctx.fingerprint.clone());
        if finish && ctx.root == root {
            node.metadata.insert(COMPLETED.into(), ctx.fingerprint);
        }
    } else {
        node.metadata.insert(SNAPSHOT.into(), "absent".into());
    }
    Ok(())
}

pub(super) fn validate(node: &GovernanceNode, mcp: bool) -> Result<(Vec<String>, bool), String> {
    strict_globs(&node.keep_file_globs)?;
    let current = lookup(node)?;
    if let Some(old) = node.metadata.get(SNAPSHOT) {
        if current
            .as_ref()
            .map(|v| v.fingerprint.as_str())
            .unwrap_or("absent")
            != old
        {
            return Err("租约已更改或移除，请重新扫描并预览".into());
        }
    }
    let Some(ctx) = current else {
        return Ok((Vec::new(), false));
    };
    let completed = mcp && node.metadata.get(COMPLETED) == Some(&ctx.fingerprint);
    if ctx.active && !completed {
        return Err("父目录或目标仍受租约保护".into());
    }
    if !ctx.keep.is_empty()
        && node.metadata.get(SNAPSHOT).is_none()
        && node.keep_file_globs != ctx.keep
    {
        return Err("发现未预览的交付物，需重新扫描".into());
    }
    Ok((ctx.keep, completed))
}
