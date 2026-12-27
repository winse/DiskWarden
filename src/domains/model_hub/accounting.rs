//! Model snapshots and dedup groups are views of repository files, not additional disk usage.
use super::*;
use crate::foundation::platform_fs::{get_file_identity, path_belongs_to_drive, storage_path_key};
use crate::foundation::types::RingSummary;

const REPO: &str = "model_repository";
const CREDITS: &str = "model_member_credits";
const LINKS: &str = "model_shared_allocations";
type SharedAllocations = Vec<(u64, Vec<String>)>;

// 仓库按物理文件计一次，快照建议按路径计量。增量刷新只需保存有多个名字的文件。
fn shared_files(repo: &GovernanceNode) -> SharedAllocations {
    repo.metadata.get(LINKS).and_then(|v| serde_json::from_str(v).ok()).unwrap_or_default()
}

fn save_shared_files(repo: &mut GovernanceNode, groups: &SharedAllocations) {
    if groups.is_empty() {
        repo.metadata.remove(LINKS);
    } else if let Ok(value) = serde_json::to_string(groups) {
        repo.metadata.insert(LINKS.into(), value);
    }
}

/// 移除 N 个名字时，若最后一个名字也消失，只有一份占用可扣。返回多算的那部分。
pub(crate) fn retained_link_bytes(repo: &mut GovernanceNode, removed: &HashSet<String>) -> u64 {
    if removed.is_empty() || !repo.metadata.contains_key(LINKS) { return 0; }
    let mut groups = shared_files(repo);
    let mut retained = 0u64;
    for (bytes, names) in &mut groups {
        let count = names.len();
        names.retain(|name| !Path::new(name).ancestors().any(|p| {
            p.to_str().is_some_and(|s| removed.contains(s))
        }));
        let extra = (count - names.len()).saturating_sub(names.is_empty() as usize);
        retained = retained.saturating_add(bytes.saturating_mul(extra as u64));
    }
    groups.retain(|(_, names)| names.len() > 1);
    save_shared_files(repo, &groups);
    retained
}

/// 记录本次合并后仍保留的名字，以便后续移走旧快照时不再扣减主件。
pub(crate) fn remember_link(repo: &mut GovernanceNode, primary: &str, copy: &str, bytes: u64) {
    let mut groups = shared_files(repo);
    if let Some((_, names)) = groups.iter_mut().find(|(_, names)| names.iter().any(|p| p == primary)) {
        names.push(copy.to_owned());
    } else {
        groups.push((bytes, vec![primary.to_owned(), copy.to_owned()]));
    }
    save_shared_files(repo, &groups);
}

pub(crate) fn is_repo(node: &GovernanceNode) -> bool {
    node.metadata.contains_key(REPO) || node.id.starts_with("r4:hf:repo:")
        || node.id.starts_with("r4:ollama:repo:")
}

#[derive(Default)]
pub(super) struct Inventory {
    files: Vec<(usize, String, u64)>,
    links: HashMap<(u32, u64), (u32, Vec<usize>)>,
    roots: Vec<String>,
}

impl Inventory {
    // Reuse the weight-discovery walk. Only aliases with multiple names need an identity map.
    pub(super) fn collect(&mut self, root: &Path, repo: usize, min: u64, weights: &mut Vec<(u64, PathBuf)>) {
        let key = storage_path_key(root);
        if self.roots.iter().any(|r| Path::new(&key).starts_with(r)) { return; }
        self.roots.push(key);
        walk_tree_visit(root, |entry| {
            if let Some(id) = get_file_identity(&entry.path).filter(|id| id.num_links > 1) {
                self.links.entry((id.volume_serial, id.file_index))
                    .or_insert_with(|| (id.num_links, Vec::new())).1.push(self.files.len());
            }
            self.files.push((repo, storage_path_key(&entry.path), entry.disk_bytes));
            if entry.size >= min && is_weight(&entry.name) {
                weights.push((entry.size, entry.path));
            }
        });
    }

    pub(super) fn finish(self, nodes: &mut [GovernanceNode]) {
        let mut claims = HashMap::new();
        let mut credits: Vec<HashMap<String, u64>> = vec![HashMap::new(); nodes.len()];
        for (i, n) in nodes.iter_mut().enumerate() {
            if n.member_paths.is_empty() && n.provider_id != "model_dedup" {
                n.metadata.insert(REPO.into(), "1".into());
                n.disk_bytes = 0;
                continue;
            }
            let primary = storage_path_key(Path::new(&n.path));
            for member in &n.member_paths {
                let key = storage_path_key(Path::new(member));
                if key == primary && n.provider_id == "model_dedup" { continue; }
                // An exact purge/old snapshot takes precedence over an alternative duplicate action.
                let priority = (n.provider_id == "model_dedup", n.effective_tier, i);
                let prev = claims.entry(key).or_insert(priority);
                *prev = (*prev).min(priority);
            }
        }
        let owner = |key: &str| {
            let mut chosen = None;
            for ancestor in Path::new(key).ancestors() {
                if let Some(&claim) = claims.get(ancestor.to_str()?) {
                    let node = &nodes[claim.2];
                    if node.has_hard_blocker() || node.effective_tier == RestoreCostTier::L3 {
                        return None;
                    }
                    if chosen.as_ref().is_none_or(|(priority, _)| claim < *priority) {
                        chosen = Some((claim, ancestor.to_string_lossy().into_owned()));
                    }
                }
            }
            chosen.map(|(p, k)| (p.2, k))
        };
        let mut excluded = HashSet::new();
        let mut no_credit = HashSet::new();
        let mut shared = HashMap::<usize, SharedAllocations>::new();
        for (_, (links, indices)) in self.links {
            excluded.extend(indices.iter().copied().skip(1));
            if indices.len() > 1 {
                let (repo, _, bytes) = &self.files[indices[0]];
                let names = indices.iter().map(|&i| self.files[i].1.clone()).collect();
                shared.entry(*repo).or_default().push((*bytes, names));
            }
            // Removing a subset of names cannot release a linked allocation.
            if indices.len() != links as usize || indices.iter().any(|&i| owner(&self.files[i].1).is_none()) {
                no_credit.insert(indices[0]);
            }
        }
        let mut occupied = vec![0u64; nodes.len()];
        for (i, (repo, path, bytes)) in self.files.into_iter().enumerate() {
            if excluded.contains(&i) { continue; }
            occupied[repo] += bytes;
            if !no_credit.contains(&i) {
                if let Some((node, key)) = owner(&path) {
                    *credits[node].entry(key).or_default() += bytes;
                }
            }
        }
        for (i, n) in nodes.iter_mut().enumerate() {
            if is_repo(n) {
                n.disk_bytes = occupied[i];
                if let Some(groups) = shared.get(&i) {
                    save_shared_files(n, groups);
                }
            } else {
                n.reclaimable_bytes = credits[i].values().sum();
                if n.provider_id == "model_dedup" {
                    n.metadata.insert(CREDITS.into(), serde_json::to_string(&credits[i]).unwrap_or_default());
                }
            }
        }
    }
}

fn is_weight(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    (name.starts_with("sha256-") || [".gguf", ".safetensors", ".bin", ".onnx", ".pt", ".pth"]
        .iter().any(|suffix| name.ends_with(suffix)))
        && !name.ends_with(".incomplete") && !name.contains("-partial")
}

pub(crate) fn summarize(nodes: &[&GovernanceNode], drive: Option<&str>, sum: &mut RingSummary) {
    let matches = |path: &str| drive.is_none_or(|d| path_belongs_to_drive(path, d));
    let roots: Vec<_> = nodes.iter().filter(|n| is_repo(n))
        .map(|n| storage_path_key(Path::new(&n.path))).collect();
    let covered = |path: &str| {
        let key = storage_path_key(Path::new(path));
        roots.iter().any(|r| Path::new(&key).starts_with(r))
    };
    let mut seen = HashSet::new();
    for &n in nodes {
        if !matches(&n.path) && !n.member_paths.iter().any(|m| matches(m)) { continue; }
        sum.node_count += 1;
        sum.locked_count += n.has_hard_blocker() as usize;
        let group = n.provider_id == "model_dedup"
            || n.member_paths.iter().any(|m| {
                crate::foundation::platform_fs::extract_drive_key(m)
                    != crate::foundation::platform_fs::extract_drive_key(&n.path)
            });
        let mut rec = 0;
        if group {
            let primary = storage_path_key(Path::new(&n.path));
            let credits = n.metadata.get(CREDITS)
                .and_then(|s| serde_json::from_str::<HashMap<String, u64>>(s).ok());
            let count = n.member_paths.iter().filter(|m| storage_path_key(Path::new(m)) != primary).count();
            let size = n.disk_bytes / (count as u64 + 1);
            for path in std::iter::once(&n.path).chain(n.member_paths.iter()) {
                if !matches(path) { continue; }
                let key = storage_path_key(Path::new(path));
                if !covered(path) && seen.insert(key.clone()) {
                    sum.total_disk_bytes += size;
                }
                if key != primary {
                    rec += match &credits {
                        Some(map) => map.get(&key).copied().unwrap_or(0),
                        None => n.reclaimable_bytes / (count.max(1) as u64),
                    };
                }
            }
        } else {
            if is_repo(n) || !covered(&n.path) {
                sum.total_disk_bytes += n.disk_bytes;
            }
            rec = n.reclaimable_bytes;
        }
        if !n.has_hard_blocker() {
            match n.effective_tier {
                RestoreCostTier::L0 => sum.l0_bytes += rec,
                RestoreCostTier::L2 => sum.l2_bytes += rec,
                RestoreCostTier::L3 => {}
            }
        }
    }
    sum.l0_bytes = sum.l0_bytes.min(sum.total_disk_bytes);
    sum.l2_bytes = sum.l2_bytes.min(sum.total_disk_bytes - sum.l0_bytes);
    sum.total_reclaimable_bytes = sum.l0_bytes + sum.l2_bytes;
    sum.l3_bytes = sum.total_disk_bytes - sum.total_reclaimable_bytes;
}
