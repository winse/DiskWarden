use crate::foundation::platform_fs::{get_file_identity, FileIdentity};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;

/// 每段采样大小：4 MiB（头 / 中 / 尾三段采样总计至多 12 MiB，秒级筛选数十 GB 大模型）
const SAMPLE_CHUNK_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FastFingerprint {
    pub file_size: u64,
    pub quick_hash: String,
}

/// 对大文件计算“文件大小 + 头/中/尾各 4 MiB”的 BLAKE3 极速三段指纹
pub fn compute_fast_fingerprint(path: &Path) -> io::Result<FastFingerprint> {
    let mut file = File::open(path)?;
    let size = file.metadata()?.len();
    let mut hasher = blake3::Hasher::new();
    hasher.update(&size.to_le_bytes());

    if size <= (SAMPLE_CHUNK_BYTES as u64) * 3 {
        let mut buf = vec![0u8; 256 * 1024];
        loop {
            let n = file.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
    } else {
        let mut buf = vec![0u8; SAMPLE_CHUNK_BYTES];
        // Head
        read_exact_up_to(&mut file, &mut buf, &mut hasher)?;
        // Middle
        let mid_off = (size / 2).saturating_sub((SAMPLE_CHUNK_BYTES / 2) as u64);
        file.seek(SeekFrom::Start(mid_off))?;
        read_exact_up_to(&mut file, &mut buf, &mut hasher)?;
        // Tail
        let tail_off = size.saturating_sub(SAMPLE_CHUNK_BYTES as u64);
        file.seek(SeekFrom::Start(tail_off))?;
        read_exact_up_to(&mut file, &mut buf, &mut hasher)?;
    }

    Ok(FastFingerprint {
        file_size: size,
        quick_hash: hasher.finalize().to_hex().to_string(),
    })
}

/// 对整个文件流式计算全量 BLAKE3 哈希（在硬链接去重前做 100% 字节级复核）
pub fn compute_full_blake3(path: &Path) -> io::Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; 1024 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().to_hex().to_string())
}

/// 检查两个路径是否已指向底层同一个物理文件（即已经硬链接）
pub fn are_already_hardlinked(a: &Path, b: &Path) -> bool {
    match (get_file_identity(a), get_file_identity(b)) {
        (Some(ia), Some(ib)) => same_identity(ia, ib),
        _ => false,
    }
}

fn same_identity(a: FileIdentity, b: FileIdentity) -> bool {
    a.volume_serial == b.volume_serial && a.file_index == b.file_index
}

fn read_exact_up_to(
    file: &mut File,
    buf: &mut [u8],
    hasher: &mut blake3::Hasher,
) -> io::Result<()> {
    let mut total = 0usize;
    while total < buf.len() {
        let n = file.read(&mut buf[total..])?;
        if n == 0 {
            break;
        }
        total += n;
    }
    hasher.update(&buf[..total]);
    Ok(())
}
