use diskwarden::config::DiskWardenConfig;
use std::path::Path;

/// All databases, quarantine files and the test trash journal stay in the test's own tree.
pub fn test_config(base: &Path) -> DiskWardenConfig {
    let mut cfg = DiskWardenConfig::with_data_dir(base.join("av_data"));
    cfg.quarantine_dir = Some(base.join("av_quarantine"));
    cfg
}
