use crate::adapters::{appdata_roaming, SubdirSpec, ToolAdapter};
use std::path::PathBuf;

pub struct WindsurfAdapter;

impl ToolAdapter for WindsurfAdapter {
    fn tool_id(&self) -> &'static str {
        "windsurf"
    }
    fn display_name(&self) -> &'static str {
        "Windsurf"
    }
    fn process_names(&self) -> &'static [&'static str] {
        &["Windsurf.exe", "windsurf"]
    }
    fn enabled_by_default(&self) -> bool {
        false
    }
    fn default_root_path(&self) -> PathBuf {
        appdata_roaming().join("Windsurf").join("User")
    }
    fn core_subdirs(&self) -> Vec<SubdirSpec> {
        vec![
            SubdirSpec::new(
                "globalStorage",
                "globalStorage",
                "全局状态库 (state.vscdb)",
                &["sqlite_vacuum", "ntfs_compress"],
                "review",
                false,
            ),
            SubdirSpec::new(
                "workspaceStorage",
                "workspaceStorage",
                "工作区状态缓存",
                &["ntfs_compress"],
                "review",
                false,
            ),
        ]
    }
}

pub struct ClineAdapter;

impl ToolAdapter for ClineAdapter {
    fn tool_id(&self) -> &'static str {
        "cline"
    }
    fn display_name(&self) -> &'static str {
        "Cline (VS Code)"
    }
    fn process_names(&self) -> &'static [&'static str] {
        &["Code.exe", "code"]
    }
    fn enabled_by_default(&self) -> bool {
        false
    }
    fn default_root_path(&self) -> PathBuf {
        appdata_roaming()
            .join("Code")
            .join("User")
            .join("globalStorage")
            .join("saoudrizwan.claude-dev")
    }
    fn core_subdirs(&self) -> Vec<SubdirSpec> {
        vec![SubdirSpec::new(
            "tasks",
            "tasks",
            "Cline 任务与会话历史目录",
            &["ntfs_compress"],
            "review",
            false,
        )]
    }
}
