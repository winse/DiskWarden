//! 五环页。筛选、选择和汇总保留原有公开入口，绘制组件仅在本模块内协作。
mod details;
mod filters;
mod overview;
mod selection;
mod summary;
mod table;

pub use crate::foundation::platform_fs::extract_drive_key;
pub use filters::*;
pub use selection::*;
pub use summary::*;
