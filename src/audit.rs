//! Helper 侧审计写入。
//!
//! 审计日志是**只追加**的 JSON Lines；写入失败不影响业务结果，但必须告警。
//! 与 Core 使用同一个 `AuditId` 关联（见 `ovonas_common::audit`）。

use std::io::Write;
use std::path::{Path, PathBuf};

use ovonas_common::audit::AuditEvent;

/// 追加式审计日志。
#[derive(Debug, Clone)]
pub struct AuditLog {
    path: PathBuf,
}

impl AuditLog {
    #[must_use]
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// 写入一条事件。失败时降级到 `tracing`，保证事件至少出现在进程日志里。
    pub fn record(&self, event: &AuditEvent) {
        let line = match serde_json::to_string(event) {
            Ok(line) => line,
            Err(error) => {
                tracing::error!(error = %error, "审计事件序列化失败");
                return;
            }
        };

        match OpenAppend::open(&self.path) {
            Ok(mut file) => {
                if let Err(error) = writeln!(file, "{line}") {
                    tracing::error!(path = %self.path.display(), error = %error, "审计日志写入失败");
                }
            }
            Err(error) => {
                tracing::error!(path = %self.path.display(), error = %error, "审计日志不可写");
                tracing::info!(audit = %line, "审计事件（降级输出）");
            }
        }
    }
}

/// 小包装：创建父目录并以追加方式打开。
struct OpenAppend;

impl OpenAppend {
    fn open(path: &Path) -> std::io::Result<std::fs::File> {
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
    }
}
