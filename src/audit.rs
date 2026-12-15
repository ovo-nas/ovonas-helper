//! Helper 侧审计写入。
//!
//! 审计日志是**只追加**的 JSON Lines；写入失败不影响业务结果，但必须告警。
//! 与 Core 使用同一个 `AuditId` 关联（见 `ovonas_common::audit`）。
//!
//! 实现要点：
//! - 文件句柄只打开一次并复用（每条事件重新 open/close 在磁盘抖动时会放大延迟）；
//! - 每条事件 `flush`，避免进程被 SIGKILL 时丢失最后几条记录；
//! - 写入失败时丢弃句柄，下一条事件重新尝试打开，同时降级到 `tracing`。

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use ovonas_common::audit::AuditEvent;

/// 追加式审计日志，可在线程间共享。
#[derive(Debug, Clone)]
pub struct AuditLog {
    path: PathBuf,
    file: Arc<Mutex<Option<std::fs::File>>>,
}

impl AuditLog {
    #[must_use]
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            file: Arc::new(Mutex::new(None)),
        }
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

        // 锁中毒只说明其他线程 panic 过，日志文件本身仍然可用。
        let mut guard = match self.file.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };

        if guard.is_none() {
            match open_append(&self.path) {
                Ok(file) => *guard = Some(file),
                Err(error) => {
                    tracing::error!(path = %self.path.display(), error = %error, "审计日志不可写");
                    tracing::info!(audit = %line, "审计事件（降级输出）");
                    return;
                }
            }
        }

        let Some(file) = guard.as_mut() else {
            return;
        };

        let mut record = line;
        record.push('\n');
        if let Err(error) = file
            .write_all(record.as_bytes())
            .and_then(|()| file.flush())
        {
            tracing::error!(path = %self.path.display(), error = %error, "审计日志写入失败");
            tracing::info!(audit = %record, "审计事件（降级输出）");
            // 句柄可能已损坏（磁盘满、只读重挂），下次重新打开。
            *guard = None;
        }
    }
}

fn open_append(path: &Path) -> std::io::Result<std::fs::File> {
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let mut options = std::fs::OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        // O_NOFOLLOW：拒绝被替换成指向其它文件的符号链接。
        options.mode(0o660).custom_flags(0o400000);
    }
    let file = options.open(path)?;
    #[cfg(unix)]
    {
        use std::os::fd::AsFd as _;
        use std::os::unix::fs::PermissionsExt as _;
        let mut perms = file.metadata()?.permissions();
        let mut mode = 0o660;
        // 文件若由 root 创建，需让 nas 组可追加；目录已是 root:nas 0750。
        if let Ok(Some(group)) = nix::unistd::Group::from_name("nas") {
            let _ = nix::unistd::fchown(file.as_fd(), None, Some(group.gid));
        } else {
            mode = 0o666;
        }
        perms.set_mode(mode);
        let _ = file.set_permissions(perms);
    }
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ovonas_common::audit::{Actor, AuditOutcome, AuditSource};

    #[test]
    fn appends_one_json_line_per_event() {
        let dir = tempfile::tempdir().expect("tempdir");
        let log = AuditLog::new(dir.path().join("nested/audit.log"));

        for action in ["auth.login", "storage.pool.create"] {
            log.record(
                &AuditEvent::new(AuditSource::Helper, Actor::system(), action)
                    .with_outcome(AuditOutcome::Success),
            );
        }

        let text = std::fs::read_to_string(dir.path().join("nested/audit.log")).expect("读取审计");
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].contains("auth.login"));
        assert!(lines[1].contains("storage.pool.create"));
        // 每行都是完整 JSON。
        for line in lines {
            serde_json::from_str::<serde_json::Value>(line).expect("每行必须是 JSON");
        }
    }
}
