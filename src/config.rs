//! 设置写回（Helper 侧）：以 root 校验白名单并原子更新 `config.toml`。
//!
//! Core 的 systemd 沙箱对 `/etc` 只读，因此生产环境由 Helper 执行真正的写盘。
//! 校验逻辑与 Core 共用 `ovonas_common::settings`，Helper 不信任 Core 传入的
//! 任何“已校验”假设：每次都重新解析文件、校验补丁、验证新配置。

use std::io::Write as _;
use std::os::fd::AsFd as _;
use std::path::Path;

use ovonas_common::config::Config;
use ovonas_common::error::{Problem, codes};
use ovonas_common::rpc::ConfigPatchResult;
use serde_json::Value;

/// 对 `config_path` 应用补丁；返回更新后的完整配置（需重启生效）。
pub fn apply(config_path: &Path, patch: &Value) -> Result<ConfigPatchResult, Problem> {
    ensure_regular_file(config_path)?;
    let text = read_file(config_path)?;
    let current = Config::from_toml(&text).map_err(|error| {
        Problem::new(codes::INTERNAL, "现有配置无法解析").with_detail(error.to_string())
    })?;
    let Some(applied) = ovonas_common::settings::apply_patch(&current, &text, patch)? else {
        return Ok(ConfigPatchResult {
            updated: false,
            restart_required: false,
            config: current,
        });
    };
    write_atomic(config_path, &applied.text)?;
    Ok(ConfigPatchResult {
        updated: true,
        restart_required: true,
        config: applied.config,
    })
}

fn ensure_regular_file(path: &Path) -> Result<(), Problem> {
    let meta = std::fs::symlink_metadata(path).map_err(|error| {
        Problem::new(codes::INTERNAL, "无法读取配置文件属性").with_detail(error.to_string())
    })?;
    if !meta.file_type().is_file() {
        return Err(Problem::new(
            codes::INTERNAL,
            "配置文件必须是普通文件（拒绝符号链接/目录）",
        )
        .with_detail(path.display().to_string()));
    }
    Ok(())
}

fn read_file(path: &Path) -> Result<String, Problem> {
    use std::io::Read as _;
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags(0o400000); // O_NOFOLLOW
    }
    let mut file = options.open(path).map_err(|error| {
        Problem::new(codes::INTERNAL, "打开配置文件失败").with_detail(error.to_string())
    })?;
    let mut text = String::new();
    file.read_to_string(&mut text).map_err(|error| {
        Problem::new(codes::INTERNAL, "读取配置文件失败").with_detail(error.to_string())
    })?;
    Ok(text)
}

fn write_atomic(path: &Path, contents: &str) -> Result<(), Problem> {
    let file_name = path
        .file_name()
        .and_then(std::ffi::OsStr::to_str)
        .unwrap_or("config.toml");
    let backup = path.with_file_name(format!("{file_name}.bak"));
    let temporary = path.with_file_name(format!(
        ".{file_name}.tmp.{}",
        uuid::Uuid::new_v4().simple()
    ));
    let metadata = std::fs::metadata(path).map_err(|error| {
        Problem::new(codes::INTERNAL, "无法读取配置文件属性").with_detail(error.to_string())
    })?;
    let permissions = metadata.permissions();
    #[cfg(unix)]
    let (owner_uid, owner_gid, mode) = {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        (metadata.uid(), metadata.gid(), permissions.mode() & 0o7777)
    };

    std::fs::copy(path, &backup).map_err(|error| {
        Problem::new(codes::INTERNAL, "配置备份失败").with_detail(error.to_string())
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&backup, std::fs::Permissions::from_mode(0o600)).map_err(
            |error| {
                Problem::new(codes::INTERNAL, "设置配置备份权限失败").with_detail(error.to_string())
            },
        )?;
    }

    let result = (|| -> std::io::Result<()> {
        let mut options = std::fs::OpenOptions::new();
        options.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600).custom_flags(0o400000); // O_NOFOLLOW
        }
        let mut file = options.open(&temporary)?;
        file.write_all(contents.as_bytes())?;
        file.sync_all()?;
        #[cfg(unix)]
        {
            // 保留原配置属主/属组（生产为 root:nas 0640），否则 Core 重启后无法读取。
            nix::unistd::fchown(
                file.as_fd(),
                Some(nix::unistd::Uid::from_raw(owner_uid)),
                Some(nix::unistd::Gid::from_raw(owner_gid)),
            )
            .map_err(|error| std::io::Error::from_raw_os_error(error as i32))?;
            nix::sys::stat::fchmod(file.as_fd(), nix::sys::stat::Mode::from_bits_truncate(mode))
                .map_err(|error| std::io::Error::from_raw_os_error(error as i32))?;
        }
        #[cfg(not(unix))]
        std::fs::set_permissions(&temporary, permissions)?;
        std::fs::rename(&temporary, path)?;
        Ok(())
    })();

    if let Err(error) = result {
        let _ = std::fs::remove_file(&temporary);
        if let Err(rollback) = std::fs::copy(&backup, path) {
            return Err(
                Problem::new(codes::INTERNAL, "配置写入失败且回滚失败").with_detail(format!(
                    "{error}; rollback: {rollback}; backup: {}",
                    backup.display()
                )),
            );
        }
        return Err(
            Problem::new(codes::INTERNAL, "配置写入失败，已回滚").with_detail(error.to_string())
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patch_writes_and_backs_up() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("config.toml");
        std::fs::write(&path, "[server]\nhostname = \"old.local\"\n").expect("write");
        let result = apply(&path, &serde_json::json!({ "hostname": "new.local" })).expect("apply");
        assert!(result.updated);
        assert_eq!(result.config.server.hostname, "new.local");
        assert!(dir.path().join("config.toml.bak").exists());
        let text = std::fs::read_to_string(&path).expect("read");
        assert!(text.contains("new.local"));
    }

    #[test]
    fn rejects_unknown_key_without_touching_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("config.toml");
        std::fs::write(&path, "[server]\nhostname = \"old.local\"\n").expect("write");
        let error = apply(
            &path,
            &serde_json::json!({ "database": { "path": "/tmp/evil.db" } }),
        )
        .expect_err("reject");
        assert_eq!(error.code, codes::SETTINGS_UNSUPPORTED_KEY);
        assert!(!dir.path().join("config.toml.bak").exists());
    }
}
