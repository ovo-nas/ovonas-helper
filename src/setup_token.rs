//! 首次安装一次性令牌：仅 root 可读的 `/var/lib/ovonas/setup-token`。
//!
//! 防止未初始化实例被网络上的匿名请求抢注首个超级管理员。令牌由 Helper 首次启动时
//! 生成（32 字节随机，64 hex，root 0600），Core 通过 RPC 让 Helper 做常量时间比较。

use std::io::{Read as _, Write as _};
use std::path::Path;

use ovonas_common::error::{Problem, codes};

pub const DEFAULT_PATH: &str = "/var/lib/ovonas/setup-token";

/// 确保令牌文件存在（root 0600）；已存在则校验为普通文件且权限不过宽。
pub fn ensure(path: &Path) -> Result<(), Problem> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if !meta.file_type().is_file() {
                return Err(Problem::new(codes::INTERNAL, "setup token 必须是普通文件"));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt as _;
                if meta.mode() & 0o077 != 0 {
                    return Err(Problem::new(codes::INTERNAL, "setup token 权限必须为 0600"));
                }
            }
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).map_err(|error| {
                    Problem::new(codes::INTERNAL, "创建 setup token 目录失败")
                        .with_detail(error.to_string())
                })?;
            }
            let token = format!(
                "{}{}",
                uuid::Uuid::new_v4().simple(),
                uuid::Uuid::new_v4().simple()
            );
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt as _;
                options.mode(0o600);
            }
            match options.open(path) {
                Ok(mut file) => {
                    file.write_all(token.as_bytes()).map_err(|error| {
                        Problem::new(codes::INTERNAL, "写入 setup token 失败")
                            .with_detail(error.to_string())
                    })?;
                    file.sync_all().map_err(|error| {
                        Problem::new(codes::INTERNAL, "同步 setup token 失败")
                            .with_detail(error.to_string())
                    })?;
                    Ok(())
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
                Err(error) => Err(Problem::new(codes::INTERNAL, "创建 setup token 失败")
                    .with_detail(error.to_string())),
            }
        }
        Err(error) => {
            Err(Problem::new(codes::INTERNAL, "检查 setup token 失败")
                .with_detail(error.to_string()))
        }
    }
}

/// 读取并常量时间比较令牌；拒绝符号链接、非普通文件、过大或权限过宽文件。
pub fn verify(path: &Path, supplied: &str) -> Result<bool, Problem> {
    ensure(path)?;
    let meta = std::fs::symlink_metadata(path).map_err(|error| {
        Problem::new(codes::INTERNAL, "读取 setup token 元数据失败").with_detail(error.to_string())
    })?;
    if !meta.file_type().is_file() {
        return Err(Problem::new(codes::INTERNAL, "setup token 必须是普通文件"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if meta.mode() & 0o077 != 0 {
            return Err(Problem::new(codes::INTERNAL, "setup token 权限必须为 0600"));
        }
        if meta.uid() != 0 && nix::unistd::geteuid().is_root() {
            // 生产 Helper 为 root；文件必须由 root 持有。
            return Err(Problem::new(
                codes::INTERNAL,
                "setup token 必须由 root 持有",
            ));
        }
    }
    const O_NOFOLLOW: i32 = 0o400000;
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags(O_NOFOLLOW);
    }
    let file = options.open(path).map_err(|error| {
        Problem::new(codes::INTERNAL, "打开 setup token 失败").with_detail(error.to_string())
    })?;
    let mut token = String::new();
    file.take(257).read_to_string(&mut token).map_err(|error| {
        Problem::new(codes::INTERNAL, "读取 setup token 失败").with_detail(error.to_string())
    })?;
    let expected = token.trim();
    if expected.len() != 64 || supplied.trim().len() != 64 {
        return Ok(false);
    }
    let supplied = supplied.trim().as_bytes();
    let expected = expected.as_bytes();
    let mut diff = 0u8;
    for (left, right) in supplied.iter().zip(expected.iter()) {
        diff |= left ^ right;
    }
    Ok(diff == 0)
}
