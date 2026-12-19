//! Helper 侧受保护路径解析：从 `/` 起逐级 `openat(O_NOFOLLOW|O_DIRECTORY)`。
//!
//! 用于 root 准备挂载点、设置池根属主与打开池根目录，避免路径中任一组件是
//! 符号链接时把特权操作引到 `/etc` 等意外位置。

use std::fs::File;
use std::os::fd::AsFd;

use nix::fcntl::{OFlag, open, openat};
use nix::sys::stat::{Mode, mkdirat};
use ovonas_common::error::{Problem, codes};

fn invalid_path(detail: impl Into<String>) -> Problem {
    Problem::new(codes::FILE_PATH_INVALID, "路径不合法或包含符号链接").with_detail(detail)
}

fn components(path: &str) -> Result<Vec<&str>, Problem> {
    if !path.starts_with('/') || path.contains('\0') || path != path.trim() {
        return Err(invalid_path(path));
    }
    let mut out = Vec::new();
    for component in path.split('/') {
        if component.is_empty() {
            continue;
        }
        if component == "." || component == ".." {
            return Err(invalid_path(path));
        }
        out.push(component);
    }
    Ok(out)
}

fn open_root_dir() -> Result<File, Problem> {
    let fd = open(
        "/",
        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC,
        Mode::empty(),
    )
    .map_err(|error| invalid_path(format!("/: {error}")))?;
    Ok(File::from(fd))
}

/// 打开一个绝对路径目录；任一组件为符号链接、非目录或不存在都拒绝。
pub fn open_dir_nofollow(path: &str) -> Result<File, Problem> {
    let components = components(path)?;
    let mut current = open_root_dir()?;
    for component in components {
        let fd = openat(
            current.as_fd(),
            component,
            OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
            Mode::empty(),
        )
        .map_err(|error| invalid_path(format!("{path}: {component}: {error}")))?;
        current = File::from(fd);
    }
    Ok(current)
}

/// 逐级安全创建/打开目录（仅 root 使用），全程 `mkdirat` + `openat(O_NOFOLLOW)`。
pub fn ensure_dir_nofollow(path: &str) -> Result<File, Problem> {
    let components = components(path)?;
    let mut current = open_root_dir()?;
    for component in components {
        let fd = match openat(
            current.as_fd(),
            component,
            OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(nix::Error::ENOENT) => {
                match mkdirat(current.as_fd(), component, Mode::from_bits_truncate(0o755)) {
                    Ok(()) | Err(nix::Error::EEXIST) => {}
                    Err(error) => {
                        return Err(invalid_path(format!("mkdir {path}: {component}: {error}")));
                    }
                }
                openat(
                    current.as_fd(),
                    component,
                    OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
                    Mode::empty(),
                )
                .map_err(|error| invalid_path(format!("{path}: {component}: {error}")))?
            }
            Err(error) => return Err(invalid_path(format!("{path}: {component}: {error}"))),
        };
        current = File::from(fd);
    }
    Ok(current)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_symlink_component() {
        let dir = tempfile::tempdir().expect("tempdir");
        let real = dir.path().join("real");
        std::fs::create_dir(&real).expect("real");
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&real, &link).expect("symlink");
        let path = format!("{}/link", dir.path().display());
        let error = open_dir_nofollow(&path).expect_err("必须拒绝符号链接组件");
        assert_eq!(error.code, codes::FILE_PATH_INVALID);
    }

    #[test]
    fn opens_regular_absolute_directory() {
        let dir = tempfile::tempdir().expect("tempdir");
        let nested = dir.path().join("a").join("b");
        std::fs::create_dir_all(&nested).expect("dirs");
        let file = open_dir_nofollow(&nested.display().to_string()).expect("open");
        assert!(file.as_fd().try_clone_to_owned().is_ok());
        assert!(open_dir_nofollow("/tmp/../etc").is_err());
    }
}
