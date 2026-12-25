//! Helper 侧受保护路径解析：从 `/` 起逐级 `openat(O_NOFOLLOW|O_DIRECTORY)`。
//!
//! 用于 root 准备挂载点、设置池根属主与打开池根目录，避免路径中任一组件是
//! 符号链接时把特权操作引到 `/etc` 等意外位置。

use std::fs::File;
use std::io;
use std::os::fd::AsFd;

use nix::fcntl::{OFlag, open, openat};
use nix::sys::stat::{Mode, mkdirat};
use ovonas_common::error::{Problem, codes};
use rustix::fs::{AtFlags as RxAtFlags, StatxFlags, statx};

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

fn open_dir_nofollow_inner(path: &str, missing_ok: bool) -> Result<Option<File>, Problem> {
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
            Err(nix::Error::ENOENT) if missing_ok => return Ok(None),
            Err(error) => return Err(invalid_path(format!("{path}: {component}: {error}"))),
        };
        current = File::from(fd);
    }
    Ok(Some(current))
}

/// 打开一个绝对路径目录；任一组件为符号链接、非目录或不存在都拒绝。
pub fn open_dir_nofollow(path: &str) -> Result<File, Problem> {
    open_dir_nofollow_inner(path, false)?.ok_or_else(|| invalid_path(format!("{path}: 不存在")))
}

/// 与 [`open_dir_nofollow`] 相同，但目录不存在时返回 `Ok(None)`。
pub fn open_dir_nofollow_optional(path: &str) -> Result<Option<File>, Problem> {
    open_dir_nofollow_inner(path, true)
}

fn mount_id_from_stat(stat: rustix::fs::Statx) -> Option<u64> {
    StatxFlags::from_bits_truncate(stat.stx_mask)
        .contains(StatxFlags::MNT_ID)
        .then_some(stat.stx_mnt_id)
}

/// 读取目录 fd 所在挂载点 ID；内核不支持 statx 挂载 ID 时返回 `Ok(None)`。
pub fn mount_id_fd(fd: &File) -> io::Result<Option<u64>> {
    match statx(fd, "", RxAtFlags::EMPTY_PATH, StatxFlags::MNT_ID) {
        Ok(stat) => Ok(mount_id_from_stat(stat)),
        Err(rustix::io::Errno::NOSYS) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

/// 读取 `parent/name`（不跟随符号链接）所在挂载点 ID；内核不支持时返回 `Ok(None)`。
pub fn mount_id_at(parent: &File, name: &str) -> io::Result<Option<u64>> {
    match statx(
        parent,
        name,
        RxAtFlags::SYMLINK_NOFOLLOW,
        StatxFlags::MNT_ID,
    ) {
        Ok(stat) => Ok(mount_id_from_stat(stat)),
        Err(rustix::io::Errno::NOSYS) => Ok(None),
        Err(error) => Err(error.into()),
    }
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
        let missing = open_dir_nofollow_optional(&format!("{}/missing", dir.path().display()))
            .expect("optional");
        assert!(missing.is_none());
    }

    #[test]
    fn mount_id_matches_for_fd_and_child_entry() {
        let dir = tempfile::tempdir().expect("tempdir");
        let child = dir.path().join("child");
        std::fs::create_dir(&child).expect("child");
        let parent = open_dir_nofollow(&dir.path().display().to_string()).expect("parent");
        let parent_mnt = mount_id_fd(&parent).expect("parent mount id");
        let child_mnt = mount_id_at(&parent, "child").expect("child mount id");
        // Linux 5.8+ 支持 STATX_MNT_ID；若不支持则两者都应为 None。
        match (parent_mnt, child_mnt) {
            (Some(left), Some(right)) => assert_eq!(left, right),
            (None, None) => {}
            other => panic!("挂载 ID 不一致或部分缺失: {other:?}"),
        }
    }
}
