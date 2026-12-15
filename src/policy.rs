//! 部署级存储策略：严格模式下只允许在 `storage.pool_root` 之下挂载。
//!
//! `strict_pool_root = true` 时，安装脚本会把 Helper 的 systemd 沙箱收紧到
//! `ProtectSystem=strict` + `ReadWritePaths=<pool_root>`；Helper 自己也必须
//! 拒绝池根之外的挂载点，不能只依赖 systemd。
//!
//! 配置在进程启动时一次性读取；修改 `config.toml` 后需要重启 Helper。

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use ovonas_common::error::{Problem, codes};

#[derive(Debug, Clone)]
struct Policy {
    strict: bool,
    root: PathBuf,
}

static POLICY: OnceLock<Policy> = OnceLock::new();

/// 启动时初始化；重复调用只保留第一次的值（Helper 进程内配置不可变）。
pub fn init(strict: bool, root: PathBuf) {
    let _ = POLICY.set(Policy { strict, root });
}

fn current() -> &'static Policy {
    POLICY.get_or_init(|| Policy {
        strict: false,
        root: PathBuf::from("/srv/ovonas-data"),
    })
}

/// 校验挂载点是否允许。非严格模式直接放行。
pub fn ensure_mount(mount_path: &str) -> Result<(), Problem> {
    ensure_mount_with(current().strict, &current().root, Path::new(mount_path))
}

fn ensure_mount_with(strict: bool, root: &Path, mount_path: &Path) -> Result<(), Problem> {
    if !strict {
        return Ok(());
    }
    if mount_path == Path::new("/") {
        return Err(Problem::new(
            codes::STORAGE_MOUNT_OUTSIDE_ROOT,
            "严格模式下不允许把根目录作为存储池挂载点",
        ));
    }
    if mount_path
        .components()
        .any(|part| matches!(part, std::path::Component::ParentDir))
    {
        return Err(Problem::new(
            codes::FILE_PATH_INVALID,
            "挂载路径不允许包含 ..",
        ));
    }
    // `Path::starts_with` 按组件比较，`/srv/ovonas-datax` 不会误判为在池根下。
    if mount_path.starts_with(root) {
        return Ok(());
    }
    Err(Problem::new(
        codes::STORAGE_MOUNT_OUTSIDE_ROOT,
        "严格模式下挂载点必须位于 storage.pool_root 之下",
    )
    .with_detail(format!(
        "挂载点 {}，池根 {}",
        mount_path.display(),
        root.display()
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn non_strict_allows_any_path() {
        assert!(
            ensure_mount_with(false, Path::new("/srv/ovonas-data"), Path::new("/tmp/x")).is_ok()
        );
    }

    #[test]
    fn strict_allows_root_and_children() {
        let root = Path::new("/srv/ovonas-data");
        assert!(ensure_mount_with(true, root, root).is_ok());
        assert!(ensure_mount_with(true, root, Path::new("/srv/ovonas-data/media")).is_ok());
    }

    #[test]
    fn strict_rejects_outside_and_similar_prefix() {
        let root = Path::new("/srv/ovonas-data");
        for path in ["/srv", "/srv/ovonas-data2", "/tmp/x", "/"] {
            let error = ensure_mount_with(true, root, Path::new(path)).expect_err(path);
            assert_eq!(error.code, codes::STORAGE_MOUNT_OUTSIDE_ROOT);
        }
    }
}
