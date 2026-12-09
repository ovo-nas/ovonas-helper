//! 依赖能力探测（只读，不接管包管理）。
//!
//! 规则（§21.4）：
//! * **不使用 `which`**：直接在 `PATH` 里找可执行文件，再用固定参数 `--version`/`-V` 取版本；
//! * 程序名是编译期白名单，调用方不能传入任意命令；
//! * 只返回"缺什么 + 该发行版怎么装"，**不执行**任何安装命令；
//! * 缺依赖只禁用对应功能，不影响 Core 启动。

use std::path::{Path, PathBuf};
use std::process::Command;

use chrono::Utc;
use ovonas_common::rpc::{DependencyClass, DependencyItem, DependencyReport, DistroInfo};

/// 一个被探测的能力。
#[derive(Debug, Clone, Copy)]
struct Spec {
    capability: &'static str,
    program: &'static str,
    class: DependencyClass,
    /// 版本参数的固定白名单（绝不接受外部输入）。
    version_args: &'static [&'static str],
    /// 缺少时对用户解释的影响。
    note: &'static str,
}

/// 编译期白名单。`compose` 指 standalone `docker-compose`。
const SPECS: &[Spec] = &[
    Spec {
        capability: "ext4",
        program: "mke2fs",
        class: DependencyClass::Required,
        version_args: &["-V"],
        note: "缺少后无法创建 ext4 文件系统",
    },
    Spec {
        capability: "btrfs",
        program: "btrfs",
        class: DependencyClass::Required,
        version_args: &["--version"],
        note: "缺少后无法创建或管理 Btrfs 存储池",
    },
    Spec {
        capability: "smartctl",
        program: "smartctl",
        class: DependencyClass::Recommended,
        version_args: &["--version"],
        note: "缺少后无法读取磁盘 SMART 健康信息",
    },
    Spec {
        capability: "smb",
        program: "smbd",
        class: DependencyClass::Optional,
        version_args: &["--version"],
        note: "缺少后无法启用 SMB 共享",
    },
    Spec {
        capability: "nfs",
        program: "exportfs",
        class: DependencyClass::Optional,
        version_args: &["-V"],
        note: "缺少后无法启用 NFS 共享",
    },
    Spec {
        capability: "docker",
        program: "docker",
        class: DependencyClass::Recommended,
        version_args: &["--version"],
        note: "缺少后无法使用 Docker Runtime Provider",
    },
    Spec {
        capability: "podman",
        program: "podman",
        class: DependencyClass::Recommended,
        version_args: &["--version"],
        note: "缺少后无法使用 Podman Runtime Provider",
    },
    Spec {
        capability: "compose",
        program: "docker-compose",
        class: DependencyClass::Optional,
        version_args: &["--version"],
        note: "缺少后 Compose 应用无法部署",
    },
];

/// 受控的 PATH 探测器。
#[derive(Debug, Clone)]
pub struct Prober {
    search_dirs: Vec<PathBuf>,
}

impl Prober {
    /// 从当前进程的 `PATH` 构造。
    #[must_use]
    pub fn from_env() -> Self {
        let dirs = std::env::var_os("PATH")
            .map(|value| std::env::split_paths(&value).collect())
            .unwrap_or_default();
        Self { search_dirs: dirs }
    }

    /// 指定搜索目录（测试用）。
    #[must_use]
    pub fn new(search_dirs: Vec<PathBuf>) -> Self {
        Self { search_dirs }
    }

    /// 在搜索目录里找可执行文件。只接受不含 `/` 的程序名。
    #[must_use]
    pub fn locate(&self, program: &str) -> Option<PathBuf> {
        if program.is_empty() || program.contains('/') {
            return None;
        }
        for dir in &self.search_dirs {
            let candidate = dir.join(program);
            let Ok(meta) = std::fs::metadata(&candidate) else {
                continue;
            };
            if meta.is_file() && is_executable(&meta) {
                return Some(candidate);
            }
        }
        None
    }

    /// 用固定参数取版本字符串；失败返回 `None`（不影响"程序存在"的判定）。
    #[must_use]
    pub fn version(&self, path: &Path, args: &[&str]) -> Option<String> {
        let output = Command::new(path)
            .args(args)
            .env("LC_ALL", "C")
            .output()
            .ok()?;

        let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
        if text.trim().is_empty() {
            text = String::from_utf8_lossy(&output.stderr).into_owned();
        }
        let line = text.lines().map(str::trim).find(|line| !line.is_empty())?;
        // 按字符截断，避免在多字节字符中间切断导致 panic。
        Some(line.chars().take(160).collect())
    }
}

fn is_executable(meta: &std::fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        false
    }
}

/// 探测当前主机。OS 发行版信息直接读 `/etc/os-release`。
#[must_use]
pub fn check() -> DependencyReport {
    let os_release = std::fs::read_to_string("/etc/os-release").unwrap_or_default();
    check_with(&Prober::from_env(), &os_release)
}

/// 可注入探测器与 os-release 文本的实现（测试用）。
#[must_use]
pub fn check_with(prober: &Prober, os_release: &str) -> DependencyReport {
    let distro = parse_os_release(os_release);
    let manager = package_manager(&distro);

    let mut items = Vec::with_capacity(SPECS.len());
    let mut missing_required = Vec::new();
    let mut missing_optional = Vec::new();
    let mut missing_capabilities: Vec<&str> = Vec::new();

    for spec in SPECS {
        let found = prober.locate(spec.program);
        let present = found.is_some();
        let version = found
            .as_deref()
            .and_then(|path| prober.version(path, spec.version_args));

        if !present {
            match spec.class {
                DependencyClass::Required => missing_required.push(spec.capability.to_owned()),
                DependencyClass::Optional | DependencyClass::Recommended => {
                    missing_optional.push(spec.capability.to_owned());
                }
                DependencyClass::Conflict => {}
            }
            missing_capabilities.push(spec.capability);
        }

        items.push(DependencyItem {
            capability: spec.capability.to_owned(),
            program: spec.program.to_owned(),
            class: spec.class,
            present,
            version,
            path: found.map(|path| path.display().to_string()),
            note: (!present).then(|| spec.note.to_owned()),
        });
    }

    // 容器运行时：docker 与 podman 同时存在时不是错误，但 ovoNAS 只能管理一个，
    // 需要让用户明确选择（P4 Runtime Provider）。
    let docker_present = items
        .iter()
        .any(|item| item.capability == "docker" && item.present);
    let podman_present = items
        .iter()
        .any(|item| item.capability == "podman" && item.present);
    if docker_present && podman_present {
        items.push(DependencyItem {
            capability: "container-runtime".to_owned(),
            program: "docker+podman".to_owned(),
            class: DependencyClass::Conflict,
            present: true,
            version: None,
            path: None,
            note: Some(
                "检测到多个容器运行时，ovoNAS 只能管理其中一个，请在设置中明确选择".to_owned(),
            ),
        });
    }

    let mut install_packages: Vec<String> = missing_capabilities
        .iter()
        .flat_map(|capability| packages_for(manager, capability))
        .map(str::to_owned)
        .collect();
    install_packages.sort();
    install_packages.dedup();

    let install_command = manager.and_then(|manager| {
        (!install_packages.is_empty()).then(|| {
            format!(
                "sudo {} install -y {}",
                manager.command(),
                install_packages.join(" ")
            )
        })
    });

    DependencyReport {
        distro,
        items,
        missing_required,
        missing_optional,
        install_packages,
        install_command,
        checked_at: Utc::now(),
    }
}

/// 解析 `/etc/os-release`。
#[must_use]
pub fn parse_os_release(text: &str) -> DistroInfo {
    let mut id = String::new();
    let mut id_like = Vec::new();
    let mut pretty_name = String::new();

    for line in text.lines() {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let value = value.trim().trim_matches('"');
        match key {
            "ID" => id = value.to_owned(),
            "ID_LIKE" => id_like = value.split_whitespace().map(str::to_owned).collect(),
            "PRETTY_NAME" => pretty_name = value.to_owned(),
            _ => {}
        }
    }

    if pretty_name.is_empty() {
        pretty_name = if id.is_empty() {
            "Linux".to_owned()
        } else {
            id.clone()
        };
    }

    DistroInfo {
        id,
        id_like,
        pretty_name,
    }
}

/// 支持的包管理器。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackageManager {
    Apt,
    Dnf,
    Pacman,
    Zypper,
    Apk,
}

impl PackageManager {
    /// 命令前缀（不含 `sudo`）。
    #[must_use]
    pub fn command(self) -> &'static str {
        match self {
            Self::Apt => "apt",
            Self::Dnf => "dnf",
            Self::Pacman => "pacman -S",
            Self::Zypper => "zypper install",
            Self::Apk => "apk add",
        }
    }
}

/// 发行版家族 → 包管理器。
#[must_use]
pub fn package_manager(distro: &DistroInfo) -> Option<PackageManager> {
    let family: Vec<&str> = std::iter::once(distro.id.as_str())
        .chain(distro.id_like.iter().map(String::as_str))
        .collect();

    let has = |names: &[&str]| family.iter().any(|value| names.contains(value));

    if has(&["debian", "ubuntu", "raspbian", "linuxmint", "pop"]) {
        Some(PackageManager::Apt)
    } else if has(&["fedora", "rhel", "centos", "rocky", "almalinux", "ol"]) {
        Some(PackageManager::Dnf)
    } else if has(&["arch", "manjaro", "endeavouros"]) {
        Some(PackageManager::Pacman)
    } else if has(&[
        "opensuse",
        "opensuse-leap",
        "opensuse-tumbleweed",
        "sles",
        "suse",
    ]) {
        Some(PackageManager::Zypper)
    } else if has(&["alpine"]) {
        Some(PackageManager::Apk)
    } else {
        None
    }
}

/// 能力 → 包名（按包管理器区分）。
#[must_use]
pub fn packages_for(manager: Option<PackageManager>, capability: &str) -> Vec<&'static str> {
    let Some(manager) = manager else {
        return Vec::new();
    };
    let packages: &[&str] = match (manager, capability) {
        (PackageManager::Apt, "ext4") => &["e2fsprogs"],
        (PackageManager::Apt, "btrfs") => &["btrfs-progs"],
        (PackageManager::Apt, "smartctl") => &["smartmontools"],
        (PackageManager::Apt, "smb") => &["samba"],
        (PackageManager::Apt, "nfs") => &["nfs-kernel-server"],
        (PackageManager::Apt, "docker") => &["docker.io"],
        (PackageManager::Apt, "podman") => &["podman"],
        (PackageManager::Apt, "compose") => &["docker-compose-plugin"],

        (PackageManager::Dnf, "ext4") => &["e2fsprogs"],
        (PackageManager::Dnf, "btrfs") => &["btrfs-progs"],
        (PackageManager::Dnf, "smartctl") => &["smartmontools"],
        (PackageManager::Dnf, "smb") => &["samba"],
        (PackageManager::Dnf, "nfs") => &["nfs-utils"],
        (PackageManager::Dnf, "docker") => &["docker"],
        (PackageManager::Dnf, "podman") => &["podman"],
        (PackageManager::Dnf, "compose") => &["docker-compose-plugin"],

        (PackageManager::Pacman, "ext4") => &["e2fsprogs"],
        (PackageManager::Pacman, "btrfs") => &["btrfs-progs"],
        (PackageManager::Pacman, "smartctl") => &["smartmontools"],
        (PackageManager::Pacman, "smb") => &["samba"],
        (PackageManager::Pacman, "nfs") => &["nfs-utils"],
        (PackageManager::Pacman, "docker") => &["docker"],
        (PackageManager::Pacman, "podman") => &["podman"],
        (PackageManager::Pacman, "compose") => &["docker-compose"],

        (PackageManager::Zypper, "ext4") => &["e2fsprogs"],
        (PackageManager::Zypper, "btrfs") => &["btrfsprogs"],
        (PackageManager::Zypper, "smartctl") => &["smartmontools"],
        (PackageManager::Zypper, "smb") => &["samba"],
        (PackageManager::Zypper, "nfs") => &["nfs-kernel-server"],
        (PackageManager::Zypper, "docker") => &["docker"],
        (PackageManager::Zypper, "podman") => &["podman"],
        (PackageManager::Zypper, "compose") => &["docker-compose"],

        (PackageManager::Apk, "ext4") => &["e2fsprogs"],
        (PackageManager::Apk, "btrfs") => &["btrfs-progs"],
        (PackageManager::Apk, "smartctl") => &["smartmontools"],
        (PackageManager::Apk, "smb") => &["samba"],
        (PackageManager::Apk, "nfs") => &["nfs-utils"],
        (PackageManager::Apk, "docker") => &["docker"],
        (PackageManager::Apk, "podman") => &["podman"],
        (PackageManager::Apk, "compose") => &["docker-cli-compose"],

        _ => &[],
    };
    packages.to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;

    const DEBIAN: &str = include_str!("../tests/fixtures/os_release_debian.txt");

    fn write_script(dir: &Path, name: &str, body: &str, mode: u32) -> PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, body).expect("写脚本");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).expect("chmod");
        path
    }

    #[test]
    fn parses_os_release_and_maps_package_manager() {
        let distro = parse_os_release(DEBIAN);
        assert_eq!(distro.id, "debian");
        assert_eq!(distro.pretty_name, "Debian GNU/Linux 13 (trixie)");
        assert_eq!(package_manager(&distro), Some(PackageManager::Apt));

        let ubuntu = parse_os_release("ID=ubuntu\nID_LIKE=debian\nPRETTY_NAME=\"Ubuntu 24.04\"\n");
        assert_eq!(package_manager(&ubuntu), Some(PackageManager::Apt));

        let unknown = parse_os_release("ID=plan9\nPRETTY_NAME=\"Plan 9\"\n");
        assert_eq!(package_manager(&unknown), None);
    }

    #[test]
    fn detects_executables_and_reads_version_from_temp_path() {
        let dir = tempfile::tempdir().expect("tempdir");
        write_script(
            dir.path(),
            "mke2fs",
            "#!/bin/sh\necho \"mke2fs 1.47.0 (5-Feb-2023)\"\n",
            0o755,
        );
        // 不可执行的文件不应被识别。
        write_script(dir.path(), "btrfs", "#!/bin/sh\necho btrfs-progs\n", 0o644);

        let prober = Prober::new(vec![dir.path().to_path_buf()]);
        let report = check_with(&prober, DEBIAN);

        let ext4 = report
            .items
            .iter()
            .find(|item| item.capability == "ext4")
            .expect("ext4 项存在");
        assert!(ext4.present);
        assert!(
            ext4.version
                .as_deref()
                .is_some_and(|v| v.contains("mke2fs")),
            "版本应来自 --version 输出：{:?}",
            ext4.version
        );
        assert!(ext4.path.is_some());

        let btrfs = report
            .items
            .iter()
            .find(|item| item.capability == "btrfs")
            .expect("btrfs 项存在");
        assert!(!btrfs.present, "非可执行文件不能算作已安装");
        assert!(report.missing_required.contains(&"btrfs".to_owned()));
        assert!(!report.missing_required.contains(&"ext4".to_owned()));

        // 缺失项的安装提示来自 os-release，而不是执行包管理器。
        let command = report.install_command.expect("应有安装提示");
        assert!(command.starts_with("sudo apt install -y "), "{command}");
        assert!(command.contains("btrfs-progs"));
        assert!(!command.contains("e2fsprogs"), "ext4 已存在，不应建议安装");
    }

    #[test]
    fn conflict_is_reported_when_both_container_runtimes_exist() {
        let dir = tempfile::tempdir().expect("tempdir");
        for name in ["docker", "podman"] {
            write_script(
                dir.path(),
                name,
                "#!/bin/sh\necho \"$0 version 1.0\"\n",
                0o755,
            );
        }
        let prober = Prober::new(vec![dir.path().to_path_buf()]);
        let report = check_with(&prober, DEBIAN);
        assert!(report.items.iter().any(|item| {
            item.class == DependencyClass::Conflict && item.capability == "container-runtime"
        }));
    }

    #[test]
    fn fedora_uses_dnf_and_nfs_utils() {
        let distro = parse_os_release("ID=fedora\nPRETTY_NAME=\"Fedora 41\"\n");
        let packages = packages_for(package_manager(&distro), "nfs");
        assert_eq!(packages, vec!["nfs-utils"]);
    }

    #[test]
    fn non_executable_and_path_traversal_are_rejected() {
        let dir = tempfile::tempdir().expect("tempdir");
        let prober = Prober::new(vec![dir.path().to_path_buf()]);
        assert!(prober.locate("../etc/passwd").is_none());
        assert!(prober.locate("").is_none());
        assert!(prober.locate("definitely-not-a-real-program").is_none());
    }
}
