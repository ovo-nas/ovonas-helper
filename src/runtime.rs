//! 用户态（rootless）Podman 运行时：
//!
//! * 不再探测/调用 Docker；每个 ovoNAS 用户映射到宿主机 Linux 账号后，Helper 以该
//!   UID/GID 执行**编译期固定模板**的 `podman` 命令（经 `setpriv --init-groups`），
//!   不给 root 运行容器，也不需要 Docker/Podman 守护进程或 socket；
//! * 用户态存储与 `XDG_RUNTIME_DIR` 按 UID 隔离在固定根目录下，并自动准备
//!   `/etc/subuid` `/etc/subgid` 从属 ID 范围（仅 root Helper）；
//! * 变更操作（启动/停止/重启/删除）只允许作用于带 `ovonas.managed=true` 标签的
//!   托管容器，并在执行前校验一次性票据（绑定容器 ID 与动作）；列表/日志只读；
//! * 所有输出解析都在本模块完成，不把 podman JSON 直接透传给 Web。

use std::io::{Read as _, Write as _};
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{DateTime, Utc};
use nix::unistd::{Uid, User, getegid, geteuid};
use ovonas_common::config::RuntimeConfig;
use ovonas_common::error::{Problem, codes};
use ovonas_common::rpc::{
    ComposeStatus, ContainerAction, ContainerInfo, ContainerList, ContainerLogs, RuntimeImageInfo,
    RuntimeImageList, RuntimeStatus, is_valid_container_id, is_valid_image_id,
};
use ovonas_storage::CommandSpec;
use serde_json::Value;

use crate::commands::{CommandContext, CommandExecutor, MAX_STREAM_OUTPUT_BYTES};
use crate::identity::IdentityMap;

const TIMEOUT: Duration = Duration::from_secs(10);
const ACTION_TIMEOUT: Duration = Duration::from_secs(60);
const LOGS_MAX_BYTES: usize = 256 * 1024;
const SUBID_RANGE: u64 = 65_536;
const SUBID_START: u64 = 100_000;
const HOST_ID_MIN: u32 = 1_000;
const HOST_ID_MAX: u32 = 60_000;
const O_NOFOLLOW: i32 = 0o400000;

/// 用户态 Podman 路径与准备锁。
#[derive(Debug, Clone)]
pub struct RuntimeSettings {
    pub state_dir: PathBuf,
    pub run_dir: PathBuf,
    pub subuid_file: PathBuf,
    pub subgid_file: PathBuf,
    prepare_lock: Arc<Mutex<()>>,
}

impl RuntimeSettings {
    #[must_use]
    pub fn new(
        state_dir: PathBuf,
        run_dir: PathBuf,
        subuid_file: PathBuf,
        subgid_file: PathBuf,
    ) -> Self {
        Self {
            state_dir,
            run_dir,
            subuid_file,
            subgid_file,
            prepare_lock: Arc::new(Mutex::new(())),
        }
    }

    #[must_use]
    pub fn from_config(config: &RuntimeConfig) -> Self {
        Self::new(
            config.state_dir.clone(),
            config.run_dir.clone(),
            config.subuid_file.clone(),
            config.subgid_file.clone(),
        )
    }
}

impl Default for RuntimeSettings {
    fn default() -> Self {
        Self::from_config(&RuntimeConfig::default())
    }
}

/// 已准备就绪的用户态执行身份。
#[derive(Debug, Clone)]
pub struct PreparedUser {
    pub user_id: i64,
    pub host_username: String,
    pub uid: u32,
    pub gid: u32,
    pub home: PathBuf,
    pub runtime_dir: PathBuf,
}

impl PreparedUser {
    #[must_use]
    pub fn storage_path(&self) -> PathBuf {
        self.home.join(".local/share/containers/storage")
    }

    /// 构造给受控执行器使用的用户上下文。
    #[must_use]
    pub fn context(&self, max_output: Option<usize>) -> CommandContext {
        let data_home = self.home.join(".local/share");
        let config_home = self.home.join(".config");
        let cache_home = self.home.join(".cache");
        CommandContext {
            uid: Some(self.uid),
            gid: Some(self.gid),
            env: vec![
                ("HOME".to_owned(), self.home.display().to_string()),
                ("XDG_DATA_HOME".to_owned(), data_home.display().to_string()),
                (
                    "XDG_CONFIG_HOME".to_owned(),
                    config_home.display().to_string(),
                ),
                (
                    "XDG_CACHE_HOME".to_owned(),
                    cache_home.display().to_string(),
                ),
                (
                    "XDG_RUNTIME_DIR".to_owned(),
                    self.runtime_dir.display().to_string(),
                ),
                ("USER".to_owned(), self.host_username.clone()),
                ("LOGNAME".to_owned(), self.host_username.clone()),
            ],
            cwd: Some(self.home.clone()),
            max_output,
        }
    }
}

impl RuntimeSettings {
    /// 解析映射用户并确保用户态目录/从属 ID 已准备。
    ///
    /// 生产环境 Helper 以 root 运行，可为目标 UID 创建 0700 目录并补充
    /// `/etc/subuid` `/etc/subgid`；开发模式（Helper 非 root）只允许操作当前
    /// 进程自己的映射 UID，方便本地体验且不会越权。
    pub fn prepare(&self, identity: &IdentityMap, user_id: i64) -> Result<PreparedUser, Problem> {
        if user_id <= 0 {
            return Err(Problem::new(codes::VALIDATION, "user_id 不合法"));
        }
        let entry = identity.get(user_id)?;
        if !(HOST_ID_MIN..=HOST_ID_MAX).contains(&entry.uid)
            || !(HOST_ID_MIN..=HOST_ID_MAX).contains(&entry.gid)
        {
            return Err(Problem::new(
                codes::RUNTIME_ROOTLESS_SETUP,
                "用户映射的宿主 UID/GID 超出用户态允许范围",
            )
            .with_detail(format!("uid={} gid={}", entry.uid, entry.gid)));
        }
        let host_user = User::from_uid(Uid::from_raw(entry.uid)).map_err(|error| {
            Problem::new(codes::RUNTIME_ROOTLESS_SETUP, "查询宿主机 Linux 账号失败")
                .with_detail(error.to_string())
        })?;
        let Some(host_user) = host_user else {
            return Err(Problem::new(
                codes::FILE_IDENTITY_UNMAPPED,
                "映射的宿主机 Linux 账号不存在，无法启动用户态 Podman",
            )
            .with_detail(format!("uid={} user_id={user_id}", entry.uid)));
        };
        let host_username = host_user.name;
        crate::commands::ensure_host_username(&host_username).map_err(|problem| {
            Problem::new(codes::RUNTIME_ROOTLESS_SETUP, "宿主机用户名不合法")
                .with_detail(problem.to_string())
        })?;

        let euid = geteuid();
        let egid = getegid();
        if !euid.is_root() && (entry.uid != euid.as_raw() || entry.gid != egid.as_raw()) {
            return Err(Problem::new(
                codes::FORBIDDEN,
                "Helper 未以 root 运行，只能管理当前进程用户的用户态 Podman",
            )
            .with_detail(format!(
                "请求 uid={}，当前 uid={}",
                entry.uid,
                euid.as_raw()
            )));
        }

        let _guard = self
            .prepare_lock
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());

        ensure_root_dir(&self.state_dir)?;
        ensure_root_dir(&self.run_dir)?;
        if euid.is_root() {
            ensure_subid_file(&self.subuid_file, &host_username)?;
            ensure_subid_file(&self.subgid_file, &host_username)?;
        }

        let home = self.state_dir.join(entry.uid.to_string());
        let runtime_dir = self.run_dir.join(entry.uid.to_string());
        let is_root = euid.is_root();
        ensure_user_dir(&home, entry.uid, entry.gid, is_root)?;
        for relative in [".local", ".local/share", ".config", ".cache"] {
            let path = home.join(relative);
            ensure_user_dir(&path, entry.uid, entry.gid, is_root)?;
        }
        ensure_user_dir(&runtime_dir, entry.uid, entry.gid, is_root)?;

        Ok(PreparedUser {
            user_id,
            host_username,
            uid: entry.uid,
            gid: entry.gid,
            home,
            runtime_dir,
        })
    }
}

fn ensure_root_dir(path: &Path) -> Result<(), Problem> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if !meta.file_type().is_dir() || meta.file_type().is_symlink() {
                return Err(Problem::new(
                    codes::RUNTIME_ROOTLESS_SETUP,
                    "用户态根目录必须是普通目录（拒绝符号链接/文件）",
                )
                .with_detail(path.display().to_string()));
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir_all(path).map_err(|error| {
                Problem::new(codes::RUNTIME_ROOTLESS_SETUP, "创建用户态根目录失败")
                    .with_detail(format!("{}: {error}", path.display()))
            })?;
        }
        Err(error) => {
            return Err(
                Problem::new(codes::RUNTIME_ROOTLESS_SETUP, "读取用户态根目录失败")
                    .with_detail(format!("{}: {error}", path.display())),
            );
        }
    }
    if geteuid().is_root() {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).map_err(
            |error| {
                Problem::new(codes::RUNTIME_ROOTLESS_SETUP, "设置用户态根目录权限失败")
                    .with_detail(format!("{}: {error}", path.display()))
            },
        )?;
    }
    Ok(())
}

fn ensure_user_dir(path: &Path, uid: u32, gid: u32, root: bool) -> Result<(), Problem> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(Problem::new(
                    codes::RUNTIME_ROOTLESS_SETUP,
                    "用户态目录必须是普通目录（拒绝符号链接/文件）",
                )
                .with_detail(path.display().to_string()));
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir(path).map_err(|error| {
                Problem::new(codes::RUNTIME_ROOTLESS_SETUP, "创建用户态目录失败")
                    .with_detail(format!("{}: {error}", path.display()))
            })?;
        }
        Err(error) => {
            return Err(
                Problem::new(codes::RUNTIME_ROOTLESS_SETUP, "读取用户态目录失败")
                    .with_detail(format!("{}: {error}", path.display())),
            );
        }
    }
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).map_err(|error| {
        Problem::new(codes::RUNTIME_ROOTLESS_SETUP, "设置用户态目录权限失败")
            .with_detail(format!("{}: {error}", path.display()))
    })?;
    if root {
        std::os::unix::fs::chown(path, Some(uid), Some(gid)).map_err(|error| {
            Problem::new(codes::RUNTIME_ROOTLESS_SETUP, "设置用户态目录属主失败")
                .with_detail(format!("{}: {error}", path.display()))
        })?;
    }
    Ok(())
}

fn parse_subid_file(text: &str, username: &str) -> Result<(bool, Vec<(u64, u64)>), Problem> {
    let mut found = false;
    let mut ranges = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split(':');
        let (Some(name), Some(start), Some(count), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(Problem::new(
                codes::RUNTIME_ROOTLESS_SETUP,
                "subuid/subgid 文件格式不合法",
            )
            .with_detail(format!("无法解析行：{line}")));
        };
        let start = start.parse::<u64>().map_err(|_| {
            Problem::new(
                codes::RUNTIME_ROOTLESS_SETUP,
                "subuid/subgid 起始 ID 不合法",
            )
            .with_detail(format!("无法解析行：{line}"))
        })?;
        let count = count.parse::<u64>().map_err(|_| {
            Problem::new(codes::RUNTIME_ROOTLESS_SETUP, "subuid/subgid 范围不合法")
                .with_detail(format!("无法解析行：{line}"))
        })?;
        if count == 0 {
            return Err(
                Problem::new(codes::RUNTIME_ROOTLESS_SETUP, "subuid/subgid 范围不能为 0")
                    .with_detail(format!("无法解析行：{line}")),
            );
        }
        let end = start
            .checked_add(count)
            .filter(|end| *end <= u64::from(u32::MAX))
            .ok_or_else(|| {
                Problem::new(
                    codes::RUNTIME_ROOTLESS_SETUP,
                    "subuid/subgid 范围超出 32 位 ID",
                )
                .with_detail(line.to_owned())
            })?;
        if name == username {
            found = true;
        }
        ranges.push((start, end));
    }
    Ok((found, ranges))
}

/// 读取并原子写入 `/etc/subuid` 或 `/etc/subgid`，为指定用户确保一个从属 ID 区间。
///
/// 已有条目保持原样；缺失时从 100000 起寻找第一个不与其他条目重叠的 65536 区间。
pub fn ensure_subid_file(path: &Path, username: &str) -> Result<(), Problem> {
    crate::commands::ensure_host_username(username).map_err(|problem| {
        Problem::new(codes::RUNTIME_ROOTLESS_SETUP, "宿主机用户名不合法")
            .with_detail(problem.to_string())
    })?;
    let original = match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(Problem::new(
                    codes::RUNTIME_ROOTLESS_SETUP,
                    "subuid/subgid 必须是普通文件（拒绝符号链接）",
                )
                .with_detail(path.display().to_string()));
            }
            let mut options = std::fs::OpenOptions::new();
            options.read(true).custom_flags(O_NOFOLLOW);
            let mut file = options.open(path).map_err(|error| {
                Problem::new(codes::RUNTIME_ROOTLESS_SETUP, "打开 subuid/subgid 失败")
                    .with_detail(format!("{}: {error}", path.display()))
            })?;
            let mut text = String::new();
            file.read_to_string(&mut text).map_err(|error| {
                Problem::new(codes::RUNTIME_ROOTLESS_SETUP, "读取 subuid/subgid 失败")
                    .with_detail(format!("{}: {error}", path.display()))
            })?;
            text
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(error) => {
            return Err(
                Problem::new(codes::RUNTIME_ROOTLESS_SETUP, "读取 subuid/subgid 属性失败")
                    .with_detail(format!("{}: {error}", path.display())),
            );
        }
    };

    let (found, mut ranges) = parse_subid_file(&original, username)?;
    if found {
        return Ok(());
    }
    ranges.sort_unstable_by_key(|(start, _)| *start);
    let mut candidate = SUBID_START;
    for (start, end) in ranges {
        if candidate.saturating_add(SUBID_RANGE) <= start {
            break;
        }
        if candidate < end {
            candidate = end;
        }
    }
    let end = candidate
        .checked_add(SUBID_RANGE)
        .filter(|end| *end <= u64::from(u32::MAX))
        .ok_or_else(|| {
            Problem::new(
                codes::RUNTIME_ROOTLESS_SETUP,
                "无法为用户分配 65536 个从属 ID（subuid/subgid 空间耗尽）",
            )
        })?;
    let _ = end;

    let mut output = original;
    if !output.is_empty() && !output.ends_with('\n') {
        output.push('\n');
    }
    output.push_str(&format!("{username}:{candidate}:{SUBID_RANGE}\n"));

    let parent = path.parent().ok_or_else(|| {
        Problem::new(
            codes::RUNTIME_ROOTLESS_SETUP,
            "subuid/subgid 路径没有父目录",
        )
    })?;
    std::fs::create_dir_all(parent).map_err(|error| {
        Problem::new(
            codes::RUNTIME_ROOTLESS_SETUP,
            "创建 subuid/subgid 父目录失败",
        )
        .with_detail(error.to_string())
    })?;
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("subid");
    let temporary = parent.join(format!(
        ".{file_name}.ovonas-tmp-{}",
        uuid::Uuid::new_v4().simple()
    ));
    let result = (|| -> std::io::Result<()> {
        let mut options = std::fs::OpenOptions::new();
        options.create_new(true).write(true).mode(0o644);
        let mut file = options.open(&temporary)?;
        file.write_all(output.as_bytes())?;
        file.sync_all()?;
        std::fs::rename(&temporary, path)?;
        Ok(())
    })();
    if let Err(error) = result {
        let _ = std::fs::remove_file(&temporary);
        return Err(
            Problem::new(codes::RUNTIME_ROOTLESS_SETUP, "写入 subuid/subgid 失败")
                .with_detail(format!("{}: {error}", path.display())),
        );
    }
    Ok(())
}

async fn run_user(
    executor: &dyn CommandExecutor,
    context: &CommandContext,
    program: &str,
    args: &[&str],
    timeout: Duration,
) -> Option<crate::commands::CommandOutput> {
    let spec = CommandSpec::new(program).args(args.iter().copied());
    let output = executor.run_context(&spec, context, timeout).await;
    output.exit_code.map(|_| output)
}

fn short_detail(text: &str) -> String {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let mut out: String = trimmed.chars().take(800).collect();
    if trimmed.chars().count() > 800 {
        out.push('…');
    }
    out
}

/// 探测当前映射用户的用户态 Podman。
pub async fn status(executor: &dyn CommandExecutor, user: &PreparedUser) -> RuntimeStatus {
    let checked_at = Some(Utc::now());
    let context = user.context(None);
    let version_output = run_user(
        executor,
        &context,
        "podman",
        &["version", "--format", "{{.Client.Version}}"],
        TIMEOUT,
    )
    .await;

    let Some(version_output) = version_output else {
        return RuntimeStatus {
            runtime: None,
            installed: false,
            running: false,
            mode: Some("rootless".to_owned()),
            user: Some(user.host_username.clone()),
            uid: Some(user.uid),
            version: None,
            compose: None,
            socket_path: None,
            storage_path: Some(user.storage_path().display().to_string()),
            message: Some("未检测到 Podman（请安装 podman / uidmap / crun）".to_owned()),
            checked_at,
        };
    };
    let version_text = version_output.stdout.trim().to_owned();
    if !version_output.success || version_text.is_empty() {
        let detail = if version_text.is_empty() {
            short_detail(&version_output.stderr)
        } else {
            version_text
        };
        return RuntimeStatus {
            runtime: None,
            installed: false,
            running: false,
            mode: Some("rootless".to_owned()),
            user: Some(user.host_username.clone()),
            uid: Some(user.uid),
            version: None,
            compose: None,
            socket_path: None,
            storage_path: Some(user.storage_path().display().to_string()),
            message: Some(format!(
                "Podman 探测失败：{}",
                if detail.is_empty() {
                    "命令不可用"
                } else {
                    &detail
                }
            )),
            checked_at,
        };
    }

    let info = run_user(
        executor,
        &context,
        "podman",
        &["info", "--format", "{{.Host.Security.Rootless}}"],
        TIMEOUT,
    )
    .await;
    let (running, info_message) = match info {
        Some(output) if output.success && output.stdout.trim() == "true" => (true, None),
        Some(output) if output.success && output.stdout.trim() == "false" => (
            false,
            Some("Podman 不是用户态（rootless）模式，ovoNAS 已禁用该运行时".to_owned()),
        ),
        Some(output) => (
            false,
            Some(format!(
                "用户态 Podman 初始化失败：{}",
                short_detail(if output.stderr.trim().is_empty() {
                    &output.stdout
                } else {
                    &output.stderr
                })
            )),
        ),
        None => (false, Some("无法执行 podman info".to_owned())),
    };

    let compose = match run_user(
        executor,
        &context,
        "podman-compose",
        &["--version"],
        TIMEOUT,
    )
    .await
    {
        Some(output) if output.success && !output.stdout.trim().is_empty() => ComposeStatus {
            installed: true,
            version: Some(output.stdout.trim().lines().next().unwrap_or("").to_owned()),
        },
        _ => ComposeStatus {
            installed: false,
            version: None,
        },
    };

    RuntimeStatus {
        runtime: Some("podman".to_owned()),
        installed: true,
        running,
        mode: Some("rootless".to_owned()),
        user: Some(user.host_username.clone()),
        uid: Some(user.uid),
        version: Some(version_text),
        compose: Some(compose),
        socket_path: None,
        storage_path: Some(user.storage_path().display().to_string()),
        message: info_message,
        checked_at,
    }
}

/// 列出当前用户态命名空间的全部容器。
pub async fn list_containers(
    executor: &dyn CommandExecutor,
    user: &PreparedUser,
) -> Result<ContainerList, Problem> {
    let context = user.context(Some(MAX_STREAM_OUTPUT_BYTES));
    let Some(output) = run_user(
        executor,
        &context,
        "podman",
        &["ps", "-a", "--format", "json"],
        TIMEOUT,
    )
    .await
    else {
        return Err(Problem::new(
            codes::RUNTIME_NOT_INSTALLED,
            "未检测到 Podman，无法列出用户态容器",
        ));
    };
    if !output.success {
        return Err(
            Problem::new(codes::RUNTIME_UNAVAILABLE, "无法读取用户态 Podman 容器列表").with_detail(
                short_detail(if output.stderr.trim().is_empty() {
                    &output.stdout
                } else {
                    &output.stderr
                }),
            ),
        );
    }
    let items = parse_ps(&output.stdout).map_err(|detail| {
        Problem::new(codes::RUNTIME_UNAVAILABLE, "无法解析 Podman 容器列表")
            .with_detail(short_detail(&detail))
    })?;
    Ok(ContainerList { items })
}

/// 读取目标容器日志（只读；目标必须存在于当前用户态命名空间）。
pub async fn logs(
    executor: &dyn CommandExecutor,
    user: &PreparedUser,
    container_id: &str,
) -> Result<ContainerLogs, Problem> {
    if !is_valid_container_id(container_id) {
        return Err(Problem::new(
            codes::VALIDATION,
            "容器 ID 必须是完整的 64 位十六进制",
        ));
    }
    let list = list_containers(executor, user).await?;
    if !list.items.iter().any(|item| item.id == container_id) {
        return Err(Problem::new(
            codes::RUNTIME_CONTAINER_NOT_FOUND,
            "目标容器不存在于当前用户的用户态 Podman 中",
        )
        .with_detail(format!("container_id={container_id}")));
    }
    let context = user.context(Some(LOGS_MAX_BYTES));
    let Some(output) = run_user(
        executor,
        &context,
        "podman",
        &["logs", "--tail", "200", container_id],
        ACTION_TIMEOUT,
    )
    .await
    else {
        return Err(Problem::new(
            codes::RUNTIME_NOT_INSTALLED,
            "未检测到 Podman，无法读取容器日志",
        ));
    };
    if !output.success {
        return Err(
            Problem::new(codes::RUNTIME_COMMAND_FAILED, "读取容器日志失败").with_detail(
                short_detail(if output.stderr.trim().is_empty() {
                    &output.stdout
                } else {
                    &output.stderr
                }),
            ),
        );
    }
    let truncated = output.stdout.starts_with('…');
    Ok(ContainerLogs {
        container_id: container_id.to_owned(),
        logs: output.stdout,
        truncated,
    })
}

/// 列出当前用户态命名空间的镜像。
pub async fn list_images(
    executor: &dyn CommandExecutor,
    user: &PreparedUser,
) -> Result<RuntimeImageList, Problem> {
    let context = user.context(Some(MAX_STREAM_OUTPUT_BYTES));
    let Some(output) = run_user(
        executor,
        &context,
        "podman",
        &["images", "--format", "json"],
        TIMEOUT,
    )
    .await
    else {
        return Err(Problem::new(
            codes::RUNTIME_NOT_INSTALLED,
            "未检测到 Podman，无法列出用户态镜像",
        ));
    };
    if !output.success {
        return Err(
            Problem::new(codes::RUNTIME_UNAVAILABLE, "无法读取用户态 Podman 镜像列表").with_detail(
                short_detail(if output.stderr.trim().is_empty() {
                    &output.stdout
                } else {
                    &output.stderr
                }),
            ),
        );
    }
    let items = parse_images(&output.stdout).map_err(|detail| {
        Problem::new(codes::RUNTIME_UNAVAILABLE, "无法解析 Podman 镜像列表")
            .with_detail(short_detail(&detail))
    })?;
    Ok(RuntimeImageList { items })
}

/// 删除当前用户态命名空间中的镜像（调用方已完成票据校验）。
pub async fn remove_image(
    executor: &dyn CommandExecutor,
    user: &PreparedUser,
    image_id: &str,
) -> Result<Option<String>, Problem> {
    if !is_valid_image_id(image_id) {
        return Err(Problem::new(
            codes::VALIDATION,
            "镜像 ID 必须是完整的 64 位十六进制",
        ));
    }
    let context = user.context(None);
    let Some(output) = run_user(
        executor,
        &context,
        "podman",
        &["rmi", image_id],
        ACTION_TIMEOUT,
    )
    .await
    else {
        return Err(Problem::new(
            codes::RUNTIME_NOT_INSTALLED,
            "未检测到 Podman，无法删除镜像",
        ));
    };
    if !output.success {
        return Err(
            Problem::new(codes::RUNTIME_COMMAND_FAILED, "Podman 删除镜像失败").with_detail(
                short_detail(if output.stderr.trim().is_empty() {
                    &output.stdout
                } else {
                    &output.stderr
                }),
            ),
        );
    }
    let message = output.stdout.trim().lines().next().map(str::to_owned);
    Ok(message.filter(|value| !value.is_empty()))
}

fn string_list(value: Option<&Value>) -> Vec<String> {
    match value {
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty() && *value != "<none>:<none>")
            .map(str::to_owned)
            .collect(),
        Some(Value::String(text)) => text
            .split(',')
            .map(str::trim)
            .filter(|value| !value.is_empty() && *value != "<none>:<none>")
            .map(str::to_owned)
            .collect(),
        _ => Vec::new(),
    }
}

fn parse_image(value: &Value) -> Option<RuntimeImageInfo> {
    let id = text_field(value, "Id").or_else(|| text_field(value, "ID"))?;
    if id.is_empty() {
        return None;
    }
    let mut tags = string_list(value.get("RepoTags"));
    if tags.is_empty() {
        tags = string_list(value.get("Names"));
    }
    if tags.is_empty()
        && let (Some(repository), Some(tag)) =
            (text_field(value, "Repository"), text_field(value, "Tag"))
        && repository != "<none>"
        && tag != "<none>"
    {
        tags.push(format!("{repository}:{tag}"));
    }
    let size_bytes = value.get("Size").and_then(|size| {
        size.as_u64()
            .or_else(|| size.as_str().and_then(|text| text.parse::<u64>().ok()))
    });
    Some(RuntimeImageInfo {
        id,
        tags,
        size_bytes,
        created_at: created_at(value),
    })
}

/// 解析 `podman images --format json`。
pub fn parse_images(output: &str) -> Result<Vec<RuntimeImageInfo>, String> {
    let trimmed = output.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let value: Value = serde_json::from_str(trimmed)
        .map_err(|error| format!("Podman 镜像列表不是合法 JSON：{error}"))?;
    match value {
        Value::Array(items) => Ok(items.iter().filter_map(parse_image).collect()),
        _ => Err("Podman 镜像列表不是 JSON 数组".to_owned()),
    }
}

/// 强制清理某用户态命名空间中的全部容器（仅在删除 Linux 用户前调用）。
///
/// 这是 `linux_user_delete` 的内部清理步骤，不暴露为独立 RPC；
/// 若 Podman 命令失败则中止用户删除，避免遗留仍以该 UID 运行的容器。
pub async fn remove_all_containers(
    executor: &dyn CommandExecutor,
    user: &PreparedUser,
) -> Result<(), Problem> {
    let list = match list_containers(executor, user).await {
        Ok(list) => list,
        Err(problem) if problem.code == codes::RUNTIME_NOT_INSTALLED => return Ok(()),
        Err(problem) => return Err(problem),
    };
    let context = user.context(None);
    for container in list.items {
        let output = run_user(
            executor,
            &context,
            "podman",
            &["rm", "--force", &container.id],
            ACTION_TIMEOUT,
        )
        .await;
        let failed = match output {
            Some(output) => !output.success,
            None => true,
        };
        if failed {
            return Err(Problem::new(
                codes::RUNTIME_COMMAND_FAILED,
                "清理该用户的用户态容器失败，已中止删除用户",
            )
            .with_detail(container.name));
        }
    }
    Ok(())
}

/// 删除某 UID 的用户态状态目录与运行时目录（拒绝符号链接）。
pub fn remove_user_state(settings: &RuntimeSettings, uid: u32) -> Result<(), Problem> {
    for base in [&settings.state_dir, &settings.run_dir] {
        let path = base.join(uid.to_string());
        match std::fs::symlink_metadata(&path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(Problem::new(
                        codes::RUNTIME_ROOTLESS_SETUP,
                        "用户态状态路径不是普通目录，拒绝清理",
                    )
                    .with_detail(path.display().to_string()));
                }
                std::fs::remove_dir_all(&path).map_err(|error| {
                    Problem::new(codes::RUNTIME_ROOTLESS_SETUP, "清理用户态状态目录失败")
                        .with_detail(format!("{}: {error}", path.display()))
                })?;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(
                    Problem::new(codes::RUNTIME_ROOTLESS_SETUP, "读取用户态状态目录失败")
                        .with_detail(format!("{}: {error}", path.display())),
                );
            }
        }
    }
    Ok(())
}

/// 结束目标 UID 的残留进程（例如 rootless Podman 的 pause 进程），
/// 仅在删除 Linux 账号前调用，确保 `userdel` 不会因进程占用而失败。
pub fn terminate_uid_processes(uid: u32) -> Result<(), Problem> {
    use nix::sys::signal::{Signal, kill};
    use nix::unistd::Pid;
    use std::os::unix::fs::MetadataExt as _;

    fn pids_for_uid(uid: u32) -> Vec<i32> {
        let current = std::process::id() as i32;
        let mut pids = Vec::new();
        if let Ok(entries) = std::fs::read_dir("/proc") {
            for entry in entries.flatten() {
                let name = entry.file_name();
                let Some(name) = name.to_str() else { continue };
                let Ok(pid) = name.parse::<i32>() else {
                    continue;
                };
                if pid <= 1 || pid == current {
                    continue;
                }
                let Ok(meta) = std::fs::metadata(entry.path()) else {
                    continue;
                };
                if meta.uid() == uid {
                    pids.push(pid);
                }
            }
        }
        pids
    }

    let initial = pids_for_uid(uid);
    if initial.is_empty() {
        return Ok(());
    }
    for pid in &initial {
        let _ = kill(Pid::from_raw(*pid), Signal::SIGTERM);
    }
    for _ in 0..20 {
        if pids_for_uid(uid).is_empty() {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    for pid in pids_for_uid(uid) {
        let _ = kill(Pid::from_raw(pid), Signal::SIGKILL);
    }
    for _ in 0..20 {
        if pids_for_uid(uid).is_empty() {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let remaining = pids_for_uid(uid);
    if remaining.is_empty() {
        Ok(())
    } else {
        Err(Problem::new(
            codes::CONFLICT,
            "无法结束该用户的残留进程，已中止删除 Linux 账号",
        )
        .with_detail(format!("pids={remaining:?}")))
    }
}

/// 校验动作与容器当前状态是否匹配（在消费票据前调用）。
pub fn check_action_target(
    container: &ContainerInfo,
    action: ContainerAction,
) -> Result<(), Problem> {
    if !container.managed {
        return Err(Problem::new(
            codes::RUNTIME_CONTAINER_UNMANAGED,
            "该容器不是 ovoNAS 管理的容器（缺少 ovonas.managed=true 标签），拒绝变更操作",
        )
        .with_detail(format!("container={}", container.name)));
    }
    let state = container.state.as_str();
    match action {
        ContainerAction::Start if state == "running" => {
            Err(Problem::new(codes::CONFLICT, "容器已在运行，无需重复启动"))
        }
        ContainerAction::Stop if state != "running" => {
            Err(Problem::new(codes::CONFLICT, "容器当前未运行，无法停止"))
        }
        ContainerAction::Restart if state != "running" => {
            Err(Problem::new(codes::CONFLICT, "容器当前未运行，无法重启"))
        }
        ContainerAction::Remove
            if matches!(state, "running" | "paused" | "restarting" | "stopping") =>
        {
            Err(Problem::new(
                codes::CONFLICT,
                "请先停止容器再删除，避免中断运行中的服务",
            ))
        }
        _ => Ok(()),
    }
}

/// 执行已通过票据校验的用户态容器动作。
pub async fn execute_action(
    executor: &dyn CommandExecutor,
    user: &PreparedUser,
    container_id: &str,
    action: ContainerAction,
) -> Result<Option<String>, Problem> {
    if !is_valid_container_id(container_id) {
        return Err(Problem::new(
            codes::VALIDATION,
            "容器 ID 必须是完整的 64 位十六进制",
        ));
    }
    let context = user.context(None);
    let args: Vec<&str> = match action {
        ContainerAction::Start => vec!["start", container_id],
        ContainerAction::Stop => vec!["stop", "--time", "10", container_id],
        ContainerAction::Restart => vec!["restart", "--time", "10", container_id],
        ContainerAction::Remove => vec!["rm", container_id],
    };
    let Some(output) = run_user(executor, &context, "podman", &args, ACTION_TIMEOUT).await else {
        return Err(Problem::new(
            codes::RUNTIME_NOT_INSTALLED,
            "未检测到 Podman，无法执行容器操作",
        ));
    };
    if !output.success {
        return Err(Problem::new(
            codes::RUNTIME_COMMAND_FAILED,
            format!("Podman 容器 {} 操作失败", action.as_str()),
        )
        .with_detail(short_detail(if output.stderr.trim().is_empty() {
            &output.stdout
        } else {
            &output.stderr
        })));
    }
    let message = output.stdout.trim().lines().next().map(str::to_owned);
    Ok(message.filter(|value| !value.is_empty()))
}

fn text_field(value: &Value, key: &str) -> Option<String> {
    value
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .map(str::to_owned)
}

fn labels_get(labels: &Value, key: &str) -> Option<String> {
    match labels {
        Value::Object(map) => map
            .get(key)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_owned),
        Value::String(text) => text.split(',').find_map(|pair| {
            let (name, value) = pair.split_once('=')?;
            (name.trim() == key)
                .then(|| value.trim().to_owned())
                .filter(|value| !value.is_empty())
        }),
        _ => None,
    }
}

fn parse_names(value: Option<&Value>) -> String {
    match value {
        Some(Value::Array(items)) => items
            .iter()
            .find_map(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        Some(Value::String(text)) => text.split(',').next().unwrap_or_default().trim().to_owned(),
        _ => String::new(),
    }
}

fn parse_ports(value: Option<&Value>) -> Vec<String> {
    let mut ports = Vec::new();
    match value {
        Some(Value::Array(items)) => {
            for item in items {
                match item {
                    Value::String(text) => {
                        if !text.trim().is_empty() {
                            ports.push(text.trim().to_owned());
                        }
                    }
                    Value::Object(_) => {
                        let protocol =
                            text_field(item, "protocol").unwrap_or_else(|| "tcp".to_owned());
                        let container_port = item
                            .get("container_port")
                            .and_then(Value::as_u64)
                            .unwrap_or(0);
                        if container_port == 0 {
                            continue;
                        }
                        let host_port = item.get("host_port").and_then(Value::as_u64).unwrap_or(0);
                        if host_port == 0 {
                            ports.push(format!("{container_port}/{protocol}"));
                            continue;
                        }
                        let host_ip =
                            text_field(item, "host_ip").unwrap_or_else(|| "0.0.0.0".to_owned());
                        let range = item.get("range").and_then(Value::as_u64).unwrap_or(1);
                        if range > 1 {
                            ports.push(format!(
                                "{host_ip}:{host_port}-{}/{protocol} -> {container_port}",
                                host_port + range - 1
                            ));
                        } else {
                            ports.push(format!(
                                "{host_ip}:{host_port}->{container_port}/{protocol}"
                            ));
                        }
                    }
                    _ => {}
                }
            }
        }
        Some(Value::String(text)) => {
            ports.extend(
                text.split(',')
                    .map(str::trim)
                    .filter(|value| !value.is_empty())
                    .map(str::to_owned),
            );
        }
        _ => {}
    }
    ports
}

fn created_at(value: &Value) -> Option<String> {
    if let Some(seconds) = value.get("Created").and_then(Value::as_i64)
        && let Some(time) = DateTime::<Utc>::from_timestamp(seconds, 0)
    {
        return Some(time.to_rfc3339());
    }
    text_field(value, "CreatedAt")
}

fn parse_container(value: &Value) -> Option<ContainerInfo> {
    let id = text_field(value, "Id")
        .or_else(|| text_field(value, "ID"))
        .or_else(|| text_field(value, "ID"))?;
    if id.is_empty() {
        return None;
    }
    let labels = value.get("Labels").cloned().unwrap_or(Value::Null);
    let managed = labels_get(&labels, "ovonas.managed").as_deref() == Some("true");
    let app_id = labels_get(&labels, "ovonas.app");
    let state = text_field(value, "State")
        .or_else(|| text_field(value, "Status"))
        .unwrap_or_default()
        .to_ascii_lowercase();
    let status = text_field(value, "Status").filter(|status| status.to_ascii_lowercase() != state);
    Some(ContainerInfo {
        id,
        name: parse_names(value.get("Names")),
        image: text_field(value, "Image")
            .or_else(|| text_field(value, "ImageName"))
            .unwrap_or_default(),
        state,
        status,
        ports: parse_ports(value.get("Ports")),
        app_id,
        managed,
        created_at: created_at(value),
    })
}

/// 解析 `podman ps -a --format json`（数组或逐行 JSON 均可）。
pub fn parse_ps(output: &str) -> Result<Vec<ContainerInfo>, String> {
    let trimmed = output.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    if let Ok(value) = serde_json::from_str::<Value>(trimmed) {
        return match value {
            Value::Array(items) => Ok(items.iter().filter_map(parse_container).collect()),
            Value::Object(_) => Ok(parse_container(&value).into_iter().collect()),
            _ => Err("Podman 容器列表不是 JSON 数组".to_owned()),
        };
    }
    let mut items = Vec::new();
    for line in trimmed.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let value: Value = serde_json::from_str(line)
            .map_err(|error| format!("Podman 容器列表不是合法 JSON：{error}"))?;
        if let Some(item) = parse_container(&value) {
            items.push(item);
        }
    }
    Ok(items)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::{CommandOutput, RecordingExecutor};

    fn podman_version() -> CommandOutput {
        CommandOutput::with_stdout("4.3.1")
    }

    fn podman_info() -> CommandOutput {
        CommandOutput::with_stdout("true")
    }

    fn sample_ps() -> &'static str {
        r#"[
  {
    "Id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "Names": ["jellyfin"],
    "Image": "docker.io/jellyfin/jellyfin:latest",
    "State": "running",
    "Status": "Up 2 hours",
    "Ports": [{"host_ip":"0.0.0.0","host_port":8096,"container_port":8096,"protocol":"tcp","range":1}],
    "Labels": {"ovonas.managed":"true","ovonas.app":"jellyfin"},
    "Created": 1760000000
  },
  {
    "Id": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    "Names": ["external"],
    "Image": "alpine:latest",
    "State": "exited",
    "Status": "Exited (0)",
    "Ports": [],
    "Labels": null,
    "CreatedAt": "2026-12-20 10:00:00 +0800 CST"
  }
]"#
    }

    #[test]
    fn parses_podman_json_array_and_marks_managed() {
        let items = parse_ps(sample_ps()).expect("解析");
        assert_eq!(items.len(), 2);
        assert!(items[0].managed);
        assert_eq!(items[0].app_id.as_deref(), Some("jellyfin"));
        assert_eq!(items[0].ports, vec!["0.0.0.0:8096->8096/tcp"]);
        assert!(
            items[0]
                .created_at
                .as_deref()
                .is_some_and(|v| v.starts_with("2025-"))
        );
        assert!(!items[1].managed);
        assert_eq!(items[1].state, "exited");
    }

    #[test]
    fn parses_line_delimited_and_string_labels() {
        let text = "{\"Id\":\"cccc\",\"Names\":[\"x\"],\"Labels\":\"ovonas.managed=true, ovonas.app=foo\",\"State\":\"running\"}\n";
        let items = parse_ps(text).expect("解析");
        assert_eq!(items.len(), 1);
        assert!(items[0].managed);
        assert_eq!(items[0].app_id.as_deref(), Some("foo"));
    }

    #[test]
    fn parses_podman_images_for_both_versions() {
        let text = r#"[
          {"Id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","RepoTags":["localhost/demo:latest"],"Size":2397251,"Created":1760000000},
          {"Id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","Names":["docker.io/library/alpine:3.20"],"Size":"7340032","Created":1760000100},
          {"Id":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","RepoTags":null,"Size":0}
        ]"#;
        let images = parse_images(text).expect("解析镜像");
        assert_eq!(images.len(), 3);
        assert_eq!(images[0].tags, vec!["localhost/demo:latest"]);
        assert_eq!(images[0].size_bytes, Some(2397251));
        assert_eq!(images[1].tags, vec!["docker.io/library/alpine:3.20"]);
        assert_eq!(images[1].size_bytes, Some(7340032));
        assert!(images[2].tags.is_empty());
    }

    #[test]
    fn parses_empty_and_rejects_garbage() {
        assert!(parse_ps("   ").expect("空输出").is_empty());
        assert!(parse_ps("not json").is_err());
    }

    #[tokio::test]
    async fn status_reports_rootless_podman_and_never_docker() {
        let executor = RecordingExecutor::with_outputs([
            podman_version(),
            podman_info(),
            CommandOutput::failure(1, "podman-compose missing"),
        ]);
        let user = PreparedUser {
            user_id: 1,
            host_username: "tc191".to_owned(),
            uid: 10000,
            gid: 10000,
            home: PathBuf::from("/var/lib/ovonas-runtime/10000"),
            runtime_dir: PathBuf::from("/run/ovonas-runtime/10000"),
        };
        let status = status(&executor, &user).await;
        assert_eq!(status.runtime.as_deref(), Some("podman"));
        assert!(status.installed);
        assert!(status.running);
        assert_eq!(status.mode.as_deref(), Some("rootless"));
        assert_eq!(status.uid, Some(10000));
        assert!(status.socket_path.is_none());
        assert_eq!(status.compose.as_ref().map(|c| c.installed), Some(false));
        assert!(
            executor
                .calls()
                .iter()
                .all(|call| call.spec.program == "podman" || call.spec.program == "podman-compose")
        );
    }

    #[tokio::test]
    async fn status_reports_missing_podman() {
        let executor = RecordingExecutor::with_outputs([CommandOutput {
            exit_code: None,
            success: false,
            stdout: String::new(),
            stderr: "No such file or directory".to_owned(),
            duration: Duration::ZERO,
            timed_out: false,
        }]);
        let user = PreparedUser {
            user_id: 1,
            host_username: "tc191".to_owned(),
            uid: 10000,
            gid: 10000,
            home: PathBuf::from("/tmp/home"),
            runtime_dir: PathBuf::from("/tmp/run"),
        };
        let status = status(&executor, &user).await;
        assert!(!status.installed);
        assert!(!status.running);
        assert!(status.message.is_some());
    }

    #[tokio::test]
    async fn rejects_rootful_info() {
        let executor = RecordingExecutor::with_outputs([
            podman_version(),
            CommandOutput::with_stdout("false"),
            CommandOutput::failure(1, ""),
        ]);
        let user = PreparedUser {
            user_id: 1,
            host_username: "tc191".to_owned(),
            uid: 10000,
            gid: 10000,
            home: PathBuf::from("/tmp/home"),
            runtime_dir: PathBuf::from("/tmp/run"),
        };
        let status = status(&executor, &user).await;
        assert!(status.installed);
        assert!(!status.running);
        assert!(status.message.unwrap_or_default().contains("rootless"));
    }

    #[tokio::test]
    async fn list_parses_ps_output_and_maps_errors() {
        let executor = RecordingExecutor::with_outputs([CommandOutput::with_stdout(sample_ps())]);
        let user = PreparedUser {
            user_id: 1,
            host_username: "tc191".to_owned(),
            uid: 10000,
            gid: 10000,
            home: PathBuf::from("/tmp/home"),
            runtime_dir: PathBuf::from("/tmp/run"),
        };
        let list = list_containers(&executor, &user).await.expect("列表");
        assert_eq!(list.items.len(), 2);
        assert!(list.items[0].managed);
    }

    #[test]
    fn managed_container_action_state_rules() {
        let mut container = ContainerInfo {
            id: "a".repeat(64),
            name: "app".to_owned(),
            image: "img".to_owned(),
            state: "running".to_owned(),
            status: None,
            ports: vec![],
            app_id: None,
            managed: true,
            created_at: None,
        };
        assert!(check_action_target(&container, ContainerAction::Start).is_err());
        assert!(check_action_target(&container, ContainerAction::Stop).is_ok());
        assert!(check_action_target(&container, ContainerAction::Remove).is_err());
        container.state = "exited".to_owned();
        assert!(check_action_target(&container, ContainerAction::Start).is_ok());
        assert!(check_action_target(&container, ContainerAction::Remove).is_ok());
        container.managed = false;
        assert!(check_action_target(&container, ContainerAction::Start).is_err());
    }

    #[test]
    fn subid_file_allocates_without_overlap_and_preserves_entries() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("subuid");
        std::fs::write(&path, "tc191:296608:65536\n# comment\n").expect("write");
        ensure_subid_file(&path, "alice").expect("分配");
        let text = std::fs::read_to_string(&path).expect("read");
        assert!(text.contains("tc191:296608:65536"));
        assert!(text.contains("alice:100000:65536"));
        // 幂等：再次调用不再追加。
        ensure_subid_file(&path, "alice").expect("幂等");
        let text2 = std::fs::read_to_string(&path).expect("read");
        assert_eq!(text.matches("alice:").count(), 1);
        assert_eq!(text2, text);
    }

    #[test]
    fn subid_file_avoids_existing_overlap() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("subuid");
        std::fs::write(&path, "other:100000:65536\n").expect("write");
        ensure_subid_file(&path, "alice").expect("分配");
        let text = std::fs::read_to_string(&path).expect("read");
        assert!(text.contains("alice:165536:65536"), "{text}");
    }

    #[test]
    fn subid_file_rejects_symlink() {
        let dir = tempfile::tempdir().expect("tempdir");
        let target = dir.path().join("real");
        std::fs::write(&target, "x:1:1\n").expect("write");
        let link = dir.path().join("subuid");
        std::os::unix::fs::symlink(&target, &link).expect("symlink");
        assert!(ensure_subid_file(&link, "alice").is_err());
    }
}
