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

use std::fs::File;
use std::io::{Read as _, Write as _};
use std::os::fd::AsFd as _;
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{DateTime, Utc};
use nix::dir::Dir;
use nix::fcntl::{AtFlags, OFlag, openat};
use nix::sys::stat::{Mode, SFlag, fstat, fstatat};
use nix::unistd::{Uid, User, getegid, geteuid};
use ovonas_common::config::RuntimeConfig;
use ovonas_common::error::{Problem, codes};
use ovonas_common::rpc::{
    AutostartOutcome, ComposeAction, ComposeOutcome, ComposeProject, ComposeProjectList,
    ComposeStatus, ContainerAction, ContainerInfo, ContainerList, ContainerLogs, ContainerStats,
    ImagePullOutcome, NetworkAction, NetworkOutcome, ProxySettingsInput, ProxySettingsView,
    RuntimeContainerCreateParams, RuntimeContainerCreated, RuntimeImageInfo, RuntimeImageList,
    RuntimeNetwork, RuntimeNetworkList, RuntimePreferences, RuntimeStatus, is_valid_container_id,
    is_valid_image_id,
};
use ovonas_storage::CommandSpec;
use serde::{Deserialize, Serialize};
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

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct StoredProxy {
    #[serde(default)]
    enabled: bool,
    #[serde(default)]
    server: String,
    #[serde(default)]
    username: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    no_proxy: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredPrefs {
    #[serde(default)]
    mirrors: Vec<String>,
    #[serde(default)]
    proxy: StoredProxy,
    #[serde(default = "default_true")]
    service_enabled: bool,
    #[serde(default)]
    auto_start: bool,
    /// 选中的 ovoNAS 存储池 UUID；None 表示系统默认位置。
    #[serde(default)]
    storage_pool_id: Option<String>,
    /// 存储池挂载根路径（由 Helper 校验后保存）。
    #[serde(default)]
    storage_pool_root: Option<String>,
}

impl Default for StoredPrefs {
    fn default() -> Self {
        Self {
            mirrors: Vec::new(),
            proxy: StoredProxy::default(),
            service_enabled: true,
            auto_start: false,
            storage_pool_id: None,
            storage_pool_root: None,
        }
    }
}

fn percent_encode(value: &str) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

impl StoredPrefs {
    fn proxy_url(&self) -> Option<String> {
        if !self.proxy.enabled || self.proxy.server.trim().is_empty() {
            return None;
        }
        let server = self.proxy.server.trim().trim_end_matches('/');
        let (scheme, rest) = server.split_once("://")?;
        if self.proxy.username.is_empty() {
            return Some(format!("{scheme}://{rest}"));
        }
        Some(format!(
            "{scheme}://{}:{}@{rest}",
            percent_encode(&self.proxy.username),
            percent_encode(&self.proxy.password)
        ))
    }

    fn env(&self, registries_conf: Option<&Path>) -> Vec<(String, String)> {
        let mut env = Vec::new();
        if let Some(url) = self.proxy_url() {
            for key in ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"] {
                env.push((key.to_owned(), url.clone()));
            }
            let no_proxy = self
                .proxy
                .no_proxy
                .iter()
                .map(|item| item.trim())
                .filter(|item| !item.is_empty())
                .collect::<Vec<_>>()
                .join(",");
            if !no_proxy.is_empty() {
                env.push(("NO_PROXY".to_owned(), no_proxy.clone()));
                env.push(("no_proxy".to_owned(), no_proxy));
            }
        }
        if let Some(path) = registries_conf {
            env.push((
                "CONTAINERS_REGISTRIES_CONF".to_owned(),
                path.display().to_string(),
            ));
        }
        env
    }

    fn view(&self, storage_path: &Path) -> RuntimePreferences {
        RuntimePreferences {
            mirrors: self.mirrors.clone(),
            proxy: ProxySettingsView {
                enabled: self.proxy.enabled,
                server: self.proxy.server.clone(),
                username: self.proxy.username.clone(),
                has_password: !self.proxy.password.is_empty(),
                no_proxy: self.proxy.no_proxy.clone(),
            },
            service_enabled: self.service_enabled,
            auto_start: self.auto_start,
            storage_pool_id: self.storage_pool_id.clone(),
            storage_path: Some(storage_path.display().to_string()),
        }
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
    prefs: StoredPrefs,
    privileged: bool,
    /// 选中的存储空间不可用时记录原因（偏好类操作仍可读取/切换）。
    storage_error: Option<String>,
}

impl PreparedUser {
    #[must_use]
    pub fn data_home(&self) -> PathBuf {
        if let Some(root) = &self.prefs.storage_pool_root {
            Path::new(root)
                .join(".ovonas/runtime")
                .join(self.uid.to_string())
        } else {
            self.home.join(".local/share")
        }
    }

    #[must_use]
    pub fn storage_path(&self) -> PathBuf {
        self.data_home().join("containers/storage")
    }

    #[must_use]
    pub fn storage_error(&self) -> Option<&str> {
        self.storage_error.as_deref()
    }

    #[must_use]
    pub fn preferences_view(&self) -> RuntimePreferences {
        self.prefs.view(&self.storage_path())
    }

    pub fn ensure_service_enabled(&self) -> Result<(), Problem> {
        if self.prefs.service_enabled {
            Ok(())
        } else {
            Err(Problem::new(
                codes::RUNTIME_DISABLED,
                "当前用户的容器管理服务已停用，请先在概览页启用",
            ))
        }
    }

    #[must_use]
    pub fn auto_start_enabled(&self) -> bool {
        self.prefs.auto_start
    }

    #[must_use]
    pub fn is_service_enabled(&self) -> bool {
        self.prefs.service_enabled
    }

    /// 构造给受控执行器使用的用户上下文。
    #[must_use]
    pub fn context(&self, max_output: Option<usize>) -> CommandContext {
        let data_home = self.data_home();
        let config_home = self.home.join(".config");
        let cache_home = self.home.join(".cache");
        let registries = self.home.join(".config/ovonas/registries.conf");
        let registries_conf = registries.is_file().then_some(registries);
        let mut env = vec![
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
        ];
        env.extend(self.prefs.env(registries_conf.as_deref()));
        CommandContext {
            uid: Some(self.uid),
            gid: Some(self.gid),
            env,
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
        self.prepare_internal(identity, user_id, true)
    }

    /// 偏好设置与存储位置切换使用：即使当前所选存储空间临时不可用也允许读取和修改设置。
    pub fn prepare_lenient(
        &self,
        identity: &IdentityMap,
        user_id: i64,
    ) -> Result<PreparedUser, Problem> {
        self.prepare_internal(identity, user_id, false)
    }

    fn prepare_internal(
        &self,
        identity: &IdentityMap,
        user_id: i64,
        require_storage: bool,
    ) -> Result<PreparedUser, Problem> {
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
        let prefs = self.load_prefs(entry.uid)?;
        let mut storage_error = None;
        if let Some(root) = prefs.storage_pool_root.as_deref() {
            if let Err(problem) = ensure_selected_storage(root, entry.uid, entry.gid, is_root) {
                if require_storage {
                    return Err(problem);
                }
                storage_error = Some(problem_text(&problem));
            }
        }

        Ok(PreparedUser {
            user_id,
            host_username,
            uid: entry.uid,
            gid: entry.gid,
            home,
            runtime_dir,
            prefs,
            privileged: is_root,
            storage_error,
        })
    }

    fn prefs_path(&self, uid: u32) -> PathBuf {
        self.state_dir.join("prefs").join(format!("{uid}.json"))
    }

    fn ensure_prefs_dir(&self) -> Result<(), Problem> {
        let dir = self.state_dir.join("prefs");
        ensure_root_dir(&self.state_dir)?;
        match std::fs::symlink_metadata(&dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(Problem::new(
                        codes::RUNTIME_ROOTLESS_SETUP,
                        "偏好设置目录必须是普通目录",
                    ));
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                std::fs::create_dir(&dir).map_err(|error| {
                    Problem::new(codes::RUNTIME_ROOTLESS_SETUP, "创建偏好设置目录失败")
                        .with_detail(error.to_string())
                })?;
            }
            Err(error) => {
                return Err(
                    Problem::new(codes::RUNTIME_ROOTLESS_SETUP, "读取偏好设置目录失败")
                        .with_detail(error.to_string()),
                );
            }
        }
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).map_err(
            |error| {
                Problem::new(codes::RUNTIME_ROOTLESS_SETUP, "设置偏好设置目录权限失败")
                    .with_detail(error.to_string())
            },
        )?;
        Ok(())
    }

    fn load_prefs(&self, uid: u32) -> Result<StoredPrefs, Problem> {
        let path = self.prefs_path(uid);
        match std::fs::symlink_metadata(&path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                    return Err(Problem::new(
                        codes::RUNTIME_ROOTLESS_SETUP,
                        "偏好设置文件必须是普通文件",
                    )
                    .with_detail(path.display().to_string()));
                }
                let mut options = std::fs::OpenOptions::new();
                options.read(true).custom_flags(O_NOFOLLOW);
                let mut file = options.open(&path).map_err(|error| {
                    Problem::new(codes::RUNTIME_ROOTLESS_SETUP, "打开偏好设置失败")
                        .with_detail(error.to_string())
                })?;
                let mut text = String::new();
                file.read_to_string(&mut text).map_err(|error| {
                    Problem::new(codes::RUNTIME_ROOTLESS_SETUP, "读取偏好设置失败")
                        .with_detail(error.to_string())
                })?;
                serde_json::from_str(&text).map_err(|error| {
                    Problem::new(codes::RUNTIME_ROOTLESS_SETUP, "偏好设置文件损坏")
                        .with_detail(error.to_string())
                })
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                Ok(StoredPrefs::default())
            }
            Err(error) => Err(
                Problem::new(codes::RUNTIME_ROOTLESS_SETUP, "读取偏好设置属性失败")
                    .with_detail(error.to_string()),
            ),
        }
    }

    fn save_prefs(&self, uid: u32, prefs: &StoredPrefs) -> Result<(), Problem> {
        self.ensure_prefs_dir()?;
        let path = self.prefs_path(uid);
        let text = serde_json::to_vec_pretty(prefs).map_err(|error| {
            Problem::new(codes::RUNTIME_ROOTLESS_SETUP, "序列化偏好设置失败")
                .with_detail(error.to_string())
        })?;
        let temp = path.with_file_name(format!(".{}.tmp.{}", uid, uuid::Uuid::new_v4().simple()));
        let result = (|| -> std::io::Result<()> {
            let mut options = std::fs::OpenOptions::new();
            options.create_new(true).write(true).mode(0o600);
            let mut file = options.open(&temp)?;
            file.write_all(&text)?;
            file.sync_all()?;
            std::fs::rename(&temp, &path)?;
            Ok(())
        })();
        if let Err(error) = result {
            let _ = std::fs::remove_file(&temp);
            return Err(
                Problem::new(codes::RUNTIME_ROOTLESS_SETUP, "写入偏好设置失败")
                    .with_detail(error.to_string()),
            );
        }
        Ok(())
    }

    pub fn preferences(
        &self,
        identity: &IdentityMap,
        user_id: i64,
    ) -> Result<RuntimePreferences, Problem> {
        Ok(self.prepare_lenient(identity, user_id)?.preferences_view())
    }

    pub fn update_mirrors(
        &self,
        identity: &IdentityMap,
        user_id: i64,
        mirrors: Vec<String>,
    ) -> Result<RuntimePreferences, Problem> {
        let mut user = self.prepare_lenient(identity, user_id)?;
        let mut normalized = Vec::new();
        for raw in mirrors {
            let value = raw.trim().trim_end_matches('/').to_owned();
            if value.is_empty() {
                continue;
            }
            if normalized.len() >= 10 {
                return Err(Problem::new(codes::VALIDATION, "加速源最多 10 个"));
            }
            if value.len() > 512
                || value
                    .chars()
                    .any(|ch| ch.is_whitespace() || ch.is_control())
                || !(value.starts_with("http://") || value.starts_with("https://"))
            {
                return Err(Problem::new(
                    codes::VALIDATION,
                    "加速源 URL 必须是 http:// 或 https:// 且不含空白",
                )
                .with_detail(value));
            }
            normalized.push(value);
        }
        write_registries_conf(&user, &normalized)?;
        user.prefs.mirrors = normalized;
        self.save_prefs(user.uid, &user.prefs)?;
        Ok(user.preferences_view())
    }

    pub fn update_proxy(
        &self,
        identity: &IdentityMap,
        user_id: i64,
        input: ProxySettingsInput,
    ) -> Result<RuntimePreferences, Problem> {
        let mut user = self.prepare_lenient(identity, user_id)?;
        let server = input.server.trim().trim_end_matches('/').to_owned();
        if input.enabled
            && (server.is_empty()
                || server.len() > 512
                || server
                    .chars()
                    .any(|ch| ch.is_whitespace() || ch.is_control())
                || !(server.starts_with("http://") || server.starts_with("https://")))
        {
            return Err(Problem::new(
                codes::VALIDATION,
                "代理服务器必须是 http:// 或 https:// 地址且不含空白",
            ));
        }
        if input.username.len() > 256
            || input.username.chars().any(|ch| ch.is_control())
            || server.len() > 512
            || server.chars().any(|ch| ch.is_control())
        {
            return Err(Problem::new(codes::VALIDATION, "代理配置包含非法字符"));
        }
        let mut no_proxy = Vec::new();
        for item in input.no_proxy {
            let value = item.trim().to_owned();
            if value.is_empty() {
                continue;
            }
            if no_proxy.len() >= 128
                || value.len() > 255
                || value
                    .chars()
                    .any(|ch| ch.is_whitespace() || ch.is_control())
            {
                return Err(Problem::new(
                    codes::VALIDATION,
                    "不代理域名列表包含非法条目",
                ));
            }
            no_proxy.push(value);
        }
        user.prefs.proxy.enabled = input.enabled;
        user.prefs.proxy.server = server;
        user.prefs.proxy.username = input.username.trim().to_owned();
        if let Some(password) = input.password {
            if password.expose().len() > 512 || password.expose().chars().any(|ch| ch.is_control())
            {
                return Err(Problem::new(codes::VALIDATION, "代理密码包含非法字符"));
            }
            user.prefs.proxy.password = password.expose().to_owned();
        }
        user.prefs.proxy.no_proxy = no_proxy;
        self.save_prefs(user.uid, &user.prefs)?;
        Ok(user.preferences_view())
    }

    pub fn update_service(
        &self,
        identity: &IdentityMap,
        user_id: i64,
        service_enabled: bool,
        auto_start: bool,
    ) -> Result<RuntimePreferences, Problem> {
        let mut user = self.prepare_lenient(identity, user_id)?;
        user.prefs.service_enabled = service_enabled;
        user.prefs.auto_start = auto_start;
        self.save_prefs(user.uid, &user.prefs)?;
        Ok(user.preferences_view())
    }

    /// 切换当前用户的 Podman 数据存储位置（系统默认或某个已挂载存储池）。
    ///
    /// 已有容器/镜像数据会在停止容器后通过受控用户态 `cp -a` 迁移到新位置；
    /// 目标已有数据时拒绝覆盖。迁移成功后写入用户态 `storage.conf` 并清理旧数据副本。
    #[allow(clippy::too_many_arguments)]
    pub async fn update_storage(
        &self,
        executor: &dyn CommandExecutor,
        identity: &IdentityMap,
        user_id: i64,
        storage_pool_id: Option<String>,
        mount_path: Option<String>,
    ) -> Result<RuntimePreferences, Problem> {
        let mut user = self.prepare_lenient(identity, user_id)?;
        let new_pool_id = storage_pool_id
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_owned);
        if let Some(id) = &new_pool_id {
            if id.len() > 128
                || !id
                    .chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.'))
            {
                return Err(Problem::new(codes::VALIDATION, "存储池标识不合法"));
            }
        }
        let new_root = match (&new_pool_id, mount_path.as_deref()) {
            (None, None) => None,
            (Some(_), Some(raw)) => Some(validate_storage_mount_path(raw)?),
            _ => {
                return Err(Problem::new(
                    codes::VALIDATION,
                    "存储池 ID 与挂载路径必须同时提供或同时为空",
                ));
            }
        };
        if let Some(root) = new_root.as_deref() {
            ensure_selected_storage(root, user.uid, user.gid, user.privileged)?;
        }
        let target_storage = match new_root.as_deref() {
            Some(root) => Path::new(root)
                .join(".ovonas/runtime")
                .join(user.uid.to_string())
                .join("containers/storage"),
            None => ensure_default_containers_dir(&user)?.join("storage"),
        };
        let target_data_home = target_storage
            .parent()
            .and_then(Path::parent)
            .map(Path::to_path_buf)
            .ok_or_else(|| Problem::new(codes::RUNTIME_ROOTLESS_SETUP, "目标存储路径缺少父目录"))?;
        let old_storage = user.storage_path();
        let target_cleanup_root = match new_root.as_deref() {
            Some(root) => PathBuf::from(root),
            None => user.home.clone(),
        };
        let target_cleanup_components = storage_cleanup_components(user.uid, new_root.is_some());
        let old_pool_root = user.prefs.storage_pool_root.clone();
        let old_cleanup_root = match old_pool_root.as_deref() {
            Some(root) => PathBuf::from(root),
            None => user.home.clone(),
        };
        let old_cleanup_components = storage_cleanup_components(user.uid, old_pool_root.is_some());
        // 旧存储位于池内时，只有该池根仍是当前挂载点才允许清理；防止卸载/换挂后误删同路径文件系统。
        let old_cleanup_allowed = match old_pool_root.as_deref() {
            Some(root) => !user.privileged || is_mount_point(root),
            None => true,
        };
        let unchanged = user.prefs.storage_pool_id == new_pool_id
            && user.prefs.storage_pool_root == new_root
            && target_storage == old_storage;
        if unchanged {
            if new_root.is_some() {
                write_storage_conf(
                    &user,
                    &target_storage,
                    detect_storage_driver(&target_storage),
                )?;
            } else {
                remove_storage_conf(&user)?;
            }
            return Ok(user.preferences_view());
        }

        let old_exists = user.storage_error.is_none() && is_real_dir(&old_storage)?;
        let mut driver = if old_exists {
            detect_storage_driver(&old_storage)
        } else if is_real_dir(&target_storage)? {
            detect_storage_driver(&target_storage)
        } else {
            "overlay"
        };
        if old_exists && old_storage != target_storage {
            if !target_storage.exists() {
                // 目标尚未创建，由 cp 创建。
            } else if target_storage.is_dir() && dir_is_empty(&target_storage)? {
                remove_storage_path_no_follow(&target_cleanup_root, &target_cleanup_components)
                    .map_err(|problem| {
                        Problem::new(codes::RUNTIME_ROOTLESS_SETUP, "清理空目标目录失败")
                            .with_detail(problem_text(&problem))
                    })?;
            } else {
                return Err(
                    Problem::new(codes::CONFLICT, "目标存储位置已有容器数据，无法覆盖")
                        .with_detail(target_storage.display().to_string()),
                );
            }
            stop_all_containers(executor, &user).await?;
            // 等待所有容器真正进入停止态后再复制，避免复制到 stopping 中间状态。
            let mut all_stopped = false;
            for _ in 0..20 {
                if let Ok(list) = list_containers_raw(executor, &user).await {
                    if !list.items.iter().any(|item| {
                        matches!(
                            item.state.as_str(),
                            "running" | "stopping" | "restarting" | "paused"
                        )
                    }) {
                        all_stopped = true;
                        break;
                    }
                }
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
            if !all_stopped {
                return Err(Problem::new(
                    codes::RUNTIME_COMMAND_FAILED,
                    "等待用户态容器停止超时，已中止存储迁移",
                ));
            }
            let context = user.context(None);
            let Some(output) = run_user(
                executor,
                &context,
                "cp",
                &[
                    "-a",
                    "--",
                    &old_storage.display().to_string(),
                    &target_storage.display().to_string(),
                ],
                Duration::from_secs(900),
            )
            .await
            else {
                return Err(Problem::new(
                    codes::RUNTIME_COMMAND_FAILED,
                    "迁移容器存储数据失败（无法执行 cp）",
                ));
            };
            if !output.success {
                let _ =
                    remove_storage_path_no_follow(&target_cleanup_root, &target_cleanup_components);
                return Err(
                    Problem::new(codes::RUNTIME_COMMAND_FAILED, "迁移容器存储数据失败")
                        .with_detail(short_detail(if output.stderr.trim().is_empty() {
                            &output.stdout
                        } else {
                            &output.stderr
                        })),
                );
            }
            if !is_real_dir(&target_storage)? {
                return Err(Problem::new(
                    codes::RUNTIME_ROOTLESS_SETUP,
                    "迁移后的目标存储目录不存在或不是普通目录",
                )
                .with_detail(target_storage.display().to_string()));
            }
            driver = detect_storage_driver(&target_storage);
        }

        if new_root.is_some() {
            write_storage_conf(&user, &target_storage, driver)?;
        } else {
            remove_storage_conf(&user)?;
        }
        user.prefs.storage_pool_id = new_pool_id;
        user.prefs.storage_pool_root = new_root;
        self.save_prefs(user.uid, &user.prefs)?;
        // 迁移成功后清理旧位置副本，避免磁盘重复占用；失败不影响已切换的新位置。
        if old_exists && old_storage != target_storage && old_storage != target_data_home {
            if !old_cleanup_allowed {
                tracing::warn!("旧存储空间已不再挂载，跳过旧容器存储目录清理");
            } else if let Err(error) =
                remove_storage_path_no_follow(&old_cleanup_root, &old_cleanup_components)
            {
                tracing::warn!(%error, "清理旧容器存储目录失败（已切换新位置）");
            }
        }
        Ok(user.preferences_view())
    }

    pub fn current_service_enabled(
        &self,
        identity: &IdentityMap,
        user_id: i64,
    ) -> Result<bool, Problem> {
        Ok(self
            .prepare_lenient(identity, user_id)?
            .prefs
            .service_enabled)
    }
}

fn read_stored_prefs_file(path: &Path) -> Result<Option<StoredPrefs>, Problem> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(Problem::new(
                    codes::RUNTIME_ROOTLESS_SETUP,
                    "偏好设置文件必须是普通文件",
                )
                .with_detail(path.display().to_string()));
            }
            let mut options = std::fs::OpenOptions::new();
            options.read(true).custom_flags(O_NOFOLLOW);
            let mut file = options.open(path).map_err(|error| {
                Problem::new(codes::RUNTIME_ROOTLESS_SETUP, "打开偏好设置失败")
                    .with_detail(error.to_string())
            })?;
            let mut text = String::new();
            file.read_to_string(&mut text).map_err(|error| {
                Problem::new(codes::RUNTIME_ROOTLESS_SETUP, "读取偏好设置失败")
                    .with_detail(error.to_string())
            })?;
            let prefs = serde_json::from_str(&text).map_err(|error| {
                Problem::new(codes::RUNTIME_ROOTLESS_SETUP, "偏好设置文件损坏")
                    .with_detail(error.to_string())
            })?;
            Ok(Some(prefs))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(
            Problem::new(codes::RUNTIME_ROOTLESS_SETUP, "读取偏好设置属性失败")
                .with_detail(error.to_string()),
        ),
    }
}

fn problem_text(problem: &Problem) -> String {
    problem
        .detail
        .clone()
        .unwrap_or_else(|| problem.message.clone())
}

fn is_real_dir(path: &Path) -> Result<bool, Problem> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(Problem::new(
                    codes::RUNTIME_ROOTLESS_SETUP,
                    "运行时存储路径必须是普通目录（拒绝符号链接/文件）",
                )
                .with_detail(path.display().to_string()));
            }
            Ok(true)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(
            Problem::new(codes::RUNTIME_ROOTLESS_SETUP, "读取运行时存储路径失败")
                .with_detail(format!("{}: {error}", path.display())),
        ),
    }
}

fn runtime_cleanup_error(message: &str, error: impl std::fmt::Display) -> Problem {
    Problem::new(codes::RUNTIME_ROOTLESS_SETUP, message).with_detail(error.to_string())
}

/// 基于受信目录 fd 递归删除，不跟随任何符号链接，也拒绝进入嵌套挂载点。
fn remove_runtime_tree_at(parent: &File, name: &str, depth: u32) -> Result<bool, Problem> {
    if depth > 64 {
        return Err(Problem::new(
            codes::RUNTIME_ROOTLESS_SETUP,
            "运行时待清理目录嵌套过深",
        ));
    }
    let parent_dev = fstat(parent.as_fd())
        .map_err(|error| runtime_cleanup_error("检查待清理父目录失败", error))?
        .st_dev;
    let parent_mnt = crate::paths::mount_id_fd(parent)
        .map_err(|error| runtime_cleanup_error("读取待清理父目录挂载点失败", error))?;
    let stat = match fstatat(parent.as_fd(), name, AtFlags::AT_SYMLINK_NOFOLLOW) {
        Ok(stat) => stat,
        Err(nix::Error::ENOENT) => return Ok(false),
        Err(error) => return Err(runtime_cleanup_error("检查待清理路径失败", error)),
    };
    if stat.st_dev != parent_dev {
        return Err(Problem::new(
            codes::RUNTIME_ROOTLESS_SETUP,
            "待清理路径包含挂载点，拒绝递归删除",
        )
        .with_detail(name.to_owned()));
    }
    if let Some(parent_mnt) = parent_mnt {
        if let Some(child_mnt) = crate::paths::mount_id_at(parent, name)
            .map_err(|error| runtime_cleanup_error("读取待清理路径挂载点失败", error))?
            && child_mnt != parent_mnt
        {
            return Err(Problem::new(
                codes::RUNTIME_ROOTLESS_SETUP,
                "待清理路径包含挂载点，拒绝递归删除",
            )
            .with_detail(name.to_owned()));
        }
    }
    if SFlag::from_bits_truncate(stat.st_mode) == SFlag::S_IFDIR {
        let fd = match openat(
            parent.as_fd(),
            name,
            OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(nix::Error::ENOENT) => return Ok(false),
            Err(error) => return Err(runtime_cleanup_error("打开待清理目录失败", error)),
        };
        let dir = File::from(fd);
        let mut children = Vec::new();
        {
            let cloned: std::os::fd::OwnedFd = dir
                .try_clone()
                .map_err(|error| runtime_cleanup_error("复制待清理目录 fd 失败", error))?
                .into();
            let mut iter = Dir::from_fd(cloned)
                .map_err(|error| runtime_cleanup_error("读取待清理目录失败", error))?;
            for item in iter.iter() {
                let item =
                    item.map_err(|error| runtime_cleanup_error("读取待清理目录项失败", error))?;
                let child = item.file_name().to_string_lossy().into_owned();
                if child != "." && child != ".." {
                    children.push(child);
                }
            }
        }
        for child in children {
            remove_runtime_tree_at(&dir, &child, depth + 1)?;
        }
        drop(dir);
        match nix::unistd::unlinkat(parent.as_fd(), name, nix::unistd::UnlinkatFlags::RemoveDir) {
            Ok(()) => Ok(true),
            Err(nix::Error::ENOENT) => Ok(false),
            Err(error) => Err(runtime_cleanup_error("删除运行时目录失败", error)),
        }
    } else {
        match nix::unistd::unlinkat(
            parent.as_fd(),
            name,
            nix::unistd::UnlinkatFlags::NoRemoveDir,
        ) {
            Ok(()) => Ok(true),
            Err(nix::Error::ENOENT) => Ok(false),
            Err(error) => Err(runtime_cleanup_error("删除运行时文件失败", error)),
        }
    }
}

/// 从受信根目录逐级 `openat(O_NOFOLLOW)` 后删除指定路径；拒绝任何中间/末级符号链接。
fn remove_runtime_relative(base: &Path, components: &[&str]) -> Result<bool, Problem> {
    let Some((last, parents)) = components.split_last() else {
        return Err(Problem::new(
            codes::RUNTIME_ROOTLESS_SETUP,
            "待清理路径不能为空",
        ));
    };
    for component in components {
        if component.is_empty()
            || *component == "."
            || *component == ".."
            || component.contains('/')
        {
            return Err(Problem::new(
                codes::RUNTIME_ROOTLESS_SETUP,
                "待清理路径包含非法组件",
            ));
        }
    }
    let base_text = base.to_str().ok_or_else(|| {
        Problem::new(
            codes::RUNTIME_ROOTLESS_SETUP,
            "受信根目录路径不是合法 UTF-8",
        )
        .with_detail(base.display().to_string())
    })?;
    let Some(base_fd) = crate::paths::open_dir_nofollow_optional(base_text).map_err(|problem| {
        Problem::new(
            codes::RUNTIME_ROOTLESS_SETUP,
            "打开受信根目录失败（拒绝符号链接）",
        )
        .with_detail(problem_text(&problem))
    })?
    else {
        return Ok(false);
    };
    let base_mnt = crate::paths::mount_id_fd(&base_fd)
        .map_err(|error| runtime_cleanup_error("读取受信根目录挂载点失败", error))?;
    let mut dir = base_fd;
    for component in parents {
        let fd = match openat(
            dir.as_fd(),
            *component,
            OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(nix::Error::ENOENT) => return Ok(false),
            Err(error) => {
                return Err(runtime_cleanup_error(
                    "打开中间目录失败（拒绝符号链接）",
                    error,
                ));
            }
        };
        dir = File::from(fd);
        if let Some(base_mnt) = base_mnt {
            if let Some(current_mnt) = crate::paths::mount_id_fd(&dir)
                .map_err(|error| runtime_cleanup_error("读取中间目录挂载点失败", error))?
                && current_mnt != base_mnt
            {
                return Err(Problem::new(
                    codes::RUNTIME_ROOTLESS_SETUP,
                    "待清理路径跨越挂载点，拒绝删除",
                )
                .with_detail(components.join("/")));
            }
        }
    }
    match fstatat(dir.as_fd(), *last, AtFlags::AT_SYMLINK_NOFOLLOW) {
        Ok(stat) => {
            if SFlag::from_bits_truncate(stat.st_mode) == SFlag::S_IFLNK {
                return Err(Problem::new(
                    codes::RUNTIME_ROOTLESS_SETUP,
                    "待清理路径是符号链接，拒绝删除",
                )
                .with_detail(components.join("/")));
            }
        }
        Err(nix::Error::ENOENT) => return Ok(false),
        Err(error) => return Err(runtime_cleanup_error("检查待清理路径失败", error)),
    }
    remove_runtime_tree_at(&dir, last, 0)
}

fn storage_cleanup_components(uid: u32, pool: bool) -> Vec<String> {
    if pool {
        vec![
            ".ovonas".to_owned(),
            "runtime".to_owned(),
            uid.to_string(),
            "containers".to_owned(),
            "storage".to_owned(),
        ]
    } else {
        vec![
            ".local".to_owned(),
            "share".to_owned(),
            "containers".to_owned(),
            "storage".to_owned(),
        ]
    }
}

fn remove_storage_path_no_follow(base: &Path, components: &[String]) -> Result<bool, Problem> {
    let refs: Vec<&str> = components.iter().map(String::as_str).collect();
    remove_runtime_relative(base, &refs)
}

fn dir_is_empty(path: &Path) -> Result<bool, Problem> {
    let mut entries = std::fs::read_dir(path).map_err(|error| {
        Problem::new(codes::RUNTIME_ROOTLESS_SETUP, "读取存储目录失败")
            .with_detail(format!("{}: {error}", path.display()))
    })?;
    Ok(entries.next().is_none())
}

const STORAGE_RESERVED_PREFIXES: &[&str] = &[
    "/proc", "/sys", "/dev", "/boot", "/efi", "/etc", "/usr", "/bin", "/sbin", "/lib", "/lib64",
    "/run", "/home", "/root", "/var", "/opt", "/tmp",
];

fn validate_storage_mount_path(raw: &str) -> Result<String, Problem> {
    if raw.is_empty()
        || raw.len() > 4096
        || !raw.starts_with('/')
        || raw == "/"
        || raw.ends_with('/')
        || raw.contains("//")
        || raw
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control() || matches!(ch, '"' | '\'' | '\\'))
    {
        return Err(
            Problem::new(codes::VALIDATION, "存储空间挂载路径不合法").with_detail(raw.to_owned())
        );
    }
    if raw
        .split('/')
        .skip(1)
        .any(|part| part == "." || part == "..")
    {
        return Err(Problem::new(
            codes::VALIDATION,
            "存储空间挂载路径不允许包含 . 或 ..",
        ));
    }
    for prefix in STORAGE_RESERVED_PREFIXES {
        if raw == *prefix || raw.starts_with(&format!("{prefix}/")) {
            return Err(Problem::new(
                codes::VALIDATION,
                "存储空间挂载路径落在系统保留位置，拒绝使用",
            )
            .with_detail(format!("{raw}（{prefix}）")));
        }
    }
    Ok(raw.to_owned())
}

fn mountinfo_unescape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let bytes = value.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 3 < bytes.len() {
            if let Ok(octal) = std::str::from_utf8(&bytes[i + 1..i + 4]) {
                if let Ok(code) = u8::from_str_radix(octal, 8) {
                    out.push(code as char);
                    i += 4;
                    continue;
                }
            }
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

fn is_mount_point(path: &str) -> bool {
    let Ok(content) = std::fs::read_to_string("/proc/self/mountinfo") else {
        return false;
    };
    content.lines().any(|line| {
        line.split_whitespace()
            .nth(4)
            .is_some_and(|mount| mountinfo_unescape(mount) == path)
    })
}

fn ensure_service_dir(path: &Path, mode: u32, privileged: bool) -> Result<(), Problem> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(Problem::new(
                    codes::RUNTIME_ROOTLESS_SETUP,
                    "存储空间管理目录必须是普通目录（拒绝符号链接/文件）",
                )
                .with_detail(path.display().to_string()));
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir(path).map_err(|error| {
                Problem::new(codes::RUNTIME_ROOTLESS_SETUP, "创建存储空间管理目录失败")
                    .with_detail(format!("{}: {error}", path.display()))
            })?;
        }
        Err(error) => {
            return Err(
                Problem::new(codes::RUNTIME_ROOTLESS_SETUP, "读取存储空间管理目录失败")
                    .with_detail(format!("{}: {error}", path.display())),
            );
        }
    }
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).map_err(|error| {
        Problem::new(
            codes::RUNTIME_ROOTLESS_SETUP,
            "设置存储空间管理目录权限失败",
        )
        .with_detail(format!("{}: {error}", path.display()))
    })?;
    if privileged {
        std::os::unix::fs::chown(path, Some(0), Some(0)).map_err(|error| {
            Problem::new(
                codes::RUNTIME_ROOTLESS_SETUP,
                "设置存储空间管理目录属主失败",
            )
            .with_detail(format!("{}: {error}", path.display()))
        })?;
    }
    Ok(())
}

fn ensure_storage_pool_root(
    root: &str,
    uid: u32,
    gid: u32,
    privileged: bool,
) -> Result<(), Problem> {
    let normalized = validate_storage_mount_path(root)?;
    let root_path = Path::new(&normalized);
    if !is_real_dir(root_path)? {
        return Err(Problem::new(
            codes::RUNTIME_ROOTLESS_SETUP,
            "所选存储空间未挂载或目录不存在",
        )
        .with_detail(root.to_owned()));
    }
    // 从 `/` 起逐级 openat(O_NOFOLLOW)，确保池根中间没有符号链接。
    let _root_fd = crate::paths::open_dir_nofollow(&normalized).map_err(|problem| {
        Problem::new(
            codes::RUNTIME_ROOTLESS_SETUP,
            "存储空间路径包含符号链接或不可访问",
        )
        .with_detail(problem_text(&problem))
    })?;
    if privileged {
        if !is_mount_point(root) {
            return Err(
                Problem::new(codes::RUNTIME_ROOTLESS_SETUP, "所选存储空间当前未挂载")
                    .with_detail(root.to_owned()),
            );
        }
        // rootless Podman 以映射用户身份访问池内隐藏目录；若池根目录没有
        // 其他人执行位，仅补 x（不授予读/写/列目录），避免改动用户文件布局。
        let mode = std::fs::symlink_metadata(root_path)
            .map_err(|error| {
                Problem::new(codes::RUNTIME_ROOTLESS_SETUP, "读取存储空间根目录属性失败")
                    .with_detail(format!("{}: {error}", root_path.display()))
            })?
            .permissions()
            .mode()
            & 0o7777;
        if mode & 0o001 == 0 {
            std::fs::set_permissions(root_path, std::fs::Permissions::from_mode(mode | 0o001))
                .map_err(|error| {
                    Problem::new(
                        codes::RUNTIME_ROOTLESS_SETUP,
                        "设置存储空间目录遍历权限失败",
                    )
                    .with_detail(format!("{}: {error}", root_path.display()))
                })?;
        }
    }
    let base = root_path.join(".ovonas");
    ensure_service_dir(&base, 0o711, privileged)?;
    let runtime = base.join("runtime");
    ensure_service_dir(&runtime, 0o711, privileged)?;
    let user_dir = runtime.join(uid.to_string());
    ensure_user_dir(&user_dir, uid, gid, privileged)?;
    Ok(())
}

fn ensure_selected_storage(
    root: &str,
    uid: u32,
    gid: u32,
    privileged: bool,
) -> Result<(), Problem> {
    ensure_storage_pool_root(root, uid, gid, privileged)?;
    let data_home = Path::new(root)
        .join(".ovonas/runtime")
        .join(uid.to_string());
    ensure_user_dir(&data_home.join("containers"), uid, gid, privileged)?;
    Ok(())
}

fn ensure_default_containers_dir(user: &PreparedUser) -> Result<PathBuf, Problem> {
    let dir = user.home.join(".local/share/containers");
    ensure_user_dir(&dir, user.uid, user.gid, user.privileged)?;
    Ok(dir)
}

fn detect_storage_driver(storage: &Path) -> &'static str {
    if storage.join("vfs").is_dir() || storage.join("vfs-images").is_dir() {
        "vfs"
    } else {
        "overlay"
    }
}

fn write_storage_conf(user: &PreparedUser, graphroot: &Path, driver: &str) -> Result<(), Problem> {
    if !matches!(driver, "overlay" | "vfs") {
        return Err(Problem::new(
            codes::RUNTIME_ROOTLESS_SETUP,
            "不支持的 Podman 存储驱动",
        ));
    }
    let graphroot = graphroot
        .to_str()
        .ok_or_else(|| Problem::new(codes::RUNTIME_ROOTLESS_SETUP, "存储路径包含非法字符"))?;
    let dir = user.home.join(".config/containers");
    ensure_user_dir(&dir, user.uid, user.gid, user.privileged)?;
    let content = format!(
        "# 由 ovoNAS 管理：当前用户的 Podman 数据存储位置\n[storage]\ndriver = \"{driver}\"\ngraphroot = \"{graphroot}\"\n"
    );
    write_user_file(user, &dir.join("storage.conf"), &content, 0o600)
}

fn remove_storage_conf(user: &PreparedUser) -> Result<(), Problem> {
    let path = user.home.join(".config/containers/storage.conf");
    match std::fs::symlink_metadata(&path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(Problem::new(
                    codes::RUNTIME_ROOTLESS_SETUP,
                    "storage.conf 必须是普通文件（拒绝符号链接/目录）",
                )
                .with_detail(path.display().to_string()));
            }
            std::fs::remove_file(&path).map_err(|error| {
                Problem::new(codes::RUNTIME_ROOTLESS_SETUP, "移除 storage.conf 失败")
                    .with_detail(format!("{}: {error}", path.display()))
            })?;
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(
            Problem::new(codes::RUNTIME_ROOTLESS_SETUP, "读取 storage.conf 失败")
                .with_detail(format!("{}: {error}", path.display())),
        ),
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

    if let Some(error) = user.storage_error() {
        return RuntimeStatus {
            runtime: Some("podman".to_owned()),
            installed: true,
            running: false,
            mode: Some("rootless".to_owned()),
            user: Some(user.host_username.clone()),
            uid: Some(user.uid),
            version: Some(version_text),
            compose: None,
            socket_path: None,
            storage_path: Some(user.storage_path().display().to_string()),
            message: Some(format!("运行时存储位置不可用：{error}")),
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

/// 列出当前用户态命名空间的容器（不带资源统计）。
pub async fn list_containers_raw(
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

/// 列出当前用户态命名空间的全部容器并合并实时资源统计。
pub async fn list_containers(
    executor: &dyn CommandExecutor,
    user: &PreparedUser,
) -> Result<ContainerList, Problem> {
    let mut list = list_containers_raw(executor, user).await?;
    apply_stats(executor, user, &mut list).await;
    Ok(list)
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
    // 清理偏好与所选存储空间下的用户数据（仅在确认仍挂载且路径安全时删除）。
    let prefs_path = settings.state_dir.join("prefs").join(format!("{uid}.json"));
    let prefs = match read_stored_prefs_file(&prefs_path) {
        Ok(prefs) => prefs,
        Err(error) => {
            tracing::warn!(%error, "读取用户运行时偏好设置失败，跳过池内清理");
            None
        }
    };
    let uid_text = uid.to_string();
    if let Some(root) = prefs.as_ref().and_then(|p| p.storage_pool_root.as_deref())
        && is_mount_point(root)
    {
        if let Err(error) =
            remove_runtime_relative(Path::new(root), &[".ovonas", "runtime", &uid_text])
        {
            tracing::warn!(%error, "清理存储池内用户运行时目录失败");
        }
    }
    match std::fs::symlink_metadata(&prefs_path) {
        Ok(meta) if meta.file_type().is_file() && !meta.file_type().is_symlink() => {
            let _ = std::fs::remove_file(&prefs_path);
        }
        _ => {}
    }
    for base in [&settings.state_dir, &settings.run_dir] {
        remove_runtime_relative(base, &[&uid_text]).map_err(|error| {
            Problem::new(codes::RUNTIME_ROOTLESS_SETUP, "清理用户态状态目录失败")
                .with_detail(problem_text(&error))
        })?;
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
        project: labels_get(&labels, "com.docker.compose.project")
            .or_else(|| labels_get(&labels, "io.podman.compose.project")),
        service: labels_get(&labels, "com.docker.compose.service")
            .or_else(|| labels_get(&labels, "io.podman.compose.service")),
        image_id: text_field(value, "ImageID"),
        autostart: labels_get(&labels, "ovonas.autostart").as_deref() == Some("true"),
        stats: None,
        created_at: created_at(value),
    })
}

fn write_user_file(
    user: &PreparedUser,
    path: &Path,
    content: &str,
    mode: u32,
) -> Result<(), Problem> {
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(Problem::new(
            codes::RUNTIME_ROOTLESS_SETUP,
            "目标必须是普通文件（拒绝符号链接/目录）",
        )
        .with_detail(path.display().to_string()));
    }
    let parent = path
        .parent()
        .ok_or_else(|| Problem::new(codes::RUNTIME_ROOTLESS_SETUP, "目标路径缺少父目录"))?;
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("file");
    let temp = parent.join(format!(".{name}.tmp.{}", uuid::Uuid::new_v4().simple()));
    let result = (|| -> std::io::Result<()> {
        let mut options = std::fs::OpenOptions::new();
        options.create_new(true).write(true).mode(mode);
        let mut file = options.open(&temp)?;
        file.write_all(content.as_bytes())?;
        file.sync_all()?;
        std::fs::set_permissions(&temp, std::fs::Permissions::from_mode(mode))?;
        if user.privileged {
            std::os::unix::fs::chown(&temp, Some(user.uid), Some(user.gid))?;
        }
        std::fs::rename(&temp, path)?;
        Ok(())
    })();
    if let Err(error) = result {
        let _ = std::fs::remove_file(&temp);
        return Err(
            Problem::new(codes::RUNTIME_ROOTLESS_SETUP, "写入用户态配置文件失败")
                .with_detail(format!("{}: {error}", path.display())),
        );
    }
    Ok(())
}

fn write_registries_conf(user: &PreparedUser, mirrors: &[String]) -> Result<(), Problem> {
    let dir = user.home.join(".config/ovonas");
    let path = dir.join("registries.conf");
    ensure_user_dir(
        &user.home.join(".config"),
        user.uid,
        user.gid,
        user.privileged,
    )?;
    ensure_user_dir(&dir, user.uid, user.gid, user.privileged)?;
    // 始终显式写入 Docker Hub 官方默认源；加速源只是追加在前的镜像回退。
    let mut content = String::from(
        "# 由 ovoNAS 管理：Docker Hub 官方默认源与镜像加速（加速源按顺序优先尝试）\nunqualified-search-registries = [\"docker.io\"]\n\n[[registry]]\nlocation = \"docker.io\"\n",
    );
    for mirror in mirrors {
        let location = mirror
            .trim()
            .trim_start_matches("https://")
            .trim_start_matches("http://")
            .trim_end_matches('/');
        if location.is_empty() {
            continue;
        }
        content.push_str("[[registry.mirror]]\nlocation = \"");
        content.push_str(location);
        content.push_str("\"\n");
    }
    write_user_file(user, &path, &content, 0o600)
}

/// 停止当前用户态命名空间中所有运行中的容器（停用服务前调用）。
pub async fn stop_all_containers(
    executor: &dyn CommandExecutor,
    user: &PreparedUser,
) -> Result<(), Problem> {
    let context = user.context(None);
    let Some(output) = run_user(
        executor,
        &context,
        "podman",
        &["stop", "--all", "--time", "2"],
        ACTION_TIMEOUT,
    )
    .await
    else {
        return Ok(());
    };
    if !output.success {
        return Err(
            Problem::new(codes::RUNTIME_COMMAND_FAILED, "停用服务前停止容器失败").with_detail(
                short_detail(if output.stderr.trim().is_empty() {
                    &output.stdout
                } else {
                    &output.stderr
                }),
            ),
        );
    }
    Ok(())
}

/// 拉取镜像（同步执行；调用方已校验票据与权限）。
pub async fn pull_image(
    executor: &dyn CommandExecutor,
    user: &PreparedUser,
    image: &str,
) -> Result<ImagePullOutcome, Problem> {
    crate::commands::validate_image_ref(image).map_err(|problem| {
        Problem::new(codes::VALIDATION, "镜像引用不合法").with_detail(problem.to_string())
    })?;
    user.ensure_service_enabled()?;
    let context = user.context(Some(128 * 1024));
    let Some(output) = run_user(
        executor,
        &context,
        "podman",
        &["pull", image],
        Duration::from_secs(600),
    )
    .await
    else {
        return Err(Problem::new(
            codes::RUNTIME_NOT_INSTALLED,
            "未检测到 Podman，无法拉取镜像",
        ));
    };
    if !output.success {
        return Err(Problem::new(
            codes::RUNTIME_COMMAND_FAILED,
            "拉取镜像失败（检查网络、加速源或代理设置）",
        )
        .with_detail(short_detail(if output.stderr.trim().is_empty() {
            &output.stdout
        } else {
            &output.stderr
        })));
    }
    let message = output
        .stdout
        .lines()
        .map(str::trim)
        .rfind(|line| !line.is_empty())
        .map(str::to_owned);
    Ok(ImagePullOutcome {
        image: image.to_owned(),
        message,
    })
}

/// 创建并启动容器（调用方已完成票据校验）。
pub async fn create_container(
    executor: &dyn CommandExecutor,
    user: &PreparedUser,
    params: &RuntimeContainerCreateParams,
) -> Result<RuntimeContainerCreated, Problem> {
    crate::commands::validate_container_name(&params.name)
        .map_err(|p| Problem::new(codes::VALIDATION, "容器名不合法").with_detail(p.to_string()))?;
    crate::commands::validate_image_ref(&params.image).map_err(|p| {
        Problem::new(codes::VALIDATION, "镜像引用不合法").with_detail(p.to_string())
    })?;
    crate::commands::validate_restart_policy(&params.restart).map_err(|p| {
        Problem::new(codes::VALIDATION, "重启策略不合法").with_detail(p.to_string())
    })?;
    if params.ports.len() > 64
        || params.env.len() > 128
        || params.volumes.len() > 64
        || params.command.len() > 64
    {
        return Err(Problem::new(codes::VALIDATION, "容器参数数量超过上限"));
    }
    for port in &params.ports {
        crate::commands::validate_port_spec(port).map_err(|p| {
            Problem::new(codes::VALIDATION, "端口映射不合法").with_detail(p.to_string())
        })?;
    }
    for env in &params.env {
        crate::commands::validate_env_spec(env).map_err(|p| {
            Problem::new(codes::VALIDATION, "环境变量不合法").with_detail(p.to_string())
        })?;
    }
    for volume in &params.volumes {
        crate::commands::validate_volume_spec(volume).map_err(|p| {
            Problem::new(codes::VALIDATION, "卷挂载不合法").with_detail(p.to_string())
        })?;
    }
    for arg in &params.command {
        crate::commands::validate_command_arg(arg).map_err(|p| {
            Problem::new(codes::VALIDATION, "启动命令参数不合法").with_detail(p.to_string())
        })?;
    }
    user.ensure_service_enabled()?;
    let mut args: Vec<String> = vec![
        "run".to_owned(),
        "-d".to_owned(),
        "--name".to_owned(),
        params.name.clone(),
        "--label".to_owned(),
        "ovonas.managed=true".to_owned(),
    ];
    if params.autostart {
        args.extend(["--label".to_owned(), "ovonas.autostart=true".to_owned()]);
    }
    args.extend(["--restart".to_owned(), params.restart.clone()]);
    for port in &params.ports {
        args.extend(["-p".to_owned(), port.clone()]);
    }
    for env in &params.env {
        args.extend(["-e".to_owned(), env.clone()]);
    }
    for volume in &params.volumes {
        args.extend(["-v".to_owned(), volume.clone()]);
    }
    args.push(params.image.clone());
    args.extend(params.command.iter().cloned());
    let context = user.context(Some(64 * 1024));
    let spec = CommandSpec::new("podman").args(args);
    let output = executor
        .run_context(&spec, &context, Duration::from_secs(600))
        .await;
    if output.exit_code.is_none() {
        return Err(Problem::new(
            codes::RUNTIME_NOT_INSTALLED,
            "未检测到 Podman，无法创建容器",
        ));
    }
    if !output.success {
        return Err(Problem::new(
            codes::RUNTIME_COMMAND_FAILED,
            "创建/启动容器失败（镜像可能尚未拉取，或端口/名称冲突）",
        )
        .with_detail(short_detail(if output.stderr.trim().is_empty() {
            &output.stdout
        } else {
            &output.stderr
        })));
    }
    let id = output
        .stdout
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .unwrap_or_default()
        .to_owned();
    Ok(RuntimeContainerCreated {
        id,
        name: params.name.clone(),
        message: Some("已创建并启动".to_owned()),
    })
}

fn parse_size(text: &str) -> u64 {
    let text = text.trim();
    if text.is_empty() {
        return 0;
    }
    let boundary = text
        .char_indices()
        .find(|(_, ch)| !ch.is_ascii_digit() && *ch != '.')
        .map(|(idx, _)| idx)
        .unwrap_or(text.len());
    let number = text[..boundary].parse::<f64>().unwrap_or(0.0);
    if !number.is_finite() || number < 0.0 {
        return 0;
    }
    let unit = text[boundary..].trim().to_ascii_lowercase();
    let multiplier = match unit.as_str() {
        "" | "b" => 1.0,
        "kb" | "k" => 1_000.0,
        "kib" => 1_024.0,
        "mb" | "m" => 1_000_000.0,
        "mib" => 1_048_576.0,
        "gb" | "g" => 1_000_000_000.0,
        "gib" => 1_073_741_824.0,
        "tb" => 1_000_000_000_000.0,
        "tib" => 1_099_511_627_776.0,
        _ => 1.0,
    };
    (number * multiplier) as u64
}

fn parse_pair(text: &str) -> (u64, u64) {
    match text.split_once('/') {
        Some((left, right)) => (parse_size(left), parse_size(right)),
        None => (parse_size(text), 0),
    }
}

fn parse_stats_entry(value: &Value) -> Option<(String, String, ContainerStats)> {
    let id = value
        .get("id")
        .or_else(|| value.get("ID"))
        .and_then(Value::as_str)?
        .to_owned();
    let name = value
        .get("name")
        .or_else(|| value.get("Name"))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let cpu_text = value
        .get("cpu_percent")
        .or_else(|| value.get("CPU"))
        .and_then(|v| {
            v.as_str()
                .or_else(|| v.as_f64().map(|_| "0"))
                .map(|s| s.trim_end_matches('%'))
        })
        .unwrap_or("0");
    let cpu_percent = cpu_text.parse::<f64>().unwrap_or(0.0);
    let mem_used = value
        .get("mem_usage")
        .or_else(|| value.get("MemUsage"))
        .and_then(Value::as_str);
    let mem_pair = mem_used.map(parse_pair).unwrap_or((0, 0));
    if mem_pair.1 != 0 {
        // Podman stats 的 mem_usage 为 "used / limit" 时分别展示用量与限额。
    }
    let (net_rx, net_tx) = value
        .get("net_io")
        .or_else(|| value.get("NetIO"))
        .and_then(Value::as_str)
        .map(parse_pair)
        .unwrap_or((0, 0));
    Some((
        id,
        name,
        ContainerStats {
            cpu_percent,
            memory_bytes: mem_pair.0,
            memory_limit_bytes: mem_pair.1,
            net_rx_bytes: net_rx,
            net_tx_bytes: net_tx,
        },
    ))
}

async fn apply_stats(
    executor: &dyn CommandExecutor,
    user: &PreparedUser,
    list: &mut ContainerList,
) {
    if list.items.is_empty() {
        return;
    }
    let context = user.context(Some(MAX_STREAM_OUTPUT_BYTES));
    let Some(output) = run_user(
        executor,
        &context,
        "podman",
        &["stats", "--no-stream", "--format", "json"],
        TIMEOUT,
    )
    .await
    else {
        return;
    };
    if !output.success {
        return;
    }
    let Ok(Value::Array(items)) = serde_json::from_str::<Value>(&output.stdout) else {
        return;
    };
    let stats: Vec<_> = items.iter().filter_map(parse_stats_entry).collect();
    for container in &mut list.items {
        let found = stats.iter().find(|(sid, name, _)| {
            (!name.is_empty() && name == &container.name)
                || (!sid.is_empty()
                    && (container.id == *sid || container.id.starts_with(sid.as_str())))
        });
        if let Some((_, _, value)) = found {
            container.stats = Some(value.clone());
        }
    }
}

/// 列出 Podman 网络。
pub async fn list_networks(
    executor: &dyn CommandExecutor,
    user: &PreparedUser,
) -> Result<RuntimeNetworkList, Problem> {
    let context = user.context(Some(MAX_STREAM_OUTPUT_BYTES));
    let Some(output) = run_user(
        executor,
        &context,
        "podman",
        &["network", "ls", "--format", "json"],
        TIMEOUT,
    )
    .await
    else {
        return Err(Problem::new(
            codes::RUNTIME_NOT_INSTALLED,
            "未检测到 Podman，无法列出网络",
        ));
    };
    if !output.success {
        return Err(
            Problem::new(codes::RUNTIME_UNAVAILABLE, "无法读取 Podman 网络列表").with_detail(
                short_detail(if output.stderr.trim().is_empty() {
                    &output.stdout
                } else {
                    &output.stderr
                }),
            ),
        );
    }
    let trimmed = output.stdout.trim();
    if trimmed.is_empty() {
        return Ok(RuntimeNetworkList::default());
    }
    let value: Value = serde_json::from_str(trimmed).map_err(|error| {
        Problem::new(codes::RUNTIME_UNAVAILABLE, "无法解析 Podman 网络列表")
            .with_detail(error.to_string())
    })?;
    let items = match value {
        Value::Array(items) => items,
        _ => {
            return Err(Problem::new(
                codes::RUNTIME_UNAVAILABLE,
                "Podman 网络列表不是数组",
            ));
        }
    };
    let mut networks = Vec::new();
    for item in items {
        let name = text_field(&item, "Name")
            .or_else(|| text_field(&item, "name"))
            .unwrap_or_default();
        if name.is_empty() {
            continue;
        }
        let id = text_field(&item, "ID")
            .or_else(|| text_field(&item, "id"))
            .unwrap_or_else(|| name.clone());
        let driver = text_field(&item, "Driver")
            .or_else(|| text_field(&item, "driver"))
            .unwrap_or_else(|| "bridge".to_owned());
        let mut subnets = Vec::new();
        for key in ["Subnets", "subnets"] {
            if let Some(Value::Array(values)) = item.get(key) {
                for value in values {
                    if let Some(text) = value.as_str() {
                        subnets.push(text.to_owned());
                    } else if let Some(text) =
                        text_field(value, "Subnet").or_else(|| text_field(value, "subnet"))
                    {
                        subnets.push(text);
                    }
                }
            }
        }
        networks.push(RuntimeNetwork {
            id,
            name,
            driver,
            subnets,
        });
    }
    Ok(RuntimeNetworkList { items: networks })
}

/// 创建/删除 Podman 网络（调用方已校验票据）。
pub async fn network_action(
    executor: &dyn CommandExecutor,
    user: &PreparedUser,
    action: NetworkAction,
    name: &str,
) -> Result<NetworkOutcome, Problem> {
    crate::commands::validate_network_name(name)
        .map_err(|p| Problem::new(codes::VALIDATION, "网络名不合法").with_detail(p.to_string()))?;
    if action == NetworkAction::Create {
        user.ensure_service_enabled()?;
    }
    let args = match action {
        NetworkAction::Create => vec!["network", "create", name],
        NetworkAction::Remove => vec!["network", "rm", name],
    };
    let context = user.context(Some(64 * 1024));
    let Some(output) = run_user(executor, &context, "podman", &args, ACTION_TIMEOUT).await else {
        return Err(Problem::new(
            codes::RUNTIME_NOT_INSTALLED,
            "未检测到 Podman",
        ));
    };
    if !output.success {
        return Err(Problem::new(
            codes::RUNTIME_COMMAND_FAILED,
            format!("Podman 网络 {} 操作失败", action.as_str()),
        )
        .with_detail(short_detail(if output.stderr.trim().is_empty() {
            &output.stdout
        } else {
            &output.stderr
        })));
    }
    let message = output
        .stdout
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .map(str::to_owned);
    Ok(NetworkOutcome {
        name: name.to_owned(),
        action,
        message,
    })
}

fn compose_root(user: &PreparedUser) -> PathBuf {
    user.home.join("compose")
}

fn compose_dir(user: &PreparedUser, project: &str) -> PathBuf {
    compose_root(user).join(project)
}

fn ensure_compose_dir(user: &PreparedUser, project: &str) -> Result<PathBuf, Problem> {
    crate::commands::validate_project_name(project)
        .map_err(|p| Problem::new(codes::VALIDATION, "项目名不合法").with_detail(p.to_string()))?;
    ensure_user_dir(&compose_root(user), user.uid, user.gid, user.privileged)?;
    let dir = compose_dir(user, project);
    ensure_user_dir(&dir, user.uid, user.gid, user.privileged)?;
    Ok(dir)
}

fn save_compose_yaml(user: &PreparedUser, project: &str, yaml: &str) -> Result<(), Problem> {
    if yaml.trim().is_empty() || yaml.len() > 131_072 || yaml.contains('\0') {
        return Err(Problem::new(
            codes::VALIDATION,
            "Compose 内容不能为空、不能含 NUL，且不超过 128 KiB",
        ));
    }
    let dir = ensure_compose_dir(user, project)?;
    write_user_file(user, &dir.join("compose.yaml"), yaml, 0o600)
}

/// 目标 Compose 项目目录是否存在（拒绝符号链接/非目录）。
pub fn compose_project_dir_exists(user: &PreparedUser, project: &str) -> Result<bool, Problem> {
    crate::commands::validate_project_name(project)
        .map_err(|p| Problem::new(codes::VALIDATION, "项目名不合法").with_detail(p.to_string()))?;
    let dir = compose_dir(user, project);
    match std::fs::symlink_metadata(&dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(Problem::new(
                    codes::RUNTIME_ROOTLESS_SETUP,
                    "Compose 项目路径必须是普通目录",
                )
                .with_detail(dir.display().to_string()));
            }
            Ok(true)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(
            Problem::new(codes::RUNTIME_ROOTLESS_SETUP, "读取 Compose 项目目录失败")
                .with_detail(error.to_string()),
        ),
    }
}

/// 目标 Compose 项目是否已有 compose.yaml。
pub fn compose_project_file_exists(user: &PreparedUser, project: &str) -> Result<bool, Problem> {
    if !compose_project_dir_exists(user, project)? {
        return Ok(false);
    }
    compose_file_exists(&compose_dir(user, project))
}
/// 读取项目 compose.yaml（不跟随符号链接，限制 128 KiB）。
pub fn read_compose_yaml(user: &PreparedUser, project: &str) -> Result<String, Problem> {
    if !compose_project_file_exists(user, project)? {
        return Err(Problem::new(
            codes::RUNTIME_COMPOSE_NOT_FOUND,
            "Compose 项目缺少 compose.yaml",
        )
        .with_detail(project.to_owned()));
    }
    let path = compose_dir(user, project).join("compose.yaml");
    let mut options = std::fs::OpenOptions::new();
    options.read(true).custom_flags(O_NOFOLLOW);
    let file = options.open(&path).map_err(|error| {
        Problem::new(codes::RUNTIME_ROOTLESS_SETUP, "打开 compose.yaml 失败")
            .with_detail(error.to_string())
    })?;
    let mut text = String::new();
    file.take(131_073)
        .read_to_string(&mut text)
        .map_err(|error| {
            Problem::new(codes::RUNTIME_ROOTLESS_SETUP, "读取 compose.yaml 失败")
                .with_detail(error.to_string())
        })?;
    if text.len() > 131_072 {
        return Err(Problem::new(
            codes::RUNTIME_ROOTLESS_SETUP,
            "compose.yaml 超过 128 KiB 上限",
        ));
    }
    Ok(text)
}

fn compose_file_exists(dir: &Path) -> Result<bool, Problem> {
    let path = dir.join("compose.yaml");
    match std::fs::symlink_metadata(&path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(Problem::new(
                    codes::RUNTIME_ROOTLESS_SETUP,
                    "compose.yaml 必须是普通文件",
                ));
            }
            Ok(true)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(
            Problem::new(codes::RUNTIME_ROOTLESS_SETUP, "读取 compose.yaml 失败")
                .with_detail(error.to_string()),
        ),
    }
}

/// 列出 Compose 项目（扫描项目目录并按容器标签统计运行状态）。
pub async fn list_compose_projects(
    executor: &dyn CommandExecutor,
    user: &PreparedUser,
) -> Result<ComposeProjectList, Problem> {
    let containers = match list_containers_raw(executor, user).await {
        Ok(list) => list.items,
        Err(problem) if problem.code == codes::RUNTIME_NOT_INSTALLED => Vec::new(),
        Err(problem) => return Err(problem),
    };
    let mut projects: std::collections::BTreeMap<String, ComposeProject> =
        std::collections::BTreeMap::new();
    let root = compose_root(user);
    if let Ok(entries) = std::fs::read_dir(&root) {
        for entry in entries.flatten() {
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            if file_type.is_symlink() || !file_type.is_dir() {
                continue;
            }
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if crate::commands::validate_project_name(&name).is_err()
                || name.starts_with(ovonas_common::app::APP_PROJECT_PREFIX)
            {
                continue;
            }
            if !matches!(compose_file_exists(&entry.path()), Ok(true)) {
                continue;
            }
            let created_at = std::fs::metadata(entry.path().join("compose.yaml"))
                .and_then(|meta| meta.modified())
                .ok()
                .map(DateTime::<Utc>::from)
                .map(|time| time.to_rfc3339());
            projects.insert(
                name.clone(),
                ComposeProject {
                    name,
                    status: "stopped".to_owned(),
                    containers_total: 0,
                    containers_running: 0,
                    created_at,
                },
            );
        }
    }
    for container in containers {
        let Some(project) = container.project.clone() else {
            continue;
        };
        if crate::commands::validate_project_name(&project).is_err()
            || project.starts_with(ovonas_common::app::APP_PROJECT_PREFIX)
        {
            continue;
        }
        let entry = projects
            .entry(project.clone())
            .or_insert_with(|| ComposeProject {
                name: project,
                status: "stopped".to_owned(),
                containers_total: 0,
                containers_running: 0,
                created_at: container.created_at.clone(),
            });
        entry.containers_total += 1;
        if container.state == "running" {
            entry.containers_running += 1;
        }
        if entry.created_at.is_none() {
            entry.created_at = container.created_at.clone();
        }
    }
    for project in projects.values_mut() {
        project.status = if project.containers_total == 0 {
            "stopped".to_owned()
        } else if project.containers_running == project.containers_total {
            "running".to_owned()
        } else if project.containers_running > 0 {
            "partial".to_owned()
        } else {
            "stopped".to_owned()
        };
    }
    Ok(ComposeProjectList {
        items: projects.into_values().collect(),
    })
}

/// 执行 Compose 项目动作（调用方已完成票据校验）。
pub async fn compose_action(
    executor: &dyn CommandExecutor,
    user: &PreparedUser,
    project: &str,
    action: ComposeAction,
    compose_yaml: Option<&str>,
) -> Result<ComposeOutcome, Problem> {
    compose_action_inner(executor, user, project, action, compose_yaml, false).await
}

/// 应用商店专用入口：允许操作 `ovonas-app-*` 保留项目，仅供已通过应用票据校验的 Handler 调用。
pub async fn compose_action_app(
    executor: &dyn CommandExecutor,
    user: &PreparedUser,
    project: &str,
    action: ComposeAction,
    compose_yaml: Option<&str>,
) -> Result<ComposeOutcome, Problem> {
    compose_action_inner(executor, user, project, action, compose_yaml, true).await
}

/// 清理失败安装留下的应用项目目录（仅在无可用容器清理路径时作为兜底）。
pub fn discard_compose_project(user: &PreparedUser, project: &str) -> Result<bool, Problem> {
    crate::commands::validate_project_name(project)
        .map_err(|p| Problem::new(codes::VALIDATION, "项目名不合法").with_detail(p.to_string()))?;
    remove_runtime_relative(&user.home, &["compose", project])
}

async fn compose_action_inner(
    executor: &dyn CommandExecutor,
    user: &PreparedUser,
    project: &str,
    action: ComposeAction,
    compose_yaml: Option<&str>,
    allow_reserved: bool,
) -> Result<ComposeOutcome, Problem> {
    crate::commands::validate_project_name(project)
        .map_err(|p| Problem::new(codes::VALIDATION, "项目名不合法").with_detail(p.to_string()))?;
    if !allow_reserved && project.starts_with(ovonas_common::app::APP_PROJECT_PREFIX) {
        return Err(Problem::new(
            codes::FORBIDDEN,
            "商店应用项目由应用商店管理，不能通过运行时 Compose 接口修改",
        )
        .with_detail(project.to_owned()));
    }
    if compose_yaml.is_some() && action != ComposeAction::Up {
        return Err(Problem::new(
            codes::VALIDATION,
            "只有 up 动作可以保存 Compose 内容",
        ));
    }
    if let Some(yaml) = compose_yaml {
        save_compose_yaml(user, project, yaml)?;
    }
    let dir = compose_dir(user, project);
    let exists = compose_file_exists(&dir)?;
    if !exists && action != ComposeAction::Remove {
        return Err(Problem::new(
            codes::RUNTIME_COMPOSE_NOT_FOUND,
            "Compose 项目不存在或缺少 compose.yaml",
        )
        .with_detail(project.to_owned()));
    }
    if matches!(
        action,
        ComposeAction::Up | ComposeAction::Start | ComposeAction::Restart
    ) {
        user.ensure_service_enabled()?;
    }
    if action == ComposeAction::Remove {
        let containers = list_containers_raw(executor, user).await?;
        let has_containers = containers
            .items
            .iter()
            .any(|item| item.project.as_deref() == Some(project));
        if !has_containers || !exists {
            remove_runtime_relative(&user.home, &["compose", project]).map_err(|error| {
                Problem::new(codes::RUNTIME_COMMAND_FAILED, "删除项目目录失败")
                    .with_detail(problem_text(&error))
            })?;
            return Ok(ComposeOutcome {
                project: project.to_owned(),
                action,
                message: Some("项目已删除".to_owned()),
            });
        }
    }
    let tail_args: Vec<&str> = match action {
        ComposeAction::Up => vec!["up", "-d"],
        ComposeAction::Start => vec!["start"],
        ComposeAction::Stop => vec!["stop"],
        ComposeAction::Restart => vec!["restart"],
        ComposeAction::Down | ComposeAction::Remove => vec!["down"],
    };
    let mut args: Vec<String> = vec![
        "-p".to_owned(),
        project.to_owned(),
        "-f".to_owned(),
        "compose.yaml".to_owned(),
    ];
    args.extend(tail_args.into_iter().map(str::to_owned));
    let mut context = user.context(Some(256 * 1024));
    context.cwd = Some(dir.clone());
    let spec = CommandSpec::new("podman-compose").args(args);
    let output = executor
        .run_context(&spec, &context, Duration::from_secs(600))
        .await;
    if output.exit_code.is_none() {
        return Err(Problem::new(
            codes::RUNTIME_UNAVAILABLE,
            "无法执行 podman-compose（请确认已安装 podman-compose）",
        ));
    }
    // podman-compose 1.0.x 会在子命令失败时仍以 0 退出，并在 stdout 打印 `exit code: N`。
    let nested_failure = output.stdout.lines().find_map(|line| {
        let value = line.trim().strip_prefix("exit code:")?.trim();
        (!value.is_empty() && value != "0").then(|| value.to_owned())
    });
    if !output.success || nested_failure.is_some() {
        let detail = if !output.stderr.trim().is_empty() {
            output.stderr.clone()
        } else {
            output.stdout.clone()
        };
        let prefix = nested_failure
            .map(|code| format!("podman-compose 子命令退出码 {code}："))
            .unwrap_or_default();
        return Err(Problem::new(
            codes::RUNTIME_COMMAND_FAILED,
            format!("Compose 项目 {} 操作失败", action.as_str()),
        )
        .with_detail(format!("{prefix}{}", short_detail(&detail))));
    }
    if action == ComposeAction::Remove
        && let Err(error) = remove_runtime_relative(&user.home, &["compose", project])
    {
        return Err(Problem::new(
            codes::RUNTIME_COMMAND_FAILED,
            "项目容器已停止，但删除项目目录失败",
        )
        .with_detail(problem_text(&error)));
    }
    Ok(ComposeOutcome {
        project: project.to_owned(),
        action,
        message: Some(format!("项目 {} 已 {}", project, action.as_str())),
    })
}

/// 开机自动启动带 `ovonas.autostart=true` 标签的容器。
pub async fn autostart_containers(
    executor: &dyn CommandExecutor,
    user: &PreparedUser,
) -> Result<AutostartOutcome, Problem> {
    if !user.prefs.auto_start || !user.prefs.service_enabled {
        return Ok(AutostartOutcome { started: 0 });
    }
    let list = list_containers_raw(executor, user).await?;
    let context = user.context(None);
    let mut started = 0u32;
    for container in list.items {
        if !container.autostart || container.state == "running" {
            continue;
        }
        let output = run_user(
            executor,
            &context,
            "podman",
            &["start", &container.id],
            ACTION_TIMEOUT,
        )
        .await;
        if output.is_some_and(|value| value.success) {
            started += 1;
        }
    }
    Ok(AutostartOutcome { started })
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

    fn test_user(home: &str, runtime_dir: &str) -> PreparedUser {
        PreparedUser {
            user_id: 1,
            host_username: "tc191".to_owned(),
            uid: 10000,
            gid: 10000,
            home: PathBuf::from(home),
            runtime_dir: PathBuf::from(runtime_dir),
            prefs: StoredPrefs::default(),
            privileged: false,
            storage_error: None,
        }
    }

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
        let user = test_user("/var/lib/ovonas-runtime/10000", "/run/ovonas-runtime/10000");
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
        let user = test_user("/tmp/home", "/tmp/run");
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
        let user = test_user("/tmp/home", "/tmp/run");
        let status = status(&executor, &user).await;
        assert!(status.installed);
        assert!(!status.running);
        assert!(status.message.unwrap_or_default().contains("rootless"));
    }

    #[tokio::test]
    async fn list_parses_ps_output_and_maps_errors() {
        let executor = RecordingExecutor::with_outputs([CommandOutput::with_stdout(sample_ps())]);
        let user = test_user("/tmp/home", "/tmp/run");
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
            project: None,
            service: None,
            image_id: None,
            autostart: false,
            stats: None,
            created_at: None,
        };
        assert!(check_action_target(&container, ContainerAction::Start).is_err());
        assert!(check_action_target(&container, ContainerAction::Stop).is_ok());
        assert!(check_action_target(&container, ContainerAction::Remove).is_err());
        container.state = "exited".to_owned();
        assert!(check_action_target(&container, ContainerAction::Start).is_ok());
        assert!(check_action_target(&container, ContainerAction::Remove).is_ok());
        // 用户态命名空间内所有容器都归当前用户管理，外部容器也可启停。
        container.managed = false;
        assert!(check_action_target(&container, ContainerAction::Start).is_ok());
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

    #[test]
    fn runtime_cleanup_rejects_symlink_chain_and_preserves_target() {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path().join("home");
        std::fs::create_dir(&home).expect("home");
        let victim = dir.path().join("victim");
        std::fs::create_dir_all(victim.join("etc")).expect("victim");
        std::fs::write(victim.join("etc/keep"), "keep").expect("keep");
        std::os::unix::fs::symlink(&victim, home.join("compose")).expect("symlink");
        let error =
            remove_runtime_relative(&home, &["compose", "etc"]).expect_err("中间符号链接必须拒绝");
        assert_eq!(error.code, codes::RUNTIME_ROOTLESS_SETUP);
        assert!(victim.join("etc/keep").exists());

        // 末级路径本身是符号链接也不能删除目标目录。
        let target = dir.path().join("target");
        std::fs::create_dir_all(target.join("inner")).expect("target");
        std::fs::write(target.join("inner/keep"), "keep").expect("keep");
        std::os::unix::fs::symlink(&target, home.join("link")).expect("symlink");
        let error = remove_runtime_relative(&home, &["link"]).expect_err("末级符号链接必须拒绝");
        assert_eq!(error.code, codes::RUNTIME_ROOTLESS_SETUP);
        assert!(target.join("inner/keep").exists());
    }

    #[test]
    fn runtime_cleanup_removes_real_tree_without_following_children() {
        let dir = tempfile::tempdir().expect("tempdir");
        let base = dir.path().join("base");
        let victim = dir.path().join("victim");
        std::fs::create_dir_all(base.join("tree/sub")).expect("tree");
        std::fs::create_dir_all(&victim).expect("victim");
        std::fs::write(base.join("tree/sub/data"), "data").expect("data");
        std::fs::write(victim.join("keep"), "keep").expect("keep");
        std::os::unix::fs::symlink(&victim, base.join("tree/evil")).expect("symlink");
        assert!(remove_runtime_relative(&base, &["tree"]).expect("删除"));
        assert!(!base.join("tree").exists());
        assert!(victim.join("keep").exists());
    }

    #[tokio::test]
    async fn generic_compose_rejects_reserved_app_project_prefix() {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path().join("home");
        std::fs::create_dir(&home).expect("home");
        let home_text = home.to_string_lossy().into_owned();
        let user = test_user(&home_text, &home_text);
        let executor = RecordingExecutor::new();
        let error = compose_action(
            &executor,
            &user,
            "ovonas-app-0123456789ab",
            ComposeAction::Start,
            None,
        )
        .await
        .expect_err("保留前缀项目不能被通用 Compose 接口操作");
        assert_eq!(error.code, codes::FORBIDDEN);
    }

    #[tokio::test]
    async fn compose_remove_rejects_compose_symlink() {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path().join("home");
        std::fs::create_dir(&home).expect("home");
        let victim = dir.path().join("victim");
        std::fs::create_dir_all(victim.join("victim")).expect("victim");
        std::fs::write(victim.join("victim/keep"), "keep").expect("keep");
        std::os::unix::fs::symlink(&victim, home.join("compose")).expect("symlink");
        let home_text = home.to_string_lossy().into_owned();
        let user = test_user(&home_text, &home_text);
        let executor = RecordingExecutor::new();
        let error = compose_action(&executor, &user, "victim", ComposeAction::Remove, None)
            .await
            .expect_err("不能跟随 compose 符号链接删除");
        assert_eq!(error.code, codes::RUNTIME_COMMAND_FAILED);
        assert!(victim.join("victim/keep").exists());
    }

    #[test]
    fn remove_user_state_survives_corrupt_prefs_and_cleans_local_dirs() {
        let dir = tempfile::tempdir().expect("tempdir");
        let state = dir.path().join("state");
        let run = dir.path().join("run");
        std::fs::create_dir_all(state.join("prefs")).expect("prefs dir");
        std::fs::create_dir_all(state.join("4242")).expect("state uid dir");
        std::fs::create_dir_all(run.join("4242")).expect("run uid dir");
        let prefs = state.join("prefs").join("4242.json");
        std::fs::write(&prefs, "{ broken json").expect("corrupt prefs");
        let settings = RuntimeSettings::new(
            state.clone(),
            run.clone(),
            dir.path().join("subuid"),
            dir.path().join("subgid"),
        );
        remove_user_state(&settings, 4242).expect("损坏偏好也应继续清理");
        assert!(!prefs.exists());
        assert!(!state.join("4242").exists());
        assert!(!run.join("4242").exists());
    }

    #[test]
    fn storage_mount_path_validation_rejects_system_and_relative() {
        assert_eq!(
            validate_storage_mount_path("/mnt/data").expect("合法挂载点"),
            "/mnt/data"
        );
        for bad in [
            "",
            "/",
            "/mnt/data/",
            "/mnt/../etc",
            "/etc/ovonas",
            "/var/lib/ovonas",
            "/proc",
            "relative/path",
            "/mnt/data with space",
        ] {
            assert!(validate_storage_mount_path(bad).is_err(), "{bad} 应被拒绝");
        }
    }

    #[test]
    fn storage_driver_detection_matches_existing_layout() {
        let dir = tempfile::tempdir().expect("tempdir");
        assert_eq!(detect_storage_driver(dir.path()), "overlay");
        std::fs::create_dir(dir.path().join("vfs")).expect("mkdir");
        assert_eq!(detect_storage_driver(dir.path()), "vfs");
    }

    #[test]
    fn registries_conf_always_contains_dockerhub_default_source() {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path().to_string_lossy().into_owned();
        let user = test_user(&home, &home);
        write_registries_conf(&user, &[]).expect("写入默认配置");
        let path = dir.path().join(".config/ovonas/registries.conf");
        let text = std::fs::read_to_string(&path).expect("读取配置");
        assert!(text.contains("location = \"docker.io\""), "{text}");
        assert!(!text.contains("[[registry.mirror]]"), "{text}");
        write_registries_conf(&user, &["https://mirror.example.com/".to_owned()])
            .expect("写入加速源");
        let text = std::fs::read_to_string(&path).expect("读取配置");
        assert!(text.contains("location = \"docker.io\""), "{text}");
        assert!(text.contains("[[registry.mirror]]"), "{text}");
        assert!(text.contains("location = \"mirror.example.com\""), "{text}");
    }
}
