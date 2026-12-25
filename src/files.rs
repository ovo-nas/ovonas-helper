//! 文件访问能力（ADR-0003 / ADR-0011 / ADR-0019）。
//!
//! 安全边界：
//! * 所有路径都相对**已挂载的存储池根**，拒绝绝对路径、`..`、空组件与 NUL；
//! * 逐级 `openat(O_NOFOLLOW|O_DIRECTORY)`，最终文件也不跟随符号链接；
//! * 以目标 UID/GID + 附加组执行，并在操作线程内临时清空 effective capabilities，
//!   避免 root 的 `CAP_DAC_OVERRIDE` 绕过权限位；
//! * 删除只移动到池内 `.ovonas-trash/<uid>/`，不直接 `unlink`；
//! * 上传先写同目录临时文件，`close` 时原子 rename 落位。

use std::collections::{HashMap, HashSet};
use std::ffi::CString;
use std::fs::File;
use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::FileExt;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use chrono::{TimeZone, Utc};
use nix::dir::Dir;
use nix::fcntl::{AtFlags, OFlag, openat, readlinkat, renameat};
use nix::sys::stat::{Mode, SFlag, fchmod, fstat, fstatat};
use nix::unistd::{
    Gid, Uid, User, fchown, getegid, geteuid, getgrouplist, getgroups, setfsgid, setfsuid,
};
use ovonas_common::error::{Problem, codes};
use ovonas_common::rpc::{
    FILE_CHUNK_MAX, FileDeleteParams, FileDeleteResult, FileEntry, FileIdentity, FileListParams,
    FileListResult, FileMkdirParams, FileOperationResult, FilePurgeBatchParams, FilePurgeParams,
    FileReadChunkParams, FileReadChunkResult, FileReadCloseParams, FileReadOpenParams,
    FileReadOpenResult, FileRenameParams, FileRenameResult, FileStatParams, FileTrashEmptyParams,
    FileTrashListParams, FileTrashListResult, FileTrashParams, FileTrashPurgeParams,
    FileTrashRestoreParams, FileWriteAbortParams, FileWriteChunkParams, FileWriteChunkResult,
    FileWriteCloseParams, FileWriteOpenParams, FileWriteOpenResult, TrashItem, decode_file_chunk,
    encode_file_chunk, file_delete_digest, file_target,
};
use ovonas_storage::host::RealHost;
use ovonas_storage::mount::{find_by_mount_point, read_mountinfo};

/// 会话空闲超时。
const SESSION_IDLE: Duration = Duration::from_secs(10 * 60);
/// 最多同时存在的传输会话。
const SESSION_MAX: usize = 64;
/// 单个用户最多同时占用的传输会话数，防止一人耗尽全局配额。
const SESSION_PER_USER_MAX: usize = 16;
/// 默认目录分页大小。
const DEFAULT_LIMIT: u32 = 1000;
const MAX_LIMIT: u32 = 5000;
const TRASH_DIR: &str = ".ovonas-trash";
const RUNTIME_INTERNAL_DIR: &str = ".ovonas";
/// 进程内路径锁：短操作通过全局互斥串行化；上传会话以 lease 形式占住目标路径，
/// 防止并发覆盖、重命名或删除正在写入的文件（ADR-0011）。
fn op_guard() -> MutexGuard<'static, ()> {
    static OP_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    OP_LOCK
        .get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
}

fn lease_map() -> &'static Mutex<HashMap<String, String>> {
    static LEASES: OnceLock<Mutex<HashMap<String, String>>> = OnceLock::new();
    LEASES.get_or_init(|| Mutex::new(HashMap::new()))
}

fn lease_key(mount_path: &str, path: &str) -> String {
    format!(
        "{}\0{}",
        mount_path.trim_end_matches('/'),
        path.trim().trim_matches('/')
    )
}

fn lease_parts(key: &str) -> Option<(&str, &str)> {
    key.split_once('\0')
}

fn paths_overlap(left: &str, right: &str) -> bool {
    elements_overlap(left, right)
}

fn elements_overlap(a: &str, b: &str) -> bool {
    a == b
        || (a.starts_with(b) && a.as_bytes().get(b.len()) == Some(&b'/'))
        || (b.starts_with(a) && b.as_bytes().get(a.len()) == Some(&b'/'))
}

fn leases_conflict(mount_path: &str, path: &str) -> bool {
    let mount = mount_path.trim_end_matches('/');
    let path = path.trim().trim_matches('/');
    let map = lease_map()
        .lock()
        .unwrap_or_else(|poison| poison.into_inner());
    map.keys().any(|key| {
        lease_parts(key).is_some_and(|(lease_mount, lease_path)| {
            lease_mount == mount && paths_overlap(lease_path, path)
        })
    })
}

fn ensure_no_leases(mount_path: &str, path: &str) -> Result<(), Problem> {
    if leases_conflict(mount_path, path) {
        return Err(Problem::new(
            codes::FILE_CONFLICT,
            "该路径正在上传或写入，请稍后重试",
        ));
    }
    Ok(())
}

struct LeaseGuard {
    key: String,
    armed: bool,
}

impl LeaseGuard {
    fn new(mount_path: &str, path: &str, owner: &str) -> Result<Self, Problem> {
        if leases_conflict(mount_path, path) {
            return Err(Problem::new(
                codes::FILE_CONFLICT,
                "该路径正在上传或写入，请稍后重试",
            ));
        }
        let key = lease_key(mount_path, path);
        let mut map = lease_map()
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        map.insert(key.clone(), owner.to_owned());
        Ok(Self { key, armed: true })
    }

    fn transfer(&mut self) -> String {
        self.armed = false;
        self.key.clone()
    }
}

impl Drop for LeaseGuard {
    fn drop(&mut self) {
        if self.armed {
            release_lease(&self.key);
        }
    }
}

fn release_lease(key: &str) {
    let mut map = lease_map()
        .lock()
        .unwrap_or_else(|poison| poison.into_inner());
    map.remove(key);
}

const UPLOAD_PREFIX: &str = ".ovonas-upload-";
const PURGE_PREFIX: &str = ".ovonas-purge-";

/// 文件传输会话表。会话只存在于 Helper 进程内，重启即失效。
#[derive(Default)]
pub struct FileSessions {
    inner: Mutex<SessionTable>,
}

impl std::fmt::Debug for FileSessions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let table = self.lock();
        f.debug_struct("FileSessions")
            .field("writes", &table.writes.len())
            .field("reads", &table.reads.len())
            .finish()
    }
}

impl FileSessions {
    fn lock(&self) -> MutexGuard<'_, SessionTable> {
        self.inner
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }

    fn cleanup(table: &mut SessionTable) {
        let now = Instant::now();
        table.writes.retain(|_, session| {
            let session = session.lock().unwrap_or_else(|p| p.into_inner());
            now.duration_since(session.last_used) < SESSION_IDLE
        });
        table.reads.retain(|_, session| {
            let session = session.lock().unwrap_or_else(|p| p.into_inner());
            now.duration_since(session.last_used) < SESSION_IDLE
        });
    }

    fn can_open(table: &SessionTable, user_id: i64) -> Result<(), Problem> {
        if table.writes.len() + table.reads.len() >= SESSION_MAX {
            return Err(Problem::new(
                codes::UNAVAILABLE,
                "文件传输会话过多，请稍后重试",
            ));
        }
        let mine_writes = table
            .writes
            .values()
            .filter(|session| {
                session
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .identity
                    .user_id
                    == user_id
            })
            .count();
        let mine_reads = table
            .reads
            .values()
            .filter(|session| session.lock().unwrap_or_else(|p| p.into_inner()).user_id == user_id)
            .count();
        if mine_writes + mine_reads >= SESSION_PER_USER_MAX {
            return Err(Problem::new(
                codes::UNAVAILABLE,
                "当前用户的文件传输会话过多，请关闭部分传输后重试",
            ));
        }
        Ok(())
    }
}

#[derive(Default)]
struct SessionTable {
    writes: HashMap<String, Arc<Mutex<WriteSession>>>,
    reads: HashMap<String, Arc<Mutex<ReadSession>>>,
}

struct WriteSession {
    pool_id: String,
    path: String,
    parent: File,
    temp_name: String,
    final_name: String,
    file: File,
    identity: FileIdentity,
    mode: u32,
    written: u64,
    overwrite: bool,
    last_used: Instant,
    finalized: bool,
    lease_key: String,
}

impl Drop for WriteSession {
    fn drop(&mut self) {
        release_lease(&self.lease_key);
        if self.finalized {
            return;
        }
        // 尽力删除临时文件；失败只可能留下一个隐藏文件，不能影响主错误。
        let _ = nix::unistd::unlinkat(
            self.parent.as_fd(),
            self.temp_name.as_str(),
            nix::unistd::UnlinkatFlags::NoRemoveDir,
        );
    }
}

struct ReadSession {
    file: File,
    size: u64,
    user_id: i64,
    last_used: Instant,
}

fn session_mismatch() -> Problem {
    Problem::new(codes::FILE_NOT_FOUND, "文件传输会话不存在或已过期")
}

/// 以目标用户身份执行文件操作；Drop 时恢复。
///
/// root 下切换 `fsuid/fsgid` + 附加组，并清空当前线程的 effective capabilities。
/// 非 root（开发模式）只允许操作自己的 UID/GID，不做任何切换。
struct CredentialGuard {
    active: bool,
    previous_uid: Uid,
    previous_gid: Gid,
    previous_groups: Vec<Gid>,
    previous_caps: Option<caps::CapsHashSet>,
}

impl CredentialGuard {
    fn enter(identity: &FileIdentity) -> Result<Self, Problem> {
        if identity.uid == 0 {
            return Err(Problem::new(
                codes::FORBIDDEN,
                "文件操作不允许使用 root 身份",
            ));
        }

        let euid = geteuid();
        if !euid.is_root() {
            if identity.uid != euid.as_raw() || identity.gid != getegid().as_raw() {
                return Err(Problem::new(
                    codes::FORBIDDEN,
                    "Helper 未以 root 运行，只能操作当前进程自己的 UID/GID",
                )
                .with_detail(format!(
                    "请求 uid={} gid={}，进程 uid={} gid={}",
                    identity.uid,
                    identity.gid,
                    euid.as_raw(),
                    getegid().as_raw()
                )));
            }
            return Ok(Self {
                active: false,
                previous_uid: euid,
                previous_gid: getegid(),
                previous_groups: Vec::new(),
                previous_caps: None,
            });
        }

        let previous_groups = getgroups().map_err(|error| map_nix(error, "读取附加组"))?;
        // 宿主机 NSS 才是文件权限的唯一真相：只按映射 UID 解析真实附加组，
        // 不采用 Core 传来的 ovoNAS 逻辑组，避免 Core/DB 伪造高权限 GID 提权。
        let mut group_ids: Vec<u32> = Vec::new();
        if let Ok(Some(user)) = User::from_uid(Uid::from_raw(identity.uid))
            && let Ok(name) = CString::new(user.name.clone())
            && let Ok(host_groups) = getgrouplist(&name, Gid::from_raw(identity.gid))
        {
            group_ids.extend(host_groups.into_iter().map(|gid| gid.as_raw()));
        }
        let _ = &identity.groups;
        let mut groups: Vec<rustix::thread::Gid> = group_ids
            .into_iter()
            .map(rustix::thread::Gid::from_raw)
            .collect();
        let primary = rustix::thread::Gid::from_raw(identity.gid);
        if !groups.contains(&primary) {
            groups.push(primary);
        }
        // 去重，避免 capset 前的参数噪音。
        let mut seen = HashSet::new();
        groups.retain(|gid| seen.insert(gid.as_raw()));

        // 先把 previous 值全部读出来并建立 guard；之后任何一步失败都由 Drop 恢复，
        // 避免把切换了一半的 fsuid/groups/caps 留在 Tokio 阻塞线程上。
        let previous_uid = setfsuid(Uid::from_raw(u32::MAX));
        let previous_gid = setfsgid(Gid::from_raw(u32::MAX));
        let previous_caps = caps::read(None, caps::CapSet::Effective).map_err(|error| {
            Problem::new(codes::INTERNAL, "读取 capability 失败").with_detail(error.to_string())
        })?;
        let mut guard = Self {
            active: true,
            previous_uid,
            previous_gid,
            previous_groups,
            previous_caps: Some(previous_caps),
        };

        rustix::thread::set_thread_groups(&groups)
            .map_err(|error| map_io(error.into(), "切换附加组"))?;
        let _ = setfsuid(Uid::from_raw(identity.uid));
        let _ = setfsgid(Gid::from_raw(identity.gid));
        verify_fsuid(identity.uid)?;
        verify_fsgid(identity.gid)?;
        caps::set(None, caps::CapSet::Effective, &caps::CapsHashSet::new()).map_err(|error| {
            Problem::new(codes::INTERNAL, "清空临时 capability 失败").with_detail(error.to_string())
        })?;
        guard.active = true;
        Ok(guard)
    }
}

impl Drop for CredentialGuard {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        // 先恢复 effective capabilities，才能再次 setfsuid/setgroups。
        if let Some(caps) = self.previous_caps.take() {
            if let Err(error) = caps::set(None, caps::CapSet::Effective, &caps) {
                tracing::error!(%error, "恢复 effective capabilities 失败");
            }
        }
        let _ = setfsuid(self.previous_uid);
        let _ = setfsgid(self.previous_gid);
        let previous: Vec<rustix::thread::Gid> = self
            .previous_groups
            .iter()
            .map(|gid| rustix::thread::Gid::from_raw(gid.as_raw()))
            .collect();
        let _ = rustix::thread::set_thread_groups(&previous);
    }
}

fn verify_fsuid(expected: u32) -> Result<(), Problem> {
    // `setfsuid(-1)` 不会改变值，只返回当前 fsuid。
    let current = setfsuid(Uid::from_raw(u32::MAX));
    if current.as_raw() == expected {
        Ok(())
    } else {
        Err(Problem::new(codes::INTERNAL, "切换 fsuid 失败")
            .with_detail(format!("期望 {expected}，实际 {}", current.as_raw())))
    }
}

fn verify_fsgid(expected: u32) -> Result<(), Problem> {
    let current = setfsgid(Gid::from_raw(u32::MAX));
    if current.as_raw() == expected {
        Ok(())
    } else {
        Err(Problem::new(codes::INTERNAL, "切换 fsgid 失败")
            .with_detail(format!("期望 {expected}，实际 {}", current.as_raw())))
    }
}

fn map_nix(error: nix::Error, context: &str) -> Problem {
    map_io(io::Error::from_raw_os_error(error as i32), context)
}

fn map_io(error: io::Error, context: &str) -> Problem {
    let code = if error.raw_os_error() == Some(nix::errno::Errno::ELOOP as i32) {
        codes::FILE_PATH_INVALID
    } else {
        match error.kind() {
            io::ErrorKind::NotFound => codes::FILE_NOT_FOUND,
            io::ErrorKind::PermissionDenied => codes::FORBIDDEN,
            io::ErrorKind::AlreadyExists => codes::FILE_CONFLICT,
            _ => codes::FILE_IO_ERROR,
        }
    };
    Problem::new(code, context.to_owned()).with_detail(error.to_string())
}

/// 校验挂载点：生产环境必须是 mountinfo 里的 ext4/btrfs 挂载点；
/// 非 root 开发模式退化为“存在的目录”，否则无法在开发机体验文件功能。
fn validate_mount(mount_path: &str) -> Result<(), Problem> {
    if mount_path.trim().is_empty() || !mount_path.starts_with('/') {
        return Err(Problem::new(
            codes::FILE_PATH_INVALID,
            "存储池挂载点必须是绝对路径",
        ));
    }
    crate::policy::ensure_mount(mount_path)?;
    if mount_path.split('/').any(|part| part == "..") {
        return Err(Problem::new(
            codes::FILE_PATH_INVALID,
            "挂载路径不允许包含 ..",
        ));
    }
    if is_system_path(mount_path) {
        return Err(Problem::new(codes::FORBIDDEN, "拒绝对系统路径执行文件操作")
            .with_detail(mount_path.to_owned()));
    }

    if !geteuid().is_root() {
        if !Path::new(mount_path).is_dir() {
            return Err(
                Problem::new(codes::FILE_NOT_FOUND, "开发模式下存储池目录不存在")
                    .with_detail(mount_path.to_owned()),
            );
        }
        return Ok(());
    }

    let host = RealHost::new();
    let entries = read_mountinfo(&host).map_err(|error| {
        Problem::new(codes::INTERNAL, "读取挂载表失败").with_detail(error.to_string())
    })?;
    let entry = find_by_mount_point(&entries, mount_path).ok_or_else(|| {
        Problem::new(codes::FILE_PATH_INVALID, "路径不是已挂载的文件系统")
            .with_detail(mount_path.to_owned())
    })?;
    if !matches!(entry.fs_type.as_str(), "ext4" | "btrfs") {
        return Err(Problem::new(
            codes::FILE_PATH_INVALID,
            "文件操作只支持 ext4 / btrfs 存储池",
        )
        .with_detail(entry.fs_type.clone()));
    }
    if entry.is_read_only() {
        // 读操作可以继续；写操作会在 open 时得到 EROFS，这里不提前拒绝。
        tracing::debug!(mount_path, "存储池当前为只读挂载");
    }
    Ok(())
}

fn is_system_path(path: &str) -> bool {
    const DENY: &[&str] = &[
        "/boot", "/etc", "/usr", "/var", "/proc", "/sys", "/dev", "/run", "/bin", "/sbin", "/lib",
        "/lib64", "/home", "/root",
    ];
    if path == "/" {
        return true;
    }
    DENY.iter().any(|prefix| {
        path == *prefix
            || path
                .strip_prefix(prefix)
                .is_some_and(|rest| rest.starts_with('/'))
    })
}

fn relative_components(path: &str) -> Result<Vec<String>, Problem> {
    if path.contains('\0') {
        return Err(Problem::new(codes::FILE_PATH_INVALID, "路径包含 NUL"));
    }
    if path.starts_with('/') {
        return Err(Problem::new(
            codes::FILE_PATH_INVALID,
            "路径必须相对存储池根，不能以 / 开头",
        ));
    }
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let mut parts = Vec::new();
    for part in trimmed.split('/') {
        if part.is_empty() {
            return Err(Problem::new(codes::FILE_PATH_INVALID, "路径包含空组件"));
        }
        if part == "." || part == ".." {
            return Err(Problem::new(
                codes::FILE_PATH_INVALID,
                "路径不能包含 . 或 ..",
            ));
        }
        if part == TRASH_DIR {
            return Err(Problem::new(
                codes::FORBIDDEN,
                "回收站是内部目录，请通过回收站功能访问",
            ));
        }
        if parts.is_empty() && part == RUNTIME_INTERNAL_DIR {
            return Err(Problem::new(
                codes::FORBIDDEN,
                "运行时存储目录是内部目录，不通过文件管理访问",
            ));
        }
        if part.starts_with(UPLOAD_PREFIX) || part.starts_with(PURGE_PREFIX) {
            return Err(Problem::new(
                codes::FORBIDDEN,
                "内部临时文件不通过文件管理访问",
            ));
        }
        if part.len() > 255 {
            return Err(Problem::new(codes::FILE_PATH_INVALID, "单个路径组件过长"));
        }
        parts.push(part.to_owned());
    }
    Ok(parts)
}

fn single_component(name: &str) -> Result<String, Problem> {
    if name.is_empty() || name.contains('/') || name.contains('\0') || name == "." || name == ".." {
        return Err(Problem::new(
            codes::FILE_PATH_INVALID,
            "名称不能为空、不能包含 /，也不能是 . 或 ..",
        ));
    }
    if name.len() > 255 {
        return Err(Problem::new(codes::FILE_PATH_INVALID, "名称过长"));
    }
    if name.starts_with(UPLOAD_PREFIX)
        || name.starts_with(PURGE_PREFIX)
        || name == RUNTIME_INTERNAL_DIR
    {
        return Err(Problem::new(
            codes::FORBIDDEN,
            "该名称是内部保留名称，请换一个名称",
        ));
    }
    Ok(name.to_owned())
}

fn open_root(mount_path: &str) -> Result<File, Problem> {
    crate::paths::open_dir_nofollow(mount_path)
}

fn user_root_folder(identity: &FileIdentity) -> Result<Option<String>, Problem> {
    identity
        .user_uuid
        .as_deref()
        .map(|raw| {
            uuid::Uuid::parse_str(raw)
                .map(|uuid| uuid.to_string())
                .map_err(|_| Problem::new(codes::FILE_PATH_INVALID, "用户目录标识不合法"))
        })
        .transpose()
}

fn scoped_lease_path(identity: &FileIdentity, path: &str) -> Result<String, Problem> {
    let trimmed = path.trim_matches('/');
    let Some(folder) = user_root_folder(identity)? else {
        return Ok(trimmed.to_owned());
    };
    Ok(if trimmed.is_empty() {
        folder
    } else {
        format!("{folder}/{trimmed}")
    })
}

/// 返回当前用户的个人根目录 fd（`<pool>/<user_uuid>`）。
///
/// * `identity.user_uuid == None` 时保持旧行为，直接使用池根（仅供历史测试/内部调用）；
/// * `create == true` 时在池根创建 0700 个人目录；
/// * `create == false` 且目录不存在时返回 `Ok(None)`，由调用方决定返回空列表或不存在。
fn open_user_root(
    root: &File,
    identity: &FileIdentity,
    create: bool,
) -> Result<Option<File>, Problem> {
    let Some(folder) = user_root_folder(identity)? else {
        return root
            .try_clone()
            .map(Some)
            .map_err(|error| map_io(error, "复制池根目录 fd"));
    };
    let flags = OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
    let fd = match openat(root.as_fd(), folder.as_str(), flags, Mode::empty()) {
        Ok(fd) => fd,
        Err(nix::Error::ENOENT) if create => {
            match nix::sys::stat::mkdirat(
                root.as_fd(),
                folder.as_str(),
                Mode::from_bits_truncate(0o700),
            ) {
                Ok(()) | Err(nix::Error::EEXIST) => {}
                Err(error) => return Err(map_nix(error, "创建用户目录")),
            }
            openat(root.as_fd(), folder.as_str(), flags, Mode::empty())
                .map_err(|error| map_nix(error, "打开用户目录"))?
        }
        Err(nix::Error::ENOENT) => return Ok(None),
        Err(error) => return Err(map_nix(error, "打开用户目录")),
    };
    let dir = File::from(fd);
    let stat = fstat(dir.as_fd()).map_err(|error| map_nix(error, "检查用户目录"))?;
    if stat.st_uid != identity.uid {
        return Err(Problem::new(
            codes::FORBIDDEN,
            "用户目录属主与当前用户不一致",
        ));
    }
    fchmod(dir.as_fd(), Mode::from_bits_truncate(0o700))
        .map_err(|error| map_nix(error, "设置用户目录权限"))?;
    Ok(Some(dir))
}

fn open_scoped_parent(
    root: &File,
    identity: &FileIdentity,
    logical: &[String],
    create_root: bool,
) -> Result<(File, String), Problem> {
    let Some(base) = open_user_root(root, identity, create_root)? else {
        return Err(Problem::new(codes::FILE_NOT_FOUND, "用户目录不存在"));
    };
    open_parent(&base, logical)
}

fn open_dir_chain(root: &File, components: &[String]) -> Result<File, Problem> {
    let mut current = root
        .try_clone()
        .map_err(|error| map_io(error, "复制根目录 fd"))?;
    for component in components {
        let fd = openat(
            current.as_fd(),
            component.as_str(),
            OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
            Mode::empty(),
        )
        .map_err(|error| map_nix(error, &format!("打开目录 {component}")))?;
        current = File::from(fd);
    }
    Ok(current)
}

fn open_parent(root: &File, components: &[String]) -> Result<(File, String), Problem> {
    let (name, parents) = components
        .split_last()
        .ok_or_else(|| Problem::new(codes::FILE_PATH_INVALID, "缺少文件名"))?;
    let parent = open_dir_chain(root, parents)?;
    Ok((parent, name.clone()))
}

fn entry_from_stat(name: &str, stat: &nix::sys::stat::FileStat, link: Option<String>) -> FileEntry {
    let mode = stat.st_mode;
    let kind = match SFlag::from_bits_truncate(mode) {
        SFlag::S_IFDIR => "directory",
        SFlag::S_IFREG => "file",
        SFlag::S_IFLNK => "symlink",
        _ => "other",
    };
    let secs = stat.st_mtime;
    let nanos = u32::try_from(stat.st_mtime_nsec.max(0)).unwrap_or(0);
    let modified_at = Utc
        .timestamp_opt(secs, nanos.min(999_999_999))
        .single()
        .unwrap_or_else(Utc::now);
    FileEntry {
        name: name.to_owned(),
        kind: kind.to_owned(),
        size_bytes: u64::try_from(stat.st_size.max(0)).unwrap_or(0),
        modified_at,
        permissions: mode_string(mode),
        mode,
        uid: stat.st_uid,
        gid: stat.st_gid,
        etag: format!(
            "{:x}-{:x}-{:x}",
            stat.st_ino,
            u64::try_from(stat.st_size.max(0)).unwrap_or(0),
            mtime_ns(stat)
        ),
        target: link,
    }
}

fn mtime_ns(stat: &nix::sys::stat::FileStat) -> i128 {
    i128::from(stat.st_mtime) * 1_000_000_000 + i128::from(stat.st_mtime_nsec)
}

fn mode_string(mode: u32) -> String {
    let kind = match SFlag::from_bits_truncate(mode) {
        SFlag::S_IFDIR => 'd',
        SFlag::S_IFLNK => 'l',
        SFlag::S_IFREG => '-',
        SFlag::S_IFIFO => 'p',
        SFlag::S_IFSOCK => 's',
        SFlag::S_IFCHR => 'c',
        SFlag::S_IFBLK => 'b',
        _ => '?',
    };
    let mut out = String::with_capacity(10);
    out.push(kind);
    let bits = [
        (0o400, 'r'),
        (0o200, 'w'),
        (0o100, 'x'),
        (0o040, 'r'),
        (0o020, 'w'),
        (0o010, 'x'),
        (0o004, 'r'),
        (0o002, 'w'),
        (0o001, 'x'),
    ];
    for (bit, ch) in bits {
        out.push(if mode & bit != 0 { ch } else { '-' });
    }
    out
}

fn stat_at(dir: &File, name: &str) -> Result<nix::sys::stat::FileStat, Problem> {
    fstatat(dir.as_fd(), name, AtFlags::AT_SYMLINK_NOFOLLOW)
        .map_err(|error| map_nix(error, &format!("读取 {name} 的元数据")))
}

fn link_target(dir: &File, name: &str, stat: &nix::sys::stat::FileStat) -> Option<String> {
    if SFlag::from_bits_truncate(stat.st_mode) != SFlag::S_IFLNK {
        return None;
    }
    readlinkat(dir.as_fd(), name)
        .ok()
        .map(|value| value.to_string_lossy().into_owned())
}

/// 列目录。
pub fn list(params: FileListParams) -> Result<FileOperationResult, Problem> {
    validate_mount(&params.mount_path)?;
    let components = relative_components(&params.path)?;
    let _guard = CredentialGuard::enter(&params.identity)?;
    let root = open_root(&params.mount_path)?;
    let Some(base) = open_user_root(&root, &params.identity, false)? else {
        return Ok(FileOperationResult::Listing(FileListResult {
            pool_id: params.pool_id,
            path: params.path,
            entries: Vec::new(),
            total: 0,
            next_offset: None,
            truncated: false,
        }));
    };
    let directory = open_dir_chain(&base, &components)?;

    let mut entries = Vec::new();
    let mut total = 0u64;
    let at_root = components.is_empty();
    let offset = usize::try_from(params.offset).unwrap_or(usize::MAX);
    let limit = params.limit.unwrap_or(DEFAULT_LIMIT).clamp(1, MAX_LIMIT) as usize;

    let dir_fd: OwnedFd = directory
        .try_clone()
        .map_err(|error| map_io(error, "复制目录 fd"))?
        .into();
    let mut dir = Dir::from_fd(dir_fd).map_err(|error| map_nix(error, "读取目录"))?;
    for item in dir.iter() {
        let item = match item {
            Ok(item) => item,
            Err(error) => return Err(map_nix(error, "读取目录项")),
        };
        let name = item.file_name().to_string_lossy();
        if name == "." || name == ".." {
            continue;
        }
        // 池根的回收站与文件系统恢复目录是内部实现，不通过文件浏览器/WebDAV/FTP 暴露。
        if at_root && (name == TRASH_DIR || name == RUNTIME_INTERNAL_DIR || name == "lost+found") {
            continue;
        }
        // 上传/永久删除的内部暂存文件可能因 Helper 重启而残留，不向用户展示。
        if name.starts_with(UPLOAD_PREFIX) || name.starts_with(PURGE_PREFIX) {
            continue;
        }
        let stat = match stat_at(&directory, &name) {
            Ok(stat) => stat,
            Err(_) => continue, // 遍历期间被删除的条目直接跳过。
        };
        total += 1;
        if total <= offset as u64 {
            continue;
        }
        if entries.len() >= limit {
            continue;
        }
        let link = link_target(&directory, &name, &stat);
        entries.push(entry_from_stat(&name, &stat, link));
    }

    let consumed = offset as u64 + entries.len() as u64;
    let next_offset = if consumed < total {
        Some(u32::try_from(consumed).unwrap_or(u32::MAX))
    } else {
        None
    };

    Ok(FileOperationResult::Listing(FileListResult {
        pool_id: params.pool_id,
        path: params.path,
        entries,
        total,
        next_offset,
        truncated: next_offset.is_some(),
    }))
}

/// 读取单个路径的元数据。
pub fn stat(params: FileStatParams) -> Result<FileOperationResult, Problem> {
    validate_mount(&params.mount_path)?;
    let components = relative_components(&params.path)?;
    let _guard = CredentialGuard::enter(&params.identity)?;
    let root = open_root(&params.mount_path)?;
    let Some(base) = open_user_root(&root, &params.identity, false)? else {
        return Err(Problem::new(codes::FILE_NOT_FOUND, "用户目录不存在"));
    };
    if components.is_empty() {
        let stat = stat_at(&base, ".")?;
        return Ok(FileOperationResult::Entry(entry_from_stat("", &stat, None)));
    }
    let (parent, name) = open_parent(&base, &components)?;
    let stat = stat_at(&parent, &name)?;
    let link = link_target(&parent, &name, &stat);
    Ok(FileOperationResult::Entry(entry_from_stat(
        &name, &stat, link,
    )))
}

/// 创建目录（只创建最后一层）。
pub fn mkdir(params: FileMkdirParams) -> Result<FileOperationResult, Problem> {
    validate_mount(&params.mount_path)?;
    let name = single_component(&params.name)?;
    let parents = relative_components(&params.parent)?;
    if parents.is_empty() && name == RUNTIME_INTERNAL_DIR {
        return Err(Problem::new(
            codes::FORBIDDEN,
            "运行时存储目录是内部保留名称",
        ));
    }
    let _op = op_guard();
    let target = if params.parent.trim_matches('/').is_empty() {
        name.clone()
    } else {
        format!("{}/{}", params.parent.trim_matches('/'), name)
    };
    ensure_no_leases(
        &params.mount_path,
        &scoped_lease_path(&params.identity, &target)?,
    )?;
    let _guard = CredentialGuard::enter(&params.identity)?;
    let root = open_root(&params.mount_path)?;
    let base = open_user_root(&root, &params.identity, true)?
        .ok_or_else(|| Problem::new(codes::FILE_NOT_FOUND, "用户目录不存在"))?;
    let parent = open_dir_chain(&base, &parents)?;

    nix::sys::stat::mkdirat(
        parent.as_fd(),
        name.as_str(),
        Mode::from_bits_truncate(0o755),
    )
    .map_err(|error| map_nix(error, "创建目录"))?;

    let stat = stat_at(&parent, &name)?;
    Ok(FileOperationResult::Entry(entry_from_stat(
        &name, &stat, None,
    )))
}

/// 重命名/移动（同一存储池内，原子操作）。
pub fn rename(params: FileRenameParams) -> Result<FileOperationResult, Problem> {
    validate_mount(&params.mount_path)?;
    let from_components = relative_components(&params.from)?;
    let to_components = relative_components(&params.to)?;
    if from_components.is_empty() || to_components.is_empty() {
        return Err(Problem::new(
            codes::FILE_PATH_INVALID,
            "源路径和目标路径都不能是池根",
        ));
    }
    let _op = op_guard();
    ensure_no_leases(
        &params.mount_path,
        &scoped_lease_path(&params.identity, &params.from)?,
    )?;
    ensure_no_leases(
        &params.mount_path,
        &scoped_lease_path(&params.identity, &params.to)?,
    )?;
    let _guard = CredentialGuard::enter(&params.identity)?;
    let root = open_root(&params.mount_path)?;
    let Some(base) = open_user_root(&root, &params.identity, false)? else {
        return Err(Problem::new(codes::FILE_NOT_FOUND, "用户目录不存在"));
    };
    let (from_parent, from_name) = open_parent(&base, &from_components)?;
    let (to_parent, to_name) = open_parent(&base, &to_components)?;

    if !params.overwrite {
        match fstatat(
            to_parent.as_fd(),
            to_name.as_str(),
            AtFlags::AT_SYMLINK_NOFOLLOW,
        ) {
            Ok(_) => {
                return Err(Problem::new(codes::FILE_CONFLICT, "目标已存在").with_detail(to_name));
            }
            Err(nix::Error::ENOENT) => {}
            Err(error) => return Err(map_nix(error, "检查目标路径")),
        }
    }

    let result = if params.overwrite {
        rustix::fs::renameat(
            from_parent.as_fd(),
            from_name.as_str(),
            to_parent.as_fd(),
            to_name.as_str(),
        )
    } else {
        rustix::fs::renameat_with(
            from_parent.as_fd(),
            from_name.as_str(),
            to_parent.as_fd(),
            to_name.as_str(),
            rustix::fs::RenameFlags::NOREPLACE,
        )
    };
    result.map_err(|error| match error {
        rustix::io::Errno::EXIST => Problem::new(codes::FILE_CONFLICT, "目标已存在"),
        other => map_io(other.into(), "重命名失败"),
    })?;

    let stat = stat_at(&to_parent, &to_name)?;
    Ok(FileOperationResult::Renamed(FileRenameResult {
        entry: entry_from_stat(&to_name, &stat, None),
    }))
}

/// 删除到回收站（先校验一次性票据，供 HTTP API / CLI 使用）。
pub fn delete(params: FileDeleteParams) -> Result<FileOperationResult, Problem> {
    if params.ticket.op != ovonas_common::rpc::OperationKind::FileDelete {
        return Err(Problem::new(
            codes::RPC_TARGET_MISMATCH,
            "票据操作类型不是 file.delete",
        ));
    }
    let expected_target = file_target(&params.pool_id, &params.path);
    let expected_digest = file_delete_digest(&params.pool_id, &params.path);
    if params.ticket.target != expected_target || params.ticket.operation_digest != expected_digest
    {
        return Err(Problem::new(
            codes::RPC_TARGET_MISMATCH,
            "票据目标或摘要与删除路径不一致",
        ));
    }
    trash(FileTrashParams {
        pool_id: params.pool_id,
        mount_path: params.mount_path,
        path: params.path,
        identity: params.identity,
    })
}

/// 移到回收站（不带票据；WebDAV/FTP 已认证会话使用）。
pub fn trash(params: FileTrashParams) -> Result<FileOperationResult, Problem> {
    validate_mount(&params.mount_path)?;
    let components = relative_components(&params.path)?;
    let _op = op_guard();
    ensure_no_leases(
        &params.mount_path,
        &scoped_lease_path(&params.identity, &params.path)?,
    )?;
    let _guard = CredentialGuard::enter(&params.identity)?;
    let root = open_root(&params.mount_path)?;
    let (parent, name) = open_scoped_parent(&root, &params.identity, &components, false)?;
    if components.first().is_some_and(|first| first == TRASH_DIR) {
        return Err(Problem::new(codes::FORBIDDEN, "不能直接操作回收站目录"));
    }

    let stat = stat_at(&parent, &name)?;
    drop(_guard);

    // 回收站目录以 root 准备，再 chown 给目标用户；之后以目标用户身份 rename。
    let (trash_dir, meta_dir) = prepare_trash(&params.mount_path, &params.identity)?;
    let _guard = CredentialGuard::enter(&params.identity)?;

    let timestamp = Utc::now().format("%Y%m%d-%H%M%S").to_string();
    let suffix = uuid::Uuid::new_v4().simple().to_string();
    let trash_name = format!("{timestamp}-{suffix}-{name}");
    renameat(
        parent.as_fd(),
        name.as_str(),
        trash_dir.as_fd(),
        trash_name.as_str(),
    )
    .map_err(|error| map_nix(error, "移动到回收站"))?;

    let trashed_to = format!("{TRASH_DIR}/{}/{}", params.identity.uid, trash_name);
    let metadata = serde_json::json!({
        "original_path": params.path,
        "trashed_to": trashed_to,
        "uid": params.identity.uid,
        "gid": params.identity.gid,
        "deleted_at": Utc::now().to_rfc3339(),
        "size_bytes": u64::try_from(stat.st_size.max(0)).unwrap_or(0),
        "mode": stat.st_mode,
        "kind": SFlag::from_bits_truncate(stat.st_mode).bits(),
    });
    let meta_name = format!("{trash_name}.json");
    if let Err(error) = write_meta(&meta_dir, &meta_name, metadata.to_string().as_bytes()) {
        tracing::warn!(%error, "写入回收站元数据失败");
    }

    Ok(FileOperationResult::Delete(FileDeleteResult {
        original_path: params.path,
        trashed_to,
    }))
}

fn prepare_trash(mount_path: &str, identity: &FileIdentity) -> Result<(File, File), Problem> {
    // 不能使用 `create_dir_all` + 绝对路径：池内用户可以预先把 `.ovonas-trash`
    // 换成符号链接，诱导 Helper 在池外创建/chown 目录。这里从池根开始逐级
    // `mkdirat` + `openat(O_NOFOLLOW)`。
    let root = open_root(mount_path)?;
    let trash_mode = if geteuid().is_root() { 0o711 } else { 0o700 };
    let trash = ensure_dir_at(&root, TRASH_DIR, trash_mode)?;
    let uid_name = identity.uid.to_string();
    let user_dir = ensure_dir_at(&trash, &uid_name, 0o700)?;
    let meta_dir = ensure_dir_at(&user_dir, ".ovonas-meta", 0o700)?;

    if geteuid().is_root() {
        // 回收站根目录由 root 持有且只允许遍历（0711）；每个用户的目录与元数据
        // 目录才 chown 给目标 UID 并保持 0700，避免多用户时互相不可访问。
        fchown(
            trash.as_fd(),
            Some(Uid::from_raw(0)),
            Some(Gid::from_raw(0)),
        )
        .map_err(|error| map_nix(error, "设置回收站根目录属主"))?;
        fchmod(trash.as_fd(), Mode::from_bits_truncate(0o711))
            .map_err(|error| map_nix(error, "设置回收站根目录权限"))?;
        for dir in [&user_dir, &meta_dir] {
            fchown(
                dir.as_fd(),
                Some(Uid::from_raw(identity.uid)),
                Some(Gid::from_raw(identity.gid)),
            )
            .map_err(|error| map_nix(error, "设置回收站属主"))?;
            fchmod(dir.as_fd(), Mode::from_bits_truncate(0o700))
                .map_err(|error| map_nix(error, "设置回收站权限"))?;
        }
    }
    Ok((user_dir, meta_dir))
}

/// 打开当前用户回收站目录（以 Helper 进程权限打开固定内部目录，随后调用方切到目标 UID）。
fn open_trash_dirs(root: &File, identity: &FileIdentity) -> Result<Option<(File, File)>, Problem> {
    let trash = match openat(
        root.as_fd(),
        TRASH_DIR,
        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => File::from(fd),
        Err(nix::Error::ENOENT) => return Ok(None),
        Err(error) => return Err(map_nix(error, "打开回收站目录")),
    };
    let uid_name = identity.uid.to_string();
    let user_dir = match openat(
        trash.as_fd(),
        uid_name.as_str(),
        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => File::from(fd),
        Err(nix::Error::ENOENT) => return Ok(None),
        Err(error) => return Err(map_nix(error, "打开用户回收站目录")),
    };
    let meta_dir = match openat(
        user_dir.as_fd(),
        ".ovonas-meta",
        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => File::from(fd),
        Err(nix::Error::ENOENT) => return Ok(None),
        Err(error) => return Err(map_nix(error, "打开回收站元数据目录")),
    };
    Ok(Some((user_dir, meta_dir)))
}

fn validate_trash_name(name: &str) -> Result<String, Problem> {
    let name = name.trim();
    if name.is_empty()
        || name == "."
        || name == ".."
        || name == ".ovonas-meta"
        || name.contains('/')
        || name.contains('\0')
        || name.len() > 255
    {
        return Err(Problem::new(codes::VALIDATION, "回收站条目名不合法"));
    }
    Ok(name.to_owned())
}

const TRASH_META_MAX_BYTES: u64 = 8 * 1024;

fn read_meta(meta_dir: &File, name: &str) -> Result<Option<serde_json::Value>, Problem> {
    use std::io::Read as _;
    let meta_name = format!("{name}.json");
    let fd = match openat(
        meta_dir.as_fd(),
        meta_name.as_str(),
        OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC | OFlag::O_NONBLOCK,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(nix::Error::ENOENT) => return Ok(None),
        Err(error) => return Err(map_nix(error, "打开回收站元数据")),
    };
    let file = File::from(fd);
    let stat =
        nix::sys::stat::fstat(file.as_fd()).map_err(|error| map_nix(error, "检查回收站元数据"))?;
    if SFlag::from_bits_truncate(stat.st_mode) != SFlag::S_IFREG {
        return Err(Problem::new(
            codes::FILE_PATH_INVALID,
            "回收站元数据必须是普通文件",
        ));
    }
    if stat.st_size < 0 || u64::try_from(stat.st_size).unwrap_or(u64::MAX) > TRASH_META_MAX_BYTES {
        return Err(Problem::new(codes::FILE_PATH_INVALID, "回收站元数据过大"));
    }
    let mut text = String::new();
    file.take(TRASH_META_MAX_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(|error| map_io(error, "读取回收站元数据"))?;
    if text.len() as u64 > TRASH_META_MAX_BYTES {
        return Err(Problem::new(codes::FILE_PATH_INVALID, "回收站元数据过大"));
    }
    serde_json::from_str(&text).map(Some).map_err(|error| {
        Problem::new(codes::INTERNAL, "回收站元数据损坏").with_detail(error.to_string())
    })
}

fn kind_from_mode(stat: &nix::sys::stat::FileStat) -> &'static str {
    match SFlag::from_bits_truncate(stat.st_mode) {
        SFlag::S_IFDIR => "directory",
        SFlag::S_IFREG => "file",
        SFlag::S_IFLNK => "symlink",
        _ => "other",
    }
}

/// 递归删除回收站/永久删除目标，不跟随符号链接。
fn remove_tree_at(parent: &File, name: &str, depth: u32) -> Result<(), Problem> {
    if depth > 64 {
        return Err(Problem::new(codes::FILE_PATH_INVALID, "目录嵌套过深"));
    }
    let parent_dev = fstat(parent.as_fd())
        .map_err(|error| map_nix(error, "检查父目录"))?
        .st_dev;
    let parent_mnt =
        crate::paths::mount_id_fd(parent).map_err(|error| map_io(error, "读取父目录挂载点"))?;
    let stat = match fstatat(parent.as_fd(), name, AtFlags::AT_SYMLINK_NOFOLLOW) {
        Ok(stat) => stat,
        Err(nix::Error::ENOENT) => {
            return Err(Problem::new(codes::FILE_NOT_FOUND, "目标不存在"));
        }
        Err(error) => return Err(map_nix(error, "检查目标")),
    };
    if stat.st_dev != parent_dev {
        return Err(
            Problem::new(codes::FILE_PATH_INVALID, "目标包含挂载点，拒绝递归删除")
                .with_detail(name.to_owned()),
        );
    }
    if let Some(parent_mnt) = parent_mnt {
        if let Some(child_mnt) = crate::paths::mount_id_at(parent, name)
            .map_err(|error| map_io(error, "读取目标挂载点"))?
            && child_mnt != parent_mnt
        {
            return Err(
                Problem::new(codes::FILE_PATH_INVALID, "目标包含挂载点，拒绝递归删除")
                    .with_detail(name.to_owned()),
            );
        }
    }
    if SFlag::from_bits_truncate(stat.st_mode) == SFlag::S_IFDIR {
        let fd = openat(
            parent.as_fd(),
            name,
            OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
            Mode::empty(),
        )
        .map_err(|error| map_nix(error, "打开目录"))?;
        let dir = File::from(fd);
        let mut children = Vec::new();
        {
            let cloned: OwnedFd = dir
                .try_clone()
                .map_err(|error| map_io(error, "复制目录 fd"))?
                .into();
            let mut iter = Dir::from_fd(cloned).map_err(|error| map_nix(error, "读取目录"))?;
            for item in iter.iter() {
                let item = item.map_err(|error| map_nix(error, "读取目录项"))?;
                let child = item.file_name().to_string_lossy().into_owned();
                if child != "." && child != ".." {
                    children.push(child);
                }
            }
        }
        for child in children {
            remove_tree_at(&dir, &child, depth + 1)?;
        }
        drop(dir);
        nix::unistd::unlinkat(parent.as_fd(), name, nix::unistd::UnlinkatFlags::RemoveDir)
            .map_err(|error| map_nix(error, "删除目录"))?;
    } else {
        nix::unistd::unlinkat(
            parent.as_fd(),
            name,
            nix::unistd::UnlinkatFlags::NoRemoveDir,
        )
        .map_err(|error| map_nix(error, "删除文件"))?;
    }
    Ok(())
}

fn remove_meta(meta_dir: &File, name: &str) {
    let meta_name = format!("{name}.json");
    let _ = nix::unistd::unlinkat(
        meta_dir.as_fd(),
        meta_name.as_str(),
        nix::unistd::UnlinkatFlags::NoRemoveDir,
    );
}

/// 列出当前用户在指定池的回收站条目。
pub fn trash_list(params: FileTrashListParams) -> Result<FileOperationResult, Problem> {
    validate_mount(&params.mount_path)?;
    let root = open_root(&params.mount_path)?;
    let dirs = open_trash_dirs(&root, &params.identity)?;
    let _guard = CredentialGuard::enter(&params.identity)?;
    let Some((user_dir, meta_dir)) = dirs else {
        return Ok(FileOperationResult::TrashListing(FileTrashListResult {
            items: Vec::new(),
        }));
    };
    let mut names = Vec::new();
    {
        let cloned: OwnedFd = user_dir
            .try_clone()
            .map_err(|error| map_io(error, "复制回收站目录 fd"))?
            .into();
        let mut iter = Dir::from_fd(cloned).map_err(|error| map_nix(error, "读取回收站目录"))?;
        for item in iter.iter() {
            let item = item.map_err(|error| map_nix(error, "读取回收站目录项"))?;
            let name = item.file_name().to_string_lossy().into_owned();
            if name == "." || name == ".." || name == ".ovonas-meta" {
                continue;
            }
            names.push(name);
        }
    }
    names.sort();
    let mut items = Vec::with_capacity(names.len());
    for name in names {
        let stat = match stat_at(&user_dir, &name) {
            Ok(stat) => stat,
            Err(_) => continue,
        };
        let meta = read_meta(&meta_dir, &name).ok().flatten();
        let original_path = meta
            .as_ref()
            .and_then(|value| value.get("original_path"))
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let deleted_at = meta
            .as_ref()
            .and_then(|value| value.get("deleted_at"))
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned);
        let size_bytes = u64::try_from(stat.st_size.max(0)).unwrap_or(0);
        items.push(TrashItem {
            trashed_name: name.clone(),
            original_path,
            trashed_to: format!("{TRASH_DIR}/{}/{}", params.identity.uid, name),
            deleted_at,
            size_bytes,
            kind: kind_from_mode(&stat).to_owned(),
            mode: stat.st_mode & 0o7777,
        });
    }
    Ok(FileOperationResult::TrashListing(FileTrashListResult {
        items,
    }))
}

/// 恢复回收站条目到原路径（不覆盖已存在的目标）。
pub fn trash_restore(params: FileTrashRestoreParams) -> Result<FileOperationResult, Problem> {
    validate_mount(&params.mount_path)?;
    let name = validate_trash_name(&params.trashed_name)?;
    let _op = op_guard();
    let root = open_root(&params.mount_path)?;
    let dirs = open_trash_dirs(&root, &params.identity)?;
    let Some((user_dir, meta_dir)) = dirs else {
        return Err(Problem::new(codes::FILE_NOT_FOUND, "回收站中没有该条目"));
    };
    let _guard = CredentialGuard::enter(&params.identity)?;
    let meta = read_meta(&meta_dir, &name)?
        .ok_or_else(|| Problem::new(codes::FILE_NOT_FOUND, "回收站条目缺少元数据"))?;
    let original_path = meta
        .get("original_path")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .trim()
        .to_owned();
    if original_path.is_empty() {
        return Err(Problem::new(codes::FILE_NOT_FOUND, "回收站条目缺少原路径"));
    }
    let components = relative_components(&original_path)?;
    if components.is_empty() {
        return Err(Problem::new(codes::FILE_PATH_INVALID, "不能恢复到池根"));
    }
    ensure_no_leases(
        &params.mount_path,
        &scoped_lease_path(&params.identity, &original_path)?,
    )?;
    let (parent, original_name) = open_scoped_parent(&root, &params.identity, &components, true)?;
    if fstatat(
        parent.as_fd(),
        original_name.as_str(),
        AtFlags::AT_SYMLINK_NOFOLLOW,
    )
    .is_ok()
    {
        return Err(
            Problem::new(codes::FILE_CONFLICT, "原路径已存在，无法恢复").with_detail(original_path)
        );
    }
    rustix::fs::renameat_with(
        user_dir.as_fd(),
        name.as_str(),
        parent.as_fd(),
        original_name.as_str(),
        rustix::fs::RenameFlags::NOREPLACE,
    )
    .map_err(|error| match error {
        rustix::io::Errno::EXIST => Problem::new(codes::FILE_CONFLICT, "原路径已存在，无法恢复"),
        other => map_io(other.into(), "恢复回收站条目失败"),
    })?;
    remove_meta(&meta_dir, &name);
    let stat = stat_at(&parent, &original_name)?;
    Ok(FileOperationResult::Restored(FileRenameResult {
        entry: entry_from_stat(&original_name, &stat, None),
    }))
}

/// 永久删除回收站中的单个条目。
pub fn trash_purge(params: FileTrashPurgeParams) -> Result<FileOperationResult, Problem> {
    validate_mount(&params.mount_path)?;
    let name = validate_trash_name(&params.trashed_name)?;
    let _op = op_guard();
    let root = open_root(&params.mount_path)?;
    let dirs = open_trash_dirs(&root, &params.identity)?;
    let Some((user_dir, meta_dir)) = dirs else {
        return Err(Problem::new(codes::FILE_NOT_FOUND, "回收站中没有该条目"));
    };
    let _guard = CredentialGuard::enter(&params.identity)?;
    remove_tree_at(&user_dir, &name, 0)?;
    remove_meta(&meta_dir, &name);
    Ok(FileOperationResult::Purged)
}

/// 清空当前用户在指定池的全部回收站条目。
pub fn trash_empty(params: FileTrashEmptyParams) -> Result<FileOperationResult, Problem> {
    validate_mount(&params.mount_path)?;
    let _op = op_guard();
    let root = open_root(&params.mount_path)?;
    let dirs = open_trash_dirs(&root, &params.identity)?;
    let Some((user_dir, meta_dir)) = dirs else {
        return Ok(FileOperationResult::TrashEmptied { count: 0 });
    };
    let _guard = CredentialGuard::enter(&params.identity)?;
    let mut names = Vec::new();
    {
        let cloned: OwnedFd = user_dir
            .try_clone()
            .map_err(|error| map_io(error, "复制回收站目录 fd"))?
            .into();
        let mut iter = Dir::from_fd(cloned).map_err(|error| map_nix(error, "读取回收站目录"))?;
        for item in iter.iter() {
            let item = item.map_err(|error| map_nix(error, "读取回收站目录项"))?;
            let name = item.file_name().to_string_lossy().into_owned();
            if name != "." && name != ".." && name != ".ovonas-meta" {
                names.push(name);
            }
        }
    }
    let mut count = 0u64;
    for name in names {
        remove_tree_at(&user_dir, &name, 0)?;
        remove_meta(&meta_dir, &name);
        count += 1;
    }
    // 清理可能残留的孤立元数据文件。
    let mut meta_names = Vec::new();
    {
        let cloned: OwnedFd = meta_dir
            .try_clone()
            .map_err(|error| map_io(error, "复制元数据目录 fd"))?
            .into();
        let mut iter = Dir::from_fd(cloned).map_err(|error| map_nix(error, "读取元数据目录"))?;
        for item in iter.iter() {
            let item = item.map_err(|error| map_nix(error, "读取元数据目录项"))?;
            let name = item.file_name().to_string_lossy().into_owned();
            if name != "." && name != ".." {
                meta_names.push(name);
            }
        }
    }
    for name in meta_names {
        let _ = nix::unistd::unlinkat(
            meta_dir.as_fd(),
            name.as_str(),
            nix::unistd::UnlinkatFlags::NoRemoveDir,
        );
    }
    Ok(FileOperationResult::TrashEmptied { count })
}

fn remove_live_path(mount_path: &str, identity: &FileIdentity, path: &str) -> Result<(), Problem> {
    validate_mount(mount_path)?;
    let components = relative_components(path)?;
    if components.is_empty() {
        return Err(Problem::new(codes::FILE_PATH_INVALID, "不能永久删除池根"));
    }
    let _op = op_guard();
    ensure_no_leases(mount_path, &scoped_lease_path(identity, path)?)?;
    let _guard = CredentialGuard::enter(identity)?;
    let root = open_root(mount_path)?;
    let (parent, name) = open_scoped_parent(&root, identity, &components, false)?;
    remove_tree_at(&parent, &name, 0)?;
    Ok(())
}

/// 直接永久删除文件或目录（Shift+Delete），不进入回收站。
pub fn purge_path(params: FilePurgeParams) -> Result<FileOperationResult, Problem> {
    remove_live_path(&params.mount_path, &params.identity, &params.path)?;
    Ok(FileOperationResult::Purged)
}

/// 批量永久删除前的只读预检：校验路径、是否存在、租约与父子重叠。
/// 该步骤在 Helper 消费一次性票据之前执行，避免非法请求白耗票据。
pub fn validate_purge_batch(params: &FilePurgeBatchParams) -> Result<(), Problem> {
    if params.items.is_empty() {
        return Err(Problem::new(codes::VALIDATION, "批量永久删除列表不能为空"));
    }
    let mut by_mount: HashMap<String, Vec<String>> = HashMap::new();
    let mut normalized_items = Vec::with_capacity(params.items.len());
    for item in &params.items {
        validate_mount(&item.mount_path)?;
        let components = relative_components(&item.path)?;
        if components.is_empty() {
            return Err(Problem::new(codes::FILE_PATH_INVALID, "不能永久删除池根"));
        }
        let normalized = components.join("/");
        ensure_no_leases(
            &item.mount_path,
            &scoped_lease_path(&params.identity, &normalized)?,
        )?;
        by_mount
            .entry(item.mount_path.trim_end_matches('/').to_owned())
            .or_default()
            .push(normalized.clone());
        normalized_items.push((item, normalized));
    }
    for paths in by_mount.values_mut() {
        paths.sort();
        for pair in paths.windows(2) {
            if pair[0] == pair[1] {
                return Err(
                    Problem::new(codes::CONFLICT, "批量永久删除列表包含重复路径")
                        .with_detail(pair[0].clone()),
                );
            }
            if pair[1].starts_with(&format!("{}/", pair[0])) {
                return Err(Problem::new(
                    codes::FILE_CONFLICT,
                    "批量永久删除列表不能同时包含父目录及其子项",
                )
                .with_detail(format!("{} / {}", pair[0], pair[1])));
            }
        }
    }
    for (item, normalized) in normalized_items {
        let _guard = CredentialGuard::enter(&params.identity)?;
        let root = open_root(&item.mount_path)?;
        let components: Vec<String> = normalized.split('/').map(str::to_owned).collect();
        let (parent, name) = open_scoped_parent(&root, &params.identity, &components, false)?;
        match fstatat(parent.as_fd(), name.as_str(), AtFlags::AT_SYMLINK_NOFOLLOW) {
            Ok(_) => {}
            Err(nix::Error::ENOENT) => {
                return Err(
                    Problem::new(codes::FILE_NOT_FOUND, "待永久删除的目标不存在")
                        .with_detail(normalized),
                );
            }
            Err(error) => return Err(map_nix(error, "检查待删除目标")),
        }
    }
    Ok(())
}

struct StagedPurge {
    parent: File,
    temp_name: String,
    original_name: String,
    identity: FileIdentity,
}

/// 批量永久删除多个文件/目录（可跨存储池）：先全部重命名到同目录随机隐藏名
/// （可回滚阶段），全部成功后再逐个递归删除；任一步校验/重命名失败会恢复原名。
pub fn purge_batch(params: FilePurgeBatchParams) -> Result<FileOperationResult, Problem> {
    validate_purge_batch(&params)?;
    let _op = op_guard();
    let mut staged: Vec<StagedPurge> = Vec::with_capacity(params.items.len());
    let stage_result: Result<(), Problem> = (|| {
        for item in &params.items {
            let components = relative_components(&item.path)?;
            let _guard = CredentialGuard::enter(&params.identity)?;
            let root = open_root(&item.mount_path)?;
            let (parent, original_name) =
                open_scoped_parent(&root, &params.identity, &components, false)?;
            let temp_name = format!("{PURGE_PREFIX}{}", uuid::Uuid::new_v4().simple());
            rustix::fs::renameat_with(
                parent.as_fd(),
                original_name.as_str(),
                parent.as_fd(),
                temp_name.as_str(),
                rustix::fs::RenameFlags::NOREPLACE,
            )
            .map_err(|error| map_io(error.into(), "暂存待永久删除目标失败"))?;
            staged.push(StagedPurge {
                parent,
                temp_name,
                original_name,
                identity: params.identity.clone(),
            });
        }
        Ok(())
    })();
    if let Err(problem) = stage_result {
        for item in staged.into_iter().rev() {
            if CredentialGuard::enter(&item.identity).is_ok()
                && let Err(error) = rustix::fs::renameat_with(
                    item.parent.as_fd(),
                    item.temp_name.as_str(),
                    item.parent.as_fd(),
                    item.original_name.as_str(),
                    rustix::fs::RenameFlags::NOREPLACE,
                )
            {
                tracing::warn!(%error, path = %item.original_name, "回滚暂存项失败，保留暂存文件");
            }
        }
        return Err(problem);
    }

    // 原路径已全部消失；逐个删除隐藏暂存项。删除权限/树内容错误仍可能发生在
    // 这一步，但不会留下“部分原路径已删、部分未删”的可观察半成品状态。
    let mut first_error: Option<Problem> = None;
    for item in staged {
        let outcome = (|| {
            let _guard = CredentialGuard::enter(&item.identity)?;
            remove_tree_at(&item.parent, &item.temp_name, 0)
        })();
        if let Err(problem) = outcome
            && first_error.is_none()
        {
            first_error = Some(problem);
        }
    }
    if let Some(problem) = first_error {
        return Err(problem);
    }
    Ok(FileOperationResult::Purged)
}

fn ensure_dir_at(parent: &File, name: &str, mode: u32) -> Result<File, Problem> {
    match nix::sys::stat::mkdirat(parent.as_fd(), name, Mode::from_bits_truncate(mode)) {
        Ok(()) | Err(nix::Error::EEXIST) => {}
        Err(error) => return Err(map_nix(error, "创建回收站目录")),
    }
    let fd = openat(
        parent.as_fd(),
        name,
        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        Mode::empty(),
    )
    .map_err(|error| map_nix(error, "打开回收站目录"))?;
    Ok(File::from(fd))
}

fn write_meta(dir: &File, name: &str, bytes: &[u8]) -> Result<(), Problem> {
    let fd = openat(
        dir.as_fd(),
        name,
        OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        Mode::from_bits_truncate(0o600),
    )
    .map_err(|error| map_nix(error, "创建回收站元数据"))?;
    let mut file = File::from(fd);
    std::io::Write::write_all(&mut file, bytes)
        .map_err(|error| map_io(error, "写入回收站元数据"))?;
    Ok(())
}

/// 打开写会话：创建同目录临时文件。
pub fn write_open(
    params: FileWriteOpenParams,
    sessions: &FileSessions,
) -> Result<FileOperationResult, Problem> {
    validate_mount(&params.mount_path)?;
    let components = relative_components(&params.path)?;
    if components.is_empty() {
        return Err(Problem::new(codes::FILE_PATH_INVALID, "上传路径不能是池根"));
    }
    let _op = op_guard();
    let session_id = uuid::Uuid::new_v4().to_string();
    let lease_path = scoped_lease_path(&params.identity, &params.path)?;
    let mut lease = LeaseGuard::new(&params.mount_path, &lease_path, &session_id)?;
    let _guard = CredentialGuard::enter(&params.identity)?;
    let root = open_root(&params.mount_path)?;
    let (parent, final_name) = open_scoped_parent(&root, &params.identity, &components, true)?;

    if !params.overwrite {
        match fstatat(
            parent.as_fd(),
            final_name.as_str(),
            AtFlags::AT_SYMLINK_NOFOLLOW,
        ) {
            Ok(_) => {
                return Err(
                    Problem::new(codes::FILE_CONFLICT, "目标已存在；如需覆盖请显式允许")
                        .with_detail(final_name),
                );
            }
            Err(nix::Error::ENOENT) => {}
            Err(error) => return Err(map_nix(error, "检查目标文件")),
        }
    }

    let temp_name = format!("{UPLOAD_PREFIX}{}", uuid::Uuid::new_v4().simple());
    let fd = openat(
        parent.as_fd(),
        temp_name.as_str(),
        OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        Mode::from_bits_truncate(0o600),
    )
    .map_err(|error| map_nix(error, "创建上传临时文件"))?;
    let file = File::from(fd);
    drop(_guard);

    let mut table = sessions.lock();
    FileSessions::cleanup(&mut table);
    if let Err(problem) = FileSessions::can_open(&table, params.identity.user_id) {
        let _ = nix::unistd::unlinkat(
            parent.as_fd(),
            temp_name.as_str(),
            nix::unistd::UnlinkatFlags::NoRemoveDir,
        );
        return Err(problem);
    }
    table.writes.insert(
        session_id.clone(),
        Arc::new(Mutex::new(WriteSession {
            pool_id: params.pool_id,
            path: params.path,
            parent,
            temp_name,
            final_name,
            file,
            identity: params.identity,
            mode: params.mode.unwrap_or(0o644) & 0o7777,
            written: 0,
            overwrite: params.overwrite,
            last_used: Instant::now(),
            finalized: false,
            lease_key: lease.transfer(),
        })),
    );
    Ok(FileOperationResult::WriteOpen(FileWriteOpenResult {
        session_id,
        max_chunk: FILE_CHUNK_MAX,
    }))
}

/// 写入一个分块。`offset` 必须等于累计写入量，避免乱序写造成空洞。
pub fn write_chunk(
    params: FileWriteChunkParams,
    sessions: &FileSessions,
) -> Result<FileOperationResult, Problem> {
    let bytes = decode_file_chunk(&params.data)?;
    if bytes.len() > FILE_CHUNK_MAX as usize {
        return Err(Problem::new(codes::VALIDATION, "文件分块超过上限"));
    }
    let session_arc = {
        let mut table = sessions.lock();
        FileSessions::cleanup(&mut table);
        table
            .writes
            .get(&params.session_id)
            .cloned()
            .ok_or_else(session_mismatch)?
    };
    let mut session = session_arc.lock().unwrap_or_else(|p| p.into_inner());
    if session.identity.user_id != params.user_id {
        return Err(session_mismatch());
    }
    if params.offset != session.written {
        return Err(Problem::new(codes::FILE_CONFLICT, "上传分块 offset 不连续")
            .with_detail(format!("期望 {}，收到 {}", session.written, params.offset)));
    }
    session
        .file
        .write_all_at(&bytes, session.written)
        .map_err(|error| map_io(error, "写入上传临时文件"))?;
    session.written += bytes.len() as u64;
    session.last_used = Instant::now();
    Ok(FileOperationResult::WriteChunk(FileWriteChunkResult {
        written: bytes.len() as u64,
        total: session.written,
    }))
}

/// 完成上传：fsync + chmod + 原子 rename。
pub fn write_close(
    params: FileWriteCloseParams,
    sessions: &FileSessions,
) -> Result<FileOperationResult, Problem> {
    let _op = op_guard();
    let session_arc = {
        let mut table = sessions.lock();
        FileSessions::cleanup(&mut table);
        let Some(arc) = table.writes.get(&params.session_id).cloned() else {
            return Err(session_mismatch());
        };
        if arc
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .identity
            .user_id
            != params.user_id
        {
            return Err(session_mismatch());
        }
        table.writes.remove(&params.session_id);
        arc
    };
    let mut session = session_arc.lock().unwrap_or_else(|p| p.into_inner());

    let _guard = CredentialGuard::enter(&session.identity)?;
    session
        .file
        .sync_all()
        .map_err(|error| map_io(error, "同步上传文件"))?;
    fchmod(session.file.as_fd(), Mode::from_bits_truncate(session.mode))
        .map_err(|error| map_nix(error, "设置上传文件权限"))?;

    // 使用 rustix 的 syscall 封装：不依赖目标 glibc 是否导出 `renameat2`
    // 符号（aarch64 交叉镜像的旧 glibc 没有），也避免为了 no-replace 写 unsafe。
    let result = if session.overwrite {
        rustix::fs::renameat(
            session.parent.as_fd(),
            session.temp_name.as_str(),
            session.parent.as_fd(),
            session.final_name.as_str(),
        )
    } else {
        rustix::fs::renameat_with(
            session.parent.as_fd(),
            session.temp_name.as_str(),
            session.parent.as_fd(),
            session.final_name.as_str(),
            rustix::fs::RenameFlags::NOREPLACE,
        )
    };
    if let Err(error) = result {
        return Err(match error {
            rustix::io::Errno::EXIST => Problem::new(codes::FILE_CONFLICT, "目标已存在"),
            other => map_io(other.into(), "上传文件落位失败"),
        });
    }
    session.finalized = true;

    let stat = stat_at(&session.parent, &session.final_name)?;
    Ok(FileOperationResult::WriteClose(entry_from_stat(
        &session.final_name,
        &stat,
        None,
    )))
}

/// 放弃上传，删除临时文件。
pub fn write_abort(
    params: FileWriteAbortParams,
    sessions: &FileSessions,
) -> Result<FileOperationResult, Problem> {
    let _op = op_guard();
    let removed = {
        let mut table = sessions.lock();
        FileSessions::cleanup(&mut table);
        let Some(arc) = table.writes.get(&params.session_id).cloned() else {
            return Ok(FileOperationResult::Aborted);
        };
        if arc
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .identity
            .user_id
            != params.user_id
        {
            return Err(session_mismatch());
        }
        table.writes.remove(&params.session_id)
    };
    drop(removed);
    Ok(FileOperationResult::Aborted)
}

/// 打开读会话。
pub fn read_open(
    params: FileReadOpenParams,
    sessions: &FileSessions,
) -> Result<FileOperationResult, Problem> {
    validate_mount(&params.mount_path)?;
    let components = relative_components(&params.path)?;
    let _guard = CredentialGuard::enter(&params.identity)?;
    let root = open_root(&params.mount_path)?;
    let (parent, name) = open_scoped_parent(&root, &params.identity, &components, false)?;
    // 先以不跟随符号链接的方式确认类型，避免对 FIFO 等特殊文件执行阻塞式 open。
    let before = stat_at(&parent, &name)?;
    if SFlag::from_bits_truncate(before.st_mode) != SFlag::S_IFREG {
        return Err(Problem::new(codes::FILE_PATH_INVALID, "只允许下载普通文件"));
    }
    let fd = openat(
        parent.as_fd(),
        name.as_str(),
        OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC | OFlag::O_NONBLOCK,
        Mode::empty(),
    )
    .map_err(|error| map_nix(error, "打开文件"))?;
    let file = File::from(fd);
    let stat = fstat(file.as_fd()).map_err(|error| map_nix(error, "检查文件"))?;
    if SFlag::from_bits_truncate(stat.st_mode) != SFlag::S_IFREG
        || stat.st_dev != before.st_dev
        || stat.st_ino != before.st_ino
    {
        return Err(Problem::new(
            codes::FILE_PATH_INVALID,
            "只允许下载普通文件，且文件在打开过程中发生了变化",
        ));
    }
    let size = u64::try_from(stat.st_size.max(0)).unwrap_or(0);
    let etag = format!("{:x}-{:x}-{:x}", stat.st_ino, size, mtime_ns(&stat));
    drop(_guard);

    let mut table = sessions.lock();
    FileSessions::cleanup(&mut table);
    FileSessions::can_open(&table, params.identity.user_id)?;
    let session_id = uuid::Uuid::new_v4().to_string();
    table.reads.insert(
        session_id.clone(),
        Arc::new(Mutex::new(ReadSession {
            file,
            size,
            user_id: params.identity.user_id,
            last_used: Instant::now(),
        })),
    );
    Ok(FileOperationResult::ReadOpen(FileReadOpenResult {
        session_id,
        size,
        etag,
        max_chunk: FILE_CHUNK_MAX,
    }))
}

/// 读取一个分块。
pub fn read_chunk(
    params: FileReadChunkParams,
    sessions: &FileSessions,
) -> Result<FileOperationResult, Problem> {
    let len = params.len.min(FILE_CHUNK_MAX) as usize;
    if len == 0 {
        return Err(Problem::new(codes::VALIDATION, "读取长度不能为 0"));
    }
    let session_arc = {
        let mut table = sessions.lock();
        FileSessions::cleanup(&mut table);
        table
            .reads
            .get(&params.session_id)
            .cloned()
            .ok_or_else(session_mismatch)?
    };
    let mut session = session_arc.lock().unwrap_or_else(|p| p.into_inner());
    if session.user_id != params.user_id {
        return Err(session_mismatch());
    }
    if params.offset > session.size {
        return Err(Problem::new(codes::VALIDATION, "读取 offset 超出文件大小"));
    }
    let mut buffer = vec![0u8; len];
    let read = session
        .file
        .read_at(&mut buffer, params.offset)
        .map_err(|error| map_io(error, "读取文件"))?;
    buffer.truncate(read);
    // 文件在会话期间被截断时 read_at 可能返回 0；此时必须结束，否则 Core 会空转。
    let eof = read == 0 || params.offset + read as u64 >= session.size;
    session.last_used = Instant::now();
    Ok(FileOperationResult::ReadChunk(FileReadChunkResult {
        data: encode_file_chunk(&buffer),
        eof,
    }))
}

/// 关闭读会话。
pub fn read_close(
    params: FileReadCloseParams,
    sessions: &FileSessions,
) -> Result<FileOperationResult, Problem> {
    let mut table = sessions.lock();
    FileSessions::cleanup(&mut table);
    let Some(arc) = table.reads.get(&params.session_id).cloned() else {
        return Ok(FileOperationResult::Closed);
    };
    if arc.lock().unwrap_or_else(|p| p.into_inner()).user_id != params.user_id {
        return Err(session_mismatch());
    }
    table.reads.remove(&params.session_id);
    Ok(FileOperationResult::Closed)
}

/// 会话里只用于诊断的路径（避免 `dead_code`，也便于未来写进度）。
#[allow(dead_code)]
fn session_label(session: &WriteSession) -> (&str, &str) {
    (session.pool_id.as_str(), session.path.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn identity() -> FileIdentity {
        FileIdentity {
            user_id: 1,
            uid: geteuid().as_raw(),
            gid: getegid().as_raw(),
            groups: Vec::new(),
            username: Some("tester".to_owned()),
            user_uuid: None,
        }
    }

    fn mount(dir: &tempfile::TempDir) -> String {
        dir.path().to_string_lossy().into_owned()
    }

    #[test]
    fn file_operations_are_scoped_to_user_uuid_directory() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mount_path = mount(&dir);
        let uuid_a = uuid::Uuid::new_v4().to_string();
        let uuid_b = uuid::Uuid::new_v4().to_string();
        let mut alice = identity();
        alice.user_uuid = Some(uuid_a.clone());
        let mut bob = identity();
        bob.user_uuid = Some(uuid_b.clone());

        let created = mkdir(FileMkdirParams {
            pool_id: "pool-1".to_owned(),
            mount_path: mount_path.clone(),
            parent: String::new(),
            name: "docs".to_owned(),
            identity: alice.clone(),
        })
        .expect("mkdir in user root");
        assert!(matches!(created, FileOperationResult::Entry(_)));
        assert!(dir.path().join(&uuid_a).join("docs").is_dir());
        assert!(!dir.path().join("docs").exists());

        let FileOperationResult::Listing(listing) = list(FileListParams {
            pool_id: "pool-1".to_owned(),
            mount_path: mount_path.clone(),
            path: String::new(),
            offset: 0,
            limit: Some(100),
            identity: alice.clone(),
        })
        .expect("list own root") else {
            panic!("listing");
        };
        assert_eq!(listing.entries.len(), 1);
        assert_eq!(listing.entries[0].name, "docs");

        let FileOperationResult::Listing(other) = list(FileListParams {
            pool_id: "pool-1".to_owned(),
            mount_path: mount_path.clone(),
            path: String::new(),
            offset: 0,
            limit: Some(100),
            identity: bob.clone(),
        })
        .expect("list other root") else {
            panic!("listing");
        };
        assert!(other.entries.is_empty(), "不能看到其他用户的目录");
        assert!(
            stat(FileStatParams {
                pool_id: "pool-1".to_owned(),
                mount_path: mount_path.clone(),
                path: "docs".to_owned(),
                identity: bob,
            })
            .is_err()
        );
    }

    #[test]
    fn rejects_unsafe_paths() {
        for path in ["/etc/passwd", "a/../../b", "a//b", "./a", "a/./b", "a\0b"] {
            assert!(relative_components(path).is_err(), "{path} 应该被拒绝");
        }
        assert_eq!(
            relative_components("media/movies").expect("ok"),
            vec!["media", "movies"]
        );
        assert!(relative_components("").expect("root").is_empty());
        assert!(relative_components(".ovonas").is_err());
        assert!(relative_components(".ovonas-upload-abc").is_err());
        assert!(relative_components("media/.ovonas-purge-abc").is_err());
        assert!(relative_components(".ovonas/runtime/1000").is_err());
    }

    #[test]
    fn read_open_rejects_fifo_without_blocking() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mount_path = mount(&dir);
        let fifo = dir.path().join("pipe");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("mkfifo");
        assert!(status.success());
        let sessions = FileSessions::default();
        let error = read_open(
            FileReadOpenParams {
                pool_id: "pool-1".to_owned(),
                mount_path,
                path: "pipe".to_owned(),
                identity: identity(),
            },
            &sessions,
        )
        .expect_err("FIFO 应被拒绝");
        assert_eq!(error.code, codes::FILE_PATH_INVALID);
    }

    #[test]
    fn formats_permissions() {
        assert_eq!(mode_string(0o040755), "drwxr-xr-x");
        assert_eq!(mode_string(0o100644), "-rw-r--r--");
    }

    #[test]
    fn single_component_rejects_slashes() {
        assert!(single_component("a/b").is_err());
        assert!(single_component("..").is_err());
        assert_eq!(single_component("docs").expect("ok"), "docs");
    }

    #[test]
    fn lists_mkdirs_uploads_downloads_and_deletes() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mount_path = mount(&dir);
        let identity = identity();

        // mkdir
        let result = mkdir(FileMkdirParams {
            pool_id: "pool-1".to_owned(),
            mount_path: mount_path.clone(),
            parent: String::new(),
            name: "docs".to_owned(),
            identity: identity.clone(),
        })
        .expect("mkdir");
        assert!(matches!(result, FileOperationResult::Entry(_)));

        let sessions = FileSessions::default();
        // upload two chunks
        let open = write_open(
            FileWriteOpenParams {
                pool_id: "pool-1".to_owned(),
                mount_path: mount_path.clone(),
                path: "docs/a.txt".to_owned(),
                overwrite: false,
                mode: None,
                identity: identity.clone(),
            },
            &sessions,
        )
        .expect("open write");
        let FileOperationResult::WriteOpen(open) = open else {
            panic!("open")
        };
        for (offset, text) in [(0u64, "hello "), (6, "world")] {
            write_chunk(
                FileWriteChunkParams {
                    session_id: open.session_id.clone(),
                    user_id: 1,
                    offset,
                    data: encode_file_chunk(text.as_bytes()),
                },
                &sessions,
            )
            .expect("chunk");
        }
        write_close(
            FileWriteCloseParams {
                session_id: open.session_id.clone(),
                user_id: 1,
            },
            &sessions,
        )
        .expect("close");

        // list
        let listing = list(FileListParams {
            pool_id: "pool-1".to_owned(),
            mount_path: mount_path.clone(),
            path: "docs".to_owned(),
            offset: 0,
            limit: None,
            identity: identity.clone(),
        })
        .expect("list");
        let FileOperationResult::Listing(listing) = listing else {
            panic!("listing")
        };
        assert_eq!(listing.entries.len(), 1);
        assert_eq!(listing.entries[0].name, "a.txt");
        assert_eq!(listing.entries[0].size_bytes, 11);

        // read
        let read_open = read_open(
            FileReadOpenParams {
                pool_id: "pool-1".to_owned(),
                mount_path: mount_path.clone(),
                path: "docs/a.txt".to_owned(),
                identity: identity.clone(),
            },
            &sessions,
        )
        .expect("open read");
        let FileOperationResult::ReadOpen(read_open) = read_open else {
            panic!("read open")
        };
        let chunk = read_chunk(
            FileReadChunkParams {
                session_id: read_open.session_id.clone(),
                user_id: 1,
                offset: 0,
                len: 64,
            },
            &sessions,
        )
        .expect("read chunk");
        let FileOperationResult::ReadChunk(chunk) = chunk else {
            panic!("chunk")
        };
        assert_eq!(
            decode_file_chunk(&chunk.data).expect("decode"),
            b"hello world"
        );
        read_close(
            FileReadCloseParams {
                session_id: read_open.session_id,
                user_id: 1,
            },
            &sessions,
        )
        .expect("close read");

        // rename -> docs/b.txt
        let renamed = rename(FileRenameParams {
            pool_id: "pool-1".to_owned(),
            mount_path: mount_path.clone(),
            from: "docs/a.txt".to_owned(),
            to: "docs/b.txt".to_owned(),
            overwrite: false,
            identity: identity.clone(),
        })
        .expect("rename");
        let FileOperationResult::Renamed(renamed) = renamed else {
            panic!("rename result")
        };
        assert_eq!(renamed.entry.name, "b.txt");

        // delete -> trash
        let path = "docs/b.txt".to_owned();
        let target = file_target("pool-1", &path);
        let digest = file_delete_digest("pool-1", &path);
        let result = delete(FileDeleteParams {
            ticket: ovonas_common::rpc::TicketUse {
                token: ovonas_common::rpc::TicketToken::new("test"),
                op: ovonas_common::rpc::OperationKind::FileDelete,
                target,
                operation_digest: digest,
            },
            pool_id: "pool-1".to_owned(),
            mount_path: mount_path.clone(),
            path: path.clone(),
            identity: identity.clone(),
        })
        .expect("delete");
        let FileOperationResult::Delete(deleted) = result else {
            panic!("delete")
        };
        assert!(deleted.trashed_to.starts_with(".ovonas-trash/"));
        assert!(!dir.path().join("docs/a.txt").exists());
        assert!(
            std::fs::read_dir(dir.path().join(".ovonas-trash"))
                .expect("trash")
                .next()
                .is_some()
        );
        let meta_dir = dir
            .path()
            .join(".ovonas-trash")
            .join(identity.uid.to_string())
            .join(".ovonas-meta");
        let meta_file = std::fs::read_dir(meta_dir)
            .expect("meta")
            .next()
            .expect("meta entry")
            .expect("dir entry");
        let meta: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(meta_file.path()).expect("read meta"))
                .expect("json");
        assert_eq!(meta["original_path"], "docs/b.txt");
    }

    #[test]
    fn trash_symlink_is_rejected() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mount_path = mount(&dir);
        std::fs::create_dir(dir.path().join("outside")).expect("outside");
        std::os::unix::fs::symlink(dir.path().join("outside"), dir.path().join(TRASH_DIR))
            .expect("symlink");
        std::fs::write(dir.path().join("a.txt"), b"x").expect("file");

        let path = "a.txt".to_owned();
        let target = file_target("pool-1", &path);
        let digest = file_delete_digest("pool-1", &path);
        let error = delete(FileDeleteParams {
            ticket: ovonas_common::rpc::TicketUse {
                token: ovonas_common::rpc::TicketToken::new("test"),
                op: ovonas_common::rpc::OperationKind::FileDelete,
                target,
                operation_digest: digest,
            },
            pool_id: "pool-1".to_owned(),
            mount_path,
            path,
            identity: identity(),
        })
        .expect_err("must reject symlink trash");
        assert!(
            error.code == codes::FILE_IO_ERROR
                || error.code == codes::INTERNAL
                || error.code == codes::FORBIDDEN
                || error.code == codes::FILE_PATH_INVALID
        );
        assert!(dir.path().join("a.txt").exists());
    }

    #[test]
    fn abort_removes_the_temporary_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mount_path = mount(&dir);
        let sessions = FileSessions::default();
        let open = write_open(
            FileWriteOpenParams {
                pool_id: "pool-1".to_owned(),
                mount_path: mount_path.clone(),
                path: "b.bin".to_owned(),
                overwrite: false,
                mode: None,
                identity: identity(),
            },
            &sessions,
        )
        .expect("open");
        let FileOperationResult::WriteOpen(open) = open else {
            panic!("open")
        };
        write_abort(
            FileWriteAbortParams {
                session_id: open.session_id,
                user_id: 1,
            },
            &sessions,
        )
        .expect("abort");
        let leftovers: Vec<_> = std::fs::read_dir(dir.path())
            .expect("read")
            .filter_map(Result::ok)
            .filter(|entry| {
                entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with(UPLOAD_PREFIX)
            })
            .collect();
        assert!(leftovers.is_empty());
    }

    #[test]
    fn write_open_limit_does_not_leak_temporary_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mount_path = mount(&dir);
        let identity = identity();
        let sessions = FileSessions::default();
        let mut opened = Vec::new();
        for index in 0..SESSION_PER_USER_MAX {
            let result = write_open(
                FileWriteOpenParams {
                    pool_id: "pool-1".to_owned(),
                    mount_path: mount_path.clone(),
                    path: format!("file-{index}.bin"),
                    overwrite: true,
                    mode: None,
                    identity: identity.clone(),
                },
                &sessions,
            )
            .expect("open within limit");
            let FileOperationResult::WriteOpen(open) = result else {
                panic!("write open");
            };
            opened.push(open.session_id);
        }
        let error = write_open(
            FileWriteOpenParams {
                pool_id: "pool-1".to_owned(),
                mount_path: mount_path.clone(),
                path: "over-limit.bin".to_owned(),
                overwrite: true,
                mode: None,
                identity: identity.clone(),
            },
            &sessions,
        )
        .expect_err("应超过单用户会话上限");
        assert_eq!(error.code, codes::UNAVAILABLE);
        let temp_count = std::fs::read_dir(dir.path())
            .expect("read dir")
            .filter_map(Result::ok)
            .filter(|entry| {
                entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with(UPLOAD_PREFIX)
            })
            .count();
        assert_eq!(temp_count, SESSION_PER_USER_MAX);
        for session_id in opened {
            write_abort(
                FileWriteAbortParams {
                    session_id,
                    user_id: identity.user_id,
                },
                &sessions,
            )
            .expect("abort");
        }
    }

    #[test]
    fn upload_lease_blocks_concurrent_overwrite_and_parent_rename() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mount_path = mount(&dir);
        let identity = identity();
        let sessions = FileSessions::default();

        mkdir(FileMkdirParams {
            pool_id: "pool-1".to_owned(),
            mount_path: mount_path.clone(),
            parent: String::new(),
            name: "docs".to_owned(),
            identity: identity.clone(),
        })
        .expect("mkdir");

        let open_params = |path: &str| FileWriteOpenParams {
            pool_id: "pool-1".to_owned(),
            mount_path: mount_path.clone(),
            path: path.to_owned(),
            overwrite: true,
            mode: None,
            identity: identity.clone(),
        };
        let FileOperationResult::WriteOpen(open) =
            write_open(open_params("docs/a.txt"), &sessions).expect("open")
        else {
            panic!("open")
        };

        // 同一路径的第二个上传必须冲突。
        let error = write_open(open_params("docs/a.txt"), &sessions).expect_err("locked");
        assert_eq!(error.code, codes::FILE_CONFLICT);

        // 父目录重命名、删除也必须被活动租约阻止。
        let error = rename(FileRenameParams {
            pool_id: "pool-1".to_owned(),
            mount_path: mount_path.clone(),
            from: "docs".to_owned(),
            to: "docs2".to_owned(),
            overwrite: false,
            identity: identity.clone(),
        })
        .expect_err("rename locked");
        assert_eq!(error.code, codes::FILE_CONFLICT);

        let error = trash(FileTrashParams {
            pool_id: "pool-1".to_owned(),
            mount_path: mount_path.clone(),
            path: "docs".to_owned(),
            identity: identity.clone(),
        })
        .expect_err("trash locked");
        assert_eq!(error.code, codes::FILE_CONFLICT);

        // 关闭上传后租约释放，路径重新可用。
        write_chunk(
            FileWriteChunkParams {
                session_id: open.session_id.clone(),
                user_id: 1,
                offset: 0,
                data: encode_file_chunk(b"data"),
            },
            &sessions,
        )
        .expect("chunk");
        write_close(
            FileWriteCloseParams {
                session_id: open.session_id,
                user_id: 1,
            },
            &sessions,
        )
        .expect("close");

        // 租约释放后，文件名和父目录操作恢复正常。
        let FileOperationResult::WriteOpen(open) =
            write_open(open_params("docs/a.txt"), &sessions).expect("reopen")
        else {
            panic!("reopen")
        };
        write_abort(
            FileWriteAbortParams {
                session_id: open.session_id,
                user_id: 1,
            },
            &sessions,
        )
        .expect("abort");
        let renamed = rename(FileRenameParams {
            pool_id: "pool-1".to_owned(),
            mount_path: mount_path.clone(),
            from: "docs".to_owned(),
            to: "docs2".to_owned(),
            overwrite: false,
            identity: identity.clone(),
        })
        .expect("rename after release");
        assert!(matches!(renamed, FileOperationResult::Renamed(_)));
    }
}
