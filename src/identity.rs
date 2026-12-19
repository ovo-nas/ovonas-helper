//! Helper 侧用户映射（ADR-0003）。
//!
//! Core 的用户表是业务身份；Helper 不能直接相信文件 RPC 里的 `uid/gid`。
//! 本模块把 `user_id → 宿主机 uid/gid` 持久化到 Helper 独占的文件里：
//!
//! * 文件由 root 以 0600 维护，`nas` 不能直接改；
//! * Core 只能通过 `identity_put` / `identity_remove` RPC 请求更新；
//! * 每个条目都要求宿主机 NSS 里存在对应 uid，且拒绝 0 / 系统账号范围；
//! * 同一 uid 不能映射给多个 ovoNAS 用户；
//! * 文件缺失/损坏时 fail-closed：文件操作返回 `file.identity_unmapped`。

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{RwLock, RwLockReadGuard, RwLockWriteGuard};

use nix::unistd::User;
use ovonas_common::error::{Problem, codes};
use ovonas_common::rpc::IdentityEntry;

/// 允许映射的宿主机 ID 范围，与 Core 的用户校验保持一致。
const HOST_ID_MIN: u32 = 1_000;
const HOST_ID_MAX: u32 = 60_000;

/// 进程内映射表 + 持久化路径。
#[derive(Debug)]
pub struct IdentityMap {
    path: Option<PathBuf>,
    entries: RwLock<BTreeMap<i64, IdentityEntry>>,
    /// 映射文件不存在（全新安装）时允许首个映射无票据落盘，用于首次管理员引导；
    /// 首个映射写入后立即关闭该例外。
    bootstrap: AtomicBool,
}

impl IdentityMap {
    /// 从磁盘加载；文件不存在视为空表（但文件操作会 fail-closed）。
    pub fn load(path: PathBuf) -> Result<Self, Problem> {
        let metadata = match std::fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self {
                    path: Some(path),
                    entries: RwLock::new(BTreeMap::new()),
                    bootstrap: AtomicBool::new(true),
                });
            }
            Err(error) => {
                return Err(Problem::new(codes::INTERNAL, "读取用户映射文件失败")
                    .with_detail(error.to_string()));
            }
        };
        if !metadata.file_type().is_file() {
            return Err(Problem::new(
                codes::INTERNAL,
                "用户映射必须是普通文件（拒绝符号链接/目录）",
            )
            .with_detail(path.display().to_string()));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            if metadata.mode() & 0o077 != 0 {
                return Err(Problem::new(
                    codes::INTERNAL,
                    "用户映射文件权限必须为 0600（不能允许 nas 修改）",
                )
                .with_detail(path.display().to_string()));
            }
        }
        let text = read_map_file(&path)?;
        let entries: Vec<IdentityEntry> = if text.trim().is_empty() {
            Vec::new()
        } else {
            serde_json::from_str(&text).map_err(|error| {
                Problem::new(codes::INTERNAL, "用户映射文件不是合法 JSON")
                    .with_detail(error.to_string())
            })?
        };
        let mut map = BTreeMap::new();
        let mut seen_uids = std::collections::BTreeSet::new();
        for entry in entries {
            validate_shape(&entry)?;
            if !seen_uids.insert(entry.uid) {
                return Err(Problem::new(codes::INTERNAL, "用户映射文件包含重复的 UID"));
            }
            if map.insert(entry.user_id, entry).is_some() {
                return Err(Problem::new(
                    codes::INTERNAL,
                    "用户映射文件包含重复的 user_id",
                ));
            }
        }
        Ok(Self {
            path: Some(path),
            entries: RwLock::new(map),
            bootstrap: AtomicBool::new(false),
        })
    }

    /// 测试/嵌入式场景：只在内存里保存。
    #[must_use]
    pub fn in_memory() -> Self {
        Self {
            path: None,
            entries: RwLock::new(BTreeMap::new()),
            bootstrap: AtomicBool::new(false),
        }
    }

    fn read(&self) -> RwLockReadGuard<'_, BTreeMap<i64, IdentityEntry>> {
        self.entries
            .read()
            .unwrap_or_else(|poison| poison.into_inner())
    }

    fn write(&self) -> RwLockWriteGuard<'_, BTreeMap<i64, IdentityEntry>> {
        self.entries
            .write()
            .unwrap_or_else(|poison| poison.into_inner())
    }

    /// 按 ovoNAS 用户 id 查映射；未映射返回 `file.identity_unmapped`。
    pub fn get(&self, user_id: i64) -> Result<IdentityEntry, Problem> {
        self.read().get(&user_id).cloned().ok_or_else(|| {
            Problem::new(
                codes::FILE_IDENTITY_UNMAPPED,
                "该 ovoNAS 用户尚未映射宿主机 UID/GID",
            )
            .with_detail(format!("user_id={user_id}"))
        })
    }

    /// 列出全部映射（按 user_id 升序）。
    #[must_use]
    pub fn list(&self) -> Vec<IdentityEntry> {
        self.read().values().cloned().collect()
    }

    /// 查询已有映射（不存在返回 `None`）。
    #[must_use]
    pub fn existing(&self, user_id: i64) -> Option<IdentityEntry> {
        self.read().get(&user_id).cloned()
    }

    /// 按 ovoNAS 用户名查询映射（用户名唯一）。
    #[must_use]
    pub fn find_by_username(&self, username: &str) -> Option<IdentityEntry> {
        self.read()
            .values()
            .find(|entry| entry.username == username)
            .cloned()
    }

    /// 是否处于首次映射引导阶段（仅映射文件从未创建时为 true）。
    #[must_use]
    pub fn bootstrap_allowed(&self) -> bool {
        self.bootstrap.load(Ordering::SeqCst)
    }

    /// 关闭首次映射引导例外。
    pub fn finish_bootstrap(&self) {
        self.bootstrap.store(false, Ordering::SeqCst);
    }

    /// 新增/更新一条映射。
    pub fn put(&self, entry: IdentityEntry) -> Result<IdentityEntry, Problem> {
        validate_entry(&entry)?;
        {
            let entries = self.read();
            if let Some(existing) = entries
                .values()
                .find(|existing| existing.uid == entry.uid && existing.user_id != entry.user_id)
            {
                return Err(
                    Problem::new(codes::CONFLICT, "宿主机 UID 已映射给另一个 ovoNAS 用户")
                        .with_detail(format!("uid={} user_id={}", entry.uid, existing.user_id)),
                );
            }
        }
        self.write().insert(entry.user_id, entry.clone());
        self.save()?;
        Ok(entry)
    }

    /// 删除映射；不存在也视为成功（幂等）。
    pub fn remove(&self, user_id: i64) -> Result<(), Problem> {
        self.write().remove(&user_id);
        self.save()
    }

    fn save(&self) -> Result<(), Problem> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        let guard = self.read();
        let entries: Vec<&IdentityEntry> = guard.values().collect();
        let text = serde_json::to_vec_pretty(&entries).map_err(|error| {
            Problem::new(codes::INTERNAL, "序列化用户映射失败").with_detail(error.to_string())
        })?;
        let parent = path.parent().unwrap_or_else(|| Path::new("."));
        std::fs::create_dir_all(parent).map_err(|error| {
            Problem::new(codes::INTERNAL, "创建用户映射目录失败").with_detail(error.to_string())
        })?;
        let temp = path.with_extension(format!("tmp.{}", uuid::Uuid::new_v4().simple()));
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            use std::os::unix::fs::PermissionsExt;
            let mut file = std::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&temp)
                .map_err(|error| {
                    Problem::new(codes::INTERNAL, "写入用户映射失败").with_detail(error.to_string())
                })?;
            file.set_permissions(std::fs::Permissions::from_mode(0o600))
                .map_err(|error| {
                    Problem::new(codes::INTERNAL, "设置用户映射权限失败")
                        .with_detail(error.to_string())
                })?;
            file.write_all(&text).map_err(|error| {
                Problem::new(codes::INTERNAL, "写入用户映射失败").with_detail(error.to_string())
            })?;
            file.sync_all().map_err(|error| {
                Problem::new(codes::INTERNAL, "同步用户映射失败").with_detail(error.to_string())
            })?;
        }
        std::fs::rename(&temp, path).map_err(|error| {
            let _ = std::fs::remove_file(&temp);
            Problem::new(codes::INTERNAL, "替换用户映射文件失败").with_detail(error.to_string())
        })?;
        Ok(())
    }
}

fn read_map_file(path: &Path) -> Result<String, Problem> {
    use std::io::Read as _;
    const O_NOFOLLOW: i32 = 0o400000;
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags(O_NOFOLLOW);
    }
    let mut file = options.open(path).map_err(|error| {
        Problem::new(codes::INTERNAL, "打开用户映射文件失败").with_detail(error.to_string())
    })?;
    let mut text = String::new();
    file.read_to_string(&mut text).map_err(|error| {
        Problem::new(codes::INTERNAL, "读取用户映射文件失败").with_detail(error.to_string())
    })?;
    Ok(text)
}

fn validate_shape(entry: &IdentityEntry) -> Result<(), Problem> {
    if !(HOST_ID_MIN..=HOST_ID_MAX).contains(&entry.uid)
        || !(HOST_ID_MIN..=HOST_ID_MAX).contains(&entry.gid)
        || entry.username.trim().is_empty()
    {
        return Err(Problem::new(
            codes::INTERNAL,
            "用户映射文件包含非法条目（uid/gid 范围或用户名）",
        )
        .with_detail(format!("user_id={}", entry.user_id)));
    }
    Ok(())
}

fn validate_entry(entry: &IdentityEntry) -> Result<(), Problem> {
    if !(HOST_ID_MIN..=HOST_ID_MAX).contains(&entry.uid) {
        return Err(
            Problem::new(codes::VALIDATION, "宿主机 UID 超出允许范围（1000..=60000）")
                .with_detail(format!("uid={}", entry.uid)),
        );
    }
    if !(HOST_ID_MIN..=HOST_ID_MAX).contains(&entry.gid) {
        return Err(
            Problem::new(codes::VALIDATION, "宿主机 GID 超出允许范围（1000..=60000）")
                .with_detail(format!("gid={}", entry.gid)),
        );
    }
    if entry.username.trim().is_empty() {
        return Err(Problem::new(codes::VALIDATION, "用户名不能为空"));
    }
    // 宿主机 NSS 必须能解析该 UID；否则映射没有实际意义。
    match User::from_uid(nix::unistd::Uid::from_raw(entry.uid)) {
        Ok(Some(_)) => Ok(()),
        Ok(None) => Err(
            Problem::new(codes::VALIDATION, "宿主机不存在该 UID 对应的用户")
                .with_detail(format!("uid={}", entry.uid)),
        ),
        Err(error) => {
            Err(Problem::new(codes::INTERNAL, "解析宿主机用户失败").with_detail(error.to_string()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn current_uid() -> u32 {
        let uid = nix::unistd::geteuid().as_raw();
        uid.max(HOST_ID_MIN)
    }

    fn entry(user_id: i64, uid: u32) -> IdentityEntry {
        IdentityEntry {
            user_id,
            uid,
            gid: uid,
            username: format!("u{uid}"),
        }
    }

    #[test]
    fn in_memory_put_get_remove() {
        let map = IdentityMap::in_memory();
        let uid = current_uid();
        map.put(entry(1, uid)).expect("put");
        assert_eq!(map.get(1).expect("get").uid, uid);
        assert_eq!(map.list().len(), 1);
        map.remove(1).expect("remove");
        assert!(map.get(1).is_err());
    }

    #[test]
    fn duplicate_uid_is_rejected() {
        let map = IdentityMap::in_memory();
        let uid = current_uid();
        map.put(entry(1, uid)).expect("put");
        let error = map.put(entry(2, uid)).expect_err("duplicate");
        assert_eq!(error.code, codes::CONFLICT);
    }

    #[test]
    fn root_uid_is_rejected() {
        let map = IdentityMap::in_memory();
        let error = map.put(entry(1, 0)).expect_err("root");
        assert_eq!(error.code, codes::VALIDATION);
    }

    #[test]
    fn bootstrap_only_allowed_when_file_did_not_exist() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("identity.map");
        let map = IdentityMap::load(path.clone()).expect("load");
        assert!(map.bootstrap_allowed());
        map.finish_bootstrap();
        assert!(!map.bootstrap_allowed());
        // 落盘后文件存在，重新加载不再允许首次引导例外。
        map.put(entry(1, current_uid())).expect("put");
        let reloaded = IdentityMap::load(path).expect("reload");
        assert!(!reloaded.bootstrap_allowed());
    }

    #[test]
    fn persists_and_reloads() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("identity.map");
        let uid = current_uid();
        let map = IdentityMap::load(path.clone()).expect("load");
        map.put(entry(7, uid)).expect("put");
        let reloaded = IdentityMap::load(path).expect("reload");
        assert_eq!(reloaded.get(7).expect("get").uid, uid);
    }
}
