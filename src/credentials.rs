//! Helper 侧 ovoNAS 账号凭据校验器（Argon2id PHC）。
//!
//! Core 在启动对账、创建用户、修改用户名/密码时，将账号的 Argon2 PHC 哈希同步
//! 到这里。Helper 在高危操作二次认证时直接独立校验用户输入的密码，使 Web 登录
//! 密码、WebDAV/FTP 密码、SMB 密码与二次认证密码统一为同一个 ovoNAS 密码。
//!
//! * 只保存 PHC 哈希，不保存明文密码，不返回给 Core；
//! * 文件由 root 以 0600 维护，`nas` 不能直接读取或修改；
//! * 旧安装尚未同步时回退到 PAM 校验，启动对账后自动切换为统一密码。

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{RwLock, RwLockReadGuard, RwLockWriteGuard};

use argon2::Argon2;
use argon2::password_hash::{PasswordHash, PasswordVerifier};
use ovonas_common::error::{Problem, codes};
use ovonas_common::rpc::UserCredentialPutParams;
use ovonas_common::secret::SecretString;
use serde::{Deserialize, Serialize};

const HASH_MAX_LEN: usize = 512;
const USERNAME_MAX_LEN: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct StoredCredential {
    user_id: i64,
    username: String,
    password_hash: String,
}

/// 进程内凭据表（按 Core 用户名查找）与持久化文件。
#[derive(Debug)]
pub struct CredentialMap {
    path: Option<PathBuf>,
    entries: RwLock<BTreeMap<String, StoredCredential>>,
}

impl CredentialMap {
    /// 从磁盘加载；文件不存在视为空表（回退旧 PAM 校验）。
    pub fn load(path: PathBuf) -> Result<Self, Problem> {
        let metadata = match std::fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self {
                    path: Some(path),
                    entries: RwLock::new(BTreeMap::new()),
                });
            }
            Err(error) => {
                return Err(Problem::new(codes::INTERNAL, "读取凭据文件失败")
                    .with_detail(error.to_string()));
            }
        };
        if !metadata.file_type().is_file() {
            return Err(Problem::new(
                codes::INTERNAL,
                "凭据文件必须是普通文件（拒绝符号链接/目录）",
            )
            .with_detail(path.display().to_string()));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            if metadata.mode() & 0o077 != 0 {
                return Err(Problem::new(codes::INTERNAL, "凭据文件权限必须为 0600")
                    .with_detail(path.display().to_string()));
            }
        }
        let text = read_file_no_follow(&path)?;
        let list: Vec<StoredCredential> = if text.trim().is_empty() {
            Vec::new()
        } else {
            serde_json::from_str(&text).map_err(|error| {
                Problem::new(codes::INTERNAL, "凭据文件不是合法 JSON")
                    .with_detail(error.to_string())
            })?
        };
        let mut map = BTreeMap::new();
        for entry in list {
            validate_stored(&entry)?;
            map.insert(entry.username.clone(), entry);
        }
        Ok(Self {
            path: Some(path),
            entries: RwLock::new(map),
        })
    }

    /// 测试/内存模式。
    #[must_use]
    pub fn in_memory() -> Self {
        Self {
            path: None,
            entries: RwLock::new(BTreeMap::new()),
        }
    }

    fn read(&self) -> RwLockReadGuard<'_, BTreeMap<String, StoredCredential>> {
        self.entries
            .read()
            .unwrap_or_else(|poison| poison.into_inner())
    }

    fn write(&self) -> RwLockWriteGuard<'_, BTreeMap<String, StoredCredential>> {
        self.entries
            .write()
            .unwrap_or_else(|poison| poison.into_inner())
    }

    /// 按 ovoNAS 用户名取 PHC 哈希；不存在返回 None（由调用方回退 PAM）。
    #[must_use]
    pub fn hash_for(&self, username: &str) -> Option<String> {
        self.read()
            .get(username)
            .map(|entry| entry.password_hash.clone())
    }

    /// 新增或更新一个用户的凭据；会替换同一 user_id 的旧用户名条目。
    pub fn put(&self, params: UserCredentialPutParams) -> Result<UserCredentialPutParams, Problem> {
        let entry = StoredCredential {
            user_id: params.user_id,
            username: params.username,
            password_hash: params.password_hash,
        };
        validate_stored(&entry)?;
        {
            let mut entries = self.write();
            entries.retain(|_, existing| existing.user_id != entry.user_id);
            entries.insert(entry.username.clone(), entry.clone());
        }
        self.save()?;
        Ok(UserCredentialPutParams {
            user_id: entry.user_id,
            username: entry.username,
            password_hash: String::new(),
        })
    }

    /// 删除某个用户的凭据；不存在也视为成功（幂等）。
    pub fn remove_user(&self, user_id: i64) -> Result<(), Problem> {
        let changed = {
            let mut entries = self.write();
            let before = entries.len();
            entries.retain(|_, entry| entry.user_id != user_id);
            entries.len() != before
        };
        if changed { self.save() } else { Ok(()) }
    }

    fn save(&self) -> Result<(), Problem> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        let guard = self.read();
        let entries: Vec<&StoredCredential> = guard.values().collect();
        let text = serde_json::to_vec_pretty(&entries).map_err(|error| {
            Problem::new(codes::INTERNAL, "序列化凭据文件失败").with_detail(error.to_string())
        })?;
        drop(guard);
        let parent = path.parent().unwrap_or_else(|| Path::new("."));
        std::fs::create_dir_all(parent).map_err(|error| {
            Problem::new(codes::INTERNAL, "创建凭据目录失败").with_detail(error.to_string())
        })?;
        let temp = path.with_extension(format!("tmp.{}", uuid::Uuid::new_v4().simple()));
        {
            let mut file = std::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&temp)
                .map_err(|error| {
                    Problem::new(codes::INTERNAL, "写入凭据文件失败").with_detail(error.to_string())
                })?;
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(std::fs::Permissions::from_mode(0o600))
                .map_err(|error| {
                    Problem::new(codes::INTERNAL, "设置凭据文件权限失败")
                        .with_detail(error.to_string())
                })?;
            file.write_all(&text).map_err(|error| {
                Problem::new(codes::INTERNAL, "写入凭据文件失败").with_detail(error.to_string())
            })?;
            file.sync_all().map_err(|error| {
                Problem::new(codes::INTERNAL, "同步凭据文件失败").with_detail(error.to_string())
            })?;
        }
        std::fs::rename(&temp, path).map_err(|error| {
            let _ = std::fs::remove_file(&temp);
            Problem::new(codes::INTERNAL, "替换凭据文件失败").with_detail(error.to_string())
        })?;
        Ok(())
    }
}

fn read_file_no_follow(path: &Path) -> Result<String, Problem> {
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
        Problem::new(codes::INTERNAL, "打开凭据文件失败").with_detail(error.to_string())
    })?;
    let mut text = String::new();
    file.read_to_string(&mut text).map_err(|error| {
        Problem::new(codes::INTERNAL, "读取凭据文件失败").with_detail(error.to_string())
    })?;
    Ok(text)
}

fn validate_stored(entry: &StoredCredential) -> Result<(), Problem> {
    if entry.user_id <= 0 {
        return Err(Problem::new(codes::VALIDATION, "凭据 user_id 不合法"));
    }
    let username = entry.username.trim();
    if username.is_empty()
        || username.len() > USERNAME_MAX_LEN
        || username.chars().any(char::is_control)
    {
        return Err(Problem::new(codes::VALIDATION, "凭据用户名不合法"));
    }
    if entry.password_hash.len() > HASH_MAX_LEN
        || !entry.password_hash.starts_with("$argon2")
        || entry.password_hash.chars().any(char::is_control)
        || PasswordHash::new(&entry.password_hash).is_err()
    {
        return Err(Problem::new(
            codes::VALIDATION,
            "密码哈希必须是合法的 Argon2 PHC 字符串",
        ));
    }
    Ok(())
}

/// 用 PHC 哈希校验明文密码；返回 `Ok(false)` 表示密码错误。
pub fn verify_hash(password: &SecretString, phc_hash: &str) -> Result<bool, Problem> {
    let parsed = PasswordHash::new(phc_hash).map_err(|error| {
        Problem::new(codes::INTERNAL, "凭据哈希格式不合法").with_detail(error.to_string())
    })?;
    match Argon2::default().verify_password(password.expose().as_bytes(), &parsed) {
        Ok(()) => Ok(true),
        Err(argon2::password_hash::Error::Password) => Ok(false),
        Err(error) => {
            Err(Problem::new(codes::INTERNAL, "密码校验失败").with_detail(error.to_string()))
        }
    }
}

/// 生成测试用 Argon2id PHC 哈希（低代价参数，仅测试）。
#[cfg(test)]
fn test_hash(password: &str) -> String {
    use argon2::password_hash::{PasswordHasher, SaltString};
    use argon2::{Algorithm, Params, Version};
    let params = Params::new(4_096, 1, 1, None).expect("params");
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let salt = SaltString::encode_b64(b"0123456789abcdef").expect("salt");
    argon
        .hash_password(password.as_bytes(), &salt)
        .expect("hash")
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn put_verify_and_remove_round_trip() {
        let map = CredentialMap::in_memory();
        let hash = test_hash("correct-horse-1");
        map.put(UserCredentialPutParams {
            user_id: 7,
            username: "admin".to_owned(),
            password_hash: hash.clone(),
        })
        .expect("put");
        assert_eq!(map.hash_for("admin").as_deref(), Some(hash.as_str()));
        assert!(verify_hash(&SecretString::new("correct-horse-1"), &hash).expect("verify"));
        assert!(!verify_hash(&SecretString::new("wrong-password"), &hash).expect("verify"));

        // 用户名变更后，同一 user_id 的旧条目被清理。
        let new_hash = test_hash("new-password-1");
        map.put(UserCredentialPutParams {
            user_id: 7,
            username: "root-admin".to_owned(),
            password_hash: new_hash,
        })
        .expect("put rename");
        assert!(map.hash_for("admin").is_none());
        assert!(map.hash_for("root-admin").is_some());

        map.remove_user(7).expect("remove");
        assert!(map.hash_for("root-admin").is_none());
    }

    #[test]
    fn rejects_invalid_hash() {
        let map = CredentialMap::in_memory();
        let error = map
            .put(UserCredentialPutParams {
                user_id: 1,
                username: "admin".to_owned(),
                password_hash: "plaintext-not-allowed".to_owned(),
            })
            .expect_err("invalid hash");
        assert_eq!(error.code, codes::VALIDATION);
    }
}
