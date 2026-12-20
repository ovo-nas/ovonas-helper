//! Samba 共享配置生成（§6.2）。
//!
//! Core 只传结构化共享列表；Helper 自己生成 `smb.conf` include 片段、
//! 校验路径/用户名，并通过白名单命令 `smbcontrol smbd reload-config` 重载。
//! 不执行 `testparm`、不写主 `smb.conf`，避免接管宿主机配置。

use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use nix::unistd::{Gid, Group, Uid, User};
use ovonas_common::error::{Problem, codes};
use ovonas_common::rpc::{SmbApplyParams, SmbApplyResult, SmbPasswordResult, SmbShareSpec};
use ovonas_storage::CommandSpec;
use zeroize::Zeroize;

use crate::commands::CommandExecutor;

/// Helper 侧的 Samba 配置参数。
#[derive(Debug, Clone)]
pub struct SmbSettings {
    pub config_dir: PathBuf,
    pub include_file: String,
    pub workgroup: String,
}

impl Default for SmbSettings {
    fn default() -> Self {
        Self {
            config_dir: PathBuf::from("/etc/samba/ovonas.d"),
            include_file: "ovonas-shares.conf".to_owned(),
            workgroup: "WORKGROUP".to_owned(),
        }
    }
}

impl SmbSettings {
    #[must_use]
    pub fn config_path(&self) -> PathBuf {
        self.config_dir.join(&self.include_file)
    }
}

/// 应用共享配置。配置写入成功但 Samba 未运行时，`reloaded=false` 并带说明。
pub async fn apply(
    settings: &SmbSettings,
    executor: &dyn CommandExecutor,
    params: SmbApplyParams,
) -> Result<SmbApplyResult, Problem> {
    let path = settings.config_path();
    if !params.enabled {
        if path.exists() {
            std::fs::remove_file(&path).map_err(|error| {
                Problem::new(codes::INTERNAL, "删除 Samba 共享配置失败")
                    .with_detail(error.to_string())
            })?;
        }
        let (reloaded, message) = reload(executor).await;
        return Ok(SmbApplyResult {
            config_path: path.display().to_string(),
            reloaded,
            message,
        });
    }

    let mut shares = params.shares;
    shares.sort_by(|left, right| left.name.cmp(&right.name));
    let content = render(settings, &shares)?;
    std::fs::create_dir_all(&settings.config_dir).map_err(|error| {
        Problem::new(codes::INTERNAL, "创建 Samba 配置目录失败").with_detail(error.to_string())
    })?;
    let temp = path.with_extension("tmp");
    {
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&temp)
            .map_err(|error| {
                Problem::new(codes::INTERNAL, "写入 Samba 共享配置失败")
                    .with_detail(error.to_string())
            })?;
        file.write_all(content.as_bytes()).map_err(|error| {
            Problem::new(codes::INTERNAL, "写入 Samba 共享配置失败").with_detail(error.to_string())
        })?;
        file.sync_all().map_err(|error| {
            Problem::new(codes::INTERNAL, "同步 Samba 共享配置失败").with_detail(error.to_string())
        })?;
    }
    std::fs::rename(&temp, &path).map_err(|error| {
        let _ = std::fs::remove_file(&temp);
        Problem::new(codes::INTERNAL, "替换 Samba 共享配置失败").with_detail(error.to_string())
    })?;

    let (reloaded, message) = reload(executor).await;
    Ok(SmbApplyResult {
        config_path: path.display().to_string(),
        reloaded,
        message,
    })
}

/// 为映射到宿主机的用户设置 Samba 密码（`smbpasswd -a -s`）。
pub async fn set_password(
    settings: &SmbSettings,
    executor: &dyn CommandExecutor,
    identity: &crate::identity::IdentityMap,
    user_id: i64,
    password: &ovonas_common::secret::SecretString,
) -> Result<SmbPasswordResult, Problem> {
    let _ = settings;
    let entry = identity.get(user_id)?;
    let user = User::from_uid(Uid::from_raw(entry.uid))
        .map_err(|error| {
            Problem::new(codes::INTERNAL, "解析宿主机用户失败").with_detail(error.to_string())
        })?
        .ok_or_else(|| Problem::new(codes::FILE_IDENTITY_UNMAPPED, "宿主机用户不存在"))?;
    let spec = CommandSpec::new("smbpasswd").args(["-a", "-s", user.name.as_str()]);
    let mut input = format!("{0}\n{0}\n", password.expose()).into_bytes();
    let output = executor
        .run_with_stdin(&spec, &input, Duration::from_secs(30))
        .await;
    input.zeroize();
    if !output.success {
        return Err(Problem::new(codes::REAUTH_FAILED, "设置 Samba 密码失败")
            .with_detail(output.stderr.trim().to_owned()));
    }
    Ok(SmbPasswordResult {
        user_id,
        username: user.name,
    })
}

async fn reload(executor: &dyn CommandExecutor) -> (bool, Option<String>) {
    let spec = CommandSpec::new("smbcontrol").args(["smbd", "reload-config"]);
    let output = executor.run(&spec, Duration::from_secs(30)).await;
    if output.success {
        (true, None)
    } else {
        let reason = if output.timed_out {
            "smbcontrol 超时".to_owned()
        } else if output.stderr.trim().is_empty() {
            format!("smbcontrol 退出码 {:?}", output.exit_code)
        } else {
            format!(
                "smbcontrol 退出码 {:?}：{}",
                output.exit_code,
                output.stderr.trim()
            )
        };
        (false, Some(reason))
    }
}

fn render(settings: &SmbSettings, shares: &[SmbShareSpec]) -> Result<String, Problem> {
    let mut out = String::new();
    out.push_str("# Generated by ovoNAS. Do not edit by hand.\n");
    out.push_str("[global]\n");
    out.push_str(&format!(
        "   workgroup = {}\n",
        sanitize_token(&settings.workgroup)?
    ));
    out.push_str("   server string = ovoNAS\n");
    out.push_str("   map to guest = Bad User\n");
    out.push_str("   load printers = no\n");
    out.push_str("   disable spoolss = yes\n");
    out.push('\n');
    // 宿主 smb.conf 可能带有 Samba 默认 [homes]/[printers]/[print$]；
    // ovoNAS 只应暴露自己管理的共享，必须显式禁用这些默认虚拟共享。
    for name in ["homes", "printers", "print$"] {
        out.push_str(&format!("[{name}]\n"));
        out.push_str("   available = no\n");
        out.push_str("   browseable = no\n\n");
    }

    for share in shares {
        let name = sanitize_token(&share.name)?;
        let path = sanitize_path(&share.path)?;
        out.push_str(&format!("[{name}]\n"));
        out.push_str(&format!("   path = {path}\n"));
        out.push_str("   available = yes\n");
        out.push_str("   browseable = yes\n");
        out.push_str(&format!(
            "   read only = {}\n",
            if share.read_only { "yes" } else { "no" }
        ));
        out.push_str(&format!(
            "   guest ok = {}\n",
            if share.guest_ok { "yes" } else { "no" }
        ));
        if let Some(comment) = &share.comment {
            let comment = comment.replace(['\n', '\r'], " ");
            out.push_str(&format!("   comment = {comment}\n"));
        }
        let mut allowed = Vec::new();
        for uid in &share.allowed_uids {
            if let Ok(Some(user)) = User::from_uid(Uid::from_raw(*uid)) {
                allowed.push(user.name);
            }
        }
        for gid in &share.allowed_gids {
            if let Ok(Some(group)) = Group::from_gid(Gid::from_raw(*gid)) {
                allowed.push(format!("@{}", group.name));
            }
        }
        if !allowed.is_empty() {
            allowed.sort();
            allowed.dedup();
            out.push_str(&format!("   valid users = {}\n", allowed.join(" ")));
        } else if share.guest_ok {
            // 未限制用户且明确允许 guest：只允许 guest 访问。
            out.push_str("   guest only = yes\n");
        } else {
            // 空授权列表默认拒绝所有已认证用户，避免变成“所有 Samba 账号可读”。
            out.push_str("   valid users = __ovonas_no_access__\n");
            out.push_str("   invalid users = *\n");
        }
        out.push('\n');
    }
    Ok(out)
}

fn sanitize_token(value: &str) -> Result<String, Problem> {
    let value = value.trim();
    if value.is_empty() || value.len() > 64 {
        return Err(Problem::new(codes::VALIDATION, "Samba 名称长度不合法"));
    }
    if value
        .chars()
        .any(|ch| ch.is_control() || matches!(ch, ']' | '[' | '\n' | '\r' | '/' | '\\'))
    {
        return Err(Problem::new(codes::VALIDATION, "Samba 名称包含非法字符"));
    }
    Ok(value.to_owned())
}

fn sanitize_path(value: &str) -> Result<String, Problem> {
    let path = Path::new(value);
    if !path.is_absolute() {
        return Err(Problem::new(
            codes::VALIDATION,
            "Samba 共享路径必须是绝对路径",
        ));
    }
    if value.contains('\0') || value.contains('\n') || value.contains('\r') {
        return Err(Problem::new(
            codes::VALIDATION,
            "Samba 共享路径包含非法字符",
        ));
    }
    if value.split('/').any(|part| part == "..") {
        return Err(Problem::new(codes::VALIDATION, "Samba 共享路径不能包含 .."));
    }
    crate::policy::ensure_mount(value)?;
    Ok(value.trim_end_matches('/').to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_share_sections() {
        let settings = SmbSettings::default();
        let share = SmbShareSpec {
            name: "media".to_owned(),
            path: "/srv/ovonas-data/media".to_owned(),
            read_only: true,
            guest_ok: false,
            allowed_uids: Vec::new(),
            allowed_gids: Vec::new(),
            comment: Some("Movies".to_owned()),
        };
        let text = render(&settings, &[share]).expect("render");
        assert!(text.contains("[media]"));
        assert!(text.contains("read only = yes"));
        assert!(text.contains("path = /srv/ovonas-data/media"));
        assert!(text.contains("valid users = __ovonas_no_access__"));
        assert!(text.contains("invalid users = *"));
        assert!(text.contains("[homes]\n   available = no"));
        assert!(text.contains("[printers]\n   available = no"));
        assert!(text.contains("[print$]\n   available = no"));
        assert!(text.contains("[media]\n   path = /srv/ovonas-data/media\n   available = yes"));
    }

    #[test]
    fn rejects_injection_in_names_and_paths() {
        assert!(sanitize_token("a]\n[global").is_err());
        assert!(sanitize_path("relative/path").is_err());
        assert!(sanitize_path("/srv/../etc").is_err());
    }
}

#[cfg(test)]
mod password_tests {
    use super::*;
    use crate::commands::RecordingExecutor;
    use crate::identity::IdentityMap;
    use ovonas_common::rpc::IdentityEntry;
    use ovonas_common::secret::SecretString;

    #[tokio::test]
    async fn sets_password_via_smbpasswd_stdin() {
        let uid = nix::unistd::geteuid().as_raw();
        let entry = User::from_uid(Uid::from_raw(uid))
            .expect("nss")
            .expect("user");
        let identity = IdentityMap::in_memory();
        identity
            .put(IdentityEntry {
                user_id: 7,
                uid,
                gid: uid,
                username: entry.name.clone(),
            })
            .expect("map");
        let executor = RecordingExecutor::new();
        let result = set_password(
            &SmbSettings::default(),
            &executor,
            &identity,
            7,
            &SecretString::new("secret"),
        )
        .await
        .expect("set password");
        assert_eq!(result.username, entry.name);
        let calls = executor.calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].spec.program, "smbpasswd");
        assert_eq!(calls[0].spec.args, vec!["-a", "-s", entry.name.as_str()]);
    }
}
