//! 网络配置写回与 commit-confirm 回滚。
//!
//! 根据经过校验的 [`NetworkConfig`] 生成：
//! * `/etc/systemd/network/00-ovonas-<iface>.network`（networkd）
//! * `/etc/systemd/resolved.conf.d/50-ovonas.conf`（DNS / DoT；DoH 指向 Core 本地代理）
//! * `/etc/sysctl.d/90-ovonas-network-performance.conf`（性能模式）
//! * `/etc/ovonas/network.json`（供 Core 与界面读取的规范化配置）
//!
//! 写入前快照所有受管文件；应用后 120 秒内未显式确认则自动恢复快照并重新加载，
//! 避免错误地址把管理员锁在远程访问之外（ADR-0012）。

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write as _;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use base64::Engine as _;
use chrono::{DateTime, Utc};
use ovonas_common::error::{Problem, codes};
use ovonas_common::rpc::{
    NetworkConfig, NetworkConfigureResult, NetworkDnsConfig, NetworkGateway,
    NetworkInterfaceConfig, NetworkPendingChange,
};
use ovonas_storage::CommandSpec;
use serde::{Deserialize, Serialize};

use crate::commands::CommandExecutor;

/// 受管网络配置目录与命令参数。
#[derive(Debug, Clone)]
pub struct NetworkSettings {
    pub network_dir: PathBuf,
    pub resolved_dir: PathBuf,
    pub resolved_file: String,
    pub sysctl_file: PathBuf,
    pub state_file: PathBuf,
    pub pending_dir: PathBuf,
    pub rollback_secs: u64,
    /// `network.json` 需要被 Core 的 `nas` 组读取；生产环境设为 nas gid。
    pub core_gid: Option<u32>,
}

impl Default for NetworkSettings {
    fn default() -> Self {
        Self {
            network_dir: PathBuf::from("/etc/systemd/network"),
            resolved_dir: PathBuf::from("/etc/systemd/resolved.conf.d"),
            resolved_file: "50-ovonas.conf".to_owned(),
            sysctl_file: PathBuf::from("/etc/sysctl.d/90-ovonas-network-performance.conf"),
            state_file: PathBuf::from("/etc/ovonas/network.json"),
            pending_dir: PathBuf::from("/run/ovonas/network-pending"),
            rollback_secs: 120,
            core_gid: None,
        }
    }
}

impl NetworkSettings {
    #[must_use]
    pub fn resolved_path(&self) -> PathBuf {
        self.resolved_dir.join(&self.resolved_file)
    }
}

const NETWORK_PREFIX: &str = "00-ovonas-";
const NETWORK_SUFFIX: &str = ".network";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SnapshotFile {
    path: String,
    existed: bool,
    content_b64: Option<String>,
    mode: u32,
    uid: u32,
    gid: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Snapshot {
    change_id: String,
    created_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
    config: NetworkConfig,
    interfaces: Vec<String>,
    files: Vec<SnapshotFile>,
}

/// 读取状态文件中的规范化配置；不存在时返回 `None`。
pub fn load_state(settings: &NetworkSettings) -> Option<NetworkConfig> {
    let text = std::fs::read_to_string(&settings.state_file).ok()?;
    match serde_json::from_str::<NetworkConfig>(&text) {
        Ok(config) => Some(config),
        Err(error) => {
            tracing::warn!(path = %settings.state_file.display(), %error, "network.json 解析失败");
            None
        }
    }
}

/// 读取当前待确认变更（如有）。
pub fn pending_change(settings: &NetworkSettings) -> Option<NetworkPendingChange> {
    let active = active_pending_dirs(settings).ok()?.into_iter().next()?;
    let snapshot = read_snapshot(&active).ok()?;
    Some(NetworkPendingChange {
        change_id: snapshot.change_id,
        created_at: snapshot.created_at,
        expires_at: snapshot.expires_at,
        config: snapshot.config,
    })
}

fn active_pending_dirs(settings: &NetworkSettings) -> Result<Vec<PathBuf>, Problem> {
    let entries = match std::fs::read_dir(&settings.pending_dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => {
            return Err(Problem::new(codes::INTERNAL, "无法读取网络变更待确认目录")
                .with_detail(error.to_string()));
        }
    };
    let mut dirs = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if name.contains('.') {
            continue;
        }
        if entry.path().is_dir() {
            dirs.push(entry.path());
        }
    }
    dirs.sort();
    Ok(dirs)
}

fn valid_change_id(value: &str) -> bool {
    value.len() == 36 && value.chars().all(|ch| ch.is_ascii_hexdigit() || ch == '-')
}

fn read_snapshot(dir: &Path) -> Result<Snapshot, Problem> {
    let path = dir.join("snapshot.json");
    let text = std::fs::read_to_string(&path).map_err(|error| {
        Problem::new(codes::INTERNAL, "读取网络变更快照失败")
            .with_detail(format!("{}: {error}", path.display()))
    })?;
    serde_json::from_str(&text).map_err(|error| {
        Problem::new(codes::INTERNAL, "网络变更快照损坏").with_detail(error.to_string())
    })
}

fn write_snapshot(dir: &Path, snapshot: &Snapshot) -> Result<(), Problem> {
    std::fs::create_dir_all(dir).map_err(|error| {
        Problem::new(codes::INTERNAL, "创建网络变更快照目录失败").with_detail(error.to_string())
    })?;
    let text = serde_json::to_string_pretty(snapshot).map_err(|error| {
        Problem::new(codes::INTERNAL, "序列化网络变更快照失败").with_detail(error.to_string())
    })?;
    write_managed_file(&dir.join("snapshot.json"), &text, 0o600, None, true)
}

fn is_root() -> bool {
    nix::unistd::geteuid().is_root()
}

/// 原子写入受管文件；`group` 仅在生产 root 下用于把文件交给 Core 的 nas 组读取。
fn write_managed_file(
    path: &Path,
    content: &str,
    mode: u32,
    group: Option<u32>,
    root_owned: bool,
) -> Result<(), Problem> {
    use std::os::fd::AsFd as _;
    let parent = path.parent().ok_or_else(|| {
        Problem::new(codes::INTERNAL, "受管文件没有父目录").with_detail(path.display().to_string())
    })?;
    std::fs::create_dir_all(parent).map_err(|error| {
        Problem::new(codes::INTERNAL, "创建网络配置目录失败")
            .with_detail(format!("{}: {error}", parent.display()))
    })?;
    let name = path
        .file_name()
        .and_then(std::ffi::OsStr::to_str)
        .unwrap_or("managed");
    let temp = parent.join(format!(".{name}.tmp.{}", uuid::Uuid::new_v4().simple()));
    let result = (|| -> std::io::Result<()> {
        use std::os::unix::fs::OpenOptionsExt as _;
        let mut options = std::fs::OpenOptions::new();
        options.create_new(true).write(true);
        #[cfg(unix)]
        {
            options.mode(0o600).custom_flags(0o400000); // O_NOFOLLOW
        }
        let mut file = options.open(&temp)?;
        file.write_all(content.as_bytes())?;
        file.sync_all()?;
        if is_root() {
            let uid = if root_owned || group.is_some() {
                Some(nix::unistd::Uid::from_raw(0))
            } else {
                None
            };
            let gid = group.map(nix::unistd::Gid::from_raw);
            if uid.is_some() || gid.is_some() {
                nix::unistd::fchown(file.as_fd(), uid, gid)
                    .map_err(|error| std::io::Error::from_raw_os_error(error as i32))?;
            }
        }
        nix::sys::stat::fchmod(file.as_fd(), nix::sys::stat::Mode::from_bits_truncate(mode))
            .map_err(|error| std::io::Error::from_raw_os_error(error as i32))?;
        std::fs::rename(&temp, path)?;
        Ok(())
    })();
    if let Err(error) = result {
        let _ = std::fs::remove_file(&temp);
        return Err(Problem::new(codes::INTERNAL, "写入网络配置文件失败")
            .with_detail(format!("{}: {error}", path.display())));
    }
    Ok(())
}

/// 构造规范化配置并校验所有输入；不触碰磁盘。
pub fn normalize_config(
    config: NetworkConfig,
    live_interfaces: &[ovonas_common::rpc::NetworkInterface],
) -> Result<NetworkConfig, Problem> {
    let live: BTreeMap<&str, &ovonas_common::rpc::NetworkInterface> = live_interfaces
        .iter()
        .filter(|iface| !iface.loopback)
        .map(|iface| (iface.name.as_str(), iface))
        .collect();

    if config.interfaces.is_empty() {
        return Err(Problem::new(codes::VALIDATION, "至少需要配置一个网络接口"));
    }

    let mut names = BTreeSet::new();
    let mut interfaces = Vec::with_capacity(config.interfaces.len());
    for raw in config.interfaces {
        let name = raw.name.trim().to_owned();
        if !valid_iface_name(&name) {
            return Err(Problem::new(codes::VALIDATION, "网络接口名不合法").with_detail(name));
        }
        if !names.insert(name.clone()) {
            return Err(Problem::new(codes::VALIDATION, "网络接口重复").with_detail(name));
        }
        if !live.contains_key(name.as_str()) {
            return Err(
                Problem::new(codes::VALIDATION, "网络接口不存在或不是可配置的物理接口")
                    .with_detail(name),
            );
        }
        let ipv4_mode = valid_mode("ipv4_mode", &raw.ipv4_mode, &["dhcp", "static", "disabled"])?;
        let ipv6_mode = valid_mode("ipv6_mode", &raw.ipv6_mode, &["dhcp", "static", "disabled"])?;
        let mtu = if raw.mtu == 0 { 1500 } else { raw.mtu };
        if !(576..=65_535).contains(&mtu) || (ipv6_mode != "disabled" && mtu < 1280) {
            return Err(Problem::new(codes::VALIDATION, "MTU 超出范围")
                .with_detail("允许 1280..=65535（禁用 IPv6 时最低 576）"));
        }
        let ipv4_addresses = if ipv4_mode == "static" {
            let addr = normalize_addresses(&raw.ipv4_addresses, 4)?;
            if addr.is_empty() {
                return Err(Problem::new(
                    codes::VALIDATION,
                    "手动 IPv4 模式至少需要一个地址（CIDR）",
                )
                .with_detail(name.clone()));
            }
            addr
        } else {
            Vec::new()
        };
        let ipv6_addresses = if ipv6_mode == "static" {
            let addr = normalize_addresses(&raw.ipv6_addresses, 6)?;
            if addr.is_empty() {
                return Err(Problem::new(
                    codes::VALIDATION,
                    "手动 IPv6 模式至少需要一个地址（CIDR）",
                )
                .with_detail(name.clone()));
            }
            addr
        } else {
            Vec::new()
        };
        interfaces.push(NetworkInterfaceConfig {
            name,
            mtu,
            ipv4_mode,
            ipv4_addresses,
            ipv6_mode,
            ipv6_addresses,
        });
    }
    interfaces.sort_by(|left, right| left.name.cmp(&right.name));
    let by_name: BTreeMap<&str, &NetworkInterfaceConfig> = interfaces
        .iter()
        .map(|iface| (iface.name.as_str(), iface))
        .collect();

    let mut gateway_seen = BTreeSet::new();
    let mut gateways = Vec::with_capacity(config.gateways.len());
    for raw in config.gateways {
        let interface = raw.interface.trim().to_owned();
        let iface = by_name.get(interface.as_str()).ok_or_else(|| {
            Problem::new(codes::VALIDATION, "网关绑定的接口不在本次配置中")
                .with_detail(interface.clone())
        })?;
        let family = raw.family.trim().to_ascii_lowercase();
        if family != "ipv4" && family != "ipv6" {
            return Err(Problem::new(
                codes::VALIDATION,
                "网关 family 必须是 ipv4 或 ipv6",
            ));
        }
        let parsed: IpAddr = raw.gateway.trim().parse().map_err(|_| {
            Problem::new(codes::VALIDATION, "网关地址不合法").with_detail(raw.gateway.clone())
        })?;
        let actual_family = if parsed.is_ipv4() { "ipv4" } else { "ipv6" };
        if actual_family != family {
            return Err(Problem::new(codes::VALIDATION, "网关地址与 family 不一致"));
        }
        if parsed.is_unspecified() || parsed.is_multicast() {
            return Err(Problem::new(
                codes::VALIDATION,
                "网关地址不能是未指定/组播地址",
            ));
        }
        if (family == "ipv4" && iface.ipv4_mode == "disabled")
            || (family == "ipv6" && iface.ipv6_mode == "disabled")
        {
            return Err(
                Problem::new(codes::VALIDATION, "接口对应协议已禁用，不能配置网关")
                    .with_detail(interface),
            );
        }
        let metric = raw.metric.max(1);
        let key = (
            interface.clone(),
            family.clone(),
            parsed.to_string(),
            metric,
        );
        if !gateway_seen.insert(key) {
            continue;
        }
        gateways.push(NetworkGateway {
            interface,
            family,
            gateway: parsed.to_string(),
            metric,
        });
    }
    gateways.sort_by(|left, right| {
        left.metric
            .cmp(&right.metric)
            .then_with(|| left.interface.cmp(&right.interface))
            .then_with(|| left.gateway.cmp(&right.gateway))
    });

    let dns = normalize_dns(config.dns)?;
    let performance_mode = valid_mode(
        "performance_mode",
        &config.performance_mode,
        &["balanced", "throughput", "low_latency"],
    )?;

    Ok(NetworkConfig {
        interfaces,
        gateways,
        dns,
        performance_mode,
    })
}

fn valid_iface_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 15
        && name != "."
        && name != ".."
        && name
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-'))
}

fn valid_mode(field: &str, value: &str, allowed: &[&str]) -> Result<String, Problem> {
    let normalized = value.trim().to_ascii_lowercase();
    if allowed.contains(&normalized.as_str()) {
        Ok(normalized)
    } else {
        Err(
            Problem::new(codes::VALIDATION, format!("{field} 取值不合法"))
                .with_detail(format!("{value:?}；允许：{}", allowed.join(", "))),
        )
    }
}

fn normalize_addresses(addresses: &[String], family: u8) -> Result<Vec<String>, Problem> {
    let mut out = Vec::new();
    for raw in addresses {
        let raw = raw.trim();
        if raw.is_empty() {
            continue;
        }
        let Some((ip_part, prefix_part)) = raw.split_once('/') else {
            return Err(Problem::new(
                codes::VALIDATION,
                "地址必须是 CIDR 格式（如 192.168.1.10/24）",
            )
            .with_detail(raw.to_owned()));
        };
        let ip: IpAddr = ip_part.parse().map_err(|_| {
            Problem::new(codes::VALIDATION, "IP 地址不合法").with_detail(raw.to_owned())
        })?;
        let max_prefix = if family == 4 {
            if !ip.is_ipv4() {
                return Err(Problem::new(codes::VALIDATION, "IPv4 地址不能是 IPv6")
                    .with_detail(raw.to_owned()));
            }
            32
        } else {
            if !ip.is_ipv6() {
                return Err(Problem::new(codes::VALIDATION, "IPv6 地址不能是 IPv4")
                    .with_detail(raw.to_owned()));
            }
            128
        };
        let prefix: u8 = prefix_part.parse().map_err(|_| {
            Problem::new(codes::VALIDATION, "CIDR 前缀不合法").with_detail(raw.to_owned())
        })?;
        if prefix > max_prefix {
            return Err(
                Problem::new(codes::VALIDATION, "CIDR 前缀超出范围").with_detail(raw.to_owned())
            );
        }
        if ip.is_unspecified() || ip.is_multicast() {
            return Err(Problem::new(codes::VALIDATION, "地址不能是未指定/组播地址")
                .with_detail(raw.to_owned()));
        }
        let normalized = format!("{ip}/{prefix}");
        if !out.contains(&normalized) {
            out.push(normalized);
        }
    }
    Ok(out)
}

fn normalize_dns(raw: NetworkDnsConfig) -> Result<NetworkDnsConfig, Problem> {
    let mode = valid_mode("dns.mode", &raw.mode, &["auto", "manual"])?;
    let encryption = valid_mode("dns.encryption", &raw.encryption, &["none", "dot", "doh"])?;
    let mut servers = Vec::new();
    for item in &raw.servers {
        let item = item.trim();
        if item.is_empty() {
            continue;
        }
        let ip: IpAddr = item.parse().map_err(|_| {
            Problem::new(codes::VALIDATION, "DNS 服务器必须是 IP 地址").with_detail(item.to_owned())
        })?;
        if ip.is_unspecified() || ip.is_multicast() {
            return Err(Problem::new(codes::VALIDATION, "DNS 服务器地址不合法"));
        }
        let normalized = ip.to_string();
        if !servers.contains(&normalized) {
            servers.push(normalized);
        }
    }
    if servers.len() > 8 {
        return Err(Problem::new(codes::VALIDATION, "DNS 服务器最多 8 个"));
    }
    let mut search_domains = Vec::new();
    for domain in &raw.search_domains {
        let domain = domain.trim().trim_matches('.').to_ascii_lowercase();
        if domain.is_empty() {
            continue;
        }
        ovonas_common::settings::validate_hostname(&domain).map_err(|_| {
            Problem::new(codes::VALIDATION, "DNS 搜索域不合法").with_detail(domain.clone())
        })?;
        if !search_domains.contains(&domain) {
            search_domains.push(domain);
        }
    }
    if search_domains.len() > 16 {
        return Err(Problem::new(codes::VALIDATION, "DNS 搜索域最多 16 个"));
    }

    let mut tls_hostname = raw
        .tls_hostname
        .trim()
        .trim_matches('.')
        .to_ascii_lowercase();
    let mut doh_provider = raw.doh_provider.trim().to_ascii_lowercase();
    let mode = match encryption.as_str() {
        "doh" => {
            if !["cloudflare", "google", "quad9"].contains(&doh_provider.as_str()) {
                return Err(Problem::new(
                    codes::VALIDATION,
                    "DoH 提供方必须是 cloudflare / google / quad9",
                ));
            }
            tls_hostname.clear();
            servers.clear();
            "manual".to_owned()
        }
        "dot" => {
            if mode != "manual" || servers.is_empty() {
                return Err(Problem::new(
                    codes::VALIDATION,
                    "DoT 需要手动 DNS 服务器（至少一个 IP，使用 DNS 模式 manual）",
                ));
            }
            if !tls_hostname.is_empty() {
                ovonas_common::settings::validate_hostname(&tls_hostname).map_err(|_| {
                    Problem::new(codes::VALIDATION, "DoT 主机名不合法")
                        .with_detail(tls_hostname.clone())
                })?;
            }
            doh_provider.clear();
            mode
        }
        _ => {
            if mode == "manual" && servers.is_empty() {
                return Err(Problem::new(
                    codes::VALIDATION,
                    "手动 DNS 模式至少需要一个 DNS 服务器",
                ));
            }
            if mode == "auto" {
                servers.clear();
            }
            tls_hostname.clear();
            doh_provider.clear();
            mode
        }
    };

    Ok(NetworkDnsConfig {
        mode,
        servers,
        search_domains,
        encryption,
        tls_hostname,
        doh_provider,
    })
}

fn managed_network_files(settings: &NetworkSettings) -> BTreeSet<PathBuf> {
    let mut files = BTreeSet::new();
    if let Ok(entries) = std::fs::read_dir(&settings.network_dir) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            if name.starts_with(NETWORK_PREFIX) && name.ends_with(NETWORK_SUFFIX) {
                files.insert(entry.path());
            }
        }
    }
    files.insert(settings.resolved_path());
    files.insert(settings.sysctl_file.clone());
    files.insert(settings.state_file.clone());
    files
}

fn network_file_path(settings: &NetworkSettings, iface: &str) -> PathBuf {
    settings
        .network_dir
        .join(format!("{NETWORK_PREFIX}{iface}{NETWORK_SUFFIX}"))
}

fn snapshot_file(path: &Path) -> Result<SnapshotFile, Problem> {
    use std::os::unix::fs::MetadataExt as _;
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if !meta.file_type().is_file() {
                return Err(Problem::new(
                    codes::INTERNAL,
                    "受管网络配置路径必须是普通文件（拒绝符号链接）",
                )
                .with_detail(path.display().to_string()));
            }
            let bytes = std::fs::read(path).map_err(|error| {
                Problem::new(codes::INTERNAL, "读取受管网络配置失败")
                    .with_detail(format!("{}: {error}", path.display()))
            })?;
            Ok(SnapshotFile {
                path: path.display().to_string(),
                existed: true,
                content_b64: Some(base64::engine::general_purpose::STANDARD.encode(bytes)),
                mode: meta.mode() & 0o7777,
                uid: meta.uid(),
                gid: meta.gid(),
            })
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(SnapshotFile {
            path: path.display().to_string(),
            existed: false,
            content_b64: None,
            mode: 0o644,
            uid: 0,
            gid: 0,
        }),
        Err(error) => Err(Problem::new(codes::INTERNAL, "读取受管网络配置属性失败")
            .with_detail(format!("{}: {error}", path.display()))),
    }
}

fn is_allowed_managed_path(settings: &NetworkSettings, path: &Path) -> bool {
    if path == settings.resolved_path()
        || path == settings.sysctl_file
        || path == settings.state_file
    {
        return true;
    }
    if path.parent() != Some(settings.network_dir.as_path()) {
        return false;
    }
    let Some(name) = path.file_name().and_then(std::ffi::OsStr::to_str) else {
        return false;
    };
    name.starts_with(NETWORK_PREFIX) && name.ends_with(NETWORK_SUFFIX) && !name.contains('/')
}

fn restore_snapshot_files(
    settings: &NetworkSettings,
    snapshot: &Snapshot,
) -> Result<bool, Problem> {
    let mut sysctl_present = false;
    for file in &snapshot.files {
        let path = PathBuf::from(&file.path);
        if !is_allowed_managed_path(settings, &path) {
            return Err(Problem::new(codes::INTERNAL, "网络变更快照包含非受管路径")
                .with_detail(file.path.clone()));
        }
        if file.path == settings.sysctl_file.display().to_string() {
            sysctl_present = file.existed;
        }
        if file.existed {
            let bytes = file.content_b64.as_deref().ok_or_else(|| {
                Problem::new(codes::INTERNAL, "网络变更快照缺少文件内容")
                    .with_detail(file.path.clone())
            })?;
            let content = base64::engine::general_purpose::STANDARD
                .decode(bytes)
                .map_err(|error| {
                    Problem::new(codes::INTERNAL, "网络变更快照解码失败")
                        .with_detail(error.to_string())
                })?;
            let content = String::from_utf8(content).map_err(|error| {
                Problem::new(codes::INTERNAL, "网络变更快照不是 UTF-8 文本")
                    .with_detail(error.to_string())
            })?;
            let gid = if file.path == settings.state_file.display().to_string() {
                Some(file.gid)
            } else {
                None
            };
            write_managed_file(&path, &content, file.mode & 0o7777, gid, true)?;
            if is_root() && path != settings.state_file {
                let _ = std::fs::set_permissions(
                    &path,
                    std::os::unix::fs::PermissionsExt::from_mode(file.mode & 0o7777),
                );
            }
        } else if path.exists() {
            std::fs::remove_file(&path).map_err(|error| {
                Problem::new(codes::INTERNAL, "删除回滚目标网络配置失败")
                    .with_detail(format!("{}: {error}", path.display()))
            })?;
        }
    }
    Ok(sysctl_present)
}

/// 生成 networkd 配置文本。
pub fn render_networkd(
    iface: &NetworkInterfaceConfig,
    gateways: &[NetworkGateway],
    dns: &NetworkDnsConfig,
) -> String {
    let mut out = String::new();
    out.push_str("# Generated by ovoNAS. Do not edit by hand.\n");
    out.push_str("[Match]\n");
    out.push_str(&format!("Name={}\n\n", iface.name));
    out.push_str("[Link]\n");
    out.push_str(&format!("MTUBytes={}\n\n", iface.mtu));
    out.push_str("[Network]\n");
    let v4dhcp = iface.ipv4_mode == "dhcp";
    let v6dhcp = iface.ipv6_mode == "dhcp";
    let dhcp = match (v4dhcp, v6dhcp) {
        (true, true) => "yes",
        (true, false) => "ipv4",
        (false, true) => "ipv6",
        (false, false) => "no",
    };
    out.push_str(&format!("DHCP={dhcp}\n"));
    out.push_str(&format!(
        "IPv6AcceptRA={}\n",
        if v6dhcp { "yes" } else { "no" }
    ));
    out.push_str(&format!(
        "LinkLocalAddressing={}\n",
        if iface.ipv6_mode == "disabled" {
            "no"
        } else {
            "ipv6"
        }
    ));
    for addr in &iface.ipv4_addresses {
        out.push_str(&format!("Address={addr}\n"));
    }
    for addr in &iface.ipv6_addresses {
        out.push_str(&format!("Address={addr}\n"));
    }
    out.push('\n');

    let iface_gateways: Vec<&NetworkGateway> = gateways
        .iter()
        .filter(|gateway| gateway.interface == iface.name)
        .collect();
    for gateway in &iface_gateways {
        let destination = if gateway.family == "ipv4" {
            "0.0.0.0/0"
        } else {
            "::/0"
        };
        out.push_str("[Route]\n");
        out.push_str(&format!("Destination={destination}\n"));
        out.push_str(&format!("Gateway={}\n", gateway.gateway));
        if gateway.family == "ipv6"
            && gateway
                .gateway
                .parse::<std::net::Ipv6Addr>()
                .is_ok_and(|addr| addr.is_unicast_link_local())
        {
            out.push_str("GatewayOnLink=yes\n");
        }
        out.push_str(&format!("Metric={}\n\n", gateway.metric));
    }
    let has_v4_gw = iface_gateways
        .iter()
        .any(|gateway| gateway.family == "ipv4");
    let has_v6_gw = iface_gateways
        .iter()
        .any(|gateway| gateway.family == "ipv6");
    let block_dhcp_dns = dns.mode == "manual" || dns.encryption != "none";

    if v4dhcp && (has_v4_gw || block_dhcp_dns) {
        out.push_str("[DHCPv4]\n");
        if has_v4_gw {
            out.push_str("UseRoutes=no\n");
        }
        if block_dhcp_dns {
            out.push_str("UseDNS=no\n");
        }
        out.push('\n');
    }
    if v6dhcp && block_dhcp_dns {
        out.push_str("[DHCPv6]\n");
        out.push_str("UseDNS=no\n\n");
    }
    if v6dhcp && (has_v6_gw || block_dhcp_dns) {
        out.push_str("[IPv6AcceptRA]\n");
        if has_v6_gw {
            out.push_str("UseGateway=no\n");
        }
        if block_dhcp_dns {
            out.push_str("UseDNS=no\n");
        }
        out.push('\n');
    }
    out
}

/// 生成 systemd-resolved 配置；`None` 表示应删除该 drop-in（恢复 DHCP DNS）。
pub fn render_resolved(dns: &NetworkDnsConfig) -> Option<String> {
    if dns.encryption == "doh" {
        let provider_note = match dns.doh_provider.as_str() {
            "google" => "Google DNS over HTTPS",
            "quad9" => "Quad9 DNS over HTTPS",
            _ => "Cloudflare DNS over HTTPS",
        };
        let mut out = String::new();
        out.push_str("# Generated by ovoNAS. Do not edit by hand.\n");
        out.push_str(&format!(
            "# {provider_note} via Core local DoH proxy (127.0.0.1:5353)\n"
        ));
        out.push_str("[Resolve]\n");
        out.push_str("DNS=127.0.0.1:5353\n");
        push_domains(&mut out, &dns.search_domains);
        out.push_str("DNSOverTLS=no\n");
        return Some(out);
    }
    if dns.mode == "auto" && dns.encryption == "none" {
        return None;
    }
    let mut out = String::new();
    out.push_str("# Generated by ovoNAS. Do not edit by hand.\n");
    out.push_str("[Resolve]\n");
    let servers: Vec<String> = dns
        .servers
        .iter()
        .map(|server| {
            if dns.encryption == "dot" && !dns.tls_hostname.is_empty() {
                format!("{server}#{}", dns.tls_hostname)
            } else {
                server.clone()
            }
        })
        .collect();
    if !servers.is_empty() {
        out.push_str(&format!("DNS={}\n", servers.join(" ")));
    }
    push_domains(&mut out, &dns.search_domains);
    out.push_str(&format!(
        "DNSOverTLS={}\n",
        if dns.encryption == "dot" { "yes" } else { "no" }
    ));
    Some(out)
}

fn push_domains(out: &mut String, search_domains: &[String]) {
    let mut domains = search_domains.to_vec();
    domains.push("~.".to_owned());
    out.push_str(&format!("Domains={}\n", domains.join(" ")));
}

/// 生成性能模式 sysctl drop-in。
pub fn render_sysctl(mode: &str, available_cc: &str) -> String {
    let has_bbr = available_cc.split_whitespace().any(|item| item == "bbr");
    let bbr_or_cubic = if has_bbr { "bbr" } else { "cubic" };
    let (rmem_max, wmem_max, tcp_rmem, tcp_wmem, congestion, low_latency, slow_start) = match mode {
        "throughput" => (
            16_777_216,
            16_777_216,
            "4096 131072 16777216",
            "4096 65536 16777216",
            bbr_or_cubic,
            0,
            0,
        ),
        "low_latency" => (
            4_194_304,
            4_194_304,
            "4096 65536 4194304",
            "4096 65536 4194304",
            bbr_or_cubic,
            1,
            0,
        ),
        _ => (
            212_992,
            212_992,
            "4096 131072 6291456",
            "4096 16384 4194304",
            "cubic",
            0,
            1,
        ),
    };
    let mut out = String::new();
    out.push_str("# Generated by ovoNAS network performance profile.\n");
    out.push_str(&format!("# mode = {mode}\n"));
    out.push_str("net.core.rmem_max = ");
    out.push_str(&rmem_max.to_string());
    out.push('\n');
    out.push_str("net.core.wmem_max = ");
    out.push_str(&wmem_max.to_string());
    out.push('\n');
    out.push_str(&format!("net.ipv4.tcp_rmem = {tcp_rmem}\n"));
    out.push_str(&format!("net.ipv4.tcp_wmem = {tcp_wmem}\n"));
    out.push_str(&format!("net.ipv4.tcp_congestion_control = {congestion}\n"));
    out.push_str(&format!("net.ipv4.tcp_low_latency = {low_latency}\n"));
    out.push_str(&format!(
        "net.ipv4.tcp_slow_start_after_idle = {slow_start}\n"
    ));
    out
}

fn available_congestion_control() -> String {
    std::fs::read_to_string("/proc/sys/net/ipv4/tcp_available_congestion_control")
        .map(|text| text.trim().to_owned())
        .unwrap_or_default()
}

fn interface_exists(name: &str) -> bool {
    Path::new("/sys/class/net").join(name).exists()
}

async fn run_command(
    executor: &dyn CommandExecutor,
    spec: CommandSpec,
    label: &str,
) -> Result<(), Problem> {
    let output = executor.run(&spec, Duration::from_secs(20)).await;
    if output.success {
        Ok(())
    } else {
        let detail = if output.timed_out {
            format!("{label}: 超时")
        } else if output.stderr.trim().is_empty() {
            format!("{label}: 退出码 {:?}", output.exit_code)
        } else {
            format!("{label}: {}", output.stderr.trim())
        };
        Err(Problem::new(codes::NETWORK_COMMAND_FAILED, "网络配置应用失败").with_detail(detail))
    }
}

async fn reload_networkd(
    settings: &NetworkSettings,
    executor: &dyn CommandExecutor,
    interfaces: &[String],
) -> Result<(), Problem> {
    if interfaces.is_empty() {
        return Ok(());
    }
    let _ = settings;
    run_command(
        executor,
        CommandSpec::new("networkctl").arg("reload"),
        "networkctl reload",
    )
    .await?;
    for iface in interfaces {
        if !interface_exists(iface) {
            continue;
        }
        run_command(
            executor,
            CommandSpec::new("networkctl")
                .args(["reconfigure"])
                .arg(iface),
            &format!("networkctl reconfigure {iface}"),
        )
        .await?;
    }
    Ok(())
}

async fn reload_resolved(
    settings: &NetworkSettings,
    executor: &dyn CommandExecutor,
) -> Result<(), Problem> {
    let _ = settings;
    // Debian 12 的 systemd-resolved 单元没有 ExecReload（CanReload=no），
    // 使用 restart 重新读取 drop-in；flush-caches 同时清空旧 DNS 缓存。
    run_command(
        executor,
        CommandSpec::new("systemctl").args(["restart", "systemd-resolved.service"]),
        "systemctl restart systemd-resolved",
    )
    .await?;
    run_command(
        executor,
        CommandSpec::new("resolvectl").arg("flush-caches"),
        "resolvectl flush-caches",
    )
    .await
}

async fn apply_sysctl(
    settings: &NetworkSettings,
    executor: &dyn CommandExecutor,
) -> Result<(), Problem> {
    run_command(
        executor,
        CommandSpec::new("sysctl")
            .arg("-p")
            .arg(settings.sysctl_file.display().to_string()),
        "sysctl -p",
    )
    .await
}

async fn restore_snapshot(
    settings: &NetworkSettings,
    executor: &dyn CommandExecutor,
    snapshot: &Snapshot,
) -> Result<(), Problem> {
    let sysctl_present = restore_snapshot_files(settings, snapshot)?;
    reload_networkd(settings, executor, &snapshot.interfaces).await?;
    reload_resolved(settings, executor).await?;

    if !sysctl_present {
        let content = render_sysctl("balanced", &available_congestion_control());
        write_managed_file(&settings.sysctl_file, &content, 0o644, None, true)?;
        let result = apply_sysctl(settings, executor).await;
        let _ = std::fs::remove_file(&settings.sysctl_file);
        result?;
    } else if settings.sysctl_file.exists() {
        apply_sysctl(settings, executor).await?;
    }
    Ok(())
}

fn old_interfaces(settings: &NetworkSettings, snapshot_files: &[SnapshotFile]) -> Vec<String> {
    let mut out = BTreeSet::new();
    if let Some(state) = load_state(settings) {
        for iface in state.interfaces {
            out.insert(iface.name);
        }
    }
    for file in snapshot_files {
        if !file.existed {
            continue;
        }
        let path = Path::new(&file.path);
        if path.parent() != Some(settings.network_dir.as_path()) {
            continue;
        }
        if let Some(name) = path.file_name().and_then(std::ffi::OsStr::to_str)
            && let Some(inner) = name
                .strip_prefix(NETWORK_PREFIX)
                .and_then(|value| value.strip_suffix(NETWORK_SUFFIX))
        {
            out.insert(inner.to_owned());
        }
    }
    out.into_iter().collect()
}

/// 应用网络配置并创建待确认快照。失败时自动回滚。
pub async fn configure(
    settings: &NetworkSettings,
    executor: &dyn CommandExecutor,
    config: NetworkConfig,
) -> Result<NetworkConfigureResult, Problem> {
    let mut existing_pending = active_pending_dirs(settings)?;
    if !existing_pending.is_empty() {
        return Err(Problem::new(
            codes::NETWORK_PENDING,
            "存在尚未确认的网络变更，请先确认或回滚",
        )
        .with_detail(
            existing_pending
                .remove(0)
                .file_name()
                .and_then(std::ffi::OsStr::to_str)
                .unwrap_or_default()
                .to_owned(),
        ));
    }

    let live = crate::network::collect_interfaces();
    let normalized = normalize_config(config, &live)?;
    let now = Utc::now();
    let expires_at =
        now + chrono::Duration::seconds(i64::try_from(settings.rollback_secs).unwrap_or(120));
    let change_id = uuid::Uuid::new_v4().to_string();

    // 快照：已有受管文件 + 本次将写入的接口文件/系统文件。
    let mut snapshot_paths = managed_network_files(settings);
    for iface in &normalized.interfaces {
        snapshot_paths.insert(network_file_path(settings, &iface.name));
    }
    let mut files = Vec::with_capacity(snapshot_paths.len());
    for path in &snapshot_paths {
        files.push(snapshot_file(path)?);
    }
    let mut interfaces = old_interfaces(settings, &files);
    for iface in &normalized.interfaces {
        if !interfaces.contains(&iface.name) {
            interfaces.push(iface.name.clone());
        }
    }
    interfaces.sort();
    interfaces.dedup();
    let snapshot = Snapshot {
        change_id: change_id.clone(),
        created_at: now,
        expires_at,
        config: normalized.clone(),
        interfaces: interfaces.clone(),
        files,
    };
    let pending_dir = settings.pending_dir.join(&change_id);
    write_snapshot(&pending_dir, &snapshot)?;

    let apply_result = apply_new_config(settings, executor, &normalized, &snapshot).await;
    if let Err(error) = apply_result {
        if let Err(rollback_error) = restore_snapshot(settings, executor, &snapshot).await {
            tracing::error!(%rollback_error, "网络配置失败后自动回滚也失败");
            return Err(Problem::new(
                codes::NETWORK_COMMAND_FAILED,
                "网络配置失败且自动回滚失败，请立即检查网络",
            )
            .with_detail(format!("{error}; rollback: {rollback_error}")));
        }
        let _ = std::fs::remove_dir_all(&pending_dir);
        return Err(Problem::new(
            codes::NETWORK_COMMAND_FAILED,
            "网络配置应用失败，已自动回滚",
        )
        .with_detail(error.to_string()));
    }

    let changed_interfaces = normalized
        .interfaces
        .iter()
        .map(|iface| iface.name.clone())
        .collect();
    Ok(NetworkConfigureResult {
        change_id,
        created_at: now,
        expires_at,
        config: normalized,
        changed_interfaces,
    })
}

async fn apply_new_config(
    settings: &NetworkSettings,
    executor: &dyn CommandExecutor,
    normalized: &NetworkConfig,
    snapshot: &Snapshot,
) -> Result<(), Problem> {
    let previous: BTreeMap<&str, &SnapshotFile> = snapshot
        .files
        .iter()
        .map(|file| (file.path.as_str(), file))
        .collect();
    let mut changed_interfaces = Vec::new();

    for iface in &normalized.interfaces {
        let path = network_file_path(settings, &iface.name);
        let content = render_networkd(iface, &normalized.gateways, &normalized.dns);
        let new_bytes = content.as_bytes();
        let changed = previous
            .get(path.display().to_string().as_str())
            .is_none_or(|file| {
                !file.existed
                    || file.content_b64.as_deref().is_none_or(|old| {
                        base64::engine::general_purpose::STANDARD
                            .decode(old)
                            .map(|bytes| bytes != new_bytes)
                            .unwrap_or(true)
                    })
            });
        write_managed_file(&path, &content, 0o644, None, true)?;
        if changed {
            changed_interfaces.push(iface.name.clone());
        }
    }

    // 删除不再配置的旧受管接口文件（回滚快照里已有记录）。
    let wanted: BTreeSet<PathBuf> = normalized
        .interfaces
        .iter()
        .map(|iface| network_file_path(settings, &iface.name))
        .collect();
    for path in managed_network_files(settings) {
        let is_network_file = path.parent() == Some(settings.network_dir.as_path());
        if is_network_file && !wanted.contains(&path) {
            let _ = std::fs::remove_file(&path);
        }
    }

    let resolved_path = settings.resolved_path();
    let old_resolved = snapshot_old_content(snapshot, &resolved_path);
    let resolved_changed = match render_resolved(&normalized.dns) {
        Some(content) => {
            if old_resolved.as_deref() != Some(content.as_bytes()) {
                write_managed_file(&resolved_path, &content, 0o644, None, true)?;
                true
            } else {
                false
            }
        }
        None => {
            let existed = resolved_path.exists();
            if existed {
                std::fs::remove_file(&resolved_path).map_err(|error| {
                    Problem::new(codes::INTERNAL, "删除 resolved 配置失败")
                        .with_detail(error.to_string())
                })?;
            }
            existed
        }
    };

    let sysctl_content = render_sysctl(
        &normalized.performance_mode,
        &available_congestion_control(),
    );
    let old_sysctl = snapshot_old_content(snapshot, &settings.sysctl_file);
    let sysctl_changed = old_sysctl.as_deref() != Some(sysctl_content.as_bytes());
    write_managed_file(&settings.sysctl_file, &sysctl_content, 0o644, None, true)?;

    let state_text = serde_json::to_string_pretty(normalized).map_err(|error| {
        Problem::new(codes::INTERNAL, "序列化网络状态失败").with_detail(error.to_string())
    })?;
    write_managed_file(
        &settings.state_file,
        &state_text,
        0o640,
        settings.core_gid.or(Some(0)),
        true,
    )?;

    if !changed_interfaces.is_empty() {
        reload_networkd(settings, executor, &changed_interfaces).await?;
    }
    if resolved_changed {
        reload_resolved(settings, executor).await?;
    }
    if sysctl_changed {
        apply_sysctl(settings, executor).await?;
    }
    Ok(())
}

fn snapshot_old_content(snapshot: &Snapshot, path: &Path) -> Option<Vec<u8>> {
    let file = snapshot
        .files
        .iter()
        .find(|file| file.path == path.display().to_string())?;
    if !file.existed {
        return None;
    }
    let raw = file.content_b64.as_deref()?;
    base64::engine::general_purpose::STANDARD.decode(raw).ok()
}

/// 确认待确认变更（保留新配置）。
pub fn confirm(settings: &NetworkSettings, change_id: &str) -> Result<bool, Problem> {
    if !valid_change_id(change_id) {
        return Err(Problem::new(codes::VALIDATION, "change_id 不合法"));
    }
    let pending = settings.pending_dir.join(change_id);
    if !pending.is_dir() {
        return Err(Problem::new(
            codes::NETWORK_CHANGE_NOT_FOUND,
            "待确认的网络变更不存在或已超时回滚",
        )
        .with_detail(change_id));
    }
    let confirmed = settings.pending_dir.join(format!("{change_id}.confirmed"));
    std::fs::rename(&pending, &confirmed).map_err(|error| {
        Problem::new(codes::NETWORK_CHANGE_NOT_FOUND, "待确认的网络变更已失效")
            .with_detail(error.to_string())
    })?;
    std::fs::remove_dir_all(&confirmed).map_err(|error| {
        Problem::new(codes::INTERNAL, "清理已确认网络变更快照失败").with_detail(error.to_string())
    })?;
    Ok(true)
}

/// 立即回滚待确认变更；`change_id` 为 `None` 时取当前唯一的待确认变更。
pub async fn rollback(
    settings: &NetworkSettings,
    executor: &dyn CommandExecutor,
    change_id: Option<&str>,
) -> Result<Option<String>, Problem> {
    let id = match change_id {
        Some(id) => {
            if !valid_change_id(id) {
                return Err(Problem::new(codes::VALIDATION, "change_id 不合法"));
            }
            let path = settings.pending_dir.join(id);
            if !path.is_dir() {
                return Ok(None);
            }
            id.to_owned()
        }
        None => {
            let Some(path) = active_pending_dirs(settings)?.into_iter().next() else {
                return Ok(None);
            };
            let Some(name) = path.file_name().and_then(std::ffi::OsStr::to_str) else {
                return Ok(None);
            };
            name.to_owned()
        }
    };
    let active = settings.pending_dir.join(&id);
    let rolling = settings.pending_dir.join(format!("{id}.rollingback"));
    std::fs::rename(&active, &rolling).map_err(|error| {
        Problem::new(codes::NETWORK_CHANGE_NOT_FOUND, "网络变更已被确认或回滚")
            .with_detail(error.to_string())
    })?;
    let snapshot = match read_snapshot(&rolling) {
        Ok(snapshot) => snapshot,
        Err(error) => {
            let _ = std::fs::remove_dir_all(&rolling);
            return Err(error);
        }
    };
    if let Err(error) = restore_snapshot(settings, executor, &snapshot).await {
        // 恢复失败时保留待确认状态（放回原名），允许自动计时器/用户重试。
        let _ = std::fs::rename(&rolling, &active);
        return Err(error);
    }
    let _ = std::fs::remove_dir_all(&rolling);
    Ok(Some(id))
}

/// 启动时恢复未完成的定时回滚任务。
pub fn resume_pending(settings: &NetworkSettings, executor: std::sync::Arc<dyn CommandExecutor>) {
    // `.rollingback` 残留：上次回滚中途退出，直接完成恢复。
    if let Ok(entries) = std::fs::read_dir(&settings.pending_dir) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            let Some(id) = name.strip_suffix(".rollingback") else {
                continue;
            };
            let settings = settings.clone();
            let executor = executor.clone();
            let id = id.to_owned();
            tokio::spawn(async move {
                let rolling = settings.pending_dir.join(format!("{id}.rollingback"));
                if let Ok(snapshot) = read_snapshot(&rolling) {
                    if let Err(error) =
                        restore_snapshot(&settings, executor.as_ref(), &snapshot).await
                    {
                        tracing::error!(%error, change_id = %id, "恢复残留网络回滚失败");
                    }
                }
                let _ = std::fs::remove_dir_all(&rolling);
            });
        }
    }
    let Ok(dirs) = active_pending_dirs(settings) else {
        return;
    };
    for dir in dirs {
        let Ok(snapshot) = read_snapshot(&dir) else {
            continue;
        };
        let settings = settings.clone();
        let executor = executor.clone();
        schedule_rollback(settings, executor, snapshot.change_id, snapshot.expires_at);
    }
}

/// 在到期时自动回滚（若期间未确认）。
pub fn schedule_rollback(
    settings: NetworkSettings,
    executor: std::sync::Arc<dyn CommandExecutor>,
    change_id: String,
    expires_at: DateTime<Utc>,
) {
    tokio::spawn(async move {
        let now = Utc::now();
        let remaining = expires_at.signed_duration_since(now);
        if let Ok(duration) = remaining.to_std() {
            tokio::time::sleep(duration).await;
        }
        match rollback(&settings, executor.as_ref(), Some(&change_id)).await {
            Ok(Some(id)) => {
                tracing::warn!(change_id = %id, "网络配置未在期限内确认，已自动回滚");
            }
            Ok(None) => {
                tracing::info!(change_id = %change_id, "网络变更已确认或已回滚，无需定时回滚");
            }
            Err(error) => {
                tracing::error!(%error, change_id = %change_id, "定时回滚网络配置失败");
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::RecordingExecutor;
    use ovonas_common::rpc::{InterfaceAddress, NetworkInterface};

    fn live() -> Vec<NetworkInterface> {
        vec![NetworkInterface {
            name: "eth0".to_owned(),
            mac: Some("52:54:00:12:34:56".to_owned()),
            up: true,
            loopback: false,
            addresses: vec![InterfaceAddress {
                address: "192.168.1.10".to_owned(),
                prefix_len: 24,
                family: "ipv4".to_owned(),
            }],
            mtu: Some(1500),
            speed_mbps: Some(1000),
            duplex: Some("full".to_owned()),
            oper_state: "up".to_owned(),
            carrier: Some(true),
        }]
    }

    fn base_config() -> NetworkConfig {
        NetworkConfig {
            interfaces: vec![NetworkInterfaceConfig {
                name: "eth0".to_owned(),
                mtu: 1500,
                ipv4_mode: "dhcp".to_owned(),
                ipv4_addresses: Vec::new(),
                ipv6_mode: "dhcp".to_owned(),
                ipv6_addresses: Vec::new(),
            }],
            gateways: Vec::new(),
            dns: NetworkDnsConfig::default(),
            performance_mode: "balanced".to_owned(),
        }
    }

    #[test]
    fn validates_and_normalizes_static_config() {
        let mut config = base_config();
        config.interfaces[0].ipv4_mode = "static".to_owned();
        config.interfaces[0].ipv4_addresses = vec!["192.168.1.20/24".to_owned()];
        config.interfaces[0].ipv6_mode = "disabled".to_owned();
        config.gateways.push(NetworkGateway {
            interface: "eth0".to_owned(),
            family: "ipv4".to_owned(),
            gateway: "192.168.1.1".to_owned(),
            metric: 100,
        });
        let normalized = normalize_config(config, &live()).expect("normalize");
        assert_eq!(
            normalized.interfaces[0].ipv4_addresses,
            vec!["192.168.1.20/24"]
        );
        let text = render_networkd(
            &normalized.interfaces[0],
            &normalized.gateways,
            &normalized.dns,
        );
        assert!(text.contains("DHCP=no"));
        assert!(text.contains("Address=192.168.1.20/24"));
        assert!(text.contains("[Route]\nDestination=0.0.0.0/0\nGateway=192.168.1.1\nMetric=100"));
    }

    #[test]
    fn rejects_bad_inputs() {
        let mut bad = base_config();
        bad.interfaces[0].mtu = 100;
        assert!(normalize_config(bad, &live()).is_err());

        let mut bad = base_config();
        bad.interfaces[0].name = "eth9".to_owned();
        assert!(normalize_config(bad, &live()).is_err());

        let mut bad = base_config();
        bad.dns.mode = "manual".to_owned();
        bad.dns.encryption = "dot".to_owned();
        assert!(normalize_config(bad, &live()).is_err());

        let mut bad = base_config();
        bad.dns.encryption = "doh".to_owned();
        bad.dns.doh_provider = "evil".to_owned();
        assert!(normalize_config(bad, &live()).is_err());
    }

    #[test]
    fn renders_dns_and_doh_and_performance() {
        let dot = NetworkDnsConfig {
            mode: "manual".to_owned(),
            servers: vec!["1.1.1.1".to_owned()],
            search_domains: vec!["lan.example".to_owned()],
            encryption: "dot".to_owned(),
            tls_hostname: "cloudflare-dns.com".to_owned(),
            doh_provider: String::new(),
        };
        let text = render_resolved(&dot).expect("resolved");
        assert!(text.contains("DNS=1.1.1.1#cloudflare-dns.com"));
        assert!(text.contains("Domains=lan.example ~."));
        assert!(text.contains("DNSOverTLS=yes"));

        let doh = NetworkDnsConfig {
            mode: "manual".to_owned(),
            servers: Vec::new(),
            search_domains: Vec::new(),
            encryption: "doh".to_owned(),
            tls_hostname: String::new(),
            doh_provider: "quad9".to_owned(),
        };
        let text = render_resolved(&doh).expect("doh");
        assert!(text.contains("DNS=127.0.0.1:5353"));
        assert!(text.contains("DNSOverTLS=no"));

        let text = render_sysctl("throughput", "cubic bbr");
        assert!(text.contains("net.ipv4.tcp_congestion_control = bbr"));
        assert!(!text.contains("net.core.rmem_max = 212992"));
    }

    fn test_settings(dir: &Path) -> NetworkSettings {
        NetworkSettings {
            network_dir: dir.join("network"),
            resolved_dir: dir.join("resolved"),
            resolved_file: "50-ovonas.conf".to_owned(),
            sysctl_file: dir.join("sysctl.conf"),
            state_file: dir.join("network.json"),
            pending_dir: dir.join("pending"),
            rollback_secs: 120,
            core_gid: None,
        }
    }

    #[tokio::test]
    async fn apply_snapshots_and_rolls_back() {
        let dir = tempfile::tempdir().expect("tempdir");
        let settings = test_settings(dir.path());
        std::fs::create_dir_all(&settings.network_dir).expect("network dir");
        let old_network = network_file_path(&settings, "eth0");
        std::fs::write(&old_network, "# old\n").expect("old network");

        let executor = RecordingExecutor::new();
        let mut config = base_config();
        config.dns.mode = "manual".to_owned();
        config.dns.servers = vec!["1.1.1.1".to_owned()];
        config.gateways.push(NetworkGateway {
            interface: "eth0".to_owned(),
            family: "ipv4".to_owned(),
            gateway: "192.168.1.1".to_owned(),
            metric: 100,
        });
        // 用临时接口名测试配置渲染/回滚；跳过真实网络命令（无接口时 reload 跳过 reconfigure）。
        config.interfaces[0].name = "ovonas0".to_owned();
        config.gateways[0].interface = "ovonas0".to_owned();
        let live = vec![NetworkInterface {
            name: "ovonas0".to_owned(),
            ..live()[0].clone()
        }];
        let normalized = normalize_config(config, &live).expect("normalize");
        // 直接构造快照并应用，验证文件写入/回滚（不依赖真实 eth0）。
        let now = Utc::now();
        let snapshot = Snapshot {
            change_id: uuid::Uuid::new_v4().to_string(),
            created_at: now,
            expires_at: now + chrono::Duration::seconds(120),
            config: normalized.clone(),
            interfaces: vec!["ovonas0".to_owned()],
            files: vec![
                snapshot_file(&network_file_path(&settings, "ovonas0")).expect("snap"),
                snapshot_file(&old_network).expect("snap"),
                snapshot_file(&settings.resolved_path()).expect("snap"),
                snapshot_file(&settings.sysctl_file).expect("snap"),
                snapshot_file(&settings.state_file).expect("snap"),
            ],
        };
        let pending = settings.pending_dir.join(&snapshot.change_id);
        write_snapshot(&pending, &snapshot).expect("write snapshot");
        apply_new_config(&settings, &executor, &normalized, &snapshot)
            .await
            .expect("apply");
        assert!(settings.state_file.exists());
        assert!(network_file_path(&settings, "ovonas0").exists());
        let loaded = load_state(&settings).expect("state");
        assert_eq!(loaded.interfaces[0].name, "ovonas0");
        let calls = executor.calls();
        assert!(calls.iter().any(|call| call.spec.program == "networkctl"));
        assert!(calls.iter().any(|call| call.spec.program == "resolvectl"));

        let rolled = rollback(&settings, &executor, Some(&snapshot.change_id))
            .await
            .expect("rollback");
        assert_eq!(rolled.as_deref(), Some(snapshot.change_id.as_str()));
        assert!(!network_file_path(&settings, "ovonas0").exists());
        assert_eq!(
            std::fs::read_to_string(&old_network).expect("old"),
            "# old\n"
        );
        assert!(!settings.state_file.exists());
    }

    #[tokio::test]
    async fn scheduled_rollback_fires_after_deadline() {
        let dir = tempfile::tempdir().expect("tempdir");
        let settings = test_settings(dir.path());
        std::fs::create_dir_all(&settings.network_dir).expect("network dir");
        let old_network = network_file_path(&settings, "eth0");
        std::fs::write(&old_network, "# old\n").expect("old network");
        let now = Utc::now();
        let id = uuid::Uuid::new_v4().to_string();
        let snapshot = Snapshot {
            change_id: id.clone(),
            created_at: now,
            expires_at: now + chrono::Duration::milliseconds(600),
            config: NetworkConfig::default(),
            interfaces: vec!["eth0".to_owned()],
            files: vec![
                snapshot_file(&old_network).expect("snap"),
                snapshot_file(&settings.resolved_path()).expect("snap"),
                snapshot_file(&settings.sysctl_file).expect("snap"),
                snapshot_file(&settings.state_file).expect("snap"),
            ],
        };
        let pending = settings.pending_dir.join(&id);
        write_snapshot(&pending, &snapshot).expect("snapshot");
        // 模拟应用后的新文件与状态。
        std::fs::write(&old_network, "# new\n").expect("new network");
        std::fs::write(&settings.state_file, "{}").expect("state");
        let executor: std::sync::Arc<dyn CommandExecutor> =
            std::sync::Arc::new(RecordingExecutor::new());
        schedule_rollback(settings.clone(), executor, id.clone(), snapshot.expires_at);
        tokio::time::sleep(Duration::from_millis(1200)).await;
        assert_eq!(
            std::fs::read_to_string(&old_network).expect("old"),
            "# old\n"
        );
        assert!(!settings.state_file.exists());
        assert!(!pending.exists());
    }

    #[test]
    fn confirm_removes_pending_snapshot() {
        let dir = tempfile::tempdir().expect("tempdir");
        let settings = test_settings(dir.path());
        let now = Utc::now();
        let id = uuid::Uuid::new_v4().to_string();
        let snapshot = Snapshot {
            change_id: id.clone(),
            created_at: now,
            expires_at: now + chrono::Duration::seconds(120),
            config: NetworkConfig::default(),
            interfaces: Vec::new(),
            files: Vec::new(),
        };
        write_snapshot(&settings.pending_dir.join(&id), &snapshot).expect("snapshot");
        assert!(confirm(&settings, &id).expect("confirm"));
        assert!(!settings.pending_dir.join(&id).exists());
        assert!(confirm(&settings, &id).is_err());
    }
}
