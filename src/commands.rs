//! 受控命令执行（ADR-0010 / §4.7）。
//!
//! Helper 只执行 `ovonas_storage` 构造出来的 [`CommandSpec`]（程序 + 参数），并且
//! 在真正 `exec` 之前做**白名单校验**：
//!
//! * 程序名必须在编译期白名单 [`ALLOWED_PROGRAMS`] 内，不存在 `sh` / `bash` / `dd`；
//! * 参数逐项检查：`/dev/*` 只能是稳定标识（`by-id` / `partuuid` / `uuid` / `mapper`），
//!   裸路径只能是受控挂载点（绝对路径、无 `..`、不落在 `/proc` `/sys` `/dev` 等系统位置）；
//! * Podman 仅允许固定探针/生命周期模板，并且必须通过 [`CommandContext`] 以映射的
//!   Linux 用户身份运行（rootless），不会以 root 运行容器。
//! * 不使用 shell，参数原样作为 argv 传给进程；
//! * 每条命令有超时，输出截断后才写审计。
//!
//! 执行器通过 [`CommandExecutor`] 注入 `HelperState`：生产环境用 [`RealExecutor`]，
//! 测试用 [`RecordingExecutor`]，因此"分发 + 票据 + 安全检查"可以在没有真实磁盘、
//! 不跑任何外部命令的情况下被完整测试。

use std::collections::VecDeque;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use ovonas_common::error::{Problem, codes};
use ovonas_storage::CommandSpec;

/// 单条命令输出最多保留的字节数（保留尾部，异常原因通常在后半段）。
pub const MAX_OUTPUT_BYTES: usize = 4096;

/// 需要完整读取输出（例如 `podman ps` JSON 列表）时的上限。
pub const MAX_STREAM_OUTPUT_BYTES: usize = 4 * 1024 * 1024;

/// 允许 Helper 执行的程序名（编译期白名单）。
///
/// 注意：完全清零需要 `dd`，**不在**本列表内。Helper 宁可让任务以
/// `storage.operation_unsupported` 失败，也不新增"任意写块设备"的能力。
pub const ALLOWED_PROGRAMS: &[&str] = &[
    "mkfs.ext4",
    "mkfs.btrfs",
    "mount",
    "umount",
    "btrfs",
    "wipefs",
    "blkid",
    "findmnt",
    "smartctl",
    "e2fsck",
    "smbcontrol",
    "smbpasswd",
    "networkctl",
    "resolvectl",
    "systemctl",
    "sysctl",
    "chpasswd",
    "useradd",
    "usermod",
    "userdel",
    "groupadd",
    "groupmod",
    "groupdel",
    "exportfs",
    "podman",
    "podman-compose",
    "cp",
    "sfdisk",
    // 内部伪命令：由 Rust 直接对块设备写零（不调用外部 dd）。
    "ovonas-zerofill",
];

/// 不允许出现在参数里的空白/控制字符（argv 原样传递，但仍拒绝明显的异常输入）。
fn ensure_plain_token(arg: &str) -> Result<(), Problem> {
    if arg.is_empty() {
        return Err(rejected("参数不能为空"));
    }
    if arg.len() > 128 {
        return Err(rejected(format!("参数过长（{} 字节）", arg.len())));
    }
    if arg
        .chars()
        .any(|ch| ch.is_whitespace() || ch.is_control() || ch == '\0')
    {
        return Err(rejected(format!("参数包含空白或控制字符：{arg:?}")));
    }
    Ok(())
}

fn rejected(detail: impl Into<String>) -> Problem {
    Problem::new(
        codes::STORAGE_COMMAND_REJECTED,
        "命令不在 Helper 白名单内或参数不合规",
    )
    .with_detail(detail)
}

/// 校验一个设备参数：必须是稳定标识，禁止 `/dev/sdX` 与 `/dev/zero`。
fn ensure_device(arg: &str) -> Result<(), Problem> {
    ensure_plain_token(arg)?;
    use ovonas_storage::filesystem::{is_stable_device_spec, is_unstable_device_path};
    if arg.contains("..") {
        return Err(rejected(format!("设备路径不允许包含 ..：{arg}")));
    }
    if is_unstable_device_path(arg) || !is_stable_device_spec(arg) || !arg.starts_with("/dev/") {
        return Err(rejected(format!(
            "设备参数必须是 /dev/disk/by-id（或 partuuid/uuid/mapper）稳定标识：{arg}"
        )));
    }
    Ok(())
}

/// 系统位置：即使绝对路径合法，也不允许作为挂载点。
const RESERVED_PREFIXES: &[&str] = &[
    "/proc", "/sys", "/dev", "/boot", "/efi", "/etc", "/usr", "/bin", "/sbin", "/lib", "/lib64",
    "/run", "/home", "/root", "/var", "/opt", "/tmp",
];

/// 校验一个挂载点参数（"受控挂载点"）：绝对、规范化、非 `/`、不在系统位置。
fn ensure_mount_point(arg: &str) -> Result<(), Problem> {
    ensure_plain_token(arg)?;
    if !arg.starts_with('/') {
        return Err(rejected(format!("挂载点必须是绝对路径：{arg}")));
    }
    if arg == "/" {
        return Err(rejected("拒绝对 / 执行存储操作"));
    }
    if arg.contains("..") || arg.ends_with('/') && arg.len() > 1 {
        return Err(rejected(format!("挂载点不是规范路径：{arg}")));
    }
    for prefix in RESERVED_PREFIXES {
        if arg == *prefix || arg.starts_with(&format!("{prefix}/")) {
            return Err(rejected(format!(
                "挂载点落在系统位置 {prefix}，Helper 拒绝执行：{arg}"
            )));
        }
    }
    Ok(())
}

/// 校验挂载源：`UUID=` / `PARTUUID=` / `LABEL=` 或稳定设备路径。
fn ensure_mount_source(arg: &str) -> Result<(), Problem> {
    ensure_plain_token(arg)?;
    for prefix in ["UUID=", "PARTUUID=", "LABEL="] {
        if let Some(rest) = arg.strip_prefix(prefix) {
            if rest.is_empty() {
                return Err(rejected(format!("挂载源缺少取值：{arg}")));
            }
            if !rest
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.'))
            {
                return Err(rejected(format!("挂载源含非法字符：{arg}")));
            }
            return Ok(());
        }
    }
    ensure_device(arg)
}

fn is_flag(arg: &str) -> bool {
    arg.starts_with('-')
}

/// 供存储流程在创建挂载点目录前复用同一套安全规则。
pub(crate) fn ensure_safe_mount_point(arg: &str) -> Result<(), Problem> {
    ensure_mount_point(arg)
}

/// 校验整条命令（程序 + 全部参数）。任何一项不合规都在执行前拒绝。
pub fn validate_command(spec: &CommandSpec) -> Result<(), Problem> {
    let program = spec.program.as_str();
    if !ALLOWED_PROGRAMS.contains(&program) {
        return Err(rejected(format!("程序 {program} 不在白名单内")));
    }
    match program {
        "mkfs.ext4" => validate_mkfs_ext4(&spec.args),
        "mkfs.btrfs" => validate_mkfs_btrfs(&spec.args),
        "mount" => validate_mount(&spec.args),
        "umount" => validate_umount(&spec.args),
        "wipefs" => validate_wipefs(&spec.args),
        "blkid" => validate_blkid(&spec.args),
        "findmnt" => validate_findmnt(&spec.args),
        "smartctl" => validate_smartctl(&spec.args),
        "e2fsck" => validate_e2fsck(&spec.args),
        "smbcontrol" => validate_smbcontrol(&spec.args),
        "networkctl" => validate_networkctl(&spec.args),
        "resolvectl" => validate_resolvectl(&spec.args),
        "systemctl" => validate_systemctl(&spec.args),
        "sysctl" => validate_sysctl(&spec.args),
        "exportfs" => validate_exportfs(&spec.args),
        "smbpasswd" => validate_smbpasswd(&spec.args),
        "chpasswd" => validate_chpasswd(&spec.args),
        "useradd" => validate_useradd(&spec.args),
        "usermod" => validate_usermod(&spec.args),
        "userdel" => validate_userdel(&spec.args),
        "groupadd" => validate_groupadd(&spec.args),
        "groupmod" => validate_groupmod(&spec.args),
        "groupdel" => validate_groupdel(&spec.args),
        "podman" => validate_podman(&spec.args),
        "podman-compose" => validate_podman_compose(&spec.args),
        "cp" => validate_cp(&spec.args),
        "sfdisk" => validate_sfdisk(spec),
        "ovonas-zerofill" => validate_zerofill(&spec.args),
        "btrfs" => validate_btrfs(&spec.args),
        other => Err(rejected(format!("程序 {other} 不在白名单内"))),
    }
}

/// 校验整批命令；返回第一个不合规的位置。
pub fn validate_commands(steps: &[CommandSpec]) -> Result<(), Problem> {
    for (index, step) in steps.iter().enumerate() {
        validate_command(step).map_err(|problem| {
            let detail = problem
                .detail
                .clone()
                .unwrap_or_else(|| problem.message.clone());
            rejected(format!(
                "第 {} 条命令（{}）被拒绝：{detail}",
                index + 1,
                step.to_display()
            ))
        })?;
    }
    Ok(())
}

/// 校验宿主机用户名可用于 `chpasswd` 的标准输入（不接受分隔符/控制字符）。
pub fn ensure_host_username(name: &str) -> Result<(), Problem> {
    if name.is_empty() || name.len() > 128 {
        return Err(rejected("宿主机用户名长度不合法"));
    }
    if name
        .chars()
        .any(|ch| ch.is_control() || ch.is_whitespace() || ch == ':' || ch == '\0')
    {
        return Err(rejected("宿主机用户名包含非法字符"));
    }
    Ok(())
}

pub(crate) fn ensure_linux_username(name: &str) -> Result<(), Problem> {
    if name.is_empty() || name.len() > 32 {
        return Err(rejected("Linux 用户名长度不合法"));
    }
    let mut chars = name.chars();
    let first_ok = chars
        .next()
        .is_some_and(|ch| ch.is_ascii_lowercase() || ch == '_');
    let rest_ok = chars
        .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || matches!(ch, '_' | '-' | '.'));
    if !first_ok || !rest_ok {
        return Err(rejected(format!("Linux 用户名不合法：{name}")));
    }
    Ok(())
}

fn ensure_host_id_arg(value: &str) -> Result<u32, Problem> {
    let parsed = value
        .parse::<u32>()
        .map_err(|_| rejected(format!("UID/GID 不是合法数字：{value}")))?;
    if !(1_000..=60_000).contains(&parsed) {
        return Err(rejected(format!("UID/GID 超出允许范围：{value}")));
    }
    Ok(parsed)
}

fn validate_useradd(args: &[String]) -> Result<(), Problem> {
    if args.len() != 8
        || args[0] != "-M"
        || args[1] != "-s"
        || args[2] != "/usr/sbin/nologin"
        || args[3] != "-u"
        || args[5] != "-g"
    {
        return Err(rejected(
            "useradd 只允许固定模板：-M -s /usr/sbin/nologin -u <uid> -g <gid> <name>",
        ));
    }
    ensure_host_id_arg(&args[4])?;
    ensure_host_id_arg(&args[6])?;
    ensure_linux_username(&args[7])
}

fn validate_groupadd(args: &[String]) -> Result<(), Problem> {
    if args.len() != 3 || args[0] != "-g" {
        return Err(rejected("groupadd 只允许：-g <gid> <name>"));
    }
    ensure_host_id_arg(&args[1])?;
    ensure_linux_username(&args[2])
}

fn validate_usermod(args: &[String]) -> Result<(), Problem> {
    match args {
        [flag, value, name] if flag == "-l" => {
            ensure_linux_username(value)?;
            ensure_linux_username(name)
        }
        [flag, value, name] if flag == "-u" || flag == "-g" => {
            ensure_host_id_arg(value)?;
            ensure_linux_username(name)
        }
        _ => Err(rejected("usermod 只允许 -l/-u/-g 的受控改名与 ID 调整")),
    }
}

fn validate_groupmod(args: &[String]) -> Result<(), Problem> {
    if args.len() != 3 {
        return Err(rejected(
            "groupmod 只允许 -n <new> <old> 或 -g <gid> <name>",
        ));
    }
    match args[0].as_str() {
        "-n" => {
            ensure_linux_username(&args[1])?;
            ensure_linux_username(&args[2])
        }
        "-g" => {
            ensure_host_id_arg(&args[1])?;
            ensure_linux_username(&args[2])
        }
        _ => Err(rejected("groupmod 只允许 -n 或 -g")),
    }
}

fn validate_userdel(args: &[String]) -> Result<(), Problem> {
    if args.len() != 1 {
        return Err(rejected("userdel 只接受一个用户名参数"));
    }
    ensure_linux_username(&args[0])
}

fn validate_groupdel(args: &[String]) -> Result<(), Problem> {
    if args.len() != 1 {
        return Err(rejected("groupdel 只接受一个组名参数"));
    }
    ensure_linux_username(&args[0])
}

fn validate_chpasswd(args: &[String]) -> Result<(), Problem> {
    if !args.is_empty() {
        return Err(rejected(
            "chpasswd 不接受任何参数，账号与密码通过 stdin 传入",
        ));
    }
    Ok(())
}

fn validate_mkfs_ext4(args: &[String]) -> Result<(), Problem> {
    let mut devices = 0usize;
    let mut index = 0usize;
    while index < args.len() {
        match args[index].as_str() {
            "-F" | "-q" => index += 1,
            "-L" => {
                let label = args
                    .get(index + 1)
                    .ok_or_else(|| rejected("mkfs.ext4 -L 缺少卷标"))?;
                ensure_plain_token(label)?;
                index += 2;
            }
            other => {
                ensure_device(other)?;
                devices += 1;
                index += 1;
            }
        }
    }
    if devices != 1 {
        return Err(rejected(format!(
            "mkfs.ext4 需要且仅需要 1 块设备，收到 {devices}"
        )));
    }
    Ok(())
}

fn validate_mkfs_btrfs(args: &[String]) -> Result<(), Problem> {
    const PROFILES: &[&str] = &["single", "raid0", "raid1", "raid1c3", "raid1c4", "raid10"];
    let mut devices = 0usize;
    let mut index = 0usize;
    while index < args.len() {
        match args[index].as_str() {
            "-f" => index += 1,
            "-L" => {
                let label = args
                    .get(index + 1)
                    .ok_or_else(|| rejected("mkfs.btrfs -L 缺少卷标"))?;
                ensure_plain_token(label)?;
                index += 2;
            }
            "-d" | "-m" => {
                let profile = args
                    .get(index + 1)
                    .ok_or_else(|| rejected("mkfs.btrfs 缺少 profile 取值"))?;
                if !PROFILES.contains(&profile.as_str()) {
                    return Err(rejected(format!("不支持的 Btrfs profile：{profile}")));
                }
                index += 2;
            }
            other => {
                ensure_device(other)?;
                devices += 1;
                index += 1;
            }
        }
    }
    if devices == 0 {
        return Err(rejected("mkfs.btrfs 至少需要 1 块设备"));
    }
    Ok(())
}

fn validate_mount(args: &[String]) -> Result<(), Problem> {
    let mut positionals: Vec<&str> = Vec::new();
    let mut index = 0usize;
    while index < args.len() {
        match args[index].as_str() {
            "-t" => {
                let fs = args
                    .get(index + 1)
                    .ok_or_else(|| rejected("mount -t 缺少文件系统"))?;
                if !matches!(fs.as_str(), "ext4" | "btrfs") {
                    return Err(rejected(format!("不允许挂载文件系统类型 {fs}")));
                }
                index += 2;
            }
            "-o" => {
                let options = args
                    .get(index + 1)
                    .ok_or_else(|| rejected("mount -o 缺少挂载选项"))?;
                ensure_plain_token(options)?;
                if !options.chars().all(|ch| {
                    ch.is_ascii_alphanumeric() || matches!(ch, ',' | '_' | '=' | '+' | '-')
                }) {
                    return Err(rejected(format!("挂载选项含非法字符：{options}")));
                }
                index += 2;
            }
            "-r" | "-w" => index += 1,
            other if is_flag(other) => {
                return Err(rejected(format!("mount 不允许的选项：{other}")));
            }
            other => {
                positionals.push(other);
                index += 1;
            }
        }
    }
    let [source, mount_point] = positionals.as_slice() else {
        return Err(rejected(format!(
            "mount 需要 1 个挂载源 + 1 个挂载点，收到 {} 个位置参数",
            positionals.len()
        )));
    };
    ensure_mount_source(source)?;
    ensure_mount_point(mount_point)
}

fn validate_umount(args: &[String]) -> Result<(), Problem> {
    let mut positionals: Vec<&str> = Vec::new();
    for arg in args {
        match arg.as_str() {
            "-l" | "-f" => {}
            other if is_flag(other) => {
                return Err(rejected(format!("umount 不允许的选项：{other}")));
            }
            other => positionals.push(other),
        }
    }
    let [mount_point] = positionals.as_slice() else {
        return Err(rejected("umount 需要 1 个挂载点"));
    };
    ensure_mount_point(mount_point)
}

fn validate_wipefs(args: &[String]) -> Result<(), Problem> {
    let mut devices = 0usize;
    for arg in args {
        match arg.as_str() {
            "-a" => {}
            other if is_flag(other) => {
                return Err(rejected(format!("wipefs 不允许的选项：{other}")));
            }
            other => {
                ensure_device(other)?;
                devices += 1;
            }
        }
    }
    if devices == 0 {
        return Err(rejected("wipefs 至少需要 1 块设备"));
    }
    Ok(())
}

fn validate_blkid(args: &[String]) -> Result<(), Problem> {
    const VALUES: &[&str] = &[
        "UUID", "TYPE", "LABEL", "PARTUUID", "udev", "value", "export", "device",
    ];
    let mut devices = 0usize;
    let mut index = 0usize;
    while index < args.len() {
        match args[index].as_str() {
            "-s" | "-o" | "-c" => {
                let value = args
                    .get(index + 1)
                    .ok_or_else(|| rejected("blkid 选项缺少取值"))?;
                if !VALUES.contains(&value.as_str()) {
                    return Err(rejected(format!("blkid 取值不在白名单：{value}")));
                }
                index += 2;
            }
            other if is_flag(other) => {
                return Err(rejected(format!("blkid 不允许的选项：{other}")));
            }
            other => {
                ensure_device(other)?;
                devices += 1;
                index += 1;
            }
        }
    }
    if devices != 1 {
        return Err(rejected("blkid 需要且仅需要 1 块设备"));
    }
    Ok(())
}

fn validate_findmnt(args: &[String]) -> Result<(), Problem> {
    let mut paths = 0usize;
    let mut index = 0usize;
    while index < args.len() {
        match args[index].as_str() {
            "--target" | "-T" | "--output" | "-o" => {
                let value = args
                    .get(index + 1)
                    .ok_or_else(|| rejected("findmnt 选项缺少取值"))?;
                ensure_plain_token(value)?;
                index += 2;
            }
            "--noheadings" | "-n" | "--json" => index += 1,
            other if is_flag(other) => {
                return Err(rejected(format!("findmnt 不允许的选项：{other}")));
            }
            other => {
                if !other.starts_with('/') {
                    // 这里的裸值只可能是 --output 的字段列表，已在上面的分支吃掉。
                    return Err(rejected(format!("findmnt 不需要位置参数：{other}")));
                }
                ensure_mount_point(other)?;
                paths += 1;
                index += 1;
            }
        }
    }
    if paths > 1 {
        return Err(rejected("findmnt 只接受 1 个路径"));
    }
    Ok(())
}

fn validate_smartctl(args: &[String]) -> Result<(), Problem> {
    let mut devices = 0usize;
    let mut index = 0usize;
    while index < args.len() {
        match args[index].as_str() {
            "-H" | "-A" | "-a" | "-j" | "-x" | "--json" => index += 1,
            "-n" => {
                let value = args
                    .get(index + 1)
                    .ok_or_else(|| rejected("smartctl -n 缺少取值"))?;
                if value != "standby" && value != "sleep" && value != "idle" {
                    return Err(rejected(format!("smartctl -n 取值不合法：{value}")));
                }
                index += 2;
            }
            other if is_flag(other) => {
                return Err(rejected(format!("smartctl 不允许的选项：{other}")));
            }
            other => {
                ensure_device(other)?;
                devices += 1;
                index += 1;
            }
        }
    }
    if devices != 1 {
        return Err(rejected("smartctl 需要且仅需要 1 块设备"));
    }
    Ok(())
}

fn validate_e2fsck(args: &[String]) -> Result<(), Problem> {
    let mut devices = 0usize;
    for arg in args {
        match arg.as_str() {
            "-f" | "-n" | "-p" | "-y" => {}
            other if is_flag(other) => {
                return Err(rejected(format!("e2fsck 不允许的选项：{other}")));
            }
            other => {
                ensure_device(other)?;
                devices += 1;
            }
        }
    }
    if devices != 1 {
        return Err(rejected("e2fsck 需要且仅需要 1 块设备"));
    }
    Ok(())
}

/// Btrfs：只放开 scrub 与 `filesystem usage/show`；`device add/remove` 属于后续高危操作。
fn validate_btrfs(args: &[String]) -> Result<(), Problem> {
    let Some(subcommand) = args.first() else {
        return Err(rejected("btrfs 缺少子命令"));
    };
    let mut index = 1usize;
    match subcommand.as_str() {
        "scrub" => {
            let action = args
                .get(index)
                .ok_or_else(|| rejected("btrfs scrub 缺少动作"))?;
            if !matches!(action.as_str(), "start" | "status" | "cancel") {
                return Err(rejected(format!("btrfs scrub 动作不允许：{action}")));
            }
            index += 1;
            let mut targets = 0usize;
            while index < args.len() {
                match args[index].as_str() {
                    "-B" | "-r" | "-f" => index += 1,
                    other if is_flag(other) => {
                        return Err(rejected(format!("btrfs scrub 不允许的选项：{other}")));
                    }
                    other => {
                        ensure_mount_point(other)?;
                        targets += 1;
                        index += 1;
                    }
                }
            }
            if targets != 1 {
                return Err(rejected("btrfs scrub 需要且仅需要 1 个挂载点"));
            }
            Ok(())
        }
        "device" => {
            let action = args
                .get(index)
                .ok_or_else(|| rejected("btrfs device 缺少动作"))?;
            if action != "add" {
                return Err(rejected(format!("btrfs device 动作不允许：{action}")));
            }
            index += 1;
            let device = args
                .get(index)
                .ok_or_else(|| rejected("btrfs device add 缺少设备"))?;
            ensure_device(device)?;
            let mount = args
                .get(index + 1)
                .ok_or_else(|| rejected("btrfs device add 缺少挂载点"))?;
            ensure_mount_point(mount)?;
            if args.len() != index + 2 {
                return Err(rejected("btrfs device add 参数过多"));
            }
            Ok(())
        }
        "filesystem" => {
            let action = args
                .get(index)
                .ok_or_else(|| rejected("btrfs filesystem 缺少动作"))?;
            if !matches!(action.as_str(), "usage" | "show" | "df") {
                return Err(rejected(format!("btrfs filesystem 动作不允许：{action}")));
            }
            index += 1;
            let mut targets = 0usize;
            while index < args.len() {
                match args[index].as_str() {
                    "-b" | "-h" | "--si" | "--raw" => index += 1,
                    other if is_flag(other) => {
                        return Err(rejected(format!("btrfs filesystem 不允许的选项：{other}")));
                    }
                    other => {
                        if other.starts_with("/dev/") {
                            ensure_device(other)?;
                        } else {
                            ensure_mount_point(other)?;
                        }
                        targets += 1;
                        index += 1;
                    }
                }
            }
            if targets > 1 {
                return Err(rejected("btrfs filesystem 只接受 1 个目标"));
            }
            Ok(())
        }
        other => Err(rejected(format!("btrfs 子命令不在白名单内：{other}"))),
    }
}

/// 一次命令执行的结果；`stdout` / `stderr` 已截断。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutput {
    pub exit_code: Option<i32>,
    pub success: bool,
    pub stdout: String,
    pub stderr: String,
    pub duration: Duration,
    pub timed_out: bool,
}

impl CommandOutput {
    /// 成功、无输出的默认结果（测试用）。
    #[must_use]
    pub fn success() -> Self {
        Self {
            exit_code: Some(0),
            success: true,
            stdout: String::new(),
            stderr: String::new(),
            duration: Duration::ZERO,
            timed_out: false,
        }
    }

    /// 成功并带 stdout（测试用）。
    #[must_use]
    pub fn with_stdout(stdout: impl Into<String>) -> Self {
        Self {
            stdout: stdout.into(),
            ..Self::success()
        }
    }

    /// 失败并带 stderr（测试用）。
    #[must_use]
    pub fn failure(exit_code: i32, stderr: impl Into<String>) -> Self {
        Self {
            exit_code: Some(exit_code),
            success: false,
            stdout: String::new(),
            stderr: stderr.into(),
            duration: Duration::ZERO,
            timed_out: false,
        }
    }

    /// 超时（测试用）。
    #[must_use]
    pub fn timed_out() -> Self {
        Self {
            exit_code: None,
            success: false,
            stdout: String::new(),
            stderr: "命令超时".to_owned(),
            duration: Duration::ZERO,
            timed_out: true,
        }
    }

    /// 一行摘要，用于审计。
    #[must_use]
    pub fn summary(&self) -> String {
        let mut text = String::new();
        if let Some(code) = self.exit_code {
            text.push_str(&format!("exit={code}"));
        } else if self.timed_out {
            text.push_str("timeout");
        } else {
            text.push_str("no-exit-code");
        }
        let detail = if self.stderr.trim().is_empty() {
            self.stdout.trim()
        } else {
            self.stderr.trim()
        };
        if !detail.is_empty() {
            text.push_str(": ");
            text.push_str(detail);
        }
        text
    }
}

/// 执行器返回的 future（避免引入 `async-trait` 依赖，同时保持 `dyn` 可用）。
pub type CommandFuture<'a> = Pin<Box<dyn Future<Output = CommandOutput> + Send + 'a>>;

/// 受控子进程上下文。
///
/// 绝大多数命令使用默认值（root/当前用户）；只有用户态 Podman 运行时命令会填写
/// `uid/gid/groups` 与用户级 `HOME/XDG_RUNTIME_DIR`，以目标 Linux 用户身份执行，
/// 避免以 root 运行容器或让容器继承 Core/nas 的权限。
#[derive(Debug, Clone, Default)]
pub struct CommandContext {
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    /// 追加到固定 `PATH`/`LC_ALL` 之后的受控环境变量。
    pub env: Vec<(String, String)>,
    pub cwd: Option<PathBuf>,
    /// 输出截断上限；`None` 使用普通 4 KiB。
    pub max_output: Option<usize>,
}

/// 命令执行器。实现必须**不经过 shell**。
pub trait CommandExecutor: std::fmt::Debug + Send + Sync {
    /// 执行一条已构造好的命令；超时后必须终止子进程。
    fn run<'a>(&'a self, spec: &'a CommandSpec, timeout: Duration) -> CommandFuture<'a>;

    /// 执行命令并把 `stdin` 写入子进程标准输入（只给 `smbpasswd -s` 这类需要密文的命令）。
    ///
    /// 默认实现忽略 stdin 并退回 `run`，测试执行器因此无需关心密文。
    fn run_with_stdin<'a>(
        &'a self,
        spec: &'a CommandSpec,
        _stdin: &'a [u8],
        timeout: Duration,
    ) -> CommandFuture<'a> {
        self.run(spec, timeout)
    }

    /// 执行只读探针并保留更大的完整输出（`podman ps` 的容器 JSON 列表）。
    ///
    /// 默认退回 `run`；真实执行器最多保留 [`MAX_STREAM_OUTPUT_BYTES`]。
    fn run_large<'a>(&'a self, spec: &'a CommandSpec, timeout: Duration) -> CommandFuture<'a> {
        self.run(spec, timeout)
    }

    /// 以受控上下文执行（用户态 Podman 运行命令必须走此入口）。
    ///
    /// 默认实现退回 `run`（测试记录器无需真的切换用户）；真实执行器会设置
    /// uid/gid/附加组、环境与工作目录。
    fn run_context<'a>(
        &'a self,
        spec: &'a CommandSpec,
        _context: &'a CommandContext,
        timeout: Duration,
    ) -> CommandFuture<'a> {
        self.run(spec, timeout)
    }
}

/// 生产执行器：`tokio::process::Command`，清空环境变量并固定 `PATH`。
#[derive(Debug, Clone, Default)]
pub struct RealExecutor;

impl RealExecutor {
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

impl CommandExecutor for RealExecutor {
    fn run<'a>(&'a self, spec: &'a CommandSpec, timeout: Duration) -> CommandFuture<'a> {
        run_real(spec, timeout, MAX_OUTPUT_BYTES)
    }

    fn run_large<'a>(&'a self, spec: &'a CommandSpec, timeout: Duration) -> CommandFuture<'a> {
        run_real(spec, timeout, MAX_STREAM_OUTPUT_BYTES)
    }

    fn run_with_stdin<'a>(
        &'a self,
        spec: &'a CommandSpec,
        stdin: &'a [u8],
        timeout: Duration,
    ) -> CommandFuture<'a> {
        run_with_stdin_inner(spec, stdin, timeout)
    }

    fn run_context<'a>(
        &'a self,
        spec: &'a CommandSpec,
        context: &'a CommandContext,
        timeout: Duration,
    ) -> CommandFuture<'a> {
        run_real_context(spec, context, timeout)
    }
}

fn run_real<'a>(spec: &'a CommandSpec, timeout: Duration, limit: usize) -> CommandFuture<'a> {
    let spec = spec.clone();
    let context = CommandContext {
        max_output: Some(limit),
        ..CommandContext::default()
    };
    Box::pin(run_real_inner(spec, context, timeout))
}

fn run_real_context<'a>(
    spec: &'a CommandSpec,
    context: &'a CommandContext,
    timeout: Duration,
) -> CommandFuture<'a> {
    let spec = spec.clone();
    let context = context.clone();
    Box::pin(run_real_inner(spec, context, timeout))
}

async fn run_real_inner(
    spec: CommandSpec,
    context: CommandContext,
    timeout: Duration,
) -> CommandOutput {
    let limit = context.max_output.unwrap_or(MAX_OUTPUT_BYTES);
    if let Err(problem) = validate_command(&spec) {
        return CommandOutput {
            exit_code: None,
            success: false,
            stdout: String::new(),
            stderr: problem.to_string(),
            duration: Duration::ZERO,
            timed_out: false,
        };
    }
    let started = Instant::now();
    if spec.program == "ovonas-zerofill" {
        let device = spec.args.first().cloned().unwrap_or_default();
        return match tokio::time::timeout(timeout, zero_block_device(&device)).await {
            Ok(Ok(bytes)) => CommandOutput {
                exit_code: Some(0),
                success: true,
                stdout: format!("zeroed {bytes} bytes"),
                stderr: String::new(),
                duration: started.elapsed(),
                timed_out: false,
            },
            Ok(Err(error)) => CommandOutput {
                exit_code: Some(1),
                success: false,
                stdout: String::new(),
                stderr: format!("块设备写零失败：{error}"),
                duration: started.elapsed(),
                timed_out: false,
            },
            Err(_) => CommandOutput {
                exit_code: None,
                success: false,
                stdout: String::new(),
                stderr: format!("块设备写零超时（{} 秒）", timeout.as_secs()),
                duration: started.elapsed(),
                timed_out: true,
            },
        };
    }
    // 切换目标用户使用固定路径的 `setpriv --init-groups`，不依赖 std 里
    // 尚未稳定的 `CommandExt::groups`，也不需要 unsafe pre_exec。
    let mut command = if let (Some(uid), Some(gid)) = (context.uid, context.gid) {
        #[cfg(unix)]
        {
            if nix::unistd::geteuid().is_root() {
                let setpriv = if std::path::Path::new("/usr/bin/setpriv").exists() {
                    "/usr/bin/setpriv"
                } else {
                    "/bin/setpriv"
                };
                let mut wrapped = tokio::process::Command::new(setpriv);
                wrapped
                    .args([
                        "--reuid".to_owned(),
                        uid.to_string(),
                        "--regid".to_owned(),
                        gid.to_string(),
                        "--init-groups".to_owned(),
                        "--".to_owned(),
                        spec.program.clone(),
                    ])
                    .args(&spec.args);
                wrapped
            } else if uid == nix::unistd::geteuid().as_raw()
                && gid == nix::unistd::getegid().as_raw()
            {
                let mut direct = tokio::process::Command::new(&spec.program);
                direct.args(&spec.args);
                direct
            } else {
                return CommandOutput {
                    exit_code: None,
                    success: false,
                    stdout: String::new(),
                    stderr: "Helper 未以 root 运行，无法切换到目标用户".to_owned(),
                    duration: started.elapsed(),
                    timed_out: false,
                };
            }
        }
        #[cfg(not(unix))]
        {
            let _ = (uid, gid);
            unreachable!()
        }
    } else {
        let mut direct = tokio::process::Command::new(&spec.program);
        direct.args(&spec.args);
        direct
    };
    command
        .env_clear()
        // 固定 PATH：避免调用方环境把攻击者目录排在系统目录之前。
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    for (key, value) in &context.env {
        command.env(key, value);
    }
    if let Some(cwd) = &context.cwd {
        command.current_dir(cwd);
    }

    match tokio::time::timeout(timeout, command.output()).await {
        Ok(Ok(output)) => CommandOutput {
            exit_code: output.status.code(),
            success: output.status.success(),
            stdout: truncate_output_limit(&output.stdout, limit),
            stderr: truncate_output_limit(&output.stderr, limit),
            duration: started.elapsed(),
            timed_out: false,
        },
        Ok(Err(error)) => CommandOutput {
            exit_code: None,
            success: false,
            stdout: String::new(),
            stderr: format!("无法执行 {}：{error}", spec.program),
            duration: started.elapsed(),
            timed_out: false,
        },
        Err(_) => CommandOutput {
            // `command.output()` 的 future 被丢弃，`kill_on_drop` 终止子进程。
            exit_code: None,
            success: false,
            stdout: String::new(),
            stderr: format!("命令超时（{} 秒）", timeout.as_secs()),
            duration: started.elapsed(),
            timed_out: true,
        },
    }
}

fn run_with_stdin_inner<'a>(
    spec: &'a CommandSpec,
    stdin: &'a [u8],
    timeout: Duration,
) -> CommandFuture<'a> {
    let spec = spec.clone();
    let stdin = zeroize::Zeroizing::new(stdin.to_vec());
    Box::pin(async move {
        if let Err(problem) = validate_command(&spec) {
            return CommandOutput {
                exit_code: None,
                success: false,
                stdout: String::new(),
                stderr: problem.to_string(),
                duration: Duration::ZERO,
                timed_out: false,
            };
        }
        let started = Instant::now();
        let mut command = tokio::process::Command::new(&spec.program);
        command
            .args(&spec.args)
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .env("LC_ALL", "C")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true);
        let mut child = match command.spawn() {
            Ok(child) => child,
            Err(error) => {
                return CommandOutput {
                    exit_code: None,
                    success: false,
                    stdout: String::new(),
                    stderr: format!("无法执行 {}：{error}", spec.program),
                    duration: started.elapsed(),
                    timed_out: false,
                };
            }
        };
        if let Some(mut pipe) = child.stdin.take() {
            use tokio::io::AsyncWriteExt as _;
            let _ = pipe.write_all(&stdin).await;
            let _ = pipe.shutdown().await;
        }
        match tokio::time::timeout(timeout, child.wait_with_output()).await {
            Ok(Ok(output)) => CommandOutput {
                exit_code: output.status.code(),
                success: output.status.success(),
                stdout: truncate_output(&output.stdout),
                stderr: truncate_output(&output.stderr),
                duration: started.elapsed(),
                timed_out: false,
            },
            Ok(Err(error)) => CommandOutput {
                exit_code: None,
                success: false,
                stdout: String::new(),
                stderr: format!("等待 {} 失败：{error}", spec.program),
                duration: started.elapsed(),
                timed_out: false,
            },
            Err(_) => CommandOutput {
                exit_code: None,
                success: false,
                stdout: String::new(),
                stderr: format!("命令超时（{} 秒）", timeout.as_secs()),
                duration: started.elapsed(),
                timed_out: true,
            },
        }
    })
}

/// 直接向块设备写零；路径必须解析为 `/dev/` 下的块设备。
async fn zero_block_device(stable_path: &str) -> std::io::Result<u64> {
    use std::io::{Seek, SeekFrom};
    use std::os::unix::fs::FileTypeExt as _;

    let resolved = tokio::fs::canonicalize(stable_path).await?;
    if !resolved.starts_with("/dev/") {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "设备路径不在 /dev 下",
        ));
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags(0o400000); // O_NOFOLLOW（已 canonicalize）
    }
    let mut file = options.open(&resolved)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_block_device() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "目标不是块设备",
        ));
    }
    let size =
        nix::unistd::lseek(&file, 0, nix::unistd::Whence::SeekEnd).map_err(std::io::Error::from)?;
    if size <= 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "无法确定块设备大小",
        ));
    }
    file.seek(SeekFrom::Start(0))?;
    let mut file = tokio::fs::File::from_std(file);
    let zeros = vec![0u8; 1024 * 1024];
    let mut remaining = size as u64;
    loop {
        let len = remaining.min(zeros.len() as u64) as usize;
        tokio::io::AsyncWriteExt::write_all(&mut file, &zeros[..len]).await?;
        remaining -= len as u64;
        if remaining == 0 {
            break;
        }
    }
    file.sync_all().await?;
    Ok(size as u64)
}

/// 截断输出：保留尾部（通常包含真正的错误原因），并按字符边界切分。
fn truncate_output(bytes: &[u8]) -> String {
    truncate_output_limit(bytes, MAX_OUTPUT_BYTES)
}

fn truncate_output_limit(bytes: &[u8], limit: usize) -> String {
    let text = String::from_utf8_lossy(bytes);
    if text.len() <= limit {
        return text.trim_end().to_owned();
    }
    let mut start = text.len() - limit;
    while start < text.len() && !text.is_char_boundary(start) {
        start += 1;
    }
    format!("…{}", text[start..].trim_end())
}

/// 一条被记录下来的调用。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedCall {
    pub spec: CommandSpec,
    pub timeout: Duration,
}

/// 测试执行器：记录调用并返回预设输出，**不执行任何进程**。
///
/// 预设输出按调用顺序消费；用完后统一返回成功（空输出），因此
/// "计划里有几步就配几条"是可选的最小心智负担。
#[derive(Debug, Default)]
pub struct RecordingExecutor {
    calls: Mutex<Vec<RecordedCall>>,
    outputs: Mutex<VecDeque<CommandOutput>>,
}

impl RecordingExecutor {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 按顺序预设输出。
    #[must_use]
    pub fn with_outputs(outputs: impl IntoIterator<Item = CommandOutput>) -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
            outputs: Mutex::new(outputs.into_iter().collect()),
        }
    }

    /// 已记录的调用（按执行顺序）。
    #[must_use]
    pub fn calls(&self) -> Vec<RecordedCall> {
        self.calls
            .lock()
            .map(|calls| calls.clone())
            .unwrap_or_default()
    }

    /// 调用次数。
    #[must_use]
    pub fn call_count(&self) -> usize {
        self.calls.lock().map(|calls| calls.len()).unwrap_or(0)
    }

    /// 最后一次调用的命令行（`program args...`），用于断言白名单没有被绕过。
    #[must_use]
    pub fn last_command(&self) -> Option<String> {
        let calls = self.calls();
        calls.last().map(|call| call.spec.to_display())
    }
}

impl CommandExecutor for RecordingExecutor {
    fn run<'a>(&'a self, spec: &'a CommandSpec, timeout: Duration) -> CommandFuture<'a> {
        let spec = spec.clone();
        Box::pin(async move {
            if let Ok(mut calls) = self.calls.lock() {
                calls.push(RecordedCall {
                    spec: spec.clone(),
                    timeout,
                });
            }
            let next = self
                .outputs
                .lock()
                .ok()
                .and_then(|mut outputs| outputs.pop_front());
            next.unwrap_or_else(CommandOutput::success)
        })
    }
}

fn ensure_no_control(value: &str, max_len: usize, label: &str) -> Result<(), Problem> {
    if value.is_empty() || value.len() > max_len {
        return Err(rejected(format!("{label} 长度不合法（1..={max_len}）")));
    }
    if value.chars().any(|ch| ch.is_control() || ch == '\0') {
        return Err(rejected(format!("{label} 包含控制字符")));
    }
    Ok(())
}

pub(crate) fn validate_container_name(name: &str) -> Result<(), Problem> {
    ensure_no_control(name, 64, "容器名")?;
    let mut chars = name.chars();
    let first_ok = chars.next().is_some_and(|ch| ch.is_ascii_alphanumeric());
    let rest_ok = chars.all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '.' | '-'));
    if !first_ok || !rest_ok {
        return Err(rejected("容器名只能包含字母数字与 _ . -，且不能以符号开头"));
    }
    Ok(())
}

pub(crate) fn validate_image_ref(image: &str) -> Result<(), Problem> {
    ensure_no_control(image, 255, "镜像引用")?;
    if image.starts_with('-')
        || !image
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-' | '/' | ':' | '@'))
    {
        return Err(rejected(
            "镜像引用只能包含字母数字与 . _ - / : @，且不能以 - 开头",
        ));
    }
    if image.contains("..") {
        return Err(rejected("镜像引用不允许包含 .."));
    }
    Ok(())
}

pub(crate) fn validate_project_name(name: &str) -> Result<(), Problem> {
    ensure_no_control(name, 32, "项目名")?;
    let mut chars = name.chars();
    let first_ok = chars
        .next()
        .is_some_and(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit());
    let rest_ok =
        chars.all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || matches!(ch, '_' | '-'));
    if !first_ok || !rest_ok {
        return Err(rejected(
            "项目名只允许小写字母/数字开头，及小写字母、数字、_、-",
        ));
    }
    Ok(())
}

pub(crate) fn validate_network_name(name: &str) -> Result<(), Problem> {
    validate_container_name(name)
        .map_err(|_| rejected("网络名只允许字母数字与 _ . -，且不能以符号开头"))
}

pub(crate) fn validate_port_spec(spec: &str) -> Result<(), Problem> {
    ensure_no_control(spec, 64, "端口映射")?;
    let (mapping, proto) = match spec.split_once('/') {
        Some((mapping, proto)) => (mapping, proto),
        None => (spec, "tcp"),
    };
    if !matches!(proto, "tcp" | "udp") {
        return Err(rejected("端口协议只允许 tcp/udp"));
    }
    let Some((host, container)) = mapping.split_once(':') else {
        return Err(rejected("端口映射必须为 宿主端口:容器端口[/tcp|udp]"));
    };
    let host: u16 = host.parse().map_err(|_| rejected("宿主端口必须是数字"))?;
    let container: u16 = container
        .parse()
        .map_err(|_| rejected("容器端口必须是数字"))?;
    if host < 1024 || container == 0 {
        return Err(rejected(
            "用户态 Podman 的宿主端口必须在 1024..=65535，容器端口 1..=65535",
        ));
    }
    Ok(())
}

pub(crate) fn validate_env_spec(spec: &str) -> Result<(), Problem> {
    ensure_no_control(spec, 1024, "环境变量")?;
    let Some((key, value)) = spec.split_once('=') else {
        return Err(rejected("环境变量必须为 KEY=VALUE"));
    };
    let mut chars = key.chars();
    let first_ok = chars
        .next()
        .is_some_and(|ch| ch.is_ascii_alphabetic() || ch == '_');
    let rest_ok = chars.all(|ch| ch.is_ascii_alphanumeric() || ch == '_');
    if !first_ok || !rest_ok {
        return Err(rejected(format!("环境变量名不合法：{key}")));
    }
    if value.len() > 900 || value.chars().any(|ch| ch.is_control()) {
        return Err(rejected(format!("环境变量值过长或含控制字符：{key}")));
    }
    Ok(())
}

fn forbidden_mount_source(source: &str) -> bool {
    let lower = source.to_ascii_lowercase();
    if lower.contains("docker.sock") || lower.contains("podman.sock") {
        return true;
    }
    let path = source
        .split('/')
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>();
    let blocked = [
        "etc", "proc", "sys", "dev", "run", "boot", "root", "usr", "bin", "sbin", "lib", "lib64",
        "var",
    ];
    let Some(first) = path.first() else {
        return source == "/";
    };
    if *first == "var" {
        // /var/lib/ovonas* 与 /var/log/ovonas 属于控制面，禁止挂进容器
        return path.len() >= 2 && (path[1] == "lib" || path[1] == "log" || path[1] == "run");
    }
    blocked.contains(first)
}

pub(crate) fn validate_volume_spec(spec: &str) -> Result<(), Problem> {
    ensure_no_control(spec, 512, "挂载参数")?;
    if spec.contains("..") {
        return Err(rejected("挂载路径不允许包含 .."));
    }
    let parts: Vec<&str> = spec.split(':').collect();
    let (source, dest) = match parts.as_slice() {
        [source, dest] => (*source, *dest),
        [source, dest, mode] if matches!(*mode, "ro" | "rw") => (*source, *dest),
        _ => return Err(rejected("卷挂载必须为 源:目标[:ro|rw]")),
    };
    if source.is_empty() || !dest.starts_with('/') || dest == "/" {
        return Err(rejected("卷源不能为空，容器目标必须是绝对路径且不能为 /"));
    }
    if source.starts_with('/') {
        if forbidden_mount_source(source) {
            return Err(rejected("禁止挂载宿主机系统/控制面路径或运行时 socket"));
        }
    } else {
        validate_container_name(source).map_err(|_| rejected("命名卷名称不合法"))?;
    }
    Ok(())
}

pub(crate) fn validate_restart_policy(policy: &str) -> Result<(), Problem> {
    if matches!(policy, "no" | "on-failure" | "always" | "unless-stopped") {
        Ok(())
    } else {
        Err(rejected(
            "重启策略只允许 no/on-failure/always/unless-stopped",
        ))
    }
}

pub(crate) fn validate_command_arg(arg: &str) -> Result<(), Problem> {
    ensure_no_control(arg, 512, "容器命令参数")
}

fn validate_container_id_arg(arg: &str) -> Result<(), Problem> {
    if !ovonas_common::rpc::is_valid_container_id(arg) {
        return Err(rejected("容器 ID 必须是 64 位小写十六进制"));
    }
    Ok(())
}

fn validate_podman(args: &[String]) -> Result<(), Problem> {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let allowed: &[&[&str]] = &[
        &["version", "--format", "{{.Client.Version}}"],
        &["info", "--format", "{{.Host.Security.Rootless}}"],
        &["ps", "-a", "--format", "json"],
        &["images", "--format", "json"],
        &["stats", "--no-stream", "--format", "json"],
        &["network", "ls", "--format", "json"],
        &["stop", "--all", "--time", "2"],
    ];
    if allowed.iter().any(|candidate| args == *candidate) {
        return Ok(());
    }
    if let ["pull", image] = args.as_slice() {
        return validate_image_ref(image);
    }
    if let ["network", "create", name] | ["network", "rm", name] = args.as_slice() {
        return validate_network_name(name);
    }
    let container_id = match args.as_slice() {
        ["start", id] | ["rm", id] | ["rm", "--force", id] | ["rmi", id] => *id,
        ["stop", "--time", "10", id] | ["restart", "--time", "10", id] => *id,
        ["logs", "--tail", "200", id] => *id,
        ["run", rest @ ..] => return validate_podman_run(rest),
        _ => {
            return Err(rejected(
                "podman 只允许固定模板或受控 run/pull/network 模板",
            ));
        }
    };
    validate_container_id_arg(container_id)
}

fn next_run_arg<'a>(tail: &'a [&'a str], label: &str) -> Result<(&'a str, &'a [&'a str]), Problem> {
    tail.split_first()
        .map(|(value, rest)| (*value, rest))
        .ok_or_else(|| rejected(format!("{label} 缺少参数")))
}

fn validate_podman_run(rest: &[&str]) -> Result<(), Problem> {
    let Some((first, mut tokens)) = rest.split_first() else {
        return Err(rejected("podman run 缺少 -d"));
    };
    if *first != "-d" {
        return Err(rejected("podman run 必须使用固定 -d 模式"));
    }
    while let Some((flag, tail)) = tokens.split_first() {
        match *flag {
            "--name" => {
                let (value, tail) = next_run_arg(tail, "--name")?;
                validate_container_name(value)?;
                tokens = tail;
            }
            "--label" => {
                let (value, tail) = next_run_arg(tail, "--label")?;
                if !matches!(value, "ovonas.managed=true" | "ovonas.autostart=true") {
                    return Err(rejected("podman run 只允许 ovoNAS 固定标签"));
                }
                tokens = tail;
            }
            "--restart" => {
                let (value, tail) = next_run_arg(tail, "--restart")?;
                validate_restart_policy(value)?;
                tokens = tail;
            }
            "-p" => {
                let (value, tail) = next_run_arg(tail, "-p")?;
                validate_port_spec(value)?;
                tokens = tail;
            }
            "-e" => {
                let (value, tail) = next_run_arg(tail, "-e")?;
                validate_env_spec(value)?;
                tokens = tail;
            }
            "-v" => {
                let (value, tail) = next_run_arg(tail, "-v")?;
                validate_volume_spec(value)?;
                tokens = tail;
            }
            value if value.starts_with('-') => {
                return Err(rejected(format!("podman run 不允许的参数：{value}")));
            }
            image => {
                validate_image_ref(image)?;
                if tail.len() > 64 {
                    return Err(rejected("容器命令参数过多"));
                }
                for arg in tail {
                    validate_command_arg(arg)?;
                }
                return Ok(());
            }
        }
    }
    Err(rejected("podman run 缺少镜像引用"))
}

fn validate_cp(args: &[String]) -> Result<(), Problem> {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    if let ["-a", "--", source, destination] = args.as_slice() {
        for path in [source, destination] {
            if path.is_empty()
                || path.len() > 4096
                || !path.starts_with('/')
                || path.contains("..")
                || path
                    .chars()
                    .any(|ch| ch.is_control() || ch.is_whitespace() || ch == '\0')
            {
                return Err(rejected(
                    "cp 只允许 `cp -a -- <绝对源路径> <绝对目标路径>`（不含 .. 或空白）",
                ));
            }
            for prefix in [
                "/proc", "/sys", "/dev", "/boot", "/etc", "/usr", "/bin", "/sbin", "/lib",
                "/lib64", "/run", "/root",
            ] {
                if *path == prefix || path.starts_with(&format!("{prefix}/")) {
                    return Err(rejected(format!(
                        "cp 路径不得落在系统位置 {prefix}：{path}"
                    )));
                }
            }
        }
        return Ok(());
    }
    Err(rejected("cp 只允许固定模板 `cp -a -- <源目录> <目标目录>`"))
}
fn validate_podman_compose(args: &[String]) -> Result<(), Problem> {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    if args == ["--version"] {
        return Ok(());
    }
    let allowed: &[&[&str]] = &[
        &["up", "-d"],
        &["start"],
        &["stop"],
        &["restart"],
        &["down"],
    ];
    match args.as_slice() {
        ["-p", project, "-f", "compose.yaml", tail @ ..] => {
            validate_project_name(project)?;
            if allowed.contains(&tail) {
                Ok(())
            } else {
                Err(rejected(
                    "podman-compose 只允许受控项目动作 up -d/start/stop/restart/down",
                ))
            }
        }
        _ => Err(rejected(
            "podman-compose 只允许 --version 或 `-p <项目> -f compose.yaml <动作>` 模板",
        )),
    }
}

fn validate_sfdisk(spec: &CommandSpec) -> Result<(), Problem> {
    let args: Vec<&str> = spec.args.iter().map(String::as_str).collect();
    if args.len() != 5
        || args[0] != "--wipe"
        || args[1] != "always"
        || args[2] != "--wipe-partitions"
        || args[3] != "always"
    {
        return Err(rejected(
            "sfdisk 只允许 `--wipe always --wipe-partitions always <稳定设备>`",
        ));
    }
    ensure_device(args[4])?;
    if spec.stdin.as_deref() != Some("label: gpt\n, , L\n") {
        return Err(rejected("sfdisk 只允许创建 GPT 单数据分区脚本"));
    }
    Ok(())
}

fn validate_zerofill(args: &[String]) -> Result<(), Problem> {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    if args.len() != 1 {
        return Err(rejected("ovonas-zerofill 只接受一个稳定设备路径"));
    }
    ensure_device(args[0])?;
    Ok(())
}

fn validate_smbpasswd(args: &[String]) -> Result<(), Problem> {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    if args.len() != 3 || args[0] != "-a" || args[1] != "-s" {
        return Err(rejected(
            "smbpasswd 只允许 `smbpasswd -a -s <host_user>`（密码经 stdin 传入）",
        ));
    }
    let user = args[2];
    if user.is_empty()
        || user.len() > 64
        || user == "root"
        || !user
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.'))
    {
        return Err(rejected("smbpasswd 用户名不合法"));
    }
    Ok(())
}

fn validate_exportfs(args: &[String]) -> Result<(), Problem> {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    if args != ["-ra"] && args != ["-r"] {
        return Err(rejected("exportfs 只允许 `exportfs -ra` 或 `exportfs -r`"));
    }
    Ok(())
}

fn validate_smbcontrol(args: &[String]) -> Result<(), Problem> {
    const ALLOWED: &[&str] = &["reload-config"];
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    if args.len() != 2 || !matches!(args[0], "smbd" | "all") || !ALLOWED.contains(&args[1]) {
        return Err(rejected(
            "smbcontrol 只允许 `smbcontrol smbd reload-config` 或 `smbcontrol all reload-config`",
        ));
    }
    Ok(())
}

fn validate_networkctl(args: &[String]) -> Result<(), Problem> {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        ["reload"] => Ok(()),
        ["reconfigure", iface] => validate_interface_name(iface),
        _ => Err(rejected(
            "networkctl 只允许 `reload` 或 `reconfigure <接口名>`",
        )),
    }
}

fn validate_resolvectl(args: &[String]) -> Result<(), Problem> {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    if args == ["flush-caches"] {
        Ok(())
    } else {
        Err(rejected("resolvectl 只允许 `flush-caches`"))
    }
}

fn validate_systemctl(args: &[String]) -> Result<(), Problem> {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    if args == ["restart", "systemd-resolved.service"] {
        Ok(())
    } else {
        Err(rejected(
            "systemctl 只允许 `restart systemd-resolved.service`",
        ))
    }
}

fn validate_sysctl(args: &[String]) -> Result<(), Problem> {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    if args == ["-p", "/etc/sysctl.d/90-ovonas-network-performance.conf"] {
        Ok(())
    } else {
        Err(rejected(
            "sysctl 只允许 `-p /etc/sysctl.d/90-ovonas-network-performance.conf`",
        ))
    }
}

fn validate_interface_name(name: &str) -> Result<(), Problem> {
    ensure_no_control(name, 15, "网络接口名")?;
    if name == "."
        || name == ".."
        || name.contains('/')
        || !name
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-'))
    {
        return Err(rejected(format!("网络接口名不合法：{name}")));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(program: &str, args: &[&str]) -> CommandSpec {
        CommandSpec::new(program).args(args.iter().copied())
    }

    #[test]
    fn allowed_programs_are_exactly_the_documented_whitelist() {
        // 白名单必须与文档一致；新增程序需要同时改 ADR / 审计说明。
        assert_eq!(ALLOWED_PROGRAMS.len(), 29);
        for program in ["sh", "bash", "dd", "blkdiscard", "sgdisk", "parted"] {
            assert!(
                !ALLOWED_PROGRAMS.contains(&program),
                "{program} 不得出现在白名单"
            );
        }
    }

    #[test]
    fn linux_user_commands_use_strict_templates() {
        let ok: Vec<Vec<String>> = vec![
            [
                "-M",
                "-s",
                "/usr/sbin/nologin",
                "-u",
                "10100",
                "-g",
                "10100",
                "alice",
            ]
            .into_iter()
            .map(str::to_owned)
            .collect(),
            ["-g", "10100", "alice"]
                .into_iter()
                .map(str::to_owned)
                .collect(),
            ["-l", "alice2", "alice"]
                .into_iter()
                .map(str::to_owned)
                .collect(),
            ["-n", "alice2", "alice"]
                .into_iter()
                .map(str::to_owned)
                .collect(),
            ["alice2"].into_iter().map(str::to_owned).collect(),
        ];
        for args in ok {
            let program = if args[0] == "-M" {
                "useradd"
            } else if args[0] == "-n" {
                "groupmod"
            } else if args[0] == "-l" {
                "usermod"
            } else if args[0] == "-g" {
                "groupadd"
            } else {
                "userdel"
            };
            assert!(
                validate_command(&CommandSpec::new(program).args(args)).is_ok(),
                "{program} 合法模板应通过"
            );
        }
        for spec in [
            CommandSpec::new("useradd").args(["-u", "0", "root2"]),
            CommandSpec::new("useradd").args([
                "-M",
                "-s",
                "/bin/bash",
                "-u",
                "10100",
                "-g",
                "10100",
                "alice",
            ]),
            CommandSpec::new("usermod").args(["-s", "/bin/sh", "alice"]),
            CommandSpec::new("userdel").args(["-r", "alice"]),
            CommandSpec::new("groupdel").args(["bad name"]),
        ] {
            assert!(validate_command(&spec).is_err(), "{spec:?} 必须被拒绝");
        }
    }

    #[test]
    fn chpasswd_only_accepts_empty_arguments() {
        assert!(validate_chpasswd(&[]).is_ok());
        assert!(validate_chpasswd(&["-e".into()]).is_err());
        assert!(validate_chpasswd(&["root:toor".into()]).is_err());
    }

    #[test]
    fn podman_only_allows_fixed_rootless_templates() {
        let id = "a".repeat(64);
        for args in [
            vec!["version", "--format", "{{.Client.Version}}"],
            vec!["info", "--format", "{{.Host.Security.Rootless}}"],
            vec!["ps", "-a", "--format", "json"],
            vec!["images", "--format", "json"],
            vec!["start", id.as_str()],
            vec!["stop", "--time", "10", id.as_str()],
            vec!["restart", "--time", "10", id.as_str()],
            vec!["rm", id.as_str()],
            vec!["rm", "--force", id.as_str()],
            vec!["rmi", id.as_str()],
            vec!["logs", "--tail", "200", id.as_str()],
        ] {
            let owned: Vec<String> = args.iter().map(|value| (*value).to_owned()).collect();
            assert!(validate_podman(&owned).is_ok(), "{args:?} 应通过");
        }
        for args in [
            vec!["exec", id.as_str()],
            vec!["run", "-d", "--privileged", "alpine"],
            vec!["start", "short-id"],
            vec!["start", "../evil"],
            vec!["rm", "-f", id.as_str()],
            vec!["system", "prune"],
        ] {
            let owned: Vec<String> = args.iter().map(|value| (*value).to_owned()).collect();
            assert!(validate_podman(&owned).is_err(), "{args:?} 必须被拒绝");
        }
        assert!(validate_podman_compose(&["--version".into()]).is_ok());
        assert!(
            validate_podman_compose(&[
                "-p".into(),
                "demo".into(),
                "-f".into(),
                "compose.yaml".into(),
                "up".into(),
                "-d".into()
            ])
            .is_ok()
        );
        assert!(validate_podman_compose(&["up".into(), "-d".into()]).is_err());
        let run_ok: Vec<String> = [
            "run",
            "-d",
            "--name",
            "demo",
            "--label",
            "ovonas.managed=true",
            "--label",
            "ovonas.autostart=true",
            "--restart",
            "always",
            "-p",
            "8080:80/tcp",
            "-e",
            "A=B",
            "-v",
            "data:/data:ro",
            "nginx:latest",
            "/bin/sh",
            "-c",
            "echo hi",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        assert!(
            validate_podman(&run_ok).is_ok(),
            "{:?}",
            validate_podman(&run_ok)
        );
        for bad in [
            vec!["run", "-d", "--name", "demo", "--privileged", "alpine"],
            vec!["run", "-d", "-p", "80:80", "alpine"],
            vec!["run", "-d", "-v", "/etc:/host", "alpine"],
            vec!["run", "-d", "-v", "/var/lib/ovonas:/x", "alpine"],
            vec!["pull", "-f"],
        ] {
            let owned: Vec<String> = bad.iter().map(|v| (*v).to_owned()).collect();
            assert!(validate_podman(&owned).is_err(), "{bad:?} 必须被拒绝");
        }
    }

    #[test]
    fn smbcontrol_only_allows_reload() {
        assert!(validate_smbcontrol(&["smbd".into(), "reload-config".into()]).is_ok());
        assert!(validate_smbcontrol(&["all".into(), "reload-config".into()]).is_ok());
        assert!(validate_smbcontrol(&["smbd".into(), "shutdown".into()]).is_err());
        assert!(validate_smbcontrol(&["smbd".into()]).is_err());
    }

    #[test]
    fn accepts_commands_generated_by_storage_crate() {
        let cases = [
            "mkfs.ext4 -F -q -L data /dev/disk/by-id/ata-a",
            "mkfs.ext4 -F -q /dev/disk/by-id/ata-a",
            "mkfs.btrfs -f -d raid1 -m raid1 /dev/disk/by-id/ata-a /dev/disk/by-id/ata-b",
            "mount -t btrfs -o noatime /dev/disk/by-id/ata-a /mnt/media",
            "mount -t ext4 -o noatime UUID=11111111-2222-3333-4444-555555555555 /mnt/old",
            "umount /mnt/media",
            "wipefs -a /dev/disk/by-id/ata-a",
            "blkid -o udev /dev/disk/by-id/ata-a",
            "blkid -s UUID -o value /dev/disk/by-id/ata-a",
            "findmnt --target /mnt/media --output SOURCE,TARGET,FSTYPE,OPTIONS --noheadings",
            "smartctl -H -A -j /dev/disk/by-id/ata-a",
            "e2fsck -f -n /dev/disk/by-id/ata-a",
            "btrfs scrub start -B /mnt/media",
            "btrfs filesystem usage -b /mnt/media",
            "btrfs device add /dev/disk/by-id/ata-b /mnt/media",
        ];
        for line in cases {
            let mut parts = line.split(' ');
            let program = parts.next().expect("program");
            let args: Vec<&str> = parts.collect();
            validate_command(&spec(program, &args))
                .unwrap_or_else(|problem| panic!("{line} 应被接受：{problem}"));
        }
    }

    #[test]
    fn rejects_kernel_device_names_and_unknown_programs() {
        let cases = [
            "wipefs -a /dev/sda",
            "mkfs.ext4 -F /dev/nvme0n1",
            "dd if=/dev/zero of=/dev/disk/by-id/ata-a bs=4M",
            "sh -c 'wipefs -a /dev/sda'",
            "blkdiscard /dev/disk/by-id/ata-a",
            "mount -t btrfs /dev/sda1 /mnt/x",
            "wipefs -a /dev/zero",
        ];
        for line in cases {
            let mut parts = line.split(' ');
            let program = parts.next().expect("program");
            let args: Vec<&str> = parts.collect();
            assert!(
                validate_command(&spec(program, &args)).is_err(),
                "{line} 必须被拒绝"
            );
        }
    }

    #[test]
    fn rejects_dangerous_mount_points_and_options() {
        let cases = [
            "umount /",
            "umount /proc",
            "umount /etc/passwd",
            "umount relative/path",
            "mount -t btrfs UUID=1111 /etc",
            "mount -t btrfs UUID=1111 /mnt/../etc",
            "mount -t xfs UUID=1111 /mnt/x",
            "mount -t btrfs -o noatime,exec /mnt/x",
            "mount --bind /etc /mnt/x",
            "btrfs scrub start -B /",
        ];
        for line in cases {
            let mut parts = line.split(' ');
            let program = parts.next().expect("program");
            let args: Vec<&str> = parts.collect();
            assert!(
                validate_command(&spec(program, &args)).is_err(),
                "{line} 必须被拒绝"
            );
        }
    }

    #[test]
    fn rejects_btrfs_subcommands_outside_the_whitelist() {
        for line in [
            "btrfs device remove /dev/disk/by-id/ata-a /mnt/media",
            "btrfs device add /dev/sda /mnt/media",
            "btrfs balance start /mnt/media",
            "btrfs subvolume delete /mnt/media/sub",
        ] {
            let mut parts = line.split(' ');
            let program = parts.next().expect("program");
            let args: Vec<&str> = parts.collect();
            assert!(
                validate_command(&spec(program, &args)).is_err(),
                "{line} 必须被拒绝"
            );
        }
    }

    #[test]
    fn rejects_unsupported_mkfs_shapes() {
        assert!(validate_command(&spec("mkfs.ext4", &["-F", "-F"])).is_err());
        assert!(
            validate_command(&spec(
                "mkfs.ext4",
                &["/dev/disk/by-id/ata-a", "/dev/disk/by-id/ata-b"]
            ))
            .is_err()
        );
        assert!(
            validate_command(&spec(
                "mkfs.btrfs",
                &["-f", "-d", "raid5", "/dev/disk/by-id/ata-a"]
            ))
            .is_err(),
            "RAID5 在第一阶段禁用"
        );
        assert!(
            validate_command(&spec(
                "mkfs.btrfs",
                &["-f", "-L", "my pool", "/dev/disk/by-id/ata-a"]
            ))
            .is_err(),
            "含空白的卷标必须被拒绝"
        );
    }

    #[test]
    fn validate_commands_reports_the_offending_step() {
        let steps = vec![
            spec("umount", &["/mnt/media"]),
            spec("wipefs", &["-a", "/dev/sda"]),
        ];
        let problem = validate_commands(&steps).expect_err("第二步必须被拒绝");
        let detail = problem.detail.unwrap_or_default();
        assert!(detail.contains("第 2 条命令"), "{detail}");
        assert!(detail.contains("/dev/sda"), "{detail}");
    }

    #[tokio::test]
    async fn recording_executor_records_calls_and_returns_preset_output() {
        let executor = RecordingExecutor::with_outputs([CommandOutput::with_stdout("done\n")]);
        let command = spec("umount", &["/mnt/media"]);
        let output = executor.run(&command, Duration::from_secs(5)).await;
        assert!(output.success);
        assert_eq!(output.stdout, "done\n");
        assert_eq!(executor.call_count(), 1);
        assert_eq!(
            executor.last_command().as_deref(),
            Some("umount /mnt/media")
        );
        // 预设输出消费完后退化为成功。
        let second = executor.run(&command, Duration::from_secs(5)).await;
        assert!(second.success);
        assert_eq!(executor.call_count(), 2);
    }

    #[test]
    fn output_is_truncated_at_char_boundary() {
        let long = "错".repeat(MAX_OUTPUT_BYTES);
        let truncated = truncate_output(long.as_bytes());
        assert!(truncated.starts_with('…'));
        assert!(truncated.len() <= MAX_OUTPUT_BYTES + '…'.len_utf8());
        // 截断没有破坏多字节字符（否则会变成 U+FFFD）。
        assert!(!truncated.contains('\u{FFFD}'));
        assert!(truncated.ends_with('错'));
    }

    #[test]
    fn command_output_summary_prefers_stderr() {
        let output = CommandOutput {
            exit_code: Some(32),
            success: false,
            stdout: "ignored".to_owned(),
            stderr: "not mounted".to_owned(),
            duration: Duration::ZERO,
            timed_out: false,
        };
        assert_eq!(output.summary(), "exit=32: not mounted");
        assert!(CommandOutput::timed_out().summary().contains("timeout"));
    }
}
