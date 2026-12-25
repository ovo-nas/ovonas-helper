//! 存储执行：设备只读视图、独立安全检查、受控执行（§4.6 / §4.7 / ADR-0013）。
//!
//! 本模块是"Core 说要做 X"与"Helper 真的做 X"之间唯一的桥梁，因此每一步都必须
//! **独立重新判定**，不能沿用 Core 传来的任何结论：
//!
//! 1. 从 RPC 参数重建计划（`ovonas_storage` 的纯逻辑），得到目标与摘要；
//! 2. 用 [`RealHost`] 重新扫描 sysfs，重新做系统盘三级判定（[`ovonas_storage::safety`]）；
//! 3. 用 [`crate::commands::validate_command`] 逐条校验命令白名单；
//! 4. 交给 [`CommandExecutor`] 执行，任何一步失败立即停止并写审计。

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use ovonas_common::audit::{Actor, AuditEvent, AuditOutcome, AuditSource};
use ovonas_common::error::{Problem, codes};
use ovonas_common::ids::{AuditId, RequestId};
use ovonas_common::rpc::{
    OperationKind, StorageDeviceId, StorageDeviceInfo, StorageDeviceList, StorageFilesystem,
    StorageIdKind, StorageSmartInfo, StorageStepReport, operation_digest,
};
use ovonas_storage::device::{
    BlockDevice, DeviceKind, StableDeviceId, StableIdKind, smartctl_args,
};
use ovonas_storage::filesystem::{BtrfsProfile, BtrfsProfiles, FilesystemKind, WipeLevel};
use ovonas_storage::host::HostFs;
use ovonas_storage::mount::{
    MountEntry, find_by_mount_point, read_mountinfo_annotated, uuid_by_kernel_name,
};
use ovonas_storage::{CommandSpec, safety};

use crate::audit::AuditLog;
use crate::commands::{CommandExecutor, CommandOutput, validate_commands};

/// 默认命令超时（绝大多数 mkfs / mount / scrub 都远小于它）。
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(300);
/// 清空类命令的超时；`wipefs` 在数 TB 设备上也可能很慢。
pub const WIPE_TIMEOUT: Duration = Duration::from_secs(24 * 3600);
/// SMART / blkid 这类只读探测的超时。
pub const PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// 把 RPC 层的设备标识转成 storage crate 的稳定标识。
pub fn parse_device(selection: &StorageDeviceId) -> Result<StableDeviceId, Problem> {
    if !selection.is_well_formed() {
        return Err(Problem::new(
            codes::VALIDATION,
            "设备稳定标识不合法（不能为空、不能包含 / 或空白）",
        )
        .with_detail(selection.as_path()));
    }
    let kind = match selection.kind {
        StorageIdKind::ById => StableIdKind::ById,
        StorageIdKind::PartUuid => StableIdKind::PartUuid,
        StorageIdKind::Uuid => StableIdKind::Uuid,
    };
    Ok(StableDeviceId::new(kind, selection.value.trim()))
}

/// 批量转换，并拒绝重复设备。
pub fn parse_devices(selections: &[StorageDeviceId]) -> Result<Vec<StableDeviceId>, Problem> {
    let mut devices = Vec::with_capacity(selections.len());
    let mut seen = BTreeSet::new();
    for selection in selections {
        let device = parse_device(selection)?;
        if !seen.insert(device.clone()) {
            return Err(Problem::new(
                codes::VALIDATION,
                format!("设备重复：{}", device.as_path()),
            ));
        }
        devices.push(device);
    }
    Ok(devices)
}

/// 文件系统枚举映射。
#[must_use]
pub fn parse_filesystem(filesystem: StorageFilesystem) -> FilesystemKind {
    match filesystem {
        StorageFilesystem::Ext4 => FilesystemKind::Ext4,
        StorageFilesystem::Btrfs => FilesystemKind::Btrfs,
    }
}

/// Data / Metadata profile：ext4 必须不带 profile；btrfs 必须两个都给。
pub fn parse_profiles(
    filesystem: FilesystemKind,
    data: Option<&str>,
    metadata: Option<&str>,
) -> Result<Option<BtrfsProfiles>, Problem> {
    match (filesystem, data, metadata) {
        (FilesystemKind::Ext4, None, None) => Ok(None),
        (FilesystemKind::Ext4, _, _) => {
            Err(Problem::new(codes::VALIDATION, "ext4 不支持 Btrfs profile"))
        }
        (FilesystemKind::Btrfs, Some(data), Some(metadata)) => {
            let data = BtrfsProfile::from_arg(data)
                .map_err(|error| Problem::new(error.code(), error.to_string()))?;
            let metadata = BtrfsProfile::from_arg(metadata)
                .map_err(|error| Problem::new(error.code(), error.to_string()))?;
            Ok(Some(BtrfsProfiles::new(data, metadata)))
        }
        (FilesystemKind::Btrfs, _, _) => Err(Problem::new(
            codes::VALIDATION,
            "Btrfs 必须显式给出 data_profile 与 metadata_profile",
        )),
    }
}

/// 清空级别。
pub fn parse_wipe_level(level: &str) -> Result<WipeLevel, Problem> {
    WipeLevel::from_arg(level).map_err(|error| Problem::new(error.code(), error.to_string()))
}

/// 一次设备扫描的结果（设备清单 + 当前挂载）。
#[derive(Debug, Clone)]
pub struct StorageScan {
    pub devices: Vec<BlockDevice>,
    pub mounts: Vec<MountEntry>,
}

impl StorageScan {
    /// 按稳定标识找设备；找不到（或链接已失效）视为设备不存在。
    ///
    /// 同时接受"整盘稳定标识"和"分区稳定标识"，因为计划里的 `by-partuuid`
    /// 可能指向分区；此时返回父整盘用于系统盘判定。
    #[must_use]
    pub fn find_device(&self, host: &dyn HostFs, target: &StableDeviceId) -> Option<&BlockDevice> {
        let resolved = resolve_kernel_name(host, target);
        self.devices.iter().find(|device| {
            device.stable_id.as_ref() == Some(target)
                || device.partitions.iter().any(|partition| {
                    partition.stable_id().as_ref() == Some(target)
                        || resolved.as_deref() == Some(partition.name.as_str())
                })
                || resolved.as_deref() == Some(device.name.as_str())
        })
    }

    /// 设备（或它的任一分区）当前是否被挂载。
    #[must_use]
    pub fn mount_of(&self, host: &dyn HostFs, device: &BlockDevice) -> Option<&MountEntry> {
        let mut names: Vec<&str> = vec![device.name.as_str()];
        names.extend(
            device
                .partitions
                .iter()
                .map(|partition| partition.name.as_str()),
        );
        self.mounts.iter().find(|entry| {
            entry.is_block_device()
                && safety::normalize_device_name(host, &entry.source)
                    .is_some_and(|name| names.contains(&name.as_str()))
        })
    }

    /// 某个挂载路径当前是否真的挂着东西。
    #[must_use]
    pub fn mount_at(&self, mount_point: &str) -> Option<&MountEntry> {
        find_by_mount_point(&self.mounts, mount_point)
    }
}

/// 把稳定标识解析成内核名（`sda1` / `dm-0`）；解析不到返回 `None`。
#[must_use]
pub fn resolve_kernel_name(host: &dyn HostFs, target: &StableDeviceId) -> Option<String> {
    match target.kind() {
        StableIdKind::ById => ovonas_storage::device::resolve_by_id(host, target.value()),
        StableIdKind::PartUuid => {
            safety::normalize_device_name(host, &format!("PARTUUID={}", target.value()))
        }
        StableIdKind::Uuid => {
            safety::normalize_device_name(host, &format!("UUID={}", target.value()))
        }
    }
}

/// 重新扫描设备与挂载；任何一步不可读都 fail-closed。
pub fn scan(host: &dyn HostFs) -> Result<StorageScan, Problem> {
    let devices = ovonas_storage::device::discover_all(host).map_err(|error| {
        Problem::new(codes::UNAVAILABLE, "无法扫描块设备").with_detail(error.to_string())
    })?;
    let mounts = read_mountinfo_annotated(host).map_err(|error| {
        Problem::new(codes::UNAVAILABLE, "无法读取挂载信息，拒绝执行存储操作")
            .with_detail(error.to_string())
    })?;
    Ok(StorageScan { devices, mounts })
}

/// 危险操作前的设备判定：存在、整盘、未被保护、未挂载、未被 LVM/LUKS 占用。
///
/// 返回的 `BlockDevice` 只用于展示；真正下发的命令仍然使用稳定标识路径。
pub fn ensure_destructive_target<'a>(
    scan: &'a StorageScan,
    host: &dyn HostFs,
    target: &StableDeviceId,
) -> Result<&'a BlockDevice, Problem> {
    ensure_destructive_target_inner(scan, host, target, None)
}

/// 与 [`ensure_destructive_target`] 相同，但允许设备仅挂载在指定的待卸载挂载点
/// （用于“卸载+擦除”的销毁计划：计划里已经校验该挂载点 UUID 并会先执行 umount）。
pub fn ensure_destructive_target_for_unmount<'a>(
    scan: &'a StorageScan,
    host: &dyn HostFs,
    target: &StableDeviceId,
    allowed_mount_path: &str,
) -> Result<&'a BlockDevice, Problem> {
    ensure_destructive_target_inner(scan, host, target, Some(allowed_mount_path))
}

fn find_busy_mount<'a>(
    scan: &'a StorageScan,
    host: &dyn HostFs,
    names: &[&str],
    allowed_mount_path: Option<&str>,
) -> Result<Option<&'a MountEntry>, Problem> {
    for entry in &scan.mounts {
        if !entry.is_block_device() {
            continue;
        }
        if Some(entry.mount_point.as_str()) == allowed_mount_path {
            continue;
        }
        // 无法解析的块设备挂载源不能当作“未占用”：fail-closed，拒绝破坏性操作。
        let Some(name) = safety::normalize_device_name(host, &entry.source) else {
            return Err(Problem::new(
                codes::STORAGE_DEVICE_BUSY,
                "存在无法解析的块设备挂载源，无法确认目标设备未占用",
            )
            .with_detail(format!("{} -> {}", entry.mount_point, entry.source)));
        };
        if names.contains(&name.as_str()) {
            return Ok(Some(entry));
        }
    }
    Ok(None)
}

fn ensure_destructive_target_inner<'a>(
    scan: &'a StorageScan,
    host: &dyn HostFs,
    target: &StableDeviceId,
    allowed_mount_path: Option<&str>,
) -> Result<&'a BlockDevice, Problem> {
    let path = target.as_path();
    let device = scan.find_device(host, target).ok_or_else(|| {
        Problem::new(
            codes::STORAGE_DEVICE_UNKNOWN,
            "设备不存在或稳定标识已失效，请重新扫描",
        )
        .with_detail(path.clone())
    })?;

    let device_path = device.dev_path.to_string_lossy().into_owned();
    let report = safety::classify(host, &device_path).map_err(|error| {
        Problem::new(error.code(), "无法判定设备保护等级，按拒绝处理")
            .with_detail(error.to_string())
    })?;
    if report.level.is_locked() {
        return Err(
            Problem::new(codes::STORAGE_DEVICE_PROTECTED, "设备被系统盘保护策略锁定")
                .with_detail(format!("{device_path}（{path}）：{}", report.summary())),
        );
    }
    let resolved = resolve_kernel_name(host, target);
    let partition_target = device.partitions.iter().find(|part| {
        part.stable_id().as_ref() == Some(target) || resolved.as_deref() == Some(part.name.as_str())
    });
    if let Some(part) = partition_target {
        if device.read_only {
            return Err(
                Problem::new(codes::STORAGE_DEVICE_PROTECTED, "分区所属整盘当前是只读的")
                    .with_detail(device_path),
            );
        }
        if !device.holders.is_empty() {
            return Err(Problem::new(
                codes::STORAGE_DEVICE_BUSY,
                "分区所属整盘被 LVM / LUKS / DM 占用，请先在 ovoNAS 之外处理",
            )
            .with_detail(format!("{device_path} holders={:?}", device.holders)));
        }
        if part.read_only {
            return Err(
                Problem::new(codes::STORAGE_DEVICE_PROTECTED, "分区当前是只读的")
                    .with_detail(part.name.clone()),
            );
        }
        if let Some(mount) = find_busy_mount(scan, host, &[part.name.as_str()], allowed_mount_path)?
        {
            return Err(
                Problem::new(codes::STORAGE_DEVICE_BUSY, "分区正在被挂载，请先卸载")
                    .with_detail(format!("{} 挂载于 {}", part.name, mount.mount_point)),
            );
        }
        if !part.holders.is_empty() {
            return Err(Problem::new(
                codes::STORAGE_DEVICE_BUSY,
                "分区被 LVM / LUKS / DM 占用，请先在 ovoNAS 之外处理",
            )
            .with_detail(format!("{} holders={:?}", part.name, part.holders)));
        }
        // 同时检查父盘与其他分区的挂载/占用，避免对盘上其他分区误操作。
        let mut sibling_names: Vec<&str> = vec![device.name.as_str()];
        sibling_names.extend(
            device
                .partitions
                .iter()
                .map(|partition| partition.name.as_str()),
        );
        if let Some(mount) = find_busy_mount(scan, host, &sibling_names, allowed_mount_path)? {
            return Err(Problem::new(
                codes::STORAGE_DEVICE_BUSY,
                "同一整盘上的其他分区或整盘正在被挂载",
            )
            .with_detail(format!("{} 挂载于 {}", mount.source, mount.mount_point)));
        }
        for other in &device.partitions {
            if other.name != part.name && !other.holders.is_empty() {
                return Err(Problem::new(
                    codes::STORAGE_DEVICE_BUSY,
                    "同一整盘上的其他分区正被占用",
                )
                .with_detail(format!("{} holders={:?}", other.name, other.holders)));
            }
        }
        return Ok(device);
    }
    if device.kind != DeviceKind::Disk {
        return Err(
            Problem::new(codes::STORAGE_DEVICE_PROTECTED, "只能对物理整盘执行该操作")
                .with_detail(format!("{device_path} 的类型是 {}", kind_name(device.kind))),
        );
    }
    if device.read_only {
        return Err(
            Problem::new(codes::STORAGE_DEVICE_PROTECTED, "设备当前是只读的")
                .with_detail(device_path),
        );
    }
    let mut names: Vec<&str> = vec![device.name.as_str()];
    names.extend(
        device
            .partitions
            .iter()
            .map(|partition| partition.name.as_str()),
    );
    if let Some(mount) = find_busy_mount(scan, host, &names, allowed_mount_path)? {
        return Err(Problem::new(
            codes::STORAGE_DEVICE_BUSY,
            "设备（或其分区）正在被挂载，请先卸载",
        )
        .with_detail(format!("{device_path} 挂载于 {}", mount.mount_point)));
    }
    if !device.holders.is_empty() {
        return Err(Problem::new(
            codes::STORAGE_DEVICE_BUSY,
            "设备被 LVM / LUKS / DM 占用，请先在 ovoNAS 之外处理",
        )
        .with_detail(format!("{device_path} holders={:?}", device.holders)));
    }
    Ok(device)
}

/// 非破坏性操作（挂载/导入）前的判定：设备必须存在且未被系统盘策略锁定。
///
/// 不检查"是否挂载"：导入与挂载的磁盘本来就可能是只读挂着的旧盘。
pub fn ensure_device_unlocked<'a>(
    scan: &'a StorageScan,
    host: &dyn HostFs,
    target: &StableDeviceId,
) -> Result<&'a BlockDevice, Problem> {
    let path = target.as_path();
    let device = scan.find_device(host, target).ok_or_else(|| {
        Problem::new(
            codes::STORAGE_DEVICE_UNKNOWN,
            "设备不存在或稳定标识已失效，请重新扫描",
        )
        .with_detail(path.clone())
    })?;
    let device_path = device.dev_path.to_string_lossy().into_owned();
    let report = safety::classify(host, &device_path).map_err(|error| {
        Problem::new(error.code(), "无法判定设备保护等级，按拒绝处理")
            .with_detail(error.to_string())
    })?;
    if report.level.is_locked() {
        return Err(
            Problem::new(codes::STORAGE_DEVICE_PROTECTED, "设备被系统盘保护策略锁定")
                .with_detail(format!("{device_path}（{path}）：{}", report.summary())),
        );
    }
    Ok(device)
}

/// 校验"该文件系统 UUID 确实属于所选设备之一"（导入/挂载前）。
///
/// `devices` 为空时只校验 UUID 在 `/dev/disk/by-uuid` 下存在。
pub fn ensure_fs_uuid_present(
    scan: &StorageScan,
    host: &dyn HostFs,
    devices: &[StableDeviceId],
    fs_uuid: &str,
    probed_uuids: &std::collections::BTreeMap<String, String>,
) -> Result<(), Problem> {
    if devices.is_empty() {
        return Err(Problem::new(
            codes::VALIDATION,
            "校验文件系统 UUID 时设备列表不能为空",
        ));
    }
    let link = format!("/dev/disk/by-uuid/{fs_uuid}");
    if !host.exists(&link) && !probed_uuids.values().any(|uuid| uuid == fs_uuid) {
        return Err(Problem::new(
            codes::STORAGE_DEVICE_UNKNOWN,
            "找不到该文件系统 UUID 对应的设备",
        )
        .with_detail(link));
    }
    let by_uuid = uuid_by_kernel_name(host);
    for device in devices {
        let Some(found) = scan.find_device(host, device) else {
            return Err(Problem::new(
                codes::STORAGE_DEVICE_UNKNOWN,
                "所选设备不在设备快照中或稳定标识失效",
            )
            .with_detail(device.as_path()));
        };
        let mut names = vec![found.name.clone()];
        names.extend(
            found
                .partitions
                .iter()
                .map(|partition| partition.name.clone()),
        );
        let matched_by_sys = names
            .iter()
            .any(|name| by_uuid.get(name).is_some_and(|uuid| uuid == fs_uuid));
        // 未挂载的 Btrfs 多设备文件系统不会出现在 /sys/fs/btrfs；使用 blkid
        // 逐设备探测的 UUID 作为回退，仍保证每个成员都与目标 UUID 一致。
        let matched_by_probe = probed_uuids
            .get(&device.as_path())
            .is_some_and(|uuid| uuid == fs_uuid);
        if !matched_by_sys && !matched_by_probe {
            return Err(Problem::new(
                codes::STORAGE_DEVICE_UNKNOWN,
                "文件系统 UUID 与所选设备不匹配",
            )
            .with_detail(format!("{} != {fs_uuid}", device.as_path())));
        }
    }
    Ok(())
}

/// 挂载点当前必须没有被占用。
pub fn ensure_mount_point_free(scan: &StorageScan, mount_point: &str) -> Result<(), Problem> {
    if let Some(entry) = scan.mount_at(mount_point) {
        return Err(
            Problem::new(codes::CONFLICT, "挂载点已被占用").with_detail(format!(
                "{mount_point} 当前挂载着 {}（{}）",
                entry.source, entry.fs_type
            )),
        );
    }
    Ok(())
}

/// 挂载点当前必须存在挂载（用于卸载 / scrub）。
pub fn ensure_mount_point_present<'a>(
    scan: &'a StorageScan,
    mount_point: &str,
) -> Result<&'a MountEntry, Problem> {
    scan.mount_at(mount_point).ok_or_else(|| {
        Problem::new(codes::CONFLICT, "挂载点当前没有挂载任何文件系统")
            .with_detail(mount_point.to_owned())
    })
}

/// 确认挂载点上的文件系统与记录一致（防止挂错设备后被卸载/scrub）。
pub fn ensure_mounted_fs_matches(
    host: &dyn HostFs,
    entry: &MountEntry,
    fs_uuid: &str,
    mount_point: &str,
) -> Result<(), Problem> {
    let actual = entry.fs_uuid.clone().or_else(|| {
        safety::normalize_device_name(host, &entry.source)
            .and_then(|name| uuid_by_kernel_name(host).get(&name).cloned())
    });
    if actual.as_deref() != Some(fs_uuid) {
        return Err(Problem::new(
            codes::STORAGE_DEVICE_BUSY,
            "挂载点上的文件系统与存储池记录不一致，拒绝操作",
        )
        .with_detail(format!(
            "{mount_point}：期望 UUID {fs_uuid}，实际 {}",
            actual.unwrap_or_else(|| "未知".to_owned())
        )));
    }
    Ok(())
}

/// 执行计划中的跳过规则（摘要/票据仍按完整计划计算）。
#[derive(Debug, Clone, Default)]
pub struct SkipRules {
    /// 已不存在的设备路径：涉及它们的步骤标记为 skipped。
    pub missing_devices: BTreeSet<String>,
    /// 当前未挂载时跳过 `umount`（销毁一个已经卸载的池）。
    pub skip_unmount: bool,
    /// 当前已经挂载且 UUID 匹配时跳过 `mount`（自动挂载幂等）。
    pub skip_mount: bool,
}

impl SkipRules {
    fn should_skip(&self, step: &CommandSpec) -> bool {
        if self.skip_unmount && step.program == "umount" {
            return true;
        }
        if self.skip_mount && step.program == "mount" {
            return true;
        }
        step.args
            .iter()
            .any(|arg| self.missing_devices.contains(arg))
    }
}

/// 一次高危存储操作的完整描述；摘要由（操作, 目标, 计划 JSON）确定。
#[derive(Debug, Clone)]
pub struct PlannedOperation {
    pub op: OperationKind,
    pub target: String,
    /// 授权计划（参与摘要）：只含"哪个目标、做什么"，不含密码/令牌。
    pub plan_json: serde_json::Value,
    pub digest: String,
    pub steps: Vec<CommandSpec>,
    pub timeout: Duration,
    pub skip: SkipRules,
    /// 审计用的执行上下文（真实挂载点、成员设备、fs_uuid 等）。
    pub context: serde_json::Value,
}

impl PlannedOperation {
    /// 由计划 JSON 与步骤构造；`target` 必须来自 `ovonas_common::rpc` 的目标助手。
    #[must_use]
    pub fn new(
        op: OperationKind,
        target: impl Into<String>,
        plan_json: serde_json::Value,
        steps: Vec<CommandSpec>,
        timeout: Duration,
    ) -> Self {
        let target = target.into();
        let digest = operation_digest(op, &target, &plan_json);
        Self {
            op,
            target,
            plan_json,
            digest,
            steps,
            timeout,
            skip: SkipRules::default(),
            context: serde_json::Value::Null,
        }
    }

    #[must_use]
    pub fn with_skip(mut self, skip: SkipRules) -> Self {
        self.skip = skip;
        self
    }

    /// 附加审计上下文（执行参数摘要，不含任何凭据）。
    #[must_use]
    pub fn with_context(mut self, context: serde_json::Value) -> Self {
        self.context = context;
        self
    }
}

/// 执行计划里的全部步骤；失败时返回带进度信息的结构化错误。
pub async fn execute_plan(
    executor: &dyn CommandExecutor,
    audit: &AuditLog,
    request_id: RequestId,
    operation: &PlannedOperation,
) -> Result<Vec<StorageStepReport>, Problem> {
    let mut reports = Vec::with_capacity(operation.steps.len());
    for (index, step) in operation.steps.iter().enumerate() {
        let command = step.to_display();
        if operation.skip.should_skip(step) {
            reports.push(StorageStepReport {
                index,
                program: step.program.clone(),
                command: command.clone(),
                status: "skipped".to_owned(),
                exit_code: None,
                output_tail: None,
                duration_ms: 0,
            });
            record_step(
                audit,
                request_id,
                operation,
                index,
                &command,
                AuditOutcome::Success,
                Some(serde_json::json!({"skipped": true})),
            );
            continue;
        }

        let output = match &step.stdin {
            Some(input) => {
                executor
                    .run_with_stdin(step, input.as_bytes(), operation.timeout)
                    .await
            }
            None => executor.run(step, operation.timeout).await,
        };
        let summary = output.summary();
        let outcome = if output.success {
            AuditOutcome::Success
        } else {
            AuditOutcome::Failure
        };
        record_step(
            audit,
            request_id,
            operation,
            index,
            &command,
            outcome,
            Some(serde_json::json!({
                "exit_code": output.exit_code,
                "timed_out": output.timed_out,
                "duration_ms": u64::try_from(output.duration.as_millis()).unwrap_or(u64::MAX),
                "output": truncate(&summary, 512),
            })),
        );

        reports.push(StorageStepReport {
            index,
            program: step.program.clone(),
            command: command.clone(),
            status: if output.success { "success" } else { "failed" }.to_owned(),
            exit_code: output.exit_code,
            output_tail: if summary.is_empty() {
                None
            } else {
                Some(truncate(&summary, 512))
            },
            duration_ms: u64::try_from(output.duration.as_millis()).unwrap_or(u64::MAX),
        });

        if !output.success {
            let code = if output.timed_out {
                codes::TIMEOUT
            } else {
                codes::STORAGE_COMMAND_FAILED
            };
            return Err(
                Problem::new(code, "存储命令执行失败，已停止后续步骤").with_detail(format!(
                    "第 {} 条命令 `{command}` 失败：{}（已完成 {} 步）",
                    index + 1,
                    summary,
                    index
                )),
            );
        }
    }
    Ok(reports)
}

fn record_step(
    audit: &AuditLog,
    request_id: RequestId,
    operation: &PlannedOperation,
    index: usize,
    command: &str,
    outcome: AuditOutcome,
    extra: Option<serde_json::Value>,
) {
    let mut detail = serde_json::json!({
        "step": index + 1,
        "target": operation.target,
        "digest": operation.digest,
        "command": command,
    });
    if let Some(serde_json::Value::Object(extra)) = extra {
        for (key, value) in extra {
            detail[key] = value;
        }
    }
    audit.record(
        &AuditEvent::new(
            AuditSource::Helper,
            Actor::system(),
            format!("{}.step", operation.op.as_str()),
        )
        .with_target(operation.target.clone())
        .with_outcome(outcome)
        .with_request_id(request_id.to_string())
        .with_detail(detail),
    );
}

/// 记录"计划"审计事件（执行前），不含令牌与密码。
pub fn audit_plan(
    audit: &AuditLog,
    request_id: RequestId,
    operation: &PlannedOperation,
    phase: &str,
) -> AuditId {
    let event = AuditEvent::new(AuditSource::Helper, Actor::system(), operation.op.as_str())
        .with_target(operation.target.clone())
        .with_request_id(request_id.to_string())
        .with_detail(serde_json::json!({
            "phase": phase,
            "digest": operation.digest,
            "plan": operation.plan_json,
            "context": operation.context,
            "steps": operation.steps.len(),
        }));
    let id = event.id;
    audit.record(&event);
    id
}

/// 记录最终结果（成功或拒绝）。
pub fn audit_result(
    audit: &AuditLog,
    request_id: RequestId,
    operation: &PlannedOperation,
    outcome: AuditOutcome,
    detail: serde_json::Value,
) {
    audit.record(
        &AuditEvent::new(AuditSource::Helper, Actor::system(), operation.op.as_str())
            .with_target(operation.target.clone())
            .with_outcome(outcome)
            .with_request_id(request_id.to_string())
            .with_detail(serde_json::json!({
                "phase": "done",
                "digest": operation.digest,
                "plan_kind": operation.plan_json.get("kind").cloned().unwrap_or_default(),
                "result": detail,
            })),
    );
}

fn truncate(text: &str, limit: usize) -> String {
    if text.len() <= limit {
        return text.to_owned();
    }
    let mut start = text.len() - limit;
    while start < text.len() && !text.is_char_boundary(start) {
        start += 1;
    }
    format!("…{}", &text[start..])
}

/// 只读探测文件系统 UUID：`blkid -s UUID -o value <device>`。
pub async fn probe_fs_uuid(executor: &dyn CommandExecutor, device: &str) -> Option<String> {
    let spec = ovonas_storage::filesystem::uuid_query(device).ok()?;
    if validate_commands(std::slice::from_ref(&spec)).is_err() {
        return None;
    }
    let output = executor.run(&spec, PROBE_TIMEOUT).await;
    if !output.success {
        return None;
    }
    let value = output.stdout.trim().to_owned();
    (uuid::Uuid::parse_str(&value).is_ok()).then_some(value)
}

// ---------------------------------------------------------------------------
// 设备列表（只读，不做授权）
// ---------------------------------------------------------------------------

/// 把带自动 trait 的宿主视图还原成 storage crate 需要的 `&dyn HostFs`。
fn as_dyn_host(host: &(dyn HostFs + Send + Sync)) -> &dyn HostFs {
    host
}

/// 扫描设备并返回只读视图；`include_smart` 为真时并发读取 SMART。
///
/// 参数用 `&(dyn HostFs + Send + Sync)`：本函数是 `async`，跨 `await` 持有的引用
/// 必须 `Send`，否则整个 RPC future 不能在线程间移动。
pub async fn list_devices(
    host: &(dyn HostFs + Send + Sync),
    executor: Arc<dyn CommandExecutor>,
    include_smart: bool,
) -> Result<StorageDeviceList, Problem> {
    let scan = scan(as_dyn_host(host))?;
    let mut smart: Vec<Option<StorageSmartInfo>> = vec![None; scan.devices.len()];

    if include_smart {
        let mut tasks = tokio::task::JoinSet::new();
        for (index, device) in scan.devices.iter().enumerate() {
            if device.kind != DeviceKind::Disk {
                continue;
            }
            // 优先用稳定标识（重启后仍然指向同一块盘）；没有稳定标识时退回内核名。
            // `smartctl` 是只读探测，白名单允许内核名（见 `validate_command`）。
            let target = device.stable_id.as_ref().map_or_else(
                || device.dev_path.to_string_lossy().into_owned(),
                StableDeviceId::as_path,
            );
            let Ok(args) = smartctl_args(&target) else {
                continue;
            };
            let spec = CommandSpec::new("smartctl").args(args);
            let executor = Arc::clone(&executor);
            tasks.spawn(async move {
                let output = executor.run(&spec, PROBE_TIMEOUT).await;
                (index, smart_info(&output))
            });
        }
        while let Some(joined) = tasks.join_next().await {
            match joined {
                Ok((index, info)) => {
                    if let Some(slot) = smart.get_mut(index) {
                        *slot = Some(info);
                    }
                }
                Err(error) => {
                    tracing::warn!(error = %error, "SMART 采集任务异常");
                }
            }
        }
    }

    let by_uuid = uuid_by_kernel_name(as_dyn_host(host));
    let mut items = Vec::new();
    for (index, device) in scan.devices.iter().enumerate() {
        let info = device_info(
            as_dyn_host(host),
            &scan,
            &by_uuid,
            device,
            smart.get(index).cloned().flatten().unwrap_or_else(no_smart),
        );
        items.push(info.clone());
        for partition in &device.partitions {
            let Some(stable) = partition.stable_id() else {
                continue;
            };
            items.push(partition_info(
                as_dyn_host(host),
                &scan,
                &by_uuid,
                device,
                partition,
                &stable,
                &info,
            ));
        }
    }
    Ok(StorageDeviceList { items })
}

fn partition_info(
    host: &dyn HostFs,
    scan: &StorageScan,
    by_uuid: &std::collections::BTreeMap<String, String>,
    parent: &BlockDevice,
    partition: &ovonas_storage::device::Partition,
    stable: &StableDeviceId,
    parent_info: &StorageDeviceInfo,
) -> StorageDeviceInfo {
    let mount = scan.mounts.iter().find(|entry| {
        safety::normalize_device_name(host, &entry.source)
            .is_some_and(|name| name == partition.name)
    });
    let in_use_by = mount
        .map(|entry| entry.mount_point.clone())
        .or_else(|| (!partition.holders.is_empty()).then(|| partition.holders.join(",")));
    StorageDeviceInfo {
        id: stable.as_path(),
        path: partition.dev_path.to_string_lossy().into_owned(),
        name: partition.name.clone(),
        model: parent.model.clone(),
        serial: parent.serial.clone(),
        vendor: parent.vendor.clone(),
        size_bytes: partition.size_bytes,
        kind: "partition".to_owned(),
        transport: partition.transport_label().to_owned(),
        stable_id: Some(stable.as_path()),
        stable_id_kind: Some(stable.kind().as_str().to_owned()),
        filesystem_uuid: by_uuid
            .get(&partition.name)
            .cloned()
            .or_else(|| partition.uuid.clone()),
        smart: parent_info.smart.clone(),
        system_disk: false,
        locked: parent_info.locked,
        lock_reason: parent_info.lock_reason.clone(),
        mounted: mount.is_some(),
        filesystem: mount.map(|entry| entry.fs_type.clone()),
        in_use_by,
    }
}

/// 设备类型的线上字符串。`DeviceKind` 自己只提供 `usable_for_pool`，展示名放这里。
fn kind_name(kind: DeviceKind) -> &'static str {
    match kind {
        DeviceKind::Disk => "disk",
        DeviceKind::Virtual => "virtual",
        DeviceKind::Loop => "loop",
        DeviceKind::Optical => "optical",
    }
}

fn no_smart() -> StorageSmartInfo {
    StorageSmartInfo::unknown("未读取 SMART")
}

/// 解析 `smartctl -j` 输出；失败只降级，不让整个设备列表失败。
fn smart_info(output: &CommandOutput) -> StorageSmartInfo {
    if output.timed_out {
        return StorageSmartInfo::unknown("SMART 读取超时");
    }
    let text = if output.stdout.trim().is_empty() {
        &output.stderr
    } else {
        &output.stdout
    };
    match ovonas_storage::device::parse_smartctl_json(text) {
        Ok(report) => StorageSmartInfo {
            health: report.health.as_str().to_owned(),
            temperature_celsius: report.temperature_celsius,
            power_on_hours: report.power_on_hours,
            message: if output.success {
                None
            } else {
                Some(truncate(output.stderr.trim(), 200))
            },
        },
        Err(error) => {
            let message = if output.stderr.trim().is_empty() {
                error.to_string()
            } else {
                truncate(output.stderr.trim(), 200)
            };
            StorageSmartInfo::unknown(message)
        }
    }
}

fn device_info(
    host: &dyn HostFs,
    scan: &StorageScan,
    by_uuid: &std::collections::BTreeMap<String, String>,
    device: &BlockDevice,
    smart: StorageSmartInfo,
) -> StorageDeviceInfo {
    let device_path = device.dev_path.to_string_lossy().into_owned();
    let report = safety::classify(host, &device_path).ok();
    let mount = scan.mount_of(host, device);
    let locked = report.as_ref().is_some_and(|report| report.is_locked());
    // `classify` 无法判定时本身就是硬锁，因此这里不会出现"未知但放行"。
    let system_disk = report
        .as_ref()
        .is_some_and(|report| report.level == safety::SafetyLevel::PrimarySystem);
    let in_use_by = mount
        .map(|entry| entry.mount_point.clone())
        .or_else(|| (!device.holders.is_empty()).then(|| device.holders.join(",")));
    // 现有文件系统 UUID：整盘直放文件系统时在整盘上，分区布局时取第一个分区的。
    let filesystem_uuid = by_uuid.get(&device.name).cloned().or_else(|| {
        device
            .partitions
            .iter()
            .find_map(|partition| by_uuid.get(&partition.name).cloned())
    });

    StorageDeviceInfo {
        // `id` 与 `stable_id` 同形（完整稳定路径），没有稳定标识时退回内核名。
        id: device
            .stable_id
            .as_ref()
            .map(StableDeviceId::as_path)
            .unwrap_or_else(|| device.name.clone()),
        path: device_path,
        name: device.name.clone(),
        model: device.model.clone(),
        serial: device.serial.clone(),
        vendor: device.vendor.clone(),
        size_bytes: device.size_bytes,
        kind: kind_name(device.kind).to_owned(),
        transport: device.transport_label().to_owned(),
        stable_id: device.stable_id.as_ref().map(StableDeviceId::as_path),
        stable_id_kind: device
            .stable_id
            .as_ref()
            .map(|id| id.kind().as_str().to_owned()),
        filesystem_uuid,
        smart,
        system_disk,
        locked,
        lock_reason: report
            .as_ref()
            .filter(|report| report.is_locked())
            .map(safety::ProtectionReport::summary),
        mounted: mount.is_some(),
        filesystem: mount.map(|entry| entry.fs_type.clone()),
        in_use_by,
    }
}
