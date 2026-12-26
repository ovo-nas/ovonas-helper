#![allow(clippy::unwrap_used, clippy::expect_used)]

//! Helper 存储分发：票据（缺失/伪造/目标不符/重放）、系统盘锁定、白名单、
//! 计划摘要一致性、命令顺序与审计。
//!
//! 全部测试使用内存 fixture（`FixtureHost`）与 `RecordingExecutor`：
//! 不读取真实 sysfs、不执行任何外部命令，因此可以在任何 CI 机器上跑。

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ovonas_common::error::codes;
use ovonas_common::rpc::{
    OperationKind, Request, RpcRequest, RpcResult, StorageAutoMountParams, StorageCreatePoolParams,
    StorageDestroyPoolParams, StorageDeviceId, StorageFilesystem, StorageImportPoolParams,
    StorageListDevicesParams, StorageMountParams, StoragePartitionDiskParams, StorageScrubParams,
    StorageUnmountParams, StorageWipeDeviceParams, TicketUse, operation_digest,
    storage_partition_digest, storage_pool_action_digest, storage_pool_destroy_digest,
    storage_pool_target, storage_wipe_digest,
};
use ovonas_helper::audit::AuditLog;
use ovonas_helper::commands::{CommandOutput, RecordingExecutor};
use ovonas_helper::service::{HelperState, dispatch};
use ovonas_helper::throttle::AuthThrottle;
use ovonas_rpc::TicketSigner;
use ovonas_storage::filesystem::{BtrfsProfile, BtrfsProfiles, FilesystemKind};
use ovonas_storage::host::HostFs;
use ovonas_storage::pool::{CreatePoolPlan, ImportPoolPlan};

// ---------------------------------------------------------------------------
// 只读宿主机 fixture
// ---------------------------------------------------------------------------

#[derive(Debug, Default)]
struct FixtureHost {
    files: BTreeMap<String, String>,
    links: BTreeMap<String, PathBuf>,
    dirs: BTreeSet<String>,
}

impl FixtureHost {
    fn file(mut self, path: &str, contents: &str) -> Self {
        let key = normalize(path);
        self.register_parents(&key);
        self.files.insert(key, contents.to_owned());
        self
    }

    fn link(mut self, path: &str, target: &str) -> Self {
        let key = normalize(path);
        self.register_parents(&key);
        self.links.insert(key, PathBuf::from(target));
        self
    }

    fn register_parents(&mut self, key: &str) {
        let mut current = key.to_owned();
        while let Some((parent, _)) = current.rsplit_once('/') {
            if parent.is_empty() {
                break;
            }
            self.dirs.insert(parent.to_owned());
            current = parent.to_owned();
        }
    }
}

fn normalize(path: &str) -> String {
    path.trim_start_matches('/')
        .trim_end_matches('/')
        .to_owned()
}

impl HostFs for FixtureHost {
    fn read(&self, path: &str) -> io::Result<String> {
        let key = normalize(path);
        self.files
            .get(&key)
            .cloned()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("fixture 中没有 {key}")))
    }

    fn list(&self, path: &str) -> io::Result<Vec<String>> {
        let prefix = normalize(path);
        let prefix = format!("{prefix}/");
        let mut names = BTreeSet::new();
        for key in self
            .files
            .keys()
            .chain(self.links.keys())
            .chain(self.dirs.iter())
        {
            if let Some(rest) = key.strip_prefix(&prefix) {
                if let Some((name, _)) = rest.split_once('/') {
                    names.insert(name.to_owned());
                } else if !rest.is_empty() {
                    names.insert(rest.to_owned());
                }
            }
        }
        if names.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("fixture 中没有目录 {prefix}"),
            ));
        }
        Ok(names.into_iter().collect())
    }

    fn read_link(&self, path: &str) -> io::Result<PathBuf> {
        let key = normalize(path);
        self.links.get(&key).cloned().ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotFound, format!("fixture 中没有链接 {key}"))
        })
    }

    fn exists(&self, path: &str) -> bool {
        let key = normalize(path);
        self.files.contains_key(&key) || self.links.contains_key(&key) || self.dirs.contains(&key)
    }
}

/// 一块整盘的最小 sysfs 描述。
fn disk(host: FixtureHost, name: &str, size: &str) -> FixtureHost {
    host.file(&format!("sys/class/block/{name}/size"), size)
        .file(&format!("sys/class/block/{name}/ro"), "0\n")
        .file(&format!("sys/class/block/{name}/queue/rotational"), "1\n")
        .link(
            &format!("sys/class/block/{name}"),
            &format!("../devices/pci0000:00/block/{name}"),
        )
}

/// 一台"系统盘 + 3 块数据盘"的机器：
/// * `nvme0n1`：根 + /boot（主系统盘，硬锁）；
/// * `sda`（ata-DATA1）、`sdb`（ata-DATA2）：空闲数据盘；
/// * `sdc`（ata-OLD）：已有 ext4（by-uuid 指向整盘），用于导入；
/// * `sdd`（ata-BUSY）：分区 sdd1 已挂载到 /mnt/media，用于"设备忙"。
fn fixture() -> FixtureHost {
    let host = FixtureHost::new()
        .file(
            "proc/self/mountinfo",
            "\
30 20 259:2 / / rw,relatime shared:1 - ext4 /dev/nvme0n1p2 rw
31 30 259:3 / /boot rw,relatime shared:2 - ext4 /dev/nvme0n1p1 rw
32 30 8:49 / /mnt/media rw,relatime shared:3 - ext4 /dev/sdd1 rw
",
        )
        .file(
            "proc/cmdline",
            "BOOT_IMAGE=/vmlinuz root=/dev/nvme0n1p2 rootfstype=ext4 ro quiet\n",
        )
        .file(
            "proc/swaps",
            "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n",
        )
        .file("etc/fstab", "# empty\n")
        .link(
            "dev/disk/by-uuid/11111111-2222-3333-4444-555555555555",
            "../../sdc",
        )
        .link("dev/disk/by-id/ata-DATA1", "../../sda")
        .link("dev/disk/by-id/ata-DATA2", "../../sdb")
        .link("dev/disk/by-id/ata-OLD", "../../sdc")
        .link("dev/disk/by-id/ata-BUSY", "../../sdd")
        .link("dev/disk/by-id/ata-BUSY-part1", "../../sdd1")
        // 系统盘的分区（没有 by-id，靠 root=/dev/nvme0n1p2 判定）。
        .link(
            "sys/class/block/nvme0n1",
            "../devices/pci0000:00/nvme/nvme0n1",
        )
        .file("sys/class/block/nvme0n1/size", "2000000000\n")
        .file("sys/class/block/nvme0n1/ro", "0\n")
        .file("sys/class/block/nvme0n1/queue/rotational", "0\n")
        .file("sys/class/block/nvme0n1/nvme0n1p1/partition", "1\n")
        .file("sys/class/block/nvme0n1/nvme0n1p1/size", "1048576\n")
        .file("sys/class/block/nvme0n1/nvme0n1p2/partition", "2\n")
        .file("sys/class/block/nvme0n1/nvme0n1p2/size", "1998951424\n");

    let host =
        disk(host, "sda", "1000000000\n").file("sys/class/block/sda/device/model", "Data One\n");
    let host =
        disk(host, "sdb", "1000000000\n").file("sys/class/block/sdb/device/model", "Data Two\n");
    let host =
        disk(host, "sdc", "500000000\n").file("sys/class/block/sdc/device/model", "Old Disk\n");
    disk(host, "sdd", "1000000000\n")
        .file("sys/class/block/sdd/device/model", "Busy Disk\n")
        .file("sys/class/block/sdd/sdd1/partition", "1\n")
        .file("sys/class/block/sdd/sdd1/size", "999999488\n")
}

impl FixtureHost {
    fn new() -> Self {
        Self::default()
    }
}

// ---------------------------------------------------------------------------
// 测试装置
// ---------------------------------------------------------------------------

struct Harness {
    state: Arc<HelperState>,
    executor: Arc<RecordingExecutor>,
    dir: tempfile::TempDir,
}

fn harness_with(host: FixtureHost, outputs: Vec<CommandOutput>) -> Harness {
    let dir = tempfile::tempdir().expect("tempdir");
    let executor = Arc::new(RecordingExecutor::with_outputs(outputs));
    let state = Arc::new(HelperState {
        verifier: Arc::new(ovonas_rpc::RejectingVerifier),
        tickets: TicketSigner::new(vec![7_u8; 32], chrono::Duration::seconds(120)).expect("signer"),
        audit: AuditLog::new(dir.path().join("audit.log")),
        throttle: AuthThrottle::new(5, Duration::from_secs(60)),
        started_at: Instant::now(),
        executor: executor.clone(),
        host: Arc::new(host),
        files: Arc::new(ovonas_helper::files::FileSessions::default()),
        identity: Arc::new(ovonas_helper::identity::IdentityMap::in_memory()),
        smb: ovonas_helper::smb::SmbSettings::default(),
        nfs: ovonas_helper::nfs::NfsSettings::default(),
        config_path: dir.path().join("config.toml"),
        runtime: ovonas_helper::runtime::RuntimeSettings::new(
            dir.path().join("runtime-state"),
            dir.path().join("runtime-run"),
            dir.path().join("subuid"),
            dir.path().join("subgid"),
        ),
        network: Default::default(),
    });
    Harness {
        state,
        executor,
        dir,
    }
}

fn harness() -> Harness {
    harness_with(fixture(), Vec::new())
}

impl Harness {
    fn audit(&self) -> String {
        std::fs::read_to_string(self.dir.path().join("audit.log")).unwrap_or_default()
    }

    fn commands(&self) -> Vec<String> {
        self.executor
            .calls()
            .into_iter()
            .map(|call| call.spec.to_display())
            .collect()
    }

    async fn send(&self, request: Request) -> Result<RpcResult, ovonas_common::error::Problem> {
        dispatch(self.state.clone(), request).await.into_result()
    }

    /// 为 (op, target, digest) 签发票据并返回可直接放进参数的 `TicketUse`。
    fn ticket(&self, op: OperationKind, target: &str, digest: &str) -> TicketUse {
        let grant = self.state.tickets.issue(op, target, digest);
        TicketUse {
            token: grant.token,
            op,
            target: target.to_owned(),
            operation_digest: digest.to_owned(),
        }
    }
}

fn id(name: &str) -> StorageDeviceId {
    StorageDeviceId::by_id(name)
}

fn create_params(
    ticket: TicketUse,
    devices: Vec<StorageDeviceId>,
    mount: &str,
) -> StorageCreatePoolParams {
    StorageCreatePoolParams {
        ticket,
        name: "media".to_owned(),
        filesystem: StorageFilesystem::Btrfs,
        devices,
        mount_path: mount.to_owned(),
        data_profile: Some("raid1".to_owned()),
        metadata_profile: Some("raid1".to_owned()),
        root_uid: None,
        root_gid: None,
    }
}

fn expect_denied(
    result: Result<RpcResult, ovonas_common::error::Problem>,
) -> ovonas_common::error::Problem {
    match result {
        Ok(other) => panic!("期望被拒绝，实际成功：{other:?}"),
        Err(problem) => problem,
    }
}

// ---------------------------------------------------------------------------
// 只读：设备列表
// ---------------------------------------------------------------------------

#[tokio::test]
async fn list_devices_reports_safety_flags_without_authorization() {
    let harness = harness();
    let result = harness
        .send(Request::new(RpcRequest::StorageListDevices(
            StorageListDevicesParams {
                include_smart: Some(false),
            },
        )))
        .await
        .expect("设备列表不需要授权");

    let RpcResult::StorageDevices(list) = result else {
        panic!("期望 StorageDevices，实际 {result:?}");
    };
    let names: Vec<&str> = list.items.iter().map(|item| item.name.as_str()).collect();
    assert!(names.contains(&"sda") && names.contains(&"sdb") && names.contains(&"nvme0n1"));

    let system = list
        .items
        .iter()
        .find(|item| item.name == "nvme0n1")
        .expect("系统盘");
    assert!(system.system_disk);
    assert!(system.locked);
    assert!(system.lock_reason.is_some());

    let data = list
        .items
        .iter()
        .find(|item| item.name == "sda")
        .expect("数据盘");
    assert!(!data.locked);
    assert!(!data.system_disk);
    // 稳定标识是完整路径，可以直接作为授权目标。
    assert_eq!(data.stable_id.as_deref(), Some("/dev/disk/by-id/ata-DATA1"));
    assert_eq!(data.stable_id_kind.as_deref(), Some("by_id"));

    let busy = list
        .items
        .iter()
        .find(|item| item.name == "sdd")
        .expect("已挂载的数据盘");
    assert!(busy.mounted);
    assert_eq!(busy.filesystem.as_deref(), Some("ext4"));
    assert_eq!(busy.in_use_by.as_deref(), Some("/mnt/media"));

    let old = list
        .items
        .iter()
        .find(|item| item.name == "sdc")
        .expect("已有文件系统的盘");
    assert_eq!(
        old.filesystem_uuid.as_deref(),
        Some("11111111-2222-3333-4444-555555555555")
    );

    // 只读方法不执行任何命令（include_smart = false）。
    assert_eq!(harness.executor.call_count(), 0);
    assert!(harness.audit().contains("rpc.storage_list_devices"));
}

#[tokio::test]
async fn list_devices_reads_smart_through_the_whitelisted_probe() {
    let smart = r#"{"device":{"name":"/dev/sda","type":"scsi"},"smart_status":{"passed":true},
        "temperature":{"current":33},"power_on_time":{"hours":1200}}"#;
    let harness = harness_with(
        fixture(),
        vec![
            CommandOutput::with_stdout(smart.to_owned()),
            CommandOutput::with_stdout(smart.to_owned()),
            CommandOutput::with_stdout(smart.to_owned()),
            CommandOutput::with_stdout(smart.to_owned()),
            CommandOutput::with_stdout(smart.to_owned()),
        ],
    );
    let result = harness
        .send(Request::new(RpcRequest::StorageListDevices(
            StorageListDevicesParams {
                include_smart: Some(true),
            },
        )))
        .await
        .expect("设备列表");

    let RpcResult::StorageDevices(list) = result else {
        panic!("期望 StorageDevices");
    };
    let with_smart = list
        .items
        .iter()
        .filter(|item| item.kind != "partition" && item.smart.health == "passed")
        .count();
    assert_eq!(with_smart, 5, "五块整盘都应读到 SMART");
    assert!(
        list.items
            .iter()
            .all(|item| item.smart.temperature_celsius == Some(33))
    );
    // 全部走 smartctl（白名单内），且目标都是稳定标识或内核名。
    for call in harness.executor.calls() {
        assert_eq!(call.spec.program, "smartctl");
    }
}

// ---------------------------------------------------------------------------
// 票据
// ---------------------------------------------------------------------------

#[tokio::test]
async fn missing_or_forged_ticket_is_rejected_before_any_scan() {
    let harness = harness();
    let forged = TicketUse {
        token: ovonas_common::rpc::TicketToken::new("not-a-real-ticket"),
        op: OperationKind::StoragePoolCreate,
        target: storage_pool_target("media"),
        operation_digest: "digest".to_owned(),
    };
    let params = create_params(forged, vec![id("ata-DATA1"), id("ata-DATA2")], "/mnt/media");
    let problem = expect_denied(
        harness
            .send(Request::new(RpcRequest::StorageCreatePool(params)))
            .await,
    );
    assert_eq!(
        problem.code,
        codes::RPC_TARGET_MISMATCH,
        "摘要与计划不一致先被拒绝"
    );

    // 摘要与计划一致但票据是伪造的 → 票据校验失败。
    let plan = CreatePoolPlan::new(
        "media",
        FilesystemKind::Btrfs,
        vec![
            ovonas_storage::device::StableDeviceId::by_id("ata-DATA1"),
            ovonas_storage::device::StableDeviceId::by_id("ata-DATA2"),
        ],
        "/mnt/media",
        Some(BtrfsProfiles::new(BtrfsProfile::Raid1, BtrfsProfile::Raid1)),
    )
    .expect("plan");
    let target = storage_pool_target("media");
    let digest = operation_digest(OperationKind::StoragePoolCreate, &target, &plan.plan_json);
    let forged = TicketUse {
        token: ovonas_common::rpc::TicketToken::new("forged"),
        op: OperationKind::StoragePoolCreate,
        target,
        operation_digest: digest,
    };
    let params = create_params(forged, vec![id("ata-DATA1"), id("ata-DATA2")], "/mnt/media");
    let problem = expect_denied(
        harness
            .send(Request::new(RpcRequest::StorageCreatePool(params)))
            .await,
    );
    assert_eq!(problem.code, codes::RPC_TICKET_INVALID);
    assert_eq!(harness.executor.call_count(), 0, "被拒绝的请求不能执行命令");
    assert!(harness.audit().contains("ticket_rejected"));
}

#[tokio::test]
async fn ticket_bound_to_another_target_or_digest_is_rejected() {
    let harness = harness();
    // 目标不符：票据签给 pool/other。
    let other_target = storage_pool_target("other");
    let digest = "whatever".to_owned();
    let ticket = harness.ticket(OperationKind::StoragePoolCreate, &other_target, &digest);
    let params = create_params(ticket, vec![id("ata-DATA1"), id("ata-DATA2")], "/mnt/tank");
    let problem = expect_denied(
        harness
            .send(Request::new(RpcRequest::StorageCreatePool(params)))
            .await,
    );
    assert_eq!(problem.code, codes::RPC_TARGET_MISMATCH);

    // 摘要不符：目标对、摘要错。
    let plan = CreatePoolPlan::new(
        "media",
        FilesystemKind::Btrfs,
        vec![
            ovonas_storage::device::StableDeviceId::by_id("ata-DATA1"),
            ovonas_storage::device::StableDeviceId::by_id("ata-DATA2"),
        ],
        "/mnt/tank",
        Some(BtrfsProfiles::new(BtrfsProfile::Raid1, BtrfsProfile::Raid1)),
    )
    .expect("plan");
    let target = storage_pool_target("media");
    let digest = operation_digest(OperationKind::StoragePoolCreate, &target, &plan.plan_json);
    let ticket = harness.ticket(OperationKind::StoragePoolCreate, &target, "wrong-digest");
    let params = create_params(ticket, vec![id("ata-DATA1"), id("ata-DATA2")], "/mnt/tank");
    let problem = expect_denied(
        harness
            .send(Request::new(RpcRequest::StorageCreatePool(params)))
            .await,
    );
    assert_eq!(problem.code, codes::RPC_TARGET_MISMATCH);

    // 正确票据：成功（并消耗）。
    let ticket = harness.ticket(OperationKind::StoragePoolCreate, &target, &digest);
    let params = create_params(
        ticket.clone(),
        vec![id("ata-DATA1"), id("ata-DATA2")],
        "/mnt/tank",
    );
    let outcome = harness
        .send(Request::new(RpcRequest::StorageCreatePool(params)))
        .await;
    assert!(outcome.is_ok(), "正确票据必须能通过：{outcome:?}");
    // 重放同一票据 → 已消费。
    let params = create_params(ticket, vec![id("ata-DATA1"), id("ata-DATA2")], "/mnt/tank");
    let problem = expect_denied(
        harness
            .send(Request::new(RpcRequest::StorageCreatePool(params)))
            .await,
    );
    assert_eq!(problem.code, codes::RPC_TICKET_CONSUMED);
}

// ---------------------------------------------------------------------------
// 系统盘保护与设备忙
// ---------------------------------------------------------------------------

#[tokio::test]
async fn system_disk_is_hard_locked_even_with_a_valid_ticket() {
    // 给系统盘加一个 by-id 链接，然后用合法票据申请清空它。
    let harness = harness_with(
        fixture().link("dev/disk/by-id/nvme-ROOT", "../../nvme0n1"),
        Vec::new(),
    );
    let stable_id = "/dev/disk/by-id/nvme-ROOT".to_owned();
    let level = "signatures".to_owned();
    let digest = storage_wipe_digest(&stable_id, &level);
    let ticket = harness.ticket(OperationKind::DiskWipe, &stable_id, &digest);
    let params = StorageWipeDeviceParams {
        ticket,
        device: id("nvme-ROOT"),
        level: level.clone(),
    };
    let problem = expect_denied(
        harness
            .send(Request::new(RpcRequest::StorageWipeDevice(params)))
            .await,
    );
    assert_eq!(problem.code, codes::STORAGE_DEVICE_PROTECTED, "{problem:?}");
    assert_eq!(harness.executor.call_count(), 0);
    assert!(harness.audit().contains("safety_rejected"));
}

#[tokio::test]
async fn mounted_device_is_busy_for_create_and_wipe() {
    let harness = harness();
    // sdd1 挂载在 /mnt/media：清空 sdd 必须被拒绝。
    let stable_id = "/dev/disk/by-id/ata-BUSY".to_owned();
    let digest = storage_wipe_digest(&stable_id, "signatures");
    let ticket = harness.ticket(OperationKind::DiskWipe, &stable_id, &digest);
    let params = StorageWipeDeviceParams {
        ticket,
        device: id("ata-BUSY"),
        level: "signatures".to_owned(),
    };
    let problem = expect_denied(
        harness
            .send(Request::new(RpcRequest::StorageWipeDevice(params)))
            .await,
    );
    assert_eq!(problem.code, codes::STORAGE_DEVICE_BUSY);

    // 用 sdd 建池同样被拒绝（分区在挂载）。
    let plan = CreatePoolPlan::new(
        "media",
        FilesystemKind::Ext4,
        vec![ovonas_storage::device::StableDeviceId::by_id("ata-BUSY")],
        "/mnt/new",
        None,
    )
    .expect("plan");
    let target = storage_pool_target("media");
    let digest = operation_digest(OperationKind::StoragePoolCreate, &target, &plan.plan_json);
    let ticket = harness.ticket(OperationKind::StoragePoolCreate, &target, &digest);
    let params = StorageCreatePoolParams {
        ticket,
        name: "media".to_owned(),
        filesystem: StorageFilesystem::Ext4,
        devices: vec![id("ata-BUSY")],
        mount_path: "/mnt/new".to_owned(),
        data_profile: None,
        metadata_profile: None,
        root_uid: None,
        root_gid: None,
    };
    let problem = expect_denied(
        harness
            .send(Request::new(RpcRequest::StorageCreatePool(params)))
            .await,
    );
    assert_eq!(problem.code, codes::STORAGE_DEVICE_BUSY);
    assert_eq!(harness.executor.call_count(), 0);
}

// ---------------------------------------------------------------------------
// 成功路径：计划、白名单、命令顺序、审计
// ---------------------------------------------------------------------------

#[tokio::test]
async fn create_pool_executes_mkfs_then_mount_and_audits_the_plan() {
    let harness = harness_with(
        fixture(),
        vec![
            CommandOutput::success(),
            CommandOutput::success(),
            CommandOutput::with_stdout("11111111-2222-3333-4444-555555555555\n"),
        ],
    );
    let plan = CreatePoolPlan::new(
        "media",
        FilesystemKind::Btrfs,
        vec![
            ovonas_storage::device::StableDeviceId::by_id("ata-DATA1"),
            ovonas_storage::device::StableDeviceId::by_id("ata-DATA2"),
        ],
        "/mnt/tank",
        Some(BtrfsProfiles::new(BtrfsProfile::Raid1, BtrfsProfile::Raid1)),
    )
    .expect("plan");
    let target = storage_pool_target("media");
    let digest = operation_digest(OperationKind::StoragePoolCreate, &target, &plan.plan_json);
    let ticket = harness.ticket(OperationKind::StoragePoolCreate, &target, &digest);
    let params = create_params(ticket, vec![id("ata-DATA1"), id("ata-DATA2")], "/mnt/tank");

    let result = harness
        .send(Request::new(RpcRequest::StorageCreatePool(params)))
        .await
        .expect("创建应成功");
    let RpcResult::StorageOperation(outcome) = result else {
        panic!("期望 StorageOperation");
    };
    assert_eq!(outcome.operation, "storage.pool.create");
    assert_eq!(outcome.target, "pool/media");
    assert_eq!(outcome.plan_digest, digest);
    assert_eq!(
        outcome.fs_uuid.as_deref(),
        Some("11111111-2222-3333-4444-555555555555"),
        "创建后应探测文件系统 UUID"
    );
    assert_eq!(outcome.steps.len(), 2);
    assert!(outcome.steps.iter().all(|step| step.status == "success"));

    let commands = harness.commands();
    assert_eq!(
        commands,
        vec![
            "mkfs.btrfs -f -d raid1 -m raid1 /dev/disk/by-id/ata-DATA1 /dev/disk/by-id/ata-DATA2"
                .to_owned(),
            "mount -t btrfs -o noatime /dev/disk/by-id/ata-DATA1 /mnt/tank".to_owned(),
            "blkid -s UUID -o value /dev/disk/by-id/ata-DATA1".to_owned(),
        ]
    );

    let audit = harness.audit();
    assert!(audit.contains("storage.pool.create"));
    assert!(audit.contains(&digest), "审计必须记录计划摘要");
    assert!(audit.contains("\"phase\":\"plan\""));
    assert!(audit.contains("\"phase\":\"done\""));
    assert!(audit.contains("storage.pool.create.step"));
    assert!(audit.contains("mkfs.btrfs"));
    // 令牌与密码绝不入审计。
    assert!(!audit.contains("\"token\""));
}

#[tokio::test]
async fn wipe_signatures_runs_wipefs_only_and_records_the_target() {
    let harness = harness();
    let stable_id = "/dev/disk/by-id/ata-DATA1".to_owned();
    let digest = storage_wipe_digest(&stable_id, "signatures");
    let ticket = harness.ticket(OperationKind::DiskWipe, &stable_id, &digest);
    let params = StorageWipeDeviceParams {
        ticket,
        device: id("ata-DATA1"),
        level: "signatures".to_owned(),
    };
    let result = harness
        .send(Request::new(RpcRequest::StorageWipeDevice(params)))
        .await
        .expect("清空应成功");
    let RpcResult::StorageOperation(outcome) = result else {
        panic!("期望 StorageOperation");
    };
    assert_eq!(outcome.target, stable_id);
    assert_eq!(outcome.steps.len(), 1);
    assert_eq!(
        harness.commands(),
        vec!["wipefs -a /dev/disk/by-id/ata-DATA1".to_owned()]
    );
    assert!(harness.audit().contains("storage.disk.wipe"));
}

#[tokio::test]
async fn full_zero_runs_wipefs_then_internal_zerofill() {
    let harness = harness();
    let stable_id = "/dev/disk/by-id/ata-DATA1".to_owned();
    let digest = storage_wipe_digest(&stable_id, "full-zero");
    let ticket = harness.ticket(OperationKind::DiskWipe, &stable_id, &digest);
    let params = StorageWipeDeviceParams {
        ticket,
        device: id("ata-DATA1"),
        level: "full-zero".to_owned(),
    };
    let result = harness
        .send(Request::new(RpcRequest::StorageWipeDevice(params)))
        .await
        .expect("full_zero 应被接受");
    assert!(matches!(
        result,
        ovonas_common::rpc::RpcResult::StorageOperation(_)
    ));
    assert_eq!(
        harness.commands(),
        vec![
            "wipefs -a /dev/disk/by-id/ata-DATA1".to_owned(),
            "ovonas-zerofill /dev/disk/by-id/ata-DATA1".to_owned(),
        ]
    );
}

#[tokio::test]
async fn failing_step_stops_the_sequence_and_audits_partial_progress() {
    let harness = harness_with(
        fixture(),
        vec![
            CommandOutput::success(),
            CommandOutput::failure(32, "mount: /mnt/tank: special device does not exist"),
        ],
    );
    let plan = CreatePoolPlan::new(
        "media",
        FilesystemKind::Ext4,
        vec![ovonas_storage::device::StableDeviceId::by_id("ata-DATA1")],
        "/mnt/tank",
        None,
    )
    .expect("plan");
    let target = storage_pool_target("media");
    let digest = operation_digest(OperationKind::StoragePoolCreate, &target, &plan.plan_json);
    let ticket = harness.ticket(OperationKind::StoragePoolCreate, &target, &digest);
    let params = StorageCreatePoolParams {
        ticket,
        name: "media".to_owned(),
        filesystem: StorageFilesystem::Ext4,
        devices: vec![id("ata-DATA1")],
        mount_path: "/mnt/tank".to_owned(),
        data_profile: None,
        metadata_profile: None,
        root_uid: None,
        root_gid: None,
    };
    let problem = expect_denied(
        harness
            .send(Request::new(RpcRequest::StorageCreatePool(params)))
            .await,
    );
    assert_eq!(problem.code, codes::STORAGE_COMMAND_FAILED);
    let detail = problem.detail.unwrap_or_default();
    assert!(detail.contains("第 2 条命令"), "{detail}");
    assert!(detail.contains("已完成 1 步"), "{detail}");
    // 第三步（blkid 探测）不能被调用。
    assert_eq!(harness.executor.call_count(), 2);

    let audit = harness.audit();
    assert!(audit.contains("\"phase\":\"done\""));
    assert!(audit.contains("storage.command_failed") || audit.contains("failure"));
}

// ---------------------------------------------------------------------------
// 导入 / 挂载 / 卸载 / scrub / 销毁
// ---------------------------------------------------------------------------

fn import_params(
    name: &str,
    fs_uuid: &str,
    devices: Vec<StorageDeviceId>,
    mount: &str,
) -> ImportPoolPlan {
    let devices = devices
        .into_iter()
        .map(|device| {
            ovonas_storage::device::StableDeviceId::new(stable_kind(device.kind), device.value)
        })
        .collect();
    ImportPoolPlan::new(name, FilesystemKind::Ext4, fs_uuid, devices, mount, None)
        .expect("import plan")
}

fn stable_kind(kind: ovonas_common::rpc::StorageIdKind) -> ovonas_storage::device::StableIdKind {
    match kind {
        ovonas_common::rpc::StorageIdKind::ById => ovonas_storage::device::StableIdKind::ById,
        ovonas_common::rpc::StorageIdKind::PartUuid => {
            ovonas_storage::device::StableIdKind::PartUuid
        }
        ovonas_common::rpc::StorageIdKind::Uuid => ovonas_storage::device::StableIdKind::Uuid,
    }
}

#[tokio::test]
async fn import_accepts_the_import_ticket_and_the_cli_create_compatibility_ticket() {
    let harness = harness();
    let fs_uuid = "11111111-2222-3333-4444-555555555555";
    let devices = vec![id("ata-OLD")];
    let plan = import_params("old", fs_uuid, devices.clone(), "/mnt/old");
    let target = storage_pool_target("old");

    // 1) 真实契约：storage.pool.import + 导入计划摘要。
    let import_digest =
        operation_digest(OperationKind::StoragePoolImport, &target, &plan.plan_json);
    let ticket = harness.ticket(OperationKind::StoragePoolImport, &target, &import_digest);
    let params = StorageImportPoolParams {
        ticket,
        name: "old".to_owned(),
        filesystem: StorageFilesystem::Ext4,
        fs_uuid: fs_uuid.to_owned(),
        devices: devices.clone(),
        mount_path: "/mnt/old".to_owned(),
        data_profile: None,
        metadata_profile: None,
        root_uid: None,
        root_gid: None,
    };
    let result = harness
        .send(Request::new(RpcRequest::StorageImportPool(params)))
        .await
        .expect("导入应成功");
    match result {
        RpcResult::StorageOperation(outcome) => {
            assert_eq!(outcome.operation, "storage.pool.import");
            assert_eq!(outcome.target, "pool/old");
        }
        other => panic!("期望 StorageOperation，实际 {other:?}"),
    }
    assert_eq!(
        harness.commands()[0],
        "blkid -o udev /dev/disk/by-id/ata-OLD"
    );

    // 2) 兼容：CLI 目前用 storage.pool.create 票据 + 创建计划摘要。
    let harness = self::harness();
    let create_plan = CreatePoolPlan::new(
        "old",
        FilesystemKind::Ext4,
        vec![ovonas_storage::device::StableDeviceId::by_id("ata-OLD")],
        "/mnt/old",
        None,
    )
    .expect("create plan");
    let create_digest = operation_digest(
        OperationKind::StoragePoolCreate,
        &target,
        &create_plan.plan_json,
    );
    let ticket = harness.ticket(OperationKind::StoragePoolCreate, &target, &create_digest);
    let params = StorageImportPoolParams {
        ticket,
        name: "old".to_owned(),
        filesystem: StorageFilesystem::Ext4,
        fs_uuid: fs_uuid.to_owned(),
        devices,
        mount_path: "/mnt/old".to_owned(),
        data_profile: None,
        metadata_profile: None,
        root_uid: None,
        root_gid: None,
    };
    assert!(
        harness
            .send(Request::new(RpcRequest::StorageImportPool(params)))
            .await
            .is_ok(),
        "创建票据必须能通过 import 分支（CLI 兼容）"
    );
}

#[tokio::test]
async fn import_rejects_a_filesystem_uuid_that_is_not_on_the_selected_device() {
    let harness = harness();
    let target = storage_pool_target("old");
    let plan = import_params(
        "old",
        "99999999-2222-3333-4444-555555555555",
        vec![id("ata-OLD")],
        "/mnt/old",
    );
    let digest = operation_digest(OperationKind::StoragePoolImport, &target, &plan.plan_json);
    let ticket = harness.ticket(OperationKind::StoragePoolImport, &target, &digest);
    let params = StorageImportPoolParams {
        ticket,
        name: "old".to_owned(),
        filesystem: StorageFilesystem::Ext4,
        fs_uuid: "99999999-2222-3333-4444-555555555555".to_owned(),
        devices: vec![id("ata-OLD")],
        mount_path: "/mnt/old".to_owned(),
        data_profile: None,
        metadata_profile: None,
        root_uid: None,
        root_gid: None,
    };
    let problem = expect_denied(
        harness
            .send(Request::new(RpcRequest::StorageImportPool(params)))
            .await,
    );
    assert_eq!(problem.code, codes::STORAGE_DEVICE_UNKNOWN);
    assert_eq!(harness.executor.call_count(), 0);
}

#[tokio::test]
async fn mount_and_unmount_use_pool_id_targets_and_check_mount_state() {
    let harness = harness();
    let pool_id = "22222222-2222-3333-4444-555555555555";
    let target = pool_id;
    let digest = storage_pool_action_digest(OperationKind::Mount, pool_id);

    // 挂载点已被占用 → 拒绝。
    let ticket = harness.ticket(OperationKind::Mount, target, &digest);
    let params = StorageMountParams {
        ticket,
        pool_id: pool_id.to_owned(),
        filesystem: StorageFilesystem::Ext4,
        fs_uuid: "11111111-2222-3333-4444-555555555555".to_owned(),
        mount_path: "/mnt/media".to_owned(),
        devices: vec![id("ata-OLD")],
    };
    let problem = expect_denied(
        harness
            .send(Request::new(RpcRequest::StorageMount(params)))
            .await,
    );
    assert_eq!(problem.code, codes::CONFLICT);

    // 正常挂载。
    let params = StorageMountParams {
        ticket: harness.ticket(OperationKind::Mount, target, &digest),
        pool_id: pool_id.to_owned(),
        filesystem: StorageFilesystem::Ext4,
        fs_uuid: "11111111-2222-3333-4444-555555555555".to_owned(),
        mount_path: "/mnt/old".to_owned(),
        devices: vec![id("ata-OLD")],
    };
    assert!(
        harness
            .send(Request::new(RpcRequest::StorageMount(params)))
            .await
            .is_ok()
    );
    assert_eq!(
        harness.commands(),
        vec!["mount -t ext4 -o noatime UUID=11111111-2222-3333-4444-555555555555 /mnt/old"]
    );

    // 卸载一个没挂载的路径 → 冲突。
    let unmount_digest = storage_pool_action_digest(OperationKind::Unmount, pool_id);
    let params = StorageUnmountParams {
        ticket: harness.ticket(OperationKind::Unmount, target, &unmount_digest),
        pool_id: pool_id.to_owned(),
        pool_name: "old".to_owned(),
        fs_uuid: "11111111-2222-3333-4444-555555555555".to_owned(),
        mount_path: "/mnt/old".to_owned(),
    };
    let problem = expect_denied(
        harness
            .send(Request::new(RpcRequest::StorageUnmount(params)))
            .await,
    );
    assert_eq!(problem.code, codes::CONFLICT);

    // 卸载 /mnt/media：文件系统 UUID 与记录不符 → 拒绝（防止误卸别人的挂载）。
    let params = StorageUnmountParams {
        ticket: harness.ticket(OperationKind::Unmount, target, &unmount_digest),
        pool_id: pool_id.to_owned(),
        pool_name: "media".to_owned(),
        fs_uuid: "11111111-2222-3333-4444-555555555555".to_owned(),
        mount_path: "/mnt/media".to_owned(),
    };
    let problem = expect_denied(
        harness
            .send(Request::new(RpcRequest::StorageUnmount(params)))
            .await,
    );
    assert_eq!(problem.code, codes::STORAGE_DEVICE_BUSY);
}

#[tokio::test]
async fn scrub_requires_a_mounted_btrfs_pool() {
    let harness = harness_with(fixture(), vec![CommandOutput::success()]);
    let pool_id = "22222222-2222-3333-4444-555555555555";
    let digest = storage_pool_action_digest(OperationKind::FilesystemCheck, pool_id);
    let params = StorageScrubParams {
        ticket: harness.ticket(OperationKind::FilesystemCheck, pool_id, &digest),
        pool_id: pool_id.to_owned(),
        fs_uuid: "11111111-2222-3333-4444-555555555555".to_owned(),
        mount_path: "/mnt/media".to_owned(),
    };
    // /mnt/media 上挂的是 ext4，不是 btrfs。
    let problem = expect_denied(
        harness
            .send(Request::new(RpcRequest::StorageScrub(params)))
            .await,
    );
    assert_eq!(problem.code, codes::STORAGE_DEVICE_BUSY);

    // 构造一个已挂载的 btrfs 池。
    let host = fixture()
        .file(
            "proc/self/mountinfo",
            "\
30 20 259:2 / / rw,relatime shared:1 - ext4 /dev/nvme0n1p2 rw
31 30 8:49 / /mnt/media rw,relatime shared:3 - btrfs /dev/sdd1 rw
",
        )
        .link(
            "dev/disk/by-uuid/33333333-2222-3333-4444-555555555555",
            "../../sdd1",
        );
    let harness = harness_with(host, vec![CommandOutput::success()]);
    let params = StorageScrubParams {
        ticket: harness.ticket(OperationKind::FilesystemCheck, pool_id, &digest),
        pool_id: pool_id.to_owned(),
        fs_uuid: "33333333-2222-3333-4444-555555555555".to_owned(),
        mount_path: "/mnt/media".to_owned(),
    };
    assert!(
        harness
            .send(Request::new(RpcRequest::StorageScrub(params)))
            .await
            .is_ok()
    );
    assert_eq!(harness.commands(), vec!["btrfs scrub start -B /mnt/media"]);
}

#[tokio::test]
async fn destroy_unmounts_then_wipes_and_skips_missing_members() {
    let pool_id = "22222222-2222-3333-4444-555555555555";
    let name = "media";
    let fs_uuid = "11111111-2222-3333-4444-555555555555";
    let harness = harness_with(fixture(), vec![CommandOutput::success()]);
    let digest = storage_pool_destroy_digest(pool_id, name);
    let params = StorageDestroyPoolParams {
        ticket: harness.ticket(OperationKind::StoragePoolDestroy, pool_id, &digest),
        pool_id: pool_id.to_owned(),
        name: name.to_owned(),
        filesystem: StorageFilesystem::Ext4,
        fs_uuid: fs_uuid.to_owned(),
        // 一个在场、一个已消失：只擦在场的，缺失的步骤标记为 skipped。
        devices: vec![id("ata-OLD"), id("ata-GONE")],
        mount_path: "/mnt/old".to_owned(),
    };
    let result = harness
        .send(Request::new(RpcRequest::StorageDestroyPool(params)))
        .await
        .expect("销毁应成功");
    let RpcResult::StorageOperation(outcome) = result else {
        panic!("期望 StorageOperation");
    };
    assert_eq!(outcome.operation, "storage.pool.destroy");
    assert_eq!(outcome.steps.len(), 3);
    assert_eq!(outcome.steps[0].status, "skipped", "未挂载时跳过 umount");
    assert_eq!(outcome.steps[1].status, "success");
    assert_eq!(outcome.steps[2].status, "skipped", "缺失设备跳过 wipefs");
    assert_eq!(
        harness.commands(),
        vec!["wipefs -a /dev/disk/by-id/ata-OLD"]
    );
}

#[tokio::test]
async fn destroy_action_plan_is_used_for_the_digest_not_the_execution_plan() {
    let pool_id = "22222222-2222-3333-4444-555555555555";
    let name = "media";
    let harness = harness();
    // 用"卸载"的摘要申请销毁票据 → 必须被拒绝（动作不能串用）。
    let unmount_digest = storage_pool_action_digest(OperationKind::Unmount, pool_id);
    let params = StorageDestroyPoolParams {
        ticket: harness.ticket(OperationKind::StoragePoolDestroy, pool_id, &unmount_digest),
        pool_id: pool_id.to_owned(),
        name: name.to_owned(),
        filesystem: StorageFilesystem::Ext4,
        fs_uuid: "11111111-2222-3333-4444-555555555555".to_owned(),
        devices: vec![id("ata-OLD")],
        mount_path: "/mnt/old".to_owned(),
    };
    let problem = expect_denied(
        harness
            .send(Request::new(RpcRequest::StorageDestroyPool(params)))
            .await,
    );
    assert_eq!(problem.code, codes::RPC_TARGET_MISMATCH);
    assert_eq!(harness.executor.call_count(), 0);
}

#[tokio::test]
async fn plan_json_sent_by_core_must_match_the_rebuilt_plan() {
    // 同一规格、不同挂载点 → 摘要必须不同，Helper 不能接受换过参数的计划。
    let harness = harness();
    let plan = CreatePoolPlan::new(
        "media",
        FilesystemKind::Ext4,
        vec![ovonas_storage::device::StableDeviceId::by_id("ata-DATA1")],
        "/mnt/tank",
        None,
    )
    .expect("plan");
    let target = storage_pool_target("media");
    let digest = operation_digest(OperationKind::StoragePoolCreate, &target, &plan.plan_json);
    let ticket = harness.ticket(OperationKind::StoragePoolCreate, &target, &digest);
    // 票据按 /mnt/tank 签发，请求改成了 /mnt/other。
    let params = StorageCreatePoolParams {
        ticket,
        name: "media".to_owned(),
        filesystem: StorageFilesystem::Ext4,
        devices: vec![id("ata-DATA1")],
        mount_path: "/mnt/other".to_owned(),
        data_profile: None,
        metadata_profile: None,
        root_uid: None,
        root_gid: None,
    };
    let problem = expect_denied(
        harness
            .send(Request::new(RpcRequest::StorageCreatePool(params)))
            .await,
    );
    assert_eq!(problem.code, codes::RPC_TARGET_MISMATCH);
    assert_eq!(harness.executor.call_count(), 0);
}

#[tokio::test]
async fn stored_audit_never_contains_ticket_material() {
    let harness = harness();
    let pool_id = "22222222-2222-3333-4444-555555555555";
    let digest = storage_pool_action_digest(OperationKind::Mount, pool_id);
    let ticket = harness.ticket(OperationKind::Mount, pool_id, &digest);
    let token_prefix: String = ticket.token.as_str().chars().take(24).collect();
    let params = StorageMountParams {
        ticket,
        pool_id: pool_id.to_owned(),
        filesystem: StorageFilesystem::Ext4,
        fs_uuid: "11111111-2222-3333-4444-555555555555".to_owned(),
        mount_path: "/mnt/old".to_owned(),
        devices: vec![id("ata-OLD")],
    };
    assert!(
        harness
            .send(Request::new(RpcRequest::StorageMount(params)))
            .await
            .is_ok()
    );
    let audit = harness.audit();
    assert!(!token_prefix.is_empty());
    assert!(!audit.contains(&token_prefix), "审计不得包含票据明文");
    // 计划与摘要仍然可追溯。
    assert!(audit.contains("storage.mount"));
}

#[tokio::test]
async fn partition_disk_runs_sfdisk_with_gpt_script() {
    let harness = harness();
    let stable_id = "/dev/disk/by-id/ata-DATA1".to_owned();
    let digest = storage_partition_digest(&stable_id);
    let ticket = harness.ticket(OperationKind::StorageDiskPartition, &stable_id, &digest);
    let result = harness
        .send(Request::new(RpcRequest::StorageDiskPartition(
            StoragePartitionDiskParams {
                ticket,
                device: id("ata-DATA1"),
            },
        )))
        .await
        .expect("分区任务应被接受");
    assert!(matches!(result, RpcResult::StorageOperation(_)));
    assert_eq!(
        harness.commands(),
        vec!["sfdisk --wipe always --wipe-partitions always /dev/disk/by-id/ata-DATA1".to_owned()]
    );
}

#[tokio::test]
async fn auto_mount_is_ticketless_but_validates_uuid_and_is_idempotent() {
    let harness = harness_with(fixture(), vec![CommandOutput::success()]);
    let pool_id = "22222222-2222-3333-4444-555555555555";
    let params = StorageAutoMountParams {
        pool_id: pool_id.to_owned(),
        pool_name: "old".to_owned(),
        filesystem: StorageFilesystem::Ext4,
        fs_uuid: "11111111-2222-3333-4444-555555555555".to_owned(),
        mount_path: "/mnt/old".to_owned(),
        devices: vec![id("ata-OLD")],
    };
    assert!(
        harness
            .send(Request::new(RpcRequest::StorageAutoMount(params.clone())))
            .await
            .is_ok()
    );
    assert_eq!(
        harness.commands(),
        vec!["mount -t ext4 -o noatime UUID=11111111-2222-3333-4444-555555555555 /mnt/old"]
    );
    assert!(harness.audit().contains("auto_mount"));

    // 已经挂载同一文件系统时幂等成功，不再执行 mount。
    let host = fixture().file(
        "proc/self/mountinfo",
        "\
30 20 259:2 / / rw,relatime shared:1 - ext4 /dev/nvme0n1p2 rw
31 30 259:3 / /boot rw,relatime shared:2 - ext4 /dev/nvme0n1p1 rw
32 30 8:49 / /mnt/old rw,relatime shared:3 - ext4 /dev/sdc rw
",
    );
    let harness = harness_with(host, Vec::new());
    assert!(
        harness
            .send(Request::new(RpcRequest::StorageAutoMount(params)))
            .await
            .is_ok()
    );
    assert!(harness.commands().is_empty());
}

#[tokio::test]
async fn destroy_allows_pool_mounted_at_its_own_mount_path() {
    let host = fixture().file(
        "proc/self/mountinfo",
        "\
30 20 259:2 / / rw,relatime shared:1 - ext4 /dev/nvme0n1p2 rw
31 30 259:3 / /boot rw,relatime shared:2 - ext4 /dev/nvme0n1p1 rw
32 30 8:49 / /mnt/old rw,relatime shared:3 - ext4 /dev/sdc rw
",
    );
    let harness = harness_with(
        host,
        vec![CommandOutput::success(), CommandOutput::success()],
    );
    let pool_id = "22222222-2222-3333-4444-555555555555";
    let name = "old";
    let digest = storage_pool_destroy_digest(pool_id, name);
    let params = StorageDestroyPoolParams {
        ticket: harness.ticket(OperationKind::StoragePoolDestroy, pool_id, &digest),
        pool_id: pool_id.to_owned(),
        name: name.to_owned(),
        filesystem: StorageFilesystem::Ext4,
        fs_uuid: "11111111-2222-3333-4444-555555555555".to_owned(),
        devices: vec![id("ata-OLD")],
        mount_path: "/mnt/old".to_owned(),
    };
    let result = harness
        .send(Request::new(RpcRequest::StorageDestroyPool(params)))
        .await
        .expect("已挂载在池自身挂载点的销毁应成功");
    let RpcResult::StorageOperation(outcome) = result else {
        panic!("期望 StorageOperation");
    };
    assert_eq!(outcome.steps.len(), 2);
    assert_eq!(outcome.steps[0].status, "success");
    assert_eq!(outcome.steps[1].status, "success");
    assert_eq!(
        harness.commands(),
        vec!["umount /mnt/old", "wipefs -a /dev/disk/by-id/ata-OLD"]
    );
}

#[tokio::test]
async fn destroy_rejects_member_mounted_at_another_mount_path() {
    let host = fixture().file(
        "proc/self/mountinfo",
        "\
30 20 259:2 / / rw,relatime shared:1 - ext4 /dev/nvme0n1p2 rw
31 30 259:3 / /boot rw,relatime shared:2 - ext4 /dev/nvme0n1p1 rw
32 30 8:49 / /mnt/other rw,relatime shared:3 - ext4 /dev/sdc rw
",
    );
    let harness = harness_with(host, vec![]);
    let pool_id = "22222222-2222-3333-4444-555555555555";
    let name = "old";
    let digest = storage_pool_destroy_digest(pool_id, name);
    let params = StorageDestroyPoolParams {
        ticket: harness.ticket(OperationKind::StoragePoolDestroy, pool_id, &digest),
        pool_id: pool_id.to_owned(),
        name: name.to_owned(),
        filesystem: StorageFilesystem::Ext4,
        fs_uuid: "11111111-2222-3333-4444-555555555555".to_owned(),
        devices: vec![id("ata-OLD")],
        mount_path: "/mnt/old".to_owned(),
    };
    let problem = expect_denied(
        harness
            .send(Request::new(RpcRequest::StorageDestroyPool(params)))
            .await,
    );
    assert_eq!(problem.code, codes::STORAGE_DEVICE_BUSY);
}
