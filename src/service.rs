//! RPC 白名单分发。
//!
//! 当前白名单：`Ping` / `GetSystemInfo` / `VerifyPassword` / `ConsumeTicket`，
//! 加上 P1 的只读方法 `GetSystemMetrics` / `GetNetworkInfo` / `GetServiceStatus` /
//! `CheckDependencies`。高危业务方法（存储、应用、文件）在 P2/P4 追加，
//! 且必须携带一次性授权。每个方法（包括只读方法）都会写 Helper 侧审计。

use std::os::fd::AsFd;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Instant;

use chrono::Utc;
use nix::unistd::{Gid, Group, Uid, User};
use ovonas_common::audit::{Actor, AuditEvent, AuditOutcome, AuditSource};
use ovonas_common::error::{Problem, codes};
use ovonas_common::ids::{PoolId, RequestId};
use ovonas_common::rpc::{
    CheckDependenciesParams, ConsumeTicketParams, FileIdentity, GetNetworkInfoParams,
    GetServiceStatusParams, GetSystemInfoParams, GetSystemMetricsParams, IdentityListParams,
    IdentityOperationResult, IdentityPutParams, IdentityRemoveParams, LinuxUserDeleteParams,
    LinuxUserEnsureParams, LinuxUserIdsResult, LinuxUserNextIdsParams, LinuxUserResult,
    LinuxUserSyncParams, OperationKind, PingParams, Pong, Request, Response, RpcRequest, RpcResult,
    SetupTokenResult, SetupTokenVerifyParams, StorageAutoMountParams, StorageAutoUnmountParams,
    StorageBtrfsDeviceAddParams, StorageCreatePoolParams, StorageDestroyPoolParams,
    StorageImportPoolParams, StorageListDevicesParams, StorageMountParams, StorageOperationOutcome,
    StoragePartitionDiskParams, StorageScrubParams, StorageUnmountParams, StorageWipeDeviceParams,
    TicketAccepted, TicketGrant, TicketUse, UserAuthResult, UserAuthenticateParams,
    UserPasswordResult, UserSetPasswordParams, VerifyPasswordParams, operation_digest,
    storage_btrfs_device_add_plan, storage_partition_plan, storage_partition_target,
    storage_pool_action_digest, storage_pool_action_plan, storage_pool_destroy_digest,
    storage_pool_destroy_plan, storage_pool_id_target, storage_pool_target, storage_wipe_digest,
    storage_wipe_plan, user_identity_digest,
};
use ovonas_rpc::{PasswordVerifier, TicketSigner, VerifyError};
use ovonas_storage::CommandSpec;
use ovonas_storage::host::{HostFs, RealHost};
use ovonas_storage::pool::{
    CreatePoolPlan, DestroyPoolPlan, ImportPoolPlan, MountPlan, PartitionPlan, ScrubPlan,
    UnmountPlan, WipePlan,
};
use zeroize::Zeroize;

use crate::audit::AuditLog;
use crate::commands::{CommandExecutor, RealExecutor, validate_commands};
use crate::files::{self, FileSessions};
use crate::identity::IdentityMap;
use crate::nfs::{self, NfsSettings};
use crate::smb::{self, SmbSettings};
use crate::storage::{
    self, DEFAULT_TIMEOUT, PlannedOperation, SkipRules, WIPE_TIMEOUT, ensure_device_unlocked,
    ensure_fs_uuid_present, ensure_mount_point_present, ensure_mounted_fs_matches,
};
use crate::throttle::{AuthThrottle, ThrottleDecision};

/// Helper 进程内状态。
pub struct HelperState {
    pub verifier: Arc<dyn PasswordVerifier>,
    pub tickets: TicketSigner,
    pub audit: AuditLog,
    /// 二次认证失败限流（与 Core 登录同参数，见 `[auth]`）。
    pub throttle: AuthThrottle,
    pub started_at: Instant,
    /// 受控命令执行器：生产用 [`RealExecutor`]，测试注入 `RecordingExecutor`。
    pub executor: Arc<dyn CommandExecutor>,
    /// 只读宿主机视图：生产用 [`RealHost`]，测试注入内存 fixture。
    pub host: Arc<dyn HostFs + Send + Sync>,
    /// 文件传输会话（上传/下载分块）。
    pub files: Arc<FileSessions>,
    /// Helper 自己持有的 user_id → 宿主机 UID/GID 映射。
    pub identity: Arc<IdentityMap>,
    /// Samba include 文件参数。
    pub smb: SmbSettings,
    /// NFS exports 文件参数。
    pub nfs: NfsSettings,
    /// `config.toml` 路径（设置写回由 Helper 以 root 完成）。
    pub config_path: std::path::PathBuf,
    /// 用户态 Podman 路径（按映射 Linux 用户隔离）。
    pub runtime: crate::runtime::RuntimeSettings,
    /// 网络配置目录、commit-confirm 快照与 sysctl 路径。
    pub network: crate::network_config::NetworkSettings,
}

impl HelperState {
    /// 生产环境的默认执行器与宿主机视图。
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn with_system(
        verifier: Arc<dyn PasswordVerifier>,
        tickets: TicketSigner,
        audit: AuditLog,
        throttle: AuthThrottle,
        identity: IdentityMap,
        smb: SmbSettings,
        nfs: NfsSettings,
        config_path: std::path::PathBuf,
        runtime: crate::runtime::RuntimeSettings,
    ) -> Self {
        Self {
            verifier,
            tickets,
            audit,
            throttle,
            started_at: Instant::now(),
            executor: Arc::new(RealExecutor::new()),
            host: Arc::new(RealHost::new()),
            files: Arc::new(FileSessions::default()),
            identity: Arc::new(identity),
            smb,
            nfs,
            config_path,
            runtime,
            network: crate::network_config::NetworkSettings::default(),
        }
    }

    /// 替换网络配置路径（测试或安装期自定义配置）。
    #[must_use]
    pub fn with_network_settings(
        mut self,
        network: crate::network_config::NetworkSettings,
    ) -> Self {
        self.network = network;
        self
    }
}

impl std::fmt::Debug for HelperState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HelperState")
            .field("tickets", &"TicketSigner")
            .field("audit", &self.audit)
            .finish_non_exhaustive()
    }
}

/// 分发入口。
pub async fn dispatch(state: Arc<HelperState>, request: Request) -> Response {
    let request_id = request.id();
    let method = request.body.method();

    let result = match request.body {
        RpcRequest::Ping(params) => Ok(RpcResult::Pong(pong(&state, params))),
        RpcRequest::GetSystemInfo(params) => Ok(RpcResult::SystemInfo(system_info(&state, params))),
        RpcRequest::VerifyPassword(params) => verify_password(&state, params, request_id).await,
        RpcRequest::ConsumeTicket(params) => consume_ticket(&state, params, request_id),
        RpcRequest::GetSystemMetrics(params) => {
            get_system_metrics(&state, params, request_id).await
        }
        RpcRequest::GetNetworkInfo(params) => get_network_info(&state, params, request_id).await,
        RpcRequest::NetworkConfigure(params) => network_configure(&state, params, request_id).await,
        RpcRequest::NetworkConfirm(params) => network_confirm(&state, params, request_id),
        RpcRequest::NetworkRollback(params) => network_rollback(&state, params, request_id).await,
        RpcRequest::GetServiceStatus(params) => {
            get_service_status(&state, params, request_id).await
        }
        RpcRequest::CheckDependencies(params) => {
            check_dependencies(&state, params, request_id).await
        }
        RpcRequest::IdentityPut(params) => identity_put(&state, params, request_id),
        RpcRequest::IdentityRemove(params) => identity_remove(&state, params, request_id),
        RpcRequest::IdentityList(params) => identity_list(&state, params, request_id),
        RpcRequest::UserAuthenticate(params) => user_authenticate(&state, params, request_id).await,
        RpcRequest::UserSetPassword(params) => user_set_password(&state, params, request_id).await,
        RpcRequest::LinuxUserEnsure(params) => linux_user_ensure(&state, params, request_id).await,
        RpcRequest::LinuxUserSync(params) => linux_user_sync(&state, params, request_id).await,
        RpcRequest::LinuxUserDelete(params) => linux_user_delete(&state, params, request_id).await,
        RpcRequest::LinuxUserNextIds(params) => {
            linux_user_next_ids(&state, params, request_id).await
        }
        RpcRequest::SetupTokenVerify(params) => setup_token_verify(&state, params, request_id),
        RpcRequest::SmbApply(params) => smb_apply(&state, params, request_id).await,
        RpcRequest::NfsApply(params) => nfs_apply(&state, params, request_id).await,
        RpcRequest::SmbSetPassword(params) => smb_set_password(&state, params, request_id).await,
        RpcRequest::ConfigPatch(params) => config_patch(&state, params, request_id).await,
        RpcRequest::GetRuntimeStatus(params) => {
            get_runtime_status(&state, params, request_id).await
        }
        RpcRequest::RuntimeListContainers(params) => {
            list_containers(&state, params, request_id).await
        }
        RpcRequest::RuntimeContainerLogs(params) => {
            container_logs(&state, params, request_id).await
        }
        RpcRequest::RuntimeContainerAction(params) => {
            container_action(&state, params, request_id).await
        }
        RpcRequest::RuntimeListImages(params) => {
            runtime_list_images(&state, params, request_id).await
        }
        RpcRequest::RuntimeImageRemove(params) => {
            runtime_image_remove(&state, params, request_id).await
        }
        RpcRequest::RuntimeContainerCreate(params) => {
            runtime_container_create(&state, params, request_id).await
        }
        RpcRequest::RuntimeImagePull(params) => {
            runtime_image_pull(&state, params, request_id).await
        }
        RpcRequest::RuntimeComposeList(params) => {
            runtime_compose_list(&state, params, request_id).await
        }
        RpcRequest::RuntimeComposeAction(params) => {
            runtime_compose_action(&state, params, request_id).await
        }
        RpcRequest::AppInstall(params) => {
            app_deploy(&state, params, request_id, AppDispatchAction::Install).await
        }
        RpcRequest::AppUpdate(params) => {
            app_deploy(&state, params, request_id, AppDispatchAction::Update).await
        }
        RpcRequest::AppUninstall(params) => app_uninstall(&state, params, request_id).await,
        RpcRequest::RuntimeNetworkList(params) => {
            runtime_network_list(&state, params, request_id).await
        }
        RpcRequest::RuntimeNetworkAction(params) => {
            runtime_network_action(&state, params, request_id).await
        }
        RpcRequest::RuntimePreferencesGet(params) => {
            runtime_preferences_get(&state, params, request_id).await
        }
        RpcRequest::RuntimePreferencesSetMirrors(params) => {
            runtime_preferences_set_mirrors(&state, params, request_id).await
        }
        RpcRequest::RuntimePreferencesSetProxy(params) => {
            runtime_preferences_set_proxy(&state, params, request_id).await
        }
        RpcRequest::RuntimePreferencesSetService(params) => {
            runtime_preferences_set_service(&state, params, request_id).await
        }
        RpcRequest::RuntimePreferencesSetStorage(params) => {
            runtime_preferences_set_storage(&state, params, request_id).await
        }
        RpcRequest::RuntimeAutostart(params) => runtime_autostart(&state, params, request_id).await,
        RpcRequest::StorageListDevices(params) => {
            list_storage_devices(&state, params, request_id).await
        }
        RpcRequest::StorageCreatePool(params) => create_pool(&state, params, request_id).await,
        RpcRequest::StorageImportPool(params) => import_pool(&state, params, request_id).await,
        RpcRequest::StorageMount(params) => mount_pool(&state, params, request_id).await,
        RpcRequest::StorageUnmount(params) => unmount_pool(&state, params, request_id).await,
        RpcRequest::StorageAutoUnmount(params) => {
            auto_unmount_pool(&state, params, request_id).await
        }
        RpcRequest::StorageAutoMount(params) => auto_mount_pool(&state, params, request_id).await,
        RpcRequest::StorageScrub(params) => scrub_pool(&state, params, request_id).await,
        RpcRequest::StorageBtrfsDeviceAdd(params) => {
            btrfs_device_add(&state, params, request_id).await
        }
        RpcRequest::StorageDestroyPool(params) => destroy_pool(&state, params, request_id).await,
        RpcRequest::StorageWipeDevice(params) => wipe_device(&state, params, request_id).await,
        RpcRequest::StorageDiskPartition(params) => {
            partition_disk(&state, params, request_id).await
        }
        RpcRequest::FileList(mut params) => {
            if let Err(response) =
                resolve_or_deny(&state, &mut params.identity, request_id, "file_list")
            {
                return *response;
            }
            let detail = serde_json::json!({ "pool": params.pool_id, "path": params.path });
            run_file(&state, request_id, "file_list", Some(detail), move || {
                files::list(params)
            })
            .await
        }
        RpcRequest::FileStat(mut params) => {
            if let Err(response) =
                resolve_or_deny(&state, &mut params.identity, request_id, "file_stat")
            {
                return *response;
            }
            let detail = serde_json::json!({ "pool": params.pool_id, "path": params.path });
            run_file(&state, request_id, "file_stat", Some(detail), move || {
                files::stat(params)
            })
            .await
        }
        RpcRequest::FileMkdir(mut params) => {
            if let Err(response) =
                resolve_or_deny(&state, &mut params.identity, request_id, "file_mkdir")
            {
                return *response;
            }
            let detail = serde_json::json!({
                "pool": params.pool_id,
                "parent": params.parent,
                "name": params.name
            });
            run_file(&state, request_id, "file_mkdir", Some(detail), move || {
                files::mkdir(params)
            })
            .await
        }
        RpcRequest::FileDelete(params) => delete_file(&state, params, request_id).await,
        RpcRequest::FileTrash(mut params) => {
            if let Err(response) =
                resolve_or_deny(&state, &mut params.identity, request_id, "file_trash")
            {
                return *response;
            }
            let detail = serde_json::json!({ "pool": params.pool_id, "path": params.path });
            run_file(&state, request_id, "file_trash", Some(detail), move || {
                files::trash(params)
            })
            .await
        }
        RpcRequest::FileTrashList(mut params) => {
            if let Err(response) =
                resolve_or_deny(&state, &mut params.identity, request_id, "file_trash_list")
            {
                return *response;
            }
            let detail = serde_json::json!({ "pool": params.pool_id });
            run_file(
                &state,
                request_id,
                "file_trash_list",
                Some(detail),
                move || files::trash_list(params),
            )
            .await
        }
        RpcRequest::FileTrashRestore(mut params) => {
            if let Err(response) = resolve_or_deny(
                &state,
                &mut params.identity,
                request_id,
                "file_trash_restore",
            ) {
                return *response;
            }
            let detail = serde_json::json!({
                "pool": params.pool_id,
                "trashed_name": params.trashed_name,
            });
            run_file(
                &state,
                request_id,
                "file_trash_restore",
                Some(detail),
                move || files::trash_restore(params),
            )
            .await
        }
        RpcRequest::FileTrashPurge(mut params) => {
            if let Err(response) =
                resolve_or_deny(&state, &mut params.identity, request_id, "file_trash_purge")
            {
                return *response;
            }
            let target =
                ovonas_common::rpc::file_trash_purge_target(&params.pool_id, &params.trashed_name);
            let digest =
                ovonas_common::rpc::file_trash_purge_digest(&params.pool_id, &params.trashed_name);
            let detail = serde_json::json!({
                "pool": params.pool_id,
                "trashed_name": params.trashed_name,
            });
            match verify_file_purge_ticket(
                &state,
                request_id,
                "file_trash_purge",
                &params.ticket,
                &target,
                &digest,
                &detail,
            ) {
                Ok(()) => {
                    run_file(
                        &state,
                        request_id,
                        "file_trash_purge",
                        Some(detail),
                        move || files::trash_purge(params),
                    )
                    .await
                }
                Err(problem) => Err(problem),
            }
        }
        RpcRequest::FileTrashEmpty(mut params) => {
            if let Err(response) =
                resolve_or_deny(&state, &mut params.identity, request_id, "file_trash_empty")
            {
                return *response;
            }
            let target = ovonas_common::rpc::file_trash_empty_target(&params.pool_id);
            let digest = ovonas_common::rpc::file_trash_empty_digest(&params.pool_id);
            let detail = serde_json::json!({ "pool": params.pool_id });
            match verify_file_purge_ticket(
                &state,
                request_id,
                "file_trash_empty",
                &params.ticket,
                &target,
                &digest,
                &detail,
            ) {
                Ok(()) => {
                    run_file(
                        &state,
                        request_id,
                        "file_trash_empty",
                        Some(detail),
                        move || files::trash_empty(params),
                    )
                    .await
                }
                Err(problem) => Err(problem),
            }
        }
        RpcRequest::FilePurge(mut params) => {
            if let Err(response) =
                resolve_or_deny(&state, &mut params.identity, request_id, "file_purge")
            {
                return *response;
            }
            let target = ovonas_common::rpc::file_purge_target(&params.pool_id, &params.path);
            let digest = ovonas_common::rpc::file_purge_digest(&params.pool_id, &params.path);
            let detail = serde_json::json!({
                "pool": params.pool_id,
                "path": params.path,
            });
            match verify_file_purge_ticket(
                &state,
                request_id,
                "file_purge",
                &params.ticket,
                &target,
                &digest,
                &detail,
            ) {
                Ok(()) => {
                    run_file(&state, request_id, "file_purge", Some(detail), move || {
                        files::purge_path(params)
                    })
                    .await
                }
                Err(problem) => Err(problem),
            }
        }
        RpcRequest::FilePurgeBatch(mut params) => {
            if let Err(response) =
                resolve_or_deny(&state, &mut params.identity, request_id, "file_purge_batch")
            {
                return *response;
            }
            let pairs: Vec<(String, String)> = params
                .items
                .iter()
                .map(|item| (item.pool_id.clone(), item.path.clone()))
                .collect();
            let target = ovonas_common::rpc::file_purge_batch_target();
            let digest = ovonas_common::rpc::file_purge_batch_digest(&pairs);
            if let Err(problem) = files::validate_purge_batch(&params) {
                audit_rpc(
                    &state,
                    request_id,
                    "file_purge_batch",
                    AuditOutcome::Denied,
                    Some(serde_json::json!({ "code": problem.code })),
                );
                return Response::denied(request_id, problem.with_trace(request_id.to_string()));
            }
            let detail = serde_json::json!({
                "items": params.items.len(),
            });
            match verify_file_purge_ticket(
                &state,
                request_id,
                "file_purge_batch",
                &params.ticket,
                &target,
                &digest,
                &detail,
            ) {
                Ok(()) => {
                    run_file(
                        &state,
                        request_id,
                        "file_purge_batch",
                        Some(detail),
                        move || files::purge_batch(params),
                    )
                    .await
                }
                Err(problem) => Err(problem),
            }
        }
        RpcRequest::FileWriteOpen(mut params) => {
            if let Err(response) =
                resolve_or_deny(&state, &mut params.identity, request_id, "file_write_open")
            {
                return *response;
            }
            let detail = serde_json::json!({ "pool": params.pool_id, "path": params.path });
            let sessions = Arc::clone(&state.files);
            run_file(
                &state,
                request_id,
                "file_write_open",
                Some(detail),
                move || files::write_open(params, &sessions),
            )
            .await
        }
        RpcRequest::FileWriteChunk(params) => {
            let sessions = Arc::clone(&state.files);
            run_file(&state, request_id, "file_write_chunk", None, move || {
                files::write_chunk(params, &sessions)
            })
            .await
        }
        RpcRequest::FileWriteClose(params) => {
            let sessions = Arc::clone(&state.files);
            run_file(&state, request_id, "file_write_close", None, move || {
                files::write_close(params, &sessions)
            })
            .await
        }
        RpcRequest::FileWriteAbort(params) => {
            let sessions = Arc::clone(&state.files);
            run_file(&state, request_id, "file_write_abort", None, move || {
                files::write_abort(params, &sessions)
            })
            .await
        }
        RpcRequest::FileReadOpen(mut params) => {
            if let Err(response) =
                resolve_or_deny(&state, &mut params.identity, request_id, "file_read_open")
            {
                return *response;
            }
            let detail = serde_json::json!({ "pool": params.pool_id, "path": params.path });
            let sessions = Arc::clone(&state.files);
            run_file(
                &state,
                request_id,
                "file_read_open",
                Some(detail),
                move || files::read_open(params, &sessions),
            )
            .await
        }
        RpcRequest::FileReadChunk(params) => {
            let sessions = Arc::clone(&state.files);
            run_file(&state, request_id, "file_read_chunk", None, move || {
                files::read_chunk(params, &sessions)
            })
            .await
        }
        RpcRequest::FileReadClose(params) => {
            let sessions = Arc::clone(&state.files);
            run_file(&state, request_id, "file_read_close", None, move || {
                files::read_close(params, &sessions)
            })
            .await
        }
        RpcRequest::FileRename(mut params) => {
            if let Err(response) =
                resolve_or_deny(&state, &mut params.identity, request_id, "file_rename")
            {
                return *response;
            }
            let detail = serde_json::json!({
                "pool": params.pool_id,
                "from": params.from,
                "to": params.to,
            });
            run_file(&state, request_id, "file_rename", Some(detail), move || {
                files::rename(params)
            })
            .await
        }
    };

    match result {
        Ok(result) => Response::ok(request_id, result),
        Err(problem) => {
            tracing::warn!(method, code = %problem.code, "RPC 被拒绝");
            Response::denied(request_id, problem.with_trace(request_id.to_string()))
        }
    }
}

/// 写一条 RPC 审计（只读方法也写，便于回答"谁在何时读取了什么"）。
async fn partition_disk(
    state: &HelperState,
    params: StoragePartitionDiskParams,
    request_id: RequestId,
) -> Result<RpcResult, Problem> {
    let device = storage::parse_device(&params.device)?;
    let plan = PartitionPlan::new(device.clone()).map_err(storage_problem)?;
    let stable_path = params.device.as_path();
    let target = storage_partition_target(&stable_path);
    let planned = PlannedOperation::new(
        OperationKind::StorageDiskPartition,
        target,
        storage_partition_plan(&stable_path),
        plan.steps.clone(),
        DEFAULT_TIMEOUT,
    )
    .with_context(serde_json::json!({
        "device": stable_path,
    }));
    debug_assert_eq!(
        planned.digest,
        ovonas_common::rpc::storage_partition_digest(&stable_path)
    );

    let verify: VerifyFn = Box::new(move |scan, host| {
        storage::ensure_destructive_target(scan, host, &device)?;
        Ok(SkipRules::default())
    });

    run_high_risk(
        state,
        request_id,
        &params.ticket,
        planned,
        Vec::new(),
        verify,
        None,
    )
    .await
}

fn audit_rpc(
    state: &HelperState,
    request_id: ovonas_common::ids::RequestId,
    method: &str,
    outcome: AuditOutcome,
    detail: Option<serde_json::Value>,
) {
    let mut event = AuditEvent::new(
        AuditSource::Helper,
        Actor::system(),
        format!("rpc.{method}"),
    )
    .with_outcome(outcome)
    .with_request_id(request_id.to_string());
    if let Some(detail) = detail {
        event = event.with_detail(detail);
    }
    state.audit.record(&event);
}

/// 把阻塞的只读采集放进线程池，避免卡住 acceptor。
async fn run_blocking<T, F>(
    state: &HelperState,
    request_id: ovonas_common::ids::RequestId,
    method: &'static str,
    task: F,
    on_success: impl FnOnce(T) -> RpcResult,
) -> Result<RpcResult, Problem>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    match tokio::task::spawn_blocking(task).await {
        Ok(value) => {
            audit_rpc(state, request_id, method, AuditOutcome::Success, None);
            Ok(on_success(value))
        }
        Err(error) => {
            audit_rpc(
                state,
                request_id,
                method,
                AuditOutcome::Failure,
                Some(serde_json::json!({ "reason": "join_error" })),
            );
            Err(Problem::new(codes::INTERNAL, "只读采集任务异常").with_detail(error.to_string()))
        }
    }
}

/// 删除文件：先独立校验一次性票据（绑定 `file.delete` + 池/路径 + 摘要），
/// 再交给阻塞的文件模块。票据校验失败不会消费票据。
fn verify_file_purge_ticket(
    state: &HelperState,
    request_id: RequestId,
    method: &'static str,
    ticket: &ovonas_common::rpc::TicketUse,
    target: &str,
    digest: &str,
    detail: &serde_json::Value,
) -> Result<(), Problem> {
    if let Err(error) = state.tickets.verify_and_consume(
        &ticket.token,
        OperationKind::FilePurge,
        target,
        digest,
        Utc::now(),
    ) {
        let problem = Problem::from(error);
        let mut detail = detail.clone();
        if let Some(object) = detail.as_object_mut() {
            object.insert("code".to_owned(), serde_json::json!(problem.code));
        }
        audit_rpc(
            state,
            request_id,
            method,
            AuditOutcome::Denied,
            Some(detail),
        );
        return Err(problem);
    }
    Ok(())
}

async fn delete_file(
    state: &HelperState,
    mut params: ovonas_common::rpc::FileDeleteParams,
    request_id: RequestId,
) -> Result<RpcResult, Problem> {
    use ovonas_common::rpc::{file_delete_digest, file_target};

    resolve_file_identity(state, &mut params.identity)?;
    let target = file_target(&params.pool_id, &params.path);
    let digest = file_delete_digest(&params.pool_id, &params.path);
    if let Err(error) = state.tickets.verify_and_consume(
        &params.ticket.token,
        OperationKind::FileDelete,
        &target,
        &digest,
        Utc::now(),
    ) {
        let problem = Problem::from(error);
        audit_rpc(
            state,
            request_id,
            "file_delete",
            AuditOutcome::Denied,
            Some(serde_json::json!({
                "pool": params.pool_id,
                "path": params.path,
                "code": problem.code,
            })),
        );
        return Err(problem);
    }

    let detail = serde_json::json!({ "pool": params.pool_id, "path": params.path });
    run_file(state, request_id, "file_delete", Some(detail), move || {
        files::delete(params)
    })
    .await
}

fn prepare_runtime_user(
    state: &HelperState,
    user_id: i64,
    request_id: RequestId,
    method: &str,
) -> Result<crate::runtime::PreparedUser, Problem> {
    match state.runtime.prepare(&state.identity, user_id) {
        Ok(user) => Ok(user),
        Err(problem) => {
            audit_rpc(
                state,
                request_id,
                method,
                AuditOutcome::Denied,
                Some(serde_json::json!({
                    "user_id": user_id,
                    "code": problem.code,
                })),
            );
            Err(problem)
        }
    }
}

fn prepare_runtime_user_lenient(
    state: &HelperState,
    user_id: i64,
    request_id: RequestId,
    method: &str,
) -> Result<crate::runtime::PreparedUser, Problem> {
    match state.runtime.prepare_lenient(&state.identity, user_id) {
        Ok(user) => Ok(user),
        Err(problem) => {
            audit_rpc(
                state,
                request_id,
                method,
                AuditOutcome::Denied,
                Some(serde_json::json!({
                    "user_id": user_id,
                    "code": problem.code,
                })),
            );
            Err(problem)
        }
    }
}

async fn get_runtime_status(
    state: &HelperState,
    params: ovonas_common::rpc::GetRuntimeStatusParams,
    request_id: RequestId,
) -> Result<RpcResult, Problem> {
    let user =
        prepare_runtime_user_lenient(state, params.user_id, request_id, "get_runtime_status")?;
    let status = crate::runtime::status(state.executor.as_ref(), &user).await;
    audit_rpc(
        state,
        request_id,
        "get_runtime_status",
        AuditOutcome::Success,
        Some(serde_json::json!({
            "user_id": params.user_id,
            "installed": status.installed,
            "running": status.running,
            "runtime": status.runtime,
            "mode": status.mode,
            "host_user": user.host_username,
        })),
    );
    Ok(RpcResult::RuntimeStatus(status))
}

async fn list_containers(
    state: &HelperState,
    params: ovonas_common::rpc::RuntimeListContainersParams,
    request_id: RequestId,
) -> Result<RpcResult, Problem> {
    let user = prepare_runtime_user(state, params.user_id, request_id, "runtime_list_containers")?;
    match crate::runtime::list_containers(state.executor.as_ref(), &user).await {
        Ok(list) => {
            audit_rpc(
                state,
                request_id,
                "runtime_list_containers",
                AuditOutcome::Success,
                Some(serde_json::json!({
                    "user_id": params.user_id,
                    "count": list.items.len(),
                })),
            );
            Ok(RpcResult::RuntimeContainers(list))
        }
        Err(problem) => {
            audit_rpc(
                state,
                request_id,
                "runtime_list_containers",
                AuditOutcome::Failure,
                Some(serde_json::json!({
                    "user_id": params.user_id,
                    "code": problem.code,
                })),
            );
            Err(problem)
        }
    }
}

async fn container_logs(
    state: &HelperState,
    params: ovonas_common::rpc::RuntimeContainerLogsParams,
    request_id: RequestId,
) -> Result<RpcResult, Problem> {
    let user = prepare_runtime_user(state, params.user_id, request_id, "runtime_container_logs")?;
    match crate::runtime::logs(state.executor.as_ref(), &user, &params.container_id).await {
        Ok(logs) => {
            audit_rpc(
                state,
                request_id,
                "runtime_container_logs",
                AuditOutcome::Success,
                Some(serde_json::json!({
                    "user_id": params.user_id,
                    "container_id": params.container_id,
                    "bytes": logs.logs.len(),
                })),
            );
            Ok(RpcResult::RuntimeLogs(logs))
        }
        Err(problem) => {
            audit_rpc(
                state,
                request_id,
                "runtime_container_logs",
                AuditOutcome::Failure,
                Some(serde_json::json!({
                    "user_id": params.user_id,
                    "container_id": params.container_id,
                    "code": problem.code,
                })),
            );
            Err(problem)
        }
    }
}

async fn container_action(
    state: &HelperState,
    params: ovonas_common::rpc::RuntimeContainerActionParams,
    request_id: RequestId,
) -> Result<RpcResult, Problem> {
    use ovonas_common::rpc::{container_action_digest, container_action_target};

    let method = "runtime_container_action";
    let user = prepare_runtime_user(state, params.user_id, request_id, method)?;
    let list = match crate::runtime::list_containers(state.executor.as_ref(), &user).await {
        Ok(list) => list,
        Err(problem) => {
            audit_rpc(
                state,
                request_id,
                method,
                AuditOutcome::Failure,
                Some(serde_json::json!({
                    "user_id": params.user_id,
                    "action": params.action.as_str(),
                    "code": problem.code,
                })),
            );
            return Err(problem);
        }
    };
    let Some(container) = list
        .items
        .into_iter()
        .find(|item| item.id == params.container_id)
    else {
        let problem = Problem::new(
            codes::RUNTIME_CONTAINER_NOT_FOUND,
            "目标容器不存在于当前用户的用户态 Podman 中",
        )
        .with_detail(format!("container_id={}", params.container_id));
        audit_rpc(
            state,
            request_id,
            method,
            AuditOutcome::Denied,
            Some(serde_json::json!({
                "user_id": params.user_id,
                "container_id": params.container_id,
                "action": params.action.as_str(),
                "code": problem.code,
            })),
        );
        return Err(problem);
    };
    if let Err(problem) = crate::runtime::check_action_target(&container, params.action) {
        audit_rpc(
            state,
            request_id,
            method,
            AuditOutcome::Denied,
            Some(serde_json::json!({
                "user_id": params.user_id,
                "container_id": params.container_id,
                "action": params.action.as_str(),
                "code": problem.code,
            })),
        );
        return Err(problem);
    }

    if matches!(
        params.action,
        ovonas_common::rpc::ContainerAction::Start | ovonas_common::rpc::ContainerAction::Restart
    ) && let Err(problem) = user.ensure_service_enabled()
    {
        audit_rpc(
            state,
            request_id,
            method,
            AuditOutcome::Denied,
            Some(serde_json::json!({
                "user_id": params.user_id,
                "container_id": params.container_id,
                "action": params.action.as_str(),
                "code": problem.code,
            })),
        );
        return Err(problem);
    }

    // 票据绑定动作与容器 ID；Helper 独立重建目标/摘要，拒绝 Core 或客户端篡改字段。
    let expected_op = params.action.operation_kind();
    let target = container_action_target(&container.id);
    let digest = container_action_digest(params.action, &container.id);
    if params.ticket.op != expected_op
        || params.ticket.target != target
        || params.ticket.operation_digest != digest
    {
        let problem = Problem::new(
            codes::RPC_TARGET_MISMATCH,
            "容器操作票据的目标、动作或摘要与请求不一致",
        );
        audit_rpc(
            state,
            request_id,
            method,
            AuditOutcome::Denied,
            Some(serde_json::json!({
                "user_id": params.user_id,
                "container_id": params.container_id,
                "action": params.action.as_str(),
                "code": problem.code,
            })),
        );
        return Err(problem);
    }
    if let Err(error) = state.tickets.verify_and_consume(
        &params.ticket.token,
        expected_op,
        &target,
        &digest,
        Utc::now(),
    ) {
        let problem = Problem::from(error);
        audit_rpc(
            state,
            request_id,
            method,
            AuditOutcome::Denied,
            Some(serde_json::json!({
                "user_id": params.user_id,
                "container_id": params.container_id,
                "action": params.action.as_str(),
                "code": problem.code,
            })),
        );
        return Err(problem);
    }

    match crate::runtime::execute_action(
        state.executor.as_ref(),
        &user,
        &container.id,
        params.action,
    )
    .await
    {
        Ok(message) => {
            audit_rpc(
                state,
                request_id,
                method,
                AuditOutcome::Success,
                Some(serde_json::json!({
                    "user_id": params.user_id,
                    "container_id": container.id,
                    "action": params.action.as_str(),
                })),
            );
            Ok(RpcResult::RuntimeAction(
                ovonas_common::rpc::RuntimeActionOutcome {
                    container_id: container.id,
                    action: params.action,
                    message,
                },
            ))
        }
        Err(problem) => {
            audit_rpc(
                state,
                request_id,
                method,
                AuditOutcome::Failure,
                Some(serde_json::json!({
                    "user_id": params.user_id,
                    "container_id": container.id,
                    "action": params.action.as_str(),
                    "code": problem.code,
                })),
            );
            Err(problem)
        }
    }
}

async fn runtime_list_images(
    state: &HelperState,
    params: ovonas_common::rpc::RuntimeListImagesParams,
    request_id: RequestId,
) -> Result<RpcResult, Problem> {
    let user = prepare_runtime_user(state, params.user_id, request_id, "runtime_list_images")?;
    match crate::runtime::list_images(state.executor.as_ref(), &user).await {
        Ok(list) => {
            audit_rpc(
                state,
                request_id,
                "runtime_list_images",
                AuditOutcome::Success,
                Some(serde_json::json!({
                    "user_id": params.user_id,
                    "count": list.items.len(),
                })),
            );
            Ok(RpcResult::RuntimeImages(list))
        }
        Err(problem) => {
            audit_rpc(
                state,
                request_id,
                "runtime_list_images",
                AuditOutcome::Failure,
                Some(serde_json::json!({
                    "user_id": params.user_id,
                    "code": problem.code,
                })),
            );
            Err(problem)
        }
    }
}

async fn runtime_image_remove(
    state: &HelperState,
    params: ovonas_common::rpc::RuntimeImageRemoveParams,
    request_id: RequestId,
) -> Result<RpcResult, Problem> {
    use ovonas_common::rpc::{
        OperationKind, image_remove_digest, image_remove_target, is_valid_image_id,
    };
    let method = "runtime_image_remove";
    let user = prepare_runtime_user(state, params.user_id, request_id, method)?;
    if !is_valid_image_id(&params.image_id) {
        return Err(Problem::new(
            codes::VALIDATION,
            "镜像 ID 必须是完整的 64 位十六进制",
        ));
    }
    let list = match crate::runtime::list_images(state.executor.as_ref(), &user).await {
        Ok(list) => list,
        Err(problem) => {
            audit_rpc(
                state,
                request_id,
                method,
                AuditOutcome::Failure,
                Some(serde_json::json!({
                    "user_id": params.user_id,
                    "image_id": params.image_id,
                    "code": problem.code,
                })),
            );
            return Err(problem);
        }
    };
    if !list.items.iter().any(|item| item.id == params.image_id) {
        let problem = Problem::new(
            codes::RUNTIME_IMAGE_NOT_FOUND,
            "目标镜像不存在于当前用户的用户态 Podman 中",
        )
        .with_detail(format!("image_id={}", params.image_id));
        audit_rpc(
            state,
            request_id,
            method,
            AuditOutcome::Denied,
            Some(serde_json::json!({
                "user_id": params.user_id,
                "image_id": params.image_id,
                "code": problem.code,
            })),
        );
        return Err(problem);
    }
    let expected_op = OperationKind::ImageRemove;
    let target = image_remove_target(&params.image_id);
    let digest = image_remove_digest(&params.image_id);
    if params.ticket.op != expected_op
        || params.ticket.target != target
        || params.ticket.operation_digest != digest
    {
        let problem = Problem::new(
            codes::RPC_TARGET_MISMATCH,
            "镜像删除票据的目标或摘要与请求不一致",
        );
        audit_rpc(
            state,
            request_id,
            method,
            AuditOutcome::Denied,
            Some(serde_json::json!({
                "user_id": params.user_id,
                "image_id": params.image_id,
                "code": problem.code,
            })),
        );
        return Err(problem);
    }
    if let Err(error) = state.tickets.verify_and_consume(
        &params.ticket.token,
        expected_op,
        &target,
        &digest,
        Utc::now(),
    ) {
        let problem = Problem::from(error);
        audit_rpc(
            state,
            request_id,
            method,
            AuditOutcome::Denied,
            Some(serde_json::json!({
                "user_id": params.user_id,
                "image_id": params.image_id,
                "code": problem.code,
            })),
        );
        return Err(problem);
    }
    match crate::runtime::remove_image(state.executor.as_ref(), &user, &params.image_id).await {
        Ok(message) => {
            audit_rpc(
                state,
                request_id,
                method,
                AuditOutcome::Success,
                Some(serde_json::json!({
                    "user_id": params.user_id,
                    "image_id": params.image_id,
                })),
            );
            Ok(RpcResult::RuntimeImageAction(
                ovonas_common::rpc::ImageRemoveOutcome {
                    image_id: params.image_id,
                    message,
                },
            ))
        }
        Err(problem) => {
            audit_rpc(
                state,
                request_id,
                method,
                AuditOutcome::Failure,
                Some(serde_json::json!({
                    "user_id": params.user_id,
                    "image_id": params.image_id,
                    "code": problem.code,
                })),
            );
            Err(problem)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn verify_runtime_ticket(
    state: &HelperState,
    request_id: RequestId,
    method: &str,
    ticket: &TicketUse,
    op: OperationKind,
    target: &str,
    digest: &str,
    detail: serde_json::Value,
) -> Result<(), Problem> {
    if ticket.op != op || ticket.target != target || ticket.operation_digest != digest {
        let problem = Problem::new(
            codes::RPC_TARGET_MISMATCH,
            "票据的目标、操作或摘要与请求不一致",
        );
        audit_rpc(
            state,
            request_id,
            method,
            AuditOutcome::Denied,
            Some(detail),
        );
        return Err(problem);
    }
    if let Err(error) =
        state
            .tickets
            .verify_and_consume(&ticket.token, op, target, digest, Utc::now())
    {
        let problem = Problem::from(error);
        let mut detail = detail;
        if let Some(object) = detail.as_object_mut() {
            object.insert("code".to_owned(), serde_json::json!(problem.code));
        }
        audit_rpc(
            state,
            request_id,
            method,
            AuditOutcome::Denied,
            Some(detail),
        );
        return Err(problem);
    }
    Ok(())
}

async fn runtime_container_create(
    state: &HelperState,
    params: ovonas_common::rpc::RuntimeContainerCreateParams,
    request_id: RequestId,
) -> Result<RpcResult, Problem> {
    use ovonas_common::rpc::{OperationKind, container_create_digest};
    let method = "runtime_container_create";
    let user = prepare_runtime_user(state, params.user_id, request_id, method)?;
    let digest = container_create_digest(
        &params.name,
        &params.image,
        &params.ports,
        &params.env,
        &params.volumes,
        &params.command,
        &params.restart,
        params.autostart,
    );
    verify_runtime_ticket(
        state,
        request_id,
        method,
        &params.ticket,
        OperationKind::ContainerCreate,
        &params.name,
        &digest,
        serde_json::json!({
            "user_id": params.user_id,
            "name": params.name,
            "image": params.image,
        }),
    )?;
    match crate::runtime::create_container(state.executor.as_ref(), &user, &params).await {
        Ok(created) => {
            audit_rpc(
                state,
                request_id,
                method,
                AuditOutcome::Success,
                Some(serde_json::json!({
                    "user_id": params.user_id,
                    "name": created.name,
                    "id": created.id,
                })),
            );
            Ok(RpcResult::RuntimeContainerCreated(created))
        }
        Err(problem) => {
            audit_rpc(
                state,
                request_id,
                method,
                AuditOutcome::Failure,
                Some(serde_json::json!({
                    "user_id": params.user_id,
                    "name": params.name,
                    "code": problem.code,
                })),
            );
            Err(problem)
        }
    }
}

async fn runtime_image_pull(
    state: &HelperState,
    params: ovonas_common::rpc::RuntimeImagePullParams,
    request_id: RequestId,
) -> Result<RpcResult, Problem> {
    use ovonas_common::rpc::{OperationKind, image_pull_digest};
    let method = "runtime_image_pull";
    let user = prepare_runtime_user(state, params.user_id, request_id, method)?;
    let digest = image_pull_digest(&params.image);
    verify_runtime_ticket(
        state,
        request_id,
        method,
        &params.ticket,
        OperationKind::ImagePull,
        &params.image,
        &digest,
        serde_json::json!({ "user_id": params.user_id, "image": params.image }),
    )?;
    match crate::runtime::pull_image(state.executor.as_ref(), &user, &params.image).await {
        Ok(outcome) => {
            audit_rpc(
                state,
                request_id,
                method,
                AuditOutcome::Success,
                Some(serde_json::json!({ "user_id": params.user_id, "image": params.image })),
            );
            Ok(RpcResult::RuntimeImagePulled(outcome))
        }
        Err(problem) => {
            audit_rpc(
                state,
                request_id,
                method,
                AuditOutcome::Failure,
                Some(serde_json::json!({
                    "user_id": params.user_id,
                    "image": params.image,
                    "code": problem.code,
                })),
            );
            Err(problem)
        }
    }
}

async fn runtime_compose_list(
    state: &HelperState,
    params: ovonas_common::rpc::RuntimeComposeListParams,
    request_id: RequestId,
) -> Result<RpcResult, Problem> {
    let method = "runtime_compose_list";
    let user = prepare_runtime_user(state, params.user_id, request_id, method)?;
    match crate::runtime::list_compose_projects(state.executor.as_ref(), &user).await {
        Ok(list) => {
            audit_rpc(
                state,
                request_id,
                method,
                AuditOutcome::Success,
                Some(serde_json::json!({
                    "user_id": params.user_id,
                    "count": list.items.len(),
                })),
            );
            Ok(RpcResult::RuntimeComposeProjects(list))
        }
        Err(problem) => {
            audit_rpc(
                state,
                request_id,
                method,
                AuditOutcome::Failure,
                Some(serde_json::json!({
                    "user_id": params.user_id,
                    "code": problem.code,
                })),
            );
            Err(problem)
        }
    }
}

async fn runtime_compose_action(
    state: &HelperState,
    params: ovonas_common::rpc::RuntimeComposeActionParams,
    request_id: RequestId,
) -> Result<RpcResult, Problem> {
    use ovonas_common::rpc::{OperationKind, compose_action_digest};
    let method = "runtime_compose_action";
    let user = prepare_runtime_user(state, params.user_id, request_id, method)?;
    let digest = compose_action_digest(params.action, &params.project);
    verify_runtime_ticket(
        state,
        request_id,
        method,
        &params.ticket,
        OperationKind::ComposeManage,
        &params.project,
        &digest,
        serde_json::json!({
            "user_id": params.user_id,
            "project": params.project,
            "action": params.action.as_str(),
        }),
    )?;
    match crate::runtime::compose_action(
        state.executor.as_ref(),
        &user,
        &params.project,
        params.action,
        params.compose.as_deref(),
    )
    .await
    {
        Ok(outcome) => {
            audit_rpc(
                state,
                request_id,
                method,
                AuditOutcome::Success,
                Some(serde_json::json!({
                    "user_id": params.user_id,
                    "project": params.project,
                    "action": params.action.as_str(),
                })),
            );
            Ok(RpcResult::RuntimeComposeAction(outcome))
        }
        Err(problem) => {
            audit_rpc(
                state,
                request_id,
                method,
                AuditOutcome::Failure,
                Some(serde_json::json!({
                    "user_id": params.user_id,
                    "project": params.project,
                    "action": params.action.as_str(),
                    "code": problem.code,
                })),
            );
            Err(problem)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AppDispatchAction {
    Install,
    Update,
}

async fn app_deploy(
    state: &HelperState,
    params: ovonas_common::rpc::AppDeployParams,
    request_id: RequestId,
    action: AppDispatchAction,
) -> Result<RpcResult, Problem> {
    use ovonas_common::app::{
        app_action_target, app_install_digest, app_project_name, app_update_digest, sha256_hex,
        validate_compose_subset,
    };
    use ovonas_common::rpc::{AppAction, AppLifecycleOutcome, ComposeAction, OperationKind};
    let (method, operation, report_action) = match action {
        AppDispatchAction::Install => {
            ("app_install", OperationKind::AppInstall, AppAction::Install)
        }
        AppDispatchAction::Update => ("app_update", OperationKind::AppUpdate, AppAction::Update),
    };
    let user = prepare_runtime_user(state, params.user_id, request_id, method)?;
    let expected_project = app_project_name(&params.app_id)
        .ok_or_else(|| Problem::new(codes::VALIDATION, "应用 ID 不合法"))?;
    if params.project != expected_project {
        return Err(
            Problem::new(codes::VALIDATION, "Compose 项目名与应用 ID 不匹配")
                .with_detail(params.project),
        );
    }
    validate_compose_subset(&params.compose)?;
    let computed = sha256_hex(&params.compose);
    if computed != params.compose_sha256 {
        return Err(Problem::new(
            codes::RPC_TARGET_MISMATCH,
            "Compose 内容与摘要不一致",
        ));
    }
    let digest = match action {
        AppDispatchAction::Install => app_install_digest(
            &params.app_id,
            params.version.as_deref(),
            params.repository.as_deref(),
            params.commit.as_deref(),
            &computed,
        ),
        AppDispatchAction::Update => app_update_digest(
            &params.app_id,
            params.version.as_deref(),
            params.repository.as_deref(),
            params.commit.as_deref(),
            &computed,
        ),
    };
    let target = app_action_target(&params.app_id);
    verify_runtime_ticket(
        state,
        request_id,
        method,
        &params.ticket,
        operation,
        &target,
        &digest,
        serde_json::json!({
            "user_id": params.user_id,
            "app_id": params.app_id,
            "project": params.project,
            "compose_sha256": computed,
        }),
    )?;
    user.ensure_service_enabled()?;
    let mut old_compose: Option<String> = None;
    match action {
        AppDispatchAction::Install => {
            if crate::runtime::compose_project_dir_exists(&user, &params.project)? {
                // 仅允许重试上次失败的同一应用安装（compose 内容完全一致）。
                let same = crate::runtime::compose_project_file_exists(&user, &params.project)?
                    && crate::runtime::read_compose_yaml(&user, &params.project)? == params.compose;
                if !same {
                    return Err(Problem::new(
                        codes::CONFLICT,
                        "目标 Compose 项目目录已存在，拒绝覆盖",
                    )
                    .with_detail(params.project));
                }
            }
        }
        AppDispatchAction::Update => {
            if !crate::runtime::compose_project_file_exists(&user, &params.project)? {
                return Err(Problem::new(
                    codes::RUNTIME_COMPOSE_NOT_FOUND,
                    "待更新的 Compose 项目不存在",
                )
                .with_detail(params.project));
            }
            old_compose = Some(crate::runtime::read_compose_yaml(&user, &params.project)?);
            // 先按旧 Compose 停止并移除容器/网络（命名卷保留），避免
            // podman-compose 1.0.x 对已存在同名容器直接 up 失败。
            crate::runtime::compose_action_app(
                state.executor.as_ref(),
                &user,
                &params.project,
                ComposeAction::Down,
                None,
            )
            .await
            .map_err(|problem| {
                Problem::new(codes::RUNTIME_COMMAND_FAILED, "更新前停止旧应用失败")
                    .with_detail(problem.to_string())
            })?;
        }
    }
    match crate::runtime::compose_action_app(
        state.executor.as_ref(),
        &user,
        &params.project,
        ComposeAction::Up,
        Some(&params.compose),
    )
    .await
    {
        Ok(outcome) => {
            audit_rpc(
                state,
                request_id,
                method,
                AuditOutcome::Success,
                Some(serde_json::json!({
                    "user_id": params.user_id,
                    "app_id": params.app_id,
                    "project": params.project,
                    "compose_sha256": computed,
                    "action": report_action.as_str(),
                })),
            );
            Ok(RpcResult::AppLifecycle(AppLifecycleOutcome {
                app_id: params.app_id,
                project: params.project,
                action: report_action,
                compose_sha256: Some(computed),
                message: outcome.message,
            }))
        }
        Err(problem) => {
            let final_problem = if let Some(old) = old_compose {
                // 更新失败：尽力停止半启动的新版本并用旧 Compose 恢复。
                let _ = crate::runtime::compose_action_app(
                    state.executor.as_ref(),
                    &user,
                    &params.project,
                    ComposeAction::Down,
                    None,
                )
                .await;
                match crate::runtime::compose_action_app(
                    state.executor.as_ref(),
                    &user,
                    &params.project,
                    ComposeAction::Up,
                    Some(&old),
                )
                .await
                {
                    Ok(_) => {
                        Problem::new(codes::RUNTIME_COMMAND_FAILED, "应用更新失败，已恢复旧版本")
                            .with_detail(problem.to_string())
                    }
                    Err(rollback) => Problem::new(
                        codes::RUNTIME_COMMAND_FAILED,
                        "应用更新失败且恢复旧版本失败",
                    )
                    .with_detail(format!("更新：{problem}；回滚：{rollback}")),
                }
            } else {
                // 安装失败：停止可能半启动的容器并清理项目目录，避免留下冲突残留。
                if crate::runtime::compose_action_app(
                    state.executor.as_ref(),
                    &user,
                    &params.project,
                    ComposeAction::Remove,
                    None,
                )
                .await
                .is_err()
                {
                    let _ = crate::runtime::discard_compose_project(&user, &params.project);
                }
                problem
            };
            audit_rpc(
                state,
                request_id,
                method,
                AuditOutcome::Failure,
                Some(serde_json::json!({
                    "user_id": params.user_id,
                    "app_id": params.app_id,
                    "project": params.project,
                    "code": final_problem.code,
                })),
            );
            Err(final_problem)
        }
    }
}

async fn app_uninstall(
    state: &HelperState,
    params: ovonas_common::rpc::AppUninstallParams,
    request_id: RequestId,
) -> Result<RpcResult, Problem> {
    use ovonas_common::app::{app_action_target, app_project_name, app_uninstall_digest};
    use ovonas_common::rpc::{AppAction, AppLifecycleOutcome, ComposeAction, OperationKind};
    let method = "app_uninstall";
    let user = prepare_runtime_user(state, params.user_id, request_id, method)?;
    let expected_project = app_project_name(&params.app_id)
        .ok_or_else(|| Problem::new(codes::VALIDATION, "应用 ID 不合法"))?;
    if params.project != expected_project {
        return Err(
            Problem::new(codes::VALIDATION, "Compose 项目名与应用 ID 不匹配")
                .with_detail(params.project),
        );
    }
    let target = app_action_target(&params.app_id);
    let digest = app_uninstall_digest(&params.app_id, &params.project);
    verify_runtime_ticket(
        state,
        request_id,
        method,
        &params.ticket,
        OperationKind::AppUninstall,
        &target,
        &digest,
        serde_json::json!({
            "user_id": params.user_id,
            "app_id": params.app_id,
            "project": params.project,
        }),
    )?;
    match crate::runtime::compose_action_app(
        state.executor.as_ref(),
        &user,
        &params.project,
        ComposeAction::Remove,
        None,
    )
    .await
    {
        Ok(outcome) => {
            audit_rpc(
                state,
                request_id,
                method,
                AuditOutcome::Success,
                Some(serde_json::json!({
                    "user_id": params.user_id,
                    "app_id": params.app_id,
                    "project": params.project,
                    "action": "uninstall",
                })),
            );
            Ok(RpcResult::AppLifecycle(AppLifecycleOutcome {
                app_id: params.app_id,
                project: params.project,
                action: AppAction::Uninstall,
                compose_sha256: None,
                message: outcome.message,
            }))
        }
        Err(problem) => {
            audit_rpc(
                state,
                request_id,
                method,
                AuditOutcome::Failure,
                Some(serde_json::json!({
                    "user_id": params.user_id,
                    "app_id": params.app_id,
                    "project": params.project,
                    "code": problem.code,
                })),
            );
            Err(problem)
        }
    }
}

async fn runtime_network_list(
    state: &HelperState,
    params: ovonas_common::rpc::RuntimeNetworkListParams,
    request_id: RequestId,
) -> Result<RpcResult, Problem> {
    let method = "runtime_network_list";
    let user = prepare_runtime_user(state, params.user_id, request_id, method)?;
    match crate::runtime::list_networks(state.executor.as_ref(), &user).await {
        Ok(list) => {
            audit_rpc(
                state,
                request_id,
                method,
                AuditOutcome::Success,
                Some(serde_json::json!({
                    "user_id": params.user_id,
                    "count": list.items.len(),
                })),
            );
            Ok(RpcResult::RuntimeNetworks(list))
        }
        Err(problem) => {
            audit_rpc(
                state,
                request_id,
                method,
                AuditOutcome::Failure,
                Some(serde_json::json!({
                    "user_id": params.user_id,
                    "code": problem.code,
                })),
            );
            Err(problem)
        }
    }
}

async fn runtime_network_action(
    state: &HelperState,
    params: ovonas_common::rpc::RuntimeNetworkActionParams,
    request_id: RequestId,
) -> Result<RpcResult, Problem> {
    use ovonas_common::rpc::{OperationKind, network_action_digest};
    let method = "runtime_network_action";
    let user = prepare_runtime_user(state, params.user_id, request_id, method)?;
    let digest = network_action_digest(params.action, &params.name);
    verify_runtime_ticket(
        state,
        request_id,
        method,
        &params.ticket,
        OperationKind::NetworkManage,
        &params.name,
        &digest,
        serde_json::json!({
            "user_id": params.user_id,
            "name": params.name,
            "action": params.action.as_str(),
        }),
    )?;
    match crate::runtime::network_action(
        state.executor.as_ref(),
        &user,
        params.action,
        &params.name,
    )
    .await
    {
        Ok(outcome) => {
            audit_rpc(
                state,
                request_id,
                method,
                AuditOutcome::Success,
                Some(serde_json::json!({
                    "user_id": params.user_id,
                    "name": params.name,
                    "action": params.action.as_str(),
                })),
            );
            Ok(RpcResult::RuntimeNetworkAction(outcome))
        }
        Err(problem) => {
            audit_rpc(
                state,
                request_id,
                method,
                AuditOutcome::Failure,
                Some(serde_json::json!({
                    "user_id": params.user_id,
                    "name": params.name,
                    "action": params.action.as_str(),
                    "code": problem.code,
                })),
            );
            Err(problem)
        }
    }
}

async fn runtime_preferences_get(
    state: &HelperState,
    params: ovonas_common::rpc::RuntimePreferencesGetParams,
    request_id: RequestId,
) -> Result<RpcResult, Problem> {
    let prefs = state.runtime.preferences(&state.identity, params.user_id)?;
    audit_rpc(
        state,
        request_id,
        "runtime_preferences_get",
        AuditOutcome::Success,
        Some(serde_json::json!({ "user_id": params.user_id })),
    );
    Ok(RpcResult::RuntimePreferences(prefs))
}

async fn runtime_preferences_set_mirrors(
    state: &HelperState,
    params: ovonas_common::rpc::RuntimePreferencesSetMirrorsParams,
    request_id: RequestId,
) -> Result<RpcResult, Problem> {
    use ovonas_common::rpc::{OperationKind, runtime_settings_digest};
    let method = "runtime_preferences_set_mirrors";
    let digest = runtime_settings_digest("mirrors");
    verify_runtime_ticket(
        state,
        request_id,
        method,
        &params.ticket,
        OperationKind::RuntimeSettings,
        "runtime/preferences",
        &digest,
        serde_json::json!({ "user_id": params.user_id, "section": "mirrors" }),
    )?;
    match state
        .runtime
        .update_mirrors(&state.identity, params.user_id, params.mirrors)
    {
        Ok(prefs) => {
            audit_rpc(
                state,
                request_id,
                method,
                AuditOutcome::Success,
                Some(serde_json::json!({ "user_id": params.user_id })),
            );
            Ok(RpcResult::RuntimePreferences(prefs))
        }
        Err(problem) => {
            audit_rpc(
                state,
                request_id,
                method,
                AuditOutcome::Failure,
                Some(serde_json::json!({
                    "user_id": params.user_id,
                    "code": problem.code,
                })),
            );
            Err(problem)
        }
    }
}

async fn runtime_preferences_set_proxy(
    state: &HelperState,
    params: ovonas_common::rpc::RuntimePreferencesSetProxyParams,
    request_id: RequestId,
) -> Result<RpcResult, Problem> {
    use ovonas_common::rpc::{OperationKind, runtime_settings_digest};
    let method = "runtime_preferences_set_proxy";
    let digest = runtime_settings_digest("proxy");
    verify_runtime_ticket(
        state,
        request_id,
        method,
        &params.ticket,
        OperationKind::RuntimeSettings,
        "runtime/preferences",
        &digest,
        serde_json::json!({ "user_id": params.user_id, "section": "proxy" }),
    )?;
    match state
        .runtime
        .update_proxy(&state.identity, params.user_id, params.proxy)
    {
        Ok(prefs) => {
            audit_rpc(
                state,
                request_id,
                method,
                AuditOutcome::Success,
                Some(serde_json::json!({ "user_id": params.user_id })),
            );
            Ok(RpcResult::RuntimePreferences(prefs))
        }
        Err(problem) => {
            audit_rpc(
                state,
                request_id,
                method,
                AuditOutcome::Failure,
                Some(serde_json::json!({
                    "user_id": params.user_id,
                    "code": problem.code,
                })),
            );
            Err(problem)
        }
    }
}

async fn runtime_preferences_set_service(
    state: &HelperState,
    params: ovonas_common::rpc::RuntimePreferencesSetServiceParams,
    request_id: RequestId,
) -> Result<RpcResult, Problem> {
    use ovonas_common::rpc::{OperationKind, runtime_settings_digest};
    let method = "runtime_preferences_set_service";
    let user = prepare_runtime_user_lenient(state, params.user_id, request_id, method)?;
    let digest = runtime_settings_digest("service");
    verify_runtime_ticket(
        state,
        request_id,
        method,
        &params.ticket,
        OperationKind::RuntimeSettings,
        "runtime/preferences",
        &digest,
        serde_json::json!({ "user_id": params.user_id, "section": "service" }),
    )?;
    if !params.service_enabled && user.is_service_enabled() && user.storage_error().is_none() {
        if let Err(problem) =
            crate::runtime::stop_all_containers(state.executor.as_ref(), &user).await
        {
            audit_rpc(
                state,
                request_id,
                method,
                AuditOutcome::Failure,
                Some(serde_json::json!({
                    "user_id": params.user_id,
                    "code": problem.code,
                })),
            );
            return Err(problem);
        }
    }
    match state.runtime.update_service(
        &state.identity,
        params.user_id,
        params.service_enabled,
        params.auto_start,
    ) {
        Ok(prefs) => {
            audit_rpc(
                state,
                request_id,
                method,
                AuditOutcome::Success,
                Some(serde_json::json!({
                    "user_id": params.user_id,
                    "service_enabled": params.service_enabled,
                    "auto_start": params.auto_start,
                })),
            );
            Ok(RpcResult::RuntimePreferences(prefs))
        }
        Err(problem) => {
            audit_rpc(
                state,
                request_id,
                method,
                AuditOutcome::Failure,
                Some(serde_json::json!({
                    "user_id": params.user_id,
                    "code": problem.code,
                })),
            );
            Err(problem)
        }
    }
}

async fn runtime_preferences_set_storage(
    state: &HelperState,
    params: ovonas_common::rpc::RuntimePreferencesSetStorageParams,
    request_id: RequestId,
) -> Result<RpcResult, Problem> {
    use ovonas_common::rpc::{OperationKind, runtime_storage_digest};
    let method = "runtime_preferences_set_storage";
    let digest = runtime_storage_digest(params.storage_pool_id.as_deref());
    verify_runtime_ticket(
        state,
        request_id,
        method,
        &params.ticket,
        OperationKind::RuntimeSettings,
        "runtime/preferences",
        &digest,
        serde_json::json!({
            "user_id": params.user_id,
            "section": "storage",
            "storage_pool_id": params.storage_pool_id,
        }),
    )?;
    match state
        .runtime
        .update_storage(
            state.executor.as_ref(),
            &state.identity,
            params.user_id,
            params.storage_pool_id,
            params.mount_path,
        )
        .await
    {
        Ok(prefs) => {
            audit_rpc(
                state,
                request_id,
                method,
                AuditOutcome::Success,
                Some(serde_json::json!({
                    "user_id": params.user_id,
                    "storage_pool_id": prefs.storage_pool_id,
                })),
            );
            Ok(RpcResult::RuntimePreferences(prefs))
        }
        Err(problem) => {
            audit_rpc(
                state,
                request_id,
                method,
                AuditOutcome::Failure,
                Some(serde_json::json!({
                    "user_id": params.user_id,
                    "code": problem.code,
                })),
            );
            Err(problem)
        }
    }
}

async fn runtime_autostart(
    state: &HelperState,
    params: ovonas_common::rpc::RuntimeAutostartParams,
    request_id: RequestId,
) -> Result<RpcResult, Problem> {
    let method = "runtime_autostart";
    let user = prepare_runtime_user(state, params.user_id, request_id, method)?;
    match crate::runtime::autostart_containers(state.executor.as_ref(), &user).await {
        Ok(outcome) => {
            audit_rpc(
                state,
                request_id,
                method,
                AuditOutcome::Success,
                Some(serde_json::json!({
                    "user_id": params.user_id,
                    "started": outcome.started,
                })),
            );
            Ok(RpcResult::RuntimeAutostart(outcome))
        }
        Err(problem) => {
            audit_rpc(
                state,
                request_id,
                method,
                AuditOutcome::Failure,
                Some(serde_json::json!({
                    "user_id": params.user_id,
                    "code": problem.code,
                })),
            );
            Err(problem)
        }
    }
}

async fn smb_set_password(
    state: &HelperState,
    params: ovonas_common::rpc::SmbSetPasswordParams,
    request_id: RequestId,
) -> Result<RpcResult, Problem> {
    match smb::set_password(
        &state.smb,
        state.executor.as_ref(),
        &state.identity,
        params.user_id,
        &params.password,
    )
    .await
    {
        Ok(result) => {
            audit_rpc(
                state,
                request_id,
                "smb_set_password",
                AuditOutcome::Success,
                Some(serde_json::json!({ "user_id": result.user_id, "username": result.username })),
            );
            Ok(RpcResult::SmbPassword(result))
        }
        Err(problem) => {
            audit_rpc(
                state,
                request_id,
                "smb_set_password",
                AuditOutcome::Failure,
                Some(serde_json::json!({ "user_id": params.user_id, "code": problem.code })),
            );
            Err(problem)
        }
    }
}

async fn smb_apply(
    state: &HelperState,
    params: ovonas_common::rpc::SmbApplyParams,
    request_id: RequestId,
) -> Result<RpcResult, Problem> {
    let enabled = params.enabled;
    let count = params.shares.len();
    match smb::apply(&state.smb, state.executor.as_ref(), params).await {
        Ok(result) => {
            audit_rpc(
                state,
                request_id,
                "smb_apply",
                AuditOutcome::Success,
                Some(serde_json::json!({
                    "enabled": enabled,
                    "shares": count,
                    "reloaded": result.reloaded,
                })),
            );
            Ok(RpcResult::Smb(result))
        }
        Err(problem) => {
            audit_rpc(
                state,
                request_id,
                "smb_apply",
                AuditOutcome::Failure,
                Some(serde_json::json!({ "code": problem.code })),
            );
            Err(problem)
        }
    }
}

async fn config_patch(
    state: &HelperState,
    params: ovonas_common::rpc::ConfigPatchParams,
    request_id: RequestId,
) -> Result<RpcResult, Problem> {
    let path = state.config_path.clone();
    match crate::config::apply(&path, &params.patch) {
        Ok(result) => {
            audit_rpc(
                state,
                request_id,
                "config_patch",
                AuditOutcome::Success,
                Some(serde_json::json!({
                    "updated": result.updated,
                    "restart_required": result.restart_required,
                })),
            );
            Ok(RpcResult::Config(Box::new(result)))
        }
        Err(problem) => {
            audit_rpc(
                state,
                request_id,
                "config_patch",
                AuditOutcome::Failure,
                Some(serde_json::json!({ "code": problem.code })),
            );
            Err(problem)
        }
    }
}

async fn nfs_apply(
    state: &HelperState,
    params: ovonas_common::rpc::NfsApplyParams,
    request_id: RequestId,
) -> Result<RpcResult, Problem> {
    let enabled = params.enabled;
    let count = params.exports.len();
    match nfs::apply(&state.nfs, state.executor.as_ref(), params).await {
        Ok(result) => {
            audit_rpc(
                state,
                request_id,
                "nfs_apply",
                AuditOutcome::Success,
                Some(serde_json::json!({
                    "enabled": enabled,
                    "exports": count,
                    "reloaded": result.reloaded,
                })),
            );
            Ok(RpcResult::Nfs(result))
        }
        Err(problem) => {
            audit_rpc(
                state,
                request_id,
                "nfs_apply",
                AuditOutcome::Failure,
                Some(serde_json::json!({ "code": problem.code })),
            );
            Err(problem)
        }
    }
}

fn identity_put(
    state: &HelperState,
    params: IdentityPutParams,
    request_id: RequestId,
) -> Result<RpcResult, Problem> {
    let entry = params.entry;
    let detail = serde_json::json!({
        "user_id": entry.user_id,
        "uid": entry.uid,
        "gid": entry.gid,
        "username": entry.username,
    });

    // 同样的映射重复同步（启动对账/用户更新未改 UID/GID）是幂等的，不需要票据。
    let unchanged = state
        .identity
        .existing(entry.user_id)
        .is_some_and(|existing| existing == entry);

    if !unchanged {
        if let Some(ticket) = params.ticket {
            if !matches!(
                ticket.op,
                OperationKind::UserCreate | OperationKind::UserUpdate
            ) {
                let problem = Problem::new(
                    codes::RPC_TARGET_MISMATCH,
                    "身份映射票据的操作类型必须是 user.create 或 user.update",
                );
                audit_rpc(
                    state,
                    request_id,
                    "identity_put",
                    AuditOutcome::Denied,
                    Some(serde_json::json!({
                        "code": problem.code,
                        "user_id": entry.user_id,
                    })),
                );
                return Err(problem);
            }
            // 由 Helper 根据 entry 重新计算摘要，防止 Core 拿其他操作的票据
            // 或篡改 uid/gid 后复用摘要。
            let digest = user_identity_digest(ticket.op, &entry.username, entry.uid, entry.gid);
            if let Err(error) = state.tickets.verify_and_consume(
                &ticket.token,
                ticket.op,
                &entry.username,
                &digest,
                Utc::now(),
            ) {
                let problem = Problem::from(error);
                audit_rpc(
                    state,
                    request_id,
                    "identity_put",
                    AuditOutcome::Denied,
                    Some(serde_json::json!({
                        "code": problem.code,
                        "user_id": entry.user_id,
                    })),
                );
                return Err(problem);
            }
        } else if state.identity.bootstrap_allowed() && state.identity.list().is_empty() {
            // 首次管理员引导：映射文件尚未创建时允许首条映射；写入后立即关闭。
            tracing::info!("首次身份映射引导：允许无票据写入首条映射");
        } else {
            let problem = Problem::new(codes::REAUTH_REQUIRED, "身份映射变更需要重新认证票据")
                .with_detail(format!(
                    "user_id={} uid={} gid={}",
                    entry.user_id, entry.uid, entry.gid
                ));
            audit_rpc(
                state,
                request_id,
                "identity_put",
                AuditOutcome::Denied,
                Some(serde_json::json!({
                    "code": problem.code,
                    "user_id": entry.user_id,
                })),
            );
            return Err(problem);
        }
    }

    match state.identity.put(entry) {
        Ok(entry) => {
            state.identity.finish_bootstrap();
            audit_rpc(
                state,
                request_id,
                "identity_put",
                AuditOutcome::Success,
                Some(detail),
            );
            Ok(RpcResult::Identity(IdentityOperationResult::Entry(entry)))
        }
        Err(problem) => {
            audit_rpc(
                state,
                request_id,
                "identity_put",
                AuditOutcome::Failure,
                Some(serde_json::json!({ "code": problem.code })),
            );
            Err(problem)
        }
    }
}

fn identity_remove(
    state: &HelperState,
    params: IdentityRemoveParams,
    request_id: RequestId,
) -> Result<RpcResult, Problem> {
    match state.identity.remove(params.user_id) {
        Ok(()) => {
            audit_rpc(
                state,
                request_id,
                "identity_remove",
                AuditOutcome::Success,
                Some(serde_json::json!({ "user_id": params.user_id })),
            );
            Ok(RpcResult::Identity(IdentityOperationResult::Removed))
        }
        Err(problem) => Err(problem),
    }
}

fn identity_list(
    state: &HelperState,
    _params: IdentityListParams,
    request_id: RequestId,
) -> Result<RpcResult, Problem> {
    let entries = state.identity.list();
    audit_rpc(
        state,
        request_id,
        "identity_list",
        AuditOutcome::Success,
        Some(serde_json::json!({ "entries": entries.len() })),
    );
    Ok(RpcResult::Identity(IdentityOperationResult::Listing(
        entries,
    )))
}

async fn exec_account_command(
    state: &HelperState,
    program: &str,
    args: &[String],
) -> Result<(), Problem> {
    let spec = CommandSpec::new(program).args(args.iter().cloned());
    validate_commands(std::slice::from_ref(&spec))?;
    let output = state
        .executor
        .run(&spec, std::time::Duration::from_secs(30))
        .await;
    if !output.success {
        return Err(Problem::new(codes::INTERNAL, format!("{program} 执行失败"))
            .with_detail(output.stderr.trim().to_owned()));
    }
    Ok(())
}

fn ensure_host_uid_gid(uid: u32, gid: u32) -> Result<(), Problem> {
    if !(1_000..=60_000).contains(&uid) || !(1_000..=60_000).contains(&gid) {
        return Err(Problem::new(
            codes::VALIDATION,
            "宿主机 UID/GID 超出允许范围（1000..=60000）",
        ));
    }
    Ok(())
}

fn setup_token_verify(
    state: &HelperState,
    params: SetupTokenVerifyParams,
    request_id: RequestId,
) -> Result<RpcResult, Problem> {
    let path = std::path::Path::new(crate::setup_token::DEFAULT_PATH);
    match crate::setup_token::verify(path, &params.token) {
        Ok(valid) => {
            audit_rpc(
                state,
                request_id,
                "setup_token_verify",
                if valid {
                    AuditOutcome::Success
                } else {
                    AuditOutcome::Denied
                },
                Some(serde_json::json!({ "valid": valid })),
            );
            Ok(RpcResult::SetupToken(SetupTokenResult { valid }))
        }
        Err(problem) => {
            audit_rpc(
                state,
                request_id,
                "setup_token_verify",
                AuditOutcome::Failure,
                Some(serde_json::json!({ "code": problem.code })),
            );
            Err(problem)
        }
    }
}

async fn linux_user_next_ids(
    state: &HelperState,
    params: LinuxUserNextIdsParams,
    request_id: RequestId,
) -> Result<RpcResult, Problem> {
    if !(1_000..=60_000).contains(&params.start) {
        return Err(Problem::new(
            codes::VALIDATION,
            "UID/GID 查询起点超出允许范围（1000..=60000）",
        ));
    }
    let candidate = async {
        for id in params.start..=60_000 {
            let uid_used = User::from_uid(Uid::from_raw(id))
                .map_err(|error| {
                    Problem::new(codes::INTERNAL, "查询宿主机 UID 失败")
                        .with_detail(error.to_string())
                })?
                .is_some();
            if uid_used {
                continue;
            }
            let gid_used = Group::from_gid(Gid::from_raw(id))
                .map_err(|error| {
                    Problem::new(codes::INTERNAL, "查询宿主机用户组失败")
                        .with_detail(error.to_string())
                })?
                .is_some();
            if !gid_used {
                return Ok(id);
            }
        }
        Err(Problem::new(codes::CONFLICT, "宿主机可用 UID/GID 已耗尽"))
    }
    .await;
    match candidate {
        Ok(id) => {
            audit_rpc(
                state,
                request_id,
                "linux_user_next_ids",
                AuditOutcome::Success,
                Some(serde_json::json!({ "uid": id, "gid": id })),
            );
            Ok(RpcResult::LinuxUserIds(LinuxUserIdsResult {
                uid: id,
                gid: id,
            }))
        }
        Err(problem) => {
            audit_rpc(
                state,
                request_id,
                "linux_user_next_ids",
                AuditOutcome::Failure,
                Some(serde_json::json!({ "code": problem.code })),
            );
            Err(problem)
        }
    }
}

async fn linux_user_ensure(
    state: &HelperState,
    params: LinuxUserEnsureParams,
    request_id: RequestId,
) -> Result<RpcResult, Problem> {
    let username = params.username.trim().to_owned();
    crate::commands::ensure_linux_username(&username)?;
    ensure_host_uid_gid(params.uid, params.gid)?;
    let detail = serde_json::json!({
        "username": username,
        "uid": params.uid,
        "gid": params.gid,
    });
    let result = async {
        if User::from_name(&username)
            .map_err(|error| {
                Problem::new(codes::INTERNAL, "查询宿主机用户失败").with_detail(error.to_string())
            })?
            .is_some()
        {
            // 禁止通过 ovoNAS 创建去接管宿主机已有账号（重置其密码/主组）。
            return Err(Problem::new(
                codes::CONFLICT,
                "宿主机已存在同名 Linux 用户，拒绝接管已有账号",
            )
            .with_detail(username.clone()));
        }
        if let Some(owner) = User::from_uid(Uid::from_raw(params.uid)).map_err(|error| {
            Problem::new(codes::INTERNAL, "查询宿主机 UID 失败").with_detail(error.to_string())
        })? {
            return Err(
                Problem::new(codes::CONFLICT, "宿主机 UID 已被其他 Linux 用户占用")
                    .with_detail(owner.name),
            );
        }
        if Group::from_gid(Gid::from_raw(params.gid))
            .map_err(|error| {
                Problem::new(codes::INTERNAL, "查询宿主机用户组失败").with_detail(error.to_string())
            })?
            .is_some()
        {
            return Err(Problem::new(
                codes::CONFLICT,
                "宿主机目标 GID 已被已有用户组占用，拒绝复用",
            )
            .with_detail(format!("gid={}", params.gid)));
        }
        exec_account_command(
            state,
            "groupadd",
            &["-g".to_owned(), params.gid.to_string(), username.clone()],
        )
        .await?;
        let args = vec![
            "-M".to_owned(),
            "-s".to_owned(),
            "/usr/sbin/nologin".to_owned(),
            "-u".to_owned(),
            params.uid.to_string(),
            "-g".to_owned(),
            params.gid.to_string(),
            username.clone(),
        ];
        if let Err(error) = exec_account_command(state, "useradd", &args).await {
            let _ = exec_account_command(state, "groupdel", std::slice::from_ref(&username)).await;
            return Err(error);
        }
        Ok(UserAction::Changed)
    }
    .await;
    match result {
        Ok(action) => {
            audit_rpc(
                state,
                request_id,
                "linux_user_ensure",
                AuditOutcome::Success,
                Some(detail),
            );
            Ok(RpcResult::LinuxUser(LinuxUserResult {
                username,
                uid: params.uid,
                gid: params.gid,
                changed: action == UserAction::Changed,
            }))
        }
        Err(problem) => {
            audit_rpc(
                state,
                request_id,
                "linux_user_ensure",
                AuditOutcome::Failure,
                Some(serde_json::json!({ "code": problem.code, "username": username })),
            );
            Err(problem)
        }
    }
}

#[derive(PartialEq, Eq)]
enum UserAction {
    Changed,
    #[allow(dead_code)]
    Unchanged,
}

async fn linux_user_sync(
    state: &HelperState,
    params: LinuxUserSyncParams,
    request_id: RequestId,
) -> Result<RpcResult, Problem> {
    let new_username = params.new_username.trim().to_owned();
    crate::commands::ensure_linux_username(&new_username)?;
    ensure_host_uid_gid(params.new_uid, params.new_gid)?;
    let detail = serde_json::json!({
        "user_id": params.user_id,
        "old_username": params.old_username,
        "new_username": new_username,
        "old_uid": params.old_uid,
        "new_uid": params.new_uid,
        "old_gid": params.old_gid,
        "new_gid": params.new_gid,
    });
    let result = async {
        let host_user = User::from_uid(Uid::from_raw(params.old_uid))
            .map_err(|error| {
                Problem::new(codes::INTERNAL, "查询宿主机用户失败").with_detail(error.to_string())
            })?
            .ok_or_else(|| {
                Problem::new(codes::CONFLICT, "宿主机不存在当前映射的 Linux 用户")
                    .with_detail(format!("uid={}", params.old_uid))
            })?;
        if host_user.name != params.old_username && host_user.name != new_username {
            return Err(Problem::new(
                codes::CONFLICT,
                "映射的 Linux 用户名与 ovoNAS 用户名不一致，无法自动同步改名",
            )
            .with_detail(format!("linux username={}", host_user.name)));
        }
        let mut changed = false;
        let mut current_name = host_user.name.clone();
        if current_name == params.old_username && new_username != params.old_username {
            if User::from_name(&new_username)
                .map_err(|error| {
                    Problem::new(codes::INTERNAL, "查询宿主机用户失败")
                        .with_detail(error.to_string())
                })?
                .is_some()
            {
                return Err(Problem::new(codes::CONFLICT, "目标 Linux 用户名已存在")
                    .with_detail(new_username.clone()));
            }
            exec_account_command(
                state,
                "usermod",
                &["-l".to_owned(), new_username.clone(), current_name.clone()],
            )
            .await?;
            changed = true;
            let private_group =
                Group::from_gid(Gid::from_raw(params.old_gid)).map_err(|error| {
                    Problem::new(codes::INTERNAL, "查询宿主机用户组失败")
                        .with_detail(error.to_string())
                })?;
            if let Some(group) = private_group
                && group.name == params.old_username
            {
                if let Err(error) = exec_account_command(
                    state,
                    "groupmod",
                    &["-n".to_owned(), new_username.clone(), group.name],
                )
                .await
                {
                    let _ = exec_account_command(
                        state,
                        "usermod",
                        &[
                            "-l".to_owned(),
                            params.old_username.clone(),
                            new_username.clone(),
                        ],
                    )
                    .await;
                    return Err(error);
                }
            }
            current_name = new_username.clone();
        }
        if params.new_gid != params.old_gid {
            let old_group = Group::from_gid(Gid::from_raw(params.old_gid)).map_err(|error| {
                Problem::new(codes::INTERNAL, "查询宿主机用户组失败").with_detail(error.to_string())
            })?;
            let old_private = old_group
                .as_ref()
                .is_some_and(|group| group.name == current_name);
            let target_exists = Group::from_gid(Gid::from_raw(params.new_gid))
                .map_err(|error| {
                    Problem::new(codes::INTERNAL, "查询宿主机用户组失败")
                        .with_detail(error.to_string())
                })?
                .is_some();
            if target_exists {
                if old_private {
                    return Err(Problem::new(
                        codes::CONFLICT,
                        "目标宿主机 GID 已被其他 Linux 用户组占用",
                    )
                    .with_detail(format!("gid={}", params.new_gid)));
                }
            } else if old_private {
                exec_account_command(
                    state,
                    "groupmod",
                    &[
                        "-g".to_owned(),
                        params.new_gid.to_string(),
                        current_name.clone(),
                    ],
                )
                .await?;
            } else {
                exec_account_command(
                    state,
                    "groupadd",
                    &[
                        "-g".to_owned(),
                        params.new_gid.to_string(),
                        current_name.clone(),
                    ],
                )
                .await?;
            }
            exec_account_command(
                state,
                "usermod",
                &[
                    "-g".to_owned(),
                    params.new_gid.to_string(),
                    current_name.clone(),
                ],
            )
            .await?;
            changed = true;
        }
        if params.new_uid != params.old_uid {
            if let Some(owner) = User::from_uid(Uid::from_raw(params.new_uid)).map_err(|error| {
                Problem::new(codes::INTERNAL, "查询宿主机 UID 失败").with_detail(error.to_string())
            })? && owner.name != current_name
            {
                return Err(Problem::new(
                    codes::CONFLICT,
                    "目标宿主机 UID 已被其他 Linux 用户占用",
                )
                .with_detail(owner.name));
            }
            exec_account_command(
                state,
                "usermod",
                &[
                    "-u".to_owned(),
                    params.new_uid.to_string(),
                    current_name.clone(),
                ],
            )
            .await?;
            changed = true;
        }
        Ok::<bool, Problem>(changed)
    }
    .await;
    match result {
        Ok(changed) => {
            audit_rpc(
                state,
                request_id,
                "linux_user_sync",
                AuditOutcome::Success,
                Some(detail),
            );
            Ok(RpcResult::LinuxUser(LinuxUserResult {
                username: new_username,
                uid: params.new_uid,
                gid: params.new_gid,
                changed,
            }))
        }
        Err(problem) => {
            audit_rpc(
                state,
                request_id,
                "linux_user_sync",
                AuditOutcome::Failure,
                Some(serde_json::json!({ "code": problem.code, "user_id": params.user_id })),
            );
            Err(problem)
        }
    }
}

async fn linux_user_delete(
    state: &HelperState,
    params: LinuxUserDeleteParams,
    request_id: RequestId,
) -> Result<RpcResult, Problem> {
    ensure_host_uid_gid(params.uid, params.gid)?;
    crate::commands::ensure_linux_username(params.username.trim())?;
    let detail = serde_json::json!({
        "user_id": params.user_id,
        "username": params.username,
        "uid": params.uid,
    });
    let result = async {
        let host_user = User::from_uid(Uid::from_raw(params.uid)).map_err(|error| {
            Problem::new(codes::INTERNAL, "查询宿主机用户失败").with_detail(error.to_string())
        })?;
        let Some(host_user) = host_user else {
            return Ok(false);
        };
        if host_user.name != params.username {
            return Err(Problem::new(
                codes::CONFLICT,
                "映射的 Linux 用户名与 ovoNAS 用户名不一致，拒绝删除宿主机账号",
            )
            .with_detail(format!("linux username={}", host_user.name)));
        }
        // 清理该用户的用户态 Podman 容器/镜像/存储，防止 UID 复用后新用户继承旧容器。
        let has_runtime_state = [
            state.runtime.state_dir.join(params.uid.to_string()),
            state.runtime.run_dir.join(params.uid.to_string()),
        ]
        .iter()
        .any(|path| std::fs::symlink_metadata(path).is_ok());
        if has_runtime_state {
            let prepared = state
                .runtime
                .prepare_lenient(&state.identity, params.user_id)?;
            if prepared.uid != params.uid {
                return Err(Problem::new(
                    codes::CONFLICT,
                    "用户态运行时映射 UID 与待删除用户不一致",
                ));
            }
            if prepared.storage_error().is_none() {
                crate::runtime::remove_all_containers(state.executor.as_ref(), &prepared).await?;
            }
            crate::runtime::remove_user_state(&state.runtime, params.uid)?;
        }
        // rootless Podman 会留下 pause 进程；userdel 会因该进程占用 UID 失败。
        crate::runtime::terminate_uid_processes(params.uid)?;
        exec_account_command(state, "userdel", std::slice::from_ref(&host_user.name)).await?;
        if let Ok(Some(group)) = Group::from_gid(Gid::from_raw(params.gid))
            && group.name == params.username
        {
            let _ = exec_account_command(state, "groupdel", std::slice::from_ref(&params.username))
                .await;
        }
        Ok(true)
    }
    .await;
    match result {
        Ok(changed) => {
            audit_rpc(
                state,
                request_id,
                "linux_user_delete",
                AuditOutcome::Success,
                Some(detail),
            );
            Ok(RpcResult::LinuxUser(LinuxUserResult {
                username: params.username,
                uid: params.uid,
                gid: params.gid,
                changed,
            }))
        }
        Err(problem) => {
            audit_rpc(
                state,
                request_id,
                "linux_user_delete",
                AuditOutcome::Failure,
                Some(serde_json::json!({ "code": problem.code, "user_id": params.user_id })),
            );
            Err(problem)
        }
    }
}

async fn user_authenticate(
    state: &HelperState,
    params: UserAuthenticateParams,
    request_id: RequestId,
) -> Result<RpcResult, Problem> {
    let username = params.username.trim().to_owned();
    let Some(entry) = state.identity.find_by_username(&username) else {
        // 对不存在/未映射用户也执行一次 PAM 校验，降低用户名枚举的时序差异。
        let verifier = Arc::clone(&state.verifier);
        let password = params.password;
        let _ = tokio::task::spawn_blocking(move || {
            verifier.verify("__ovonas_no_such_user__", &password)
        })
        .await;
        audit_rpc(
            state,
            request_id,
            "user_authenticate",
            AuditOutcome::Denied,
            Some(serde_json::json!({ "reason": "identity_unmapped" })),
        );
        return Err(Problem::new(codes::UNAUTHENTICATED, "用户名或密码错误"));
    };
    let host_username = match User::from_uid(Uid::from_raw(entry.uid)) {
        Ok(Some(user)) => user.name,
        Ok(None) => {
            audit_rpc(
                state,
                request_id,
                "user_authenticate",
                AuditOutcome::Denied,
                Some(
                    serde_json::json!({ "user_id": entry.user_id, "reason": "host_user_missing" }),
                ),
            );
            return Err(Problem::new(codes::UNAUTHENTICATED, "用户名或密码错误"));
        }
        Err(error) => {
            return Err(
                Problem::new(codes::INTERNAL, "解析宿主机用户失败").with_detail(error.to_string())
            );
        }
    };
    let verifier = Arc::clone(&state.verifier);
    let pam_user = host_username.clone();
    let verification =
        tokio::task::spawn_blocking(move || verifier.verify(&pam_user, &params.password))
            .await
            .unwrap_or_else(|error| {
                Err(VerifyError::Internal(format!("密码校验任务异常：{error}")))
            });
    match verification {
        Ok(()) => {
            audit_rpc(
                state,
                request_id,
                "user_authenticate",
                AuditOutcome::Success,
                Some(serde_json::json!({
                    "user_id": entry.user_id,
                    "uid": entry.uid,
                    "host_username": host_username,
                })),
            );
            Ok(RpcResult::UserAuthenticated(UserAuthResult {
                user_id: entry.user_id,
                uid: entry.uid,
                gid: entry.gid,
                username: entry.username,
                host_username,
            }))
        }
        Err(VerifyError::Rejected | VerifyError::Locked) => {
            audit_rpc(
                state,
                request_id,
                "user_authenticate",
                AuditOutcome::Denied,
                Some(serde_json::json!({ "user_id": entry.user_id, "reason": "rejected" })),
            );
            Err(Problem::new(codes::UNAUTHENTICATED, "用户名或密码错误"))
        }
        Err(VerifyError::Unavailable) => {
            audit_rpc(
                state,
                request_id,
                "user_authenticate",
                AuditOutcome::Failure,
                Some(serde_json::json!({ "user_id": entry.user_id, "code": codes::UNAVAILABLE })),
            );
            Err(Problem::new(codes::UNAVAILABLE, "宿主认证服务不可用"))
        }
        Err(VerifyError::Internal(detail)) => {
            audit_rpc(
                state,
                request_id,
                "user_authenticate",
                AuditOutcome::Failure,
                Some(serde_json::json!({ "user_id": entry.user_id, "code": codes::INTERNAL })),
            );
            Err(Problem::new(codes::INTERNAL, "宿主认证失败").with_detail(detail))
        }
    }
}

async fn user_set_password(
    state: &HelperState,
    params: UserSetPasswordParams,
    request_id: RequestId,
) -> Result<RpcResult, Problem> {
    let entry = state.identity.get(params.user_id)?;
    let host_username = User::from_uid(Uid::from_raw(entry.uid))
        .map_err(|error| {
            Problem::new(codes::INTERNAL, "解析宿主机用户失败").with_detail(error.to_string())
        })?
        .map(|user| user.name)
        .ok_or_else(|| {
            Problem::new(codes::VALIDATION, "宿主机不存在该 UID 对应的用户")
                .with_detail(format!("uid={}", entry.uid))
        })?;
    if crate::commands::ensure_host_username(&host_username).is_err() {
        return Err(Problem::new(codes::VALIDATION, "宿主机用户名不合法"));
    }
    let secret = params.password.expose();
    if secret.contains(['\n', '\r', '\0']) {
        return Err(Problem::new(
            codes::VALIDATION,
            "密码不能包含换行或 NUL 字符",
        ));
    }
    let mut input = format!("{host_username}:{secret}\n").into_bytes();
    let output = state
        .executor
        .run_with_stdin(
            &CommandSpec::new("chpasswd"),
            &input,
            std::time::Duration::from_secs(30),
        )
        .await;
    Zeroize::zeroize(&mut input);
    if !output.success {
        audit_rpc(
            state,
            request_id,
            "user_set_password",
            AuditOutcome::Failure,
            Some(serde_json::json!({
                "user_id": entry.user_id,
                "uid": entry.uid,
                "host_username": host_username,
                "code": codes::INTERNAL,
            })),
        );
        return Err(
            Problem::new(codes::INTERNAL, "修改宿主机 Linux 账号密码失败")
                .with_detail(output.stderr.trim().to_owned()),
        );
    }
    audit_rpc(
        state,
        request_id,
        "user_set_password",
        AuditOutcome::Success,
        Some(serde_json::json!({
            "user_id": entry.user_id,
            "uid": entry.uid,
            "host_username": host_username,
        })),
    );
    Ok(RpcResult::UserPasswordChanged(UserPasswordResult {
        user_id: entry.user_id,
        username: entry.username,
        host_username,
    }))
}

/// 分发层封装：映射校验失败时写审计并直接返回 denied 响应。
fn resolve_or_deny(
    state: &HelperState,
    identity: &mut FileIdentity,
    request_id: RequestId,
    method: &'static str,
) -> Result<(), Box<Response>> {
    match resolve_file_identity(state, identity) {
        Ok(()) => Ok(()),
        Err(problem) => {
            audit_rpc(
                state,
                request_id,
                method,
                AuditOutcome::Failure,
                Some(serde_json::json!({ "code": problem.code })),
            );
            Err(Box::new(Response::denied(
                request_id,
                problem.with_trace(request_id.to_string()),
            )))
        }
    }
}

/// 文件 RPC 的统一入口：用 Helper 自己的映射表覆盖 Core 传来的 uid/gid。
fn resolve_file_identity(state: &HelperState, identity: &mut FileIdentity) -> Result<(), Problem> {
    let entry = state.identity.get(identity.user_id)?;
    // 客户端声明的 uid/gid 必须与映射一致；不一致说明 Core 与 Helper 状态漂移。
    if (identity.uid != 0 && identity.uid != entry.uid)
        || (identity.gid != 0 && identity.gid != entry.gid)
    {
        return Err(Problem::new(
            codes::RPC_TARGET_MISMATCH,
            "文件请求声明的 UID/GID 与 Helper 映射不一致",
        )
        .with_detail(format!(
            "user_id={} 请求 uid={} gid={}，映射 uid={} gid={}",
            identity.user_id, identity.uid, identity.gid, entry.uid, entry.gid
        )));
    }
    identity.uid = entry.uid;
    identity.gid = entry.gid;
    identity.username = Some(entry.username);
    Ok(())
}

/// 执行一个阻塞的文件操作，并写 Helper 审计。
async fn run_file<F>(
    state: &HelperState,
    request_id: RequestId,
    method: &'static str,
    detail: Option<serde_json::Value>,
    task: F,
) -> Result<RpcResult, Problem>
where
    F: FnOnce() -> Result<ovonas_common::rpc::FileOperationResult, Problem> + Send + 'static,
{
    match tokio::task::spawn_blocking(task).await {
        Ok(Ok(result)) => {
            audit_rpc(state, request_id, method, AuditOutcome::Success, detail);
            Ok(RpcResult::File(result))
        }
        Ok(Err(problem)) => {
            let mut detail = detail.unwrap_or_else(|| serde_json::json!({}));
            if let Some(object) = detail.as_object_mut() {
                object.insert("code".to_owned(), serde_json::json!(problem.code));
            }
            audit_rpc(
                state,
                request_id,
                method,
                AuditOutcome::Failure,
                Some(detail),
            );
            Err(problem)
        }
        Err(error) => {
            audit_rpc(
                state,
                request_id,
                method,
                AuditOutcome::Failure,
                Some(serde_json::json!({ "reason": "join_error" })),
            );
            Err(Problem::new(codes::INTERNAL, "文件操作线程异常").with_detail(error.to_string()))
        }
    }
}

async fn get_system_metrics(
    state: &HelperState,
    params: GetSystemMetricsParams,
    request_id: ovonas_common::ids::RequestId,
) -> Result<RpcResult, Problem> {
    let sample = params.sample_millis;
    run_blocking(
        state,
        request_id,
        "get_system_metrics",
        move || crate::metrics::collect(sample),
        RpcResult::SystemMetrics,
    )
    .await
}

async fn get_network_info(
    state: &HelperState,
    _params: GetNetworkInfoParams,
    request_id: ovonas_common::ids::RequestId,
) -> Result<RpcResult, Problem> {
    let settings = state.network.clone();
    run_blocking(
        state,
        request_id,
        "get_network_info",
        move || crate::network::collect_with(&settings),
        |info| RpcResult::NetworkInfo(Box::new(info)),
    )
    .await
}

async fn network_configure(
    state: &HelperState,
    params: ovonas_common::rpc::NetworkConfigureParams,
    request_id: ovonas_common::ids::RequestId,
) -> Result<RpcResult, Problem> {
    use ovonas_common::rpc::{NETWORK_CONFIG_TARGET, OperationKind, network_config_digest};
    let digest = network_config_digest(&params.config);
    if let Err(error) = state.tickets.verify_and_consume(
        &params.ticket.token,
        OperationKind::NetworkManage,
        NETWORK_CONFIG_TARGET,
        &digest,
        Utc::now(),
    ) {
        let problem = Problem::from(error);
        audit_rpc(
            state,
            request_id,
            "network_configure",
            AuditOutcome::Denied,
            Some(serde_json::json!({ "code": problem.code })),
        );
        return Err(problem);
    }
    match crate::network_config::configure(&state.network, state.executor.as_ref(), params.config)
        .await
    {
        Ok(result) => {
            audit_rpc(
                state,
                request_id,
                "network_configure",
                AuditOutcome::Success,
                Some(serde_json::json!({
                    "change_id": result.change_id,
                    "expires_at": result.expires_at,
                    "changed_interfaces": result.changed_interfaces,
                })),
            );
            crate::network_config::schedule_rollback(
                state.network.clone(),
                state.executor.clone(),
                result.change_id.clone(),
                result.expires_at,
            );
            Ok(RpcResult::NetworkConfigured(result))
        }
        Err(problem) => {
            audit_rpc(
                state,
                request_id,
                "network_configure",
                AuditOutcome::Failure,
                Some(serde_json::json!({ "code": problem.code })),
            );
            Err(problem)
        }
    }
}

fn network_confirm(
    state: &HelperState,
    params: ovonas_common::rpc::NetworkConfirmParams,
    request_id: ovonas_common::ids::RequestId,
) -> Result<RpcResult, Problem> {
    match crate::network_config::confirm(&state.network, &params.change_id) {
        Ok(confirmed) => {
            audit_rpc(
                state,
                request_id,
                "network_confirm",
                AuditOutcome::Success,
                Some(serde_json::json!({ "change_id": params.change_id, "confirmed": confirmed })),
            );
            Ok(RpcResult::NetworkConfirmed(
                ovonas_common::rpc::NetworkConfirmResult {
                    change_id: params.change_id,
                    confirmed,
                },
            ))
        }
        Err(problem) => {
            audit_rpc(
                state,
                request_id,
                "network_confirm",
                AuditOutcome::Failure,
                Some(serde_json::json!({ "change_id": params.change_id, "code": problem.code })),
            );
            Err(problem)
        }
    }
}

async fn network_rollback(
    state: &HelperState,
    params: ovonas_common::rpc::NetworkRollbackParams,
    request_id: ovonas_common::ids::RequestId,
) -> Result<RpcResult, Problem> {
    match crate::network_config::rollback(
        &state.network,
        state.executor.as_ref(),
        params.change_id.as_deref(),
    )
    .await
    {
        Ok(change_id) => {
            let rolled_back = change_id.is_some();
            audit_rpc(
                state,
                request_id,
                "network_rollback",
                AuditOutcome::Success,
                Some(serde_json::json!({ "change_id": change_id, "rolled_back": rolled_back })),
            );
            Ok(RpcResult::NetworkRolledBack(
                ovonas_common::rpc::NetworkRollbackResult {
                    change_id,
                    rolled_back,
                },
            ))
        }
        Err(problem) => {
            audit_rpc(
                state,
                request_id,
                "network_rollback",
                AuditOutcome::Failure,
                Some(serde_json::json!({ "code": problem.code })),
            );
            Err(problem)
        }
    }
}

async fn get_service_status(
    state: &HelperState,
    params: GetServiceStatusParams,
    request_id: ovonas_common::ids::RequestId,
) -> Result<RpcResult, Problem> {
    let units = params.units;
    run_blocking(
        state,
        request_id,
        "get_service_status",
        move || crate::services::collect(units.as_deref()),
        RpcResult::ServiceStatus,
    )
    .await
}

async fn check_dependencies(
    state: &HelperState,
    _params: CheckDependenciesParams,
    request_id: ovonas_common::ids::RequestId,
) -> Result<RpcResult, Problem> {
    run_blocking(
        state,
        request_id,
        "check_dependencies",
        crate::dependencies::check,
        RpcResult::Dependencies,
    )
    .await
}

fn pong(state: &HelperState, params: PingParams) -> Pong {
    Pong {
        version: ovonas_common::VERSION.to_owned(),
        uptime_secs: state.started_at.elapsed().as_secs(),
        echo: params.echo,
    }
}

fn system_info(
    _state: &HelperState,
    _params: GetSystemInfoParams,
) -> ovonas_common::rpc::SystemInfo {
    crate::system::collect()
}

/// 二次认证：校验 sudo 密码，通过后在 Helper 内签发一次性令牌。
///
/// 密码只在本函数栈内存在，函数返回即被 `SecretString::drop` 零化。
async fn verify_password(
    state: &HelperState,
    params: VerifyPasswordParams,
    request_id: ovonas_common::ids::RequestId,
) -> Result<RpcResult, Problem> {
    let VerifyPasswordParams {
        admin_user,
        password,
        op,
        target,
        operation_digest,
    } = params;

    let admin_key = admin_user.trim().to_owned();
    if admin_key.is_empty() || target.trim().is_empty() {
        return Err(Problem::new(codes::VALIDATION, "用户名与目标不能为空"));
    }

    // 先查限流：锁定期间不调用 PAM，也不消耗 PAM 侧的重试次数；键始终使用
    // 归一化后的 Core 用户名，避免前后空白制造新的限流桶。
    if let ThrottleDecision::Locked { retry_after } =
        state.throttle.check(&admin_key, Instant::now())
    {
        let problem = Problem::new(
            codes::LOCKED,
            format!(
                "二次认证失败次数过多，请 {} 秒后重试",
                retry_after.as_secs()
            ),
        );
        state.audit.record(
            &AuditEvent::new(
                AuditSource::Helper,
                Actor::administrator(admin_key, None),
                format!("{}.reauth", op.as_str()),
            )
            .with_target(target)
            .with_outcome(AuditOutcome::Denied)
            .with_request_id(request_id.to_string())
            .with_detail(serde_json::json!({ "reason": "throttled" })),
        );
        return Err(problem);
    }

    let audit_base = |outcome: AuditOutcome, detail: Option<serde_json::Value>| {
        let mut event = AuditEvent::new(
            AuditSource::Helper,
            Actor::administrator(admin_key.clone(), None),
            format!("{}.reauth", op.as_str()),
        )
        .with_target(target.clone())
        .with_outcome(outcome)
        .with_request_id(request_id.to_string());

        if let Some(detail) = detail {
            event = event.with_detail(detail);
        }
        state.audit.record(&event);
    };

    // 只允许当前 ovoNAS 用户映射的宿主 Linux 账号：未映射直接 fail-closed，
    // 绝不把调用方传入的字符串直接当作 PAM 用户名。
    let Some(entry) = state.identity.find_by_username(&admin_key) else {
        state.throttle.record_failure(&admin_key, Instant::now());
        audit_base(
            AuditOutcome::Denied,
            Some(serde_json::json!({ "reason": "identity_unmapped" })),
        );
        return Err(Problem::new(codes::REAUTH_FAILED, "密码错误"));
    };
    let host_username = match User::from_uid(Uid::from_raw(entry.uid)) {
        Ok(Some(user)) => user.name,
        Ok(None) => {
            state.throttle.record_failure(&admin_key, Instant::now());
            audit_base(
                AuditOutcome::Denied,
                Some(
                    serde_json::json!({ "user_id": entry.user_id, "reason": "host_user_missing" }),
                ),
            );
            return Err(Problem::new(codes::REAUTH_FAILED, "密码错误"));
        }
        Err(error) => {
            audit_base(
                AuditOutcome::Denied,
                Some(serde_json::json!({
                    "user_id": entry.user_id,
                    "reason": "host_user_lookup_failed",
                    "detail": error.to_string(),
                })),
            );
            return Err(
                Problem::new(codes::INTERNAL, "解析宿主机用户失败").with_detail(error.to_string())
            );
        }
    };

    // PAM 可能阻塞（pam_unix 会 fork unix_chkpwd），放到阻塞线程池，避免卡住 acceptor。
    // 密码随闭包移动，任务结束即被 `SecretString::drop` 零化。
    let verifier = Arc::clone(&state.verifier);
    let verification =
        tokio::task::spawn_blocking(move || verifier.verify(&host_username, &password))
            .await
            .unwrap_or_else(|error| {
                Err(VerifyError::Internal(format!("密码校验任务异常：{error}")))
            });

    match verification {
        Ok(()) => {
            state.throttle.record_success(&admin_key);
            let grant = state.tickets.issue(op, target.clone(), operation_digest);
            audit_base(AuditOutcome::Success, None);
            Ok(RpcResult::Reauth(TicketGrant {
                token: grant.token,
                op,
                target,
                expires_at: grant.expires_at,
            }))
        }
        Err(error) => {
            // 只有"密码/账号不对"计入失败；部署错误（PAM 未初始化）不应把用户锁死。
            if matches!(error, VerifyError::Rejected | VerifyError::Locked) {
                state.throttle.record_failure(&admin_key, Instant::now());
            }
            let code = match error {
                VerifyError::Unavailable => codes::UNAVAILABLE,
                VerifyError::Rejected => codes::REAUTH_FAILED,
                VerifyError::Locked => codes::LOCKED,
                VerifyError::Internal(_) => codes::INTERNAL,
            };
            audit_base(
                AuditOutcome::Denied,
                Some(serde_json::json!({ "reason": error.to_string(), "code": code })),
            );
            Err(Problem::new(code, error.to_string()))
        }
    }
}

/// 消费令牌。P0 用于验证"伪造 / 过期 / 目标不符 / 重放"都会被拒绝。
fn consume_ticket(
    state: &HelperState,
    params: ConsumeTicketParams,
    request_id: ovonas_common::ids::RequestId,
) -> Result<RpcResult, Problem> {
    let ConsumeTicketParams {
        token,
        op,
        target,
        operation_digest,
    } = params;

    let audit_action = format!("{}.ticket_consume", op.as_str());
    let result =
        state
            .tickets
            .verify_and_consume(&token, op, &target, &operation_digest, Utc::now());

    match result {
        Ok(ticket) => {
            state.audit.record(
                &AuditEvent::new(AuditSource::Helper, Actor::system(), audit_action)
                    .with_target(target)
                    .with_outcome(AuditOutcome::Success)
                    .with_request_id(request_id.to_string()),
            );
            Ok(RpcResult::TicketAccepted(TicketAccepted { ticket }))
        }
        Err(error) => {
            let problem: Problem = error.into();
            state.audit.record(
                &AuditEvent::new(AuditSource::Helper, Actor::system(), audit_action)
                    .with_target(target)
                    .with_outcome(AuditOutcome::Denied)
                    .with_request_id(request_id.to_string())
                    .with_detail(serde_json::json!({ "code": problem.code })),
            );
            Err(problem)
        }
    }
}

// ---------------------------------------------------------------------------
// P2：存储（§4 / ADR-0013）
//
// 只读方法 `storage_list_devices` 不做授权；其余方法全部是"高危"：
// 票据 → 独立重建计划 → 独立重扫设备与安全判定 → 命令白名单 → 顺序执行。
//
// 授权目标与摘要规则（与 Core / CLI 共用 `ovonas_common::rpc` 里的助手函数）：
// * 创建/导入：`pool/<name>` + 计划 JSON；
// * 挂载/卸载/scrub/销毁/删记录：池 UUID + `{"pool_id","action"}`（销毁多带 `name`）；
// * 清空：稳定标识路径 + `{"stable_id","level"}`。
// ---------------------------------------------------------------------------

/// 高危操作的独立检查回调：返回本次执行需要跳过的步骤。
async fn probe_device_uuids(
    state: &HelperState,
    devices: &[ovonas_common::rpc::StorageDeviceId],
) -> std::collections::BTreeMap<String, String> {
    let mut map = std::collections::BTreeMap::new();
    for device in devices {
        if let Some(uuid) = storage::probe_fs_uuid(state.executor.as_ref(), &device.as_path()).await
        {
            map.insert(device.as_path(), uuid);
        }
    }
    map
}

type VerifyFn =
    Box<dyn FnOnce(&storage::StorageScan, &dyn HostFs) -> Result<SkipRules, Problem> + Send>;

fn storage_problem(error: ovonas_storage::Error) -> Problem {
    Problem::new(error.code(), error.to_string())
}

/// 拒绝原因写审计，并原样返回给调用方（`Problem` 里不含令牌/密码）。
fn deny_operation(
    state: &HelperState,
    request_id: RequestId,
    planned: &PlannedOperation,
    audit_id: ovonas_common::ids::AuditId,
    reason: &str,
    problem: Problem,
) -> Problem {
    storage::audit_result(
        &state.audit,
        request_id,
        planned,
        AuditOutcome::Denied,
        serde_json::json!({
            "audit_id": audit_id.to_string(),
            "reason": reason,
            "code": problem.code,
            "detail": problem.detail,
        }),
    );
    problem
}

/// 兼容用的额外授权候选（`(op, target, digest)`）。
type Alternative = (OperationKind, String, String);

async fn list_storage_devices(
    state: &HelperState,
    params: StorageListDevicesParams,
    request_id: RequestId,
) -> Result<RpcResult, Problem> {
    let include_smart = params.include_smart.unwrap_or(true);
    match storage::list_devices(
        state.host.as_ref(),
        Arc::clone(&state.executor),
        include_smart,
    )
    .await
    {
        Ok(list) => {
            audit_rpc(
                state,
                request_id,
                "storage_list_devices",
                AuditOutcome::Success,
                Some(serde_json::json!({ "devices": list.items.len() })),
            );
            Ok(RpcResult::StorageDevices(list))
        }
        Err(problem) => {
            audit_rpc(
                state,
                request_id,
                "storage_list_devices",
                AuditOutcome::Failure,
                Some(serde_json::json!({ "code": problem.code })),
            );
            Err(problem)
        }
    }
}

async fn run_high_risk(
    state: &HelperState,
    request_id: RequestId,
    declared: &TicketUse,
    planned: PlannedOperation,
    alternatives: Vec<Alternative>,
    verify: VerifyFn,
    probe_device: Option<String>,
) -> Result<RpcResult, Problem> {
    // 1. 先记录计划（摘要 + 目标 + 命令列表），任何拒绝都留痕。
    let audit_id = storage::audit_plan(&state.audit, request_id, &planned, "plan");

    let mut candidates: Vec<Alternative> =
        vec![(planned.op, planned.target.clone(), planned.digest.clone())];
    candidates.extend(alternatives);

    // 2. 请求里声明的目标/摘要必须命中某个候选（防止 Core 与 Helper 规则漂移）。
    if !candidates.iter().any(|(_, target, digest)| {
        target == &declared.target && digest == &declared.operation_digest
    }) {
        let problem = Problem::new(
            codes::RPC_TARGET_MISMATCH,
            "请求声明的目标或操作摘要与独立重建的计划不一致",
        )
        .with_detail(format!(
            "计划目标 {}，声明目标 {}",
            planned.target, declared.target
        ));
        return Err(deny_operation(
            state,
            request_id,
            &planned,
            audit_id,
            "declared_mismatch",
            problem,
        ));
    }

    // 3. 校验并消费一次性授权（绑定 op / target / digest）。
    //    校验失败不会消费票据，所以按候选顺序重试是安全的。
    let mut ticket_error = None;
    let mut matched = false;
    for (op, target, digest) in &candidates {
        match state
            .tickets
            .verify_and_consume(&declared.token, *op, target, digest, Utc::now())
        {
            Ok(_) => {
                matched = true;
                break;
            }
            Err(error) => {
                if ticket_error.is_none() {
                    ticket_error = Some(Problem::from(error));
                }
            }
        }
    }
    if !matched {
        let problem = ticket_error
            .unwrap_or_else(|| Problem::new(codes::RPC_TICKET_INVALID, "一次性授权无效或已失效"));
        return Err(deny_operation(
            state,
            request_id,
            &planned,
            audit_id,
            "ticket_rejected",
            problem,
        ));
    }

    // 4. 独立重新扫描设备，重新做系统盘判定（不沿用 Core 的结论）。
    let scan = match storage::scan(state.host.as_ref()) {
        Ok(scan) => scan,
        Err(problem) => {
            return Err(deny_operation(
                state,
                request_id,
                &planned,
                audit_id,
                "scan_failed",
                problem,
            ));
        }
    };
    let skip = match verify(&scan, state.host.as_ref()) {
        Ok(skip) => skip,
        Err(problem) => {
            return Err(deny_operation(
                state,
                request_id,
                &planned,
                audit_id,
                "safety_rejected",
                problem,
            ));
        }
    };
    let planned = planned.with_skip(skip);

    // 5. 整批命令先过白名单，再执行：任何一条不合规都不会产生副作用。
    if let Err(problem) = validate_commands(&planned.steps) {
        return Err(deny_operation(
            state,
            request_id,
            &planned,
            audit_id,
            "command_rejected",
            problem,
        ));
    }

    // 6. 顺序执行；任何一步失败立即停止。
    let steps =
        match storage::execute_plan(state.executor.as_ref(), &state.audit, request_id, &planned)
            .await
        {
            Ok(steps) => steps,
            Err(problem) => {
                storage::audit_result(
                    &state.audit,
                    request_id,
                    &planned,
                    AuditOutcome::Failure,
                    serde_json::json!({
                        "audit_id": audit_id.to_string(),
                        "code": problem.code,
                        "detail": problem.detail,
                    }),
                );
                return Err(problem);
            }
        };

    // 7. 创建/导入后探测文件系统 UUID（失败不影响操作本身）。
    let fs_uuid = match probe_device {
        Some(device) => storage::probe_fs_uuid(state.executor.as_ref(), &device).await,
        None => None,
    };

    storage::audit_result(
        &state.audit,
        request_id,
        &planned,
        AuditOutcome::Success,
        serde_json::json!({
            "audit_id": audit_id.to_string(),
            "steps": steps.len(),
            "fs_uuid": fs_uuid,
        }),
    );

    Ok(RpcResult::StorageOperation(StorageOperationOutcome {
        operation: planned.op.as_str().to_owned(),
        target: planned.target.clone(),
        plan_digest: planned.digest.clone(),
        steps,
        fs_uuid,
        message: None,
    }))
}

fn prepare_mount_point(
    mount_path: &str,
    scan: &storage::StorageScan,
    host: &dyn ovonas_storage::host::HostFs,
) -> Result<(), Problem> {
    crate::commands::ensure_safe_mount_point(mount_path)?;
    storage::ensure_mount_point_free(scan, mount_path)?;
    // 测试进程通常不是 root，跳过真实目录创建；生产 Helper 以 root 运行，
    // 从 / 起逐级 openat(O_NOFOLLOW|O_DIRECTORY) 创建，拒绝符号链接组件。
    if nix::unistd::geteuid().is_root() {
        crate::paths::ensure_dir_nofollow(mount_path)?;
    }
    let _ = host;
    Ok(())
}

fn apply_pool_root_owner(mount_path: &str, root_uid: Option<u32>, root_gid: Option<u32>) {
    if !nix::unistd::geteuid().is_root() {
        return;
    }
    let Some(uid) = root_uid else { return };
    let Some(gid) = root_gid else { return };
    if !(1000..=60000).contains(&uid) || !(1000..=60000).contains(&gid) {
        return;
    }
    let dir = match crate::paths::open_dir_nofollow(mount_path) {
        Ok(dir) => dir,
        Err(error) => {
            tracing::warn!(mount_path, uid, gid, %error, "安全打开池根目录失败，跳过改属主");
            return;
        }
    };
    if let Err(error) = nix::unistd::fchown(
        dir.as_fd(),
        Some(nix::unistd::Uid::from_raw(uid)),
        Some(nix::unistd::Gid::from_raw(gid)),
    ) {
        tracing::warn!(mount_path, uid, gid, %error, "设置池根目录属主失败");
        return;
    }
    // 池根是 ovoNAS 管理的共享入口：所有映射用户需要能浏览顶层文件夹并创建自己的
    // 顶层条目；sticky 位阻止普通用户删除/改名他人条目（目录内部仍按 Unix 权限）。
    if let Err(error) = nix::sys::stat::fchmod(
        dir.as_fd(),
        nix::sys::stat::Mode::from_bits_truncate(0o1777),
    ) {
        tracing::warn!(mount_path, %error, "设置池根目录权限失败");
    }
}

async fn create_pool(
    state: &HelperState,
    params: StorageCreatePoolParams,
    request_id: RequestId,
) -> Result<RpcResult, Problem> {
    crate::policy::ensure_mount(&params.mount_path)?;
    let filesystem = storage::parse_filesystem(params.filesystem);
    let devices = storage::parse_devices(&params.devices)?;
    let profiles = storage::parse_profiles(
        filesystem,
        params.data_profile.as_deref(),
        params.metadata_profile.as_deref(),
    )?;
    let plan = CreatePoolPlan::new(
        params.name.trim(),
        filesystem,
        devices,
        params.mount_path.as_str(),
        profiles,
    )
    .map_err(storage_problem)?;

    let target = storage_pool_target(&params.name);
    let planned = PlannedOperation::new(
        OperationKind::StoragePoolCreate,
        target,
        plan.plan_json.clone(),
        plan.steps.clone(),
        DEFAULT_TIMEOUT,
    )
    .with_context(serde_json::json!({
        "devices": plan.devices.iter().map(|device| device.as_path()).collect::<Vec<_>>(),
        "mount_path": params.mount_path,
    }));

    let mount_path = params.mount_path.clone();
    let members = plan.devices.clone();
    let verify_mount = mount_path.clone();
    let verify: VerifyFn = Box::new(move |scan, host| {
        prepare_mount_point(&verify_mount, scan, host)?;
        for device in &members {
            storage::ensure_destructive_target(scan, host, device)?;
        }
        Ok(SkipRules::default())
    });
    let probe = plan.devices.first().map(|device| device.as_path());
    let owner_uid = params.root_uid;
    let owner_gid = params.root_gid;

    let result = run_high_risk(
        state,
        request_id,
        &params.ticket,
        planned,
        Vec::new(),
        verify,
        probe,
    )
    .await?;
    apply_pool_root_owner(&mount_path, owner_uid, owner_gid);
    Ok(result)
}

async fn import_pool(
    state: &HelperState,
    params: StorageImportPoolParams,
    request_id: RequestId,
) -> Result<RpcResult, Problem> {
    crate::policy::ensure_mount(&params.mount_path)?;
    let filesystem = storage::parse_filesystem(params.filesystem);
    let devices = storage::parse_devices(&params.devices)?;
    let profiles = storage::parse_profiles(
        filesystem,
        params.data_profile.as_deref(),
        params.metadata_profile.as_deref(),
    )?;
    let plan = ImportPoolPlan::new(
        params.name.trim(),
        filesystem,
        params.fs_uuid.trim(),
        devices.clone(),
        params.mount_path.as_str(),
        profiles,
    )
    .map_err(storage_problem)?;

    let target = storage_pool_target(&params.name);
    let planned = PlannedOperation::new(
        OperationKind::StoragePoolImport,
        target.clone(),
        plan.plan_json.clone(),
        plan.steps.clone(),
        DEFAULT_TIMEOUT,
    )
    .with_context(serde_json::json!({
        "devices": plan.devices.iter().map(|device| device.as_path()).collect::<Vec<_>>(),
        "mount_path": params.mount_path,
        "fs_uuid": plan.fs_uuid,
    }));

    // 兼容：CLI 的 `storage import` 目前用 `storage.pool.create` 票据，且摘要来自
    // `/storage/pools/plan`（创建计划）。同一个规格重建创建计划即可得到同样的摘要。
    let mut alternatives: Vec<Alternative> = Vec::new();
    if let Ok(create_plan) = CreatePoolPlan::new(
        params.name.trim(),
        filesystem,
        devices.clone(),
        params.mount_path.as_str(),
        profiles,
    ) {
        alternatives.push((
            OperationKind::StoragePoolCreate,
            target,
            operation_digest(
                OperationKind::StoragePoolCreate,
                &storage_pool_target(&params.name),
                &create_plan.plan_json,
            ),
        ));
    }

    let mount_path = params.mount_path.clone();
    let members = plan.devices.clone();
    let fs_uuid = plan.fs_uuid.clone();
    let probed = if filesystem == ovonas_storage::filesystem::FilesystemKind::Btrfs {
        probe_device_uuids(state, &params.devices).await
    } else {
        std::collections::BTreeMap::new()
    };
    let verify_mount = mount_path.clone();
    let verify: VerifyFn = Box::new(move |scan, host| {
        prepare_mount_point(&verify_mount, scan, host)?;
        // 独立确认"已有文件系统 UUID"确实在所选设备上：Core 不能在授权后换一个 UUID。
        ensure_fs_uuid_present(scan, host, &members, &fs_uuid, &probed)?;
        for device in &members {
            ensure_device_unlocked(scan, host, device)?;
        }
        Ok(SkipRules::default())
    });
    let probe = plan.devices.first().map(|device| device.as_path());
    let owner_uid = params.root_uid;
    let owner_gid = params.root_gid;

    let result = run_high_risk(
        state,
        request_id,
        &params.ticket,
        planned,
        alternatives,
        verify,
        probe,
    )
    .await?;
    apply_pool_root_owner(&mount_path, owner_uid, owner_gid);
    Ok(result)
}

async fn mount_pool(
    state: &HelperState,
    params: StorageMountParams,
    request_id: RequestId,
) -> Result<RpcResult, Problem> {
    crate::policy::ensure_mount(&params.mount_path)?;
    let filesystem = storage::parse_filesystem(params.filesystem);
    let devices = storage::parse_devices(&params.devices)?;
    let plan = MountPlan::new(
        params.fs_uuid.trim(),
        filesystem,
        params.mount_path.as_str(),
    )
    .map_err(storage_problem)?;

    let planned = PlannedOperation::new(
        OperationKind::Mount,
        storage_pool_id_target(&params.pool_id),
        storage_pool_action_plan(&params.pool_id, OperationKind::Mount.as_str()),
        plan.steps.clone(),
        DEFAULT_TIMEOUT,
    )
    .with_context(serde_json::json!({
        "mount_path": params.mount_path,
        "fs_uuid": plan.fs_uuid,
    }));
    debug_assert_eq!(
        planned.digest,
        storage_pool_action_digest(OperationKind::Mount, &params.pool_id)
    );

    let mount_path = params.mount_path.clone();
    let fs_uuid = plan.fs_uuid.clone();
    let probed = if filesystem == ovonas_storage::filesystem::FilesystemKind::Btrfs {
        probe_device_uuids(state, &params.devices).await
    } else {
        std::collections::BTreeMap::new()
    };
    let verify_mount = mount_path.clone();
    let verify: VerifyFn = Box::new(move |scan, host| {
        prepare_mount_point(&verify_mount, scan, host)?;
        ensure_fs_uuid_present(scan, host, &devices, &fs_uuid, &probed)?;
        for device in &devices {
            ensure_device_unlocked(scan, host, device)?;
        }
        Ok(SkipRules::default())
    });

    run_high_risk(
        state,
        request_id,
        &params.ticket,
        planned,
        Vec::new(),
        verify,
        None,
    )
    .await
}

/// 开机/启动时自动挂载：仅由 Core 启动流程触发，校验完整后执行 UUID 挂载。
/// 已挂载且文件系统匹配时按幂等成功处理；无用户票据但保留完整审计。
async fn auto_mount_pool(
    state: &HelperState,
    params: StorageAutoMountParams,
    request_id: RequestId,
) -> Result<RpcResult, Problem> {
    crate::policy::ensure_mount(&params.mount_path)?;
    let pool_id = PoolId::from_str(params.pool_id.trim()).map_err(|_| {
        Problem::new(codes::VALIDATION, "pool_id 不是合法的 UUID")
            .with_detail(params.pool_id.clone())
    })?;
    let _ = pool_id;
    let filesystem = storage::parse_filesystem(params.filesystem);
    let devices = storage::parse_devices(&params.devices)?;
    let plan = MountPlan::new(
        params.fs_uuid.trim(),
        filesystem,
        params.mount_path.as_str(),
    )
    .map_err(storage_problem)?;
    let planned = PlannedOperation::new(
        OperationKind::Mount,
        storage_pool_id_target(&params.pool_id),
        storage_pool_action_plan(&params.pool_id, OperationKind::Mount.as_str()),
        plan.steps.clone(),
        DEFAULT_TIMEOUT,
    )
    .with_context(serde_json::json!({
        "auto_mount": true,
        "mount_path": params.mount_path,
        "fs_uuid": plan.fs_uuid,
        "pool": params.pool_name,
    }));
    let audit_id = storage::audit_plan(&state.audit, request_id, &planned, "auto_mount");

    let scan = match storage::scan(state.host.as_ref()) {
        Ok(scan) => scan,
        Err(problem) => {
            storage::audit_result(
                &state.audit,
                request_id,
                &planned,
                AuditOutcome::Failure,
                serde_json::json!({
                    "audit_id": audit_id.to_string(),
                    "code": problem.code,
                    "detail": problem.detail,
                }),
            );
            return Err(problem);
        }
    };
    let mount_path = params.mount_path.clone();
    let fs_uuid = plan.fs_uuid.clone();
    let expected_fs = filesystem.as_str().to_owned();
    let skip = if let Some(entry) = scan.mount_at(&mount_path) {
        ensure_mounted_fs_matches(state.host.as_ref(), entry, &fs_uuid, &mount_path)?;
        if entry.fs_type != expected_fs {
            return Err(Problem::new(
                codes::STORAGE_DEVICE_BUSY,
                "挂载点上的文件系统类型与存储池记录不一致，拒绝自动挂载",
            )
            .with_detail(format!("{mount_path}: {} != {expected_fs}", entry.fs_type)));
        }
        SkipRules {
            skip_mount: true,
            ..SkipRules::default()
        }
    } else {
        prepare_mount_point(&mount_path, &scan, state.host.as_ref())?;
        let probed = if filesystem == ovonas_storage::filesystem::FilesystemKind::Btrfs {
            probe_device_uuids(state, &params.devices).await
        } else {
            std::collections::BTreeMap::new()
        };
        ensure_fs_uuid_present(&scan, state.host.as_ref(), &devices, &fs_uuid, &probed)?;
        for device in &devices {
            ensure_device_unlocked(&scan, state.host.as_ref(), device)?;
        }
        SkipRules::default()
    };
    let planned = planned.with_skip(skip);
    if let Err(problem) = validate_commands(&planned.steps) {
        storage::audit_result(
            &state.audit,
            request_id,
            &planned,
            AuditOutcome::Denied,
            serde_json::json!({
                "audit_id": audit_id.to_string(),
                "code": problem.code,
                "detail": problem.detail,
            }),
        );
        return Err(problem);
    }
    let steps =
        match storage::execute_plan(state.executor.as_ref(), &state.audit, request_id, &planned)
            .await
        {
            Ok(steps) => steps,
            Err(problem) => {
                storage::audit_result(
                    &state.audit,
                    request_id,
                    &planned,
                    AuditOutcome::Failure,
                    serde_json::json!({
                        "audit_id": audit_id.to_string(),
                        "code": problem.code,
                        "detail": problem.detail,
                    }),
                );
                return Err(problem);
            }
        };
    storage::audit_result(
        &state.audit,
        request_id,
        &planned,
        AuditOutcome::Success,
        serde_json::json!({
            "audit_id": audit_id.to_string(),
            "steps": steps.len(),
        }),
    );
    Ok(RpcResult::StorageOperation(StorageOperationOutcome {
        operation: planned.op.as_str().to_owned(),
        target: planned.target.clone(),
        plan_digest: planned.digest.clone(),
        steps,
        fs_uuid: None,
        message: None,
    }))
}

/// 成员盘离线时的自动卸载：以 lazy umount 尽快脱离失联文件系统，避免继续写入。
///
/// 不需要用户票据（由 Core 的存储池监控在发现成员离线时触发）；仍执行路径策略、
/// 挂载身份校验与审计。挂载点已经不存在时按幂等成功处理。
async fn auto_unmount_pool(
    state: &HelperState,
    params: StorageAutoUnmountParams,
    request_id: RequestId,
) -> Result<RpcResult, Problem> {
    crate::policy::ensure_mount(&params.mount_path)?;
    let pool_id = PoolId::from_str(params.pool_id.trim()).map_err(|_| {
        Problem::new(codes::VALIDATION, "pool_id 不是合法的 UUID")
            .with_detail(params.pool_id.clone())
    })?;
    let _ = pool_id;
    let mount_path = params.mount_path.trim().to_owned();
    let umount =
        ovonas_storage::mount::umount_command(&mount_path, true, false).map_err(storage_problem)?;
    let planned = PlannedOperation::new(
        OperationKind::Unmount,
        storage_pool_id_target(&params.pool_id),
        storage_pool_action_plan(&params.pool_id, OperationKind::Unmount.as_str()),
        vec![umount],
        DEFAULT_TIMEOUT,
    )
    .with_context(serde_json::json!({
        "auto_unmount": true,
        "mount_path": mount_path,
        "fs_uuid": params.fs_uuid,
        "filesystem": params.filesystem,
    }));
    let audit_id = storage::audit_plan(&state.audit, request_id, &planned, "auto_unmount");

    let scan = match storage::scan(state.host.as_ref()) {
        Ok(scan) => scan,
        Err(problem) => {
            storage::audit_result(
                &state.audit,
                request_id,
                &planned,
                AuditOutcome::Failure,
                serde_json::json!({
                    "audit_id": audit_id.to_string(),
                    "code": problem.code,
                    "detail": problem.detail,
                }),
            );
            return Err(problem);
        }
    };
    let skip = if scan.mount_at(&mount_path).is_none() {
        SkipRules {
            skip_unmount: true,
            ..SkipRules::default()
        }
    } else {
        let entry = storage::ensure_mount_point_present(&scan, &mount_path)?;
        let uuid_matches = entry.fs_uuid.as_deref() == Some(params.fs_uuid.trim());
        let fstype_matches = entry.fs_type == params.filesystem.trim();
        if !(uuid_matches || (entry.fs_uuid.is_none() && fstype_matches)) {
            let problem = Problem::new(
                codes::STORAGE_DEVICE_BUSY,
                "挂载点上的文件系统与存储池记录不一致，拒绝自动卸载",
            )
            .with_detail(format!(
                "{mount_path}：期望 UUID {} 或 {}，实际 {} / {}",
                params.fs_uuid.trim(),
                params.filesystem.trim(),
                entry.fs_uuid.as_deref().unwrap_or("未知"),
                entry.fs_type
            ));
            storage::audit_result(
                &state.audit,
                request_id,
                &planned,
                AuditOutcome::Denied,
                serde_json::json!({
                    "audit_id": audit_id.to_string(),
                    "code": problem.code,
                    "detail": problem.detail,
                }),
            );
            return Err(problem);
        }
        SkipRules::default()
    };
    let planned = planned.with_skip(skip);
    if let Err(problem) = validate_commands(&planned.steps) {
        storage::audit_result(
            &state.audit,
            request_id,
            &planned,
            AuditOutcome::Denied,
            serde_json::json!({
                "audit_id": audit_id.to_string(),
                "code": problem.code,
                "detail": problem.detail,
            }),
        );
        return Err(problem);
    }
    let steps =
        match storage::execute_plan(state.executor.as_ref(), &state.audit, request_id, &planned)
            .await
        {
            Ok(steps) => steps,
            Err(problem) => {
                storage::audit_result(
                    &state.audit,
                    request_id,
                    &planned,
                    AuditOutcome::Failure,
                    serde_json::json!({
                        "audit_id": audit_id.to_string(),
                        "code": problem.code,
                        "detail": problem.detail,
                    }),
                );
                return Err(problem);
            }
        };
    storage::audit_result(
        &state.audit,
        request_id,
        &planned,
        AuditOutcome::Success,
        serde_json::json!({
            "audit_id": audit_id.to_string(),
            "steps": steps.len(),
        }),
    );
    Ok(RpcResult::StorageOperation(StorageOperationOutcome {
        operation: planned.op.as_str().to_owned(),
        target: planned.target.clone(),
        plan_digest: planned.digest.clone(),
        steps,
        fs_uuid: None,
        message: None,
    }))
}

async fn unmount_pool(
    state: &HelperState,
    params: StorageUnmountParams,
    request_id: RequestId,
) -> Result<RpcResult, Problem> {
    crate::policy::ensure_mount(&params.mount_path)?;
    let plan = UnmountPlan::from_mount(params.pool_name.trim(), params.mount_path.as_str())
        .map_err(storage_problem)?;
    let planned = PlannedOperation::new(
        OperationKind::Unmount,
        storage_pool_id_target(&params.pool_id),
        storage_pool_action_plan(&params.pool_id, OperationKind::Unmount.as_str()),
        plan.steps.clone(),
        DEFAULT_TIMEOUT,
    )
    .with_context(serde_json::json!({
        "mount_path": params.mount_path,
        "fs_uuid": params.fs_uuid,
    }));

    let mount_path = params.mount_path.clone();
    let fs_uuid = params.fs_uuid.trim().to_owned();
    let verify: VerifyFn = Box::new(move |scan, host| {
        let entry = ensure_mount_point_present(scan, &mount_path)?;
        ensure_mounted_fs_matches(host, entry, &fs_uuid, &mount_path)?;
        Ok(SkipRules::default())
    });

    run_high_risk(
        state,
        request_id,
        &params.ticket,
        planned,
        Vec::new(),
        verify,
        None,
    )
    .await
}

async fn scrub_pool(
    state: &HelperState,
    params: StorageScrubParams,
    request_id: RequestId,
) -> Result<RpcResult, Problem> {
    crate::policy::ensure_mount(&params.mount_path)?;
    let plan = ScrubPlan::new(params.fs_uuid.trim(), params.mount_path.as_str())
        .map_err(storage_problem)?;
    let planned = PlannedOperation::new(
        OperationKind::FilesystemCheck,
        storage_pool_id_target(&params.pool_id),
        storage_pool_action_plan(&params.pool_id, OperationKind::FilesystemCheck.as_str()),
        plan.steps.clone(),
        DEFAULT_TIMEOUT,
    )
    .with_context(serde_json::json!({
        "mount_path": params.mount_path,
        "fs_uuid": plan.fs_uuid,
    }));

    let mount_path = params.mount_path.clone();
    let fs_uuid = plan.fs_uuid().to_owned();
    let verify: VerifyFn = Box::new(move |scan, host| {
        let entry = ensure_mount_point_present(scan, &mount_path)?;
        ensure_mounted_fs_matches(host, entry, &fs_uuid, &mount_path)?;
        if entry.fs_type != "btrfs" {
            return Err(Problem::new(codes::VALIDATION, "scrub 只支持 Btrfs 存储池")
                .with_detail(format!("{} 上是 {}", mount_path, entry.fs_type)));
        }
        Ok(SkipRules::default())
    });

    run_high_risk(
        state,
        request_id,
        &params.ticket,
        planned,
        Vec::new(),
        verify,
        None,
    )
    .await
}

/// Btrfs 在线扩容：向已挂载的 Btrfs 文件系统添加一块干净的空闲磁盘。
async fn btrfs_device_add(
    state: &HelperState,
    params: StorageBtrfsDeviceAddParams,
    request_id: RequestId,
) -> Result<RpcResult, Problem> {
    crate::policy::ensure_mount(&params.mount_path)?;
    let pool_id = PoolId::from_str(params.pool_id.trim()).map_err(|_| {
        Problem::new(codes::VALIDATION, "pool_id 不是合法的 UUID")
            .with_detail(params.pool_id.clone())
    })?;
    let _ = pool_id;
    let device = storage::parse_device(&params.device)?;
    let existing_devices = storage::parse_devices(&params.existing_devices)?;
    if existing_devices
        .iter()
        .any(|existing| existing.as_path() == device.as_path())
    {
        return Err(
            Problem::new(codes::CONFLICT, "目标设备已经是该存储池的成员")
                .with_detail(device.as_path()),
        );
    }
    let step =
        ovonas_storage::filesystem::btrfs::device_add(params.mount_path.trim(), &device.as_path())
            .map_err(storage_problem)?;
    let planned = PlannedOperation::new(
        OperationKind::BtrfsDeviceAdd,
        storage_pool_id_target(&params.pool_id),
        storage_btrfs_device_add_plan(&params.pool_id, &device.as_path()),
        vec![step],
        DEFAULT_TIMEOUT,
    )
    .with_context(serde_json::json!({
        "pool": params.pool_name,
        "mount_path": params.mount_path,
        "fs_uuid": params.fs_uuid,
        "device": device.as_path(),
    }));

    let mount_path = params.mount_path.clone();
    let fs_uuid = params.fs_uuid.trim().to_owned();
    let expected_device = device;
    let existing_paths: Vec<String> = existing_devices.iter().map(|item| item.as_path()).collect();
    let verify: VerifyFn = Box::new(move |scan, host| {
        let entry = ensure_mount_point_present(scan, &mount_path)?;
        ensure_mounted_fs_matches(host, entry, &fs_uuid, &mount_path)?;
        if entry.fs_type != "btrfs" {
            return Err(
                Problem::new(codes::VALIDATION, "只有 Btrfs 存储池支持在线扩容")
                    .with_detail(format!("{mount_path} 当前文件系统为 {}", entry.fs_type)),
            );
        }
        let device_path = expected_device.as_path();
        if existing_paths.iter().any(|path| path == &device_path) {
            return Err(
                Problem::new(codes::CONFLICT, "目标设备已经是该存储池的成员")
                    .with_detail(device_path),
            );
        }
        let found = storage::ensure_destructive_target(scan, host, &expected_device)?;
        if !found.partitions.is_empty() {
            return Err(Problem::new(
                codes::CONFLICT,
                "目标设备存在分区，请先清理分区表和文件系统签名",
            )
            .with_detail(device_path));
        }
        let by_uuid = ovonas_storage::mount::uuid_by_kernel_name(host);
        if by_uuid.contains_key(&found.name) {
            return Err(
                Problem::new(codes::CONFLICT, "目标设备上已有文件系统签名，请先擦除签名")
                    .with_detail(device_path),
            );
        }
        Ok(SkipRules::default())
    });
    run_high_risk(
        state,
        request_id,
        &params.ticket,
        planned,
        Vec::new(),
        verify,
        None,
    )
    .await
}

async fn destroy_pool(
    state: &HelperState,
    params: StorageDestroyPoolParams,
    request_id: RequestId,
) -> Result<RpcResult, Problem> {
    crate::policy::ensure_mount(&params.mount_path)?;
    let pool_id = PoolId::from_str(params.pool_id.trim()).map_err(|_| {
        Problem::new(codes::VALIDATION, "pool_id 不是合法的 UUID")
            .with_detail(params.pool_id.clone())
    })?;
    let filesystem = storage::parse_filesystem(params.filesystem);
    let devices = storage::parse_devices(&params.devices)?;
    let plan = DestroyPoolPlan::from_parts(
        pool_id,
        params.name.trim(),
        filesystem,
        params.fs_uuid.trim(),
        &devices,
        std::path::Path::new(params.mount_path.trim()),
    )
    .map_err(storage_problem)?;

    let planned = PlannedOperation::new(
        OperationKind::StoragePoolDestroy,
        storage_pool_id_target(&params.pool_id),
        storage_pool_destroy_plan(&params.pool_id, &params.name),
        plan.steps.clone(),
        DEFAULT_TIMEOUT,
    )
    .with_context(serde_json::json!({
        "mount_path": params.mount_path,
        "fs_uuid": params.fs_uuid,
        "devices": plan.devices.iter().map(|device| device.as_path()).collect::<Vec<_>>(),
    }));
    debug_assert_eq!(
        planned.digest,
        storage_pool_destroy_digest(&params.pool_id, &params.name)
    );

    let mount_path = params.mount_path.clone();
    let fs_uuid = params.fs_uuid.trim().to_owned();
    let members = plan.devices.clone();
    let verify: VerifyFn = Box::new(move |scan, host| {
        // 已挂载时必须确认挂的是同一个文件系统，避免误卸别人的挂载。
        if scan.mount_at(&mount_path).is_some() {
            let entry = ensure_mount_point_present(scan, &mount_path)?;
            ensure_mounted_fs_matches(host, entry, &fs_uuid, &mount_path)?;
        }
        // 成员缺失时跳过它的 wipefs（不能对已经不存在的设备执行命令）。
        let mut missing = std::collections::BTreeSet::new();
        for device in &members {
            if scan.find_device(host, device).is_none() {
                missing.insert(device.as_path());
            } else {
                storage::ensure_destructive_target_for_unmount(scan, host, device, &mount_path)?;
            }
        }
        Ok(SkipRules {
            missing_devices: missing,
            skip_unmount: scan.mount_at(&mount_path).is_none(),
            skip_mount: false,
        })
    });

    run_high_risk(
        state,
        request_id,
        &params.ticket,
        planned,
        Vec::new(),
        verify,
        None,
    )
    .await
}

async fn wipe_device(
    state: &HelperState,
    params: StorageWipeDeviceParams,
    request_id: RequestId,
) -> Result<RpcResult, Problem> {
    let device = storage::parse_device(&params.device)?;
    let level = storage::parse_wipe_level(&params.level)?;

    let stable_id = params.device.as_path();
    let plan = WipePlan::new(vec![device.clone()], level).map_err(storage_problem)?;
    let planned = PlannedOperation::new(
        OperationKind::DiskWipe,
        stable_id.clone(),
        storage_wipe_plan(&stable_id, &params.level),
        plan.steps.clone(),
        WIPE_TIMEOUT,
    )
    .with_context(serde_json::json!({
        "device": stable_id,
        "level": params.level,
    }));
    debug_assert_eq!(
        planned.digest,
        storage_wipe_digest(&stable_id, &params.level)
    );

    let verify: VerifyFn = Box::new(move |scan, host| {
        storage::ensure_destructive_target(scan, host, &device)?;
        Ok(SkipRules::default())
    });

    run_high_risk(
        state,
        request_id,
        &params.ticket,
        planned,
        Vec::new(),
        verify,
        None,
    )
    .await
}
