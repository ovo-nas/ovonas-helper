#![allow(clippy::unwrap_used, clippy::expect_used)]

//! Helper 白名单分发测试：P0 验收项"伪造 / 过期 / 目标不符的授权被拒绝"。

use std::sync::Arc;
use std::time::Instant;

use ovonas_common::error::codes;
use ovonas_common::rpc::{
    ConsumeTicketParams, IdentityEntry, IdentityPutParams, OperationKind, PingParams, Request,
    RpcRequest, RpcResult, TicketUse, UserCredentialPutParams, VerifyPasswordParams,
    user_identity_digest,
};
use ovonas_common::secret::SecretString;
use ovonas_helper::audit::AuditLog;
use ovonas_helper::service::{HelperState, dispatch};
use ovonas_rpc::TicketSigner;

fn state(dir: &std::path::Path) -> Arc<HelperState> {
    Arc::new(HelperState {
        verifier: Arc::new(ovonas_rpc::RejectingVerifier),
        tickets: TicketSigner::new(vec![3_u8; 32], chrono::Duration::seconds(120)).unwrap(),
        audit: AuditLog::new(dir.join("audit.log")),
        throttle: ovonas_helper::throttle::AuthThrottle::new(5, std::time::Duration::from_secs(60)),
        started_at: Instant::now(),
        executor: Arc::new(ovonas_helper::commands::RealExecutor::new()),
        host: Arc::new(ovonas_storage::host::RealHost::new()),
        files: Arc::new(ovonas_helper::files::FileSessions::default()),
        identity: Arc::new(ovonas_helper::identity::IdentityMap::in_memory()),
        credentials: Arc::new(ovonas_helper::credentials::CredentialMap::in_memory()),
        smb: ovonas_helper::smb::SmbSettings::default(),
        nfs: ovonas_helper::nfs::NfsSettings::default(),
        config_path: dir.join("config.toml"),
    })
}

#[tokio::test]
async fn ping_returns_pong() {
    let dir = tempfile::tempdir().unwrap();
    let request = Request::new(RpcRequest::Ping(PingParams {
        echo: Some("hi".to_owned()),
    }));
    match dispatch(state(dir.path()), request)
        .await
        .into_result()
        .unwrap()
    {
        RpcResult::Pong(pong) => assert_eq!(pong.echo.as_deref(), Some("hi")),
        other => panic!("期望 Pong，实际 {other:?}"),
    }
}

#[tokio::test]
async fn reauth_fails_closed_when_verifier_rejects() {
    let dir = tempfile::tempdir().unwrap();
    let request = Request::new(RpcRequest::VerifyPassword(VerifyPasswordParams {
        admin_user: "alice".to_owned(),
        password: SecretString::new("secret"),
        op: OperationKind::DiskWipe,
        target: "/dev/disk/by-id/ata-x".to_owned(),
        operation_digest: "digest".to_owned(),
    }));

    let response = dispatch(state(dir.path()), request).await;
    match response.result {
        RpcResult::Denied(problem) => assert_eq!(problem.code, codes::UNAVAILABLE),
        other => panic!("期望 Denied，实际 {other:?}"),
    }

    // 失败也必须留下审计记录。
    let audit = std::fs::read_to_string(dir.path().join("audit.log")).unwrap();
    assert!(audit.contains("storage.disk.wipe.reauth"));
    assert!(!audit.contains("secret"), "审计日志不得包含密码");
}

#[tokio::test]
async fn ticket_can_only_be_consumed_once() {
    let dir = tempfile::tempdir().unwrap();
    let state = state(dir.path());
    let grant = state
        .tickets
        .issue(OperationKind::Mount, "/dev/disk/by-id/ata-x", "digest");

    let params = || {
        Request::new(RpcRequest::ConsumeTicket(ConsumeTicketParams {
            token: grant.token.clone(),
            op: OperationKind::Mount,
            target: "/dev/disk/by-id/ata-x".to_owned(),
            operation_digest: "digest".to_owned(),
        }))
    };

    assert!(matches!(
        dispatch(state.clone(), params())
            .await
            .into_result()
            .unwrap(),
        RpcResult::TicketAccepted(_)
    ));

    match dispatch(state, params()).await.result {
        RpcResult::Denied(problem) => assert_eq!(problem.code, codes::RPC_TICKET_CONSUMED),
        other => panic!("期望 Denied(consumed)，实际 {other:?}"),
    }
}

#[tokio::test]
async fn ticket_bound_to_other_target_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let state = state(dir.path());
    let grant = state
        .tickets
        .issue(OperationKind::DiskWipe, "/dev/disk/by-id/ata-x", "digest");

    let request = Request::new(RpcRequest::ConsumeTicket(ConsumeTicketParams {
        token: grant.token,
        op: OperationKind::DiskWipe,
        target: "/dev/disk/by-id/ata-evil".to_owned(),
        operation_digest: "digest".to_owned(),
    }));

    match dispatch(state, request).await.result {
        RpcResult::Denied(problem) => assert_eq!(problem.code, codes::RPC_TARGET_MISMATCH),
        other => panic!("期望 Denied(target mismatch)，实际 {other:?}"),
    }
}

#[derive(Debug)]
struct AlwaysRejected;

impl ovonas_rpc::PasswordVerifier for AlwaysRejected {
    fn verify(
        &self,
        _user: &str,
        _password: &ovonas_common::secret::SecretString,
    ) -> Result<(), ovonas_rpc::VerifyError> {
        Err(ovonas_rpc::VerifyError::Rejected)
    }
}

fn locked_state_with(max_failures: u32, dir: &std::path::Path) -> Arc<HelperState> {
    Arc::new(HelperState {
        verifier: Arc::new(AlwaysRejected),
        tickets: TicketSigner::new(vec![3_u8; 32], chrono::Duration::seconds(120)).unwrap(),
        audit: AuditLog::new(dir.join("audit.log")),
        throttle: ovonas_helper::throttle::AuthThrottle::new(
            max_failures,
            std::time::Duration::from_secs(60),
        ),
        started_at: Instant::now(),
        executor: Arc::new(ovonas_helper::commands::RealExecutor::new()),
        host: Arc::new(ovonas_storage::host::RealHost::new()),
        files: Arc::new(ovonas_helper::files::FileSessions::default()),
        identity: Arc::new(ovonas_helper::identity::IdentityMap::in_memory()),
        credentials: Arc::new(ovonas_helper::credentials::CredentialMap::in_memory()),
        smb: ovonas_helper::smb::SmbSettings::default(),
        nfs: ovonas_helper::nfs::NfsSettings::default(),
        config_path: dir.join("config.toml"),
    })
}

#[tokio::test]
async fn repeated_wrong_passwords_are_throttled_at_helper() {
    let dir = tempfile::tempdir().unwrap();
    let state = locked_state_with(2, dir.path());

    let attempt = || {
        Request::new(RpcRequest::VerifyPassword(VerifyPasswordParams {
            admin_user: "alice".to_owned(),
            password: SecretString::new("wrong"),
            op: OperationKind::Mount,
            target: "/dev/disk/by-id/ata-x".to_owned(),
            operation_digest: "digest".to_owned(),
        }))
    };

    for _ in 0..2 {
        match dispatch(state.clone(), attempt()).await.result {
            RpcResult::Denied(problem) => assert_eq!(problem.code, codes::REAUTH_FAILED),
            other => panic!("期望密码错误，实际 {other:?}"),
        }
    }

    // 第 3 次直接锁定，不再调用 PAM。
    match dispatch(state.clone(), attempt()).await.result {
        RpcResult::Denied(problem) => assert_eq!(problem.code, codes::LOCKED),
        other => panic!("期望被限流，实际 {other:?}"),
    }

    let audit = std::fs::read_to_string(dir.path().join("audit.log")).unwrap();
    assert!(audit.contains("throttled"));
    assert!(!audit.contains("wrong"), "审计不得包含密码");
}

#[tokio::test]
async fn metrics_rpc_returns_snapshot_and_writes_audit() {
    let dir = tempfile::tempdir().unwrap();
    let request = Request::new(RpcRequest::GetSystemMetrics(
        ovonas_common::rpc::GetSystemMetricsParams {
            sample_millis: Some(50),
        },
    ));

    match dispatch(state(dir.path()), request)
        .await
        .into_result()
        .unwrap()
    {
        RpcResult::SystemMetrics(metrics) => {
            assert!(metrics.memory.total_kib >= metrics.memory.used_kib);
            assert!(metrics.cpu.usage_percent <= 100.0);
        }
        other => panic!("期望 SystemMetrics，实际 {other:?}"),
    }

    let audit = std::fs::read_to_string(dir.path().join("audit.log")).unwrap();
    assert!(audit.contains("rpc.get_system_metrics"));
}

#[tokio::test]
async fn network_and_service_rpcs_only_return_read_only_data() {
    let dir = tempfile::tempdir().unwrap();

    let network = Request::new(RpcRequest::GetNetworkInfo(
        ovonas_common::rpc::GetNetworkInfoParams {},
    ));
    match dispatch(state(dir.path()), network)
        .await
        .into_result()
        .unwrap()
    {
        RpcResult::NetworkInfo(info) => assert!(!info.hostname.is_empty()),
        other => panic!("期望 NetworkInfo，实际 {other:?}"),
    }

    let services = Request::new(RpcRequest::GetServiceStatus(
        ovonas_common::rpc::GetServiceStatusParams {
            units: Some(vec!["sshd".to_owned(), "smbd".to_owned()]),
        },
    ));
    match dispatch(state(dir.path()), services)
        .await
        .into_result()
        .unwrap()
    {
        RpcResult::ServiceStatus(list) => {
            // 白名单外的 sshd 被忽略，只查 smbd。
            assert_eq!(list.services.len(), 1);
            assert_eq!(list.services[0].unit, "smbd");
        }
        other => panic!("期望 ServiceStatus，实际 {other:?}"),
    }

    let audit = std::fs::read_to_string(dir.path().join("audit.log")).unwrap();
    assert!(audit.contains("rpc.get_network_info"));
    assert!(audit.contains("rpc.get_service_status"));
}

#[tokio::test]
async fn dependencies_rpc_reports_without_executing_installers() {
    let dir = tempfile::tempdir().unwrap();
    let request = Request::new(RpcRequest::CheckDependencies(
        ovonas_common::rpc::CheckDependenciesParams {},
    ));

    match dispatch(state(dir.path()), request)
        .await
        .into_result()
        .unwrap()
    {
        RpcResult::Dependencies(report) => {
            assert!(!report.distro.id.is_empty());
            assert!(!report.items.is_empty());
        }
        other => panic!("期望 Dependencies，实际 {other:?}"),
    }

    let audit = std::fs::read_to_string(dir.path().join("audit.log")).unwrap();
    assert!(audit.contains("rpc.check_dependencies"));
}

#[tokio::test]
async fn identity_put_requires_ticket_bound_to_uid_gid() {
    let dir = tempfile::tempdir().unwrap();
    let state = state(dir.path());
    let uid = nix::unistd::geteuid().as_raw();
    let entry = IdentityEntry {
        user_id: 7,
        uid,
        gid: uid,
        username: "tester".to_owned(),
    };

    // 无票据：拒绝变更。
    let without = dispatch(
        state.clone(),
        Request::new(RpcRequest::IdentityPut(IdentityPutParams {
            entry: entry.clone(),
            ticket: None,
        })),
    )
    .await;
    match without.result {
        RpcResult::Denied(problem) => assert_eq!(problem.code, codes::REAUTH_REQUIRED),
        other => panic!("期望要求重新认证，实际 {other:?}"),
    }

    // 正确票据：target/digest 由 Helper 根据 entry 重算校验。
    let digest = user_identity_digest(OperationKind::UserCreate, "tester", uid, uid);
    let grant = state
        .tickets
        .issue(OperationKind::UserCreate, "tester", digest.clone());
    let accepted = dispatch(
        state.clone(),
        Request::new(RpcRequest::IdentityPut(IdentityPutParams {
            entry: entry.clone(),
            ticket: Some(TicketUse {
                token: grant.token.clone(),
                op: OperationKind::UserCreate,
                target: "tester".to_owned(),
                operation_digest: digest.clone(),
            }),
        })),
    )
    .await;
    match accepted.result {
        RpcResult::Identity(ovonas_common::rpc::IdentityOperationResult::Entry(saved)) => {
            assert_eq!(saved.uid, uid);
        }
        other => panic!("期望映射成功，实际 {other:?}"),
    }

    // 篡改 uid 后复用旧摘要/票据：必须拒绝。
    let other_uid = uid.saturating_sub(1).max(1000);
    if other_uid != uid {
        let forged = dispatch(
            state,
            Request::new(RpcRequest::IdentityPut(IdentityPutParams {
                entry: IdentityEntry {
                    user_id: 8,
                    uid: other_uid,
                    gid: other_uid,
                    username: "tester".to_owned(),
                },
                ticket: Some(TicketUse {
                    token: grant.token,
                    op: OperationKind::UserCreate,
                    target: "tester".to_owned(),
                    operation_digest: digest,
                }),
            })),
        )
        .await;
        assert!(matches!(forged.result, RpcResult::Denied(_)));
    }
}

#[tokio::test]
async fn reauth_prefers_unified_ovo_credential_over_pam() {
    use argon2::password_hash::{PasswordHasher, SaltString};
    use argon2::{Algorithm, Argon2, Params, Version};

    let dir = tempfile::tempdir().unwrap();
    let state = state(dir.path());
    let params = Params::new(4_096, 1, 1, None).unwrap();
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let salt = SaltString::encode_b64(b"0123456789abcdef").unwrap();
    let hash = argon
        .hash_password(b"unified-password-1", &salt)
        .unwrap()
        .to_string();

    let put = Request::new(RpcRequest::UserCredentialPut(UserCredentialPutParams {
        user_id: 7,
        username: "alice".to_owned(),
        password_hash: hash,
    }));
    match dispatch(state.clone(), put).await.into_result().unwrap() {
        RpcResult::Credential(result) => assert_eq!(result.username, "alice"),
        other => panic!("期望 Credential，实际 {other:?}"),
    }

    let attempt = |password: &str| {
        Request::new(RpcRequest::VerifyPassword(VerifyPasswordParams {
            admin_user: "alice".to_owned(),
            password: SecretString::new(password),
            op: OperationKind::DiskWipe,
            target: "/dev/disk/by-id/ata-x".to_owned(),
            operation_digest: "digest".to_owned(),
        }))
    };

    // 即使 PAM verifier 始终拒绝，统一 ovoNAS 密码也能签发一次性票据。
    match dispatch(state.clone(), attempt("unified-password-1"))
        .await
        .into_result()
        .unwrap()
    {
        RpcResult::Reauth(grant) => assert_eq!(grant.op, OperationKind::DiskWipe),
        other => panic!("期望 Reauth，实际 {other:?}"),
    }
    match dispatch(state, attempt("wrong-password-1"))
        .await
        .into_result()
    {
        Err(problem) => assert_eq!(problem.code, codes::REAUTH_FAILED),
        Ok(other) => panic!("期望拒绝，实际 {other:?}"),
    }
    let audit = std::fs::read_to_string(dir.path().join("audit.log")).unwrap();
    assert!(!audit.contains("unified-password-1"));
    assert!(!audit.contains("wrong-password-1"));
}
