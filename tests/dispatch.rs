#![allow(clippy::unwrap_used, clippy::expect_used)]

//! Helper 白名单分发测试：P0 验收项"伪造 / 过期 / 目标不符的授权被拒绝"。

use std::sync::Arc;
use std::time::Instant;

use ovonas_common::error::codes;
use ovonas_common::rpc::{
    ConsumeTicketParams, OperationKind, PingParams, Request, RpcRequest, RpcResult,
    VerifyPasswordParams,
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
        started_at: Instant::now(),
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
