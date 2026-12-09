//! RPC 白名单分发。
//!
//! P0 只开放 `Ping` / `GetSystemInfo` / `VerifyPassword` / `ConsumeTicket`。
//! 高危业务方法（存储、应用、文件）在 P2/P4 追加，且必须携带一次性授权。

use std::sync::Arc;
use std::time::Instant;

use chrono::Utc;
use ovonas_common::audit::{Actor, AuditEvent, AuditOutcome, AuditSource};
use ovonas_common::error::{Problem, codes};
use ovonas_common::rpc::{
    ConsumeTicketParams, GetSystemInfoParams, PingParams, Pong, Request, Response, RpcRequest,
    RpcResult, TicketAccepted, TicketGrant, VerifyPasswordParams,
};
use ovonas_rpc::{PasswordVerifier, TicketSigner, VerifyError};

use crate::audit::AuditLog;
use crate::throttle::{AuthThrottle, ThrottleDecision};

/// Helper 进程内状态。
pub struct HelperState {
    pub verifier: Arc<dyn PasswordVerifier>,
    pub tickets: TicketSigner,
    pub audit: AuditLog,
    /// 二次认证失败限流（与 Core 登录同参数，见 `[auth]`）。
    pub throttle: AuthThrottle,
    pub started_at: Instant,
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
    };

    match result {
        Ok(result) => Response::ok(request_id, result),
        Err(problem) => {
            tracing::warn!(method, code = %problem.code, "RPC 被拒绝");
            Response::denied(request_id, problem.with_trace(request_id.to_string()))
        }
    }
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

    if admin_user.trim().is_empty() || target.trim().is_empty() {
        return Err(Problem::new(codes::VALIDATION, "用户名与目标不能为空"));
    }

    // 先查限流：锁定期间不调用 PAM，也不消耗 PAM 侧的重试次数。
    if let ThrottleDecision::Locked { retry_after } =
        state.throttle.check(&admin_user, Instant::now())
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
                Actor::administrator(admin_user, None),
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
            Actor::administrator(admin_user.clone(), None),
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

    // PAM 可能阻塞（pam_unix 会 fork unix_chkpwd），放到阻塞线程池，避免卡住 acceptor。
    // 密码随闭包移动，任务结束即被 `SecretString::drop` 零化。
    let verifier = Arc::clone(&state.verifier);
    let pam_user = admin_user.clone();
    let verification = tokio::task::spawn_blocking(move || verifier.verify(&pam_user, &password))
        .await
        .unwrap_or_else(|error| Err(VerifyError::Internal(format!("密码校验任务异常：{error}"))));

    match verification {
        Ok(()) => {
            state.throttle.record_success(&admin_user);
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
                state.throttle.record_failure(&admin_user, Instant::now());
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
