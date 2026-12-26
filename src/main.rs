//! `ovonas-helper` 入口。
//!
//! 由 systemd 以 root 启动（`deploy/systemd/ovonas-helper.service`）。

use std::path::PathBuf;
use std::sync::Arc;

use clap::Parser;
use ovonas_common::audit::{Actor, AuditEvent, AuditOutcome, AuditSource};
use ovonas_common::config::Config;
use ovonas_rpc::server::{
    RejectEvent, RejectionHandler, ServerConfig, serve_on_with_shutdown_observed,
    serve_with_shutdown_observed,
};
use ovonas_rpc::{PasswordVerifier, TicketSigner};
use tracing_subscriber::EnvFilter;

use ovonas_helper::audit::AuditLog;
use ovonas_helper::identity::IdentityMap;
use ovonas_helper::service::{HelperState, dispatch};
use ovonas_helper::smb::SmbSettings;
use ovonas_helper::throttle::AuthThrottle;

#[derive(Debug, Parser)]
#[command(
    name = "ovonas-helper",
    version,
    about = "ovoNAS Root Helper（特权侧）"
)]
struct Args {
    /// 配置文件路径。
    #[arg(long, default_value = "/etc/ovonas/config.toml")]
    config: PathBuf,

    /// 覆盖 socket 路径（调试用；生产环境由 systemd socket activation 提供）。
    #[arg(long)]
    socket: Option<PathBuf>,

    /// 只校验配置与运行环境，不启动服务（用于安装脚本与排障）。
    #[arg(long)]
    check_config: bool,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    let config = Config::load(&args.config)?;
    init_tracing(&config);

    if args.check_config {
        return check_config(&config, args.socket.as_deref());
    }

    let socket_path = args
        .socket
        .clone()
        .unwrap_or_else(|| config.helper.socket.clone());

    let ttl = i64::try_from(config.helper.ticket_ttl_secs).unwrap_or(120);
    let tickets = TicketSigner::load_or_create(
        &config.helper.ticket_key_file,
        chrono::Duration::seconds(ttl),
    )?;

    ovonas_helper::policy::init(
        config.storage.strict_pool_root,
        config.storage.pool_root.clone(),
    );
    cleanup_legacy_nfs();
    let audit = AuditLog::new(config.logging.audit_log.clone());
    let token_path = std::path::Path::new(ovonas_helper::setup_token::DEFAULT_PATH);
    if let Err(error) = ovonas_helper::setup_token::ensure(token_path) {
        tracing::warn!(%error, "确保 setup token 失败");
    }
    let identity = IdentityMap::load(config.helper.identity_map.clone())?;
    let network_settings = ovonas_helper::network_config::NetworkSettings {
        core_gid: nix::unistd::User::from_uid(nix::unistd::Uid::from_raw(config.helper.core_uid))
            .ok()
            .flatten()
            .map(|user| user.gid.as_raw()),
        ..ovonas_helper::network_config::NetworkSettings::default()
    };
    let state = Arc::new(
        HelperState::with_system(
            build_verifier(&config),
            tickets,
            audit.clone(),
            AuthThrottle::new(
                config.auth.login_max_failures,
                std::time::Duration::from_secs(
                    u64::try_from(config.auth.lockout_minutes.max(1)).unwrap_or(15) * 60,
                ),
            ),
            identity,
            SmbSettings {
                config_dir: config.shares.smb_config_dir.clone(),
                include_file: config.shares.smb_include_file.clone(),
                workgroup: config.shares.smb_workgroup.clone(),
            },
            args.config.clone(),
            ovonas_helper::runtime::RuntimeSettings::from_config(&config.runtime),
        )
        .with_network_settings(network_settings),
    );
    ovonas_helper::network_config::resume_pending(&state.network, state.executor.clone());

    tracing::info!(
        version = ovonas_common::VERSION,
        socket = %socket_path.display(),
        "ovonas-helper 启动"
    );

    let server_config = ServerConfig {
        socket_path,
        allowed_uid: core_uid(&config),
        socket_mode: 0o600,
    };

    let handler = move |request: ovonas_common::rpc::Request| {
        let state = state.clone();
        async move { dispatch(state, request).await }
    };

    // 未知方法 / 协议不匹配在解码阶段就被拒绝，永远到不了 `dispatch`；
    // 由服务端观察者把拒绝事件写进同一份审计日志。
    let rejection: RejectionHandler = {
        let audit = audit.clone();
        Arc::new(move |event: RejectEvent| {
            let mut record = AuditEvent::new(AuditSource::Helper, Actor::system(), "rpc.rejected")
                .with_outcome(AuditOutcome::Denied)
                .with_detail(serde_json::json!({
                    "code": event.problem.code,
                    "message": event.problem.message,
                }));
            if let Some(method) = event.method {
                record = record.with_target(method);
            }
            if let Some(request_id) = event.request_id {
                record = record.with_request_id(request_id.to_string());
            }
            audit.record(&record);
        })
    };

    // 生产环境由 systemd socket activation 提供监听 socket；开发模式自行绑定。
    match ovonas_rpc::server::systemd_listener() {
        Some(listener) => {
            let listener = listener?;
            serve_on_with_shutdown_observed(
                listener,
                server_config.allowed_uid,
                handler,
                Some(rejection),
                shutdown_signal(),
            )
            .await?;
        }
        None => {
            serve_with_shutdown_observed(
                server_config,
                handler,
                Some(rejection),
                shutdown_signal(),
            )
            .await?;
        }
    }

    Ok(())
}

/// Core 的运行 uid 由安装脚本写入 `[helper].core_uid`；未写入时保持 0（fail-closed）。
fn core_uid(config: &Config) -> u32 {
    config.helper.core_uid
}

fn build_verifier(config: &Config) -> Arc<dyn PasswordVerifier> {
    #[cfg(feature = "dev-auth")]
    if let Ok(password) = std::env::var("OVONAS_DEV_PASSWORD") {
        let user = std::env::var("OVONAS_DEV_USER").unwrap_or_else(|_| "root".to_owned());
        tracing::warn!("dev-auth 已启用：二次认证使用静态凭据，禁止用于生产");
        return Arc::new(ovonas_rpc::pam::StaticVerifier::new(user, password));
    }

    #[cfg(feature = "pam")]
    {
        tracing::info!(
            service = %config.auth.pam_service,
            "二次认证使用 PAM service（不读取 /etc/sudoers 的 NOPASSWD 设置）"
        );
        Arc::new(ovonas_pam::PamVerifier::new(
            config.auth.pam_service.clone(),
        ))
    }

    #[cfg(not(feature = "pam"))]
    {
        tracing::warn!("未编译 PAM 支持：二次认证 fail-closed，所有高危操作都会被拒绝");
        Arc::new(ovonas_rpc::RejectingVerifier)
    }
}

/// `--check-config`：打印解析后的配置与关键运行参数，供安装脚本与排障使用。
/// 一次性清理已移除的 NFS 协议遗留导出片段（仅删除本程序生成的受管文件）。
fn cleanup_legacy_nfs() {
    let path = std::path::Path::new("/etc/exports.d/ovonas.exports");
    let Ok(text) = std::fs::read_to_string(path) else {
        return;
    };
    if !text.starts_with("# Generated by ovoNAS") {
        return;
    }
    match std::fs::remove_file(path) {
        Ok(()) => {
            tracing::info!("已清理旧版 NFS 导出配置 /etc/exports.d/ovonas.exports");
            let _ = std::process::Command::new("exportfs").arg("-ra").status();
        }
        Err(error) => tracing::warn!(%error, "清理旧版 NFS 导出配置失败"),
    }
}

fn check_config(
    config: &Config,
    socket: Option<&std::path::Path>,
) -> Result<(), Box<dyn std::error::Error>> {
    let socket_path = socket.unwrap_or(&config.helper.socket);

    println!("config: 通过");
    println!("socket: {}", socket_path.display());
    println!("core_uid: {}", config.helper.core_uid);
    if config.helper.core_uid == 0 {
        println!("警告: core_uid=0（未初始化），Helper 将拒绝所有连接（fail-closed）");
    }
    println!("pam_service: {}", config.auth.pam_service);
    println!(
        "ticket_key_file: {}",
        config.helper.ticket_key_file.display()
    );
    println!("audit_log: {}", config.logging.audit_log.display());
    println!("ticket_ttl_secs: {}", config.helper.ticket_ttl_secs);
    println!("--- 完整配置 ---");
    println!("{}", serde_json::to_string_pretty(config)?);

    Ok(())
}

/// SIGTERM / SIGINT：systemd 停止服务时先发 SIGTERM，给正在处理的请求留出时间。
async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(error) => {
                tracing::warn!(error = %error, "无法监听 SIGTERM，仅响应 SIGINT");
                std::future::pending::<()>().await;
            }
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {},
        () = terminate => {},
    }

    tracing::info!("收到退出信号，停止接受新连接");
}

fn init_tracing(config: &Config) {
    let filter = EnvFilter::try_from_default_env()
        .or_else(|_| EnvFilter::try_new(&config.logging.filter))
        .unwrap_or_else(|_| EnvFilter::new("info"));

    let builder = tracing_subscriber::fmt().with_env_filter(filter);
    if config.logging.json {
        builder.json().init();
    } else {
        builder.init();
    }
}
