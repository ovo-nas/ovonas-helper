//! `ovonas-helper` 入口。
//!
//! 由 systemd 以 root 启动（`deploy/systemd/ovonas-helper.service`）。

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use clap::Parser;
use ovonas_common::config::Config;
use ovonas_rpc::server::{ServerConfig, serve, serve_on};
use ovonas_rpc::{PasswordVerifier, RejectingVerifier, TicketSigner};
use tracing_subscriber::EnvFilter;

use ovonas_helper::audit::AuditLog;
use ovonas_helper::service::{HelperState, dispatch};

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
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    let config = Config::load(&args.config)?;
    init_tracing(&config);

    let socket_path = args
        .socket
        .clone()
        .unwrap_or_else(|| config.helper.socket.clone());

    let ttl = i64::try_from(config.helper.ticket_ttl_secs).unwrap_or(120);
    let tickets = TicketSigner::load_or_create(
        &config.helper.ticket_key_file,
        chrono::Duration::seconds(ttl),
    )?;

    let state = Arc::new(HelperState {
        verifier: build_verifier(&config),
        tickets,
        audit: AuditLog::new(config.logging.audit_log.clone()),
        started_at: Instant::now(),
    });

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

    // 生产环境由 systemd socket activation 提供监听 socket；开发模式自行绑定。
    match ovonas_rpc::server::systemd_listener() {
        Some(listener) => {
            let listener = listener?;
            serve_on(listener, server_config.allowed_uid, handler).await?;
        }
        None => {
            serve(server_config, handler).await?;
        }
    }

    Ok(())
}

/// Core 的运行 uid 由安装脚本写入 `[helper].core_uid`；未写入时保持 0（fail-closed）。
fn core_uid(config: &Config) -> u32 {
    config.helper.core_uid
}

fn build_verifier(_config: &Config) -> Arc<dyn PasswordVerifier> {
    #[cfg(feature = "dev-auth")]
    {
        if let Ok(password) = std::env::var("OVONAS_DEV_PASSWORD") {
            let user = std::env::var("OVONAS_DEV_USER").unwrap_or_else(|_| "root".to_owned());
            tracing::warn!("dev-auth 已启用：二次认证使用静态凭据，禁止用于生产");
            return Arc::new(ovonas_rpc::pam::StaticVerifier::new(user, password));
        }
    }

    tracing::warn!("未启用 PAM 实现：二次认证 fail-closed，所有高危操作都会被拒绝");
    Arc::new(RejectingVerifier)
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
