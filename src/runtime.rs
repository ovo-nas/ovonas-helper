//! 容器运行时只读探测（§7.2 / §7.3）。
//!
//! 只执行**编译期固定**的只读 Docker 命令（`version` / `compose version` /
//! `ps -a`），不接收调用方传入的任何参数，也不支持 start/stop/exec 等写操作。
//! 输出完整读取后由本模块解析，不经过命令白名单执行器的 4 KiB 截断。

use std::time::Duration;

use chrono::Utc;
use ovonas_common::error::{Problem, codes};
use ovonas_common::rpc::{ComposeStatus, ContainerInfo, ContainerList, RuntimeStatus};
use ovonas_storage::CommandSpec;
use serde_json::Value;

use crate::commands::CommandExecutor;

const TIMEOUT: Duration = Duration::from_secs(10);
const DOCKER_SOCKET: &str = "/var/run/docker.sock";

async fn run(executor: &dyn CommandExecutor, args: &[&str]) -> Option<(bool, String)> {
    // 固定 argv 经统一白名单执行器执行：不经 shell、无外部环境、参数由
    // `commands::validate_docker` 限定为只读探针。
    let spec = CommandSpec::new("docker").args(args.iter().copied());
    let output = executor.run_large(&spec, TIMEOUT).await;
    // 没有退出码代表无法启动或超时；按“未检测到”处理，保持旧行为。
    output.exit_code?;
    let stdout = output.stdout.trim().to_owned();
    let stderr = output.stderr.trim().to_owned();
    let message = if stdout.is_empty() { stderr } else { stdout };
    Some((output.success, message))
}

/// 探测 Docker Engine / Compose Plugin；任何失败都只降级为“未安装/未运行”。
pub async fn status(executor: &dyn CommandExecutor) -> RuntimeStatus {
    let checked_at = Some(Utc::now());
    let client = run(executor, &["version", "--format", "{{.Client.Version}}"]).await;
    let Some((client_ok, client_version)) = client else {
        return RuntimeStatus {
            runtime: None,
            installed: false,
            running: false,
            version: None,
            compose: None,
            socket_path: None,
            message: Some("未检测到 Docker（可安装 docker.io 或 docker-ce）".to_owned()),
            checked_at,
        };
    };
    if !client_ok || client_version.is_empty() {
        return RuntimeStatus {
            runtime: None,
            installed: false,
            running: false,
            version: None,
            compose: None,
            socket_path: None,
            message: Some(format!(
                "Docker 探测失败：{}",
                if client_version.is_empty() {
                    "命令不可用"
                } else {
                    &client_version
                }
            )),
            checked_at,
        };
    }

    let server = run(executor, &["version", "--format", "{{.Server.Version}}"]).await;
    let (running, version) = match server {
        Some((true, value)) if !value.is_empty() => (true, Some(value)),
        _ => (false, Some(client_version)),
    };

    let compose = run(executor, &["compose", "version", "--short"])
        .await
        .and_then(|(ok, value)| {
            (ok && !value.is_empty()).then_some(ComposeStatus {
                installed: true,
                version: Some(value),
            })
        })
        .unwrap_or(ComposeStatus {
            installed: false,
            version: None,
        });

    let socket_path = std::path::Path::new(DOCKER_SOCKET)
        .exists()
        .then(|| DOCKER_SOCKET.to_owned());

    RuntimeStatus {
        runtime: Some("docker".to_owned()),
        installed: true,
        running,
        version,
        compose: Some(compose),
        socket_path,
        message: (!running).then(|| "Docker 已安装但守护进程未运行".to_owned()),
        checked_at,
    }
}

/// 列出全部容器（包括未登记的；`app_id` 仅从 `ovonas.app` 标签解析）。
pub async fn list_containers(executor: &dyn CommandExecutor) -> Result<ContainerList, Problem> {
    let Some((ok, output)) = run(executor, &["ps", "-a", "--format", "{{json .}}"]).await else {
        return Err(Problem::new(codes::UNAVAILABLE, "无法执行 docker ps"));
    };
    if !ok {
        return Err(Problem::new(codes::UNAVAILABLE, "Docker 守护进程不可用").with_detail(output));
    }
    Ok(ContainerList {
        items: parse_ps(&output),
    })
}

/// 解析 `docker ps --format '{{json .}}'` 的逐行 JSON。
#[must_use]
pub fn parse_ps(output: &str) -> Vec<ContainerInfo> {
    let mut items = Vec::new();
    for line in output.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let Ok(value) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        let text = |key: &str| {
            value
                .get(key)
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned()
        };
        let id = text("ID");
        if id.is_empty() {
            continue;
        }
        let name = text("Names")
            .split(',')
            .next()
            .unwrap_or_default()
            .trim()
            .to_owned();
        let ports = text("Ports")
            .split(',')
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_owned)
            .collect();
        let app_id = text("Labels").split(',').find_map(|label| {
            label
                .trim()
                .strip_prefix("ovonas.app=")
                .filter(|value| !value.is_empty())
                .map(str::to_owned)
        });
        let created_at = text("CreatedAt");
        items.push(ContainerInfo {
            id,
            name,
            image: text("Image"),
            state: text("State").to_ascii_lowercase(),
            status: Some(text("Status")).filter(|value| !value.is_empty()),
            ports,
            app_id,
            created_at: (!created_at.is_empty()).then_some(created_at),
        });
    }
    items
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn status_uses_whitelisted_executor() {
        let executor = crate::commands::RecordingExecutor::with_outputs([
            crate::commands::CommandOutput::with_stdout("24.0.7"),
            crate::commands::CommandOutput::with_stdout("24.0.7"),
            crate::commands::CommandOutput::with_stdout("2.24.6"),
        ]);
        let status = status(&executor).await;
        assert!(status.installed);
        assert!(status.running);
        assert_eq!(status.version.as_deref(), Some("24.0.7"));
        assert_eq!(executor.call_count(), 3);
        assert!(
            executor
                .last_command()
                .unwrap_or_default()
                .starts_with("docker ")
        );
    }

    #[test]
    fn parses_ps_json_lines() {
        let text = r#"{"ID":"abc123","Names":"jellyfin","Image":"jellyfin/jellyfin","State":"running","Status":"Up 2 hours","Ports":"0.0.0.0:8096->8096/tcp","CreatedAt":"2026-12-12 10:00:00 +0800 CST","Labels":"ovonas.app=jellyfin,foo=bar"}
{"ID":"def456","Names":"other","Image":"alpine","State":"exited","Status":"Exited (0)","Ports":"","CreatedAt":"2026-12-11 10:00:00 +0800 CST","Labels":""}"#;
        let items = parse_ps(text);
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].name, "jellyfin");
        assert_eq!(items[0].state, "running");
        assert_eq!(items[0].ports, vec!["0.0.0.0:8096->8096/tcp"]);
        assert_eq!(items[0].app_id.as_deref(), Some("jellyfin"));
        assert!(items[1].app_id.is_none());
    }
}
