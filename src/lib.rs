//! ovoNAS Root Helper。
//!
//! 安全边界（ADR-0003 / ADR-0010）：
//! - 只接受白名单 RPC，不提供任意 shell、任意路径、任意命令执行；
//! - 所有高危参数在 Helper 侧**重新校验**，不信任 Core 传来的判定结果；
//! - 审计日志与 Core 双写，使用同一个 `AuditId`；
//! - 以 root 运行，但进程本身不具备"任意执行"能力。

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

pub mod audit;
pub mod commands;
pub mod config;
pub mod dependencies;
pub mod files;
pub mod identity;
pub mod metrics;
pub mod network;
pub mod network_config;
pub mod nfs;
pub mod paths;
pub mod policy;
pub mod runtime;
pub mod service;
pub mod services;
pub mod setup_token;
pub mod smb;
pub mod storage;
pub mod system;
pub mod throttle;
