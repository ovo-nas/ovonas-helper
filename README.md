# ovonas-helper

ovoNAS Root Helper：以 root 运行的特权执行服务，只接受白名单 RPC。Core 非特权，所有特权操作都必须经此处执行并独立复检。

## 模块

| 模块 | 职责 |
|---|---|
| `service.rs` | RPC 分发、票据校验、计划执行、审计 |
| `storage/` | 设备/计划执行、系统盘锁定、挂载/卸载/Scrub/销毁/擦除、Btrfs UUID 解析与在线扩容 |
| `files.rs` | 路径安全校验、`openat` 文件读写会话、上传租约、路径锁、回收站与永久删除、移动清理 |
| `smb.rs` / `nfs.rs` | 生成 Samba include / NFS exports，调用 `smbcontrol` / `exportfs`；`smbpasswd` 密码同步 |
| `identity.rs` | ovoNAS user_id ↔ 宿主机 UID/GID 映射（持久化、权限校验） |
| `runtime.rs` | Docker 运行时只读探测（version/compose/ps）、容器列表 |
| `dependencies.rs` | 依赖能力只读探测与发行版包名提示 |
| `commands.rs` | 命令白名单与参数校验、真实执行器（无 shell） |
| `audit.rs` | Helper 侧 JSON Lines/SQLite 审计 |
| `config.rs` | `ConfigPatch` 白名单配置写回 |

## RPC 与安全

- 50 个白名单方法（完整列表见 `crates/ovonas-common/src/rpc.rs` 与 `docs/architecture.md`）。
- `SO_PEERCRED` 对端校验，`core_uid=0` fail-closed。
- 危险存储操作必须携带一次性 HMAC 票据；Helper 独立重建计划并重算摘要后校验消费。
- 文件 RPC 独立校验 identity 与路径；所有文件操作经 `CredentialGuard` 切换目标 UID/GID，不跟随符号链接。
- Btrfs 在线扩容 `storage_btrfs_device_add`：校验挂载 UUID/filesystem=btrfs、新设备为干净整盘（非系统盘、无分区、无文件系统签名、未挂载/无 holders），再执行 `btrfs device add`。
- 命令白名单不包含包管理器、Shell、任意 git/docker 控制命令。
- 统一账号凭据：`user_credential_put` 将账号 Argon2 PHC 哈希写入 root 0600 的 `credentials.map`；`verify_password` 优先用它独立校验 ovoNAS 账号密码，旧安装未同步时回退 PAM `ovonas`。
- 成员离线自动卸载 RPC `storage_auto_unmount` 为内部无票据操作，但仅做 lazy `umount -l`、路径策略与挂载源校验并写审计。
- 启动自动挂载 RPC `storage_auto_mount` 为内部无票据操作，校验挂载路径策略、成员盘与 UUID、挂载点空闲/已挂载 UUID 与类型一致（幂等跳过），并写审计。
- 不要给 Helper unit 加 `PrivateTmp=yes` / `PrivateMounts=yes` / `ProtectSystem=strict` / `ReadWritePaths=`，否则 Helper 的挂载会对宿主机不可见；使用 `NoNewPrivileges`、`SystemCallFilter=@system-service @mount`、`RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK`。

## PAM

二次认证使用系统 PAM 专用 service `ovonas`，需要 `libpam0g-dev`/pam 与 `pam` feature；缺失时 fail-closed。

## 构建与测试

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
```

## 版本与许可

当前 `0.1.0`（Demo 基线）。AGPL-3.0-or-later，见 [LICENSE](LICENSE)。
