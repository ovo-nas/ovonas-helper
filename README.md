# ovonas-helper

ovoNAS Root Helper：以 root 运行的特权执行服务，只接受白名单 RPC。Core 非特权，所有特权操作都必须经此处执行并独立复检。

## 模块

| 模块 | 职责 |
|---|---|
| `service.rs` | RPC 分发、票据校验、计划执行、审计 |
| `storage/` | 设备/计划执行、系统盘锁定、挂载/卸载/Scrub/销毁/擦除、Btrfs UUID 解析与在线扩容 |
| `files.rs` | 路径安全校验、`openat` 文件读写会话、上传租约、路径锁、回收站与永久删除 |
| `smb.rs` / `nfs.rs` | 生成 Samba include / NFS exports，调用 `smbcontrol` / `exportfs`；`smbpasswd` 密码同步 |
| `identity.rs` | ovoNAS user_id ↔ 宿主机 UID/GID 映射（持久化、权限校验） |
| `runtime.rs` | 用户态（rootless）Podman：按映射 UID/GID 准备隔离目录与 subuid/subgid、状态/容器/镜像探测、日志、固定模板启停重启删除、Compose 项目、应用商店安全子集部署、用户删除清理 |
| `dependencies.rs` | 依赖能力只读探测与发行版包名提示 |
| `commands.rs` | 命令白名单与参数校验、真实执行器（无 shell）；用户态 Podman 通过 `setpriv --init-groups` 切换目标用户 |
| `audit.rs` | Helper 侧 JSON Lines/SQLite 审计 |
| `config.rs` | `ConfigPatch` 白名单配置写回 |
| `network.rs` / `network_config.rs` | 网络接口/网关/DNS 探测，systemd-networkd/resolved/sysctl 配置写回与 commit-confirm 回滚 |

## RPC 与安全

- 77 个白名单方法（完整列表见 `crates/ovonas-common/src/rpc.rs` 与 `docs/architecture.md`）。
- `SO_PEERCRED` 对端校验，`core_uid=0` fail-closed。
- 危险存储操作必须携带一次性 HMAC 票据；Helper 独立重建计划并重算摘要后校验消费。
- 文件 RPC 独立校验 identity 与路径；所有文件操作经 `CredentialGuard` 切换目标 UID/GID，不跟随符号链接。
- Btrfs 在线扩容 `storage_btrfs_device_add`：校验挂载 UUID/filesystem=btrfs、新设备为干净整盘（非系统盘、无分区、无文件系统签名、未挂载/无 holders），再执行 `btrfs device add`。
- 命令白名单包含 `networkctl`（仅 `reload` / `reconfigure <接口>`）、`resolvectl`（仅 `flush-caches`）、`systemctl`（仅 `restart systemd-resolved.service`）、`sysctl`（仅受管性能 drop-in）、`chpasswd`（仅空参数）、`useradd`/`usermod`/`userdel`/`groupadd`/`groupmod`/`groupdel`（严格固定参数模板）、`smbpasswd`、`podman`（仅固定探针/日志/启停重启删除/rmi 模板）、`podman-compose`（仅 `--version` 与固定 `-p <项目> -f compose.yaml <up -d|start|stop|restart|down>` 模板）；不包含包管理器、Shell、任意 git/docker 控制命令。
- 用户态 Podman：`get_runtime_status` / `runtime_list_containers` / `runtime_container_logs` / `runtime_list_images` 按 `user_id` 解析映射 Linux 账号，以 `setpriv --init-groups` 执行；`runtime_container_action` 与 `runtime_image_remove` 必须携带绑定动作/对象 ID 的票据，且容器必须带 `ovonas.managed=true`；Helper 独立校验状态后执行固定模板并消费票据。删除 Linux 用户前先清理用户态容器与 `/var/lib/ovonas-runtime/<uid>`、`/run/ovonas-runtime/<uid>`。
- 首次安装令牌：`setup_token_verify` 校验 root 0600 `/var/lib/ovonas/setup-token`。
- 应用商店：`app_install` / `app_update` / `app_uninstall` 校验固定项目名、Compose 安全子集与 SHA-256，独立重算票据摘要后复用固定 Compose 模板；卸载只删应用项目目录与记录，保留命名卷。
- 统一 Linux 密码：`user_authenticate` 解析 ovoNAS 用户名映射的宿主机 Linux 账号并走 PAM 校验密码；`user_set_password` 无参数调用 `chpasswd`（stdin 写入，密码零化）更新映射 Linux 账号；`verify_password` 同样按映射 Linux 账号走 PAM 校验。
- Linux 用户生命周期：`linux_user_ensure`（`groupadd`/`useradd -M -s /usr/sbin/nologin`）、`linux_user_sync`（`usermod -l/-u/-g`、`groupmod -n/-g`、必要时 `groupadd`）、`linux_user_delete`（`userdel`，私有主组 `groupdel`，保留文件）、`linux_user_next_ids`（查询下一个空闲且 UID=GID 的 ≥10000 值）；命令参数严格固定模板校验。
- 成员离线自动卸载 RPC `storage_auto_unmount` 为内部无票据操作，但仅做 lazy `umount -l`、路径策略与挂载源校验并写审计。
- 启动自动挂载 RPC `storage_auto_mount` 为内部无票据操作，校验挂载路径策略、成员盘与 UUID、挂载点空闲/已挂载 UUID 与类型一致（幂等跳过），并写审计。
- 不要给 Helper unit 加 `PrivateTmp=yes` / `PrivateMounts=yes` / `ProtectSystem=strict` / `ReadWritePaths=`，否则 Helper 的挂载会对宿主机不可见；使用 `SystemCallFilter=@system-service @mount seccomp sethostname setdomainname`、`RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK`。用户态 Podman 需要调用 setuid 的 `newuidmap/newgidmap`，因此 Helper unit 的 `NoNewPrivileges=no`（Helper 本身已是 root）；详见 `deploy/README.md`。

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
