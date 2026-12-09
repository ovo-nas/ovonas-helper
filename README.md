# ovonas-helper

ovoNAS Root Helper：以 root 运行的特权执行服务，只接受白名单 RPC。

本仓库是 [ovoNAS](https://github.com/ovo-nas/ovonas) 多仓库布局中的一个部件，可独立构建、测试与发版。

## 构建

内部依赖以并列目录的 `path` 形式声明，因此本地需要把依赖仓库检出到同级目录：

```text
work/
├── ovonas-helper/
- `../ovonas-common/`
- `../ovonas-rpc/`
```

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
```

## 版本

当前 `0.1.0`，对应 ovoNAS P0 骨架。内部依赖按 Git tag `v0.1.0` 对齐；
跨仓库改动请先发依赖仓库的新 tag，再更新本仓库的 `path`/`tag`。

## 许可

AGPL-3.0-or-later，见 [LICENSE](LICENSE)。
