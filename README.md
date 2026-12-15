# unbound-updater

Unbound 生态跨平台 Rust 自更新工作区，按“零依赖核心 + UI 无关传输引擎 + 零依赖发布 CLI”三层拆分，供桌面应用、CLI 工具与 CI 发布流水线统一复用：

- **`crates/unbound-updater-core`**（原 `pengj-updater` 核心库）：**零第三方依赖**（纯 `std`），提供 FIPS 180-4 SHA-256、SemVer 2.0、组件级增量更新清单协议（Schema v1）、纯 Rust 二进制差分（`pengj-delta-v1` / `PJLZ1`）、原子事务替换与逆序回滚、通用外部更新器执行体（`external_updater::run_cli`，支持自动同步 `unbound-installer` 收据与 Windows ARP 版本号）。
- **`crates/unbound-updater`**（Layer 2 纯引擎，**零 UI 依赖**）：基于 `unbound-updater-core` 构建，提供跨应用共享网络档案（`SharedNetworkProfile`）、系统/手动代理、多源 HTTPS 镜像重写与 64 KiB 竞速路由、多线程 HTTP `Range` 断点续传、Ed25519 清单验签、本地离线包三级校验暂存与延迟重启交接（`handoff`）。
- **`crates/unbound-updater-cli`**（零依赖 CLI，二进制名 `unbound-updater`）：提供 `pack-manifest`、`verify-manifest`、`generate-delta`、`apply-delta`、`decompress` 子命令。

> 与 `unbound-settings` / `UpdateBanner` 绑定的设置中心事件桥接层（`AppUpdaterRuntime` / `UpdateSettingsBridge`）保留在 `unbound-ui/unbound-ui` 的 `crates/unbound-updater-ui` 中，保持单向无环依赖：`unbound-ui` → `unbound-updater` → `unbound-updater-core`。
