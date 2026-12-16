---
id: 2026-12-15-three-crate-workspace-and-ui-bridge-split
kind: breaking
crates:
  - unbound-updater-core
  - unbound-updater
  - unbound-updater-cli
adrs: []
summary: 仓库重组为三层 Cargo 工作区（unbound-updater-core、unbound-updater、unbound-updater-cli），UI 桥接层保留在 unbound-ui/unbound-ui 的 crates/unbound-updater-ui 中以维持单向无环依赖。
verification:
  - cargo check --workspace
  - cargo nextest run --workspace
  - 确认下游 Cargo.toml 依赖名与 Rust 导入路径已从旧包名切换为 unbound-updater-core 或 unbound-updater。
---

## 变更摘要

对应提交 `19b83ae`（PR #30），本仓库从单 crate 结构重组为三层 Cargo 工作区，工作区许可证统一为 `MIT OR Apache-2.0`：

1. **`crates/unbound-updater-core`（crate 名 `unbound-updater-core`）**：
   - 原 `pengj-updater` 零依赖核心库迁移至此，保持纯标准库（零第三方依赖），对外模块为 `archive`、`checksum`、`delta`、`engine`、`error`、`external_updater`、`layout`、`manifest`、`source`、`version`。
2. **`crates/unbound-updater`（crate 名 `unbound-updater`）**：
   - 新增 UI 无关 Layer 2 增量更新引擎，基于 `unbound-updater-core` 构建，提供 `engine`（`UpdateCoordinator`）、`network`（`SharedNetworkProfile`、`MirrorHttpClient`、代理与 64 KiB 镜像竞速）、`local_package`（离线包三级校验暂存）、`handoff`（延迟重启交接与权限判定）、`progress`、`signature`（`Ed25519ManifestVerifier`）与 `error` 模块，并重导出核心常用类型及 `pub use unbound_updater_core as core;`。
3. **`crates/unbound-updater-cli`（crate 名 `unbound-updater-cli`，二进制名 `unbound-updater`）**：
   - 原 CLI 入口迁移至此，提供 `pack-manifest`、`verify-manifest`、`generate-delta`、`apply-delta`、`decompress` 子命令。
4. **`unbound-updater-ui` 桥接边界**：
   - 与 `unbound-settings` / `UpdateBanner` 绑定的设置中心事件桥接层（`AppUpdaterRuntime` / `UpdateSettingsBridge`）保留在 `unbound-ui/unbound-ui` 的 `crates/unbound-updater-ui` 中，维持单向无环依赖：`unbound-ui` → `unbound-updater` → `unbound-updater-core`。

## 迁移步骤

1. **更新 `Cargo.toml` 依赖声明**：
   - Before（依赖旧单包或从 UI 仓内引用引擎）：
     ```toml
     pengj-updater = { git = "https://github.com/unbound-ui/unbound-updater.git", rev = "<old_sha>" }
     ```
   - After（按层级按需引入零依赖核心或 Layer 2 引擎）：
     ```toml
     # 仅需零依赖核心协议、差分或外部更新器执行体
     unbound-updater-core = { git = "https://github.com/unbound-ui/unbound-updater.git", rev = "<new_sha>" }

     # 需要网络档案、镜像传输、Ed25519 验签与增量更新协调器（无 UI 依赖）
     unbound-updater = { git = "https://github.com/unbound-ui/unbound-updater.git", rev = "<new_sha>" }
     ```
2. **更新 Rust 导入路径**：
   - 原 `pengj_updater::*` 替换为 `unbound_updater_core::*`（或通过 `unbound_updater::core::*` 访问）。
   - Layer 2 引擎类型统一从 `unbound_updater::*` 导入；UI 桥接类型继续从 `unbound-ui` 的 `unbound_updater_ui::*` 导入。
3. **更新 CLI 构建命令**：
   - 如在 CI 或发布脚本中按 package 构建 CLI，由 `-p pengj-updater` 调整为 `-p unbound-updater-cli --bin unbound-updater`。

## 验证要点

- 在下游仓库执行 `cargo check --workspace` 与 `cargo nextest run --workspace`，确认无残留旧 crate 名或失效导入路径。
- 确认依赖图中 `unbound-updater` 与 `unbound-updater-core` 不引入任何 UI crate，保持单向无环依赖。
