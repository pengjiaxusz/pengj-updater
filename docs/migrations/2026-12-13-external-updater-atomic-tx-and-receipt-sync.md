---
id: 2026-12-13-external-updater-atomic-tx-and-receipt-sync
kind: breaking
crates:
  - unbound-updater-core
adrs: []
summary: 外部更新器重构为独立备份目录原子事务模型（新增 --backup-dir 与 .update-rollback 回滚目录清理），并在事务落盘后自动同步 .unbound-installer-receipt.json 收据与 Windows ARP 版本号。
verification:
  - cargo check --workspace
  - cargo nextest run -p unbound-updater-core --test external_updater_tests
  - 确认宿主调用外部更新器时已移除旧锁检查参数并适配 --backup-dir 与 --target-version 协议。
---

## 变更摘要

对应提交 `ee708d3`、`1c689d9` 与 `f0fe6a3`，对纯标准库通用外部更新器执行体（`external_updater`）及文件事务层（`layout`）进行了两项对外变更：

1. **独立备份目录原子事务模型（防杀软勒索行为误报）**：
   - 不再在目标安装目录中原地批量生成 `.bak-<pid>-<seq>` 备份文件，改为将旧文件保留原文件名移入外部传入的独立备份目录（`--backup-dir`）；跨卷或未指定时自动回落到目标根目录下的隐藏子目录 `.update-rollback/<run-id>/`（常量 `FALLBACK_ROLLBACK_DIR_NAME`）。
   - `ExternalUpdaterOptions` 移除 `extra_lock_check_paths` 字段与 `with_lock_check_path` 方法，新增 `backup_dir: Option<PathBuf>`；`ExternalUpdaterArgs` 移除 `lock_check_paths` 字段，新增 `backup_dir: Option<PathBuf>`，CLI 协议新增 `--backup-dir <DIR>`。
   - `layout` 模块新增 `FileTransactionOptions`、`apply_file_transaction_with_options`、`cleanup_rollback_backups`、`cleanup_stale_backup_dirs`、`CROSS_DEVICE_STAGING_DIR_NAME`、`FALLBACK_ROLLBACK_DIR_NAME`、`DEFAULT_TX_LOCK_RETRY_COUNT`、`DEFAULT_TX_LOCK_RETRY_INTERVAL_MS`；`AtomicTransactionResult` 返回实际使用的 `backup_dir`。
2. **安装收据与 Windows ARP 版本自动同步**：
   - 事务替换完成后，若提供目标版本号（`--target-version <VER>` 或暂存清单版本），自动同步目标目录中的 `.unbound-installer-receipt.json`（常量 `UNBOUND_INSTALLER_RECEIPT_FILENAME`）以及 Windows 注册表 Add/Remove Programs（ARP）`DisplayVersion`。
   - `ExternalUpdaterArgs` 新增 `target_version: Option<String>`；`ExternalUpdaterReport` 新增 `installer_receipt_synced: bool` 与 `arp_version_synced: bool`；`ExternalUpdaterRuntime` trait 新增 `update_arp_display_version` 方法（提供默认实现）。

## 迁移步骤

1. **适配外部更新器选项与启动参数**：
   - Before：
     ```rust
     let opts = ExternalUpdaterOptions::default()
         .with_lock_check_path(target_dir.join("app.exe"));
     ```
   - After：
     ```rust
     let mut opts = ExternalUpdaterOptions::default();
     opts.backup_dir = Some(backup_dir);
     ```
   - 若通过 CLI 参数拉起外部更新器，传入 `--backup-dir <DIR>`（不可为空且不可等于 `--target-dir`）以及 `--target-version <VER>`，以启用独立备份目录与收据/ARP 版本同步。
2. **适配事务结果与残留备份清理**：
   - 如需自定义事务锁重试或备份目录，改用 `apply_file_transaction_with_options(&replacements, &FileTransactionOptions::default().with_backup_dir(...))`。
   - 宿主启动后可调用 `cleanup_rollback_backups(&install_dir)` 与 `cleanup_stale_backup_dirs(...)` 清理历史回滚目录。
3. **适配自定义 `ExternalUpdaterRuntime` 实现**：
   - 若测试或宿主自定义实现了 `ExternalUpdaterRuntime`，按需覆写 `update_arp_display_version` 并检查 `ExternalUpdaterReport` 的 `installer_receipt_synced` / `arp_version_synced` 字段。

## 验证要点

- 执行 `cargo check --workspace` 确认调用点无缺失字段或已移除方法引用。
- 执行 `cargo nextest run -p unbound-updater-core --test external_updater_tests` 验证独立备份目录、回滚恢复及 `.unbound-installer-receipt.json` / ARP 版本同步行为。
