# pengj-updater

零重型依赖的跨平台 Rust 自更新核心引擎与增量发布 CLI，面向 CLI 工具与桌面应用程序提供统一的版本发现、完整性校验、组件级增量更新、纯 Rust 二进制差分、原子替换、失败自动回滚、通用外部更新器执行体与离线可测能力。

## 设计特性

- **零第三方依赖**：核心库与 CLI 仅依赖 Rust 标准库（`std`），不引入异步运行时、C 工具链或重型 TLS/压缩绑定，编译迅速且零供应链负担。
- **内置 FIPS 180-4 SHA-256 与清单校验**：内置纯 Rust SHA-256 实现与标准 `SHA256SUMS.txt` 解析器，支持双空格、`*filename` 二进制标记与大小写无关比对。
- **语义化版本与通道策略**：完整支持 SemVer 2.0 预发布标识比较，内置 `Stable` / `Prerelease` 通道过滤、降级与强制重装控制。
- **组件级增量更新清单协议（Schema v1）与更新规划器**：支持 `UpdateManifest` JSON 序列化/反序列化、严格相对路径安全校验、可选 Ed25519 验签抽象，以及基于本地 SHA-256 的确定性 `UpdatePlan`（`Skip` / `ApplyDelta` / `DownloadFull` / `Remove`）与流量节省统计。
- **纯 Rust 二进制差分引擎（`pengj-delta-v1`）**：内置确定性差分生成与防 OOM 边界保护补丁还原，支持体积收益阈值自动省略（默认 70%）与单文件差分失败自动回退完整归档。
- **增强型事务性原子替换**：支持四种统一安装布局（`SingleBinary`、`DualBinary`、`BinaryWithAssets`、`ExternalUpdater`）及文件级 `apply_file_transaction`（覆盖/新增 + `removed_files` 事务性删除 + 逐文件 SHA-256 预校验 + 失败逆序 `.bak` 完整回滚）。
- **通用外部更新器执行体（`external_updater::run_cli`）**：面向桌面应用提供零依赖薄入口执行体，统一实现延迟重启交接参数解析、跨平台 PID 退出轮询、文件占用预检与退避重试、多文件暂存事务清单替换与逆序回滚、单包 `.bak` 兜底替换与复检回滚、结构化日志落盘、Unix 可执行权限恢复与可选新进程拉起。
- **轻量打包与校验 CLI（`pengj-updater`）**：提供 `pack-manifest`、`verify-manifest`、`generate-delta`、`apply-delta`、`decompress` 五个确定性子命令，支持跨版本不可变组件 URL 复用与滑动窗口基线差分。
- **100% 离线确定性可测**：通过 `ReleaseSource`、`ArchiveExtractor` 与 `ExternalUpdaterRuntime` trait 接缝隔离网络、系统解压与操作系统进程/文件锁，附带 `MemoryReleaseSource` 与 `MemoryArchiveExtractor` 测试桩。

## 通用外部更新器薄入口示例

桌面应用仅需保留极简薄入口二进制，声明平台窗口子系统、品牌版本元数据与图标资源，即可复用完整的外部更新器执行体：

```rust,no_run
#![windows_subsystem = "windows"]

fn main() -> std::process::ExitCode {
    let options = pengj_updater::ExternalUpdaterOptions::new(
        "my-app-updater",
        env!("CARGO_PKG_VERSION"),
    )
    .with_lock_retry(20, 250);
    pengj_updater::external_updater::run_cli(options)
}
```

### 外部更新器命令行协议速查

| 参数 | 说明 |
| :--- | :--- |
| `--wait-pid <PID>` | 等待退出的宿主进程 PID（可重复传入多个 PID） |
| `--wait-timeout-ms <MS>` | 等待宿主进程退出超时时间（默认 `60000` 毫秒） |
| `--manifest <PATH>` | 多文件暂存事务清单 JSON 路径（与 `--package` 互斥） |
| `--package <PATH>` | 单包兜底替换文件路径（与 `--manifest` 互斥，需搭配 `--expected-sha256`） |
| `--expected-sha256 <HEX>` | 单包模式预期 64 位十六进制 SHA-256 摘要 |
| `--target-dir <DIR>` | 目标安装根目录（必填） |
| `--target-file <PATH>` | 单包模式显式目标文件路径（可选，缺省按 `--relaunch` 或包文件名推断） |
| `--relaunch <EXE>` | 更新完成后重新拉起的宿主主程序路径 |
| `--no-relaunch` | 禁用更新完成后的自动重拉（适用于静默升级或调试验收） |
| `--log-file <PATH>` | 结构化诊断日志输出路径 |
| `--lock-retry-count <N>` | 文件占用预检最大重试次数（默认 `20`） |
| `--lock-retry-interval-ms <MS>` | 文件占用预检重试间隔毫秒数（默认 `250`） |
| `--lock-check-path <PATH>` | 额外纳入文件占用预检的路径（如伴生 DLL/辅助进程，可重复） |

## CLI 子命令速查

```sh
# 扫描打包目录并生成 update-manifest.json、单文件资产与滑动窗口差分补丁
pengj-updater pack-manifest \
  --root ./dist/v1.1.0 \
  --version 1.1.0 \
  --channel stable \
  --platform linux-x64 \
  --asset-base-url https://github.com/org/app/releases/download/v1.1.0 \
  --immutable-components runtime,assets \
  --delta-targets bin/app \
  --prev-manifest ./history/v1.0.0/update-manifest.json \
  --prev-dir ./history/v1.0.0/root \
  --patch-threshold 0.70 \
  --out-dir ./release-assets

# 校验清单结构、本地资产哈希完整性并演练更新计划
pengj-updater verify-manifest \
  --manifest ./release-assets/update-manifest.json \
  --assets-dir ./release-assets \
  --app-dir ./installed-v1.0.0 \
  --current-version 1.0.0

# 独立二进制差分生成与还原
pengj-updater generate-delta --old app-v1 --new app-v2 --out app.pjdelta
pengj-updater apply-delta --old app-v1 --patch app.pjdelta --out app-v2-restored

# 使用原生 Rust PJLZ1 解码器高速解压 .pjlz 归档
pengj-updater decompress asset.pjlz ./out/asset.bin
```

## 核心模块一览

| 模块 | 职责 |
| :--- | :--- |
| `error` | 统一错误类型 `UpdateError` 与 `UpdateResult<T>` |
| `version` | `SemVer` 解析比较、`ReleaseChannel` 与 `VersionPolicy` 通道策略 |
| `checksum` | FIPS 180-4 `sha256_hex`、`parse_sha256sums` 与 `ChecksumVerifier` |
| `delta` | 纯 Rust 二进制差分引擎（`pengj-delta-v1`）与轻量无损压缩编解码 |
| `manifest` | 增量清单协议 v1、`UpdatePlan` 规划器、`apply_manifest_update` 与 `pack_manifest` |
| `source` | `ReleaseSource` trait、`GitHubReleaseSource` 与测试桩 `MemoryReleaseSource` |
| `archive` | `ArchiveExtractor` trait、`SystemArchiveExtractor`、`MemoryArchiveExtractor` 与路径安全校验 |
| `layout` | `InstallLayout` 四种布局策略、原子替换回滚、`apply_file_transaction` 与 `cleanup_old_backups` |
| `external_updater` | 零依赖通用外部更新器执行体 `run_cli`、`ExternalUpdaterOptions`、占用重试与策略接缝 |
| `engine` | `UpdaterEngine` 端到端检查与更新调度、`UpdateConfig` 与报告结构 |

## 语言与提交规范

- 编程标识符、模块名、类型名、函数与公开 API 全部采用英文；
- 代码注释、文档注释与项目文档统一采用中文；
- Git 提交记录遵循中文 Conventional Commits 规范。
