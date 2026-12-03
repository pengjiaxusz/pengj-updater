# pengj-updater

零重型依赖的跨平台 Rust 自更新核心引擎，面向 CLI 工具与桌面应用程序提供统一的版本发现、完整性校验、原子替换、失败自动回滚与离线可测能力。

## 设计特性

- **零第三方依赖**：核心库仅依赖 Rust 标准库（`std`），不引入异步运行时或重型 TLS/HTTP 客户端，编译迅速且零供应链负担。
- **内置 FIPS 180-4 SHA-256 与清单校验**：内置纯 Rust SHA-256 实现与标准 `SHA256SUMS.txt` 解析器，支持双空格、`*filename` 二进制标记与大小写无关比对。
- **语义化版本与通道策略**：完整支持 SemVer 2.0 预发布标识比较，内置 `Stable` / `Prerelease` 通道过滤、降级与强制重装控制。
- **四种统一安装布局（`InstallLayout`）**：
  1. `SingleBinary`：单可执行文件原子替换（如 `bque`），支持压缩包与直出二进制两种发布资产。
  2. `DualBinary`：双可执行文件成对原子替换（如 `pengj-env` 的 CLI + GUI 组合），预校验防半升级、失败全量回滚。
  3. `BinaryWithAssets`：可执行文件与随附资源目录同版本原子切换（如 `pengj-templates` 的 `bin/` + `templates/`），杜绝「新程序配旧资源」错配。
  4. `ExternalUpdater`：桌面端独立外部更新器进程移交（如 `dunting`、`chahu-render-debugger`），完成校验暂存并生成标准化启动参数契约。
- **100% 离线确定性可测**：通过 `ReleaseSource` 与 `ArchiveExtractor` trait 接缝隔离网络与系统解压工具，附带 `MemoryReleaseSource` 与 `MemoryArchiveExtractor` 测试桩。

## 快速上手

```rust
use std::path::PathBuf;
use pengj_updater::{
    GitHubReleaseSource, InstallLayout, SystemArchiveExtractor, UpdateConfig, UpdaterEngine,
    VersionPolicy,
};

fn run_update() -> pengj_updater::UpdateResult<()> {
    let engine = UpdaterEngine::new(GitHubReleaseSource::default(), SystemArchiveExtractor);
    let config = UpdateConfig {
        repo: String::from("pengjiaxusz/bque"),
        current_version: String::from("0.1.0"),
        target_version: None,
        asset_name: String::from("bque-linux-x86_64.tar.gz"),
        checksum_manifest_name: String::from(pengj_updater::CHECKSUM_MANIFEST_NAME),
        verify_checksum: true,
        policy: VersionPolicy::stable(),
        dry_run: true,
        cleanup_old_files: true,
        layout: InstallLayout::SingleBinary {
            install_dir: PathBuf::from("/usr/local/bin"),
            binary_name: String::from("bque"),
            bundle_subdir: Some(String::from("bque")),
            raw_binary_asset: false,
        },
    };
    let report = engine.update(&config)?;
    println!("目标版本: {}", report.target_version);
    Ok(())
}
```

## 核心模块一览

| 模块 | 职责 |
| :--- | :--- |
| `error` | 统一错误类型 `UpdateError` 与 `UpdateResult<T>` |
| `version` | `SemVer` 解析比较、`ReleaseChannel` 与 `VersionPolicy` 通道策略 |
| `checksum` | FIPS 180-4 `sha256_hex`、`parse_sha256sums` 与 `ChecksumVerifier` |
| `source` | `ReleaseSource` trait、`GitHubReleaseSource` 与测试桩 `MemoryReleaseSource` |
| `archive` | `ArchiveExtractor` trait、`SystemArchiveExtractor`、`MemoryArchiveExtractor` 与路径安全校验 |
| `layout` | `InstallLayout` 四种布局策略、原子替换回滚、`cleanup_old_backups` 与 `ExternalUpdaterHandoff` |
| `engine` | `UpdaterEngine` 端到端检查与更新调度、`UpdateConfig` 与报告结构 |

## 语言与提交规范

- 编程标识符、模块名、类型名、函数与公开 API 全部采用英文；
- 代码注释、文档注释与项目文档统一采用中文；
- Git 提交记录遵循中文 Conventional Commits 规范。
