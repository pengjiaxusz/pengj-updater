---
id: 2026-12-18-asset-verified-preview-channel
kind: breaking
crates:
  - unbound-updater-core
  - unbound-updater
adrs: []
summary: 支持 Stable / Preview 双通道与 GitHub Release 资产真实存在校验，并将 HTTP 404 与网络故障解耦；IncrementalUpdateRequest 新增 github_repo 与 channel 字段，HttpDownloadResponse 新增 etag 字段，ReleaseMetadata 新增 draft 与 assets 字段。
verification:
  - cargo check --workspace
  - cargo nextest run --workspace
  - 确认下游构造 IncrementalUpdateRequest 时已传入 github_repo 与 channel，并按 Stable / Preview 映射通道设置。
---

## 变更摘要

1. **`unbound-updater-core`**：
   - `ReleaseChannel` 明确为 `Stable` 与 `Preview` 双通道（保留 `ReleaseChannel::Prerelease` 关联常量与 `VersionPolicy::prerelease()` 向后兼容别名）。
   - `ReleaseMetadata` 新增 `draft: bool` 与 `assets: Vec<ReleaseAsset>` 字段（新增 `ReleaseAsset` 结构体及 `has_asset` / `has_all_assets` / `find_asset` 辅助方法）；`parse_github_releases_json` 升级为深度感知扫描器并公开导出。
   - `VersionPolicy` 新增 `preview()` 与 `select_latest_with_assets`；`ReleaseSource` 新增 `fetch_latest_ready_release`；`UpdaterEngine` 新增 `find_ready_release` 与 `check_with_required_assets`。
2. **`unbound-updater`**：
   - 新增 `discovery` 模块（`discover_github_release`、`select_ready_release_for_platform`、`ReleaseDiscoveryCache` 等），通过 `MirrorHttpClient` 查询 `/repos/{repo}/releases?per_page=20`（禁用下载镜像重写，内置 `ETag`/`If-None-Match` 304 缓存）并校验 `update-manifest-{target_platform}.json` 真实存在。
   - `IncrementalUpdateRequest` 新增 `github_repo: Option<String>` 与 `channel: ReleaseChannel` 字段；`UpdateCoordinator::check_incremental_update` 在未设 `manifest_url_override` 时先走资产就绪发现，无更高资产就绪版本或清单 404 时静默返回 `UpToDate`。
   - `UpdaterError` 与 `MirrorHttpClient` 解耦 `HTTP 404` 与网络故障（`404` 时 `is_network_related = false`、不惩罚镜像健康度，新增 `UpdaterError::http_status` / `is_not_found` / `http_status_code`）；`HttpDownloadResponse` 新增 `etag: Option<String>` 字段并支持 `HTTP 304`。

## 迁移步骤

1. **适配 `IncrementalUpdateRequest` 构造**：
   - 为所有 `IncrementalUpdateRequest` 字面量补充 `github_repo` 与 `channel` 字段：
     ```rust
     let req = IncrementalUpdateRequest {
         // ... 既有字段 ...
         github_repo: Some(repo.to_string()),
         channel: ReleaseChannel::Stable, // 或 ReleaseChannel::Preview
     };
     ```
2. **适配自定义 `ArtifactFetcher` / `HttpDownloadResponse` 实现**：
   - 若测试或宿主手动构造 `HttpDownloadResponse`，补充 `etag: None` 字段。
3. **适配通道映射**：
   - 宿主可将稳定版映射至 `ReleaseChannel::Stable`，将预览/测试通道映射至 `ReleaseChannel::Preview`（原 `ReleaseChannel::Prerelease` 仍作为兼容别名保留）。

## 验证要点

- 执行 `cargo check --workspace` 与 `cargo nextest run --workspace`，确认无缺失结构体字段与编译告警。
- 确认在发版编译窗口期（最新 Release 仅部分平台上传资产或清单返回 404）下，检查更新静默进入 `UpToDate` 且不报网络错误。
