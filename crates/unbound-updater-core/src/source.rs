//! 远端发布源抽象（[`ReleaseSource`]）、零重依赖 GitHub Releases 实现与离线测试桩。
//!
//! 默认 [`GitHubReleaseSource`] 基于系统自带 `curl`（Windows 为 `curl.exe`）完成发布发现与下载，
//! 不引入任何异步运行时或重型 TLS 依赖；稳定版优先解析 `/releases/latest` 重定向以规避
//! GitHub 未认证 API 速率限制，预发布通道或回退路径通过轻量纯标准库 JSON 扫描器解析响应。

use std::collections::BTreeMap;
use std::process::Command;

use crate::error::{UpdateError, UpdateResult};
use crate::version::{ReleaseChannel, SemVer, VersionPolicy, normalize_tag};

/// 远端单个发布版本的元数据摘要。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseMetadata {
    /// 规范化后的 Git Tag（带前导 `v`，如 `v0.3.0`）。
    pub tag: String,
    /// 解析后的语义化版本号。
    pub version: SemVer,
    /// 是否标记为预发布版本。
    pub prerelease: bool,
    /// 发布详情页 URL（用于终端提示或日志展示）。
    pub release_url: String,
    /// 该发布版本下资产下载基址（不含末尾斜杠，如 `https://github.com/org/repo/releases/download/v0.3.0`）。
    pub download_base_url: String,
}

impl ReleaseMetadata {
    /// 按 GitHub Releases 标准 URL 规则构造发布元数据。
    pub fn github(repo: &str, raw_tag: &str, prerelease: bool) -> UpdateResult<Self> {
        let (tag, version) = normalize_tag(raw_tag)?;
        let is_pre = prerelease || version.is_prerelease();
        Ok(Self {
            release_url: format!("https://github.com/{repo}/releases/tag/{tag}"),
            download_base_url: format!("https://github.com/{repo}/releases/download/{tag}"),
            tag,
            version,
            prerelease: is_pre,
        })
    }

    /// 拼装指定资产文件的完整下载 URL。
    #[must_use]
    pub fn asset_url(&self, asset_name: &str) -> String {
        format!(
            "{}/{}",
            self.download_base_url.trim_end_matches('/'),
            asset_name
        )
    }
}

/// 发布元数据查询与资产下载抽象接缝。
///
/// 通过该 trait 将网络访问与更新编排逻辑彻底解耦，便于在无网环境中注入 [`MemoryReleaseSource`]
/// 进行 100% 确定性单测。
pub trait ReleaseSource {
    /// 拉取目标仓库的候选发布列表。
    fn list_releases(&self, repo: &str) -> UpdateResult<Vec<ReleaseMetadata>>;

    /// 按 [`VersionPolicy`] 查找最新匹配版本。
    fn fetch_latest_release(
        &self,
        repo: &str,
        policy: &VersionPolicy,
    ) -> UpdateResult<ReleaseMetadata> {
        let releases = self.list_releases(repo)?;
        policy.select_latest(&releases).cloned().ok_or_else(|| {
            UpdateError::ReleaseNotFound(format!(
                "no release matching channel {:?} in `{repo}`",
                policy.channel
            ))
        })
    }

    /// 按显式标签定位单个发布版本（默认优先从发布列表查找，未命中则按 GitHub 标准规则构造）。
    fn fetch_release_by_tag(&self, repo: &str, raw_tag: &str) -> UpdateResult<ReleaseMetadata> {
        let (normalized, ver) = normalize_tag(raw_tag)?;
        if let Ok(releases) = self.list_releases(repo)
            && let Some(found) = releases
                .into_iter()
                .find(|r| r.tag == normalized || r.version == ver)
        {
            return Ok(found);
        }
        ReleaseMetadata::github(repo, &normalized, ver.is_prerelease())
    }

    /// 从指定 URL 下载完整字节内容。
    fn download_bytes(&self, url: &str) -> UpdateResult<Vec<u8>>;
}

/// 从 GitHub `/releases/latest` 重定向后的最终 URL（如 `.../releases/tag/v0.2.0`）提取 Tag。
#[must_use]
pub fn extract_tag_from_redirect_url(url: &str) -> Option<String> {
    let trimmed = url.trim().trim_end_matches('/');
    let (_, tag) = trimmed.rsplit_once("/tag/")?;
    let clean = tag.split(['?', '#']).next().unwrap_or(tag);
    if clean.is_empty() {
        None
    } else {
        Some(clean.to_string())
    }
}

/// 基于系统 `curl` 的零重依赖 GitHub Releases 发布源实现。
#[derive(Debug, Clone)]
pub struct GitHubReleaseSource {
    /// 请求头 `User-Agent` 值。
    pub user_agent: String,
    /// 连接超时秒数。
    pub connect_timeout_secs: u64,
    /// 元数据查询总超时秒数。
    pub metadata_timeout_secs: u64,
    /// 二进制资产下载总超时秒数。
    pub download_timeout_secs: u64,
}

impl Default for GitHubReleaseSource {
    fn default() -> Self {
        Self {
            user_agent: String::from("unbound-updater"),
            connect_timeout_secs: 15,
            metadata_timeout_secs: 30,
            download_timeout_secs: 300,
        }
    }
}

impl GitHubReleaseSource {
    /// 自定义 `User-Agent` 请求头。
    #[must_use]
    pub fn with_user_agent(mut self, user_agent: impl Into<String>) -> Self {
        self.user_agent = user_agent.into();
        self
    }

    /// 通过 HTTP 重定向探测最新稳定版标签，完全绕开未认证 GitHub REST API 速率限制。
    fn fetch_latest_stable_via_redirect(&self, repo: &str) -> Option<ReleaseMetadata> {
        let latest_url = format!("https://github.com/{repo}/releases/latest");
        let curl_bin = if cfg!(windows) { "curl.exe" } else { "curl" };
        let null_sink = if cfg!(windows) { "NUL" } else { "/dev/null" };
        let connect_timeout = self.connect_timeout_secs.to_string();
        let max_time = self.metadata_timeout_secs.to_string();

        let output = Command::new(curl_bin)
            .args([
                "-fsSLI",
                "--connect-timeout",
                &connect_timeout,
                "--max-time",
                &max_time,
                "-H",
                &format!("User-Agent: {}", self.user_agent),
                "-o",
                null_sink,
                "-w",
                "%{url_effective}",
                &latest_url,
            ])
            .output()
            .ok()?;
        if !output.status.success() {
            return None;
        }
        let final_url = String::from_utf8_lossy(&output.stdout);
        let tag = extract_tag_from_redirect_url(&final_url)?;
        ReleaseMetadata::github(repo, &tag, false).ok()
    }
}

impl ReleaseSource for GitHubReleaseSource {
    fn list_releases(&self, repo: &str) -> UpdateResult<Vec<ReleaseMetadata>> {
        let api_url = format!("https://api.github.com/repos/{repo}/releases?per_page=20");
        let bytes = self.download_bytes(&api_url)?;
        let text = String::from_utf8_lossy(&bytes);
        let parsed = parse_github_releases_json(repo, &text);
        if parsed.is_empty() {
            return Err(UpdateError::ReleaseNotFound(format!(
                "no parseable releases found for `{repo}`"
            )));
        }
        Ok(parsed)
    }

    fn fetch_latest_release(
        &self,
        repo: &str,
        policy: &VersionPolicy,
    ) -> UpdateResult<ReleaseMetadata> {
        if policy.channel == ReleaseChannel::Stable
            && let Some(meta) = self.fetch_latest_stable_via_redirect(repo)
            && policy.accepts_release(&meta)
        {
            return Ok(meta);
        }
        let releases = self.list_releases(repo)?;
        policy.select_latest(&releases).cloned().ok_or_else(|| {
            UpdateError::ReleaseNotFound(format!(
                "no release matching channel {:?} in `{repo}`",
                policy.channel
            ))
        })
    }

    fn download_bytes(&self, url: &str) -> UpdateResult<Vec<u8>> {
        let curl_bin = if cfg!(windows) { "curl.exe" } else { "curl" };
        let connect_timeout = self.connect_timeout_secs.to_string();
        let max_time = self.download_timeout_secs.to_string();
        let output = Command::new(curl_bin)
            .args([
                "-fsSL",
                "--connect-timeout",
                &connect_timeout,
                "--max-time",
                &max_time,
                "-H",
                &format!("User-Agent: {}", self.user_agent),
                url,
            ])
            .output()
            .map_err(|err| {
                UpdateError::Transport(format!("failed to invoke `{curl_bin}`: {err}"))
            })?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(UpdateError::Transport(format!(
                "`{curl_bin}` exited with {}: {}",
                output.status,
                stderr.trim()
            )));
        }
        Ok(output.stdout)
    }
}

/// 零依赖轻量解析 GitHub `/repos/{repo}/releases` JSON 数组中的非草稿发布条目。
///
/// 仅提取顶层发布对象中的 `tag_name`、`prerelease` 与 `draft` 字段，不依赖 `serde_json`。
pub(crate) fn parse_github_releases_json(repo: &str, json: &str) -> Vec<ReleaseMetadata> {
    let mut results = Vec::new();
    for obj in split_top_level_json_objects(json) {
        if extract_json_bool(obj, "draft") == Some(true) {
            continue;
        }
        let Some(tag_raw) = extract_json_string(obj, "tag_name") else {
            continue;
        };
        let prerelease = extract_json_bool(obj, "prerelease").unwrap_or(false);
        if let Ok(meta) = ReleaseMetadata::github(repo, &tag_raw, prerelease) {
            results.push(meta);
        }
    }
    results
}

/// 将 JSON 数组（或单个 JSON 对象）拆分为顶层 `{ ... }` 切片集合。
fn split_top_level_json_objects(json: &str) -> Vec<&str> {
    let mut objects = Vec::new();
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    let mut start = None;

    for (idx, ch) in json.char_indices() {
        if in_string {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
            continue;
        }
        match ch {
            '"' => in_string = true,
            '{' => {
                if depth == 0 {
                    start = Some(idx);
                }
                depth += 1;
            }
            '}' if depth > 0 => {
                depth -= 1;
                if depth == 0
                    && let Some(begin) = start.take()
                {
                    objects.push(&json[begin..=idx]);
                }
            }
            _ => {}
        }
    }
    objects
}

/// 从 JSON 对象文本中提取指定键的字符串值（支持常见转义）。
fn extract_json_string(obj: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let mut search_from = 0usize;
    while let Some(rel) = obj[search_from..].find(&needle) {
        let pos = search_from + rel + needle.len();
        let rest = obj[pos..].trim_start();
        if let Some(after_colon) = rest.strip_prefix(':') {
            let value_part = after_colon.trim_start();
            if let Some(quoted) = value_part.strip_prefix('"') {
                let mut out = String::new();
                let mut escaped = false;
                for ch in quoted.chars() {
                    if escaped {
                        out.push(ch);
                        escaped = false;
                    } else if ch == '\\' {
                        escaped = true;
                    } else if ch == '"' {
                        return Some(out);
                    } else {
                        out.push(ch);
                    }
                }
            }
        }
        search_from = pos;
    }
    None
}

/// 从 JSON 对象文本中提取指定键的布尔值。
fn extract_json_bool(obj: &str, key: &str) -> Option<bool> {
    let needle = format!("\"{key}\"");
    let mut search_from = 0usize;
    while let Some(rel) = obj[search_from..].find(&needle) {
        let pos = search_from + rel + needle.len();
        let rest = obj[pos..].trim_start();
        if let Some(after_colon) = rest.strip_prefix(':') {
            let value_part = after_colon.trim_start();
            if value_part.starts_with("true") {
                return Some(true);
            }
            if value_part.starts_with("false") {
                return Some(false);
            }
        }
        search_from = pos;
    }
    None
}

/// 供离线单元测试使用的内存发布源桩。
#[derive(Debug, Default, Clone)]
pub struct MemoryReleaseSource {
    releases: Vec<ReleaseMetadata>,
    assets: BTreeMap<String, Vec<u8>>,
    forced_errors: BTreeMap<String, String>,
}

impl MemoryReleaseSource {
    /// 创建空的内存发布源桩。
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 注册一条发布元数据记录。
    #[must_use]
    pub fn with_release(mut self, release: ReleaseMetadata) -> Self {
        self.releases.push(release);
        self
    }

    /// 注册指定 URL 对应的静态下载字节内容。
    #[must_use]
    pub fn with_asset(mut self, url: impl Into<String>, bytes: impl Into<Vec<u8>>) -> Self {
        self.assets.insert(url.into(), bytes.into());
        self
    }

    /// 为指定 URL 注入确定的下载错误（用于测试网络故障分支）。
    #[must_use]
    pub fn with_download_error(mut self, url: impl Into<String>, error: impl Into<String>) -> Self {
        self.forced_errors.insert(url.into(), error.into());
        self
    }
}

impl ReleaseSource for MemoryReleaseSource {
    fn list_releases(&self, _repo: &str) -> UpdateResult<Vec<ReleaseMetadata>> {
        Ok(self.releases.clone())
    }

    fn download_bytes(&self, url: &str) -> UpdateResult<Vec<u8>> {
        if let Some(err) = self.forced_errors.get(url) {
            return Err(UpdateError::Transport(err.clone()));
        }
        self.assets
            .get(url)
            .cloned()
            .ok_or_else(|| UpdateError::Transport(format!("404 not found in memory source: {url}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_github_releases_json_and_skips_drafts() {
        let json = r#"[
            {"tag_name": "v0.4.0-draft", "prerelease": false, "draft": true},
            {"tag_name": "v0.3.0-rc.1", "prerelease": true, "draft": false},
            {"tag_name": "v0.2.1", "prerelease": false, "draft": false}
        ]"#;
        let releases = parse_github_releases_json("pengjiaxusz/demo", json);
        assert_eq!(releases.len(), 2);
        assert_eq!(releases[0].tag, "v0.3.0-rc.1");
        assert!(releases[0].prerelease);
        assert_eq!(releases[1].tag, "v0.2.1");
        assert!(!releases[1].prerelease);
    }
}
