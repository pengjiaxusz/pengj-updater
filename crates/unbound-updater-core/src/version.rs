//! 语义化版本解析、比较与发布通道策略。
//!
//! 支持可选前导 `v`、`+build` 构建元数据忽略以及遵循 SemVer 2.0 规范的预发布标识符比较，
//! 并通过 [`VersionPolicy`] 控制稳定版（`Stable`）/预览版（`Preview`）通道过滤、
//! 资产真实存在校验、降级与强制重装行为。

use std::cmp::Ordering;
use std::fmt;

use crate::error::{UpdateError, UpdateResult};
use crate::source::ReleaseMetadata;

/// 语义化版本号（支持可选前导 `v`、预发布后缀与构建元数据）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemVer {
    /// 主版本号。
    pub major: u64,
    /// 次版本号。
    pub minor: u64,
    /// 修订号。
    pub patch: u64,
    /// 可选预发布标识（如 `rc.1`、`beta.2`）。
    pub pre: Option<String>,
}

impl SemVer {
    /// 解析 `v0.2.0`、`0.2.0`、`0.2.0-rc.1` 或 `1.2.3-beta.1+build.5` 格式的语义化版本号。
    pub fn parse(raw: &str) -> UpdateResult<Self> {
        let trimmed = raw.trim();
        let without_prefix = trimmed.strip_prefix('v').unwrap_or(trimmed);
        // 按 SemVer 2.0 规范忽略 `+` 之后的构建元数据
        let without_build = match without_prefix.split_once('+') {
            Some((before, build)) if !build.is_empty() => before,
            Some(_) => return Err(UpdateError::InvalidVersion(raw.to_string())),
            None => without_prefix,
        };
        let (core, pre) = match without_build.split_once('-') {
            Some((c, p)) if !p.is_empty() && p.split('.').all(|id| !id.is_empty()) => {
                (c, Some(p.to_string()))
            }
            Some(_) => return Err(UpdateError::InvalidVersion(raw.to_string())),
            None => (without_build, None),
        };
        let mut parts = core.split('.');
        let major_str = parts
            .next()
            .ok_or_else(|| UpdateError::InvalidVersion(raw.to_string()))?;
        let minor_str = parts
            .next()
            .ok_or_else(|| UpdateError::InvalidVersion(raw.to_string()))?;
        let patch_str = parts
            .next()
            .ok_or_else(|| UpdateError::InvalidVersion(raw.to_string()))?;
        if parts.next().is_some() {
            return Err(UpdateError::InvalidVersion(raw.to_string()));
        }

        let major = major_str
            .parse::<u64>()
            .map_err(|_| UpdateError::InvalidVersion(raw.to_string()))?;
        let minor = minor_str
            .parse::<u64>()
            .map_err(|_| UpdateError::InvalidVersion(raw.to_string()))?;
        let patch = patch_str
            .parse::<u64>()
            .map_err(|_| UpdateError::InvalidVersion(raw.to_string()))?;

        Ok(Self {
            major,
            minor,
            patch,
            pre,
        })
    }

    /// 判断当前版本是否为预发布版本。
    #[must_use]
    pub fn is_prerelease(&self) -> bool {
        self.pre.is_some()
    }

    /// 格式化为不带前导 `v` 的标准版本串。
    #[must_use]
    pub fn to_version_string(&self) -> String {
        match &self.pre {
            Some(pre) => format!("{}.{}.{}-{pre}", self.major, self.minor, self.patch),
            None => format!("{}.{}.{}", self.major, self.minor, self.patch),
        }
    }

    /// 格式化为带前导 `v` 的标准 Git Tag。
    #[must_use]
    pub fn to_tag(&self) -> String {
        format!("v{}", self.to_version_string())
    }
}

impl fmt::Display for SemVer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_version_string())
    }
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.major, self.minor, self.patch)
            .cmp(&(other.major, other.minor, other.patch))
            .then_with(|| match (&self.pre, &other.pre) {
                (None, None) => Ordering::Equal,
                // 同主次修订号下，正式版优先级高于预发布版
                (None, Some(_)) => Ordering::Greater,
                (Some(_), None) => Ordering::Less,
                (Some(a), Some(b)) => compare_prerelease(a, b),
            })
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// 按 SemVer 2.0 第 11 条逐段比较预发布标识符。
fn compare_prerelease(left: &str, right: &str) -> Ordering {
    let mut left_ids = left.split('.');
    let mut right_ids = right.split('.');
    loop {
        match (left_ids.next(), right_ids.next()) {
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(a), Some(b)) => {
                let ord = match (a.parse::<u64>(), b.parse::<u64>()) {
                    (Ok(na), Ok(nb)) => na.cmp(&nb),
                    // 纯数字标识符的优先级低于含字母或连字符的标识符
                    (Ok(_), Err(_)) => Ordering::Less,
                    (Err(_), Ok(_)) => Ordering::Greater,
                    (Err(_), Err(_)) => a.cmp(b),
                };
                if ord != Ordering::Equal {
                    return ord;
                }
            }
        }
    }
}

/// 规范化版本字符串或 Git Tag，返回 `(带 v 前缀的 Tag, SemVer)`。
pub fn normalize_tag(raw: &str) -> UpdateResult<(String, SemVer)> {
    let ver = SemVer::parse(raw)?;
    Ok((ver.to_tag(), ver))
}

/// 更新发布通道（Stable / Preview 双通道模型）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ReleaseChannel {
    /// 稳定版通道：仅接受非草稿的正式版本（`!draft && !prerelease && !version.is_prerelease()`）。
    #[default]
    Stable,
    /// 预览版通道：接受非草稿的预发布版本与正式版本（按 SemVer 取最高者）。
    Preview,
}

impl ReleaseChannel {
    /// 向后兼容别名：等同于 [`ReleaseChannel::Preview`]。
    #[expect(
        non_upper_case_globals,
        reason = "preserve legacy ReleaseChannel::Prerelease alias for downstream callers"
    )]
    pub const Prerelease: Self = Self::Preview;
}

/// 版本选择与升级判定策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VersionPolicy {
    /// 目标发布通道。
    pub channel: ReleaseChannel,
    /// 是否允许降级到低于当前版本的目标版本。
    pub allow_downgrade: bool,
    /// 是否允许强制重装与当前相同的版本。
    pub allow_reinstall: bool,
}

impl Default for VersionPolicy {
    fn default() -> Self {
        Self::stable()
    }
}

impl VersionPolicy {
    /// 构造默认稳定版通道策略（仅升级到更高的正式版本）。
    #[must_use]
    pub const fn stable() -> Self {
        Self {
            channel: ReleaseChannel::Stable,
            allow_downgrade: false,
            allow_reinstall: false,
        }
    }

    /// 构造预览版通道策略（允许升级到更高的正式版或预发布版）。
    #[must_use]
    pub const fn preview() -> Self {
        Self {
            channel: ReleaseChannel::Preview,
            allow_downgrade: false,
            allow_reinstall: false,
        }
    }

    /// 构造预发布通道策略（[`VersionPolicy::preview`] 的向后兼容别名）。
    #[must_use]
    pub const fn prerelease() -> Self {
        Self::preview()
    }

    /// 配置是否允许降级安装。
    #[must_use]
    pub const fn with_allow_downgrade(mut self, allow: bool) -> Self {
        self.allow_downgrade = allow;
        self
    }

    /// 配置是否允许同版本强制重装。
    #[must_use]
    pub const fn with_allow_reinstall(mut self, allow: bool) -> Self {
        self.allow_reinstall = allow;
        self
    }

    /// 快捷开启强制模式（同时允许降级与同版本重装）。
    #[must_use]
    pub const fn with_force(mut self, force: bool) -> Self {
        self.allow_downgrade = force;
        self.allow_reinstall = force;
        self
    }

    /// 判断候选版本是否符合当前通道过滤条件。
    #[must_use]
    pub fn accepts_version(&self, candidate: &SemVer) -> bool {
        match self.channel {
            ReleaseChannel::Stable => !candidate.is_prerelease(),
            ReleaseChannel::Preview => true,
        }
    }

    /// 判断发布元数据是否符合当前通道过滤条件（始终拒绝草稿发布）。
    #[must_use]
    pub fn accepts_release(&self, release: &ReleaseMetadata) -> bool {
        if release.draft {
            return false;
        }
        match self.channel {
            ReleaseChannel::Stable => !release.prerelease && !release.version.is_prerelease(),
            ReleaseChannel::Preview => true,
        }
    }

    /// 根据当前版本与候选版本判断是否应当执行更新。
    #[must_use]
    pub fn should_update(&self, current: &SemVer, candidate: &SemVer) -> bool {
        match candidate.cmp(current) {
            Ordering::Greater => true,
            Ordering::Equal => self.allow_reinstall,
            Ordering::Less => self.allow_downgrade,
        }
    }

    /// 从候选发布列表中按通道过滤并选出版本号最高的发布记录。
    #[must_use]
    pub fn select_latest<'a>(
        &self,
        candidates: &'a [ReleaseMetadata],
    ) -> Option<&'a ReleaseMetadata> {
        candidates
            .iter()
            .filter(|release| self.accepts_release(release))
            .max_by(|a, b| a.version.cmp(&b.version))
    }

    /// 从候选发布列表中按通道过滤并校验全部 `required_assets` 均真实存在后，选出版本号最高的发布记录。
    ///
    /// 若最高版本缺少当前平台所需资产（例如仍在 CI 编译中），会自动跳过该版本继续检查更早版本；
    /// 若所有候选均不满足条件，返回 `None`。
    #[must_use]
    pub fn select_latest_with_assets<'a>(
        &self,
        candidates: &'a [ReleaseMetadata],
        required_assets: &[&str],
    ) -> Option<&'a ReleaseMetadata> {
        candidates
            .iter()
            .filter(|release| {
                self.accepts_release(release) && release.has_all_assets(required_assets)
            })
            .max_by(|a, b| a.version.cmp(&b.version))
    }
}
