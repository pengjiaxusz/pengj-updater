//! 自更新引擎统一错误定义。
//!
//! 本模块提供零第三方依赖的 [`UpdateError`] 错误枚举与 [`UpdateResult`] 类型别名，
//! 覆盖版本解析、远端传输、SHA-256 校验、归档解压、路径安全、增量清单、二进制差分、
//! 签名验证、原子替换回滚与外部更新器移交等全链路错误。

use std::fmt;
use std::io;

/// 自更新引擎统一返回结果类型。
pub type UpdateResult<T> = Result<T, UpdateError>;

/// 自更新全流程统一错误类型。
#[derive(Debug)]
pub enum UpdateError {
    /// 语义化版本号格式非法。
    InvalidVersion(String),
    /// 当前操作系统或架构不受预编译发布资产支持。
    UnsupportedTarget(String),
    /// 远端发布源查询或下载失败。
    Transport(String),
    /// 未找到符合版本策略或指定标签的发布版本。
    ReleaseNotFound(String),
    /// 校验清单中缺失目标资产对应的 SHA-256 条目。
    MissingChecksum(String),
    /// 下载产物的 SHA-256 摘要与预期不符（疑似传输损坏或被篡改）。
    ChecksumMismatch {
        /// 资产文件名。
        asset: String,
        /// 预期的小写十六进制摘要。
        expected: String,
        /// 实际计算得到的小写十六进制摘要。
        actual: String,
    },
    /// 归档文件解压失败。
    Extract(String),
    /// 解压产物中缺失必需的可执行文件或随附资源目录。
    MissingArtifact(String),
    /// 归档或清单条目包含非法或越界路径（如绝对路径、盘符前缀或 `..`）。
    UnsafePath(String),
    /// 增量更新清单格式、字段或完整性校验失败。
    InvalidManifest(String),
    /// 二进制差分生成或补丁还原失败。
    Delta(String),
    /// 清单数字签名校验失败。
    Signature(String),
    /// 原子替换中途失败，并记录是否已成功回滚至替换前状态。
    InstallFailed {
        /// 失败原因描述。
        message: String,
        /// 是否已完成自动回滚。
        rolled_back: bool,
    },
    /// 外部独立更新器进程移交或拉起失败。
    ExternalUpdater(String),
    /// 底层文件系统 I/O 错误。
    Io(io::Error),
}

impl fmt::Display for UpdateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidVersion(raw) => write!(f, "invalid semantic version `{raw}`"),
            Self::UnsupportedTarget(target) => {
                write!(f, "unsupported release platform or architecture: {target}")
            }
            Self::Transport(msg) => write!(f, "release source transport failed: {msg}"),
            Self::ReleaseNotFound(msg) => write!(f, "release not found: {msg}"),
            Self::MissingChecksum(asset) => {
                write!(f, "checksum manifest missing entry for `{asset}`")
            }
            Self::ChecksumMismatch {
                asset,
                expected,
                actual,
            } => write!(
                f,
                "SHA-256 mismatch for `{asset}`: expected {expected}, actual {actual}"
            ),
            Self::Extract(msg) => write!(f, "archive extraction failed: {msg}"),
            Self::MissingArtifact(name) => {
                write!(f, "extracted bundle missing required artifact `{name}`")
            }
            Self::UnsafePath(path) => write!(f, "unsafe relative path rejected: `{path}`"),
            Self::InvalidManifest(msg) => write!(f, "invalid update manifest: {msg}"),
            Self::Delta(msg) => write!(f, "delta patch operation failed: {msg}"),
            Self::Signature(msg) => write!(f, "manifest signature verification failed: {msg}"),
            Self::InstallFailed {
                message,
                rolled_back,
            } => write!(
                f,
                "atomic install failed (rolled_back={rolled_back}): {message}"
            ),
            Self::ExternalUpdater(msg) => write!(f, "external updater handoff failed: {msg}"),
            Self::Io(err) => write!(f, "filesystem error during self update: {err}"),
        }
    }
}

impl std::error::Error for UpdateError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<io::Error> for UpdateError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}
