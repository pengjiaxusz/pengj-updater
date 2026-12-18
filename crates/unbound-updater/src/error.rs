//! `unbound-updater` 统一错误定义模块。
//!
//! 覆盖共享网络档案读写、代理配置解析、URL 镜像重写与重定向防环、HTTP 传输与断点续传、
//! 增量更新协调器单槽互斥、校验验签与外部更新器延迟重启交接全链路错误。

use std::fmt;
use std::io;

use unbound_updater_core::UpdateError;

/// `unbound-updater` 统一返回结果类型。
pub type UpdaterResult<T> = Result<T, UpdaterError>;

/// `unbound-updater` 全链路统一错误类型。
#[derive(Debug)]
pub enum UpdaterError {
    /// 共享网络档案或配置格式非法。
    InvalidConfig(String),
    /// URL 格式非法或不支持的协议。
    InvalidUrl(String),
    /// HTTP 网络传输、超时或远端非预期响应错误。
    Network {
        /// 错误摘要（脱敏，严禁包含代理密码或认证头）。
        message: String,
        /// 可选 HTTP 状态码。
        status_code: Option<u16>,
        /// 是否属于网络层故障（供 UI 引导用户跳转网络设置页；HTTP 404 固定为 `false`）。
        is_network_related: bool,
    },
    /// 重定向链超出最大跳数或触发环路防护。
    RedirectLoop(String),
    /// 已有更新任务在途，单槽互斥拒绝并发重入。
    AlreadyInProgress {
        /// 当前活跃任务标识。
        active_job_id: u64,
    },
    /// 任务被调用方主动暂停（保留 `.part` 与版本下载缓存以支持断点继续）。
    Paused,
    /// 任务被调用方显式取消。
    Cancelled,
    /// 当前安装目录为只读受管形态（如系统包管理器目录），禁止原地更新。
    ManagedReadOnlyInstall {
        /// 目标安装目录路径。
        target_dir: String,
    },
    /// 外部更新器缺失、待应用事务失效或拉起失败。
    Handoff(String),
    /// 增量更新清单、差分还原、SHA-256 或签名校验错误。
    CoreUpdate(UpdateError),
    /// 本地文件系统 I/O 错误。
    Io(io::Error),
}

impl UpdaterError {
    /// 判断错误是否属于网络传输类故障（用于 UI 展示网络设置快捷入口）。
    ///
    /// `HTTP 404` 代表远端资产尚未上传或不存在，不视为网络故障（返回 `false`）。
    #[must_use]
    pub const fn is_network_related(&self) -> bool {
        matches!(
            self,
            Self::Network {
                is_network_related: true,
                ..
            } | Self::RedirectLoop(_)
                | Self::CoreUpdate(UpdateError::Transport(_))
        )
    }

    /// 判断错误是否为 `HTTP 404 Not Found`（目标资产尚未就绪或不存在）。
    #[must_use]
    pub const fn is_not_found(&self) -> bool {
        matches!(
            self,
            Self::Network {
                status_code: Some(404),
                ..
            }
        )
    }

    /// 返回底层 HTTP 状态码（若有）。
    #[must_use]
    pub const fn http_status_code(&self) -> Option<u16> {
        match self {
            Self::Network { status_code, .. } => *status_code,
            _ => None,
        }
    }

    /// 构造网络类错误（当状态码为 `Some(404)` 时自动将 `is_network_related` 置为 `false`）。
    #[must_use]
    pub fn network(message: impl Into<String>, status_code: Option<u16>) -> Self {
        Self::Network {
            message: message.into(),
            status_code,
            is_network_related: status_code != Some(404),
        }
    }

    /// 按明确 HTTP 状态码构造响应错误（`404` 解耦为非网络故障）。
    #[must_use]
    pub fn http_status(message: impl Into<String>, status_code: u16) -> Self {
        Self::Network {
            message: message.into(),
            status_code: Some(status_code),
            is_network_related: status_code != 404,
        }
    }
}

impl fmt::Display for UpdaterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(msg) => write!(f, "invalid network or updater config: {msg}"),
            Self::InvalidUrl(msg) => write!(f, "invalid URL: {msg}"),
            Self::Network {
                message,
                status_code: Some(404),
                is_network_related: false,
            } => write!(f, "resource not found (HTTP 404): {message}"),
            Self::Network {
                message,
                status_code: Some(code),
                ..
            } => write!(f, "network error (HTTP {code}): {message}"),
            Self::Network {
                message,
                status_code: None,
                ..
            } => write!(f, "network error: {message}"),
            Self::RedirectLoop(msg) => write!(f, "redirect loop detected: {msg}"),
            Self::AlreadyInProgress { active_job_id } => {
                write!(
                    f,
                    "another update job ({active_job_id}) is already in progress"
                )
            }
            Self::Paused => write!(f, "update operation was paused"),
            Self::Cancelled => write!(f, "update operation was cancelled"),
            Self::ManagedReadOnlyInstall { target_dir } => {
                write!(
                    f,
                    "installation directory `{target_dir}` is managed read-only; in-place update is blocked"
                )
            }
            Self::Handoff(msg) => write!(f, "updater restart handoff failed: {msg}"),
            Self::CoreUpdate(err) => write!(f, "core update engine error: {err}"),
            Self::Io(err) => write!(f, "filesystem I/O error: {err}"),
        }
    }
}

impl std::error::Error for UpdaterError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::CoreUpdate(err) => Some(err),
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<io::Error> for UpdaterError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

impl From<UpdateError> for UpdaterError {
    fn from(value: UpdateError) -> Self {
        Self::CoreUpdate(value)
    }
}
