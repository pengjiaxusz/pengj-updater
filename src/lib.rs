//! # pengj-updater
//!
//! 零重型依赖的跨平台 Rust 自更新核心引擎。
//!
//! 本 crate 仅依赖 Rust 标准库（`std`），内置 FIPS 180-4 SHA-256 计算与 `SHA256SUMS.txt` 校验、
//! 语义化版本比较与发布通道过滤、四种统一安装布局原子替换与失败自动回滚能力，并通过
//! [`ReleaseSource`] 与 [`ArchiveExtractor`] trait 接缝支持 100% 离线确定性测试。
//!
//! ## 离线快速示例
//!
//! ```rust
//! use pengj_updater::{
//!     MemoryArchiveExtractor, MemoryReleaseSource, ReleaseMetadata, UpdaterEngine, VersionPolicy,
//! };
//!
//! let release = ReleaseMetadata::github("pengjiaxusz/pengj-updater", "v0.2.0", false).unwrap();
//! let source = MemoryReleaseSource::new().with_release(release);
//! let engine = UpdaterEngine::new(source, MemoryArchiveExtractor::new());
//!
//! let report = engine
//!     .check("pengjiaxusz/pengj-updater", "0.1.0", &VersionPolicy::stable())
//!     .unwrap();
//! assert!(report.update_available);
//! assert_eq!(report.latest_tag, "v0.2.0");
//! ```

pub mod archive;
pub mod checksum;
pub mod engine;
pub mod error;
pub mod layout;
pub mod source;
pub mod version;

pub use archive::{
    ArchiveExtractor, ArchiveFormat, MemoryArchiveExtractor, SystemArchiveExtractor,
    is_safe_relative_path, sanitize_relative_path,
};
pub use checksum::{
    CHECKSUM_MANIFEST_NAME, ChecksumVerifier, parse_sha256sums, sha256_hex, verify_sha256,
};
pub use engine::{UpdateCheckReport, UpdateConfig, UpdateReport, UpdaterEngine};
pub use error::{UpdateError, UpdateResult};
pub use layout::{
    ExternalUpdaterHandoff, ExternalUpdaterSpec, InstallLayout, PlatformTarget, cleanup_old_backups,
};
pub use source::{
    GitHubReleaseSource, MemoryReleaseSource, ReleaseMetadata, ReleaseSource,
    extract_tag_from_redirect_url,
};
pub use version::{ReleaseChannel, SemVer, VersionPolicy, normalize_tag};
