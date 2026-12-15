//! 归档解压抽象（[`ArchiveExtractor`]）、跨平台系统解压实现、路径安全校验与离线测试桩。
//!
//! 默认 [`SystemArchiveExtractor`] 根据归档后缀自动调用系统自带 `tar` / `unzip`（Unix）或
//! PowerShell `Expand-Archive` / `tar.exe`（Windows），保持零第三方压缩库依赖。

use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

use crate::error::{UpdateError, UpdateResult};

/// 常见发布资产归档格式。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArchiveFormat {
    /// `.tar.gz` 或 `.tgz` 压缩归档。
    TarGz,
    /// `.zip` 压缩归档。
    Zip,
    /// 未打包的裸可执行文件资产（如 `bque.exe`、`bque-linux-x86_64`）。
    RawBinary,
}

impl ArchiveFormat {
    /// 根据资产文件名后缀推断归档格式。
    #[must_use]
    pub fn from_asset_name(name: &str) -> Self {
        let lower = name.to_ascii_lowercase();
        if lower.ends_with(".tar.gz") || lower.ends_with(".tgz") {
            Self::TarGz
        } else if lower.ends_with(".zip") {
            Self::Zip
        } else {
            Self::RawBinary
        }
    }
}

/// 校验归档或清单中的相对路径是否安全（禁止空路径、绝对路径、盘符前缀及 `..` 目录穿越）。
#[must_use]
pub fn is_safe_relative_path(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with('/') || trimmed.starts_with('\\') {
        return false;
    }
    let bytes = trimmed.as_bytes();
    if bytes.len() >= 2 && bytes[1] == b':' {
        return false;
    }
    sanitize_relative_path(Path::new(trimmed)).is_some()
}

/// 将相对路径规范化为仅包含普通路径段的安全 [`PathBuf`]；遇到越界成分返回 `None`。
#[must_use]
pub fn sanitize_relative_path(path: &Path) -> Option<PathBuf> {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Normal(part) => {
                // 兼容在非 Windows 平台上检测 Windows 盘符风格前缀（如 `C:\evil`）
                let part_str = part.to_string_lossy();
                let bytes = part_str.as_bytes();
                if bytes.len() >= 2 && bytes[1] == b':' {
                    return None;
                }
                if part_str.contains('\\') {
                    for sub in part_str.split('\\') {
                        if sub.is_empty() || sub == "." {
                            continue;
                        }
                        if sub == ".." {
                            return None;
                        }
                        out.push(sub);
                    }
                } else {
                    out.push(part);
                }
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    if out.as_os_str().is_empty() {
        None
    } else {
        Some(out)
    }
}

/// 归档解压抽象接缝。
pub trait ArchiveExtractor {
    /// 将 `archive_path` 解压至目标目录 `dest_dir`。
    fn extract(&self, archive_path: &Path, dest_dir: &Path) -> UpdateResult<()>;
}

/// 基于系统自带命令行工具的零依赖跨平台归档解压器。
///
/// - `.tar.gz` / `.tgz`：调用系统 `tar -xzf`（Unix 与现代 Windows 均内置）。
/// - `.zip`：Windows 调用 PowerShell `Expand-Archive`，Unix 优先调用 `unzip -oq`（若不可用则回退 `tar -xf`）。
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemArchiveExtractor;

impl ArchiveExtractor for SystemArchiveExtractor {
    fn extract(&self, archive_path: &Path, dest_dir: &Path) -> UpdateResult<()> {
        fs::create_dir_all(dest_dir)?;
        let file_name = archive_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default();
        let format = ArchiveFormat::from_asset_name(file_name);

        let status = match format {
            ArchiveFormat::TarGz => Command::new("tar")
                .args(["-xzf"])
                .arg(archive_path)
                .arg("-C")
                .arg(dest_dir)
                .status()
                .map_err(|err| UpdateError::Extract(format!("failed to invoke `tar`: {err}")))?,
            ArchiveFormat::Zip => {
                if cfg!(windows) {
                    let archive = archive_path.display().to_string().replace('\'', "''");
                    let dest = dest_dir.display().to_string().replace('\'', "''");
                    let script = format!(
                        "Expand-Archive -LiteralPath '{archive}' -DestinationPath '{dest}' -Force"
                    );
                    Command::new("powershell")
                        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
                        .status()
                        .map_err(|err| {
                            UpdateError::Extract(format!("failed to invoke `powershell`: {err}"))
                        })?
                } else {
                    match Command::new("unzip")
                        .args(["-oq"])
                        .arg(archive_path)
                        .arg("-d")
                        .arg(dest_dir)
                        .status()
                    {
                        Ok(status) => status,
                        Err(_) => Command::new("tar")
                            .args(["-xf"])
                            .arg(archive_path)
                            .arg("-C")
                            .arg(dest_dir)
                            .status()
                            .map_err(|err| {
                                UpdateError::Extract(format!(
                                    "failed to invoke `unzip` or `tar`: {err}"
                                ))
                            })?,
                    }
                }
            }
            ArchiveFormat::RawBinary => {
                return Err(UpdateError::Extract(format!(
                    "cannot extract raw binary asset `{file_name}` as archive"
                )));
            }
        };

        if !status.success() {
            return Err(UpdateError::Extract(format!(
                "system archive extractor exited with status {status}"
            )));
        }
        Ok(())
    }
}

/// 供离线单元测试使用的内存归档解压桩。
///
/// 按预置的相对路径与字节内容直接写入 `dest_dir`，并强制执行路径穿越检查。
#[derive(Debug, Default, Clone)]
pub struct MemoryArchiveExtractor {
    entries: Vec<(String, Vec<u8>)>,
    forced_error: Option<String>,
}

impl MemoryArchiveExtractor {
    /// 创建空的内存解压桩。
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 添加一个待解出的相对路径文件条目。
    #[must_use]
    pub fn with_file(
        mut self,
        relative_path: impl Into<String>,
        bytes: impl Into<Vec<u8>>,
    ) -> Self {
        self.entries.push((relative_path.into(), bytes.into()));
        self
    }

    /// 注入确定的解压失败错误（用于测试异常路径）。
    #[must_use]
    pub fn with_error(mut self, message: impl Into<String>) -> Self {
        self.forced_error = Some(message.into());
        self
    }
}

impl ArchiveExtractor for MemoryArchiveExtractor {
    fn extract(&self, _archive_path: &Path, dest_dir: &Path) -> UpdateResult<()> {
        if let Some(err) = &self.forced_error {
            return Err(UpdateError::Extract(err.clone()));
        }
        fs::create_dir_all(dest_dir)?;
        for (raw_path, bytes) in &self.entries {
            if !is_safe_relative_path(raw_path) {
                return Err(UpdateError::UnsafePath(raw_path.clone()));
            }
            let Some(safe_rel) = sanitize_relative_path(Path::new(raw_path)) else {
                return Err(UpdateError::UnsafePath(raw_path.clone()));
            };
            let out = dest_dir.join(safe_rel);
            if let Some(parent) = out.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(out, bytes)?;
        }
        Ok(())
    }
}
