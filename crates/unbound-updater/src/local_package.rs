//! 本地离线安装包（`.zip` / `.tar.gz` / `.tgz`）安全解包与分级校验引擎。
//!
//! 严守离线导入安全边界：
//! - 仅接受 `.zip` 与 `.tar.gz`/`.tgz` 归档文件，拒绝目录或其他格式；
//! - 全内存预检所有条目路径，在落盘任何字节之前拦截路径穿越（zip-slip）、绝对路径、
//!   驱动器前缀及符号/硬链接，并施加累计解压体积上限防炸弹攻击；
//! - 自动剥离单层顶层包装目录，强制排除 `.portable` 标记文件，并校验归档内存在预期主程序文件；
//! - 支持三级校验策略（[`LocalPackageVerificationLevel`]）：
//!   1. `SignedManifest`：归档含 `manifest.json` 且提供签名校验器时，强制验签与逐文件 SHA-256；
//!   2. `HashVerified`：提供 `expected_sha256` 时，强制校验归档整包 SHA-256 一致；
//!   3. `LocalUnverified`：纯离线无参考哈希时，通过结构安全校验后允许暂存并显式标记未校验远端哈希。

use std::collections::BTreeMap;
use std::fs;
use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use flate2::read::{DeflateDecoder, GzDecoder};
use serde::{Deserialize, Serialize};
use unbound_updater_core::{
    DEFAULT_MAX_OUTPUT_BYTES, ManifestSignatureVerifier, UpdateError, UpdateManifest,
    is_safe_relative_path, sha256_hex,
};

use crate::error::{UpdaterError, UpdaterResult};
use crate::handoff::{PORTABLE_MARKER_FILE_NAME, PendingUpdateHandoff};

/// 本地离线安装包支持的归档格式。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalPackageArchiveFormat {
    /// `.zip` 归档格式（支持 Store 与 Deflate 压缩方式）。
    Zip,
    /// `.tar.gz` 或 `.tgz` 归档格式。
    TarGz,
}

impl LocalPackageArchiveFormat {
    /// 根据文件路径后缀识别支持的归档格式。
    pub fn detect_from_path(path: &Path) -> UpdaterResult<Self> {
        let lower = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .to_ascii_lowercase();
        if lower.ends_with(".zip") {
            Ok(Self::Zip)
        } else if lower.ends_with(".tar.gz") || lower.ends_with(".tgz") {
            Ok(Self::TarGz)
        } else {
            Err(UpdaterError::InvalidConfig(format!(
                "unsupported local package format `{}`: only .zip, .tar.gz, and .tgz archives are supported",
                path.display()
            )))
        }
    }
}

/// 本地离线安装包的安全校验等级。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalPackageVerificationLevel {
    /// 归档内含 `manifest.json`，已通过 Ed25519 签名校验与逐文件 SHA-256 校验。
    SignedManifest,
    /// 已通过归档整包 SHA-256 校验（用户输入或远端参考哈希一致）。
    HashVerified,
    /// 纯离线手动导入且无参考哈希（仅通过结构安全检查与主程序存在校验）。
    LocalUnverified,
}

/// 本地离线安装包暂存请求参数。
#[derive(Clone)]
pub struct LocalPackageStageRequest {
    /// 本地归档文件路径（仅支持 `.zip`、`.tar.gz`、`.tgz`）。
    pub archive_path: PathBuf,
    /// 归档内预期存在的主程序文件名（例如 `app.exe` 或 `my-app`）。
    pub expected_executable_name: String,
    /// 可选目标版本号（归档含 `manifest.json` 时优先取清单版本号）。
    pub target_version: Option<String>,
    /// 应用当前安装根目录（用于权限形态检测与最终替换目标目录）。
    pub app_dir: PathBuf,
    /// 更新工作目录（保存 `staging/`、`pending-update.json` 与 `updater.log`）。
    pub updates_dir: PathBuf,
    /// 外部更新器可执行文件路径。
    pub updater_binary: PathBuf,
    /// 更新完成后重启的主程序路径。
    pub relaunch_exe: PathBuf,
    /// 可选参考 SHA-256（用户输入或当前已检查到的远端 `full_package.sha256`）。
    pub expected_sha256: Option<String>,
    /// 可选 Ed25519 清单签名校验器（归档内含 `manifest.json` 且提供该校验器时强制验签）。
    pub signature_verifier: Option<Arc<dyn ManifestSignatureVerifier + Send + Sync>>,
}

impl std::fmt::Debug for LocalPackageStageRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalPackageStageRequest")
            .field("archive_path", &self.archive_path)
            .field("expected_executable_name", &self.expected_executable_name)
            .field("target_version", &self.target_version)
            .field("app_dir", &self.app_dir)
            .field("updates_dir", &self.updates_dir)
            .field("has_expected_sha256", &self.expected_sha256.is_some())
            .field("has_signature_verifier", &self.signature_verifier.is_some())
            .finish()
    }
}

/// 本地离线安装包暂存完成报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalPackageStageReport {
    /// 最终确定的目标版本号。
    pub target_version: String,
    /// 识别到的归档格式。
    pub archive_format: LocalPackageArchiveFormat,
    /// 归档整包实际 SHA-256（小写十六进制）。
    pub archive_sha256: String,
    /// 本次本地导入采用的安全校验等级。
    pub verification_level: LocalPackageVerificationLevel,
    /// 若归档包含单层顶层包装目录并已自动剥离，记录被剥离的目录名。
    pub stripped_top_level_dir: Option<String>,
    /// 已写入隔离暂存目录的相对路径列表（已排除 `.portable` 与字节未变更文件）。
    pub staged_paths: Vec<String>,
    /// 与当前安装目录字节完全一致而跳过暂存的文件数。
    pub skipped_count: usize,
    /// 隔离暂存目录路径。
    pub staging_dir: PathBuf,
    /// 已原子落盘的延迟重启交接事务。
    pub handoff: PendingUpdateHandoff,
}

type RawArchiveEntry = (String, Vec<u8>, bool);

/// 解包并通过安全校验的单条归档文件记录。
#[derive(Debug, Clone)]
pub(crate) struct ExtractedPackageFile {
    pub relative_path: String,
    pub bytes: Vec<u8>,
    pub sha256: String,
    pub executable: bool,
}

/// 归档预检与分级校验产出（尚未落盘至暂存目录）。
pub(crate) struct VerifiedLocalPackage {
    pub archive_format: LocalPackageArchiveFormat,
    pub archive_sha256: String,
    pub target_version: String,
    pub verification_level: LocalPackageVerificationLevel,
    pub stripped_top_level_dir: Option<String>,
    pub files: Vec<ExtractedPackageFile>,
}

/// 读取、安全解包并按三级策略校验本地离线安装包。
pub(crate) fn inspect_and_verify_local_package(
    req: &LocalPackageStageRequest,
) -> UpdaterResult<VerifiedLocalPackage> {
    if !req.archive_path.is_file() {
        return Err(UpdaterError::InvalidConfig(format!(
            "local package path `{}` does not exist or is not a regular file",
            req.archive_path.display()
        )));
    }
    let expected_exe = req.expected_executable_name.trim();
    if expected_exe.is_empty() || !is_safe_relative_path(expected_exe) {
        return Err(UpdaterError::InvalidConfig(format!(
            "invalid expected_executable_name `{}`",
            req.expected_executable_name
        )));
    }

    let archive_format = LocalPackageArchiveFormat::detect_from_path(&req.archive_path)?;
    let archive_bytes = fs::read(&req.archive_path)?;
    let archive_sha256 = sha256_hex(&archive_bytes);

    // 若调用方提供了参考 SHA-256，先行强制比对整包哈希
    let normalized_expected_sha = req
        .expected_sha256
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);
    if let Some(ref expected) = normalized_expected_sha
        && archive_sha256 != *expected
    {
        return Err(UpdaterError::CoreUpdate(UpdateError::ChecksumMismatch {
            asset: req.archive_path.display().to_string(),
            expected: expected.clone(),
            actual: archive_sha256,
        }));
    }

    // 在写盘前全量解析并校验所有条目路径（防 zip-slip / 符号链接 / 炸弹体积）
    let raw_entries = match archive_format {
        LocalPackageArchiveFormat::Zip => extract_zip_entries(&archive_bytes)?,
        LocalPackageArchiveFormat::TarGz => extract_tar_gz_entries(&archive_bytes)?,
    };

    if raw_entries.is_empty() {
        return Err(UpdaterError::InvalidConfig(String::from(
            "local package archive contains no regular files",
        )));
    }

    // 自动剥离单层顶层包装目录
    let (stripped_top_level_dir, stripped_entries) = strip_single_top_level_dir(raw_entries);

    // 强制排除 `.portable` 标记文件
    let mut files: Vec<ExtractedPackageFile> = Vec::with_capacity(stripped_entries.len());
    for (rel_path, bytes, executable) in stripped_entries {
        if is_portable_marker(&rel_path) {
            continue;
        }
        if !is_safe_relative_path(&rel_path) {
            return Err(UpdaterError::CoreUpdate(UpdateError::UnsafePath(rel_path)));
        }
        let digest = sha256_hex(&bytes);
        files.push(ExtractedPackageFile {
            relative_path: rel_path,
            bytes,
            sha256: digest,
            executable,
        });
    }

    // 校验归档内存在预期主程序文件
    let has_expected_exe = files.iter().any(|entry| {
        entry.relative_path.eq_ignore_ascii_case(expected_exe)
            || Path::new(&entry.relative_path)
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|name| name.eq_ignore_ascii_case(expected_exe))
    });
    if !has_expected_exe {
        return Err(UpdaterError::InvalidConfig(format!(
            "local package archive does not contain expected executable `{expected_exe}`"
        )));
    }

    // 三级安全校验判定
    let manifest_entry = files
        .iter()
        .find(|f| f.relative_path.eq_ignore_ascii_case("manifest.json"));

    let (verification_level, target_version) = if let (Some(manifest_file), Some(verifier)) =
        (manifest_entry, req.signature_verifier.as_ref())
    {
        let raw_json = std::str::from_utf8(&manifest_file.bytes).map_err(|err| {
            UpdaterError::CoreUpdate(UpdateError::InvalidManifest(format!(
                "manifest.json inside local archive is not valid UTF-8: {err}"
            )))
        })?;
        let manifest = UpdateManifest::from_json(raw_json)?;
        manifest.validate()?;
        manifest.verify_signature(verifier.as_ref())?;

        // 逐文件校验清单中声明的所有文件哈希
        let file_map: BTreeMap<&str, &ExtractedPackageFile> = files
            .iter()
            .map(|f| (f.relative_path.as_str(), f))
            .collect();
        for declared in &manifest.files {
            if is_portable_marker(&declared.path) {
                continue;
            }
            let Some(found) = file_map.get(declared.path.as_str()) else {
                return Err(UpdaterError::CoreUpdate(UpdateError::InvalidManifest(
                    format!(
                        "signed manifest declares `{}` which is missing from archive",
                        declared.path
                    ),
                )));
            };
            if !found.sha256.eq_ignore_ascii_case(declared.sha256.trim()) {
                return Err(UpdaterError::CoreUpdate(UpdateError::ChecksumMismatch {
                    asset: declared.path.clone(),
                    expected: declared.sha256.to_ascii_lowercase(),
                    actual: found.sha256.clone(),
                }));
            }
        }
        (
            LocalPackageVerificationLevel::SignedManifest,
            manifest.version,
        )
    } else if normalized_expected_sha.is_some() {
        let ver = resolve_fallback_version(req.target_version.as_deref());
        (LocalPackageVerificationLevel::HashVerified, ver)
    } else {
        let ver = resolve_fallback_version(req.target_version.as_deref());
        (LocalPackageVerificationLevel::LocalUnverified, ver)
    };

    files.sort_by(|a, b| a.relative_path.cmp(&b.relative_path));

    Ok(VerifiedLocalPackage {
        archive_format,
        archive_sha256,
        target_version,
        verification_level,
        stripped_top_level_dir,
        files,
    })
}

fn resolve_fallback_version(explicit: Option<&str>) -> String {
    explicit
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map_or_else(|| String::from("local-import"), ToOwned::to_owned)
}

fn is_portable_marker(rel_path: &str) -> bool {
    Path::new(rel_path)
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|name| name == PORTABLE_MARKER_FILE_NAME)
}

/// 严格校验并归一化归档内条目路径，拦截 `..`、绝对路径、驱动器前缀与 NUL 字符。
fn sanitize_archive_entry_path(raw: &str) -> UpdaterResult<Option<String>> {
    if raw.contains('\0') {
        return Err(UpdaterError::CoreUpdate(UpdateError::UnsafePath(
            raw.to_string(),
        )));
    }
    let normalized = raw.replace('\\', "/");
    let trimmed = normalized.trim_start_matches("./");
    if trimmed.is_empty() || trimmed == "." {
        return Ok(None);
    }
    if trimmed.starts_with('/') || trimmed.contains(':') {
        return Err(UpdaterError::CoreUpdate(UpdateError::UnsafePath(
            raw.to_string(),
        )));
    }
    let clean = trimmed.trim_end_matches('/');
    if clean.is_empty() {
        return Ok(None);
    }
    for segment in clean.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(UpdaterError::CoreUpdate(UpdateError::UnsafePath(
                raw.to_string(),
            )));
        }
    }
    if !is_safe_relative_path(clean) {
        return Err(UpdaterError::CoreUpdate(UpdateError::UnsafePath(
            raw.to_string(),
        )));
    }
    Ok(Some(clean.to_string()))
}

/// 若所有文件均位于同一个单层顶层包装目录下，则剥离该顶层目录名。
fn strip_single_top_level_dir(
    entries: Vec<RawArchiveEntry>,
) -> (Option<String>, Vec<RawArchiveEntry>) {
    let mut common_root: Option<&str> = None;
    for (path, _, _) in &entries {
        let Some((first, rest)) = path.split_once('/') else {
            return (None, entries);
        };
        if rest.is_empty() {
            return (None, entries);
        }
        match common_root {
            None => common_root = Some(first),
            Some(existing) if existing == first => {}
            Some(_) => return (None, entries),
        }
    }

    let Some(root_name) = common_root.map(ToOwned::to_owned) else {
        return (None, entries);
    };

    let prefix = format!("{root_name}/");
    let stripped = entries
        .into_iter()
        .map(|(path, bytes, exec)| {
            let next = path.strip_prefix(&prefix).unwrap_or(&path).to_string();
            (next, bytes, exec)
        })
        .collect();
    (Some(root_name), stripped)
}

/// 纯 Rust ZIP 归档解析器（支持 Store=0 与 Deflate=8，严格防 zip-slip、符号链接与炸弹体积）。
fn extract_zip_entries(archive: &[u8]) -> UpdaterResult<Vec<RawArchiveEntry>> {
    const EOCD_SIG: [u8; 4] = [0x50, 0x4b, 0x05, 0x06];
    const CD_SIG: [u8; 4] = [0x50, 0x4b, 0x01, 0x02];
    const LFH_SIG: [u8; 4] = [0x50, 0x4b, 0x03, 0x04];

    if archive.len() < 22 {
        return Err(UpdaterError::CoreUpdate(UpdateError::Extract(
            String::from("invalid ZIP archive: file too small"),
        )));
    }

    // 从文件尾部向前搜索 EOCD（最多回溯 65535 + 22 字节）
    let search_start = archive.len().saturating_sub(65_557);
    let mut eocd_pos = None;
    let mut pos = archive.len() - 22;
    loop {
        if archive.get(pos..pos + 4) == Some(&EOCD_SIG) {
            let comment_len = read_u16_le(archive, pos + 20)? as usize;
            if pos + 22 + comment_len == archive.len() {
                eocd_pos = Some(pos);
                break;
            }
        }
        if pos <= search_start {
            break;
        }
        pos -= 1;
    }

    let eocd = eocd_pos.ok_or_else(|| {
        UpdaterError::CoreUpdate(UpdateError::Extract(String::from(
            "invalid ZIP archive: missing End of Central Directory",
        )))
    })?;

    let entry_count = read_u16_le(archive, eocd + 10)? as usize;
    let cd_size = read_u32_le(archive, eocd + 12)? as usize;
    let cd_offset = read_u32_le(archive, eocd + 16)? as usize;
    let cd_end = cd_offset.checked_add(cd_size).ok_or_else(|| {
        UpdaterError::CoreUpdate(UpdateError::Extract(String::from(
            "ZIP central directory offset overflow",
        )))
    })?;
    if cd_end > archive.len() {
        return Err(UpdaterError::CoreUpdate(UpdateError::Extract(
            String::from("ZIP central directory extends past EOF"),
        )));
    }

    let mut cursor = cd_offset;
    let mut out = Vec::new();
    let mut total_extracted: usize = 0;

    for _ in 0..entry_count {
        if archive.get(cursor..cursor + 4) != Some(&CD_SIG) {
            return Err(UpdaterError::CoreUpdate(UpdateError::Extract(
                String::from("corrupted ZIP central directory header"),
            )));
        }
        let method = read_u16_le(archive, cursor + 10)?;
        let compressed_size = read_u32_le(archive, cursor + 20)? as usize;
        let uncompressed_size = read_u32_le(archive, cursor + 24)? as usize;
        let name_len = read_u16_le(archive, cursor + 28)? as usize;
        let extra_len = read_u16_le(archive, cursor + 30)? as usize;
        let comment_len = read_u16_le(archive, cursor + 32)? as usize;
        let external_attr = read_u32_le(archive, cursor + 38)?;
        let lfh_offset = read_u32_le(archive, cursor + 42)? as usize;

        let name_start = cursor + 46;
        let name_end = name_start + name_len;
        let name_bytes = archive.get(name_start..name_end).ok_or_else(|| {
            UpdaterError::CoreUpdate(UpdateError::Extract(String::from(
                "truncated ZIP entry name",
            )))
        })?;
        let raw_name = std::str::from_utf8(name_bytes).map_err(|_| {
            UpdaterError::CoreUpdate(UpdateError::Extract(String::from(
                "ZIP entry name is not valid UTF-8",
            )))
        })?;

        cursor = name_end + extra_len + comment_len;

        // 拒绝 Unix 符号链接条目（S_IFLNK = 0o120000）
        let unix_mode = (external_attr >> 16) & 0o170_000;
        if unix_mode == 0o120_000 {
            return Err(UpdaterError::CoreUpdate(UpdateError::UnsafePath(
                raw_name.to_string(),
            )));
        }

        // 目录条目仅做路径安全检查后跳过
        if raw_name.ends_with('/') || raw_name.ends_with('\\') {
            let _ = sanitize_archive_entry_path(raw_name)?;
            continue;
        }

        let Some(clean_path) = sanitize_archive_entry_path(raw_name)? else {
            continue;
        };

        if archive.get(lfh_offset..lfh_offset + 4) != Some(&LFH_SIG) {
            return Err(UpdaterError::CoreUpdate(UpdateError::Extract(
                String::from("corrupted ZIP local file header"),
            )));
        }
        let lfh_name_len = read_u16_le(archive, lfh_offset + 26)? as usize;
        let lfh_extra_len = read_u16_le(archive, lfh_offset + 28)? as usize;
        let data_start = lfh_offset + 30 + lfh_name_len + lfh_extra_len;
        let data_end = data_start.checked_add(compressed_size).ok_or_else(|| {
            UpdaterError::CoreUpdate(UpdateError::Extract(String::from(
                "ZIP compressed entry size overflow",
            )))
        })?;
        let compressed = archive.get(data_start..data_end).ok_or_else(|| {
            UpdaterError::CoreUpdate(UpdateError::Extract(String::from(
                "truncated ZIP entry data",
            )))
        })?;

        let limit = DEFAULT_MAX_OUTPUT_BYTES.saturating_sub(total_extracted);
        if uncompressed_size > limit {
            return Err(UpdaterError::CoreUpdate(UpdateError::Extract(
                String::from("ZIP archive exceeds maximum allowed decompressed size"),
            )));
        }

        let data = match method {
            0 => compressed.to_vec(),
            8 => {
                let mut decoder = DeflateDecoder::new(Cursor::new(compressed));
                read_bounded(&mut decoder, limit)?
            }
            other => {
                return Err(UpdaterError::CoreUpdate(UpdateError::Extract(format!(
                    "unsupported ZIP compression method {other} for `{clean_path}`"
                ))));
            }
        };

        total_extracted = total_extracted.saturating_add(data.len());
        let is_executable = ((external_attr >> 16) & 0o111) != 0;
        out.push((clean_path, data, is_executable));
    }

    Ok(out)
}

/// 纯 Rust `.tar.gz` / `.tgz` 归档解析器（支持 USTAR/GNU LongName/PAX，严格防路径穿越与符号链接）。
fn extract_tar_gz_entries(archive: &[u8]) -> UpdaterResult<Vec<RawArchiveEntry>> {
    let mut gz = GzDecoder::new(Cursor::new(archive));
    let tar_bytes = read_bounded(&mut gz, DEFAULT_MAX_OUTPUT_BYTES)?;

    let mut offset: usize = 0;
    let mut out = Vec::new();
    let mut total_extracted: usize = 0;
    let mut pending_long_name: Option<String> = None;

    while offset + 512 <= tar_bytes.len() {
        let header = &tar_bytes[offset..offset + 512];
        offset += 512;

        // 连续全零块标志 TAR 归档结束
        if header.iter().all(|&b| b == 0) {
            break;
        }

        let size = parse_tar_octal(&header[124..136])? as usize;
        let mode = parse_tar_octal(&header[100..108]).unwrap_or(0);
        let typeflag = header[156];

        let data_end = offset.checked_add(size).ok_or_else(|| {
            UpdaterError::CoreUpdate(UpdateError::Extract(String::from(
                "TAR entry size overflow",
            )))
        })?;
        let entry_data = tar_bytes.get(offset..data_end).ok_or_else(|| {
            UpdaterError::CoreUpdate(UpdateError::Extract(String::from(
                "truncated TAR entry payload",
            )))
        })?;
        let padded = size.div_ceil(512) * 512;
        offset = offset.saturating_add(padded);

        match typeflag {
            // GNU LongName
            b'L' => {
                let raw = std::str::from_utf8(entry_data)
                    .map_err(|_| {
                        UpdaterError::CoreUpdate(UpdateError::Extract(String::from(
                            "GNU TAR long name is not valid UTF-8",
                        )))
                    })?
                    .trim_end_matches('\0');
                pending_long_name = Some(raw.to_string());
            }
            // PAX 扩展头（仅提取 `path=`）
            b'x' => {
                if let Some(pax_path) = parse_pax_path(entry_data) {
                    pending_long_name = Some(pax_path);
                }
            }
            // 全局 PAX 头忽略
            b'g' => {}
            // 符号链接与硬链接一律拒绝
            b'1' | b'2' => {
                let raw_name = pending_long_name
                    .take()
                    .unwrap_or_else(|| parse_tar_name(header));
                return Err(UpdaterError::CoreUpdate(UpdateError::UnsafePath(raw_name)));
            }
            // 目录条目仅做路径安全校验
            b'5' => {
                let raw_name = pending_long_name
                    .take()
                    .unwrap_or_else(|| parse_tar_name(header));
                let _ = sanitize_archive_entry_path(&raw_name)?;
            }
            // 普通文件
            b'0' | 0 => {
                let raw_name = pending_long_name
                    .take()
                    .unwrap_or_else(|| parse_tar_name(header));
                let Some(clean_path) = sanitize_archive_entry_path(&raw_name)? else {
                    continue;
                };
                if total_extracted.saturating_add(entry_data.len()) > DEFAULT_MAX_OUTPUT_BYTES {
                    return Err(UpdaterError::CoreUpdate(UpdateError::Extract(
                        String::from("TAR archive exceeds maximum allowed decompressed size"),
                    )));
                }
                total_extracted = total_extracted.saturating_add(entry_data.len());
                let is_executable = (mode & 0o111) != 0;
                out.push((clean_path, entry_data.to_vec(), is_executable));
            }
            _ => {
                let _ = pending_long_name.take();
            }
        }
    }

    Ok(out)
}

fn parse_tar_name(header: &[u8]) -> String {
    let name = cstr_from_slice(&header[0..100]);
    let prefix = cstr_from_slice(&header[345..500]);
    if prefix.is_empty() {
        name
    } else {
        format!("{prefix}/{name}")
    }
}

fn cstr_from_slice(slice: &[u8]) -> String {
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    String::from_utf8_lossy(&slice[..end]).into_owned()
}

fn parse_tar_octal(slice: &[u8]) -> UpdaterResult<u64> {
    let raw = cstr_from_slice(slice);
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(trimmed, 8).map_err(|err| {
        UpdaterError::CoreUpdate(UpdateError::Extract(format!(
            "invalid TAR octal field `{trimmed}`: {err}"
        )))
    })
}

fn parse_pax_path(data: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(data).ok()?;
    for line in text.lines() {
        if let Some((_, kv)) = line.split_once(' ')
            && let Some(path) = kv.strip_prefix("path=")
        {
            return Some(path.to_string());
        }
    }
    None
}

fn read_bounded<R: Read>(reader: &mut R, max_bytes: usize) -> UpdaterResult<Vec<u8>> {
    let mut out = Vec::new();
    let mut buf = [0u8; 32 * 1024];
    loop {
        let n = reader.read(&mut buf).map_err(|err| {
            UpdaterError::CoreUpdate(UpdateError::Extract(format!(
                "failed to decompress local archive: {err}"
            )))
        })?;
        if n == 0 {
            break;
        }
        if out.len().saturating_add(n) > max_bytes {
            return Err(UpdaterError::CoreUpdate(UpdateError::Extract(
                String::from("local archive exceeds maximum allowed decompressed size"),
            )));
        }
        out.extend_from_slice(&buf[..n]);
    }
    Ok(out)
}

fn read_u16_le(bytes: &[u8], offset: usize) -> UpdaterResult<u16> {
    let slice = bytes.get(offset..offset + 2).ok_or_else(|| {
        UpdaterError::CoreUpdate(UpdateError::Extract(String::from(
            "unexpected EOF while reading ZIP u16 field",
        )))
    })?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(bytes: &[u8], offset: usize) -> UpdaterResult<u32> {
    let slice = bytes.get(offset..offset + 4).ok_or_else(|| {
        UpdaterError::CoreUpdate(UpdateError::Extract(String::from(
            "unexpected EOF while reading ZIP u32 field",
        )))
    })?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}
