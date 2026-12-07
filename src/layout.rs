//! 安装布局策略（[`InstallLayout`]）、跨平台原子替换、失败自动回滚与旧备份清理。
//!
//! 统一覆盖多类安装形态与文件级增量事务替换：
//! 1. [`InstallLayout::SingleBinary`]：单可执行文件原子替换；
//! 2. [`InstallLayout::DualBinary`]：双可执行文件成对原子替换；
//! 3. [`InstallLayout::BinaryWithAssets`]：可执行文件 + 随附资源目录同版本原子切换；
//! 4. [`InstallLayout::ExternalUpdater`]：桌面端独立更新器进程移交与启动参数契约；
//! 5. [`apply_file_transaction`]：支持「覆盖/新增 + 删除 `removed_files` + 逐文件 SHA-256 预校验」的
//!    增强型原子事务替换与逆序 `.bak` 完整回滚。

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::checksum::ChecksumVerifier;
use crate::error::{UpdateError, UpdateResult};

static BACKUP_SEQ: AtomicU64 = AtomicU64::new(0);

/// 当前编译目标对应的预编译发布资产坐标。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlatformTarget {
    /// 操作系统标识（`windows` / `linux` / `macos`）。
    pub os: &'static str,
    /// CPU 架构标识（`x86_64` / `arm64`）。
    pub arch: &'static str,
    /// 默认归档扩展名（Windows 为 `zip`，其余为 `tar.gz`）。
    pub archive_ext: &'static str,
    /// 可执行文件扩展名（Windows 为 `.exe`，其余为空串）。
    pub binary_ext: &'static str,
}

impl PlatformTarget {
    /// 探测当前编译目标对应的发布平台坐标。
    pub fn current() -> UpdateResult<Self> {
        let os = match std::env::consts::OS {
            "windows" => "windows",
            "linux" => "linux",
            "macos" => "macos",
            other => return Err(UpdateError::UnsupportedTarget(other.to_string())),
        };
        let arch = match std::env::consts::ARCH {
            "x86_64" => "x86_64",
            "aarch64" => "arm64",
            other => return Err(UpdateError::UnsupportedTarget(format!("{os}-{other}"))),
        };
        let (archive_ext, binary_ext) = if os == "windows" {
            ("zip", ".exe")
        } else {
            ("tar.gz", "")
        };
        Ok(Self {
            os,
            arch,
            archive_ext,
            binary_ext,
        })
    }

    /// 按统一发布命名契约拼装压缩包资产名（`<prefix>-<os>-<arch>.<archive_ext>`）。
    #[must_use]
    pub fn asset_name(&self, prefix: &str) -> String {
        format!("{prefix}-{}-{}.{}", self.os, self.arch, self.archive_ext)
    }

    /// 为逻辑二进制名称补齐平台扩展名（Windows 自动追加 `.exe`）。
    #[must_use]
    pub fn binary_name(&self, stem: &str) -> String {
        format!("{stem}{}", self.binary_ext)
    }
}

/// 桌面端独立外部更新器的移交规格。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalUpdaterSpec {
    /// 独立更新器可执行文件路径。
    pub updater_binary: PathBuf,
    /// 待更新应用安装根目录。
    pub target_dir: PathBuf,
    /// 更新完成后需要重新拉起的主程序路径。
    pub relaunch_exe: PathBuf,
    /// 需要外部更新器等待退出的宿主进程 PID。
    pub wait_pid: u32,
    /// 暂存已校验更新包的目录（缺省位于 `target_dir/.pengj-updater-handoff`）。
    pub staging_dir: Option<PathBuf>,
    /// 附加透传给外部更新器的自定义命令行参数。
    pub extra_args: Vec<String>,
}

/// 外部更新器移交就绪后的启动契约结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalUpdaterHandoff {
    /// 独立更新器可执行文件路径。
    pub updater_binary: PathBuf,
    /// 已通过 SHA-256 校验并落盘的更新包路径。
    pub package_path: PathBuf,
    /// 待替换的安装根目录。
    pub target_dir: PathBuf,
    /// 更新完成后重拉的主程序路径。
    pub relaunch_exe: PathBuf,
    /// 已校验的小写 SHA-256 摘要（若关闭校验则为空串）。
    pub expected_sha256: String,
    /// 构造完成的标准化命令行参数序列。
    pub args: Vec<String>,
}

impl ExternalUpdaterHandoff {
    /// 构造标准外部更新器命令行参数序列。
    #[must_use]
    pub fn build_spawn_args(
        wait_pid: u32,
        package_path: &Path,
        target_dir: &Path,
        relaunch_exe: &Path,
        expected_sha256: &str,
        extra_args: &[String],
    ) -> Vec<String> {
        let mut args = vec![
            String::from("--wait-pid"),
            wait_pid.to_string(),
            String::from("--package"),
            package_path.to_string_lossy().into_owned(),
            String::from("--target-dir"),
            target_dir.to_string_lossy().into_owned(),
            String::from("--relaunch"),
            relaunch_exe.to_string_lossy().into_owned(),
            String::from("--expected-sha256"),
            expected_sha256.trim().to_ascii_lowercase(),
        ];
        args.extend(extra_args.iter().cloned());
        args
    }

    /// 以独立子进程方式拉起外部更新器，返回子进程 PID。
    pub fn spawn(&self) -> UpdateResult<u32> {
        let child = Command::new(&self.updater_binary)
            .args(&self.args)
            .spawn()
            .map_err(|err| {
                UpdateError::ExternalUpdater(format!(
                    "failed to spawn `{}`: {err}",
                    self.updater_binary.display()
                ))
            })?;
        Ok(child.id())
    }
}

/// 四种统一安装布局策略。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstallLayout {
    /// 单可执行文件原子替换。
    SingleBinary {
        /// 安装目录。
        install_dir: PathBuf,
        /// 目标可执行文件名（含平台扩展名）。
        binary_name: String,
        /// 压缩包内部可选顶层子目录名；未命中时自动回退扁平根。
        bundle_subdir: Option<String>,
        /// 资产是否为未打包的裸二进制文件（`true` 时跳过解压直接原子替换）。
        raw_binary_asset: bool,
    },
    /// 双可执行文件成对原子替换。
    DualBinary {
        /// 安装目录。
        install_dir: PathBuf,
        /// 主可执行文件名。
        primary_binary: String,
        /// 副可执行文件名。
        secondary_binary: String,
        /// 压缩包内部可选顶层子目录名。
        bundle_subdir: Option<String>,
    },
    /// 可执行文件与随附资源目录同版本原子切换。
    BinaryWithAssets {
        /// 安装根目录。
        install_root: PathBuf,
        /// 二进制相对于 `install_root` 的安装路径。
        binary_rel_path: PathBuf,
        /// 压缩包内可执行文件名。
        binary_name: String,
        /// 随附资源目录名，同时用于定位包内源目录与目标目录。
        assets_dir_name: String,
        /// 压缩包内部可选顶层子目录名。
        bundle_subdir: Option<String>,
    },
    /// 桌面端独立外部更新器移交模式。
    ExternalUpdater(ExternalUpdaterSpec),
}

/// 增量文件事务中的单条覆盖/新增条目。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileReplacement {
    /// 已准备就绪的暂存源文件路径。
    pub staged: PathBuf,
    /// 目标应用目录内的落盘文件路径。
    pub dest: PathBuf,
    /// 可选预期目标 SHA-256（提供时将在动盘前严格预校验）。
    pub expected_sha256: Option<String>,
    /// 是否在 Unix 下赋予可执行权限（`0o755`）。
    pub executable: bool,
}

/// 原子文件事务执行成功后的落盘与删除汇总。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AtomicTransactionResult {
    /// 已成功替换或新增落盘的目标路径列表。
    pub replaced_paths: Vec<PathBuf>,
    /// 已成功事务性删除的目标路径列表。
    pub removed_paths: Vec<PathBuf>,
}

/// 事务性替换条目类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SwapKind {
    /// 可执行文件（Unix 下自动赋予 `0o755` 权限）。
    Executable,
    /// 普通数据文件。
    RegularFile,
    /// 整个目录树。
    Directory,
}

/// 待原子落盘的单条替换计划。
#[derive(Debug, Clone)]
pub(crate) struct SwapEntry {
    pub(crate) staged: PathBuf,
    pub(crate) dest: PathBuf,
    pub(crate) kind: SwapKind,
}

/// 已提交的事务操作记录（用于后续步骤失败时按精确逆序回滚）。
enum CommittedOp {
    Replaced {
        dest: PathBuf,
        backup: PathBuf,
        had_existing: bool,
        kind: SwapKind,
    },
    Removed {
        dest: PathBuf,
        backup: PathBuf,
        kind: SwapKind,
    },
}

/// 在同一原子事务中执行「逐文件 SHA-256 预校验 + 覆盖/新增文件 + 删除 `removals`」；
/// 任意一步失败时将此前全部已替换与已删除文件从 `.bak` 精确逆序回滚，不留半成品。
pub fn apply_file_transaction(
    replacements: &[FileReplacement],
    removals: &[PathBuf],
) -> UpdateResult<AtomicTransactionResult> {
    // 第一阶段：动盘前完成全部暂存文件的存在性与目标 SHA-256 预校验
    for rep in replacements {
        if !rep.staged.is_file() {
            return Err(UpdateError::MissingArtifact(
                rep.staged.display().to_string(),
            ));
        }
        if let Some(expected) = &rep.expected_sha256 {
            let label = rep.dest.display().to_string();
            ChecksumVerifier::verify_file(&label, &rep.staged, expected)?;
        }
    }

    let entries: Vec<SwapEntry> = replacements
        .iter()
        .map(|rep| SwapEntry {
            staged: rep.staged.clone(),
            dest: rep.dest.clone(),
            kind: if rep.executable {
                SwapKind::Executable
            } else {
                SwapKind::RegularFile
            },
        })
        .collect();

    apply_transaction_internal(&entries, removals)
}

/// 事务性执行一组文件/目录原子替换；任意一步失败时自动逆序回滚此前所有已替换目标。
pub(crate) fn apply_swaps_transactionally(entries: &[SwapEntry]) -> UpdateResult<Vec<PathBuf>> {
    let result = apply_transaction_internal(entries, &[])?;
    Ok(result.replaced_paths)
}

fn apply_transaction_internal(
    entries: &[SwapEntry],
    removals: &[PathBuf],
) -> UpdateResult<AtomicTransactionResult> {
    let mut committed: Vec<CommittedOp> = Vec::with_capacity(entries.len() + removals.len());
    let mut replaced_paths = Vec::with_capacity(entries.len());
    let mut removed_paths = Vec::with_capacity(removals.len());

    // 第二阶段：依次提交覆盖与新增条目
    for entry in entries {
        if let Some(parent) = entry.dest.parent()
            && let Err(err) = fs::create_dir_all(parent)
        {
            let rolled_back = rollback_committed(&committed);
            return Err(UpdateError::InstallFailed {
                message: format!("failed to create parent dir `{}`: {err}", parent.display()),
                rolled_back,
            });
        }

        let incoming = match prepare_incoming(&entry.staged, &entry.dest, entry.kind) {
            Ok(path) => path,
            Err(err) => {
                let rolled_back = rollback_committed(&committed);
                return Err(UpdateError::InstallFailed {
                    message: format!("failed to stage `{}`: {err}", entry.dest.display()),
                    rolled_back,
                });
            }
        };

        let backup = unique_backup_path(&entry.dest);
        let had_existing = fs::symlink_metadata(&entry.dest).is_ok();

        if had_existing && let Err(err) = fs::rename(&entry.dest, &backup) {
            cleanup_path(&incoming, entry.kind);
            let rolled_back = rollback_committed(&committed);
            return Err(UpdateError::InstallFailed {
                message: format!(
                    "failed to move existing `{}` to backup: {err}",
                    entry.dest.display()
                ),
                rolled_back,
            });
        }

        if let Err(err) = fs::rename(&incoming, &entry.dest) {
            cleanup_path(&incoming, entry.kind);
            let mut current_ok = true;
            if had_existing && fs::symlink_metadata(&backup).is_ok() {
                current_ok = fs::rename(&backup, &entry.dest).is_ok();
            }
            let prev_ok = rollback_committed(&committed);
            return Err(UpdateError::InstallFailed {
                message: format!(
                    "failed to move incoming artifact into `{}`: {err}",
                    entry.dest.display()
                ),
                rolled_back: current_ok && prev_ok,
            });
        }

        replaced_paths.push(entry.dest.clone());
        committed.push(CommittedOp::Replaced {
            dest: entry.dest.clone(),
            backup,
            had_existing,
            kind: entry.kind,
        });
    }

    // 第三阶段：依次将待删除文件移至同卷 `.bak` 备份（支持后续步骤失败时完整恢复）
    for target in removals {
        let Ok(meta) = fs::symlink_metadata(target) else {
            continue;
        };
        let kind = if meta.is_dir() {
            SwapKind::Directory
        } else {
            SwapKind::RegularFile
        };
        let backup = unique_backup_path(target);
        if let Err(err) = fs::rename(target, &backup) {
            let rolled_back = rollback_committed(&committed);
            return Err(UpdateError::InstallFailed {
                message: format!(
                    "failed to move obsolete file `{}` to backup: {err}",
                    target.display()
                ),
                rolled_back,
            });
        }
        removed_paths.push(target.clone());
        committed.push(CommittedOp::Removed {
            dest: target.clone(),
            backup,
            kind,
        });
    }

    // 第四阶段：全部提交成功后尽力清理临时备份（Windows 上锁定中的旧 exe 留待下次清理）
    for item in &committed {
        match item {
            CommittedOp::Replaced {
                backup,
                had_existing,
                kind,
                ..
            } => {
                if *had_existing {
                    cleanup_path(backup, *kind);
                }
            }
            CommittedOp::Removed { backup, kind, .. } => {
                cleanup_path(backup, *kind);
            }
        }
    }

    Ok(AtomicTransactionResult {
        replaced_paths,
        removed_paths,
    })
}

/// 在目标同父目录内构造待换名的 incoming 路径，确保后续 `rename` 落在同一文件系统。
fn prepare_incoming(staged: &Path, dest: &Path, kind: SwapKind) -> Result<PathBuf, std::io::Error> {
    let parent = dest.parent().unwrap_or_else(|| Path::new("."));
    let seq = BACKUP_SEQ.fetch_add(1, Ordering::Relaxed);
    let name = dest
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("artifact");
    let incoming = parent.join(format!(".{name}.incoming-{}-{seq}", std::process::id()));
    cleanup_path(&incoming, kind);

    match kind {
        SwapKind::Executable => {
            // 同卷优先 rename，跨卷时自动回退 copy
            if fs::rename(staged, &incoming).is_err() {
                fs::copy(staged, &incoming)?;
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&incoming, fs::Permissions::from_mode(0o755))?;
            }
        }
        SwapKind::RegularFile => {
            if fs::rename(staged, &incoming).is_err() {
                fs::copy(staged, &incoming)?;
            }
        }
        SwapKind::Directory => {
            if fs::rename(staged, &incoming).is_err() {
                copy_dir_recursive(staged, &incoming)?;
            }
        }
    }
    Ok(incoming)
}

/// 递归复制目录树（跳过符号链接以防安装目录指向外部敏感路径）。
fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<(), std::io::Error> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let from = entry.path();
        let to = dst.join(entry.file_name());
        let file_type = entry.file_type()?;
        if file_type.is_dir() {
            copy_dir_recursive(&from, &to)?;
        } else if file_type.is_symlink() {
            continue;
        } else {
            fs::copy(&from, &to)?;
        }
    }
    Ok(())
}

/// 逆序回滚所有已提交的替换与删除条目。
fn rollback_committed(committed: &[CommittedOp]) -> bool {
    let mut all_ok = true;
    for item in committed.iter().rev() {
        match item {
            CommittedOp::Replaced {
                dest,
                backup,
                had_existing,
                kind,
            } => {
                let seq = BACKUP_SEQ.fetch_add(1, Ordering::Relaxed);
                let discard =
                    dest.with_file_name(format!(".rollback-discard-{}-{seq}", std::process::id()));
                if fs::symlink_metadata(dest).is_ok() {
                    if fs::rename(dest, &discard).is_ok() {
                        cleanup_path(&discard, *kind);
                    } else {
                        cleanup_path(dest, *kind);
                    }
                }
                if *had_existing
                    && fs::symlink_metadata(backup).is_ok()
                    && fs::rename(backup, dest).is_err()
                {
                    all_ok = false;
                }
            }
            CommittedOp::Removed { dest, backup, .. } => {
                if fs::symlink_metadata(backup).is_ok() && fs::rename(backup, dest).is_err() {
                    all_ok = false;
                }
            }
        }
    }
    all_ok
}

fn unique_backup_path(dest: &Path) -> PathBuf {
    let seq = BACKUP_SEQ.fetch_add(1, Ordering::Relaxed);
    let name = dest
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("artifact");
    dest.with_file_name(format!("{name}.old-{}-{seq}", std::process::id()))
}

fn cleanup_path(path: &Path, kind: SwapKind) {
    if fs::symlink_metadata(path).is_err() {
        return;
    }
    match kind {
        SwapKind::Executable | SwapKind::RegularFile => {
            let _ = fs::remove_file(path);
        }
        SwapKind::Directory => {
            let _ = fs::remove_dir_all(path);
        }
    }
}

/// 清理指定目录下由历史更新遗留的 `.old` / `.old-*` 备份文件或目录，返回成功清理的条目数量。
///
/// 在 Windows 上，正在运行中的旧可执行文件可能暂时无法删除；清理失败会被安全忽略，留待下次启动重试。
#[must_use]
pub fn cleanup_old_backups(dir: &Path, target_name: &str) -> usize {
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    let exact_old = format!("{target_name}.old");
    let prefix_old = format!("{target_name}.old-");
    let incoming_prefix = format!(".{target_name}.incoming-");
    let mut removed = 0usize;

    for entry in entries.flatten() {
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        if name != exact_old
            && !name.starts_with(&prefix_old)
            && !name.starts_with(&incoming_prefix)
        {
            continue;
        }
        let path = entry.path();
        let ok = if path.is_dir() {
            fs::remove_dir_all(&path).is_ok()
        } else {
            fs::remove_file(&path).is_ok()
        };
        if ok {
            removed += 1;
        }
    }
    removed
}

/// 在解压目录中定位指定文件（优先匹配可选顶层子目录，未命中则回退扁平根）。
pub(crate) fn locate_extracted_file(
    extract_dir: &Path,
    bundle_subdir: Option<&str>,
    file_name: &str,
) -> Option<PathBuf> {
    if let Some(sub) = bundle_subdir {
        let nested = extract_dir.join(sub).join(file_name);
        if nested.is_file() {
            return Some(nested);
        }
    }
    let flat = extract_dir.join(file_name);
    if flat.is_file() {
        return Some(flat);
    }
    None
}

/// 在解压目录中定位指定子目录（优先匹配可选顶层子目录，未命中则回退扁平根）。
pub(crate) fn locate_extracted_dir(
    extract_dir: &Path,
    bundle_subdir: Option<&str>,
    dir_name: &str,
) -> Option<PathBuf> {
    if let Some(sub) = bundle_subdir {
        let nested = extract_dir.join(sub).join(dir_name);
        if nested.is_dir() {
            return Some(nested);
        }
    }
    let flat = extract_dir.join(dir_name);
    if flat.is_dir() {
        return Some(flat);
    }
    None
}
