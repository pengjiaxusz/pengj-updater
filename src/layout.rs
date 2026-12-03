//! 安装布局策略（[`InstallLayout`]）、跨平台原子替换、失败自动回滚与旧备份清理。
//!
//! 统一覆盖生态内五类产品的全部安装形态：
//! 1. [`InstallLayout::SingleBinary`]：单可执行文件原子替换（如 `bque`）；
//! 2. [`InstallLayout::DualBinary`]：双可执行文件成对原子替换（如 `pengj-env` 的 CLI + GUI）；
//! 3. [`InstallLayout::BinaryWithAssets`]：可执行文件 + 随附资源目录同版本原子切换（如 `pengj-templates`）；
//! 4. [`InstallLayout::ExternalUpdater`]：桌面端独立更新器进程移交与启动参数契约（如 `dunting`、`chahu-render-debugger`）。

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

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

/// 桌面端独立外部更新器的移交规格（对齐 `dunting` / `chahu-render-debugger` 契约）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalUpdaterSpec {
    /// 独立更新器可执行文件路径（如 `dunting-updater.exe`）。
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
    /// 单可执行文件原子替换（如 `bque`）。
    SingleBinary {
        /// 安装目录。
        install_dir: PathBuf,
        /// 目标可执行文件名（含平台扩展名，如 `bque` 或 `bque.exe`）。
        binary_name: String,
        /// 压缩包内部可选顶层子目录名（如 `Some("bque")`）；未命中时自动回退扁平根。
        bundle_subdir: Option<String>,
        /// 资产是否为未打包的裸二进制文件（`true` 时跳过解压直接原子替换）。
        raw_binary_asset: bool,
    },
    /// 双可执行文件成对原子替换（如 `pengj-env` 的 CLI + GUI）。
    DualBinary {
        /// 安装目录。
        install_dir: PathBuf,
        /// 主可执行文件名（如 `pengj-env`）。
        primary_binary: String,
        /// 副可执行文件名（如 `pengj-env-gui`）。
        secondary_binary: String,
        /// 压缩包内部可选顶层子目录名（如 `Some("pengj-env")`）。
        bundle_subdir: Option<String>,
    },
    /// 可执行文件与随附资源目录同版本原子切换（如 `pengj-templates` 的 `bin/<exe>` + `templates/`）。
    BinaryWithAssets {
        /// 安装根目录。
        install_root: PathBuf,
        /// 二进制相对于 `install_root` 的安装路径（如 `bin/pengj-templates-cli`）。
        binary_rel_path: PathBuf,
        /// 压缩包内可执行文件名（如 `pengj-templates-cli`）。
        binary_name: String,
        /// 随附资源目录名（如 `templates`），同时用于定位包内源目录与目标目录。
        assets_dir_name: String,
        /// 压缩包内部可选顶层子目录名（如 `Some("pengj-templates")`）。
        bundle_subdir: Option<String>,
    },
    /// 桌面端独立外部更新器移交模式（如 `dunting`、`chahu-render-debugger`）。
    ExternalUpdater(ExternalUpdaterSpec),
}

/// 事务性替换条目类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SwapKind {
    /// 可执行文件（Unix 下自动赋予 `0o755` 权限）。
    Executable,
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

/// 已提交的替换记录（用于后续条目失败时逆序回滚）。
struct CommittedSwap {
    dest: PathBuf,
    backup: PathBuf,
    had_existing: bool,
    kind: SwapKind,
}

/// 事务性执行一组文件/目录原子替换；任意一步失败时自动逆序回滚此前所有已替换目标。
pub(crate) fn apply_swaps_transactionally(entries: &[SwapEntry]) -> UpdateResult<Vec<PathBuf>> {
    let mut committed: Vec<CommittedSwap> = Vec::with_capacity(entries.len());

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

        // 先在目标同目录内准备 staged 副本（或同文件系统直接 rename），确保同卷原子换名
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
        let had_existing = entry.dest.exists();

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
            if had_existing && backup.exists() {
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

        committed.push(CommittedSwap {
            dest: entry.dest.clone(),
            backup,
            had_existing,
            kind: entry.kind,
        });
    }

    // 全部替换成功后尽力清理临时备份（Windows 上运行中的旧 exe 可能仍被锁定，留待下次清理）
    for item in &committed {
        if item.had_existing {
            cleanup_path(&item.backup, item.kind);
        }
    }

    Ok(committed.into_iter().map(|c| c.dest).collect())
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

/// 逆序回滚所有已提交的替换条目。
fn rollback_committed(committed: &[CommittedSwap]) -> bool {
    let mut all_ok = true;
    for item in committed.iter().rev() {
        let seq = BACKUP_SEQ.fetch_add(1, Ordering::Relaxed);
        let discard = item
            .dest
            .with_file_name(format!(".rollback-discard-{}-{seq}", std::process::id()));
        if item.dest.exists() {
            if fs::rename(&item.dest, &discard).is_ok() {
                cleanup_path(&discard, item.kind);
            } else {
                cleanup_path(&item.dest, item.kind);
            }
        }
        if item.had_existing
            && item.backup.exists()
            && fs::rename(&item.backup, &item.dest).is_err()
        {
            all_ok = false;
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
    if !path.exists() {
        return;
    }
    match kind {
        SwapKind::Executable => {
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
