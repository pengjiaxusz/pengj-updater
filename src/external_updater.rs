//! 零第三方依赖的通用外部更新器执行体。
//!
//! 本模块基于 Rust 标准库（`std`）提供桌面应用延迟重启更新交接的完整执行实现，
//! 使下游宿主仅需极简薄入口二进制即可复用以下能力：
//! - 延迟重启交接命令行协议解析与参数校验；
//! - 跨平台宿主进程退出轮询（Windows `OpenProcess`/`GetExitCodeProcess`、Unix 存活与僵尸态探测）；
//! - 目标文件与伴生动态库占用预检与退避重试；
//! - 多文件暂存事务清单解析（复用内置 JSON 解析器与路径安全校验）及原子事务替换与逆序回滚；
//! - 单包 `.bak` 原子替换与替换后 SHA-256 复检回滚兜底；
//! - 结构化日志落盘、Unix 可执行权限恢复与可选新进程拉起。

use std::collections::BTreeSet;
use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::archive::{is_safe_relative_path, sanitize_relative_path};
use crate::checksum::ChecksumVerifier;
use crate::error::{UpdateError, UpdateResult};
use crate::json::{JsonValue, parse_json};
use crate::layout::{FileReplacement, apply_file_transaction};

/// 暂存多文件事务清单协议版本号。
pub const STAGED_MANIFEST_SCHEMA_VERSION: u32 = 1;
/// `unbound-installer` 落在安装根目录下的标准收据文件名。
pub const UNBOUND_INSTALLER_RECEIPT_FILENAME: &str = ".unbound-installer-receipt.json";
/// 等待宿主进程退出的默认超时时间（毫秒，60 秒）。
pub const DEFAULT_WAIT_TIMEOUT_MS: u64 = 60_000;
/// 文件占用预检默认最大重试次数。
pub const DEFAULT_LOCK_RETRY_COUNT: u32 = 20;
/// 文件占用预检默认重试间隔（毫秒）。
pub const DEFAULT_LOCK_RETRY_INTERVAL_MS: u64 = 250;

const PID_POLL_INTERVAL_MS: u64 = 50;

static BACKUP_SEQ: AtomicU64 = AtomicU64::new(0);

/// 外部更新器薄入口配置项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalUpdaterOptions {
    /// 外部更新器展示名称（用于帮助文本、版本输出与日志头）。
    pub app_name: String,
    /// 外部更新器版本号（通常传入 `env!("CARGO_PKG_VERSION")`）。
    pub app_version: String,
    /// 未指定 `--wait-timeout-ms` 时的默认等待超时（毫秒）。
    pub default_wait_timeout_ms: u64,
    /// 未指定 `--lock-retry-count` 时的默认文件占用预检重试次数。
    pub default_lock_retry_count: u32,
    /// 未指定 `--lock-retry-interval-ms` 时的默认文件占用预检重试间隔（毫秒）。
    pub default_lock_retry_interval_ms: u64,
    /// 宿主预置的额外文件占用预检路径（相对路径按 `--target-dir` 解析）。
    pub extra_lock_check_paths: Vec<PathBuf>,
}

impl Default for ExternalUpdaterOptions {
    fn default() -> Self {
        Self {
            app_name: String::from("pengj-external-updater"),
            app_version: String::from(env!("CARGO_PKG_VERSION")),
            default_wait_timeout_ms: DEFAULT_WAIT_TIMEOUT_MS,
            default_lock_retry_count: DEFAULT_LOCK_RETRY_COUNT,
            default_lock_retry_interval_ms: DEFAULT_LOCK_RETRY_INTERVAL_MS,
            extra_lock_check_paths: Vec::new(),
        }
    }
}

impl ExternalUpdaterOptions {
    /// 使用应用名与版本号创建外部更新器默认配置。
    #[must_use]
    pub fn new(app_name: impl Into<String>, app_version: impl Into<String>) -> Self {
        Self {
            app_name: app_name.into(),
            app_version: app_version.into(),
            ..Self::default()
        }
    }

    /// 追加需要在替换前进行占用预检的相对或绝对路径（如伴生动态库或辅助进程）。
    #[must_use]
    pub fn with_lock_check_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.extra_lock_check_paths.push(path.into());
        self
    }

    /// 覆盖默认文件占用预检重试策略。
    #[must_use]
    pub const fn with_lock_retry(mut self, retry_count: u32, retry_interval_ms: u64) -> Self {
        self.default_lock_retry_count = retry_count;
        self.default_lock_retry_interval_ms = retry_interval_ms;
        self
    }
}

/// 隔离暂存目录中单条待替换文件记录（与延迟交接协议 `manifest.json` 严格对齐）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagedReplacementEntry {
    /// 相对目标安装目录的规范化 POSIX 路径。
    pub relative_path: String,
    /// 暂存文件绝对路径（或相对 `manifest.json` 所在目录的路径）。
    pub staged_path: PathBuf,
    /// 预期 64 位小写十六进制 SHA-256 摘要。
    pub sha256: String,
    /// Unix 平台是否需要赋予可执行权限位（`0o755`）。
    pub executable: bool,
}

/// 隔离暂存目录内的多文件原子替换事务清单（`manifest.json`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagedTransactionManifest {
    /// 协议版本号（固定为 [`STAGED_MANIFEST_SCHEMA_VERSION`]）。
    pub schema_version: u32,
    /// 目标版本号。
    pub target_version: String,
    /// 待原子覆盖或新增的文件条目列表。
    pub entries: Vec<StagedReplacementEntry>,
    /// 需要在同一事务中同步删除的废弃文件相对路径列表。
    pub removed_files: Vec<String>,
}

impl StagedTransactionManifest {
    /// 从磁盘读取并解析暂存事务清单 JSON。
    pub fn from_file(path: &Path) -> UpdateResult<Self> {
        let raw = fs::read_to_string(path).map_err(|err| {
            UpdateError::InvalidManifest(format!(
                "failed to read staged manifest `{}`: {err}",
                path.display()
            ))
        })?;
        parse_staged_manifest(&raw)
    }

    /// 将暂存事务清单序列化为格式化 JSON 文本。
    #[must_use]
    pub fn to_json_string(&self) -> String {
        let entries = self
            .entries
            .iter()
            .map(|entry| {
                JsonValue::Object(vec![
                    (
                        String::from("relative_path"),
                        JsonValue::String(entry.relative_path.clone()),
                    ),
                    (
                        String::from("staged_path"),
                        JsonValue::String(entry.staged_path.to_string_lossy().into_owned()),
                    ),
                    (
                        String::from("sha256"),
                        JsonValue::String(entry.sha256.to_ascii_lowercase()),
                    ),
                    (
                        String::from("executable"),
                        JsonValue::Bool(entry.executable),
                    ),
                ])
            })
            .collect();

        let removed = self
            .removed_files
            .iter()
            .map(|path| JsonValue::String(path.clone()))
            .collect();

        let root = JsonValue::Object(vec![
            (
                String::from("schema_version"),
                JsonValue::Uint(u64::from(self.schema_version)),
            ),
            (
                String::from("target_version"),
                JsonValue::String(self.target_version.clone()),
            ),
            (String::from("entries"), JsonValue::Array(entries)),
            (String::from("removed_files"), JsonValue::Array(removed)),
        ]);
        root.to_pretty_string()
    }
}

/// 解析并校验暂存事务清单 JSON 文本。
pub fn parse_staged_manifest(raw: &str) -> UpdateResult<StagedTransactionManifest> {
    let parsed = parse_json(raw).map_err(|err| {
        UpdateError::InvalidManifest(format!("malformed staged manifest JSON: {err}"))
    })?;
    let root = parsed
        .as_object_map()
        .map_err(|err| UpdateError::InvalidManifest(format!("staged manifest root: {err}")))?;

    let schema_u64 = root
        .get("schema_version")
        .ok_or_else(|| UpdateError::InvalidManifest(String::from("missing `schema_version`")))?
        .as_u64()
        .map_err(|err| UpdateError::InvalidManifest(format!("`schema_version`: {err}")))?;
    let schema_version = u32::try_from(schema_u64).map_err(|_| {
        UpdateError::InvalidManifest(format!("invalid `schema_version`: {schema_u64}"))
    })?;
    if schema_version != STAGED_MANIFEST_SCHEMA_VERSION {
        return Err(UpdateError::InvalidManifest(format!(
            "unsupported staged manifest schema_version: {schema_version}"
        )));
    }

    let target_version = root
        .get("target_version")
        .ok_or_else(|| UpdateError::InvalidManifest(String::from("missing `target_version`")))?
        .as_str()
        .map_err(|err| UpdateError::InvalidManifest(format!("`target_version`: {err}")))?
        .trim()
        .to_string();
    if target_version.is_empty() {
        return Err(UpdateError::InvalidManifest(String::from(
            "`target_version` must not be empty",
        )));
    }

    let entries_raw = root
        .get("entries")
        .ok_or_else(|| UpdateError::InvalidManifest(String::from("missing `entries`")))?
        .as_array()
        .map_err(|err| UpdateError::InvalidManifest(format!("`entries`: {err}")))?;

    let mut entries = Vec::with_capacity(entries_raw.len());
    for (idx, item) in entries_raw.iter().enumerate() {
        let obj = item
            .as_object_map()
            .map_err(|err| UpdateError::InvalidManifest(format!("`entries[{idx}]`: {err}")))?;
        let relative_path = obj
            .get("relative_path")
            .ok_or_else(|| {
                UpdateError::InvalidManifest(format!("missing `entries[{idx}].relative_path`"))
            })?
            .as_str()
            .map_err(|err| {
                UpdateError::InvalidManifest(format!("`entries[{idx}].relative_path`: {err}"))
            })?
            .to_string();
        if !is_safe_relative_path(&relative_path) {
            return Err(UpdateError::UnsafePath(relative_path));
        }

        let staged_raw = obj
            .get("staged_path")
            .ok_or_else(|| {
                UpdateError::InvalidManifest(format!("missing `entries[{idx}].staged_path`"))
            })?
            .as_str()
            .map_err(|err| {
                UpdateError::InvalidManifest(format!("`entries[{idx}].staged_path`: {err}"))
            })?;
        if staged_raw.trim().is_empty() {
            return Err(UpdateError::InvalidManifest(format!(
                "`entries[{idx}].staged_path` must not be empty"
            )));
        }

        let sha256 = obj
            .get("sha256")
            .ok_or_else(|| {
                UpdateError::InvalidManifest(format!("missing `entries[{idx}].sha256`"))
            })?
            .as_str()
            .map_err(|err| UpdateError::InvalidManifest(format!("`entries[{idx}].sha256`: {err}")))?
            .trim()
            .to_ascii_lowercase();
        if !is_valid_sha256_hex(&sha256) {
            return Err(UpdateError::InvalidManifest(format!(
                "`entries[{idx}].sha256` must be a 64-character hex string"
            )));
        }

        let executable = match obj.get("executable") {
            Some(val) => val.as_bool().map_err(|err| {
                UpdateError::InvalidManifest(format!("`entries[{idx}].executable`: {err}"))
            })?,
            None => false,
        };

        entries.push(StagedReplacementEntry {
            relative_path,
            staged_path: PathBuf::from(staged_raw),
            sha256,
            executable,
        });
    }

    let removed_files = match root.get("removed_files") {
        Some(val) => {
            let arr = val
                .as_array()
                .map_err(|err| UpdateError::InvalidManifest(format!("`removed_files`: {err}")))?;
            let mut out = Vec::with_capacity(arr.len());
            for (idx, item) in arr.iter().enumerate() {
                let raw_path = item.as_str().map_err(|err| {
                    UpdateError::InvalidManifest(format!("`removed_files[{idx}]`: {err}"))
                })?;
                if !is_safe_relative_path(raw_path) {
                    return Err(UpdateError::UnsafePath(raw_path.to_string()));
                }
                out.push(raw_path.to_string());
            }
            out
        }
        None => Vec::new(),
    };

    if entries.is_empty() && removed_files.is_empty() {
        return Err(UpdateError::InvalidManifest(String::from(
            "staged manifest must contain at least one entry or removed_files item",
        )));
    }

    Ok(StagedTransactionManifest {
        schema_version,
        target_version,
        entries,
        removed_files,
    })
}

/// 外部更新器运行模式。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExternalUpdateMode {
    /// 多文件暂存事务清单模式（`--manifest`）。
    Manifest,
    /// 单包校验兜底替换模式（`--package`）。
    SinglePackage,
}

/// 解析完成后的外部更新器命令行参数。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalUpdaterArgs {
    /// 需要等待退出的宿主进程 PID 列表（支持多次传入 `--wait-pid`）。
    pub wait_pids: Vec<u32>,
    /// 等待宿主进程退出的超时时间（毫秒）。
    pub wait_timeout_ms: u64,
    /// 多文件暂存事务清单路径（`--manifest`）。
    pub manifest: Option<PathBuf>,
    /// 单包兜底文件路径（`--package`）。
    pub package: Option<PathBuf>,
    /// 单包模式预期 SHA-256 摘要（`--expected-sha256`）。
    pub expected_sha256: Option<String>,
    /// 目标安装根目录（`--target-dir`）。
    pub target_dir: PathBuf,
    /// 单包模式可选显式目标文件路径（`--target-file`）。
    pub target_file: Option<PathBuf>,
    /// 单包模式或显式覆盖的目标版本号（`--target-version`，用于同步安装收据与 ARP 版本）。
    pub target_version: Option<String>,
    /// 更新完成后重拉的宿主主程序路径（`--relaunch`）。
    pub relaunch: Option<PathBuf>,
    /// 是否禁用自动重拉（`--no-relaunch`）。
    pub no_relaunch: bool,
    /// 运行日志输出文件路径（`--log-file`）。
    pub log_file: Option<PathBuf>,
    /// 文件占用预检最大重试次数（`--lock-retry-count`）。
    pub lock_retry_count: u32,
    /// 文件占用预检重试间隔（毫秒，`--lock-retry-interval-ms`）。
    pub lock_retry_interval_ms: u64,
    /// 额外纳入文件占用预检的路径列表（`--lock-check-path`）。
    pub lock_check_paths: Vec<PathBuf>,
}

/// 外部更新器单次执行完成后的结构化结果摘要。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalUpdaterReport {
    /// 实际运行的更新模式。
    pub mode: ExternalUpdateMode,
    /// 目标版本号（多文件清单模式为清单中的 `target_version`，单包模式为 `None`）。
    pub target_version: Option<String>,
    /// 已成功替换或新增落盘的目标文件路径列表。
    pub replaced_paths: Vec<PathBuf>,
    /// 已成功事务性删除的废弃文件路径列表。
    pub removed_paths: Vec<PathBuf>,
    /// 文件占用预检期间实际发生的重试次数。
    pub occupancy_retries: u32,
    /// 是否成功拉起新主进程。
    pub relaunched: bool,
    /// 新拉起主进程的可选 PID。
    pub relaunch_pid: Option<u32>,
    /// 实际写入的日志文件路径（若指定了 `--log-file`）。
    pub log_file: Option<PathBuf>,
    /// 是否成功将最新版本号同步回目标目录中的 `.unbound-installer-receipt.json`。
    pub installer_receipt_synced: bool,
    /// 是否成功将最新版本号同步回 Windows ARP 注册表 `DisplayVersion`。
    pub arp_version_synced: bool,
}

/// 外部更新器高层运行时策略接缝。
///
/// 生产环境由 [`SystemExternalUpdaterRuntime`] 实现真实操作系统行为；
/// 集成测试可注入确定性实现，以隔离真实跨进程竞态、文件锁定与子进程拉起。
pub trait ExternalUpdaterRuntime {
    /// 探测指定 PID 的进程是否仍处于存活状态。
    fn is_process_alive(&self, pid: u32) -> bool;

    /// 探测目标路径当前是否可独占写入（未受其他进程占用锁定）。
    ///
    /// 返回 `Ok(())` 表示文件不存在或当前未被占用；返回 `Err(reason)` 表示被占用及原因。
    fn probe_file_writable(&self, path: &Path) -> Result<(), String>;

    /// 休眠指定时长（用于 PID 等待轮询与文件占用退避重试）。
    fn sleep(&self, duration: Duration);

    /// 更新完成后拉起目标宿主可执行文件，返回可选子进程 PID。
    fn relaunch(&self, exe: &Path, working_dir: &Path) -> UpdateResult<Option<u32>>;

    /// 更新 Windows ARP 卸载注册表项的 `DisplayVersion`（非 Windows 或未注册时返回 `Ok(false)`）。
    fn update_arp_display_version(
        &self,
        _app_id: &str,
        _per_machine: bool,
        _version: &str,
    ) -> Result<bool, String> {
        Ok(false)
    }
}

/// 操作系统原生外部更新器运行时实现。
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemExternalUpdaterRuntime;

impl ExternalUpdaterRuntime for SystemExternalUpdaterRuntime {
    fn is_process_alive(&self, pid: u32) -> bool {
        if pid == 0 {
            return false;
        }
        system_is_process_alive(pid)
    }

    fn probe_file_writable(&self, path: &Path) -> Result<(), String> {
        system_probe_file_writable(path)
    }

    fn sleep(&self, duration: Duration) {
        std::thread::sleep(duration);
    }

    fn relaunch(&self, exe: &Path, working_dir: &Path) -> UpdateResult<Option<u32>> {
        let child = Command::new(exe)
            .current_dir(working_dir)
            .spawn()
            .map_err(|err| {
                UpdateError::ExternalUpdater(format!(
                    "failed to relaunch `{}`: {err}",
                    exe.display()
                ))
            })?;
        Ok(Some(child.id()))
    }

    fn update_arp_display_version(
        &self,
        app_id: &str,
        per_machine: bool,
        version: &str,
    ) -> Result<bool, String> {
        system_update_arp_display_version(app_id, per_machine, version)
    }
}

enum ParseOutcome {
    Help(String),
    Version(String),
    Args(Box<ExternalUpdaterArgs>),
}

/// 面向薄入口二进制的顶层 CLI 执行函数。
///
/// 自动读取当前进程命令行参数，执行完整的等待、预检、原子替换、日志落盘与可选重拉流程，
/// 并直接返回标准 [`ExitCode`]。
pub fn run_cli(options: ExternalUpdaterOptions) -> ExitCode {
    let raw_args: Vec<String> = env::args().skip(1).collect();
    match parse_outcome(&raw_args, &options) {
        Ok(ParseOutcome::Help(text)) => {
            print!("{text}");
            ExitCode::SUCCESS
        }
        Ok(ParseOutcome::Version(text)) => {
            println!("{text}");
            ExitCode::SUCCESS
        }
        Ok(ParseOutcome::Args(parsed)) => {
            let runtime = SystemExternalUpdaterRuntime;
            match execute_parsed(&parsed, &options, &runtime) {
                Ok(_) => ExitCode::SUCCESS,
                Err(err) => {
                    eprintln!("error: {err}");
                    ExitCode::FAILURE
                }
            }
        }
        Err(err) => {
            if let Some(log_path) = extract_log_file_hint(&raw_args) {
                let mut logger = RunLogger::new(Some(log_path));
                logger.error("args", &err.to_string());
            }
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

/// 使用操作系统原生运行时执行指定命令行参数列表。
pub fn run_with_args(
    args: &[String],
    options: &ExternalUpdaterOptions,
) -> UpdateResult<ExternalUpdaterReport> {
    let runtime = SystemExternalUpdaterRuntime;
    run_with_runtime(args, options, &runtime)
}

/// 通过自定义 [`ExternalUpdaterRuntime`] 接缝执行完整外部更新器协议（供确定性集成测试使用）。
pub fn run_with_runtime(
    args: &[String],
    options: &ExternalUpdaterOptions,
    runtime: &dyn ExternalUpdaterRuntime,
) -> UpdateResult<ExternalUpdaterReport> {
    let parsed = match parse_args(args, options) {
        Ok(parsed) => parsed,
        Err(err) => {
            if let Some(log_path) = extract_log_file_hint(args) {
                let mut logger = RunLogger::new(Some(log_path));
                logger.error("args", &err.to_string());
            }
            return Err(err);
        }
    };
    execute_parsed(&parsed, options, runtime)
}

/// 解析并校验外部更新器命令行参数。
pub fn parse_args(
    args: &[String],
    options: &ExternalUpdaterOptions,
) -> UpdateResult<ExternalUpdaterArgs> {
    match parse_outcome(args, options)? {
        ParseOutcome::Args(parsed) => Ok(*parsed),
        ParseOutcome::Help(_) | ParseOutcome::Version(_) => Err(UpdateError::ExternalUpdater(
            String::from("help/version flag requested instead of update execution"),
        )),
    }
}

fn parse_outcome(args: &[String], options: &ExternalUpdaterOptions) -> UpdateResult<ParseOutcome> {
    let mut wait_pids = Vec::new();
    let mut wait_timeout_ms = options.default_wait_timeout_ms;
    let mut manifest: Option<PathBuf> = None;
    let mut package: Option<PathBuf> = None;
    let mut expected_sha256: Option<String> = None;
    let mut target_dir: Option<PathBuf> = None;
    let mut target_file: Option<PathBuf> = None;
    let mut target_version: Option<String> = None;
    let mut relaunch: Option<PathBuf> = None;
    let mut no_relaunch = false;
    let mut log_file: Option<PathBuf> = None;
    let mut lock_retry_count = options.default_lock_retry_count;
    let mut lock_retry_interval_ms = options.default_lock_retry_interval_ms;
    let mut lock_check_paths = Vec::new();

    let mut i = 0usize;
    while i < args.len() {
        let flag = args[i].as_str();
        match flag {
            "-h" | "--help" => {
                return Ok(ParseOutcome::Help(format_usage(options)));
            }
            "-V" | "--version" => {
                return Ok(ParseOutcome::Version(format!(
                    "{} {}",
                    options.app_name, options.app_version
                )));
            }
            "--wait-pid" => {
                let val = next_arg_value(args, &mut i, flag)?;
                let pid = val.parse::<u32>().map_err(|_| {
                    UpdateError::ExternalUpdater(format!("invalid --wait-pid value `{val}`"))
                })?;
                if pid > 0 {
                    wait_pids.push(pid);
                }
            }
            "--wait-timeout-ms" => {
                let val = next_arg_value(args, &mut i, flag)?;
                wait_timeout_ms = val.parse::<u64>().map_err(|_| {
                    UpdateError::ExternalUpdater(format!("invalid --wait-timeout-ms value `{val}`"))
                })?;
            }
            "--manifest" => {
                manifest = Some(PathBuf::from(next_arg_value(args, &mut i, flag)?));
            }
            "--package" => {
                package = Some(PathBuf::from(next_arg_value(args, &mut i, flag)?));
            }
            "--expected-sha256" => {
                expected_sha256 = Some(
                    next_arg_value(args, &mut i, flag)?
                        .trim()
                        .to_ascii_lowercase(),
                );
            }
            "--target-dir" => {
                target_dir = Some(PathBuf::from(next_arg_value(args, &mut i, flag)?));
            }
            "--target-file" => {
                target_file = Some(PathBuf::from(next_arg_value(args, &mut i, flag)?));
            }
            "--target-version" => {
                let raw = next_arg_value(args, &mut i, flag)?.trim().to_owned();
                if raw.is_empty() {
                    return Err(UpdateError::ExternalUpdater(String::from(
                        "--target-version must not be empty",
                    )));
                }
                target_version = Some(raw);
            }
            "--relaunch" => {
                relaunch = Some(PathBuf::from(next_arg_value(args, &mut i, flag)?));
            }
            "--no-relaunch" => {
                no_relaunch = true;
            }
            "--log-file" => {
                log_file = Some(PathBuf::from(next_arg_value(args, &mut i, flag)?));
            }
            "--lock-retry-count" => {
                let val = next_arg_value(args, &mut i, flag)?;
                lock_retry_count = val.parse::<u32>().map_err(|_| {
                    UpdateError::ExternalUpdater(format!(
                        "invalid --lock-retry-count value `{val}`"
                    ))
                })?;
            }
            "--lock-retry-interval-ms" => {
                let val = next_arg_value(args, &mut i, flag)?;
                lock_retry_interval_ms = val.parse::<u64>().map_err(|_| {
                    UpdateError::ExternalUpdater(format!(
                        "invalid --lock-retry-interval-ms value `{val}`"
                    ))
                })?;
            }
            "--lock-check-path" => {
                lock_check_paths.push(PathBuf::from(next_arg_value(args, &mut i, flag)?));
            }
            other => {
                return Err(UpdateError::ExternalUpdater(format!(
                    "unknown option `{other}` (run with --help)"
                )));
            }
        }
        i += 1;
    }

    let Some(target_dir) = target_dir else {
        return Err(UpdateError::ExternalUpdater(String::from(
            "missing required option --target-dir",
        )));
    };
    if target_dir.as_os_str().is_empty() {
        return Err(UpdateError::ExternalUpdater(String::from(
            "--target-dir must not be empty",
        )));
    }

    match (&manifest, &package) {
        (Some(_), Some(_)) => {
            return Err(UpdateError::ExternalUpdater(String::from(
                "--manifest and --package are mutually exclusive",
            )));
        }
        (None, None) => {
            return Err(UpdateError::ExternalUpdater(String::from(
                "either --manifest or --package must be specified",
            )));
        }
        (Some(_), None) => {
            if expected_sha256.is_some() {
                return Err(UpdateError::ExternalUpdater(String::from(
                    "--expected-sha256 cannot be combined with --manifest",
                )));
            }
            if target_file.is_some() {
                return Err(UpdateError::ExternalUpdater(String::from(
                    "--target-file cannot be combined with --manifest",
                )));
            }
        }
        (None, Some(_)) => {
            let Some(ref digest) = expected_sha256 else {
                return Err(UpdateError::ExternalUpdater(String::from(
                    "--package requires --expected-sha256",
                )));
            };
            if !is_valid_sha256_hex(digest) {
                return Err(UpdateError::ExternalUpdater(String::from(
                    "--expected-sha256 must be a 64-character hex string",
                )));
            }
        }
    }

    Ok(ParseOutcome::Args(Box::new(ExternalUpdaterArgs {
        wait_pids,
        wait_timeout_ms,
        manifest,
        package,
        expected_sha256,
        target_dir,
        target_file,
        target_version,
        relaunch,
        no_relaunch,
        log_file,
        lock_retry_count,
        lock_retry_interval_ms,
        lock_check_paths,
    })))
}

fn next_arg_value<'a>(args: &'a [String], idx: &mut usize, flag: &str) -> UpdateResult<&'a str> {
    let next = *idx + 1;
    let Some(val) = args.get(next) else {
        return Err(UpdateError::ExternalUpdater(format!(
            "missing value for `{flag}`"
        )));
    };
    *idx = next;
    Ok(val.as_str())
}

fn extract_log_file_hint(args: &[String]) -> Option<PathBuf> {
    let mut i = 0usize;
    while i < args.len() {
        if args[i] == "--log-file"
            && let Some(val) = args.get(i + 1)
            && !val.trim().is_empty()
        {
            return Some(PathBuf::from(val));
        }
        i += 1;
    }
    None
}

fn format_usage(options: &ExternalUpdaterOptions) -> String {
    format!(
        "\
{name} {ver} - Standalone transactional external updater

USAGE:
    {name} --manifest <PATH> --target-dir <DIR> [OPTIONS]
    {name} --package <PATH> --expected-sha256 <HEX> --target-dir <DIR> [OPTIONS]

OPTIONS:
    --wait-pid <PID>                  Host PID to wait for exit (repeatable)
    --wait-timeout-ms <MS>            Timeout waiting for host exit (default: {wait_ms})
    --manifest <PATH>                 Staged multi-file transaction manifest JSON
    --package <PATH>                  Single staged binary/package path (fallback mode)
    --expected-sha256 <HEX>           Expected 64-char SHA-256 hex digest for --package
    --target-dir <DIR>                Target installation directory
    --target-file <PATH>              Explicit target file path for --package mode
    --target-version <VER>            Target version string for installer metadata sync
    --relaunch <EXE>                  Host executable to relaunch after update
    --no-relaunch                     Disable relaunching after update
    --log-file <PATH>                 Log file path for structured diagnostics
    --lock-retry-count <N>            File occupancy precheck retries (default: {retries})
    --lock-retry-interval-ms <MS>     File occupancy retry interval in ms (default: {interval})
    --lock-check-path <PATH>          Extra file path to check for occupancy (repeatable)
    -h, --help                        Print help information
    -V, --version                     Print version information
",
        name = options.app_name,
        ver = options.app_version,
        wait_ms = options.default_wait_timeout_ms,
        retries = options.default_lock_retry_count,
        interval = options.default_lock_retry_interval_ms,
    )
}

fn execute_parsed(
    args: &ExternalUpdaterArgs,
    options: &ExternalUpdaterOptions,
    runtime: &dyn ExternalUpdaterRuntime,
) -> UpdateResult<ExternalUpdaterReport> {
    let mut logger = RunLogger::new(args.log_file.clone());
    let mode = if args.manifest.is_some() {
        ExternalUpdateMode::Manifest
    } else {
        ExternalUpdateMode::SinglePackage
    };
    let mode_label = match mode {
        ExternalUpdateMode::Manifest => "manifest",
        ExternalUpdateMode::SinglePackage => "single-package",
    };

    logger.info(
        "start",
        &format!(
            "external updater started (app={}, version={}, mode={}, target_dir={})",
            options.app_name,
            options.app_version,
            mode_label,
            args.target_dir.display()
        ),
    );

    let outcome = run_pipeline(args, options, runtime, mode, &mut logger);
    match outcome {
        Ok(report) => {
            logger.info(
                "complete",
                &format!(
                    "update completed (replaced={}, removed={}, retries={}, relaunched={})",
                    report.replaced_paths.len(),
                    report.removed_paths.len(),
                    report.occupancy_retries,
                    report.relaunched
                ),
            );
            Ok(report)
        }
        Err(err) => {
            logger.error("failed", &err.to_string());
            Err(err)
        }
    }
}

struct ApplyOutcome {
    target_version: Option<String>,
    replaced_paths: Vec<PathBuf>,
    removed_paths: Vec<PathBuf>,
    occupancy_retries: u32,
}

fn run_pipeline(
    args: &ExternalUpdaterArgs,
    options: &ExternalUpdaterOptions,
    runtime: &dyn ExternalUpdaterRuntime,
    mode: ExternalUpdateMode,
    logger: &mut RunLogger,
) -> UpdateResult<ExternalUpdaterReport> {
    // 1. 等待所有指定宿主进程退出（超时则安全中止，绝不动盘）
    wait_for_pids(&args.wait_pids, args.wait_timeout_ms, runtime, logger)?;

    // 2. 组装额外占用预检路径
    let extra_checks = collect_extra_lock_paths(&args.target_dir, options, &args.lock_check_paths)?;

    // 3. 按模式执行预检与事务替换
    let applied = match mode {
        ExternalUpdateMode::Manifest => {
            let manifest_path = args.manifest.as_ref().ok_or_else(|| {
                UpdateError::ExternalUpdater(String::from("missing --manifest path"))
            })?;
            apply_manifest_mode(args, manifest_path, &extra_checks, runtime, logger)?
        }
        ExternalUpdateMode::SinglePackage => {
            let package_path = args.package.as_ref().ok_or_else(|| {
                UpdateError::ExternalUpdater(String::from("missing --package path"))
            })?;
            let expected_sha256 = args.expected_sha256.as_deref().ok_or_else(|| {
                UpdateError::ExternalUpdater(String::from("missing --expected-sha256"))
            })?;
            apply_single_package_mode(
                args,
                package_path,
                expected_sha256,
                &extra_checks,
                runtime,
                logger,
            )?
        }
    };

    // 4. 尽最大努力同步 unbound-installer 本地收据与 Windows ARP 注册表版本号（非致命）
    let effective_version = applied
        .target_version
        .clone()
        .or_else(|| args.target_version.clone());
    let (installer_receipt_synced, arp_version_synced) = match effective_version.as_deref() {
        Some(ver) if !ver.trim().is_empty() => sync_installer_metadata(
            &args.target_dir,
            ver.trim(),
            &applied.replaced_paths,
            &applied.removed_paths,
            runtime,
            logger,
        ),
        _ => (false, false),
    };

    // 5. 可选重拉宿主新主进程
    let (relaunched, relaunch_pid) = maybe_relaunch(args, runtime, logger)?;

    Ok(ExternalUpdaterReport {
        mode,
        target_version: effective_version,
        replaced_paths: applied.replaced_paths,
        removed_paths: applied.removed_paths,
        occupancy_retries: applied.occupancy_retries,
        relaunched,
        relaunch_pid,
        log_file: args.log_file.clone(),
        installer_receipt_synced,
        arp_version_synced,
    })
}

fn wait_for_pids(
    pids: &[u32],
    timeout_ms: u64,
    runtime: &dyn ExternalUpdaterRuntime,
    logger: &mut RunLogger,
) -> UpdateResult<()> {
    if pids.is_empty() {
        return Ok(());
    }
    logger.info(
        "wait-pid",
        &format!(
            "waiting for {} process(es) {:?} (timeout_ms={timeout_ms})",
            pids.len(),
            pids
        ),
    );

    let mut waited_ms = 0u64;
    loop {
        let alive: Vec<u32> = pids
            .iter()
            .copied()
            .filter(|&pid| runtime.is_process_alive(pid))
            .collect();
        if alive.is_empty() {
            logger.info("wait-pid", "all waited processes exited");
            return Ok(());
        }
        if waited_ms >= timeout_ms {
            return Err(UpdateError::ExternalUpdater(format!(
                "timed out after {timeout_ms}ms waiting for process(es) {alive:?} to exit"
            )));
        }
        let step_ms = PID_POLL_INTERVAL_MS.min(timeout_ms - waited_ms);
        runtime.sleep(Duration::from_millis(step_ms));
        waited_ms = waited_ms.saturating_add(step_ms);
    }
}

fn collect_extra_lock_paths(
    target_dir: &Path,
    options: &ExternalUpdaterOptions,
    cli_paths: &[PathBuf],
) -> UpdateResult<Vec<PathBuf>> {
    let mut out = Vec::new();
    for raw in options
        .extra_lock_check_paths
        .iter()
        .chain(cli_paths.iter())
    {
        if raw.is_absolute() {
            out.push(raw.clone());
        } else {
            let raw_str = raw.to_string_lossy();
            if !is_safe_relative_path(&raw_str) {
                return Err(UpdateError::UnsafePath(raw_str.into_owned()));
            }
            let Some(safe) = sanitize_relative_path(raw) else {
                return Err(UpdateError::UnsafePath(raw_str.into_owned()));
            };
            out.push(target_dir.join(safe));
        }
    }
    Ok(out)
}

fn precheck_file_occupancy(
    paths: &[PathBuf],
    max_retries: u32,
    retry_interval_ms: u64,
    runtime: &dyn ExternalUpdaterRuntime,
    logger: &mut RunLogger,
) -> UpdateResult<u32> {
    if paths.is_empty() {
        return Ok(0);
    }
    logger.info(
        "lock-check",
        &format!(
            "prechecking {} path(s) (max_retries={max_retries}, interval_ms={retry_interval_ms})",
            paths.len()
        ),
    );

    let mut retries = 0u32;
    loop {
        let mut blocked: Vec<(PathBuf, String)> = Vec::new();
        for path in paths {
            if let Err(reason) = runtime.probe_file_writable(path) {
                blocked.push((path.clone(), reason));
            }
        }
        if blocked.is_empty() {
            logger.info(
                "lock-check",
                &format!("all target paths are writable (retries={retries})"),
            );
            return Ok(retries);
        }

        if retries >= max_retries {
            let summary = blocked
                .iter()
                .map(|(p, r)| format!("`{}` ({r})", p.display()))
                .collect::<Vec<_>>()
                .join(", ");
            return Err(UpdateError::ExternalUpdater(format!(
                "target file(s) remained occupied after {max_retries} retries: {summary}"
            )));
        }

        retries += 1;
        let first = &blocked[0];
        logger.warn(
            "lock-check",
            &format!(
                "path `{}` occupied (attempt {retries}/{max_retries}, total_blocked={}): {}; retrying in {retry_interval_ms}ms",
                first.0.display(),
                blocked.len(),
                first.1
            ),
        );
        if retry_interval_ms > 0 {
            runtime.sleep(Duration::from_millis(retry_interval_ms));
        }
    }
}

fn apply_manifest_mode(
    args: &ExternalUpdaterArgs,
    manifest_path: &Path,
    extra_checks: &[PathBuf],
    runtime: &dyn ExternalUpdaterRuntime,
    logger: &mut RunLogger,
) -> UpdateResult<ApplyOutcome> {
    let manifest = StagedTransactionManifest::from_file(manifest_path)?;
    let manifest_dir = manifest_path.parent().unwrap_or_else(|| Path::new("."));

    // 路径规范化、重名与重叠预检
    let mut seen_dests: BTreeSet<PathBuf> = BTreeSet::new();
    let mut replacements = Vec::with_capacity(manifest.entries.len());
    let mut lock_targets = Vec::new();

    for entry in &manifest.entries {
        let Some(safe_rel) = sanitize_relative_path(Path::new(&entry.relative_path)) else {
            return Err(UpdateError::UnsafePath(entry.relative_path.clone()));
        };
        let dest = args.target_dir.join(&safe_rel);
        if !seen_dests.insert(dest.clone()) {
            return Err(UpdateError::InvalidManifest(format!(
                "duplicate destination path in manifest: `{}`",
                entry.relative_path
            )));
        }
        let staged = if entry.staged_path.is_absolute() {
            entry.staged_path.clone()
        } else {
            manifest_dir.join(&entry.staged_path)
        };
        if staged == dest {
            return Err(UpdateError::InvalidManifest(format!(
                "staged_path overlaps destination path: `{}`",
                dest.display()
            )));
        }
        lock_targets.push(dest.clone());
        replacements.push(FileReplacement {
            staged,
            dest,
            expected_sha256: Some(entry.sha256.clone()),
            executable: entry.executable,
        });
    }

    let mut removals = Vec::with_capacity(manifest.removed_files.len());
    let mut seen_removals: BTreeSet<PathBuf> = BTreeSet::new();
    for raw_rel in &manifest.removed_files {
        let Some(safe_rel) = sanitize_relative_path(Path::new(raw_rel)) else {
            return Err(UpdateError::UnsafePath(raw_rel.clone()));
        };
        let dest = args.target_dir.join(&safe_rel);
        if seen_dests.contains(&dest) {
            return Err(UpdateError::InvalidManifest(format!(
                "path appears in both entries and removed_files: `{raw_rel}`"
            )));
        }
        if !seen_removals.insert(dest.clone()) {
            continue;
        }
        lock_targets.push(dest.clone());
        removals.push(dest);
    }

    // 合并去重额外占用预检路径
    let mut unique_locks: Vec<PathBuf> = Vec::new();
    let mut lock_set: BTreeSet<PathBuf> = BTreeSet::new();
    for path in lock_targets.into_iter().chain(extra_checks.iter().cloned()) {
        if lock_set.insert(path.clone()) {
            unique_locks.push(path);
        }
    }

    // 动盘前先行对所有待替换文件进行存在性与 SHA-256 校验，避免因损坏清单反复等待文件锁
    for rep in &replacements {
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

    // 文件占用预检与退避重试
    let retries = precheck_file_occupancy(
        &unique_locks,
        args.lock_retry_count,
        args.lock_retry_interval_ms,
        runtime,
        logger,
    )?;

    logger.info(
        "apply",
        &format!(
            "applying manifest transaction (version={}, entries={}, removals={})",
            manifest.target_version,
            replacements.len(),
            removals.len()
        ),
    );
    let tx = apply_file_transaction(&replacements, &removals)?;
    logger.info(
        "apply",
        &format!(
            "manifest transaction committed (replaced={}, removed={})",
            tx.replaced_paths.len(),
            tx.removed_paths.len()
        ),
    );

    Ok(ApplyOutcome {
        target_version: Some(manifest.target_version),
        replaced_paths: tx.replaced_paths,
        removed_paths: tx.removed_paths,
        occupancy_retries: retries,
    })
}

fn apply_single_package_mode(
    args: &ExternalUpdaterArgs,
    package_path: &Path,
    expected_sha256: &str,
    extra_checks: &[PathBuf],
    runtime: &dyn ExternalUpdaterRuntime,
    logger: &mut RunLogger,
) -> UpdateResult<ApplyOutcome> {
    if !package_path.is_file() {
        return Err(UpdateError::MissingArtifact(
            package_path.display().to_string(),
        ));
    }

    // 动盘前严格校验单包 SHA-256
    let pkg_label = package_path.display().to_string();
    ChecksumVerifier::verify_file(&pkg_label, package_path, expected_sha256)?;

    let target_file = resolve_single_package_target(args, package_path)?;
    if target_file == package_path {
        return Err(UpdateError::ExternalUpdater(format!(
            "package path overlaps target path: `{}`",
            target_file.display()
        )));
    }

    let mut unique_locks = Vec::new();
    let mut lock_set = BTreeSet::new();
    if lock_set.insert(target_file.clone()) {
        unique_locks.push(target_file.clone());
    }
    for path in extra_checks {
        if lock_set.insert(path.clone()) {
            unique_locks.push(path.clone());
        }
    }

    let retries = precheck_file_occupancy(
        &unique_locks,
        args.lock_retry_count,
        args.lock_retry_interval_ms,
        runtime,
        logger,
    )?;

    logger.info(
        "apply",
        &format!(
            "applying single-package replacement `{}` -> `{}`",
            package_path.display(),
            target_file.display()
        ),
    );
    replace_single_package_atomic(package_path, &target_file, expected_sha256)?;
    logger.info(
        "apply",
        &format!(
            "single-package replacement committed and verified for `{}`",
            target_file.display()
        ),
    );

    Ok(ApplyOutcome {
        target_version: None,
        replaced_paths: vec![target_file],
        removed_paths: Vec::new(),
        occupancy_retries: retries,
    })
}

fn resolve_single_package_target(
    args: &ExternalUpdaterArgs,
    package_path: &Path,
) -> UpdateResult<PathBuf> {
    if let Some(explicit) = &args.target_file {
        return resolve_target_path(&args.target_dir, explicit);
    }
    if let Some(relaunch) = &args.relaunch {
        return resolve_target_path(&args.target_dir, relaunch);
    }
    let Some(name) = package_path.file_name() else {
        return Err(UpdateError::ExternalUpdater(format!(
            "cannot infer target file name from package `{}`",
            package_path.display()
        )));
    };
    Ok(args.target_dir.join(name))
}

fn resolve_target_path(target_dir: &Path, raw: &Path) -> UpdateResult<PathBuf> {
    if raw.is_absolute() {
        return Ok(raw.to_path_buf());
    }
    let raw_str = raw.to_string_lossy();
    if !is_safe_relative_path(&raw_str) {
        return Err(UpdateError::UnsafePath(raw_str.into_owned()));
    }
    let Some(safe) = sanitize_relative_path(raw) else {
        return Err(UpdateError::UnsafePath(raw_str.into_owned()));
    };
    Ok(target_dir.join(safe))
}

/// 单包 `.bak` 原子替换并在落盘后复检 SHA-256；任一步骤失败则自动从 `.bak` 回滚。
fn replace_single_package_atomic(
    package_path: &Path,
    target_file: &Path,
    expected_sha256: &str,
) -> UpdateResult<()> {
    let parent = target_file.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|err| UpdateError::InstallFailed {
        message: format!("failed to create parent dir `{}`: {err}", parent.display()),
        rolled_back: true,
    })?;

    let seq = BACKUP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let name = target_file
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("package");
    let incoming = parent.join(format!(".{name}.incoming-{pid}-{seq}"));
    let backup = parent.join(format!("{name}.bak-{pid}-{seq}"));
    let _ = fs::remove_file(&incoming);

    fs::copy(package_path, &incoming).map_err(|err| UpdateError::InstallFailed {
        message: format!(
            "failed to copy package `{}` to incoming path: {err}",
            package_path.display()
        ),
        rolled_back: true,
    })?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(err) = fs::set_permissions(&incoming, fs::Permissions::from_mode(0o755)) {
            let _ = fs::remove_file(&incoming);
            return Err(UpdateError::InstallFailed {
                message: format!("failed to set executable permissions on incoming file: {err}"),
                rolled_back: true,
            });
        }
    }

    let had_existing = fs::symlink_metadata(target_file).is_ok();
    if had_existing && let Err(err) = fs::rename(target_file, &backup) {
        let _ = fs::remove_file(&incoming);
        return Err(UpdateError::InstallFailed {
            message: format!(
                "failed to back up existing `{}` to `.bak`: {err}",
                target_file.display()
            ),
            rolled_back: true,
        });
    }

    if let Err(err) = fs::rename(&incoming, target_file) {
        let _ = fs::remove_file(&incoming);
        let rolled_back = if had_existing {
            fs::rename(&backup, target_file).is_ok()
        } else {
            true
        };
        return Err(UpdateError::InstallFailed {
            message: format!(
                "failed to install incoming package to `{}`: {err}",
                target_file.display()
            ),
            rolled_back,
        });
    }

    // 替换后复检目标文件 SHA-256，防落盘损坏
    let dest_label = target_file.display().to_string();
    if let Err(verify_err) =
        ChecksumVerifier::verify_file(&dest_label, target_file, expected_sha256)
    {
        let _ = fs::remove_file(target_file);
        let rolled_back = if had_existing {
            fs::rename(&backup, target_file).is_ok()
        } else {
            true
        };
        return Err(UpdateError::InstallFailed {
            message: format!("post-install SHA-256 verification failed: {verify_err}"),
            rolled_back,
        });
    }

    if had_existing {
        let _ = fs::remove_file(&backup);
    }
    Ok(())
}

fn maybe_relaunch(
    args: &ExternalUpdaterArgs,
    runtime: &dyn ExternalUpdaterRuntime,
    logger: &mut RunLogger,
) -> UpdateResult<(bool, Option<u32>)> {
    if args.no_relaunch {
        logger.info("relaunch", "skipped relaunch (--no-relaunch)");
        return Ok((false, None));
    }
    let Some(relaunch) = &args.relaunch else {
        logger.info("relaunch", "skipped relaunch (no --relaunch path provided)");
        return Ok((false, None));
    };
    let resolved = resolve_target_path(&args.target_dir, relaunch)?;
    let pid = runtime.relaunch(&resolved, &args.target_dir)?;
    logger.info(
        "relaunch",
        &format!("relaunched `{}` (pid={pid:?})", resolved.display()),
    );
    Ok((true, pid))
}

fn is_valid_sha256_hex(raw: &str) -> bool {
    raw.len() == 64 && raw.chars().all(|c| c.is_ascii_hexdigit())
}

struct RunLogger {
    path: Option<PathBuf>,
}

impl RunLogger {
    fn new(path: Option<PathBuf>) -> Self {
        Self { path }
    }

    fn info(&mut self, stage: &str, message: &str) {
        self.write("INFO", stage, message);
    }

    fn warn(&mut self, stage: &str, message: &str) {
        self.write("WARN", stage, message);
    }

    fn error(&mut self, stage: &str, message: &str) {
        self.write("ERROR", stage, message);
    }

    fn write(&mut self, level: &str, stage: &str, message: &str) {
        let Some(path) = &self.path else {
            return;
        };
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            let _ = fs::create_dir_all(parent);
        }
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(path) {
            let _ = writeln!(file, "[{ts}] [{level}] [{stage}] {message}");
        }
    }
}

#[cfg(windows)]
fn system_is_process_alive(pid: u32) -> bool {
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const STILL_ACTIVE: u32 = 259;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn OpenProcess(
            desired_access: u32,
            inherit_handle: i32,
            process_id: u32,
        ) -> *mut core::ffi::c_void;
        fn GetExitCodeProcess(handle: *mut core::ffi::c_void, exit_code: *mut u32) -> i32;
        fn CloseHandle(handle: *mut core::ffi::c_void) -> i32;
    }

    // 安全说明：调用标准 Win32 kernel32 API 查询指定 PID 退出码并在返回前关闭句柄。
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return false;
        }
        let mut exit_code: u32 = 0;
        let ok = GetExitCodeProcess(handle, &mut exit_code);
        CloseHandle(handle);
        ok != 0 && exit_code == STILL_ACTIVE
    }
}

#[cfg(target_os = "linux")]
fn system_is_process_alive(pid: u32) -> bool {
    let stat_path = format!("/proc/{pid}/stat");
    match fs::read_to_string(&stat_path) {
        Ok(content) => {
            // `/proc/<pid>/stat` 格式：`<pid> (<comm>) <state> ...`，从最后一个 `)` 后提取状态字符
            if let Some(rparen) = content.rfind(')') {
                let state = content[rparen + 1..].trim_start().chars().next();
                return !matches!(state, Some('Z' | 'X' | 'x'));
            }
            true
        }
        Err(_) => false,
    }
}

#[cfg(all(unix, not(target_os = "linux")))]
fn system_is_process_alive(pid: u32) -> bool {
    let Ok(raw_pid) = i32::try_from(pid) else {
        return false;
    };
    unsafe extern "C" {
        fn kill(pid: i32, sig: i32) -> i32;
    }
    // 安全说明：发送信号 0 仅用于内核级进程存在性探测，不向目标进程投递实际信号。
    let ret = unsafe { kill(raw_pid, 0) };
    if ret == 0 {
        return true;
    }
    matches!(std::io::Error::last_os_error().raw_os_error(), Some(1))
}

#[cfg(not(any(windows, unix)))]
fn system_is_process_alive(_pid: u32) -> bool {
    false
}

#[cfg(windows)]
fn system_probe_file_writable(path: &Path) -> Result<(), String> {
    use std::os::windows::fs::OpenOptionsExt;

    if !path.exists() {
        return Ok(());
    }
    if path.is_dir() {
        return Ok(());
    }
    OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(0)
        .open(path)
        .map(|_| ())
        .map_err(|err| err.to_string())
}

#[cfg(unix)]
fn system_probe_file_writable(path: &Path) -> Result<(), String> {
    if !path.exists() {
        return Ok(());
    }
    if path.is_dir() {
        return Ok(());
    }
    OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .map(|_| ())
        .map_err(|err| err.to_string())
}

#[cfg(not(any(windows, unix)))]
fn system_probe_file_writable(_path: &Path) -> Result<(), String> {
    Ok(())
}


/// 规范化路径用于收据 `installed_files` 去重比对（Windows 下忽略分隔符与 ASCII 大小写差异）。
fn normalize_receipt_path_key(path: &Path) -> String {
    let raw = path.to_string_lossy().replace('\\', "/");
    if cfg!(windows) {
        raw.to_ascii_lowercase()
    } else {
        raw
    }
}

/// 在文件事务落盘成功后，尽最大努力同步目标目录中的 `.unbound-installer-receipt.json` 与 Windows ARP 版本号。
///
/// 便携版安装（无收据文件）时静默跳过；任何同步异常仅写告警日志，绝不回滚或失败已完成的二进制替换。
fn sync_installer_metadata(
    target_dir: &Path,
    target_version: &str,
    replaced_paths: &[PathBuf],
    removed_paths: &[PathBuf],
    runtime: &dyn ExternalUpdaterRuntime,
    logger: &mut RunLogger,
) -> (bool, bool) {
    let receipt_path = target_dir.join(UNBOUND_INSTALLER_RECEIPT_FILENAME);
    if !receipt_path.is_file() {
        return (false, false);
    }

    let raw = match fs::read_to_string(&receipt_path) {
        Ok(content) => content,
        Err(err) => {
            logger.warn(
                "installer-sync",
                &format!(
                    "failed to read `{}`: {err}",
                    receipt_path.display()
                ),
            );
            return (false, false);
        }
    };

    let mut root = match parse_json(&raw) {
        Ok(val) => val,
        Err(err) => {
            logger.warn(
                "installer-sync",
                &format!(
                    "failed to parse `{}`: {err}",
                    receipt_path.display()
                ),
            );
            return (false, false);
        }
    };

    let JsonValue::Object(ref mut entries) = root else {
        logger.warn(
            "installer-sync",
            &format!(
                "receipt `{}` root is not a JSON object",
                receipt_path.display()
            ),
        );
        return (false, false);
    };

    let mut app_id: Option<String> = None;
    let mut per_machine = false;
    let mut arp_registered = false;
    let mut version_updated = false;

    let removed_keys: BTreeSet<String> = removed_paths
        .iter()
        .map(|p| normalize_receipt_path_key(p))
        .collect();

    for (key, value) in entries.iter_mut() {
        match key.as_str() {
            "app_id" => {
                if let JsonValue::String(s) = value
                    && !s.trim().is_empty()
                {
                    app_id = Some(s.trim().to_owned());
                }
            }
            "scope" => {
                if let JsonValue::String(s) = value {
                    per_machine = s.eq_ignore_ascii_case("per_machine");
                }
            }
            "arp_registered" => {
                if let JsonValue::Bool(b) = value {
                    arp_registered = *b;
                }
            }
            "version" => {
                *value = JsonValue::String(target_version.to_owned());
                version_updated = true;
            }
            "installed_files" => {
                if let JsonValue::Array(items) = value {
                    if !removed_keys.is_empty() {
                        items.retain(|item| match item {
                            JsonValue::String(existing) => {
                                !removed_keys.contains(&normalize_receipt_path_key(Path::new(existing)))
                            }
                            _ => true,
                        });
                    }
                    let mut existing_keys: BTreeSet<String> = items
                        .iter()
                        .filter_map(|item| match item {
                            JsonValue::String(s) => Some(normalize_receipt_path_key(Path::new(s))),
                            _ => None,
                        })
                        .collect();
                    for replaced in replaced_paths {
                        let key_norm = normalize_receipt_path_key(replaced);
                        if existing_keys.insert(key_norm) {
                            items.push(JsonValue::String(
                                replaced.to_string_lossy().into_owned(),
                            ));
                        }
                    }
                }
            }
            _ => {}
        }
    }

    if !version_updated {
        entries.push((
            String::from("version"),
            JsonValue::String(target_version.to_owned()),
        ));
    }

    let serialized = root.to_pretty_string();
    let seq = BACKUP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = target_dir.join(format!(
        "{UNBOUND_INSTALLER_RECEIPT_FILENAME}.tmp.{}.{seq}",
        std::process::id()
    ));

    let receipt_synced = match fs::write(&tmp_path, serialized.as_bytes())
        .and_then(|()| fs::rename(&tmp_path, &receipt_path))
    {
        Ok(()) => {
            logger.info(
                "installer-sync",
                &format!(
                    "synced `{}` version to {target_version}",
                    receipt_path.display()
                ),
            );
            true
        }
        Err(err) => {
            let _ = fs::remove_file(&tmp_path);
            logger.warn(
                "installer-sync",
                &format!(
                    "failed to atomically update `{}`: {err}",
                    receipt_path.display()
                ),
            );
            false
        }
    };

    let arp_synced = if arp_registered
        && let Some(ref id) = app_id
    {
        match runtime.update_arp_display_version(id, per_machine, target_version) {
            Ok(true) => {
                logger.info(
                    "installer-sync",
                    &format!(
                        "synced Windows ARP DisplayVersion for `{id}` (per_machine={per_machine}) to {target_version}"
                    ),
                );
                true
            }
            Ok(false) => false,
            Err(err) => {
                logger.warn(
                    "installer-sync",
                    &format!(
                        "failed to sync Windows ARP DisplayVersion for `{id}`: {err}"
                    ),
                );
                false
            }
        }
    } else {
        false
    };

    (receipt_synced, arp_synced)
}

#[cfg(windows)]
fn system_update_arp_display_version(
    app_id: &str,
    per_machine: bool,
    version: &str,
) -> Result<bool, String> {
    use std::os::windows::ffi::OsStrExt;

    const HKEY_CURRENT_USER: isize = -2_147_483_647;
    const HKEY_LOCAL_MACHINE: isize = -2_147_483_646;
    const KEY_SET_VALUE: u32 = 0x0002;
    const REG_SZ: u32 = 1;
    const ERROR_SUCCESS: i32 = 0;
    const ERROR_FILE_NOT_FOUND: i32 = 2;

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn RegOpenKeyExW(
            hkey: isize,
            sub_key: *const u16,
            options: u32,
            sam_desired: u32,
            result: *mut isize,
        ) -> i32;
        fn RegSetValueExW(
            hkey: isize,
            value_name: *const u16,
            reserved: u32,
            value_type: u32,
            data: *const u8,
            cb_data: u32,
        ) -> i32;
        fn RegCloseKey(hkey: isize) -> i32;
    }

    let root = if per_machine {
        HKEY_LOCAL_MACHINE
    } else {
        HKEY_CURRENT_USER
    };
    let subkey = format!("Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\{app_id}");
    let subkey_wide: Vec<u16> = std::ffi::OsStr::new(&subkey)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let value_name_wide: Vec<u16> = std::ffi::OsStr::new("DisplayVersion")
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let value_data_wide: Vec<u16> = std::ffi::OsStr::new(version)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let cb_data = u32::try_from(value_data_wide.len().saturating_mul(2))
        .map_err(|_| String::from("DisplayVersion exceeds u32 byte length"))?;

    // 安全说明：打开已存在的 Windows ARP 卸载注册表键并仅更新 DisplayVersion 字符串值，退出前关闭句柄。
    unsafe {
        let mut hkey: isize = 0;
        let open_status = RegOpenKeyExW(root, subkey_wide.as_ptr(), 0, KEY_SET_VALUE, &mut hkey);
        if open_status == ERROR_FILE_NOT_FOUND {
            return Ok(false);
        }
        if open_status != ERROR_SUCCESS {
            return Err(format!(
                "RegOpenKeyExW failed with win32 error {open_status}"
            ));
        }
        let set_status = RegSetValueExW(
            hkey,
            value_name_wide.as_ptr(),
            0,
            REG_SZ,
            value_data_wide.as_ptr().cast::<u8>(),
            cb_data,
        );
        RegCloseKey(hkey);
        if set_status != ERROR_SUCCESS {
            return Err(format!(
                "RegSetValueExW failed with win32 error {set_status}"
            ));
        }
        Ok(true)
    }
}

#[cfg(not(windows))]
fn system_update_arp_display_version(
    _app_id: &str,
    _per_machine: bool,
    _version: &str,
) -> Result<bool, String> {
    Ok(false)
}
