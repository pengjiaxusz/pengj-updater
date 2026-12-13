//! 通用外部更新器执行体（`external_updater`）端到端集成测试。
//!
//! 通过 [`ExternalUpdaterRuntime`] 高层策略接缝驱动真实临时目录上的完整 CLI 协议、
//! PID 等待、文件占用重试、多文件原子事务替换与逆序回滚、单包兜底替换以及日志落盘行为。

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use pengj_updater::external_updater::{
    ExternalUpdateMode, ExternalUpdaterOptions, ExternalUpdaterRuntime,
    STAGED_MANIFEST_SCHEMA_VERSION, StagedReplacementEntry, UNBOUND_INSTALLER_RECEIPT_FILENAME, StagedTransactionManifest, parse_args,
    parse_staged_manifest, run_with_runtime,
};
use pengj_updater::{UpdateError, UpdateResult, sha256_hex};

static EXT_TEST_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let seq = EXT_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "pengj-updater-ext-{label}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn write_file(root: &Path, rel: &str, bytes: &[u8]) -> PathBuf {
    let full = root.join(rel);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent).expect("create parent dirs");
    }
    fs::write(&full, bytes).expect("write test file");
    full
}

#[derive(Default)]
struct FakeRuntime {
    /// 每个 PID 仍需保持存活的轮询次数（`u32::MAX` 表示永不退出）。
    pid_alive_polls: Mutex<BTreeMap<u32, u32>>,
    /// 每个路径返回“被占用”错误的剩余探测次数（`u32::MAX` 表示持续占用）。
    locked_probes: Mutex<BTreeMap<PathBuf, u32>>,
    /// 记录所有休眠调用时长。
    sleeps: Mutex<Vec<Duration>>,
    /// 记录所有重拉调用 `(exe, working_dir)`。
    relaunches: Mutex<Vec<(PathBuf, PathBuf)>>,
    /// 记录所有 ARP 版本同步调用 `(app_id, per_machine, version)`。
    arp_updates: Mutex<Vec<(String, bool, String)>>,
    /// 可选注入的 ARP 同步错误消息。
    arp_error: Mutex<Option<String>>,
}

impl FakeRuntime {
    fn new() -> Self {
        Self::default()
    }

    fn with_pid_alive_polls(self, pid: u32, polls: u32) -> Self {
        self.pid_alive_polls.lock().unwrap().insert(pid, polls);
        self
    }

    fn with_locked_probes(self, path: PathBuf, blocked_attempts: u32) -> Self {
        self.locked_probes
            .lock()
            .unwrap()
            .insert(path, blocked_attempts);
        self
    }

    fn sleep_count(&self) -> usize {
        self.sleeps.lock().unwrap().len()
    }

    fn relaunches(&self) -> Vec<(PathBuf, PathBuf)> {
        self.relaunches.lock().unwrap().clone()
    }

    fn with_arp_error(self, msg: &str) -> Self {
        *self.arp_error.lock().unwrap() = Some(msg.to_owned());
        self
    }

    fn arp_updates(&self) -> Vec<(String, bool, String)> {
        self.arp_updates.lock().unwrap().clone()
    }
}

impl ExternalUpdaterRuntime for FakeRuntime {
    fn is_process_alive(&self, pid: u32) -> bool {
        let mut map = self.pid_alive_polls.lock().unwrap();
        let Some(remaining) = map.get_mut(&pid) else {
            return false;
        };
        if *remaining == u32::MAX {
            return true;
        }
        if *remaining > 0 {
            *remaining -= 1;
            true
        } else {
            false
        }
    }

    fn probe_file_writable(&self, path: &Path) -> Result<(), String> {
        let mut map = self.locked_probes.lock().unwrap();
        if let Some(remaining) = map.get_mut(path) {
            if *remaining == u32::MAX {
                return Err(String::from("file locked by external process"));
            }
            if *remaining > 0 {
                *remaining -= 1;
                return Err(String::from("transient sharing violation"));
            }
        }
        Ok(())
    }

    fn sleep(&self, duration: Duration) {
        self.sleeps.lock().unwrap().push(duration);
    }

    fn relaunch(&self, exe: &Path, working_dir: &Path) -> UpdateResult<Option<u32>> {
        self.relaunches
            .lock()
            .unwrap()
            .push((exe.to_path_buf(), working_dir.to_path_buf()));
        Ok(Some(7788))
    }

    fn update_arp_display_version(
        &self,
        app_id: &str,
        per_machine: bool,
        version: &str,
    ) -> Result<bool, String> {
        if let Some(ref err) = *self.arp_error.lock().unwrap() {
            return Err(err.clone());
        }
        self.arp_updates
            .lock()
            .unwrap()
            .push((app_id.to_owned(), per_machine, version.to_owned()));
        Ok(true)
    }
}

fn s(val: &str) -> String {
    val.to_string()
}

fn p(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

#[test]
fn manifest_mode_applies_overwrite_add_remove_sets_executable_and_relaunches() {
    let tmp = TempDir::new("manifest-ok");
    let target_dir = tmp.path().join("app");
    let staging_dir = tmp.path().join("staging");
    let log_file = tmp.path().join("logs/updater.log");

    write_file(&target_dir, "bin/app", b"app-v1");
    write_file(&target_dir, "legacy/obsolete.dat", b"old-data");

    let new_app_bytes = b"app-v2-binary-payload";
    let new_asset_bytes = b"theme-v2-asset";
    let staged_app = write_file(&staging_dir, "bin/app", new_app_bytes);
    let staged_asset = write_file(&staging_dir, "assets/theme.bin", new_asset_bytes);

    let manifest = StagedTransactionManifest {
        schema_version: STAGED_MANIFEST_SCHEMA_VERSION,
        target_version: s("2.0.0"),
        entries: vec![
            StagedReplacementEntry {
                relative_path: s("bin/app"),
                staged_path: staged_app,
                sha256: sha256_hex(new_app_bytes),
                executable: true,
            },
            StagedReplacementEntry {
                relative_path: s("assets/theme.bin"),
                staged_path: staged_asset,
                sha256: sha256_hex(new_asset_bytes),
                executable: false,
            },
        ],
        removed_files: vec![s("legacy/obsolete.dat")],
    };
    let manifest_path = write_file(
        &staging_dir,
        "manifest.json",
        manifest.to_json_string().as_bytes(),
    );

    let relaunch_exe = target_dir.join("bin/app");
    let args = vec![
        s("--wait-pid"),
        s("4321"),
        s("--wait-timeout-ms"),
        s("5000"),
        s("--manifest"),
        p(&manifest_path),
        s("--target-dir"),
        p(&target_dir),
        s("--relaunch"),
        p(&relaunch_exe),
        s("--log-file"),
        p(&log_file),
    ];

    let runtime = FakeRuntime::new().with_pid_alive_polls(4321, 2);
    let options = ExternalUpdaterOptions::new("test-updater", "1.0.0");
    let report = run_with_runtime(&args, &options, &runtime).expect("manifest update succeeds");

    assert_eq!(report.mode, ExternalUpdateMode::Manifest);
    assert_eq!(report.target_version.as_deref(), Some("2.0.0"));
    assert_eq!(report.replaced_paths.len(), 2);
    assert_eq!(report.removed_paths.len(), 1);
    assert_eq!(report.occupancy_retries, 0);
    assert!(report.relaunched);
    assert_eq!(report.relaunch_pid, Some(7788));
    assert_eq!(runtime.sleep_count(), 2);
    assert_eq!(
        runtime.relaunches(),
        vec![(relaunch_exe.clone(), target_dir.clone())]
    );

    assert_eq!(fs::read(target_dir.join("bin/app")).unwrap(), new_app_bytes);
    assert_eq!(
        fs::read(target_dir.join("assets/theme.bin")).unwrap(),
        new_asset_bytes
    );
    assert!(!target_dir.join("legacy/obsolete.dat").exists());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&relaunch_exe).unwrap().permissions().mode();
        assert_ne!(mode & 0o111, 0, "executable bit should be set on unix");
    }

    let log_text = fs::read_to_string(&log_file).expect("log file created");
    assert!(log_text.contains("[start]"));
    assert!(log_text.contains("[wait-pid]"));
    assert!(log_text.contains("[lock-check]"));
    assert!(log_text.contains("[apply]"));
    assert!(log_text.contains("[relaunch]"));
    assert!(log_text.contains("[complete]"));
}

#[test]
fn manifest_mode_rejects_path_traversal_without_touching_target() {
    let tmp = TempDir::new("traversal");
    let target_dir = tmp.path().join("app");
    let staging_dir = tmp.path().join("staging");

    write_file(&target_dir, "bin/app", b"original");
    let staged_payload = write_file(&staging_dir, "evil.bin", b"evil");

    let bad_entry_manifest = StagedTransactionManifest {
        schema_version: STAGED_MANIFEST_SCHEMA_VERSION,
        target_version: s("2.0.0"),
        entries: vec![StagedReplacementEntry {
            relative_path: s("../escape.bin"),
            staged_path: staged_payload,
            sha256: sha256_hex(b"evil"),
            executable: false,
        }],
        removed_files: Vec::new(),
    };
    let manifest_path = write_file(
        &staging_dir,
        "manifest-entry.json",
        bad_entry_manifest.to_json_string().as_bytes(),
    );

    let args = vec![
        s("--manifest"),
        p(&manifest_path),
        s("--target-dir"),
        p(&target_dir),
    ];
    let err = run_with_runtime(
        &args,
        &ExternalUpdaterOptions::default(),
        &FakeRuntime::new(),
    )
    .expect_err("path traversal in entries must fail");
    assert!(matches!(err, UpdateError::UnsafePath(_)));
    assert_eq!(fs::read(target_dir.join("bin/app")).unwrap(), b"original");

    let bad_removal_manifest = StagedTransactionManifest {
        schema_version: STAGED_MANIFEST_SCHEMA_VERSION,
        target_version: s("2.0.0"),
        entries: Vec::new(),
        removed_files: vec![s("../../outside.txt")],
    };
    let removal_manifest_path = write_file(
        &staging_dir,
        "manifest-removal.json",
        bad_removal_manifest.to_json_string().as_bytes(),
    );
    let args2 = vec![
        s("--manifest"),
        p(&removal_manifest_path),
        s("--target-dir"),
        p(&target_dir),
    ];
    let err2 = run_with_runtime(
        &args2,
        &ExternalUpdaterOptions::default(),
        &FakeRuntime::new(),
    )
    .expect_err("path traversal in removed_files must fail");
    assert!(matches!(err2, UpdateError::UnsafePath(_)));
}

#[test]
fn manifest_mode_rejects_duplicate_and_overlapping_manifest_paths() {
    let tmp = TempDir::new("overlap");
    let target_dir = tmp.path().join("app");
    let staging_dir = tmp.path().join("staging");
    let staged_a = write_file(&staging_dir, "a.bin", b"aaa");
    let staged_b = write_file(&staging_dir, "b.bin", b"bbb");

    let dup_manifest = StagedTransactionManifest {
        schema_version: STAGED_MANIFEST_SCHEMA_VERSION,
        target_version: s("2.0.0"),
        entries: vec![
            StagedReplacementEntry {
                relative_path: s("bin/app"),
                staged_path: staged_a.clone(),
                sha256: sha256_hex(b"aaa"),
                executable: true,
            },
            StagedReplacementEntry {
                relative_path: s("./bin/app"),
                staged_path: staged_b,
                sha256: sha256_hex(b"bbb"),
                executable: true,
            },
        ],
        removed_files: Vec::new(),
    };
    let dup_path = write_file(
        &staging_dir,
        "dup.json",
        dup_manifest.to_json_string().as_bytes(),
    );
    let args = vec![
        s("--manifest"),
        p(&dup_path),
        s("--target-dir"),
        p(&target_dir),
    ];
    let err = run_with_runtime(
        &args,
        &ExternalUpdaterOptions::default(),
        &FakeRuntime::new(),
    )
    .expect_err("duplicate destination must fail");
    assert!(matches!(err, UpdateError::InvalidManifest(_)));

    let overlap_manifest = StagedTransactionManifest {
        schema_version: STAGED_MANIFEST_SCHEMA_VERSION,
        target_version: s("2.0.0"),
        entries: vec![StagedReplacementEntry {
            relative_path: s("bin/app"),
            staged_path: staged_a,
            sha256: sha256_hex(b"aaa"),
            executable: true,
        }],
        removed_files: vec![s("bin/app")],
    };
    let overlap_path = write_file(
        &staging_dir,
        "overlap.json",
        overlap_manifest.to_json_string().as_bytes(),
    );
    let args2 = vec![
        s("--manifest"),
        p(&overlap_path),
        s("--target-dir"),
        p(&target_dir),
    ];
    let err2 = run_with_runtime(
        &args2,
        &ExternalUpdaterOptions::default(),
        &FakeRuntime::new(),
    )
    .expect_err("entry/removal overlap must fail");
    assert!(matches!(err2, UpdateError::InvalidManifest(_)));
}

#[test]
fn manifest_mode_rejects_sha256_mismatch_with_zero_disk_mutation() {
    let tmp = TempDir::new("sha-mismatch");
    let target_dir = tmp.path().join("app");
    let staging_dir = tmp.path().join("staging");
    let log_file = tmp.path().join("updater.log");

    write_file(&target_dir, "bin/app", b"original-v1");
    write_file(&target_dir, "legacy/old.txt", b"keep-me");

    let good_staged = write_file(&staging_dir, "app", b"new-app-v2");
    let bad_staged = write_file(&staging_dir, "data", b"corrupted-payload");

    let manifest = StagedTransactionManifest {
        schema_version: STAGED_MANIFEST_SCHEMA_VERSION,
        target_version: s("2.0.0"),
        entries: vec![
            StagedReplacementEntry {
                relative_path: s("bin/app"),
                staged_path: good_staged,
                sha256: sha256_hex(b"new-app-v2"),
                executable: true,
            },
            StagedReplacementEntry {
                relative_path: s("data.bin"),
                staged_path: bad_staged,
                sha256: sha256_hex(b"expected-different-bytes"),
                executable: false,
            },
        ],
        removed_files: vec![s("legacy/old.txt")],
    };
    let manifest_path = write_file(
        &staging_dir,
        "manifest.json",
        manifest.to_json_string().as_bytes(),
    );

    let runtime = FakeRuntime::new();
    let args = vec![
        s("--manifest"),
        p(&manifest_path),
        s("--target-dir"),
        p(&target_dir),
        s("--relaunch"),
        p(&target_dir.join("bin/app")),
        s("--log-file"),
        p(&log_file),
    ];

    let err = run_with_runtime(&args, &ExternalUpdaterOptions::default(), &runtime)
        .expect_err("SHA-256 mismatch must fail before touching disk");
    assert!(matches!(err, UpdateError::ChecksumMismatch { .. }));
    assert_eq!(
        fs::read(target_dir.join("bin/app")).unwrap(),
        b"original-v1"
    );
    assert_eq!(
        fs::read(target_dir.join("legacy/old.txt")).unwrap(),
        b"keep-me"
    );
    assert!(!target_dir.join("data.bin").exists());
    assert!(runtime.relaunches().is_empty());

    let log_text = fs::read_to_string(&log_file).expect("log written");
    assert!(log_text.contains("[ERROR] [failed]"));
}

#[test]
fn manifest_mode_rolls_back_in_reverse_order_on_mid_transaction_write_failure() {
    let tmp = TempDir::new("rollback");
    let target_dir = tmp.path().join("app");
    let staging_dir = tmp.path().join("staging");

    write_file(&target_dir, "bin/app", b"app-v1-intact");
    // 在目标目录放置与第二条写入路径父目录同名的普通文件，确定性触发中途落盘失败
    write_file(&target_dir, "blocker", b"regular-file-blocking-dir");

    let staged_app = write_file(&staging_dir, "app", b"app-v2");
    let staged_blocked = write_file(&staging_dir, "nested", b"cannot-write");

    let manifest = StagedTransactionManifest {
        schema_version: STAGED_MANIFEST_SCHEMA_VERSION,
        target_version: s("2.0.0"),
        entries: vec![
            StagedReplacementEntry {
                relative_path: s("bin/app"),
                staged_path: staged_app,
                sha256: sha256_hex(b"app-v2"),
                executable: true,
            },
            StagedReplacementEntry {
                relative_path: s("blocker/nested.bin"),
                staged_path: staged_blocked,
                sha256: sha256_hex(b"cannot-write"),
                executable: false,
            },
        ],
        removed_files: Vec::new(),
    };
    let manifest_path = write_file(
        &staging_dir,
        "manifest.json",
        manifest.to_json_string().as_bytes(),
    );

    let runtime = FakeRuntime::new();
    let args = vec![
        s("--manifest"),
        p(&manifest_path),
        s("--target-dir"),
        p(&target_dir),
        s("--relaunch"),
        p(&target_dir.join("bin/app")),
    ];

    let err = run_with_runtime(&args, &ExternalUpdaterOptions::default(), &runtime)
        .expect_err("mid-transaction failure must trigger rollback");
    assert!(matches!(
        err,
        UpdateError::InstallFailed {
            rolled_back: true,
            ..
        }
    ));
    assert_eq!(
        fs::read(target_dir.join("bin/app")).unwrap(),
        b"app-v1-intact"
    );
    assert!(runtime.relaunches().is_empty());
}

#[test]
fn occupancy_precheck_retries_transient_lock_and_succeeds() {
    let tmp = TempDir::new("lock-retry-ok");
    let target_dir = tmp.path().join("app");
    let staging_dir = tmp.path().join("staging");
    let log_file = tmp.path().join("updater.log");

    write_file(&target_dir, "bin/app", b"v1");
    let companion_dll = write_file(&target_dir, "bin/helper.dll", b"dll-v1");
    let staged_app = write_file(&staging_dir, "app", b"v2");

    let manifest = StagedTransactionManifest {
        schema_version: STAGED_MANIFEST_SCHEMA_VERSION,
        target_version: s("2.0.0"),
        entries: vec![StagedReplacementEntry {
            relative_path: s("bin/app"),
            staged_path: staged_app,
            sha256: sha256_hex(b"v2"),
            executable: true,
        }],
        removed_files: Vec::new(),
    };
    let manifest_path = write_file(
        &staging_dir,
        "manifest.json",
        manifest.to_json_string().as_bytes(),
    );

    let runtime = FakeRuntime::new().with_locked_probes(companion_dll, 3);
    let args = vec![
        s("--manifest"),
        p(&manifest_path),
        s("--target-dir"),
        p(&target_dir),
        s("--lock-retry-count"),
        s("5"),
        s("--lock-retry-interval-ms"),
        s("100"),
        s("--lock-check-path"),
        s("bin/helper.dll"),
        s("--log-file"),
        p(&log_file),
    ];

    let report = run_with_runtime(&args, &ExternalUpdaterOptions::default(), &runtime)
        .expect("transient lock should succeed after retries");
    assert_eq!(report.occupancy_retries, 3);
    assert_eq!(runtime.sleep_count(), 3);
    assert_eq!(fs::read(target_dir.join("bin/app")).unwrap(), b"v2");

    let log_text = fs::read_to_string(&log_file).expect("log written");
    assert!(log_text.contains("[WARN] [lock-check]"));
    assert!(log_text.contains("attempt 3/5"));
}

#[test]
fn occupancy_precheck_times_out_safely_without_mutating_target() {
    let tmp = TempDir::new("lock-timeout");
    let target_dir = tmp.path().join("app");
    let staging_dir = tmp.path().join("staging");
    let log_file = tmp.path().join("updater.log");

    let target_bin = write_file(&target_dir, "bin/app", b"v1-locked");
    let staged_app = write_file(&staging_dir, "app", b"v2");

    let manifest = StagedTransactionManifest {
        schema_version: STAGED_MANIFEST_SCHEMA_VERSION,
        target_version: s("2.0.0"),
        entries: vec![StagedReplacementEntry {
            relative_path: s("bin/app"),
            staged_path: staged_app,
            sha256: sha256_hex(b"v2"),
            executable: true,
        }],
        removed_files: Vec::new(),
    };
    let manifest_path = write_file(
        &staging_dir,
        "manifest.json",
        manifest.to_json_string().as_bytes(),
    );

    let runtime = FakeRuntime::new().with_locked_probes(target_bin.clone(), u32::MAX);
    let args = vec![
        s("--manifest"),
        p(&manifest_path),
        s("--target-dir"),
        p(&target_dir),
        s("--lock-retry-count"),
        s("3"),
        s("--lock-retry-interval-ms"),
        s("50"),
        s("--log-file"),
        p(&log_file),
    ];

    let err = run_with_runtime(&args, &ExternalUpdaterOptions::default(), &runtime)
        .expect_err("persistent file occupancy must time out");
    assert!(matches!(err, UpdateError::ExternalUpdater(_)));
    assert!(
        err.to_string()
            .contains("remained occupied after 3 retries")
    );
    assert_eq!(fs::read(&target_bin).unwrap(), b"v1-locked");
    assert_eq!(runtime.sleep_count(), 3);

    let log_text = fs::read_to_string(&log_file).expect("log written");
    assert!(log_text.contains("[ERROR] [failed]"));
    assert!(log_text.contains("remained occupied"));
}

#[test]
fn wait_pid_timeout_aborts_safely_without_mutating_target() {
    let tmp = TempDir::new("pid-timeout");
    let target_dir = tmp.path().join("app");
    let staging_dir = tmp.path().join("staging");
    let log_file = tmp.path().join("updater.log");

    let target_bin = write_file(&target_dir, "bin/app", b"v1-untouched");
    let staged_app = write_file(&staging_dir, "app", b"v2");

    let manifest = StagedTransactionManifest {
        schema_version: STAGED_MANIFEST_SCHEMA_VERSION,
        target_version: s("2.0.0"),
        entries: vec![StagedReplacementEntry {
            relative_path: s("bin/app"),
            staged_path: staged_app,
            sha256: sha256_hex(b"v2"),
            executable: true,
        }],
        removed_files: Vec::new(),
    };
    let manifest_path = write_file(
        &staging_dir,
        "manifest.json",
        manifest.to_json_string().as_bytes(),
    );

    let runtime = FakeRuntime::new().with_pid_alive_polls(9999, u32::MAX);
    let args = vec![
        s("--wait-pid"),
        s("9999"),
        s("--wait-timeout-ms"),
        s("120"),
        s("--manifest"),
        p(&manifest_path),
        s("--target-dir"),
        p(&target_dir),
        s("--log-file"),
        p(&log_file),
    ];

    let err = run_with_runtime(&args, &ExternalUpdaterOptions::default(), &runtime)
        .expect_err("hung PID must time out cleanly");
    assert!(matches!(err, UpdateError::ExternalUpdater(_)));
    assert!(err.to_string().contains("timed out after 120ms"));
    assert_eq!(fs::read(&target_bin).unwrap(), b"v1-untouched");

    let log_text = fs::read_to_string(&log_file).expect("log written");
    assert!(log_text.contains("timed out after 120ms"));
}

#[test]
fn single_package_fallback_replaces_verifies_and_respects_no_relaunch() {
    let tmp = TempDir::new("single-pkg-ok");
    let target_dir = tmp.path().join("app");
    let staging_dir = tmp.path().join("staging");
    let log_file = tmp.path().join("updater.log");

    let target_bin = write_file(&target_dir, "my-app", b"old-binary");
    let new_bytes = b"new-single-package-binary-v2";
    let pkg_path = write_file(&staging_dir, "my-app.bin", new_bytes);

    let runtime = FakeRuntime::new();
    let args = vec![
        s("--package"),
        p(&pkg_path),
        s("--expected-sha256"),
        sha256_hex(new_bytes),
        s("--target-dir"),
        p(&target_dir),
        s("--relaunch"),
        p(&target_bin),
        s("--no-relaunch"),
        s("--log-file"),
        p(&log_file),
    ];

    let report = run_with_runtime(&args, &ExternalUpdaterOptions::default(), &runtime)
        .expect("single package update succeeds");
    assert_eq!(report.mode, ExternalUpdateMode::SinglePackage);
    assert_eq!(report.target_version, None);
    assert_eq!(report.replaced_paths, vec![target_bin.clone()]);
    assert!(!report.relaunched);
    assert_eq!(report.relaunch_pid, None);
    assert!(runtime.relaunches().is_empty());
    assert_eq!(fs::read(&target_bin).unwrap(), new_bytes);

    let leftover_baks: Vec<_> = fs::read_dir(&target_dir)
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().contains(".bak-"))
        .collect();
    assert!(leftover_baks.is_empty(), "backup file should be cleaned up");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&target_bin).unwrap().permissions().mode();
        assert_ne!(
            mode & 0o111,
            0,
            "single package target should be executable"
        );
    }

    let log_text = fs::read_to_string(&log_file).expect("log written");
    assert!(log_text.contains("skipped relaunch (--no-relaunch)"));
}

#[test]
fn single_package_fallback_rejects_checksum_mismatch_and_preserves_original() {
    let tmp = TempDir::new("single-pkg-bad-sha");
    let target_dir = tmp.path().join("app");
    let staging_dir = tmp.path().join("staging");

    let target_bin = write_file(&target_dir, "my-app", b"original-binary");
    let pkg_path = write_file(&staging_dir, "my-app.bin", b"tampered-binary");

    let args = vec![
        s("--package"),
        p(&pkg_path),
        s("--expected-sha256"),
        sha256_hex(b"expected-genuine-binary"),
        s("--target-dir"),
        p(&target_dir),
        s("--relaunch"),
        p(&target_bin),
    ];

    let err = run_with_runtime(
        &args,
        &ExternalUpdaterOptions::default(),
        &FakeRuntime::new(),
    )
    .expect_err("wrong package hash must fail");
    assert!(matches!(err, UpdateError::ChecksumMismatch { .. }));
    assert_eq!(fs::read(&target_bin).unwrap(), b"original-binary");
}

#[test]
fn cli_arg_validation_rejects_invalid_flag_combinations() {
    let opts = ExternalUpdaterOptions::default();
    let valid_sha = sha256_hex(b"ok");

    // 缺少 --target-dir
    assert!(parse_args(&[s("--manifest"), s("m.json")], &opts).is_err());

    // 同时传入 --manifest 与 --package
    assert!(
        parse_args(
            &[
                s("--manifest"),
                s("m.json"),
                s("--package"),
                s("p.bin"),
                s("--expected-sha256"),
                valid_sha.clone(),
                s("--target-dir"),
                s("/tmp/app"),
            ],
            &opts
        )
        .is_err()
    );

    // 既未传 --manifest 也未传 --package
    assert!(parse_args(&[s("--target-dir"), s("/tmp/app")], &opts).is_err());

    // --package 缺少 --expected-sha256
    assert!(
        parse_args(
            &[s("--package"), s("p.bin"), s("--target-dir"), s("/tmp/app")],
            &opts
        )
        .is_err()
    );

    // --expected-sha256 长度非法
    assert!(
        parse_args(
            &[
                s("--package"),
                s("p.bin"),
                s("--expected-sha256"),
                s("not-a-sha256"),
                s("--target-dir"),
                s("/tmp/app"),
            ],
            &opts
        )
        .is_err()
    );

    // --expected-sha256 不能与 --manifest 混用
    assert!(
        parse_args(
            &[
                s("--manifest"),
                s("m.json"),
                s("--expected-sha256"),
                valid_sha,
                s("--target-dir"),
                s("/tmp/app"),
            ],
            &opts
        )
        .is_err()
    );

    // 未知参数与非法数值
    assert!(
        parse_args(
            &[
                s("--manifest"),
                s("m.json"),
                s("--target-dir"),
                s("/tmp/app"),
                s("--bogus"),
            ],
            &opts
        )
        .is_err()
    );
    assert!(
        parse_args(
            &[
                s("--manifest"),
                s("m.json"),
                s("--target-dir"),
                s("/tmp/app"),
                s("--wait-pid"),
                s("abc"),
            ],
            &opts
        )
        .is_err()
    );
}

#[test]
fn staged_manifest_json_roundtrip_and_relative_staged_path_resolution() {
    let tmp = TempDir::new("rel-staged");
    let target_dir = tmp.path().join("app");
    let staging_dir = tmp.path().join("staging");

    write_file(&target_dir, "bin/app", b"v1");
    write_file(&staging_dir, "files/app.bin", b"v2-from-rel-staged");

    let manifest = StagedTransactionManifest {
        schema_version: STAGED_MANIFEST_SCHEMA_VERSION,
        target_version: s("2.1.0"),
        entries: vec![StagedReplacementEntry {
            relative_path: s("bin/app"),
            staged_path: PathBuf::from("files/app.bin"),
            sha256: sha256_hex(b"v2-from-rel-staged"),
            executable: true,
        }],
        removed_files: Vec::new(),
    };
    let json = manifest.to_json_string();
    let reparsed = parse_staged_manifest(&json).expect("roundtrip parse");
    assert_eq!(reparsed, manifest);

    let manifest_path = write_file(&staging_dir, "manifest.json", json.as_bytes());
    let args = vec![
        s("--manifest"),
        p(&manifest_path),
        s("--target-dir"),
        p(&target_dir),
    ];
    let report = run_with_runtime(
        &args,
        &ExternalUpdaterOptions::default(),
        &FakeRuntime::new(),
    )
    .expect("relative staged_path resolves against manifest dir");
    assert_eq!(report.target_version.as_deref(), Some("2.1.0"));
    assert_eq!(
        fs::read(target_dir.join("bin/app")).unwrap(),
        b"v2-from-rel-staged"
    );
}


#[test]
fn manifest_mode_syncs_unbound_installer_receipt_and_arp_version() {
    let tmp = TempDir::new("sync-receipt-manifest");
    let target_dir = tmp.path().join("install");
    let staging_dir = tmp.path().join("staging");

    let old_exe = write_file(&target_dir, "dunting.exe", b"old-0.1.26");
    let obsolete_dll = write_file(&target_dir, "old.dll", b"obsolete");
    let receipt_json = format!(
        r#"{{
  "schema_version": 2,
  "app_id": "com.duntingproject.dunting",
  "app_name": "Dunting",
  "version": "0.1.26",
  "scope": "per_user",
  "install_dir": "{}",
  "installed_components": ["core"],
  "installed_files": ["{}", "{}"],
  "arp_registered": true,
  "owns_install_dir": true
}}"#,
        target_dir.to_string_lossy().replace('\\', "\\\\"),
        old_exe.to_string_lossy().replace('\\', "\\\\"),
        obsolete_dll.to_string_lossy().replace('\\', "\\\\"),
    );
    let receipt_path = write_file(
        &target_dir,
        UNBOUND_INSTALLER_RECEIPT_FILENAME,
        receipt_json.as_bytes(),
    );

    let staged_exe = write_file(&staging_dir, "dunting.exe", b"new-0.1.30");
    let staged_extra = write_file(&staging_dir, "extra.dll", b"extra-0.1.30");
    let manifest = StagedTransactionManifest {
        schema_version: STAGED_MANIFEST_SCHEMA_VERSION,
        target_version: s("0.1.30"),
        entries: vec![
            StagedReplacementEntry {
                relative_path: s("dunting.exe"),
                staged_path: staged_exe,
                sha256: sha256_hex(b"new-0.1.30"),
                executable: true,
            },
            StagedReplacementEntry {
                relative_path: s("extra.dll"),
                staged_path: staged_extra,
                sha256: sha256_hex(b"extra-0.1.30"),
                executable: false,
            },
        ],
        removed_files: vec![s("old.dll")],
    };
    let manifest_path = write_file(
        &staging_dir,
        "manifest.json",
        manifest.to_json_string().as_bytes(),
    );

    let runtime = FakeRuntime::new();
    let args = vec![
        s("--manifest"),
        p(&manifest_path),
        s("--target-dir"),
        p(&target_dir),
        s("--no-relaunch"),
    ];
    let report = run_with_runtime(&args, &ExternalUpdaterOptions::default(), &runtime)
        .expect("manifest update should succeed");

    assert!(report.installer_receipt_synced);
    assert!(report.arp_version_synced);
    assert_eq!(
        runtime.arp_updates(),
        vec![(s("com.duntingproject.dunting"), false, s("0.1.30"))]
    );

    let updated_receipt = fs::read_to_string(&receipt_path).expect("read updated receipt");
    assert!(
        updated_receipt.contains("\"version\": \"0.1.30\""),
        "receipt version should be synced to 0.1.30, got:\n{updated_receipt}"
    );
    assert!(updated_receipt.contains("\"app_name\": \"Dunting\""));
    assert!(updated_receipt.contains("extra.dll"));
    assert!(!updated_receipt.contains("old.dll"));
}

#[test]
fn manifest_mode_syncs_per_machine_arp_and_ignores_arp_failure_gracefully() {
    let tmp = TempDir::new("sync-receipt-arp-err");
    let target_dir = tmp.path().join("install");
    let staging_dir = tmp.path().join("staging");
    let log_file = tmp.path().join("updater.log");

    write_file(&target_dir, "dunting.exe", b"old");
    let receipt_json = r#"{
  "schema_version": 2,
  "app_id": "com.duntingproject.dunting",
  "app_name": "Dunting",
  "version": "0.1.26",
  "scope": "per_machine",
  "install_dir": "C:\\Program Files\\Dunting",
  "arp_registered": true
}"#;
    let receipt_path = write_file(
        &target_dir,
        UNBOUND_INSTALLER_RECEIPT_FILENAME,
        receipt_json.as_bytes(),
    );

    let staged_exe = write_file(&staging_dir, "dunting.exe", b"new-0.1.30");
    let manifest = StagedTransactionManifest {
        schema_version: STAGED_MANIFEST_SCHEMA_VERSION,
        target_version: s("0.1.30"),
        entries: vec![StagedReplacementEntry {
            relative_path: s("dunting.exe"),
            staged_path: staged_exe,
            sha256: sha256_hex(b"new-0.1.30"),
            executable: true,
        }],
        removed_files: Vec::new(),
    };
    let manifest_path = write_file(
        &staging_dir,
        "manifest.json",
        manifest.to_json_string().as_bytes(),
    );

    let runtime = FakeRuntime::new().with_arp_error("access denied");
    let args = vec![
        s("--manifest"),
        p(&manifest_path),
        s("--target-dir"),
        p(&target_dir),
        s("--log-file"),
        p(&log_file),
        s("--no-relaunch"),
    ];
    let report = run_with_runtime(&args, &ExternalUpdaterOptions::default(), &runtime)
        .expect("ARP failure must not fail binary update");

    assert!(report.installer_receipt_synced);
    assert!(!report.arp_version_synced);
    let updated_receipt = fs::read_to_string(&receipt_path).unwrap();
    assert!(updated_receipt.contains("\"version\": \"0.1.30\""));
    let log = fs::read_to_string(&log_file).unwrap();
    assert!(log.contains("access denied"));
}

#[test]
fn single_package_mode_with_target_version_syncs_receipt_and_arp() {
    let tmp = TempDir::new("sync-receipt-single");
    let target_dir = tmp.path().join("install");
    let staging_dir = tmp.path().join("staging");

    let target_exe = write_file(&target_dir, "dunting.exe", b"old");
    let receipt_json = r#"{
  "schema_version": 2,
  "app_id": "com.duntingproject.dunting",
  "app_name": "Dunting",
  "version": "0.1.26",
  "scope": "per_machine",
  "install_dir": "C:\\Program Files\\Dunting",
  "arp_registered": true
}"#;
    let receipt_path = write_file(
        &target_dir,
        UNBOUND_INSTALLER_RECEIPT_FILENAME,
        receipt_json.as_bytes(),
    );

    let pkg = write_file(&staging_dir, "dunting.exe", b"new-single-0.1.30");
    let runtime = FakeRuntime::new();
    let args = vec![
        s("--package"),
        p(&pkg),
        s("--expected-sha256"),
        sha256_hex(b"new-single-0.1.30"),
        s("--target-dir"),
        p(&target_dir),
        s("--target-file"),
        p(&target_exe),
        s("--target-version"),
        s("0.1.30"),
        s("--no-relaunch"),
    ];
    let report = run_with_runtime(&args, &ExternalUpdaterOptions::default(), &runtime)
        .expect("single-package update should succeed");

    assert_eq!(report.target_version.as_deref(), Some("0.1.30"));
    assert!(report.installer_receipt_synced);
    assert!(report.arp_version_synced);
    assert_eq!(
        runtime.arp_updates(),
        vec![(s("com.duntingproject.dunting"), true, s("0.1.30"))]
    );
    let updated_receipt = fs::read_to_string(&receipt_path).unwrap();
    assert!(updated_receipt.contains("\"version\": \"0.1.30\""));
}

#[test]
fn portable_install_without_receipt_skips_installer_sync() {
    let tmp = TempDir::new("sync-receipt-portable");
    let target_dir = tmp.path().join("portable");
    let staging_dir = tmp.path().join("staging");

    write_file(&target_dir, "dunting.exe", b"old");
    let staged_exe = write_file(&staging_dir, "dunting.exe", b"new-0.1.30");
    let manifest = StagedTransactionManifest {
        schema_version: STAGED_MANIFEST_SCHEMA_VERSION,
        target_version: s("0.1.30"),
        entries: vec![StagedReplacementEntry {
            relative_path: s("dunting.exe"),
            staged_path: staged_exe,
            sha256: sha256_hex(b"new-0.1.30"),
            executable: true,
        }],
        removed_files: Vec::new(),
    };
    let manifest_path = write_file(
        &staging_dir,
        "manifest.json",
        manifest.to_json_string().as_bytes(),
    );

    let runtime = FakeRuntime::new();
    let args = vec![
        s("--manifest"),
        p(&manifest_path),
        s("--target-dir"),
        p(&target_dir),
        s("--no-relaunch"),
    ];
    let report = run_with_runtime(&args, &ExternalUpdaterOptions::default(), &runtime)
        .expect("portable update should succeed");

    assert!(!report.installer_receipt_synced);
    assert!(!report.arp_version_synced);
    assert!(runtime.arp_updates().is_empty());
}
