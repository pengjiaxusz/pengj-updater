//! 100% 离线确定性集成测试套件。
//!
//! 严格围绕公开 API 契约验证：版本比较与通道过滤、SHA-256 正确与篡改拒绝、
//! `SHA256SUMS.txt` 边界解析、路径穿越拦截、四种 `InstallLayout` 原子替换、
//! 替换中途失败自动回滚以及历史 `.old` 备份文件清理。

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use pengj_updater::{
    CHECKSUM_MANIFEST_NAME, ChecksumVerifier, ExternalUpdaterSpec, InstallLayout,
    MemoryArchiveExtractor, MemoryReleaseSource, PlatformTarget, ReleaseChannel, ReleaseMetadata,
    SemVer, UpdateConfig, UpdateError, UpdaterEngine, VersionPolicy, cleanup_old_backups,
    extract_tag_from_redirect_url, is_safe_relative_path, normalize_tag, parse_sha256sums,
    sha256_hex,
};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// 零第三方依赖的 RAII 临时测试目录。
struct TestTempDir {
    path: PathBuf,
}

impl TestTempDir {
    fn new(label: &str) -> Self {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "pengj-updater-test-{label}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("创建临时测试目录");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TestTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[test]
fn semver_parsing_ordering_and_channel_policy() {
    let v020_alpha = SemVer::parse("v0.2.0-alpha.2").expect("解析 alpha.2");
    let v020_alpha10 = SemVer::parse("0.2.0-alpha.10").expect("解析 alpha.10");
    let v020_rc1 = SemVer::parse("v0.2.0-rc.1+build.42").expect("解析带构建元数据版本");
    let v020 = SemVer::parse("0.2.0").expect("解析正式版");
    let v030 = SemVer::parse("v0.3.0").expect("解析下一小版本");

    // 预发布数字标识按数值比较：alpha.2 < alpha.10 < rc.1 < 正式版 < 下一版本
    assert!(v020_alpha < v020_alpha10);
    assert!(v020_alpha10 < v020_rc1);
    assert!(v020_rc1 < v020);
    assert!(v020 < v030);
    assert!(v020_rc1.is_prerelease());
    assert!(!v020.is_prerelease());
    assert_eq!(v020_rc1.to_tag(), "v0.2.0-rc.1");

    // 非法版本号必须报错
    assert!(matches!(
        SemVer::parse("not-a-version"),
        Err(UpdateError::InvalidVersion(_))
    ));
    assert!(matches!(
        SemVer::parse("1.2"),
        Err(UpdateError::InvalidVersion(_))
    ));
    assert!(matches!(
        SemVer::parse("1.2.3-"),
        Err(UpdateError::InvalidVersion(_))
    ));

    let (tag, parsed) = normalize_tag("0.4.5").expect("规范化标签");
    assert_eq!(tag, "v0.4.5");
    assert_eq!(parsed.to_version_string(), "0.4.5");

    assert_eq!(
        extract_tag_from_redirect_url(
            "https://github.com/pengjiaxusz/pengj-env/releases/tag/v0.5.0/"
        ),
        Some(String::from("v0.5.0"))
    );
    assert_eq!(
        extract_tag_from_redirect_url("https://github.com/pengjiaxusz/pengj-env/releases"),
        None
    );

    // 通道过滤测试：Stable 过滤预发布，Prerelease 允许选中更高预发布
    let releases = vec![
        ReleaseMetadata::github("pengjiaxusz/demo", "v0.2.0", false).expect("0.2.0"),
        ReleaseMetadata::github("pengjiaxusz/demo", "v0.3.0-rc.1", true).expect("0.3.0-rc.1"),
        ReleaseMetadata::github("pengjiaxusz/demo", "v0.1.9", false).expect("0.1.9"),
    ];

    let stable = VersionPolicy::stable();
    assert_eq!(stable.channel, ReleaseChannel::Stable);
    assert_eq!(
        stable.select_latest(&releases).map(|r| r.tag.as_str()),
        Some("v0.2.0")
    );
    assert!(!stable.should_update(&v020, &v020));
    assert!(!stable.should_update(&v030, &v020));
    assert!(
        stable
            .with_allow_reinstall(true)
            .should_update(&v020, &v020)
    );
    assert!(
        stable
            .with_allow_downgrade(true)
            .should_update(&v030, &v020)
    );

    let pre = VersionPolicy::prerelease();
    assert_eq!(
        pre.select_latest(&releases).map(|r| r.tag.as_str()),
        Some("v0.3.0-rc.1")
    );
}

#[test]
fn sha256_nist_vectors_and_manifest_parsing_edges() {
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );

    let abc_hash = ChecksumVerifier::compute_hex(b"abc");
    let manifest = format!(
        "\
# 发布校验清单注释
{upper}  app-linux-x86_64.tar.gz
{abc_hash} *app-windows-x86_64.zip
{abc_hash}  ./app-macos-arm64.tar.gz
short_hash  invalid.tar.gz
not_hex_0000000000000000000000000000000000000000000000000000000g  bad.tar.gz
",
        upper = abc_hash.to_ascii_uppercase()
    );

    let parsed = parse_sha256sums(&manifest);
    assert_eq!(parsed.len(), 3);
    assert_eq!(
        parsed.get("app-linux-x86_64.tar.gz").map(String::as_str),
        Some(abc_hash.as_str())
    );
    assert_eq!(
        parsed.get("app-windows-x86_64.zip").map(String::as_str),
        Some(abc_hash.as_str())
    );
    assert_eq!(
        parsed.get("app-macos-arm64.tar.gz").map(String::as_str),
        Some(abc_hash.as_str())
    );

    assert!(
        ChecksumVerifier::verify_against_manifest("app-linux-x86_64.tar.gz", b"abc", &manifest)
            .is_ok()
    );
    assert!(matches!(
        ChecksumVerifier::verify_against_manifest(
            "app-linux-x86_64.tar.gz",
            b"tampered",
            &manifest
        ),
        Err(UpdateError::ChecksumMismatch { .. })
    ));
    assert!(matches!(
        ChecksumVerifier::verify_against_manifest("missing.tar.gz", b"abc", &manifest),
        Err(UpdateError::MissingChecksum(_))
    ));
}

#[test]
fn rejects_unsafe_relative_paths_in_extractor() {
    assert!(is_safe_relative_path(
        "pengj-templates/templates/common/a.txt"
    ));
    assert!(is_safe_relative_path("./bin/tool"));
    assert!(!is_safe_relative_path("../escape.sh"));
    assert!(!is_safe_relative_path("sub/../../escape.sh"));
    assert!(!is_safe_relative_path("/etc/passwd"));
    assert!(!is_safe_relative_path("C:\\Windows\\system32\\cmd.exe"));
    assert!(!is_safe_relative_path(""));

    let tmp = TestTempDir::new("unsafe-path");
    let payload = b"evil-archive".to_vec();
    let hash = sha256_hex(&payload);
    let release = ReleaseMetadata::github("pengjiaxusz/demo", "v1.1.0", false).expect("release");
    let source = MemoryReleaseSource::new()
        .with_release(release.clone())
        .with_asset(
            release.asset_url(CHECKSUM_MANIFEST_NAME),
            format!("{hash}  demo.tar.gz\n").into_bytes(),
        )
        .with_asset(release.asset_url("demo.tar.gz"), payload);
    let extractor = MemoryArchiveExtractor::new().with_file("../outside", b"pwned".to_vec());

    let engine = UpdaterEngine::new(source, extractor);
    let config = UpdateConfig::new(
        "pengjiaxusz/demo",
        "1.0.0",
        "demo.tar.gz",
        InstallLayout::SingleBinary {
            install_dir: tmp.path().to_path_buf(),
            binary_name: String::from("demo"),
            bundle_subdir: None,
            raw_binary_asset: false,
        },
    );
    let err = engine.update(&config).expect_err("应拦截路径穿越");
    assert!(matches!(err, UpdateError::UnsafePath(_)));
}

#[test]
fn single_binary_raw_and_archived_layouts_and_old_backup_cleanup() {
    let tmp = TestTempDir::new("single-bin");
    let install_dir = tmp.path();
    fs::write(install_dir.join("bque"), b"old-bque-v0.1.0").expect("写入旧二进制");
    // 预埋两类历史残留备份与一个无关文件，验证清理边界
    fs::write(install_dir.join("bque.old"), b"stale-1").expect("写入 .old");
    fs::write(install_dir.join("bque.old-99999-0"), b"stale-2").expect("写入 .old-pid");
    fs::write(install_dir.join("keep-me.txt"), b"keep").expect("写入保留文件");

    let raw_payload = b"new-bque-v0.2.0".to_vec();
    let raw_hash = sha256_hex(&raw_payload);
    let release = ReleaseMetadata::github("pengjiaxusz/bque", "v0.2.0", false).expect("release");
    let source = MemoryReleaseSource::new()
        .with_release(release.clone())
        .with_asset(
            release.asset_url(CHECKSUM_MANIFEST_NAME),
            format!("{raw_hash}  bque-linux-x86_64\n").into_bytes(),
        )
        .with_asset(release.asset_url("bque-linux-x86_64"), raw_payload);

    let engine = UpdaterEngine::new(source, MemoryArchiveExtractor::new());
    let config = UpdateConfig::new(
        "pengjiaxusz/bque",
        "0.1.0",
        "bque-linux-x86_64",
        InstallLayout::SingleBinary {
            install_dir: install_dir.to_path_buf(),
            binary_name: String::from("bque"),
            bundle_subdir: None,
            raw_binary_asset: true,
        },
    );

    let report = engine.update(&config).expect("裸单二进制更新成功");
    assert!(!report.skipped_up_to_date);
    assert_eq!(report.cleaned_backups, 2);
    assert_eq!(report.sha256.as_deref(), Some(raw_hash.as_str()));
    assert_eq!(
        fs::read(install_dir.join("bque")).expect("读取新二进制"),
        b"new-bque-v0.2.0"
    );
    assert!(!install_dir.join("bque.old").exists());
    assert!(!install_dir.join("bque.old-99999-0").exists());
    assert!(install_dir.join("keep-me.txt").exists());
    assert_eq!(cleanup_old_backups(install_dir, "bque"), 0);
}

#[test]
fn dual_binary_atomic_swap_and_tampered_checksum_rejection() {
    let tmp = TestTempDir::new("dual-bin");
    let install_dir = tmp.path();
    fs::write(install_dir.join("pengj-env"), b"old-cli").expect("写入旧 cli");
    fs::write(install_dir.join("pengj-env-gui"), b"old-gui").expect("写入旧 gui");

    let archive_bytes = b"dual-binary-archive-v0.3.0".to_vec();
    let archive_hash = sha256_hex(&archive_bytes);
    let release =
        ReleaseMetadata::github("pengjiaxusz/pengj-env", "v0.3.0", false).expect("release");

    // 1. 先验证被篡改的归档被拒绝且旧双二进制毫发无损
    let tampered_source = MemoryReleaseSource::new()
        .with_release(release.clone())
        .with_asset(
            release.asset_url(CHECKSUM_MANIFEST_NAME),
            format!("{}  pengj-env-linux-x86_64.tar.gz\n", "0".repeat(64)).into_bytes(),
        )
        .with_asset(
            release.asset_url("pengj-env-linux-x86_64.tar.gz"),
            b"corrupted-bytes".to_vec(),
        );
    let extractor = MemoryArchiveExtractor::new()
        .with_file("pengj-env/pengj-env", b"new-cli-v0.3.0".to_vec())
        .with_file("pengj-env/pengj-env-gui", b"new-gui-v0.3.0".to_vec());

    let layout = InstallLayout::DualBinary {
        install_dir: install_dir.to_path_buf(),
        primary_binary: String::from("pengj-env"),
        secondary_binary: String::from("pengj-env-gui"),
        bundle_subdir: Some(String::from("pengj-env")),
    };
    let config = UpdateConfig::new(
        "pengjiaxusz/pengj-env",
        "0.2.0",
        "pengj-env-linux-x86_64.tar.gz",
        layout.clone(),
    );

    let err = UpdaterEngine::new(tampered_source, extractor.clone())
        .update(&config)
        .expect_err("篡改包必须报错");
    assert!(matches!(err, UpdateError::ChecksumMismatch { .. }));
    assert_eq!(fs::read(install_dir.join("pengj-env")).unwrap(), b"old-cli");
    assert_eq!(
        fs::read(install_dir.join("pengj-env-gui")).unwrap(),
        b"old-gui"
    );

    // 2. 验证校验通过后双二进制同步原子替换成功
    let good_source = MemoryReleaseSource::new()
        .with_release(release.clone())
        .with_asset(
            release.asset_url(CHECKSUM_MANIFEST_NAME),
            format!("{archive_hash}  pengj-env-linux-x86_64.tar.gz\n").into_bytes(),
        )
        .with_asset(
            release.asset_url("pengj-env-linux-x86_64.tar.gz"),
            archive_bytes,
        );
    let report = UpdaterEngine::new(good_source, extractor)
        .update(&config)
        .expect("双二进制更新成功");
    assert_eq!(report.replaced_paths.len(), 2);
    assert_eq!(
        fs::read(install_dir.join("pengj-env")).unwrap(),
        b"new-cli-v0.3.0"
    );
    assert_eq!(
        fs::read(install_dir.join("pengj-env-gui")).unwrap(),
        b"new-gui-v0.3.0"
    );
}

#[test]
fn binary_with_assets_atomic_switch_and_missing_assets_abort() {
    let tmp = TestTempDir::new("bin-with-assets");
    let root = tmp.path();
    fs::create_dir_all(root.join("bin")).expect("创建 bin");
    fs::create_dir_all(root.join("templates/common")).expect("创建旧 templates");
    fs::write(root.join("bin/pengj-templates-cli"), b"old-cli-v0.96").expect("写入旧 cli");
    fs::write(root.join("templates/common/version.txt"), b"v0.96").expect("写入旧模板");
    fs::write(root.join("templates/common/obsolete.txt"), b"remove-me").expect("写入过时模板");

    let archive = b"templates-bundle-v0.97".to_vec();
    let hash = sha256_hex(&archive);
    let release =
        ReleaseMetadata::github("pengjiaxusz/pengj-templates", "v0.97.0", false).expect("release");
    let source = MemoryReleaseSource::new()
        .with_release(release.clone())
        .with_asset(
            release.asset_url(CHECKSUM_MANIFEST_NAME),
            format!("{hash}  pengj-templates-cli-linux-x86_64.tar.gz\n").into_bytes(),
        )
        .with_asset(
            release.asset_url("pengj-templates-cli-linux-x86_64.tar.gz"),
            archive,
        );

    let layout = InstallLayout::BinaryWithAssets {
        install_root: root.to_path_buf(),
        binary_rel_path: PathBuf::from("bin/pengj-templates-cli"),
        binary_name: String::from("pengj-templates-cli"),
        assets_dir_name: String::from("templates"),
        bundle_subdir: Some(String::from("pengj-templates")),
    };
    let config = UpdateConfig::new(
        "pengjiaxusz/pengj-templates",
        "0.96.0",
        "pengj-templates-cli-linux-x86_64.tar.gz",
        layout,
    );

    // 缺失 templates 目录时必须拒绝半升级
    let incomplete_extractor = MemoryArchiveExtractor::new()
        .with_file("pengj-templates/pengj-templates-cli", b"new-cli".to_vec());
    let err = UpdaterEngine::new(source.clone(), incomplete_extractor)
        .update(&config)
        .expect_err("缺失资源目录必须拒绝");
    assert!(matches!(err, UpdateError::MissingArtifact(_)));
    assert_eq!(
        fs::read(root.join("bin/pengj-templates-cli")).unwrap(),
        b"old-cli-v0.96"
    );

    // 完整包应原子切换可执行文件与 templates/ 目录（且移除过时模板文件）
    let full_extractor = MemoryArchiveExtractor::new()
        .with_file(
            "pengj-templates/pengj-templates-cli",
            b"new-cli-v0.97".to_vec(),
        )
        .with_file(
            "pengj-templates/templates/common/version.txt",
            b"v0.97".to_vec(),
        );
    let report = UpdaterEngine::new(source, full_extractor)
        .update(&config)
        .expect("二进制+资源目录原子切换成功");
    assert_eq!(report.replaced_paths.len(), 2);
    assert_eq!(
        fs::read(root.join("bin/pengj-templates-cli")).unwrap(),
        b"new-cli-v0.97"
    );
    assert_eq!(
        fs::read(root.join("templates/common/version.txt")).unwrap(),
        b"v0.97"
    );
    assert!(!root.join("templates/common/obsolete.txt").exists());
}

#[test]
fn external_updater_layout_stages_verified_package_and_builds_handoff_args() {
    let tmp = TestTempDir::new("external-updater");
    let target_dir = tmp.path().join("app");
    let staging_dir = tmp.path().join("staging");
    fs::create_dir_all(&target_dir).expect("创建目标目录");

    let payload = b"dunting-desktop-package-v1.2.0".to_vec();
    let hash = sha256_hex(&payload);
    let release =
        ReleaseMetadata::github("DuntingProject/dunting", "v1.2.0", false).expect("release");
    let source = MemoryReleaseSource::new()
        .with_release(release.clone())
        .with_asset(
            release.asset_url(CHECKSUM_MANIFEST_NAME),
            format!("{hash}  dunting-windows-x86_64.zip\n").into_bytes(),
        )
        .with_asset(
            release.asset_url("dunting-windows-x86_64.zip"),
            payload.clone(),
        );

    let updater_bin = target_dir.join("dunting-updater.exe");
    let relaunch_exe = target_dir.join("dunting.exe");
    let config = UpdateConfig::new(
        "DuntingProject/dunting",
        "1.1.0",
        "dunting-windows-x86_64.zip",
        InstallLayout::ExternalUpdater(ExternalUpdaterSpec {
            updater_binary: updater_bin.clone(),
            target_dir: target_dir.clone(),
            relaunch_exe: relaunch_exe.clone(),
            wait_pid: 4242,
            staging_dir: Some(staging_dir.clone()),
            extra_args: vec![String::from("--silent")],
        }),
    );

    let report = UpdaterEngine::new(source, MemoryArchiveExtractor::new())
        .update(&config)
        .expect("外部更新器移交准备成功");
    let handoff = report.external_handoff.expect("应返回移交契约");
    assert_eq!(handoff.updater_binary, updater_bin);
    assert_eq!(handoff.expected_sha256, hash);
    assert_eq!(
        fs::read(&handoff.package_path).expect("读取暂存包"),
        payload
    );
    assert_eq!(handoff.args[0], "--wait-pid");
    assert_eq!(handoff.args[1], "4242");
    assert_eq!(handoff.args[2], "--package");
    assert_eq!(handoff.args[4], "--target-dir");
    assert_eq!(handoff.args[6], "--relaunch");
    assert_eq!(handoff.args[8], "--expected-sha256");
    assert_eq!(handoff.args[9], hash);
    assert_eq!(handoff.args[10], "--silent");
}

#[cfg(unix)]
#[test]
fn mid_flight_swap_failure_automatically_rolls_back_previous_entries() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = TestTempDir::new("rollback");
    let root = tmp.path();
    let bin_dir = root.join("bin");
    let locked_parent = root.join("locked");
    fs::create_dir_all(&bin_dir).expect("创建 bin");
    fs::create_dir_all(locked_parent.join("templates")).expect("创建受保护模板目录");
    fs::write(bin_dir.join("tool"), b"original-v1-binary").expect("写入旧二进制");
    fs::write(
        locked_parent.join("templates/data.txt"),
        b"original-v1-assets",
    )
    .expect("写入旧模板");

    // 锁定父目录为只读，使第二步替换资源目录时必定失败，从而验证第一步已替换的二进制自动回滚
    fs::set_permissions(&locked_parent, fs::Permissions::from_mode(0o555)).expect("锁定目录");

    let archive = b"bundle-v2".to_vec();
    let hash = sha256_hex(&archive);
    let release = ReleaseMetadata::github("pengjiaxusz/demo", "v2.0.0", false).expect("release");
    let source = MemoryReleaseSource::new()
        .with_release(release.clone())
        .with_asset(
            release.asset_url(CHECKSUM_MANIFEST_NAME),
            format!("{hash}  demo.tar.gz\n").into_bytes(),
        )
        .with_asset(release.asset_url("demo.tar.gz"), archive);
    let extractor = MemoryArchiveExtractor::new()
        .with_file("tool", b"new-v2-binary".to_vec())
        .with_file("locked/templates/data.txt", b"new-v2-assets".to_vec());

    let config = UpdateConfig::new(
        "pengjiaxusz/demo",
        "1.0.0",
        "demo.tar.gz",
        InstallLayout::BinaryWithAssets {
            install_root: root.to_path_buf(),
            binary_rel_path: PathBuf::from("bin/tool"),
            binary_name: String::from("tool"),
            assets_dir_name: String::from("locked/templates"),
            bundle_subdir: None,
        },
    );

    let err = UpdaterEngine::new(source, extractor)
        .update(&config)
        .expect_err("第二步失败应返回 InstallFailed");

    // 恢复权限以便断言读取与析构清理
    let _ = fs::set_permissions(&locked_parent, fs::Permissions::from_mode(0o755));

    match err {
        UpdateError::InstallFailed { rolled_back, .. } => {
            assert!(rolled_back, "中途失败后必须成功回滚此前已替换文件");
        }
        other => panic!("预期 InstallFailed，实际得到: {other:?}"),
    }

    // 核心断言：第一步被替换过的二进制已自动恢复为旧版本内容
    assert_eq!(
        fs::read(bin_dir.join("tool")).expect("读取回滚后的二进制"),
        b"original-v1-binary"
    );
    assert_eq!(
        fs::read(locked_parent.join("templates/data.txt")).expect("读取旧模板"),
        b"original-v1-assets"
    );
}

#[test]
fn check_dry_run_and_up_to_date_short_circuit() {
    let tmp = TestTempDir::new("check-dry-run");
    let release = ReleaseMetadata::github("pengjiaxusz/demo", "v1.5.0", false).expect("release");
    let source = MemoryReleaseSource::new().with_release(release);
    let engine = UpdaterEngine::new(source, MemoryArchiveExtractor::new());

    let check = engine
        .check("pengjiaxusz/demo", "1.4.0", &VersionPolicy::stable())
        .expect("检查更新");
    assert!(check.update_available);
    assert_eq!(check.latest, "1.5.0");
    assert_eq!(check.latest_tag, "v1.5.0");

    // 已是最新时直接跳过，不触发任何下载
    let up_to_date_cfg = UpdateConfig::new(
        "pengjiaxusz/demo",
        "1.5.0",
        "demo.tar.gz",
        InstallLayout::SingleBinary {
            install_dir: tmp.path().to_path_buf(),
            binary_name: String::from("demo"),
            bundle_subdir: None,
            raw_binary_asset: false,
        },
    );
    let skipped = engine.update(&up_to_date_cfg).expect("已是最新应跳过");
    assert!(skipped.skipped_up_to_date);
    assert!(skipped.replaced_paths.is_empty());

    // 演习模式返回计划路径且不触发下载
    let mut dry_cfg = up_to_date_cfg;
    dry_cfg.current_version = String::from("1.0.0");
    dry_cfg.dry_run = true;
    let dry = engine.update(&dry_cfg).expect("演习模式成功");
    assert!(dry.dry_run);
    assert!(!dry.skipped_up_to_date);
    assert_eq!(dry.replaced_paths, vec![tmp.path().join("demo")]);

    // 平台坐标工具基本验证
    let target = PlatformTarget::current().expect("探测当前平台");
    assert!(
        target
            .asset_name("pengj-updater")
            .starts_with("pengj-updater-")
    );
}
