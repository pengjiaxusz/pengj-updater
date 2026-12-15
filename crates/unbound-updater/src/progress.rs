//! 真实字节进度快照与节流唤醒上报器。
//!
//! 将底层字节流进度以真实 `0.0..=1.0` 比例（严禁区间压缩映射）上报给宿主 UI / `TaskHud`，
//! 并按时间间隔（默认 `>= 16ms`）或进度变化幅度（默认 `>= 0.5%`）节流触发唤醒回调；
//! 阶段跃迁、暂停态与终态（`ReadyToRestart`、`UpToDate`、`Paused`、`Failed`、`Cancelled`）零节流立即透传。

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// 默认节流最小时间间隔（16ms，对应 60Hz 刷新上限）。
pub const DEFAULT_PROGRESS_THROTTLE_INTERVAL: Duration = Duration::from_millis(16);

/// 默认节流最小进度变化阈值（0.5%）。
pub const DEFAULT_PROGRESS_MIN_DELTA: f32 = 0.005;

/// 更新进度所处阶段。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateProgressPhase {
    /// 正在检查远端清单与版本。
    Checking,
    /// 正在下载增量补丁、单文件归档或兜底整包。
    Downloading,
    /// 已被用户主动暂停（保留 `.part` 与下载缓存以支持继续下载）。
    Paused,
    /// 正在校验 SHA-256 与可选 Ed25519 签名。
    Verifying,
    /// 正在还原差分并写入隔离暂存目录。
    Staging,
    /// 已落盘待应用事务，等待显式重启或退出钩子交接。
    ReadyToRestart,
    /// 当前已是最新版本。
    UpToDate,
    /// 发生错误并终止。
    Failed,
    /// 被用户主动取消。
    Cancelled,
}

impl UpdateProgressPhase {
    /// 是否属于终态或挂起态（终态与暂停态始终绕过节流立即推送）。
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::ReadyToRestart | Self::UpToDate | Self::Paused | Self::Failed | Self::Cancelled
        )
    }
}

/// 单次推送给 UI 的真实进度快照。
#[derive(Debug, Clone, PartialEq)]
pub struct UpdateProgressSnapshot {
    /// 关联的更新任务 ID。
    pub job_id: u64,
    /// 当前更新阶段。
    pub phase: UpdateProgressPhase,
    /// 已下载字节数。
    pub downloaded_bytes: u64,
    /// 总预期字节数（未知总长时为 `None`）。
    pub total_bytes: Option<u64>,
    /// 真实 `0.0..=1.0` 进度比例（未知总长时为 `None`）。
    pub progress: Option<f32>,
    /// 当前估算下载速率（字节/秒）。
    pub bytes_per_sec: u64,
    /// 当前阶段详情（英文基础描述，供 UI 展示或映射）。
    pub stage_detail: String,
    /// 当前命中的镜像规则名称（直连原站时为 `None`）。
    pub active_mirror_name: Option<String>,
}

impl UpdateProgressSnapshot {
    /// 根据已下载字节与总字节计算严格钳制在 `0.0..=1.0` 的真实进度。
    #[must_use]
    pub fn compute_ratio(downloaded_bytes: u64, total_bytes: Option<u64>) -> Option<f32> {
        let total = total_bytes?;
        if total == 0 {
            return Some(1.0);
        }
        let ratio = (downloaded_bytes as f64 / total as f64) as f32;
        Some(ratio.clamp(0.0, 1.0))
    }

    /// 构造指定阶段的进度快照。
    #[must_use]
    pub fn new(
        job_id: u64,
        phase: UpdateProgressPhase,
        downloaded_bytes: u64,
        total_bytes: Option<u64>,
        bytes_per_sec: u64,
        stage_detail: impl Into<String>,
        active_mirror_name: Option<String>,
    ) -> Self {
        Self {
            job_id,
            phase,
            downloaded_bytes,
            total_bytes,
            progress: Self::compute_ratio(downloaded_bytes, total_bytes),
            bytes_per_sec,
            stage_detail: stage_detail.into(),
            active_mirror_name,
        }
    }
}

/// 进度回调与主事件循环唤醒接收端。
pub type ProgressSink = Arc<dyn Fn(UpdateProgressSnapshot) + Send + Sync>;

#[derive(Debug)]
struct ThrottleState {
    last_emit_at: Option<Instant>,
    last_phase: Option<UpdateProgressPhase>,
    last_progress: Option<f32>,
}

/// 线程安全的节流进度上报器。
///
/// 满足以下契约：
/// 1. 仅当距上次触发 `>= min_interval`（默认 `16ms`）或进度变化 `>= min_delta`（默认 `0.5%`）
///    时触发回调，避免高频字节流导致主事件循环唤醒风暴；
/// 2. 阶段变化、暂停态或终态始终零节流立即触发。
#[derive(Clone)]
pub struct ThrottledProgressReporter {
    sink: ProgressSink,
    min_interval: Duration,
    min_delta: f32,
    state: Arc<Mutex<ThrottleState>>,
}

impl std::fmt::Debug for ThrottledProgressReporter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ThrottledProgressReporter")
            .field("min_interval", &self.min_interval)
            .field("min_delta", &self.min_delta)
            .finish_non_exhaustive()
    }
}

impl ThrottledProgressReporter {
    /// 使用默认节流阈值（`16ms` / `0.5%`）构造上报器。
    #[must_use]
    pub fn new(sink: ProgressSink) -> Self {
        Self::with_thresholds(
            sink,
            DEFAULT_PROGRESS_THROTTLE_INTERVAL,
            DEFAULT_PROGRESS_MIN_DELTA,
        )
    }

    /// 使用自定义节流阈值构造上报器。
    #[must_use]
    pub fn with_thresholds(sink: ProgressSink, min_interval: Duration, min_delta: f32) -> Self {
        Self {
            sink,
            min_interval,
            min_delta: min_delta.max(0.0),
            state: Arc::new(Mutex::new(ThrottleState {
                last_emit_at: None,
                last_phase: None,
                last_progress: None,
            })),
        }
    }

    /// 构造空操作上报器（丢弃所有快照）。
    #[must_use]
    pub fn noop() -> Self {
        Self::new(Arc::new(|_| {}))
    }

    /// 以当前单调时钟上报快照；返回是否实际触发了下游回调。
    pub fn report(&self, snapshot: UpdateProgressSnapshot) -> bool {
        self.report_at(snapshot, Instant::now())
    }

    /// 以显式时间戳上报快照（便于确定性单元测试）。
    pub fn report_at(&self, mut snapshot: UpdateProgressSnapshot, now: Instant) -> bool {
        if let Some(p) = snapshot.progress {
            snapshot.progress = Some(p.clamp(0.0, 1.0));
        }

        let should_emit = {
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);

            let phase_changed = guard.last_phase != Some(snapshot.phase);
            let is_terminal = snapshot.phase.is_terminal();
            let interval_elapsed = guard
                .last_emit_at
                .is_none_or(|prev| now.saturating_duration_since(prev) >= self.min_interval);
            let delta_exceeded = match (guard.last_progress, snapshot.progress) {
                (Some(prev), Some(curr)) => (curr - prev).abs() >= self.min_delta,
                (None, Some(_)) => true,
                _ => false,
            };

            let emit = is_terminal || phase_changed || interval_elapsed || delta_exceeded;
            if emit {
                guard.last_emit_at = Some(now);
                guard.last_phase = Some(snapshot.phase);
                guard.last_progress = snapshot.progress;
            }
            emit
        };

        if should_emit {
            (self.sink)(snapshot);
        }
        should_emit
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn throttle_respects_interval_delta_and_terminal_bypass() {
        let emitted = Arc::new(Mutex::new(Vec::<UpdateProgressSnapshot>::new()));
        let emitted_clone = Arc::clone(&emitted);
        let reporter = ThrottledProgressReporter::new(Arc::new(move |snap| {
            emitted_clone.lock().unwrap().push(snap);
        }));

        let t0 = Instant::now();
        // 首次上报应立即透传
        assert!(reporter.report_at(
            UpdateProgressSnapshot::new(
                1,
                UpdateProgressPhase::Downloading,
                100,
                Some(100_000),
                1024,
                "downloading",
                None,
            ),
            t0,
        ));
        // 5ms 后仅变化 0.1%（< 0.5%），应被节流抑制
        assert!(!reporter.report_at(
            UpdateProgressSnapshot::new(
                1,
                UpdateProgressPhase::Downloading,
                200,
                Some(100_000),
                1024,
                "downloading",
                None,
            ),
            t0 + Duration::from_millis(5),
        ));
        // 8ms 后变化 0.6%（>= 0.5%），应立即触发
        assert!(reporter.report_at(
            UpdateProgressSnapshot::new(
                1,
                UpdateProgressPhase::Downloading,
                800,
                Some(100_000),
                2048,
                "downloading",
                None,
            ),
            t0 + Duration::from_millis(8),
        ));
        // 16ms 后即使进度几乎未变也应触发
        assert!(reporter.report_at(
            UpdateProgressSnapshot::new(
                1,
                UpdateProgressPhase::Downloading,
                810,
                Some(100_000),
                2048,
                "downloading",
                None,
            ),
            t0 + Duration::from_millis(25),
        ));
        // 1ms 后终态 ReadyToRestart 必须零节流透传
        assert!(reporter.report_at(
            UpdateProgressSnapshot::new(
                1,
                UpdateProgressPhase::ReadyToRestart,
                100_000,
                Some(100_000),
                0,
                "ready to restart",
                None,
            ),
            t0 + Duration::from_millis(26),
        ));

        let items = emitted.lock().unwrap();
        assert_eq!(items.len(), 4);
        assert_eq!(items[0].progress, Some(0.001));
        assert_eq!(items[3].phase, UpdateProgressPhase::ReadyToRestart);
        assert_eq!(items[3].progress, Some(1.0));
    }

    #[test]
    fn compute_ratio_clamps_to_unit_interval() {
        assert_eq!(UpdateProgressSnapshot::compute_ratio(0, None), None);
        assert_eq!(
            UpdateProgressSnapshot::compute_ratio(50, Some(0)),
            Some(1.0)
        );
        assert_eq!(
            UpdateProgressSnapshot::compute_ratio(150, Some(100)),
            Some(1.0)
        );
        assert_eq!(
            UpdateProgressSnapshot::compute_ratio(25, Some(100)),
            Some(0.25)
        );
    }
}
