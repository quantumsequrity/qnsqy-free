//! Progress tracking for GUI operations
//!
//! Provides thread-safe progress tracking that can be updated from
//! background encryption/decryption operations and displayed in the UI.
//!
//! # Thread Safety
//!
//! Progress state (bytes_done, bytes_total) is protected by a Mutex to
//! ensure atomic reads of both values together. This prevents race conditions
//! where a reader could see inconsistent values (e.g., new bytes_done with
//! old bytes_total).

#![allow(dead_code)]

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Progress state that must be read atomically
#[derive(Clone, Copy, Default)]
struct ProgressState {
    bytes_done: u64,
    bytes_total: u64,
}

/// Thread-safe progress tracker
#[derive(Clone)]
pub struct ProgressTracker {
    inner: Arc<ProgressInner>,
}

struct ProgressInner {
    /// Progress state (protected by mutex for atomic reads/writes)
    state: Mutex<ProgressState>,
    /// Operation cancelled
    cancelled: AtomicBool,
    /// Start time
    start_time: Instant,
}

impl ProgressTracker {
    /// Create a new progress tracker
    #[must_use]
    pub fn new(total_bytes: u64) -> Self {
        Self {
            inner: Arc::new(ProgressInner {
                state: Mutex::new(ProgressState {
                    bytes_done: 0,
                    bytes_total: total_bytes,
                }),
                cancelled: AtomicBool::new(false),
                start_time: Instant::now(),
            }),
        }
    }

    /// Get a consistent snapshot of progress state
    fn get_state(&self) -> ProgressState {
        // Lock ensures we read both values atomically together
        self.inner
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Update progress atomically
    pub fn update(&self, bytes_done: u64, bytes_total: u64) {
        // Lock ensures both values are updated together
        let mut state = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
        state.bytes_done = bytes_done;
        state.bytes_total = bytes_total;
    }

    /// Get current progress as percentage (0-100)
    #[must_use]
    pub fn percentage(&self) -> u32 {
        let state = self.get_state();

        if state.bytes_total == 0 {
            return 0;
        }

        ((state.bytes_done as f64 / state.bytes_total as f64) * 100.0) as u32
    }

    /// Get bytes done
    #[must_use]
    pub fn bytes_done(&self) -> u64 {
        self.get_state().bytes_done
    }

    /// Get total bytes
    #[must_use]
    pub fn bytes_total(&self) -> u64 {
        self.get_state().bytes_total
    }

    /// Get elapsed time
    #[must_use]
    pub fn elapsed(&self) -> Duration {
        self.inner.start_time.elapsed()
    }

    /// Get estimated time remaining
    #[must_use]
    pub fn eta(&self) -> Option<Duration> {
        let state = self.get_state();
        let elapsed = self.inner.start_time.elapsed();

        if state.bytes_done == 0 || state.bytes_done >= state.bytes_total {
            return None;
        }

        let bytes_per_sec = state.bytes_done as f64 / elapsed.as_secs_f64();
        let remaining_bytes = state.bytes_total.saturating_sub(state.bytes_done);
        let remaining_secs = remaining_bytes as f64 / bytes_per_sec;

        Some(Duration::from_secs_f64(remaining_secs))
    }

    /// Get throughput in bytes per second
    #[must_use]
    pub fn throughput(&self) -> f64 {
        let state = self.get_state();
        let elapsed = self.inner.start_time.elapsed();

        if elapsed.as_secs_f64() == 0.0 {
            return 0.0;
        }

        state.bytes_done as f64 / elapsed.as_secs_f64()
    }

    /// Cancel the operation
    pub fn cancel(&self) {
        self.inner.cancelled.store(true, Ordering::Release);
    }

    /// Check if cancelled
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.inner.cancelled.load(Ordering::Acquire)
    }

    /// Check if complete
    #[must_use]
    pub fn is_complete(&self) -> bool {
        let state = self.get_state();
        state.bytes_done >= state.bytes_total && state.bytes_total > 0
    }

    /// Create a progress callback for encrypt/decrypt operations
    pub fn callback(&self) -> Box<dyn Fn(u64, u64) + Send> {
        let tracker = self.clone();
        Box::new(move |done, total| {
            tracker.update(done, total);
        })
    }
}

/// Format bytes for human-readable display
#[must_use]
pub fn format_bytes(bytes: u64) -> String {
    const KB: u64 = 1024;
    const MB: u64 = KB * 1024;
    const GB: u64 = MB * 1024;

    if bytes >= GB {
        format!("{:.1} GB", bytes as f64 / GB as f64)
    } else if bytes >= MB {
        format!("{:.1} MB", bytes as f64 / MB as f64)
    } else if bytes >= KB {
        format!("{:.1} KB", bytes as f64 / KB as f64)
    } else {
        format!("{} B", bytes)
    }
}

/// Format duration for human-readable display
#[must_use]
pub fn format_duration(duration: Duration) -> String {
    let secs = duration.as_secs();

    if secs >= 3600 {
        let hours = secs / 3600;
        let mins = (secs % 3600) / 60;
        format!("{}h {}m", hours, mins)
    } else if secs >= 60 {
        let mins = secs / 60;
        let secs = secs % 60;
        format!("{}m {}s", mins, secs)
    } else {
        format!("{}s", secs)
    }
}

/// Format throughput for human-readable display
#[must_use]
pub fn format_throughput(bytes_per_sec: f64) -> String {
    if bytes_per_sec >= 1_000_000_000.0 {
        format!("{:.1} GB/s", bytes_per_sec / 1_000_000_000.0)
    } else if bytes_per_sec >= 1_000_000.0 {
        format!("{:.1} MB/s", bytes_per_sec / 1_000_000.0)
    } else if bytes_per_sec >= 1_000.0 {
        format!("{:.1} KB/s", bytes_per_sec / 1_000.0)
    } else {
        format!("{:.0} B/s", bytes_per_sec)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn test_progress_tracker() {
        let tracker = ProgressTracker::new(1000);

        assert_eq!(tracker.percentage(), 0);
        assert!(!tracker.is_complete());

        tracker.update(500, 1000);
        assert_eq!(tracker.percentage(), 50);

        tracker.update(1000, 1000);
        assert_eq!(tracker.percentage(), 100);
        assert!(tracker.is_complete());
    }

    #[test]
    fn test_cancellation() {
        let tracker = ProgressTracker::new(1000);

        assert!(!tracker.is_cancelled());

        tracker.cancel();
        assert!(tracker.is_cancelled());
    }

    #[test]
    fn test_format_bytes() {
        assert_eq!(format_bytes(500), "500 B");
        assert_eq!(format_bytes(1024), "1.0 KB");
        assert_eq!(format_bytes(1024 * 1024), "1.0 MB");
        assert_eq!(format_bytes(1024 * 1024 * 1024), "1.0 GB");
    }

    #[test]
    fn test_format_duration() {
        assert_eq!(format_duration(Duration::from_secs(30)), "30s");
        assert_eq!(format_duration(Duration::from_secs(90)), "1m 30s");
        assert_eq!(format_duration(Duration::from_secs(3661)), "1h 1m");
    }

    #[test]
    fn test_format_throughput() {
        assert_eq!(format_throughput(500.0), "500 B/s");
        assert_eq!(format_throughput(1500.0), "1.5 KB/s");
        assert_eq!(format_throughput(1_500_000.0), "1.5 MB/s");
    }
}
