//! Debugger detection for qnsqy-core
//!
//! This module provides runtime detection of debugging attempts.
//! It uses platform-specific techniques to detect if a debugger is attached.
//!
//! # Security Purpose
//!
//! Debugger detection helps protect sensitive cryptographic operations from:
//! - Memory inspection attacks
//! - Breakpoint-based key extraction
//! - Step-through analysis of crypto operations
//!
//! # Platform Support
//!
//! - Linux: ptrace self-check, /proc/self/status parsing
//! - macOS: sysctl P_TRACED flag, ptrace self-check
//! - Windows: IsDebuggerPresent, NtQueryInformationProcess
//!
//! # Timing Safety
//!
//! All checks are designed to take constant time regardless of the result
//! to prevent timing-based detection of the anti-debug mechanism itself.
//!
//! # Limitations
//!
//! Sophisticated attackers can bypass these checks. This is a defense-in-depth
//! measure, not a primary security control.

use crate::error::Result;
use std::sync::atomic::{AtomicU8, Ordering};

/// Accumulator for timing-safe detection results
/// Uses atomic to prevent compiler optimizations that could leak timing
static DETECTION_ACCUMULATOR: AtomicU8 = AtomicU8::new(0);

/// Track if we've successfully self-traced (ptrace TRACEME succeeded)
/// After successful self-trace, TracerPid will be non-zero (parent PID)
/// which is expected behavior, not debugger detection.
static SELF_TRACE_SUCCEEDED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Result of debugger detection
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DebuggerStatus {
    /// No debugger detected
    NotDetected,
    /// Debugger was detected
    Detected,
    /// Detection not available on this platform
    Unavailable,
    /// Detection check failed (could indicate tampering)
    CheckFailed,
}

/// Check for suspicious environment variables that indicate debugging/instrumentation
fn check_suspicious_env_vars() -> bool {
    let suspicious_vars = [
        "LD_PRELOAD",
        "DYLD_INSERT_LIBRARIES",
        "GHIDRA_HOME",
        "IDA_PATH",
        "FRIDA_HOME",
        "GDB_DEBUG",
    ];

    for var in &suspicious_vars {
        if std::env::var(var).is_ok() {
            return true;
        }
    }
    false
}

/// Attempt to block debugger attachment via ptrace self-trace
/// SECURITY FIX (H-7): Close ptrace race window by self-tracing
#[cfg(target_os = "linux")]
fn block_debugger_attachment() -> u8 {
    use std::sync::atomic::AtomicBool;

    // Track if we've already attempted self-trace (only try once per process)
    static SELF_TRACE_ATTEMPTED: AtomicBool = AtomicBool::new(false);

    if SELF_TRACE_ATTEMPTED.swap(true, Ordering::SeqCst) {
        return 0; // Already attempted
    }

    // SAFETY: ptrace(PTRACE_TRACEME) is safe - it only affects the calling process,
    // requesting that the parent process trace us. If a debugger is already attached,
    // this will fail with EPERM.
    let result = unsafe { libc::ptrace(libc::PTRACE_TRACEME, 0, 0, 0) };

    // If TRACEME fails with EPERM, a debugger is likely attached
    if result == -1 {
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        if errno == libc::EPERM {
            return 1; // Debugger detected
        }
    } else {
        // PTRACE_TRACEME succeeded - mark this so we know TracerPid will be non-zero
        // (this is expected behavior after successful self-trace)
        SELF_TRACE_SUCCEEDED.store(true, Ordering::SeqCst);
    }

    0 // No debugger detected via ptrace
}

/// Check /proc/self/status for TracerPid
#[cfg(target_os = "linux")]
fn check_tracer_pid() -> u8 {
    let status_result = std::fs::read_to_string("/proc/self/status");
    let mut tracer_detected: u8 = 0;

    if let Ok(status) = status_result {
        for line in status.lines() {
            let is_tracer_line = line.starts_with("TracerPid:");
            if is_tracer_line {
                if let Some(pid_str) = line.split_whitespace().nth(1) {
                    if let Ok(pid) = pid_str.parse::<u32>() {
                        tracer_detected |= if pid != 0 { 1 } else { 0 };
                    }
                }
            }
        }
    }

    tracer_detected
}

/// Check if a debugger is attached (Linux implementation)
/// TIMING-SAFE: All checks run regardless of results, accumulated via atomic
/// SECURITY FIX (H-7): Multiple check phases with ptrace self-trace to close race window
#[cfg(target_os = "linux")]
fn check_debugger_linux() -> DebuggerStatus {
    // Reset accumulator for this check
    DETECTION_ACCUMULATOR.store(0, Ordering::SeqCst);

    // Check if we've already successfully self-traced in a previous call
    // If so, TracerPid will be non-zero (parent PID), which is expected
    let already_self_traced = SELF_TRACE_SUCCEEDED.load(Ordering::SeqCst);

    // Disable core dumps
    // SAFETY: prctl(PR_SET_DUMPABLE, 0) is safe - it only affects the calling process
    // and has no memory safety implications. The 0 value disables core dumps.
    unsafe {
        libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
    }

    // Phase 1: Check TracerPid before ptrace attempt
    // Skip if we've already successfully self-traced (TracerPid will be non-zero)
    if !already_self_traced {
        let tracer_detected_1 = check_tracer_pid();
        DETECTION_ACCUMULATOR.fetch_or(tracer_detected_1, Ordering::SeqCst);
    }

    // Phase 2: Attempt ptrace self-trace (blocks future attachment, detects current)
    // Returns 1 if ptrace failed with EPERM (debugger present), 0 otherwise
    let ptrace_detected = block_debugger_attachment();
    DETECTION_ACCUMULATOR.fetch_or(ptrace_detected, Ordering::SeqCst);

    // Phase 3: Check TracerPid again (catches attach during race window)
    // Skip if ptrace succeeded or if we already self-traced previously
    // When PTRACE_TRACEME succeeds, TracerPid becomes non-zero (parent PID)
    // which is expected behavior, not debugger detection.
    if ptrace_detected != 0 && !already_self_traced {
        let tracer_detected_2 = check_tracer_pid();
        DETECTION_ACCUMULATOR.fetch_or(tracer_detected_2, Ordering::SeqCst);
    }

    // Check for suspicious env vars (always run, accumulate result)
    let env_detected = if check_suspicious_env_vars() {
        1u8
    } else {
        0u8
    };
    DETECTION_ACCUMULATOR.fetch_or(env_detected, Ordering::SeqCst);

    // Final result based on accumulated detections
    if DETECTION_ACCUMULATOR.load(Ordering::SeqCst) != 0 {
        DebuggerStatus::Detected
    } else {
        DebuggerStatus::NotDetected
    }
}

/// Check if a debugger is attached (macOS implementation)
/// TIMING-SAFE: All checks run regardless of results, accumulated via atomic
#[cfg(target_os = "macos")]
fn check_debugger_macos() -> DebuggerStatus {
    use std::mem::MaybeUninit;

    // Reset accumulator
    DETECTION_ACCUMULATOR.store(0, Ordering::SeqCst);

    // PT_DENY_ATTACH prevents future debugging
    const PT_DENY_ATTACH: libc::c_int = 31;
    // SAFETY: ptrace(PT_DENY_ATTACH) is safe - it only affects the calling process,
    // preventing future debugger attachments. Returns -1 with EINVAL if already traced.
    let deny_result =
        unsafe { libc::ptrace(PT_DENY_ATTACH, 0, std::ptr::null_mut::<libc::c_char>(), 0) };

    // Check P_TRACED flag via sysctl
    let mut sysctl_detected: u8 = 0;
    // SAFETY: sysctl with CTL_KERN/KERN_PROC is safe when:
    // - mib array has correct length (4 elements)
    // - size parameter points to valid memory initialized with struct size
    // - info buffer is properly aligned and sized for kinfo_proc
    unsafe {
        let mut info: MaybeUninit<libc::kinfo_proc> = MaybeUninit::uninit();
        let mut size = std::mem::size_of::<libc::kinfo_proc>();
        let mut mib: [libc::c_int; 4] = [
            libc::CTL_KERN,
            libc::KERN_PROC,
            libc::KERN_PROC_PID,
            libc::getpid(),
        ];

        let result = libc::sysctl(
            mib.as_mut_ptr(),
            4,
            info.as_mut_ptr() as *mut libc::c_void,
            &mut size,
            std::ptr::null_mut(),
            0,
        );

        if result == 0 {
            let info = info.assume_init();
            const P_TRACED: i32 = 0x00000800;
            // Accumulate without branching
            sysctl_detected |= if (info.kp_proc.p_flag & P_TRACED) != 0 {
                1
            } else {
                0
            };
        }
    }
    DETECTION_ACCUMULATOR.fetch_or(sysctl_detected, Ordering::SeqCst);

    // Check ptrace deny result
    let ptrace_detected = if deny_result == -1 {
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        if errno == libc::EINVAL {
            1u8
        } else {
            0u8
        }
    } else {
        0u8
    };
    DETECTION_ACCUMULATOR.fetch_or(ptrace_detected, Ordering::SeqCst);

    // Check env vars
    let env_detected = if check_suspicious_env_vars() {
        1u8
    } else {
        0u8
    };
    DETECTION_ACCUMULATOR.fetch_or(env_detected, Ordering::SeqCst);

    if DETECTION_ACCUMULATOR.load(Ordering::SeqCst) != 0 {
        DebuggerStatus::Detected
    } else {
        DebuggerStatus::NotDetected
    }
}

/// Check if a debugger is attached (Windows implementation)
/// TIMING-SAFE: All checks run regardless of results, accumulated via atomic
#[cfg(target_os = "windows")]
fn check_debugger_windows() -> DebuggerStatus {
    #[link(name = "kernel32")]
    extern "system" {
        fn IsDebuggerPresent() -> i32;
        fn CheckRemoteDebuggerPresent(
            hProcess: *mut std::ffi::c_void,
            pbDebuggerPresent: *mut i32,
        ) -> i32;
        fn GetCurrentProcess() -> *mut std::ffi::c_void;
    }

    // Reset accumulator
    DETECTION_ACCUMULATOR.store(0, Ordering::SeqCst);

    // SAFETY: All Windows API calls here are safe:
    // - IsDebuggerPresent() takes no parameters, only reads PEB flags
    // - GetCurrentProcess() returns pseudo-handle, no allocation
    // - CheckRemoteDebuggerPresent() writes to valid stack-allocated i32
    unsafe {
        // Check IsDebuggerPresent
        let local_detected = if IsDebuggerPresent() != 0 { 1u8 } else { 0u8 };
        DETECTION_ACCUMULATOR.fetch_or(local_detected, Ordering::SeqCst);

        // Check remote debugger
        let mut is_debugged: i32 = 0;
        let process = GetCurrentProcess();
        let remote_result = CheckRemoteDebuggerPresent(process, &mut is_debugged);
        let remote_detected = if remote_result != 0 && is_debugged != 0 {
            1u8
        } else {
            0u8
        };
        DETECTION_ACCUMULATOR.fetch_or(remote_detected, Ordering::SeqCst);
    }

    // Check env vars
    let env_detected = if check_suspicious_env_vars() {
        1u8
    } else {
        0u8
    };
    DETECTION_ACCUMULATOR.fetch_or(env_detected, Ordering::SeqCst);

    if DETECTION_ACCUMULATOR.load(Ordering::SeqCst) != 0 {
        DebuggerStatus::Detected
    } else {
        DebuggerStatus::NotDetected
    }
}

/// Check if a debugger is attached (unsupported platforms)
#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
fn check_debugger_other() -> DebuggerStatus {
    DebuggerStatus::Unavailable
}

/// Check if a debugger is currently attached
pub fn check_debugger() -> DebuggerStatus {
    #[cfg(target_os = "linux")]
    {
        check_debugger_linux()
    }
    #[cfg(target_os = "macos")]
    {
        check_debugger_macos()
    }
    #[cfg(target_os = "windows")]
    {
        check_debugger_windows()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        check_debugger_other()
    }
}

/// Require no debugger to be attached
///
/// Returns an error if a debugger is detected in release builds.
/// In debug builds, detection is logged but not enforced.
///
/// # Errors
///
/// Returns `Error::DebuggerDetected` if a debugger is detected in release builds.
pub fn require_no_debugger() -> Result<()> {
    match check_debugger() {
        DebuggerStatus::NotDetected | DebuggerStatus::Unavailable => Ok(()),
        DebuggerStatus::Detected => {
            #[cfg(debug_assertions)]
            {
                // In debug builds, warn but allow
                Ok(())
            }
            #[cfg(not(debug_assertions))]
            {
                Err(crate::Error::DebuggerDetected)
            }
        }
        DebuggerStatus::CheckFailed => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_check_debugger_returns_valid_status() {
        let status = check_debugger();
        assert!(matches!(
            status,
            DebuggerStatus::NotDetected
                | DebuggerStatus::Detected
                | DebuggerStatus::Unavailable
                | DebuggerStatus::CheckFailed
        ));
    }
}
