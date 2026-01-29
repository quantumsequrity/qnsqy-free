//! Debugger detection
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
//! # Limitations
//!
//! Sophisticated attackers can bypass these checks. This is a defense-in-depth
//! measure, not a primary security control. The checks are designed to raise
//! the bar for casual debugging attempts.

use crate::error::{Error, Result};
use std::time::Instant;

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
///
/// Many debugging tools set environment variables. Detecting these provides
/// an additional layer of debugger detection.
fn check_suspicious_env_vars() -> bool {
    let suspicious_vars = [
        "LD_PRELOAD",            // Linux library injection
        "LD_LIBRARY_PATH",       // Can be used for injection (only suspicious if unusual)
        "DYLD_INSERT_LIBRARIES", // macOS library injection
        "_JAVA_OPTIONS",         // Java debugging
        "MALLOC_CHECK_",         // Memory debugging
        "MALLOC_PERTURB_",       // Memory debugging
        "GHIDRA_HOME",           // Ghidra reverse engineering
        "IDA_PATH",              // IDA Pro reverse engineering
        "FRIDA_HOME",            // Frida instrumentation
        "LLDB_DEBUGSERVER_PATH", // LLDB debugging
        "GDB_DEBUG",             // GDB debugging
    ];

    for var in &suspicious_vars {
        if std::env::var(var).is_ok() {
            return true;
        }
    }
    false
}

/// Perform timing-based debugger detection
///
/// When single-stepping through code in a debugger, operations take much longer.
/// We measure the time for a simple operation and flag if it's suspiciously slow.
///
/// Returns true if timing anomaly detected (possible debugging)
fn check_timing_anomaly() -> bool {
    let start = Instant::now();

    // Perform a simple operation that should be fast
    // Use volatile to prevent optimization
    let mut sum: u64 = 0;
    for i in 0..1000 {
        sum = sum.wrapping_add(i);
        // Memory barrier to prevent excessive optimization
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    }

    // Prevent the compiler from optimizing away the loop
    std::hint::black_box(sum);

    let elapsed = start.elapsed();

    // This loop should complete in well under 1ms on any modern system
    // If it takes more than 100ms, someone is likely stepping through
    elapsed.as_millis() > 100
}

/// Check /proc/self/status for TracerPid
/// Returns true if a tracer is detected
#[cfg(target_os = "linux")]
fn check_tracer_pid() -> bool {
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if line.starts_with("TracerPid:") {
                if let Some(pid_str) = line.split_whitespace().nth(1) {
                    if let Ok(pid) = pid_str.parse::<u32>() {
                        if pid != 0 {
                            return true;
                        }
                    }
                }
            }
        }
    }
    false
}

/// Attempt ptrace TRACEME to block future debugger attachment
/// SECURITY FIX (H-7): Close ptrace race window by self-tracing
#[cfg(target_os = "linux")]
fn attempt_ptrace_block() -> bool {
    use std::sync::atomic::{AtomicBool, Ordering};

    // Track if we've already attempted self-trace (only try once per process)
    static SELF_TRACE_ATTEMPTED: AtomicBool = AtomicBool::new(false);

    if SELF_TRACE_ATTEMPTED.swap(true, Ordering::SeqCst) {
        return false; // Already attempted
    }

    // SAFETY: ptrace(PTRACE_TRACEME) is safe - it only affects the calling process,
    // requesting that the parent process trace us. If a debugger is already attached,
    // this will fail with EPERM.
    let result = unsafe {
        libc::ptrace(
            libc::PTRACE_TRACEME,
            0,
            std::ptr::null_mut::<libc::c_void>(),
            std::ptr::null_mut::<libc::c_void>(),
        )
    };

    // If TRACEME fails with EPERM, a debugger is likely attached
    if result == -1 {
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        if errno == libc::EPERM {
            return true; // Debugger detected
        }
    }
    // NOTE: We intentionally do NOT detach if TRACEME succeeded
    // This keeps us self-traced, preventing other processes from attaching

    false
}

/// Check if a debugger is attached (Linux implementation)
///
/// SECURITY FIX (CONS-C-002): Use prctl(PR_SET_DUMPABLE, 0) for persistent protection
/// SECURITY FIX (H-7): Multi-phase checking to close ptrace race window
/// Now we:
/// 1. Disable core dumps (prevents memory extraction)
/// 2. Check TracerPid (phase 1 - before ptrace attempt)
/// 3. Attempt ptrace TRACEME (blocks future attachment, detects current)
/// 4. Check TracerPid again (phase 2 - catches attach during race window)
/// 5. Check for suspicious environment variables
#[cfg(target_os = "linux")]
fn check_debugger_linux() -> DebuggerStatus {
    // SECURITY FIX (CONS-C-002): Step 1 - Disable core dumps immediately
    // This prevents memory extraction even if a debugger attaches later
    // SAFETY: prctl with PR_SET_DUMPABLE is safe to call
    unsafe {
        libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
    }

    // SECURITY FIX (H-7): Phase 1 - Check TracerPid before ptrace attempt
    if check_tracer_pid() {
        return DebuggerStatus::Detected;
    }

    // SECURITY FIX (H-7): Phase 2 - Attempt ptrace self-trace
    // This both detects current debuggers AND blocks future attachment
    let ptrace_detected = attempt_ptrace_block();
    if ptrace_detected {
        return DebuggerStatus::Detected;
    }

    // SECURITY FIX (H-7): Phase 3 - Check TracerPid again
    // This catches any debugger that attached during the race window
    if check_tracer_pid() {
        return DebuggerStatus::Detected;
    }

    // SECURITY FIX (CONS-C-002): Verify PR_SET_DUMPABLE is actually 0
    // Some systems may ignore the prctl call
    // SAFETY: prctl with PR_GET_DUMPABLE is safe
    let dumpable = unsafe { libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) };
    if dumpable != 0 {
        // prctl failed to disable dumpable - log warning
        // The ptrace TRACEME should still provide protection
    }

    // Additional check: Look for LD_PRELOAD and other suspicious env vars
    if check_suspicious_env_vars() {
        return DebuggerStatus::Detected;
    }

    DebuggerStatus::NotDetected
}

/// Check if a debugger is attached (macOS implementation)
///
/// SECURITY FIX (CONS-M-007): Call PT_DENY_ATTACH FIRST to prevent race condition
/// The previous implementation called sysctl first, then PT_DENY_ATTACH. An attacker
/// could attach a debugger in the window between sysctl and PT_DENY_ATTACH.
/// Now we deny attach first, then check if we're already being traced.
#[cfg(target_os = "macos")]
fn check_debugger_macos() -> DebuggerStatus {
    use std::mem::MaybeUninit;

    // SECURITY FIX (CONS-M-007): Step 1 - Deny attach FIRST
    // PT_DENY_ATTACH prevents future debugging attempts
    // If it fails with EINVAL, we might already be traced
    const PT_DENY_ATTACH: libc::c_int = 31;
    // SAFETY: PT_DENY_ATTACH is a documented macOS ptrace request
    let deny_result =
        unsafe { libc::ptrace(PT_DENY_ATTACH, 0, std::ptr::null_mut::<libc::c_char>(), 0) };

    if deny_result == -1 {
        // PT_DENY_ATTACH failed - we may already be traced
        // Don't return immediately - verify with sysctl
    }

    // Method 2: Use sysctl to check P_TRACED flag
    // This confirms whether we're actually being traced
    // SAFETY: Using sysctl with valid parameters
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
            // P_TRACED flag indicates the process is being traced
            const P_TRACED: i32 = 0x00000800;
            if (info.kp_proc.p_flag & P_TRACED) != 0 {
                return DebuggerStatus::Detected;
            }
        }
    }

    // If PT_DENY_ATTACH failed but we're not traced according to sysctl,
    // it might be a permissions issue or system limitation
    if deny_result == -1 {
        // Check errno to distinguish failure reasons
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        if errno == libc::EINVAL {
            // EINVAL typically means already being traced
            return DebuggerStatus::Detected;
        }
        // Other errors (e.g., EPERM in sandbox) are not necessarily debugger
    }

    // Additional check: Look for DYLD_INSERT_LIBRARIES and other suspicious env vars
    if check_suspicious_env_vars() {
        return DebuggerStatus::Detected;
    }

    DebuggerStatus::NotDetected
}

/// Check if a debugger is attached (Windows implementation)
///
/// Enhanced with multiple detection techniques:
/// 1. IsDebuggerPresent - checks PEB.BeingDebugged flag
/// 2. CheckRemoteDebuggerPresent - catches remote debuggers
/// 3. NtQueryInformationProcess with ProcessDebugPort
/// 4. PEB.NtGlobalFlag check for heap debugging flags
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

    #[link(name = "ntdll")]
    extern "system" {
        fn NtQueryInformationProcess(
            ProcessHandle: *mut std::ffi::c_void,
            ProcessInformationClass: u32,
            ProcessInformation: *mut std::ffi::c_void,
            ProcessInformationLength: u32,
            ReturnLength: *mut u32,
        ) -> i32;
    }

    // SAFETY: Windows API calls with valid parameters
    unsafe {
        // Method 1: IsDebuggerPresent
        if IsDebuggerPresent() != 0 {
            return DebuggerStatus::Detected;
        }

        // Method 2: CheckRemoteDebuggerPresent (catches remote debuggers)
        let mut is_debugged: i32 = 0;
        let process = GetCurrentProcess();
        if CheckRemoteDebuggerPresent(process, &mut is_debugged) != 0 && is_debugged != 0 {
            return DebuggerStatus::Detected;
        }

        // Method 3: NtQueryInformationProcess with ProcessDebugPort
        // ProcessDebugPort = 7, returns non-zero if debugger attached
        let mut debug_port: isize = 0;
        let status = NtQueryInformationProcess(
            process,
            7, // ProcessDebugPort
            &mut debug_port as *mut isize as *mut std::ffi::c_void,
            std::mem::size_of::<isize>() as u32,
            std::ptr::null_mut(),
        );

        // If successful and debug_port is non-zero, a debugger is attached
        if status == 0 && debug_port != 0 {
            return DebuggerStatus::Detected;
        }
    }

    // Method 4: Check for suspicious environment variables
    if check_suspicious_env_vars() {
        return DebuggerStatus::Detected;
    }

    DebuggerStatus::NotDetected
}

/// Check if a debugger is attached (unsupported platforms)
#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
fn check_debugger_other() -> DebuggerStatus {
    DebuggerStatus::Unavailable
}

/// Check if a debugger is currently attached
///
/// This function performs platform-specific checks to detect if the process
/// is being debugged. It is designed to be non-intrusive and fail-safe.
///
/// # Returns
///
/// - `DebuggerStatus::NotDetected` - No debugger was detected
/// - `DebuggerStatus::Detected` - A debugger was detected
/// - `DebuggerStatus::Unavailable` - Detection not available on this platform
/// - `DebuggerStatus::CheckFailed` - The check itself failed
///
/// # Example
///
/// ```no_run
/// use qnsqy::security::antidebug::{check_debugger, DebuggerStatus};
///
/// match check_debugger() {
///     DebuggerStatus::Detected => {
///         eprintln!("Debugger detected - sensitive operations disabled");
///     }
///     _ => {}
/// }
/// ```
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

/// Perform comprehensive debugger detection including timing analysis
///
/// This function performs all available checks including:
/// - Platform-specific debugger detection (ptrace, sysctl, IsDebuggerPresent, etc.)
/// - Environment variable analysis
/// - Timing anomaly detection (detects single-stepping)
///
/// Use this for high-security operations where thoroughness is more important
/// than speed. The timing check adds a small delay (~1ms in normal operation).
///
/// # Returns
///
/// `DebuggerStatus::Detected` if any check indicates debugging, otherwise
/// returns the result of the platform-specific check.
pub fn check_debugger_comprehensive() -> DebuggerStatus {
    // First, run the standard platform checks
    let platform_status = check_debugger();
    if matches!(platform_status, DebuggerStatus::Detected) {
        return platform_status;
    }

    // Additional: timing anomaly check (cross-platform)
    // Only do this in release builds to avoid false positives in debug
    #[cfg(not(debug_assertions))]
    {
        if check_timing_anomaly() {
            return DebuggerStatus::Detected;
        }
    }

    platform_status
}

/// Check for timing anomalies that indicate debugging
///
/// This is a cross-platform technique that detects single-stepping through code.
/// When a debugger single-steps through instructions, operations take much longer
/// than normal execution.
///
/// # Returns
///
/// `true` if timing anomaly detected (possible debugging), `false` otherwise
///
/// # Note
///
/// This may produce false positives on very slow systems or under heavy load.
/// Use in conjunction with other detection methods.
#[must_use]
pub fn is_timing_anomaly_detected() -> bool {
    check_timing_anomaly()
}

/// Require no debugger to be attached
///
/// This function checks for a debugger and returns an error if one is detected.
/// It is intended to be called before sensitive cryptographic operations.
///
/// # Errors
///
/// Returns `Error::DebuggerDetected` if a debugger is detected.
///
/// # Security Notes
///
/// - In release builds, this is a hard requirement
/// - In debug builds, detection is logged but not enforced
pub fn require_no_debugger() -> Result<()> {
    match check_debugger() {
        DebuggerStatus::NotDetected | DebuggerStatus::Unavailable => Ok(()),
        DebuggerStatus::Detected => {
            #[cfg(debug_assertions)]
            {
                eprintln!("WARNING: Debugger detected (ignored in debug build)");
                Ok(())
            }
            #[cfg(not(debug_assertions))]
            {
                Err(Error::DebuggerDetected)
            }
        }
        DebuggerStatus::CheckFailed => {
            // Log but don't fail - check failure might be due to permissions
            #[cfg(debug_assertions)]
            eprintln!("WARNING: Debugger check failed");
            Ok(())
        }
    }
}

/// Check if debugger detection is available on this platform
#[must_use]
pub fn is_detection_available() -> bool {
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {
        true
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        false
    }
}

/// Get a human-readable description of the debugger status
#[must_use]
pub fn status_description(status: DebuggerStatus) -> &'static str {
    match status {
        DebuggerStatus::NotDetected => "No debugger detected",
        DebuggerStatus::Detected => "Debugger detected",
        DebuggerStatus::Unavailable => "Detection not available",
        DebuggerStatus::CheckFailed => "Detection check failed",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_check_debugger_returns_valid_status() {
        let status = check_debugger();
        // Should return a valid status (not panic)
        assert!(matches!(
            status,
            DebuggerStatus::NotDetected
                | DebuggerStatus::Detected
                | DebuggerStatus::Unavailable
                | DebuggerStatus::CheckFailed
        ));
    }

    #[test]
    fn test_require_no_debugger_in_normal_execution() {
        // In normal test execution (without debugger), should succeed
        // This might fail if running tests under a debugger
        let result = require_no_debugger();
        // We can't assert success because tests might run under debugger
        // Just ensure it doesn't panic
        drop(result);
    }

    #[test]
    fn test_is_detection_available() {
        let available = is_detection_available();
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        assert!(available);
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        assert!(!available);
    }

    #[test]
    fn test_status_description() {
        assert!(!status_description(DebuggerStatus::NotDetected).is_empty());
        assert!(!status_description(DebuggerStatus::Detected).is_empty());
    }
}
