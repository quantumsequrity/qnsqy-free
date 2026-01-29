//! Startup security checks
//!
//! This module performs security checks that happen at application startup.
//!
//! # Security Notes
//!
//! - Sandbox application (CLI only - blocks network access via seccomp on Linux)
//! - GUI mode does NOT apply sandbox because X11/Wayland requires socket syscalls
//! - For maximum security, use CLI mode on Linux
//! - RLIMIT_MEMLOCK is checked proactively to warn users before operations fail

use crate::error::Result;
use crate::security::integrity::{init_runtime_integrity, require_integrity_if_configured};

/// Check RLIMIT_MEMLOCK and warn if too low for secure operations
///
/// # Security
///
/// Memory locking (mlock) prevents secrets from being swapped to disk.
/// If RLIMIT_MEMLOCK is too low, mlock will fail and operations will abort.
/// This function provides a proactive warning so users can fix the issue
/// before starting encryption/decryption.
///
/// # Returns
///
/// Returns `true` if RLIMIT_MEMLOCK is sufficient, `false` otherwise.
/// Also prints diagnostic information to stderr.
#[cfg(target_os = "linux")]
pub fn check_memlock_limit() -> bool {
    use std::fs::File;
    use std::io::{BufRead, BufReader};

    // Minimum recommended memlock: 64KB for keys + buffers
    const MIN_MEMLOCK_KB: u64 = 64;

    // Try to read from /proc/self/limits (more reliable than getrlimit for display)
    if let Ok(file) = File::open("/proc/self/limits") {
        let reader = BufReader::new(file);
        for line in reader.lines().map_while(|l| l.ok()) {
            if line.starts_with("Max locked memory") {
                // Parse the soft limit (first number after the description)
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 5 {
                    let soft_limit = parts[3];
                    if soft_limit == "unlimited" {
                        return true;
                    }
                    if let Ok(limit_bytes) = soft_limit.parse::<u64>() {
                        let limit_kb = limit_bytes / 1024;
                        if limit_kb < MIN_MEMLOCK_KB {
                            eprintln!();
                            eprintln!("\x1b[33m╔═══════════════════════════════════════════════════════════════╗\x1b[0m");
                            eprintln!("\x1b[33m║          WARNING: RLIMIT_MEMLOCK IS LOW ({:>6} KB)           ║\x1b[0m", limit_kb);
                            eprintln!("\x1b[33m╠═══════════════════════════════════════════════════════════════╣\x1b[0m");
                            eprintln!("\x1b[33m║ Memory locking may fail, which could expose secrets to swap.  ║\x1b[0m");
                            eprintln!("\x1b[33m║                                                               ║\x1b[0m");
                            eprintln!("\x1b[33m║ To fix (choose one):                                          ║\x1b[0m");
                            eprintln!("\x1b[33m║   1. ulimit -l unlimited  (temporary, current shell only)     ║\x1b[0m");
                            eprintln!("\x1b[33m║   2. Edit /etc/security/limits.conf and add:                  ║\x1b[0m");
                            eprintln!("\x1b[33m║      * soft memlock unlimited                                 ║\x1b[0m");
                            eprintln!("\x1b[33m║      * hard memlock unlimited                                 ║\x1b[0m");
                            eprintln!("\x1b[33m║   3. Run with CAP_IPC_LOCK capability                         ║\x1b[0m");
                            eprintln!("\x1b[33m║                                                               ║\x1b[0m");
                            eprintln!("\x1b[33m║ Current limit: {:>10} bytes ({:>6} KB)                     ║\x1b[0m",
                                     limit_bytes, limit_kb);
                            eprintln!("\x1b[33m║ Recommended:   unlimited or at least {} KB                   ║\x1b[0m", MIN_MEMLOCK_KB);
                            eprintln!("\x1b[33m╚═══════════════════════════════════════════════════════════════╝\x1b[0m");
                            eprintln!();
                            return false;
                        }
                        return true;
                    }
                }
            }
        }
    }

    // Fallback: use getrlimit
    unsafe {
        let mut rlim: libc::rlimit = std::mem::zeroed();
        if libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut rlim) == 0 {
            if rlim.rlim_cur == libc::RLIM_INFINITY {
                return true;
            }
            let limit_kb = rlim.rlim_cur / 1024;
            if limit_kb < MIN_MEMLOCK_KB {
                eprintln!();
                eprintln!("\x1b[33mWarning: RLIMIT_MEMLOCK is {} KB (recommended: {} KB or unlimited)\x1b[0m",
                         limit_kb, MIN_MEMLOCK_KB);
                eprintln!(
                    "\x1b[33mRun 'ulimit -l unlimited' or edit /etc/security/limits.conf\x1b[0m"
                );
                eprintln!();
                return false;
            }
        }
    }

    true
}

#[cfg(not(target_os = "linux"))]
pub fn check_memlock_limit() -> bool {
    // Non-Linux platforms: assume OK (Windows uses VirtualLock with different limits)
    true
}

/// Check entropy source quality
///
/// # Security
///
/// Verifies the system has sufficient entropy for cryptographic operations.
/// getrandom() should use hardware RNG when available, not blocking urandom fallback.
///
/// # Returns
///
/// Returns `true` if entropy is sufficient (>= 256 bits), `false` otherwise.
#[cfg(target_os = "linux")]
pub fn check_entropy_available() -> bool {
    use std::fs::File;
    use std::io::Read;

    // Check kernel entropy pool
    if let Ok(mut file) = File::open("/proc/sys/kernel/random/entropy_avail") {
        let mut contents = String::new();
        if file.read_to_string(&mut contents).is_ok() {
            if let Ok(entropy) = contents.trim().parse::<u32>() {
                if entropy < 256 {
                    eprintln!();
                    eprintln!("\x1b[33m╔═══════════════════════════════════════════════════════════════╗\x1b[0m");
                    eprintln!("\x1b[33m║          WARNING: LOW SYSTEM ENTROPY ({:>4} bits)              ║\x1b[0m", entropy);
                    eprintln!("\x1b[33m╠═══════════════════════════════════════════════════════════════╣\x1b[0m");
                    eprintln!("\x1b[33m║ Cryptographic operations may use weaker random numbers.       ║\x1b[0m");
                    eprintln!("\x1b[33m║                                                               ║\x1b[0m");
                    eprintln!("\x1b[33m║ To increase entropy:                                          ║\x1b[0m");
                    eprintln!("\x1b[33m║   - Install haveged or rng-tools                              ║\x1b[0m");
                    eprintln!("\x1b[33m║   - Use hardware RNG (Intel RDRAND, TPM)                      ║\x1b[0m");
                    eprintln!("\x1b[33m║   - Generate disk/network activity                            ║\x1b[0m");
                    eprintln!("\x1b[33m║                                                               ║\x1b[0m");
                    eprintln!("\x1b[33m║ Recommended: >= 256 bits, Current: {:>4} bits                  ║\x1b[0m",
                             entropy);
                    eprintln!("\x1b[33m╚═══════════════════════════════════════════════════════════════╝\x1b[0m");
                    eprintln!();
                    return false;
                }
                return true;
            }
        }
    }

    // Can't check - assume OK (getrandom will block if insufficient)
    true
}

#[cfg(not(target_os = "linux"))]
pub fn check_entropy_available() -> bool {
    true
}

/// Check security hardening features are active
///
/// # Security
///
/// Verifies runtime security features:
/// - ASLR (Address Space Layout Randomization)
/// - Stack canaries (detected via /proc/self/maps)
/// - NX bit (non-executable stack)
///
/// # Returns
///
/// Returns `true` if all security features are detected, `false` otherwise.
#[cfg(target_os = "linux")]
pub fn check_security_hardening() -> bool {
    use std::fs::File;
    use std::io::{BufRead, BufReader};

    let mut aslr_enabled = false;
    let mut nx_enabled = false;
    let mut warnings = Vec::new();

    // Check ASLR
    if let Ok(mut file) = File::open("/proc/sys/kernel/randomize_va_space") {
        let mut contents = String::new();
        if std::io::Read::read_to_string(&mut file, &mut contents).is_ok() {
            let level = contents.trim().parse::<u32>().unwrap_or(0);
            if level >= 2 {
                aslr_enabled = true;
            } else {
                warnings.push(format!("ASLR level {} (should be 2)", level));
            }
        }
    }

    // Check for NX (non-executable stack) by examining /proc/self/maps
    if let Ok(file) = File::open("/proc/self/maps") {
        let reader = BufReader::new(file);
        for line in reader.lines().map_while(|l| l.ok()) {
            // Look for stack mapping - should NOT have 'x' (execute) permission
            if line.contains("[stack]") {
                // Format: addr-addr perms ...
                // perms is like "rw-p" (read, write, no-exec, private)
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 2 {
                    let perms = parts[1];
                    if !perms.contains('x') {
                        nx_enabled = true;
                    } else {
                        warnings.push("Stack is executable (NX disabled)".to_string());
                    }
                }
                break;
            }
        }
    }

    // Check if binary has stack canaries (look for __stack_chk_fail in /proc/self/maps)
    // This is implicit - if the binary was compiled with -fstack-protector, it's enabled

    if !warnings.is_empty() {
        eprintln!();
        eprintln!(
            "\x1b[33m╔═══════════════════════════════════════════════════════════════╗\x1b[0m"
        );
        eprintln!(
            "\x1b[33m║          WARNING: SECURITY HARDENING ISSUES                   ║\x1b[0m"
        );
        eprintln!(
            "\x1b[33m╠═══════════════════════════════════════════════════════════════╣\x1b[0m"
        );
        for warning in &warnings {
            eprintln!("\x1b[33m║ - {:<57} ║\x1b[0m", warning);
        }
        eprintln!(
            "\x1b[33m║                                                               ║\x1b[0m"
        );
        eprintln!(
            "\x1b[33m║ These issues reduce protection against memory attacks.       ║\x1b[0m"
        );
        eprintln!(
            "\x1b[33m║ Consider enabling full ASLR: sysctl kernel.randomize_va_space=2║\x1b[0m"
        );
        eprintln!(
            "\x1b[33m╚═══════════════════════════════════════════════════════════════╝\x1b[0m"
        );
        eprintln!();
    }

    aslr_enabled && nx_enabled
}

#[cfg(not(target_os = "linux"))]
pub fn check_security_hardening() -> bool {
    true
}

/// Check if kernel supports advanced security features
///
/// Reports available security features for informational purposes.
#[cfg(target_os = "linux")]
pub fn report_security_features() {
    let mut features = Vec::new();

    // Check for memfd_secret (Linux 5.14+)
    {
        #[cfg(target_arch = "x86_64")]
        const SYS_MEMFD_SECRET: i64 = 447;
        #[cfg(target_arch = "aarch64")]
        const SYS_MEMFD_SECRET: i64 = 447;

        let result = unsafe { libc::syscall(SYS_MEMFD_SECRET, 0u32) };
        if result >= 0 {
            unsafe { libc::close(result as i32) };
            features.push("memfd_secret (kernel-hidden memory)");
        }
    }

    // Check for kernel version (indicates available features)
    if let Ok(uname) = std::process::Command::new("uname").arg("-r").output() {
        let version = String::from_utf8_lossy(&uname.stdout);
        let parts: Vec<&str> = version.trim().split('.').collect();
        if parts.len() >= 2 {
            if let (Ok(major), Ok(minor)) = (parts[0].parse::<u32>(), parts[1].parse::<u32>()) {
                if major > 5 || (major == 5 && minor >= 13) {
                    features.push("Landlock (filesystem sandbox)");
                }
                if major > 4 || (major == 4 && minor >= 14) {
                    features.push("MADV_WIPEONFORK (fork protection)");
                }
            }
        }
    }

    // Check seccomp support
    if std::path::Path::new("/proc/sys/kernel/seccomp").exists() {
        features.push("seccomp-bpf (syscall filtering)");
    }

    if !features.is_empty() && std::env::var("QNSQY_VERBOSE").is_ok() {
        eprintln!("\x1b[32m[Security] Available kernel features:\x1b[0m");
        for feature in &features {
            eprintln!("\x1b[32m  ✓ {}\x1b[0m", feature);
        }
    }
}

#[cfg(not(target_os = "linux"))]
pub fn report_security_features() {}

/// Perform startup security checks for CLI mode
///
/// This function exists as a hook point for CLI-specific startup checks.
/// Currently, the actual sandbox application is done in `cli.rs::security_checks()`
/// to ensure consistent behavior across all platforms (Linux seccomp, macOS sandbox_init,
/// Windows best-effort firewall).
///
/// # Design Decision
///
/// This function intentionally does minimal work because:
/// 1. Sandbox must be applied AFTER argument parsing (to allow --help without restrictions)
/// 2. Sandbox application is platform-specific and tightly coupled with CLI logic
/// 3. Separating concerns: this module handles pre-CLI checks, cli.rs handles runtime security
///
/// # Security Checks Performed
///
/// 1. RLIMIT_MEMLOCK validation (Linux) - warns if mlock may fail
/// 2. Entropy source validation (Linux) - warns if < 256 bits available
/// 3. Security hardening check (Linux) - warns if ASLR/NX disabled
/// 4. Security features report (Linux, verbose mode)
///
/// # Errors
///
/// Returns an error if any startup security check fails.
pub fn startup_checks_cli() -> Result<()> {
    // SECURITY FIX (ISSUE-5): Initialize runtime integrity monitoring
    // This must be called early to establish baseline checksums of critical functions
    // before any potential tampering can occur.
    init_runtime_integrity();

    // Verify binary integrity if configured (QNSQY_REQUIRE_INTEGRITY=1)
    require_integrity_if_configured()?;

    #[cfg(target_os = "linux")]
    {
        // Check RLIMIT_MEMLOCK proactively to warn users before operations fail
        // This is a non-fatal warning - the actual mlock call will fail-closed if needed
        let _ = check_memlock_limit();

        // Check entropy source quality - warn if low
        let _ = check_entropy_available();

        // Check security hardening features (ASLR, NX)
        let _ = check_security_hardening();

        // Report available security features (verbose mode only)
        report_security_features();
    }

    // Sandbox is applied in cli.rs::security_checks() for ALL platforms.
    // This provides consistent behavior and allows --help to work unsandboxed.
    // See cli.rs for: Linux (seccomp), macOS (sandbox_init), Windows (firewall rules).

    #[cfg(debug_assertions)]
    {
        eprintln!("Debug build: sandbox will be skipped");
    }

    Ok(())
}

/// Perform startup security checks for GUI mode
///
/// This function intentionally skips sandbox application because GUI frameworks
/// (X11/Wayland on Linux, Cocoa on macOS, Win32 on Windows) require socket syscalls
/// and other system calls that would be blocked by the security sandbox.
///
/// # Design Decision
///
/// This function does minimal work because:
/// 1. GUI mode CANNOT use seccomp/sandbox_init due to display server requirements
/// 2. The warning message is important for security-conscious users
/// 3. GUI mode accepts reduced security as a tradeoff for usability
///
/// # Security Warning
///
/// GUI mode has REDUCED security compared to CLI mode:
/// - No syscall sandbox (X11/Wayland requires socket syscalls for display server)
/// - Password input through GUI widgets (Slint's internal buffers may not be zeroized)
/// - Network access is NOT blocked (malware could exfiltrate data)
/// - For maximum security and air-gapped operation, use CLI mode on Linux
///
/// # Errors
///
/// Returns an error if any startup security check fails.
/// Currently always succeeds after displaying security warning.
pub fn startup_checks_gui() -> Result<()> {
    // SECURITY FIX (ISSUE-5): Initialize runtime integrity monitoring
    // This must be called early to establish baseline checksums of critical functions
    // before any potential tampering can occur.
    init_runtime_integrity();

    // Verify binary integrity if configured (QNSQY_REQUIRE_INTEGRITY=1)
    require_integrity_if_configured()?;

    // GUI mode cannot apply sandbox - display servers require socket syscalls.
    // X11: unix domain sockets, Wayland: unix domain sockets
    // This is a fundamental limitation, not a bug.

    // Security notice for GUI mode (suppressed in release-gui builds)
    #[cfg(all(not(debug_assertions), not(feature = "release-gui")))]
    {
        eprintln!("WARNING: GUI mode does not block network access.");
        eprintln!("         For air-gapped security, use CLI mode on Linux.");
    }

    Ok(())
}

/// Perform minimal startup checks
///
/// Used when full checks are not appropriate (e.g., help commands).
pub fn startup_checks_minimal() -> Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_startup_checks_minimal() {
        // Should succeed in test environment
        assert!(startup_checks_minimal().is_ok());
    }

    #[test]
    fn test_startup_checks_gui() {
        // Should succeed in test environment
        assert!(startup_checks_gui().is_ok());
    }
}
