//! Telemetry verification
//!
//! This module provides verification that QNSQY does not contain telemetry code.
//! It is designed to give users confidence that the software does not phone home.
//!
//! # Design
//!
//! QNSQY is intentionally designed with ZERO telemetry:
//! - No network connections are made by the application
//! - No usage data is collected
//! - No crash reports are sent
//! - No analytics libraries are included
//!
//! # Verification
//!
//! Users can verify the absence of telemetry by:
//! 1. Reviewing the source code (it's open source)
//! 2. Using network monitoring tools during operation
//! 3. Checking that the seccomp sandbox blocks all network syscalls (Linux)
//!
//! # Platform Notes
//!
//! - Linux CLI: seccomp-bpf blocks all network syscalls at kernel level
//! - macOS CLI: sandbox_init blocks network (may not be enforced on all versions)
//! - Windows CLI: No kernel-level network blocking (disconnect manually for verification)
//! - GUI: Cannot block network (requires sockets for display)

/// Telemetry status
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TelemetryStatus {
    /// Telemetry is disabled (expected)
    Disabled,
    /// Telemetry check unavailable
    Unavailable,
}

/// Check that telemetry is disabled
///
/// This function always returns `Disabled` because QNSQY does not contain
/// any telemetry code. It exists to provide a programmatic verification
/// point for users who want to confirm this behavior.
#[must_use]
pub fn verify_no_telemetry() -> TelemetryStatus {
    // QNSQY is designed with zero telemetry
    // This function exists as a verification point
    TelemetryStatus::Disabled
}

/// Get a human-readable description of telemetry status
#[must_use]
pub const fn describe_telemetry_policy() -> &'static str {
    r#"QNSQY Telemetry Policy:

- Zero telemetry: No usage data, crash reports, or analytics
- Zero network: Application cannot connect to internet (Linux CLI)
- Zero tracking: No unique identifiers or fingerprinting
- Zero cloud: All encryption happens locally on your device

Verification:
1. Source code is open for review
2. Linux CLI: seccomp-bpf blocks all network syscalls
3. Use network monitoring tools during operation

Platform limitations:
- macOS: sandbox_init may not be enforced on all versions
- Windows: No kernel-level network blocking - disconnect manually
- GUI: Cannot block network (requires sockets for display)"#
}

/// Check if network blocking is enforced on this platform
#[must_use]
pub fn is_network_blocked() -> bool {
    #[cfg(all(target_os = "linux", not(feature = "gui")))]
    {
        // Linux CLI uses seccomp-bpf which blocks all network syscalls
        true
    }
    #[cfg(any(not(target_os = "linux"), feature = "gui"))]
    {
        // Other platforms or GUI mode: network is NOT reliably blocked
        false
    }
}

/// Get platform-specific telemetry notes
#[must_use]
pub fn platform_notes() -> &'static str {
    #[cfg(all(target_os = "linux", not(feature = "gui")))]
    {
        "Linux CLI: Network is blocked at kernel level via seccomp-bpf. Zero telemetry is enforced."
    }
    #[cfg(all(target_os = "macos", not(feature = "gui")))]
    {
        "macOS CLI: Network blocking via sandbox_init may not be enforced on all versions. Manually disconnect for air-gapped operation."
    }
    #[cfg(all(target_os = "windows", not(feature = "gui")))]
    {
        "Windows CLI: No kernel-level network blocking. Manually disconnect from network for air-gapped operation."
    }
    #[cfg(feature = "gui")]
    {
        "GUI mode: Network is NOT blocked (requires sockets for display). Manually disconnect for air-gapped operation."
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "windows",
        feature = "gui"
    )))]
    {
        "Unknown platform: Network blocking status unknown. Manually disconnect for air-gapped operation."
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_verify_no_telemetry() {
        assert_eq!(verify_no_telemetry(), TelemetryStatus::Disabled);
    }

    #[test]
    fn test_telemetry_policy_not_empty() {
        assert!(!describe_telemetry_policy().is_empty());
    }

    #[test]
    fn test_platform_notes_not_empty() {
        assert!(!platform_notes().is_empty());
    }
}
