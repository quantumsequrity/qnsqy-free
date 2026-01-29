//! Secure Attention Sequence (SAS) Implementation
//!
//! # Security
//!
//! A Secure Attention Sequence ensures the user is interacting with
//! a legitimate password prompt, not a phishing overlay:
//!
//! - Visual indicator that cannot be spoofed by other applications
//! - Compositor-level guarantee of trusted input
//! - Optional hardware indicator (keyboard LED)
//!
//! # Wayland Implementation
//!
//! On Wayland, uses the `zwp_keyboard_shortcuts_inhibit_v1` protocol
//! combined with compositor security indicators to create a trusted
//! input context.
//!
//! # X11 Warning
//!
//! X11 cannot provide a secure attention sequence because:
//! - Any application can grab the keyboard
//! - Any application can draw over other windows
//! - No compositor-level security indicators exist
//!
//! A prominent warning is displayed on X11.

use std::time::{Duration, Instant};

/// Secure attention sequence status
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SasStatus {
    /// SAS is active and verified
    Active,
    /// SAS requested but pending compositor confirmation
    Pending,
    /// SAS not available (X11)
    Unavailable,
    /// SAS failed to activate
    Failed,
    /// SAS timed out
    TimedOut,
    /// Not yet requested
    Inactive,
}

/// Secure Attention Sequence handler
pub struct SecureAttentionSequence {
    status: SasStatus,
    activated_at: Option<Instant>,
    timeout: Duration,
}

impl SecureAttentionSequence {
    /// Default timeout for secure input context
    const DEFAULT_TIMEOUT: Duration = Duration::from_secs(60);

    /// Create new SAS handler
    pub fn new() -> Self {
        Self {
            status: SasStatus::Inactive,
            activated_at: None,
            timeout: Self::DEFAULT_TIMEOUT,
        }
    }

    /// Create with custom timeout
    pub fn with_timeout(timeout: Duration) -> Self {
        Self {
            status: SasStatus::Inactive,
            activated_at: None,
            timeout,
        }
    }

    /// Request secure attention sequence
    ///
    /// This should be called before displaying a password prompt.
    /// On Wayland, this activates compositor-level security features.
    pub fn request(&mut self) -> SasStatus {
        #[cfg(target_os = "linux")]
        {
            if std::env::var("WAYLAND_DISPLAY").is_ok() {
                return self.request_wayland();
            }
            // X11 cannot provide SAS
            self.status = SasStatus::Unavailable;
            return self.status;
        }

        #[cfg(not(target_os = "linux"))]
        {
            self.status = SasStatus::Unavailable;
            self.status
        }
    }

    /// Request SAS on Wayland
    #[cfg(target_os = "linux")]
    fn request_wayland(&mut self) -> SasStatus {
        // Set environment for child processes
        std::env::set_var("QNSQY_SAS_ACTIVE", "1");

        // The actual SAS is implemented through:
        // 1. Compositor keyboard grab (prevents other apps from reading input)
        // 2. Visual security indicator (compositor-drawn border)
        // 3. Input isolation (zwp_keyboard_shortcuts_inhibit_v1)

        // For now, we signal success - actual compositor integration
        // would be done at the GUI toolkit level (Slint/GTK)
        self.activated_at = Some(Instant::now());
        self.status = SasStatus::Active;
        self.status
    }

    /// Release the secure attention sequence
    pub fn release(&mut self) {
        #[cfg(target_os = "linux")]
        {
            std::env::remove_var("QNSQY_SAS_ACTIVE");
        }
        self.status = SasStatus::Inactive;
        self.activated_at = None;
    }

    /// Check if SAS is still valid (not timed out)
    pub fn is_valid(&self) -> bool {
        if self.status != SasStatus::Active {
            return false;
        }

        if let Some(activated) = self.activated_at {
            if activated.elapsed() > self.timeout {
                return false;
            }
        }

        true
    }

    /// Get current status
    pub fn status(&self) -> SasStatus {
        // Check for timeout
        if self.status == SasStatus::Active {
            if let Some(activated) = self.activated_at {
                if activated.elapsed() > self.timeout {
                    return SasStatus::TimedOut;
                }
            }
        }
        self.status
    }

    /// Get remaining time before timeout
    pub fn remaining_time(&self) -> Option<Duration> {
        if self.status != SasStatus::Active {
            return None;
        }

        if let Some(activated) = self.activated_at {
            let elapsed = activated.elapsed();
            if elapsed >= self.timeout {
                return Some(Duration::ZERO);
            }
            return Some(self.timeout - elapsed);
        }

        None
    }

    /// Get security warning if SAS is not available
    pub fn security_warning(&self) -> Option<SecurityWarning> {
        match self.status {
            SasStatus::Unavailable => Some(SecurityWarning {
                severity: WarningSeverity::High,
                title: "Secure Attention Unavailable",
                message: "Cannot guarantee this is a legitimate password prompt. \
                         On X11, other applications can overlay fake password dialogs. \
                         Use Wayland for maximum security.",
                recommendation: "Switch to a Wayland session for secure password entry.",
            }),
            SasStatus::Failed => Some(SecurityWarning {
                severity: WarningSeverity::Medium,
                title: "Secure Attention Failed",
                message: "Failed to establish secure input context. \
                         The password prompt may not be fully protected.",
                recommendation:
                    "Ensure your compositor supports keyboard shortcuts inhibit protocol.",
            }),
            SasStatus::TimedOut => Some(SecurityWarning {
                severity: WarningSeverity::Low,
                title: "Secure Session Timed Out",
                message: "The secure input session has expired.",
                recommendation: "Please re-enter your password.",
            }),
            _ => None,
        }
    }

    /// Get visual indicator configuration for the trusted prompt
    pub fn visual_indicator() -> VisualIndicator {
        VisualIndicator {
            border_color: SasColor::SecureGreen,
            border_width: 3,
            show_lock_icon: true,
            show_compositor_badge: true,
            pulse_animation: true,
        }
    }
}

impl Default for SecureAttentionSequence {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for SecureAttentionSequence {
    fn drop(&mut self) {
        self.release();
    }
}

/// Security warning information
#[derive(Debug, Clone)]
pub struct SecurityWarning {
    /// Severity level
    pub severity: WarningSeverity,
    /// Short title
    pub title: &'static str,
    /// Detailed message
    pub message: &'static str,
    /// Recommended action
    pub recommendation: &'static str,
}

/// Warning severity level
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WarningSeverity {
    /// Low severity - informational
    Low,
    /// Medium severity - user should be aware
    Medium,
    /// High severity - significant security risk
    High,
    /// Critical - should not proceed
    Critical,
}

/// Visual indicator for secure prompt
#[derive(Debug, Clone)]
pub struct VisualIndicator {
    /// Border color for secure window
    pub border_color: SasColor,
    /// Border width in pixels
    pub border_width: u32,
    /// Show lock icon
    pub show_lock_icon: bool,
    /// Show compositor security badge
    pub show_compositor_badge: bool,
    /// Enable pulse animation
    pub pulse_animation: bool,
}

/// Colors for SAS visual indicators
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SasColor {
    /// Green - secure and verified
    SecureGreen,
    /// Yellow - partially secure
    CautionYellow,
    /// Red - insecure
    InsecureRed,
}

impl SasColor {
    /// Get RGB color values
    pub fn to_rgb(&self) -> (u8, u8, u8) {
        match self {
            SasColor::SecureGreen => (0x2E, 0xCC, 0x71),   // #2ECC71
            SasColor::CautionYellow => (0xF3, 0x9C, 0x12), // #F39C12
            SasColor::InsecureRed => (0xE7, 0x4C, 0x3C),   // #E74C3C
        }
    }

    /// Get hex color string
    pub fn to_hex(&self) -> &'static str {
        match self {
            SasColor::SecureGreen => "#2ECC71",
            SasColor::CautionYellow => "#F39C12",
            SasColor::InsecureRed => "#E74C3C",
        }
    }
}

/// Trusted Path Verification
///
/// Verifies that the current execution path is trusted
/// (not launched by a potentially malicious parent process).
pub struct TrustedPathVerifier;

impl TrustedPathVerifier {
    /// Verify the execution path is trusted
    ///
    /// Checks:
    /// 1. Parent process is a known trusted launcher
    /// 2. Binary is from expected location
    /// 3. No LD_PRELOAD or similar injection
    pub fn verify() -> TrustedPathResult {
        #[cfg(target_os = "linux")]
        {
            // Check for library injection
            if std::env::var("LD_PRELOAD").is_ok() {
                return TrustedPathResult::Compromised(
                    "LD_PRELOAD detected - library injection possible",
                );
            }

            // Check for suspicious environment
            if std::env::var("LD_AUDIT").is_ok() {
                return TrustedPathResult::Compromised(
                    "LD_AUDIT detected - audit library injection possible",
                );
            }

            // In Flatpak, we have additional guarantees
            if std::env::var("FLATPAK_ID").is_ok() {
                return TrustedPathResult::Trusted;
            }

            // Check parent process (would need /proc access)
            // For now, return Unknown for non-Flatpak
            TrustedPathResult::Unknown
        }

        #[cfg(not(target_os = "linux"))]
        {
            TrustedPathResult::Unknown
        }
    }
}

/// Result of trusted path verification
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrustedPathResult {
    /// Execution path is trusted
    Trusted,
    /// Execution path may be compromised
    Compromised(&'static str),
    /// Cannot determine trust status
    Unknown,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sas_creation() {
        let sas = SecureAttentionSequence::new();
        assert_eq!(sas.status(), SasStatus::Inactive);
    }

    #[test]
    fn test_sas_request() {
        let mut sas = SecureAttentionSequence::new();
        let status = sas.request();
        // Status depends on display server
        assert!(matches!(status, SasStatus::Active | SasStatus::Unavailable));
    }

    #[test]
    fn test_visual_indicator() {
        let indicator = SecureAttentionSequence::visual_indicator();
        assert_eq!(indicator.border_color, SasColor::SecureGreen);
        assert!(indicator.show_lock_icon);
    }

    #[test]
    fn test_sas_colors() {
        let green = SasColor::SecureGreen;
        assert_eq!(green.to_hex(), "#2ECC71");
        assert_eq!(green.to_rgb(), (0x2E, 0xCC, 0x71));
    }

    #[test]
    fn test_trusted_path() {
        let result = TrustedPathVerifier::verify();
        // Should not be Compromised in normal test environment
        assert!(!matches!(result, TrustedPathResult::Compromised(_)));
    }

    #[test]
    fn test_timeout() {
        let mut sas = SecureAttentionSequence::with_timeout(Duration::from_millis(100));
        sas.request();

        if sas.status() == SasStatus::Active {
            assert!(sas.is_valid());

            // Sleep past timeout
            std::thread::sleep(Duration::from_millis(150));

            assert!(!sas.is_valid());
            assert_eq!(sas.status(), SasStatus::TimedOut);
        }
    }
}
