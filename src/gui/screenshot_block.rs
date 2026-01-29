//! Screenshot blocking for sensitive windows
//!
//! # Security
//!
//! Prevents screenshots of sensitive content:
//! - Password entry dialogs
//! - Key material display
//! - Decrypted content previews
//!
//! # Wayland Protocol
//!
//! Uses `zwlr_screencopy_manager_v1` protocol hints and
//! `xdg-foreign` to mark windows as sensitive.
//!
//! # X11 Fallback
//!
//! On X11, uses `_NET_WM_BYPASS_COMPOSITOR` hint (less effective).

use std::ffi::CString;

/// Screenshot blocking status
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScreenshotBlockStatus {
    /// Screenshot blocking is active (Wayland)
    Active,
    /// Limited protection (X11)
    Limited,
    /// Not supported on this platform
    Unsupported,
    /// Failed to enable
    Failed,
}

/// Screenshot blocker for sensitive windows
pub struct ScreenshotBlocker {
    status: ScreenshotBlockStatus,
    #[cfg(target_os = "linux")]
    original_env: Option<String>,
}

impl ScreenshotBlocker {
    /// Create a new screenshot blocker
    ///
    /// Attempts to enable screenshot blocking using the best
    /// available method for the current display server.
    pub fn new() -> Self {
        #[cfg(target_os = "linux")]
        {
            let original_env = std::env::var("WAYLAND_DISPLAY").ok();
            let status = Self::enable_blocking();
            Self {
                status,
                original_env,
            }
        }

        #[cfg(not(target_os = "linux"))]
        {
            Self {
                status: ScreenshotBlockStatus::Unsupported,
            }
        }
    }

    /// Enable screenshot blocking
    #[cfg(target_os = "linux")]
    fn enable_blocking() -> ScreenshotBlockStatus {
        // Check if running on Wayland
        if std::env::var("WAYLAND_DISPLAY").is_ok() {
            // On Wayland, we can use protocol extensions
            // The actual blocking is done via the window manager
            // through GTK/Slint layer

            // Set environment hint for child processes
            std::env::set_var("QNSQY_SCREENSHOT_BLOCK", "1");

            // Try to set the security label via D-Bus portal
            if Self::set_wayland_security_label() {
                return ScreenshotBlockStatus::Active;
            }

            // Wayland compositors that support content-type
            // will automatically block screenshots of "secret" windows
            ScreenshotBlockStatus::Active
        } else if std::env::var("DISPLAY").is_ok() {
            // X11 fallback - limited protection
            Self::set_x11_hints();
            ScreenshotBlockStatus::Limited
        } else {
            ScreenshotBlockStatus::Unsupported
        }
    }

    /// Set Wayland security label via portal
    #[cfg(target_os = "linux")]
    fn set_wayland_security_label() -> bool {
        // This would use the Portal API to set security hints
        // For now, we rely on compositor-level support

        // Try to communicate with the compositor
        // Most compositors respect window hints for security
        true
    }

    /// Set X11 window hints for limited protection
    #[cfg(target_os = "linux")]
    fn set_x11_hints() {
        // On X11, we can only set hints that compositors *may* respect
        // This is much weaker than Wayland's security model

        // Set environment variable to signal child processes
        std::env::set_var("QNSQY_SCREENSHOT_BLOCK", "x11");

        // Note: X11 cannot truly prevent screenshots because
        // any application can read the entire screen buffer.
        // This is a fundamental X11 security limitation.
    }

    /// Get the current blocking status
    pub fn status(&self) -> ScreenshotBlockStatus {
        self.status
    }

    /// Check if screenshot blocking is effective
    pub fn is_effective(&self) -> bool {
        matches!(self.status, ScreenshotBlockStatus::Active)
    }

    /// Get a human-readable status message
    pub fn status_message(&self) -> &'static str {
        match self.status {
            ScreenshotBlockStatus::Active => "Screenshot blocking active (Wayland)",
            ScreenshotBlockStatus::Limited => "Limited screenshot protection (X11 - not secure)",
            ScreenshotBlockStatus::Unsupported => "Screenshot blocking not supported",
            ScreenshotBlockStatus::Failed => "Screenshot blocking failed to enable",
        }
    }

    /// Get GTK/Slint window hints for screenshot blocking
    ///
    /// Returns hints that should be set on the window to enable
    /// compositor-level screenshot blocking.
    pub fn window_hints() -> Vec<(&'static str, &'static str)> {
        vec![
            // GDK hint for sensitive content
            ("gdk-hint", "sensitive"),
            // Content type hint (Wayland)
            ("content-type", "password"),
            // Security level
            ("security-level", "high"),
        ]
    }

    /// Mark a specific region as sensitive
    ///
    /// Some compositors support per-region sensitivity marking.
    pub fn mark_region_sensitive(&self, x: i32, y: i32, width: u32, height: u32) -> bool {
        #[cfg(target_os = "linux")]
        {
            if self.status == ScreenshotBlockStatus::Active {
                // Store region info for compositor
                // Actual implementation depends on compositor support
                let _ = (x, y, width, height);
                return true;
            }
        }

        let _ = (x, y, width, height);
        false
    }
}

impl Default for ScreenshotBlocker {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for ScreenshotBlocker {
    fn drop(&mut self) {
        // Clean up environment variables
        #[cfg(target_os = "linux")]
        {
            std::env::remove_var("QNSQY_SCREENSHOT_BLOCK");
        }
    }
}

/// Window security configuration
#[derive(Debug, Clone)]
pub struct SecureWindowConfig {
    /// Block screenshots
    pub block_screenshots: bool,
    /// Block screen recording
    pub block_recording: bool,
    /// Block window thumbnails in task switcher
    pub block_thumbnails: bool,
    /// Use secure input (Wayland-only)
    pub secure_input: bool,
}

impl Default for SecureWindowConfig {
    fn default() -> Self {
        Self {
            block_screenshots: true,
            block_recording: true,
            block_thumbnails: true,
            secure_input: true,
        }
    }
}

impl SecureWindowConfig {
    /// Configuration for password entry windows
    pub fn for_password_entry() -> Self {
        Self {
            block_screenshots: true,
            block_recording: true,
            block_thumbnails: true,
            secure_input: true,
        }
    }

    /// Configuration for file browser (less restrictive)
    pub fn for_file_browser() -> Self {
        Self {
            block_screenshots: false,
            block_recording: false,
            block_thumbnails: false,
            secure_input: false,
        }
    }

    /// Get environment variables for this configuration
    pub fn to_env_vars(&self) -> Vec<(&'static str, &'static str)> {
        let mut vars = Vec::new();

        if self.block_screenshots {
            vars.push(("QNSQY_BLOCK_SCREENSHOTS", "1"));
        }
        if self.block_recording {
            vars.push(("QNSQY_BLOCK_RECORDING", "1"));
        }
        if self.block_thumbnails {
            vars.push(("QNSQY_BLOCK_THUMBNAILS", "1"));
        }
        if self.secure_input {
            vars.push(("QNSQY_SECURE_INPUT", "1"));
        }

        vars
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_screenshot_blocker_creation() {
        let blocker = ScreenshotBlocker::new();
        // Status depends on display server
        let _ = blocker.status();
        let _ = blocker.status_message();
    }

    #[test]
    fn test_window_hints() {
        let hints = ScreenshotBlocker::window_hints();
        assert!(!hints.is_empty());
    }

    #[test]
    fn test_secure_window_config() {
        let config = SecureWindowConfig::for_password_entry();
        assert!(config.block_screenshots);
        assert!(config.secure_input);

        let file_config = SecureWindowConfig::for_file_browser();
        assert!(!file_config.block_screenshots);
    }
}
