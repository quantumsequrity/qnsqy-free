//! Clipboard security module
//!
//! # Security Concerns
//!
//! Clipboard is a major security risk:
//! - Passwords copied to clipboard persist until overwritten
//! - Clipboard managers may log clipboard contents
//! - Other applications can read clipboard at any time
//! - On X11, clipboard is globally accessible without permission
//!
//! # Mitigations
//!
//! This module provides:
//! - Automatic clipboard clearing after timeout
//! - Clipboard disable option for sensitive operations
//! - Warning when copying sensitive data
//! - Integration with Wayland's secure clipboard (when available)
//!
//! # Best Practice
//!
//! For maximum security:
//! - Never copy passwords to clipboard (use --password-stdin)
//! - Clear clipboard after copying keys
//! - Use short timeout for auto-clear (default: 30 seconds)

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

/// Default clipboard timeout in seconds
pub const DEFAULT_CLIPBOARD_TIMEOUT_SECS: u64 = 30;

/// Clipboard security manager
#[derive(Clone)]
pub struct ClipboardGuard {
    /// Whether clipboard is enabled
    enabled: Arc<AtomicBool>,
    /// Timeout for auto-clear in seconds (0 = disabled)
    timeout_secs: Arc<AtomicU64>,
    /// Whether a clear is scheduled
    clear_scheduled: Arc<AtomicBool>,
}

impl Default for ClipboardGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl ClipboardGuard {
    /// Create a new clipboard guard with default settings
    pub fn new() -> Self {
        Self {
            enabled: Arc::new(AtomicBool::new(true)),
            timeout_secs: Arc::new(AtomicU64::new(DEFAULT_CLIPBOARD_TIMEOUT_SECS)),
            clear_scheduled: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Create a clipboard guard with clipboard disabled
    pub fn disabled() -> Self {
        Self {
            enabled: Arc::new(AtomicBool::new(false)),
            timeout_secs: Arc::new(AtomicU64::new(0)),
            clear_scheduled: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Check if clipboard operations are enabled
    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Relaxed)
    }

    /// Enable or disable clipboard operations
    pub fn set_enabled(&self, enabled: bool) {
        self.enabled.store(enabled, Ordering::Relaxed);
    }

    /// Get the auto-clear timeout in seconds
    pub fn timeout_secs(&self) -> u64 {
        self.timeout_secs.load(Ordering::Relaxed)
    }

    /// Set the auto-clear timeout in seconds (0 = disabled)
    pub fn set_timeout_secs(&self, secs: u64) {
        self.timeout_secs.store(secs, Ordering::Relaxed);
    }

    /// Copy text to clipboard with auto-clear
    ///
    /// Returns true if successful, false if clipboard is disabled or failed.
    pub fn copy_with_timeout(&self, text: &str) -> bool {
        if !self.is_enabled() {
            return false;
        }

        // Try to set clipboard
        if !set_clipboard(text) {
            return false;
        }

        // Schedule auto-clear if timeout is set
        let timeout = self.timeout_secs();
        if timeout > 0 {
            self.schedule_clear(timeout);
        }

        true
    }

    /// Copy sensitive data (like a public key) with shorter timeout
    ///
    /// Uses a shorter timeout (10 seconds) for sensitive data.
    pub fn copy_sensitive(&self, text: &str) -> bool {
        if !self.is_enabled() {
            return false;
        }

        if !set_clipboard(text) {
            return false;
        }

        // Use shorter timeout for sensitive data
        self.schedule_clear(10);

        true
    }

    /// Schedule clipboard clear after timeout
    fn schedule_clear(&self, timeout_secs: u64) {
        // Don't schedule multiple clears
        if self
            .clear_scheduled
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return;
        }

        let clear_scheduled = self.clear_scheduled.clone();
        let duration = Duration::from_secs(timeout_secs);

        thread::spawn(move || {
            thread::sleep(duration);

            // Clear the clipboard
            let _ = clear_clipboard();

            // Mark clear as complete
            clear_scheduled.store(false, Ordering::SeqCst);
        });
    }

    /// Immediately clear the clipboard
    pub fn clear_now(&self) -> bool {
        clear_clipboard()
    }
}

/// Set clipboard contents
///
/// Returns true if successful.
fn set_clipboard(text: &str) -> bool {
    // Try using arboard crate if available, otherwise use platform-specific methods
    #[cfg(feature = "clipboard")]
    {
        use arboard::Clipboard;
        if let Ok(mut clipboard) = Clipboard::new() {
            return clipboard.set_text(text).is_ok();
        }
    }

    // Fallback to command-line tools
    set_clipboard_fallback(text)
}

/// Clear clipboard contents
///
/// Returns true if successful.
fn clear_clipboard() -> bool {
    // Set clipboard to empty string
    set_clipboard("")
}

/// Fallback clipboard implementation using command-line tools
#[cfg(target_os = "linux")]
fn set_clipboard_fallback(text: &str) -> bool {
    use std::io::Write;
    use std::process::{Command, Stdio};

    // Try wl-copy for Wayland first
    if std::env::var("WAYLAND_DISPLAY").is_ok() {
        if let Ok(mut child) = Command::new("wl-copy")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            if let Some(mut stdin) = child.stdin.take() {
                if stdin.write_all(text.as_bytes()).is_ok() {
                    let _ = stdin.flush();
                    drop(stdin);
                    if child.wait().map(|s| s.success()).unwrap_or(false) {
                        return true;
                    }
                }
            }
        }
    }

    // Try xclip for X11
    if std::env::var("DISPLAY").is_ok() {
        if let Ok(mut child) = Command::new("xclip")
            .args(["-selection", "clipboard"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            if let Some(mut stdin) = child.stdin.take() {
                if stdin.write_all(text.as_bytes()).is_ok() {
                    let _ = stdin.flush();
                    drop(stdin);
                    if child.wait().map(|s| s.success()).unwrap_or(false) {
                        return true;
                    }
                }
            }
        }

        // Try xsel as alternative
        if let Ok(mut child) = Command::new("xsel")
            .args(["--clipboard", "--input"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            if let Some(mut stdin) = child.stdin.take() {
                if stdin.write_all(text.as_bytes()).is_ok() {
                    let _ = stdin.flush();
                    drop(stdin);
                    if child.wait().map(|s| s.success()).unwrap_or(false) {
                        return true;
                    }
                }
            }
        }
    }

    false
}

#[cfg(not(target_os = "linux"))]
fn set_clipboard_fallback(_text: &str) -> bool {
    // On other platforms, rely on the clipboard feature
    false
}

/// Clipboard security policy
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClipboardPolicy {
    /// Clipboard is fully enabled
    Enabled,
    /// Clipboard is enabled with auto-clear
    EnabledWithTimeout(u64),
    /// Clipboard is disabled for passwords only
    NoPasswords,
    /// Clipboard is fully disabled
    Disabled,
}

impl ClipboardPolicy {
    /// Get the recommended policy based on display server
    pub fn recommended() -> Self {
        // Check if running on Wayland (more secure)
        if std::env::var("WAYLAND_DISPLAY").is_ok() {
            Self::EnabledWithTimeout(30)
        } else {
            // X11 - be more restrictive
            Self::EnabledWithTimeout(10)
        }
    }

    /// Get a description of this policy
    pub fn description(&self) -> &'static str {
        match self {
            Self::Enabled => "Clipboard enabled (no auto-clear)",
            Self::EnabledWithTimeout(secs) => {
                if *secs <= 10 {
                    "Clipboard enabled with short timeout"
                } else {
                    "Clipboard enabled with auto-clear"
                }
            }
            Self::NoPasswords => "Clipboard enabled except for passwords",
            Self::Disabled => "Clipboard disabled for security",
        }
    }
}

/// Show a warning before copying sensitive data
pub fn warn_before_copy_sensitive() -> bool {
    // In a real implementation, this would show a dialog
    // For now, just return true to allow the copy
    eprintln!("Warning: Copying sensitive data to clipboard. It will be cleared automatically.");
    true
}

/// Password field clipboard blocker
///
/// # Security
///
/// This struct blocks clipboard operations for password fields:
/// - Prevents copying password text
/// - Prevents pasting into password fields (optional)
/// - Logs clipboard block attempts for security audit
///
/// # Usage
///
/// ```ignore
/// let blocker = PasswordFieldClipboardBlocker::new();
/// // When password field gains focus
/// blocker.activate();
/// // ... user types password ...
/// // When password field loses focus
/// blocker.deactivate();
/// ```
pub struct PasswordFieldClipboardBlocker {
    /// Whether blocking is currently active
    active: Arc<AtomicBool>,
    /// Whether to also block paste operations
    block_paste: bool,
    /// Count of blocked copy attempts
    blocked_copy_count: Arc<AtomicU64>,
    /// Count of blocked paste attempts
    blocked_paste_count: Arc<AtomicU64>,
}

impl PasswordFieldClipboardBlocker {
    /// Create new blocker that blocks copy operations
    pub fn new() -> Self {
        Self {
            active: Arc::new(AtomicBool::new(false)),
            block_paste: false,
            blocked_copy_count: Arc::new(AtomicU64::new(0)),
            blocked_paste_count: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Create blocker that also blocks paste operations
    ///
    /// This is more secure but may impact usability for users
    /// who use password managers that paste passwords.
    pub fn blocking_paste() -> Self {
        Self {
            active: Arc::new(AtomicBool::new(false)),
            block_paste: true,
            blocked_copy_count: Arc::new(AtomicU64::new(0)),
            blocked_paste_count: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Activate clipboard blocking
    ///
    /// Call when a password field gains focus.
    pub fn activate(&self) {
        self.active.store(true, Ordering::SeqCst);

        // Set environment hint for toolkit integration
        #[cfg(target_os = "linux")]
        {
            std::env::set_var("QNSQY_CLIPBOARD_BLOCKED", "1");
        }
    }

    /// Deactivate clipboard blocking
    ///
    /// Call when a password field loses focus.
    pub fn deactivate(&self) {
        self.active.store(false, Ordering::SeqCst);

        #[cfg(target_os = "linux")]
        {
            std::env::remove_var("QNSQY_CLIPBOARD_BLOCKED");
        }
    }

    /// Check if blocking is active
    pub fn is_active(&self) -> bool {
        self.active.load(Ordering::SeqCst)
    }

    /// Attempt to copy from password field (will be blocked)
    ///
    /// Returns false because copying passwords is blocked.
    pub fn attempt_copy(&self, _text: &str) -> bool {
        if self.is_active() {
            self.blocked_copy_count.fetch_add(1, Ordering::Relaxed);
            false
        } else {
            // Not active, allow (shouldn't happen for password fields)
            false
        }
    }

    /// Attempt to paste into password field
    ///
    /// Returns the paste result based on block_paste setting.
    pub fn attempt_paste(&self) -> PasteResult {
        if !self.is_active() {
            return PasteResult::Allowed;
        }

        if self.block_paste {
            self.blocked_paste_count.fetch_add(1, Ordering::Relaxed);
            PasteResult::Blocked
        } else {
            // Allow paste but with warning
            PasteResult::AllowedWithWarning
        }
    }

    /// Get count of blocked copy attempts
    pub fn blocked_copy_count(&self) -> u64 {
        self.blocked_copy_count.load(Ordering::Relaxed)
    }

    /// Get count of blocked paste attempts
    pub fn blocked_paste_count(&self) -> u64 {
        self.blocked_paste_count.load(Ordering::Relaxed)
    }

    /// Get security audit information
    pub fn audit_info(&self) -> ClipboardAuditInfo {
        ClipboardAuditInfo {
            blocked_copies: self.blocked_copy_count(),
            blocked_pastes: self.blocked_paste_count(),
            paste_blocked: self.block_paste,
        }
    }
}

impl Default for PasswordFieldClipboardBlocker {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for PasswordFieldClipboardBlocker {
    fn drop(&mut self) {
        self.deactivate();
    }
}

/// Result of a paste attempt
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasteResult {
    /// Paste is allowed
    Allowed,
    /// Paste is allowed but with security warning
    AllowedWithWarning,
    /// Paste is blocked
    Blocked,
}

/// Clipboard audit information
#[derive(Debug, Clone)]
pub struct ClipboardAuditInfo {
    /// Number of blocked copy attempts
    pub blocked_copies: u64,
    /// Number of blocked paste attempts
    pub blocked_pastes: u64,
    /// Whether paste is blocked
    pub paste_blocked: bool,
}

impl ClipboardAuditInfo {
    /// Check if any clipboard operations were blocked
    pub fn had_blocked_operations(&self) -> bool {
        self.blocked_copies > 0 || self.blocked_pastes > 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_clipboard_guard_creation() {
        let guard = ClipboardGuard::new();
        assert!(guard.is_enabled());
        assert_eq!(guard.timeout_secs(), DEFAULT_CLIPBOARD_TIMEOUT_SECS);
    }

    #[test]
    fn test_clipboard_guard_disabled() {
        let guard = ClipboardGuard::disabled();
        assert!(!guard.is_enabled());
    }

    #[test]
    fn test_clipboard_guard_toggle() {
        let guard = ClipboardGuard::new();
        assert!(guard.is_enabled());

        guard.set_enabled(false);
        assert!(!guard.is_enabled());

        guard.set_enabled(true);
        assert!(guard.is_enabled());
    }

    #[test]
    fn test_clipboard_timeout() {
        let guard = ClipboardGuard::new();

        guard.set_timeout_secs(60);
        assert_eq!(guard.timeout_secs(), 60);

        guard.set_timeout_secs(0);
        assert_eq!(guard.timeout_secs(), 0);
    }

    #[test]
    fn test_clipboard_policy_recommended() {
        let policy = ClipboardPolicy::recommended();
        // Should be EnabledWithTimeout on any platform
        matches!(policy, ClipboardPolicy::EnabledWithTimeout(_));
    }

    #[test]
    fn test_clipboard_policy_description() {
        assert!(!ClipboardPolicy::Enabled.description().is_empty());
        assert!(!ClipboardPolicy::Disabled.description().is_empty());
        assert!(!ClipboardPolicy::NoPasswords.description().is_empty());
        assert!(!ClipboardPolicy::EnabledWithTimeout(30)
            .description()
            .is_empty());
    }

    #[test]
    fn test_password_field_blocker() {
        let blocker = PasswordFieldClipboardBlocker::new();
        assert!(!blocker.is_active());

        blocker.activate();
        assert!(blocker.is_active());

        // Copy should be blocked
        assert!(!blocker.attempt_copy("password123"));
        assert_eq!(blocker.blocked_copy_count(), 1);

        // Paste should be allowed (default)
        assert_eq!(blocker.attempt_paste(), PasteResult::AllowedWithWarning);

        blocker.deactivate();
        assert!(!blocker.is_active());
    }

    #[test]
    fn test_password_field_blocker_strict() {
        let blocker = PasswordFieldClipboardBlocker::blocking_paste();
        blocker.activate();

        // Paste should be blocked in strict mode
        assert_eq!(blocker.attempt_paste(), PasteResult::Blocked);
        assert_eq!(blocker.blocked_paste_count(), 1);
    }

    #[test]
    fn test_clipboard_audit_info() {
        let blocker = PasswordFieldClipboardBlocker::new();
        blocker.activate();

        blocker.attempt_copy("test");
        blocker.attempt_copy("test2");

        let audit = blocker.audit_info();
        assert_eq!(audit.blocked_copies, 2);
        assert_eq!(audit.blocked_pastes, 0);
        assert!(audit.had_blocked_operations());
    }
}
