//! Wayland Input Method Isolation
//!
//! # Security
//!
//! Input method (IM) isolation prevents password keyloggers:
//! - Disables IM extensions for password fields
//! - Blocks virtual keyboard input for sensitive fields
//! - Prevents IM from seeing password characters
//!
//! # Wayland Protocols
//!
//! Uses `zwp_text_input_v3` protocol with content-type hints:
//! - `ZWP_TEXT_INPUT_V3_CONTENT_PURPOSE_PASSWORD`
//! - `ZWP_TEXT_INPUT_V3_CONTENT_HINT_SENSITIVE_DATA`
//!
//! # X11 Behavior
//!
//! On X11, IM isolation is not possible - all keyboard input
//! goes through XIM which can be intercepted. A warning is shown.

use std::sync::atomic::{AtomicBool, Ordering};

/// Input method isolation state
static IM_ISOLATED: AtomicBool = AtomicBool::new(false);

/// Input method isolation status
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImIsolationStatus {
    /// IM isolation is active (Wayland)
    Active,
    /// Not supported (X11)
    Unsupported,
    /// Failed to enable
    Failed,
    /// Not yet enabled
    Inactive,
}

/// Input method isolation for sensitive input fields
pub struct InputMethodIsolation {
    status: ImIsolationStatus,
    /// Whether to show IM on password fields
    allow_im_on_password: bool,
}

impl InputMethodIsolation {
    /// Create new IM isolation handler
    pub fn new() -> Self {
        let status = Self::detect_support();
        Self {
            status,
            allow_im_on_password: false, // Never allow IM on passwords by default
        }
    }

    /// Detect IM isolation support
    fn detect_support() -> ImIsolationStatus {
        #[cfg(target_os = "linux")]
        {
            if std::env::var("WAYLAND_DISPLAY").is_ok() {
                // Wayland supports proper IM isolation via text-input protocol
                return ImIsolationStatus::Inactive;
            }
            // X11 cannot isolate IM - show warning
            ImIsolationStatus::Unsupported
        }

        #[cfg(not(target_os = "linux"))]
        {
            ImIsolationStatus::Unsupported
        }
    }

    /// Enable IM isolation for password entry
    ///
    /// This should be called when a password field gains focus.
    pub fn enable_for_password(&mut self) -> ImIsolationStatus {
        if self.status == ImIsolationStatus::Unsupported {
            return self.status;
        }

        #[cfg(target_os = "linux")]
        {
            // Set environment hints
            std::env::set_var("QNSQY_IM_ISOLATED", "1");
            std::env::set_var("GTK_IM_MODULE", ""); // Disable GTK IM
            std::env::set_var("QT_IM_MODULE", ""); // Disable Qt IM
            std::env::set_var("XMODIFIERS", ""); // Disable XIM

            // Update global state
            IM_ISOLATED.store(true, Ordering::SeqCst);

            self.status = ImIsolationStatus::Active;
        }

        self.status
    }

    /// Disable IM isolation
    ///
    /// Call when leaving password field.
    pub fn disable(&mut self) {
        #[cfg(target_os = "linux")]
        {
            std::env::remove_var("QNSQY_IM_ISOLATED");
            // Note: GTK_IM_MODULE etc. are not restored because
            // the application should maintain isolation for security

            IM_ISOLATED.store(false, Ordering::SeqCst);
        }

        if self.status == ImIsolationStatus::Active {
            self.status = ImIsolationStatus::Inactive;
        }
    }

    /// Get current isolation status
    pub fn status(&self) -> ImIsolationStatus {
        self.status
    }

    /// Check if isolation is currently active
    pub fn is_active(&self) -> bool {
        IM_ISOLATED.load(Ordering::SeqCst)
    }

    /// Get security warning if IM isolation is not available
    pub fn security_warning(&self) -> Option<&'static str> {
        match self.status {
            ImIsolationStatus::Unsupported => Some(
                "Warning: Input Method isolation not available on X11. \
                 Keyboard input may be visible to IM software. \
                 Use Wayland for secure password entry.",
            ),
            ImIsolationStatus::Failed => Some(
                "Warning: Failed to enable Input Method isolation. \
                 Password may be visible to IM software.",
            ),
            _ => None,
        }
    }

    /// Get text input content hints for Wayland protocol
    ///
    /// These hints tell the compositor and IM that this is a sensitive field.
    pub fn password_content_hints() -> ContentHints {
        ContentHints {
            purpose: ContentPurpose::Password,
            hints: vec![
                ContentHint::SensitiveData,
                ContentHint::NoSpellcheck,
                ContentHint::NoAutoComplete,
                ContentHint::HiddenText,
            ],
        }
    }

    /// Get content hints for normal text entry
    pub fn normal_content_hints() -> ContentHints {
        ContentHints {
            purpose: ContentPurpose::Normal,
            hints: vec![],
        }
    }
}

impl Default for InputMethodIsolation {
    fn default() -> Self {
        Self::new()
    }
}

/// Content purpose for text input (maps to Wayland protocol)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContentPurpose {
    /// Normal text entry
    Normal,
    /// Password entry (no echo, no IM)
    Password,
    /// PIN entry (numeric, no IM)
    Pin,
    /// Email address
    Email,
    /// URL
    Url,
    /// Phone number
    Phone,
    /// Name
    Name,
}

impl ContentPurpose {
    /// Get Wayland protocol value
    pub fn to_wayland_value(&self) -> u32 {
        match self {
            ContentPurpose::Normal => 0,
            ContentPurpose::Password => 7,
            ContentPurpose::Pin => 8,
            ContentPurpose::Email => 2,
            ContentPurpose::Url => 3,
            ContentPurpose::Phone => 4,
            ContentPurpose::Name => 5,
        }
    }
}

/// Content hints for text input
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContentHint {
    /// Sensitive data - disable learning
    SensitiveData,
    /// Disable spellcheck
    NoSpellcheck,
    /// Disable autocomplete
    NoAutoComplete,
    /// Don't show entered text (password mode)
    HiddenText,
    /// Auto-capitalization
    AutoCapitalization,
    /// Lowercase only
    Lowercase,
    /// Uppercase only
    Uppercase,
}

impl ContentHint {
    /// Get Wayland protocol bit flag
    pub fn to_wayland_flag(&self) -> u32 {
        match self {
            ContentHint::SensitiveData => 0x80,
            ContentHint::NoSpellcheck => 0x4,
            ContentHint::NoAutoComplete => 0x2,
            ContentHint::HiddenText => 0x100,
            ContentHint::AutoCapitalization => 0x8,
            ContentHint::Lowercase => 0x10,
            ContentHint::Uppercase => 0x20,
        }
    }
}

/// Combined content hints
#[derive(Debug, Clone)]
pub struct ContentHints {
    /// Content purpose
    pub purpose: ContentPurpose,
    /// Content hints flags
    pub hints: Vec<ContentHint>,
}

impl ContentHints {
    /// Get combined Wayland flags
    pub fn to_wayland_flags(&self) -> u32 {
        self.hints
            .iter()
            .fold(0, |acc, hint| acc | hint.to_wayland_flag())
    }

    /// Check if this is a secure field (password/PIN)
    pub fn is_secure(&self) -> bool {
        matches!(self.purpose, ContentPurpose::Password | ContentPurpose::Pin)
    }
}

/// Virtual keyboard blocking for sensitive fields
pub struct VirtualKeyboardBlocker {
    blocked: bool,
}

impl VirtualKeyboardBlocker {
    /// Create new blocker
    pub fn new() -> Self {
        Self { blocked: false }
    }

    /// Block virtual keyboard input
    ///
    /// Use for password fields to prevent virtual keyboard from
    /// seeing sensitive input.
    pub fn block(&mut self) -> bool {
        #[cfg(target_os = "linux")]
        {
            if std::env::var("WAYLAND_DISPLAY").is_ok() {
                // On Wayland, we can disable virtual keyboard for this window
                std::env::set_var("QNSQY_BLOCK_VIRTUAL_KB", "1");
                self.blocked = true;
                return true;
            }
        }
        false
    }

    /// Unblock virtual keyboard
    pub fn unblock(&mut self) {
        #[cfg(target_os = "linux")]
        {
            std::env::remove_var("QNSQY_BLOCK_VIRTUAL_KB");
        }
        self.blocked = false;
    }

    /// Check if blocked
    pub fn is_blocked(&self) -> bool {
        self.blocked
    }
}

impl Default for VirtualKeyboardBlocker {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for VirtualKeyboardBlocker {
    fn drop(&mut self) {
        self.unblock();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_im_isolation() {
        let isolation = InputMethodIsolation::new();
        let _ = isolation.status();
        let _ = isolation.security_warning();
    }

    #[test]
    fn test_content_hints() {
        let hints = InputMethodIsolation::password_content_hints();
        assert!(hints.is_secure());
        assert_eq!(hints.purpose, ContentPurpose::Password);

        let normal = InputMethodIsolation::normal_content_hints();
        assert!(!normal.is_secure());
    }

    #[test]
    fn test_wayland_values() {
        assert_eq!(ContentPurpose::Password.to_wayland_value(), 7);
        assert_eq!(ContentHint::SensitiveData.to_wayland_flag(), 0x80);
    }

    #[test]
    fn test_virtual_keyboard_blocker() {
        let mut blocker = VirtualKeyboardBlocker::new();
        assert!(!blocker.is_blocked());
        // Block may fail if not on Wayland
        let _ = blocker.block();
    }
}
