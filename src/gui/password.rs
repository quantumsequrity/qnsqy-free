//! Secure password input handling for GUI
//!
//! # Security
//!
//! - Password is stored in [`SecretVec`] which is zeroized on drop
//! - Password field clears itself after use
//! - No password logging or exposure in error messages
//!
//! # ⚠️ SECURITY WARNING (H-003)
//!
//! **GUI mode has inherent password exposure risks that cannot be fully mitigated:**
//!
//! 1. **Slint Text Buffer** - The Slint UI framework's internal text buffer for
//!    password input fields is **not** securely zeroized. Passwords may persist
//!    in the GUI process memory after use.
//!
//! 2. **Clipboard Risk** - Users may copy/paste passwords, leaving them in clipboard.
//!
//! 3. **Accessibility APIs** - Screen readers and accessibility tools may capture
//!    password field contents.
//!
//! 4. **Memory Forensics** - An attacker with memory access to the GUI process
//!    may be able to recover passwords.
//!
//! ## Mitigation
//!
//! QNSQY uses an IPC architecture to minimize exposure:
//!
//! 1. **Password pipes to CLI subprocess** - Password is immediately piped to CLI stdin
//! 2. **Backend sandboxed** - CLI runs with seccomp/sandbox_init for network blocking
//! 3. **Process isolation** - Crypto keys never enter GUI address space
//! 4. **Brief exposure** - Password is only in Slint buffer during user typing
//! 5. **Buffer overwrite** - Password fields are overwritten with garbage on clear
//!
//! ## Recommendation
//!
//! **For maximum security, use the CLI directly:**
//! ```bash
//! qnsqy encrypt -i file.txt -o file.txt.qs
//! qnsqy decrypt -i file.txt.qs -o file.txt
//! ```
//!
//! The CLI uses secure terminal password input via `rpassword` which:
//! - Disables terminal echo
//! - Provides immediate memory zeroization
//! - Avoids GUI framework buffers entirely
//!
//! **Enterprise users processing sensitive data should use CLI mode exclusively.**
//!
//! See the [module-level documentation](super) for the full IPC architecture diagram.
//!
//! [`SecretVec`]: crate::security::SecretVec

#![allow(dead_code)]

use crate::security::SecretVec;
use std::sync::{Arc, Mutex};

/// Secure password holder
///
/// Holds a password in a secure manner that ensures:
/// - Password is zeroized when dropped
/// - Password can be cleared explicitly
/// - Password is never cloned (only moved)
pub struct SecurePasswordHolder {
    /// The password (None if not yet entered or cleared)
    password: Arc<Mutex<Option<SecretVec>>>,
}

impl SecurePasswordHolder {
    /// Create a new empty password holder
    #[must_use]
    pub fn new() -> Self {
        Self {
            password: Arc::new(Mutex::new(None)),
        }
    }

    /// Set the password
    ///
    /// # Security
    ///
    /// The input String is consumed and its bytes are moved into a SecretVec.
    /// The String's internal buffer is then zeroized before deallocation.
    pub fn set(&self, mut password: String) {
        if let Ok(mut guard) = self.password.lock() {
            // Convert string to bytes for SecretVec
            let bytes = std::mem::take(&mut password).into_bytes();
            *guard = Some(SecretVec::new(bytes));
        }
        // Zeroize the now-empty String's internal buffer (capacity may still hold data)
        // Use safe zeroize instead of unsafe pointer manipulation
        use zeroize::Zeroize;
        password.zeroize();
    }

    /// Take the password (clears the holder)
    pub fn take(&self) -> Option<SecretVec> {
        if let Ok(mut guard) = self.password.lock() {
            guard.take()
        } else {
            None
        }
    }

    /// Check if password is set
    pub fn is_set(&self) -> bool {
        if let Ok(guard) = self.password.lock() {
            guard.is_some()
        } else {
            false
        }
    }

    /// Clear the password
    pub fn clear(&self) {
        if let Ok(mut guard) = self.password.lock() {
            *guard = None;
        }
    }

    /// Get password length (for validation display)
    pub fn len(&self) -> usize {
        if let Ok(guard) = self.password.lock() {
            guard.as_ref().map(|p| p.expose().len()).unwrap_or(0)
        } else {
            0
        }
    }

    /// Check if password is empty
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl Default for SecurePasswordHolder {
    fn default() -> Self {
        Self::new()
    }
}

impl Clone for SecurePasswordHolder {
    fn clone(&self) -> Self {
        // Note: This creates a new holder, NOT a copy of the password
        // The password itself is never cloned for security
        Self {
            password: Arc::clone(&self.password),
        }
    }
}

/// Validate password strength
pub fn validate_password_strength(password: &[u8]) -> PasswordStrength {
    let len = password.len();

    if len == 0 {
        return PasswordStrength::Empty;
    }

    if len < 8 {
        return PasswordStrength::TooShort;
    }

    let has_lower = password.iter().any(|&c| c.is_ascii_lowercase());
    let has_upper = password.iter().any(|&c| c.is_ascii_uppercase());
    let has_digit = password.iter().any(|&c| c.is_ascii_digit());
    let has_special = password.iter().any(|&c| !c.is_ascii_alphanumeric());

    let variety = [has_lower, has_upper, has_digit, has_special]
        .iter()
        .filter(|&&x| x)
        .count();

    match (len, variety) {
        (_, 0..=1) => PasswordStrength::Weak,
        (8..=11, 2) => PasswordStrength::Fair,
        (8..=11, 3..=4) => PasswordStrength::Good,
        (12..=15, 2) => PasswordStrength::Good,
        (12..=15, 3..=4) => PasswordStrength::Strong,
        (16.., _) => PasswordStrength::Strong,
        _ => PasswordStrength::Fair,
    }
}

/// Password strength levels
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasswordStrength {
    /// Password is empty
    Empty,
    /// Password is too short (< 8 chars)
    TooShort,
    /// Password is weak (low variety)
    Weak,
    /// Password is fair
    Fair,
    /// Password is good
    Good,
    /// Password is strong
    Strong,
}

impl PasswordStrength {
    /// Get display text
    #[must_use]
    pub const fn display_text(&self) -> &'static str {
        match self {
            Self::Empty => "",
            Self::TooShort => "Too short",
            Self::Weak => "Weak",
            Self::Fair => "Fair",
            Self::Good => "Good",
            Self::Strong => "Strong",
        }
    }

    /// Get color for display (RGB hex)
    #[must_use]
    pub const fn color(&self) -> &'static str {
        match self {
            Self::Empty => "#808080",
            Self::TooShort => "#FF0000",
            Self::Weak => "#FF6600",
            Self::Fair => "#FFCC00",
            Self::Good => "#66CC00",
            Self::Strong => "#00CC00",
        }
    }

    /// Check if password meets minimum requirements
    #[must_use]
    pub fn is_acceptable(&self) -> bool {
        matches!(self, Self::Fair | Self::Good | Self::Strong)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_password_holder() {
        let holder = SecurePasswordHolder::new();
        assert!(!holder.is_set());
        assert!(holder.is_empty());

        holder.set("test123".to_string());
        assert!(holder.is_set());
        assert!(!holder.is_empty());
        assert_eq!(holder.len(), 7);

        let password = holder.take();
        assert!(password.is_some());
        assert!(!holder.is_set());
    }

    #[test]
    fn test_password_strength() {
        assert_eq!(validate_password_strength(b""), PasswordStrength::Empty);
        assert_eq!(
            validate_password_strength(b"short"),
            PasswordStrength::TooShort
        );
        assert_eq!(
            validate_password_strength(b"password"),
            PasswordStrength::Weak
        );
        assert_eq!(
            validate_password_strength(b"Password1"),
            PasswordStrength::Good
        );
        // 10 chars with 4 varieties is Good (needs 12+ for Strong at that variety)
        assert_eq!(
            validate_password_strength(b"Password1!"),
            PasswordStrength::Good
        );
        // 12+ chars with 3+ varieties is Strong
        assert_eq!(
            validate_password_strength(b"Password123!"),
            PasswordStrength::Strong
        );
        // 16+ chars is always Strong
        assert_eq!(
            validate_password_strength(b"VeryLongPassword123!@#"),
            PasswordStrength::Strong
        );
    }
}
