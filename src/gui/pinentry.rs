//! Native pinentry password dialog integration
//!
//! # Security
//!
//! Pinentry provides secure password input:
//! - Runs as separate process (memory isolation)
//! - Uses native secure text entry
//! - Supports hardware token prompts (e.g., GPG smartcard)
//! - Integrates with gpg-agent for credential caching
//!
//! # Usage
//!
//! ```ignore
//! use qnsqy::gui::pinentry::{PinentryDialog, PinentryConfig};
//!
//! let config = PinentryConfig::new()
//!     .title("QNSQY Encryption")
//!     .prompt("Enter password:")
//!     .description("Encrypting file.txt");
//!
//! let password = PinentryDialog::get_password(&config)?;
//! ```

use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};

/// Pinentry configuration
#[derive(Debug, Clone)]
pub struct PinentryConfig {
    /// Window title
    pub title: String,
    /// Main prompt text
    pub prompt: String,
    /// Description text
    pub description: Option<String>,
    /// Error message (for retry)
    pub error: Option<String>,
    /// OK button label
    pub ok_label: Option<String>,
    /// Cancel button label
    pub cancel_label: Option<String>,
    /// Timeout in seconds (0 = no timeout)
    pub timeout: u32,
    /// Allow external password cache
    pub allow_cache: bool,
}

impl Default for PinentryConfig {
    fn default() -> Self {
        Self {
            title: "QNSQY".to_string(),
            prompt: "Password:".to_string(),
            description: None,
            error: None,
            ok_label: None,
            cancel_label: None,
            timeout: 0,
            allow_cache: false, // Disable caching for security
        }
    }
}

impl PinentryConfig {
    /// Create a new configuration
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the window title
    pub fn title(mut self, title: &str) -> Self {
        self.title = title.to_string();
        self
    }

    /// Set the prompt text
    pub fn prompt(mut self, prompt: &str) -> Self {
        self.prompt = prompt.to_string();
        self
    }

    /// Set the description text
    pub fn description(mut self, desc: &str) -> Self {
        self.description = Some(desc.to_string());
        self
    }

    /// Set an error message (for retry prompts)
    pub fn error(mut self, error: &str) -> Self {
        self.error = Some(error.to_string());
        self
    }

    /// Set the OK button label
    pub fn ok_label(mut self, label: &str) -> Self {
        self.ok_label = Some(label.to_string());
        self
    }

    /// Set the cancel button label
    pub fn cancel_label(mut self, label: &str) -> Self {
        self.cancel_label = Some(label.to_string());
        self
    }

    /// Set timeout in seconds
    pub fn timeout(mut self, seconds: u32) -> Self {
        self.timeout = seconds;
        self
    }

    /// Configuration for encryption
    pub fn for_encrypt(filename: &str) -> Self {
        Self::new()
            .title("QNSQY - Encrypt")
            .prompt("Enter encryption password:")
            .description(&format!("Encrypting: {}", filename))
    }

    /// Configuration for decryption
    pub fn for_decrypt(filename: &str) -> Self {
        Self::new()
            .title("QNSQY - Decrypt")
            .prompt("Enter decryption password:")
            .description(&format!("Decrypting: {}", filename))
    }

    /// Configuration for password confirmation
    pub fn for_confirm() -> Self {
        Self::new()
            .title("QNSQY - Confirm")
            .prompt("Confirm password:")
            .description("Re-enter password to confirm")
    }
}

/// Pinentry dialog result
#[derive(Debug)]
pub enum PinentryResult {
    /// User entered a password
    Password(String),
    /// User cancelled
    Cancelled,
    /// Error occurred
    Error(String),
}

/// Pinentry dialog
pub struct PinentryDialog;

impl PinentryDialog {
    /// Find the pinentry binary
    fn find_pinentry() -> Option<String> {
        // Check common pinentry locations
        let candidates = [
            "pinentry",        // Generic (may be symlink)
            "pinentry-gnome3", // GNOME
            "pinentry-qt",     // KDE/Qt
            "pinentry-gtk-2",  // GTK2
            "pinentry-curses", // Terminal fallback
            "pinentry-tty",    // TTY fallback
            "/usr/bin/pinentry",
            "/usr/local/bin/pinentry",
        ];

        for candidate in candidates {
            if Command::new("which")
                .arg(candidate)
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false)
            {
                return Some(candidate.to_string());
            }
        }

        None
    }

    /// Check if pinentry is available
    pub fn is_available() -> bool {
        Self::find_pinentry().is_some()
    }

    /// Get password using pinentry
    pub fn get_password(config: &PinentryConfig) -> PinentryResult {
        let pinentry = match Self::find_pinentry() {
            Some(p) => p,
            None => return PinentryResult::Error("pinentry not found".to_string()),
        };

        // Start pinentry process
        let mut child = match Command::new(&pinentry)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
        {
            Ok(c) => c,
            Err(e) => return PinentryResult::Error(format!("Failed to start pinentry: {}", e)),
        };

        let stdin = child.stdin.as_mut().unwrap();
        let stdout = child.stdout.take().unwrap();
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();

        // Helper to read response
        let mut read_response = || -> Result<String, String> {
            line.clear();
            reader.read_line(&mut line).map_err(|e| e.to_string())?;
            Ok(line.trim().to_string())
        };

        // Read initial OK first (before creating send_command closure)
        {
            let initial = read_response();
            if let Err(e) = initial {
                return PinentryResult::Error(e);
            }
        }

        // Helper to send command
        let mut send_command = |cmd: &str| -> Result<String, String> {
            writeln!(stdin, "{}", cmd).map_err(|e| e.to_string())?;
            stdin.flush().map_err(|e| e.to_string())?;
            read_response()
        };

        // Set options
        let _ = send_command(&format!("SETTITLE {}", Self::escape(&config.title)));
        let _ = send_command(&format!("SETPROMPT {}", Self::escape(&config.prompt)));

        if let Some(desc) = &config.description {
            let _ = send_command(&format!("SETDESC {}", Self::escape(desc)));
        }

        if let Some(error) = &config.error {
            let _ = send_command(&format!("SETERROR {}", Self::escape(error)));
        }

        if let Some(ok) = &config.ok_label {
            let _ = send_command(&format!("SETOK {}", Self::escape(ok)));
        }

        if let Some(cancel) = &config.cancel_label {
            let _ = send_command(&format!("SETCANCEL {}", Self::escape(cancel)));
        }

        if config.timeout > 0 {
            let _ = send_command(&format!("SETTIMEOUT {}", config.timeout));
        }

        // Disable caching if requested
        if !config.allow_cache {
            let _ = send_command("OPTION no-global-grab");
        }

        // Request password
        let response = match send_command("GETPIN") {
            Ok(r) => r,
            Err(e) => return PinentryResult::Error(e),
        };

        // Clean up
        let _ = send_command("BYE");
        let _ = child.wait();

        // Parse response
        if response.starts_with("D ") {
            // Password received (hex-encoded or plain)
            let password = response[2..].to_string();
            PinentryResult::Password(Self::unescape(&password))
        } else if response.starts_with("ERR ") {
            if response.contains("cancelled") || response.contains("83886179") {
                PinentryResult::Cancelled
            } else {
                PinentryResult::Error(response[4..].to_string())
            }
        } else if response == "OK" {
            // Empty password
            PinentryResult::Password(String::new())
        } else {
            PinentryResult::Error(format!("Unexpected response: {}", response))
        }
    }

    /// Get password with confirmation (asks twice)
    pub fn get_password_confirmed(config: &PinentryConfig) -> PinentryResult {
        // First password entry
        let password1 = match Self::get_password(config) {
            PinentryResult::Password(p) => p,
            other => return other,
        };

        // Confirmation
        let confirm_config =
            PinentryConfig::for_confirm().description(config.description.as_deref().unwrap_or(""));

        let password2 = match Self::get_password(&confirm_config) {
            PinentryResult::Password(p) => p,
            other => return other,
        };

        // Check match
        if password1 == password2 {
            PinentryResult::Password(password1)
        } else {
            // Retry with error
            let retry_config = config
                .clone()
                .error("Passwords do not match. Please try again.");
            Self::get_password_confirmed(&retry_config)
        }
    }

    /// Escape special characters for pinentry protocol
    fn escape(s: &str) -> String {
        s.replace('%', "%25")
            .replace('\n', "%0A")
            .replace('\r', "%0D")
    }

    /// Unescape pinentry response
    fn unescape(s: &str) -> String {
        let mut result = String::new();
        let mut chars = s.chars().peekable();

        while let Some(c) = chars.next() {
            if c == '%' {
                let hex: String = chars.by_ref().take(2).collect();
                if let Ok(byte) = u8::from_str_radix(&hex, 16) {
                    result.push(byte as char);
                } else {
                    result.push('%');
                    result.push_str(&hex);
                }
            } else {
                result.push(c);
            }
        }

        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_config_builder() {
        let config = PinentryConfig::new()
            .title("Test")
            .prompt("Enter:")
            .description("Description")
            .timeout(30);

        assert_eq!(config.title, "Test");
        assert_eq!(config.prompt, "Enter:");
        assert_eq!(config.description, Some("Description".to_string()));
        assert_eq!(config.timeout, 30);
    }

    #[test]
    fn test_escape() {
        assert_eq!(PinentryDialog::escape("hello"), "hello");
        assert_eq!(PinentryDialog::escape("hello%world"), "hello%25world");
        assert_eq!(PinentryDialog::escape("line1\nline2"), "line1%0Aline2");
    }

    #[test]
    fn test_unescape() {
        assert_eq!(PinentryDialog::unescape("hello"), "hello");
        assert_eq!(PinentryDialog::unescape("hello%25world"), "hello%world");
        assert_eq!(PinentryDialog::unescape("line1%0Aline2"), "line1\nline2");
    }

    #[test]
    fn test_is_available() {
        // Just check it doesn't panic
        let _ = PinentryDialog::is_available();
    }
}
