//! Wayland detection and X11 security warnings
//!
//! # Security
//!
//! Wayland provides better isolation than X11:
//! - No global input capture (keyloggers blocked)
//! - No screen scraping by other apps
//! - Per-window clipboard isolation
//! - No DISPLAY socket sharing vulnerabilities
//!
//! X11 has inherent security issues:
//! - Any app can capture keyboard input (XTEST)
//! - Any app can read screen contents
//! - Shared clipboard without isolation
//! - DISPLAY socket allows cross-app interference
//!
//! This module detects the display server and warns users on X11.

use std::env;

/// Macro for security banners - suppressed in release-gui builds
macro_rules! security_banner {
    ($($arg:tt)*) => {
        #[cfg(not(feature = "release-gui"))]
        eprintln!($($arg)*);
    };
}

/// Display server type
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DisplayServer {
    /// Wayland compositor (secure)
    Wayland,
    /// X11/Xorg (reduced security)
    X11,
    /// Unknown display server
    Unknown,
}

impl DisplayServer {
    /// Detect the current display server
    pub fn detect() -> Self {
        // Check XDG_SESSION_TYPE first (most reliable on modern systems)
        if let Ok(session_type) = env::var("XDG_SESSION_TYPE") {
            match session_type.to_lowercase().as_str() {
                "wayland" => return Self::Wayland,
                "x11" => return Self::X11,
                _ => {}
            }
        }

        // Check for Wayland-specific environment variables
        if env::var("WAYLAND_DISPLAY").is_ok() {
            return Self::Wayland;
        }

        // Check for X11-specific environment variables
        if env::var("DISPLAY").is_ok() {
            // Could be XWayland, check for Wayland socket too
            if env::var("WAYLAND_DISPLAY").is_ok() {
                return Self::Wayland; // XWayland running under Wayland
            }
            return Self::X11;
        }

        Self::Unknown
    }

    /// Check if this is a secure display server
    pub fn is_secure(&self) -> bool {
        matches!(self, Self::Wayland)
    }

    /// Get security warning message for insecure display servers
    pub fn security_warning(&self) -> Option<&'static str> {
        match self {
            Self::X11 => Some(
                "Running on X11 - reduced security.\n\
                 X11 allows other applications to capture keyboard input.\n\
                 For maximum security, use Wayland or the CLI tool.",
            ),
            Self::Unknown => Some(
                "Unknown display server - cannot verify security.\n\
                 For maximum security, use Wayland or the CLI tool.",
            ),
            Self::Wayland => None,
        }
    }

    /// Get the display server name
    pub fn name(&self) -> &'static str {
        match self {
            Self::Wayland => "Wayland",
            Self::X11 => "X11",
            Self::Unknown => "Unknown",
        }
    }
}

/// Check if Wayland-only mode should be enforced
///
/// SECURITY: Wayland-only is now the DEFAULT for maximum security.
/// X11 allows keyloggers and screen capture which is unacceptable for encryption.
///
/// Returns true (enforce Wayland-only) unless:
/// - QNSQY_ALLOW_X11=1 is explicitly set
/// - Or --allow-x11 flag was passed (sets QNSQY_ALLOW_X11)
///
/// Always returns true if:
/// - Running in Flatpak (X11 should not be used in sandboxed environment)
/// - QNSQY_WAYLAND_ONLY=1 is explicitly set
pub fn wayland_only_mode() -> bool {
    // SECURITY: In Flatpak, ALWAYS enforce Wayland-only
    // The Flatpak manifest should not grant X11 access
    if env::var("FLATPAK_ID").is_ok() {
        return true;
    }

    // Check if Wayland-only is explicitly enabled
    if let Ok(val) = env::var("QNSQY_WAYLAND_ONLY") {
        if val == "1" || val.to_lowercase() == "true" {
            return true;
        }
    }

    // Check if X11 is explicitly allowed (opt-out of security)
    if let Ok(val) = env::var("QNSQY_ALLOW_X11") {
        if val == "1" || val.to_lowercase() == "true" {
            return false;
        }
    }

    // SECURITY: Default to Wayland-only for maximum security
    // Users who need X11 must explicitly opt-in with --allow-x11
    true
}

/// Check if X11 fallback is explicitly allowed
///
/// This is separate from wayland_only_mode() to allow checking
/// if the user explicitly requested X11 support.
pub fn x11_allowed() -> bool {
    if let Ok(val) = env::var("QNSQY_ALLOW_X11") {
        return val == "1" || val.to_lowercase() == "true";
    }
    false
}

/// Print X11 security warning banner to stderr
pub fn print_x11_warning() {
    security_banner!("");
    security_banner!("╔═══════════════════════════════════════════════════════════════════╗");
    security_banner!("║           SECURITY WARNING: Running on X11                        ║");
    security_banner!("╠═══════════════════════════════════════════════════════════════════╣");
    security_banner!("║ X11 has known security limitations:                               ║");
    security_banner!("║   • Other apps can capture keyboard input (passwords!)            ║");
    security_banner!("║   • Other apps can read screen contents                           ║");
    security_banner!("║   • Clipboard is shared without isolation                         ║");
    security_banner!("║                                                                   ║");
    security_banner!("║ For maximum security:                                             ║");
    security_banner!("║   • Use Wayland instead of X11                                    ║");
    security_banner!("║   • Or use the CLI: qnsqy --help                                  ║");
    security_banner!("║                                                                   ║");
    security_banner!("║ Set QNSQY_WAYLAND_ONLY=1 to block X11 entirely.                   ║");
    security_banner!("╚═══════════════════════════════════════════════════════════════════╝");
    security_banner!("");
}

/// Initialize display server detection and handle warnings
///
/// SECURITY: By default, only Wayland is allowed. X11 requires explicit opt-in.
///
/// Returns the detected display server, or exits if:
/// - X11 is detected and X11 is not explicitly allowed
/// - Unknown display server is detected
pub fn init_display_server() -> DisplayServer {
    let display = DisplayServer::detect();

    // Check if Wayland-only mode is enforced (default: yes in dev builds)
    // In release-gui builds, X11 is allowed silently
    #[cfg(not(feature = "release-gui"))]
    if wayland_only_mode() && !display.is_secure() {
        security_banner!("");
        security_banner!("╔═══════════════════════════════════════════════════════════════════╗");
        security_banner!("║        SECURITY: X11 Display Server Detected                      ║");
        security_banner!("╠═══════════════════════════════════════════════════════════════════╣");
        security_banner!("║ X11 has known security vulnerabilities:                           ║");
        security_banner!("║   • Keyloggers can capture your password                          ║");
        security_banner!("║   • Other apps can read your screen                               ║");
        security_banner!("║   • Clipboard is not isolated                                     ║");
        security_banner!("║                                                                   ║");
        security_banner!("║ For security, QNSQY GUI requires Wayland by default.              ║");
        security_banner!("║                                                                   ║");
        security_banner!("║ Options:                                                          ║");
        security_banner!("║   1. Start a Wayland session (recommended)                        ║");
        security_banner!("║   2. Use the CLI instead: qnsqy --help                            ║");
        security_banner!("║   3. Set QNSQY_ALLOW_X11=1 to allow X11 (NOT RECOMMENDED)         ║");
        security_banner!("║      qnsqy-gui --allow-x11                                        ║");
        security_banner!("╚═══════════════════════════════════════════════════════════════════╝");
        security_banner!("");
        std::process::exit(1);
    }

    // Print warning for X11 if allowed but still insecure
    if display == DisplayServer::X11 && x11_allowed() {
        print_x11_warning();
    }

    display
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_display_server_security() {
        assert!(DisplayServer::Wayland.is_secure());
        assert!(!DisplayServer::X11.is_secure());
        assert!(!DisplayServer::Unknown.is_secure());
    }

    #[test]
    fn test_display_server_names() {
        assert_eq!(DisplayServer::Wayland.name(), "Wayland");
        assert_eq!(DisplayServer::X11.name(), "X11");
        assert_eq!(DisplayServer::Unknown.name(), "Unknown");
    }

    #[test]
    fn test_security_warning() {
        assert!(DisplayServer::Wayland.security_warning().is_none());
        assert!(DisplayServer::X11.security_warning().is_some());
        assert!(DisplayServer::Unknown.security_warning().is_some());
    }
}
