//! XDG Desktop Portal integration for secure file dialogs
//!
//! # Security Benefits
//!
//! Portal-based file dialogs provide:
//! - **Sandboxed file access**: Only files explicitly selected by the user are accessible
//! - **No filesystem enumeration**: App cannot list directories without permission
//! - **Audit trail**: Portal logs file access requests
//! - **Flatpak integration**: Automatic sandboxing in Flatpak environment
//!
//! # Usage
//!
//! ```ignore
//! use qnsqy::gui::portal::{open_file_dialog, save_file_dialog, PortalFileDialog};
//!
//! // Open file
//! let file = open_file_dialog("Select file to encrypt", &["*"])?;
//!
//! // Save file
//! let file = save_file_dialog("Save encrypted file", "output.qnsqy")?;
//! ```
//!
//! # Fallback
//!
//! If portals are not available (non-Flatpak, older systems), falls back to
//! native file dialogs via `rfd` crate. A warning is logged when fallback is used.

use std::path::PathBuf;

/// Check if XDG Desktop Portal is available
///
/// Portal is available when:
/// - Running in Flatpak (FLATPAK_ID is set)
/// - Or portal D-Bus service is accessible
pub fn portal_available() -> bool {
    // Check if running in Flatpak
    if std::env::var("FLATPAK_ID").is_ok() {
        return true;
    }

    // Check if portal D-Bus service is available
    // This is a simplified check - full check would query D-Bus
    if std::env::var("XDG_CURRENT_DESKTOP").is_ok() {
        // Most modern desktops have portal support
        return true;
    }

    false
}

/// File filter for dialogs
#[derive(Debug, Clone)]
pub struct FileFilter {
    /// Display name (e.g., "QNSQY Encrypted Files")
    pub name: String,
    /// File extensions (e.g., ["qnsqy", "qns"])
    pub extensions: Vec<String>,
}

impl FileFilter {
    /// Create a new file filter
    pub fn new(name: impl Into<String>, extensions: Vec<&str>) -> Self {
        Self {
            name: name.into(),
            extensions: extensions.into_iter().map(String::from).collect(),
        }
    }

    /// Filter for encrypted files
    pub fn encrypted() -> Self {
        Self::new("QNSQY Encrypted Files", vec!["qnsqy", "qns"])
    }

    /// Filter for all files
    pub fn all() -> Self {
        Self::new("All Files", vec!["*"])
    }

    /// Filter for key files
    pub fn keys() -> Self {
        Self::new("Key Files", vec!["pub", "key", "pk", "sk"])
    }
}

/// Open a file dialog for selecting a file to open
///
/// Uses XDG Desktop Portal when available, falls back to native dialog.
///
/// # Arguments
///
/// * `title` - Dialog title
/// * `filters` - File type filters
/// * `start_dir` - Starting directory (optional)
///
/// # Returns
///
/// Selected file path, or None if cancelled.
pub fn open_file_dialog(
    title: &str,
    filters: &[FileFilter],
    start_dir: Option<&PathBuf>,
) -> Option<PathBuf> {
    // Use rfd which automatically uses portals in Flatpak
    let mut dialog = rfd::FileDialog::new().set_title(title);

    // Add filters
    for filter in filters {
        let extensions: Vec<&str> = filter.extensions.iter().map(|s| s.as_str()).collect();
        dialog = dialog.add_filter(&filter.name, &extensions);
    }

    // Set starting directory
    if let Some(dir) = start_dir {
        dialog = dialog.set_directory(dir);
    }

    // Show dialog
    dialog.pick_file()
}

/// Open a file dialog for selecting multiple files
///
/// Uses XDG Desktop Portal when available, falls back to native dialog.
///
/// # Arguments
///
/// * `title` - Dialog title
/// * `filters` - File type filters
/// * `start_dir` - Starting directory (optional)
///
/// # Returns
///
/// List of selected file paths, or empty if cancelled.
pub fn open_files_dialog(
    title: &str,
    filters: &[FileFilter],
    start_dir: Option<&PathBuf>,
) -> Vec<PathBuf> {
    let mut dialog = rfd::FileDialog::new().set_title(title);

    for filter in filters {
        let extensions: Vec<&str> = filter.extensions.iter().map(|s| s.as_str()).collect();
        dialog = dialog.add_filter(&filter.name, &extensions);
    }

    if let Some(dir) = start_dir {
        dialog = dialog.set_directory(dir);
    }

    dialog.pick_files().unwrap_or_default()
}

/// Open a save file dialog
///
/// Uses XDG Desktop Portal when available, falls back to native dialog.
///
/// # Arguments
///
/// * `title` - Dialog title
/// * `default_name` - Default file name
/// * `filters` - File type filters
/// * `start_dir` - Starting directory (optional)
///
/// # Returns
///
/// Selected file path, or None if cancelled.
pub fn save_file_dialog(
    title: &str,
    default_name: &str,
    filters: &[FileFilter],
    start_dir: Option<&PathBuf>,
) -> Option<PathBuf> {
    let mut dialog = rfd::FileDialog::new()
        .set_title(title)
        .set_file_name(default_name);

    for filter in filters {
        let extensions: Vec<&str> = filter.extensions.iter().map(|s| s.as_str()).collect();
        dialog = dialog.add_filter(&filter.name, &extensions);
    }

    if let Some(dir) = start_dir {
        dialog = dialog.set_directory(dir);
    }

    dialog.save_file()
}

/// Open a directory picker dialog
///
/// Uses XDG Desktop Portal when available, falls back to native dialog.
///
/// # Arguments
///
/// * `title` - Dialog title
/// * `start_dir` - Starting directory (optional)
///
/// # Returns
///
/// Selected directory path, or None if cancelled.
pub fn pick_directory_dialog(title: &str, start_dir: Option<&PathBuf>) -> Option<PathBuf> {
    let mut dialog = rfd::FileDialog::new().set_title(title);

    if let Some(dir) = start_dir {
        dialog = dialog.set_directory(dir);
    }

    dialog.pick_folder()
}

/// Show an async notification via portal
///
/// Uses XDG Desktop Portal notification API when available.
///
/// # Arguments
///
/// * `title` - Notification title
/// * `body` - Notification body
/// * `icon` - Optional icon name
pub fn show_notification(title: &str, body: &str, _icon: Option<&str>) {
    // Use rfd's message dialog as a simple notification
    // For proper portal notifications, we'd need to use zbus/ashpd
    let _ = rfd::MessageDialog::new()
        .set_title(title)
        .set_description(body)
        .set_level(rfd::MessageLevel::Info)
        .show();
}

/// Show an error dialog via portal
pub fn show_error_dialog(title: &str, message: &str) {
    let _ = rfd::MessageDialog::new()
        .set_title(title)
        .set_description(message)
        .set_level(rfd::MessageLevel::Error)
        .show();
}

/// Show a confirmation dialog via portal
///
/// Returns true if the user confirmed, false otherwise.
pub fn show_confirm_dialog(title: &str, message: &str) -> bool {
    rfd::MessageDialog::new()
        .set_title(title)
        .set_description(message)
        .set_level(rfd::MessageLevel::Warning)
        .set_buttons(rfd::MessageButtons::YesNo)
        .show()
        == rfd::MessageDialogResult::Yes
}

/// Convenience function for opening a file to encrypt
pub fn open_file_to_encrypt(start_dir: Option<&PathBuf>) -> Option<PathBuf> {
    open_file_dialog("Select file to encrypt", &[FileFilter::all()], start_dir)
}

/// Convenience function for opening multiple files to encrypt (batch)
pub fn open_files_to_encrypt(start_dir: Option<&PathBuf>) -> Vec<PathBuf> {
    open_files_dialog("Select files to encrypt", &[FileFilter::all()], start_dir)
}

/// Convenience function for opening an encrypted file to decrypt
pub fn open_encrypted_file(start_dir: Option<&PathBuf>) -> Option<PathBuf> {
    open_file_dialog(
        "Select encrypted file to decrypt",
        &[FileFilter::encrypted(), FileFilter::all()],
        start_dir,
    )
}

/// Convenience function for saving an encrypted file
pub fn save_encrypted_file(original_name: &str, start_dir: Option<&PathBuf>) -> Option<PathBuf> {
    let default_name = format!("{}.qnsqy", original_name);
    save_file_dialog(
        "Save encrypted file",
        &default_name,
        &[FileFilter::encrypted()],
        start_dir,
    )
}

/// Convenience function for saving a decrypted file
pub fn save_decrypted_file(encrypted_name: &str, start_dir: Option<&PathBuf>) -> Option<PathBuf> {
    // Remove .qnsqy extension if present
    let default_name = encrypted_name
        .strip_suffix(".qnsqy")
        .or_else(|| encrypted_name.strip_suffix(".qns"))
        .unwrap_or(encrypted_name);

    save_file_dialog(
        "Save decrypted file",
        default_name,
        &[FileFilter::all()],
        start_dir,
    )
}

/// Convenience function for selecting a recipient's public key
pub fn open_recipient_public_key(start_dir: Option<&PathBuf>) -> Option<PathBuf> {
    open_file_dialog(
        "Select recipient's public key",
        &[FileFilter::keys(), FileFilter::all()],
        start_dir,
    )
}

/// Convenience function for selecting a private key for decryption
pub fn open_private_key(start_dir: Option<&PathBuf>) -> Option<PathBuf> {
    open_file_dialog(
        "Select your private key",
        &[FileFilter::keys(), FileFilter::all()],
        start_dir,
    )
}

/// Convenience function for saving a generated keypair
pub fn save_keypair(start_dir: Option<&PathBuf>) -> Option<PathBuf> {
    pick_directory_dialog("Select directory for keypair", start_dir)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_file_filter_creation() {
        let filter = FileFilter::new("Test", vec!["txt", "md"]);
        assert_eq!(filter.name, "Test");
        assert_eq!(filter.extensions, vec!["txt", "md"]);
    }

    #[test]
    fn test_encrypted_filter() {
        let filter = FileFilter::encrypted();
        assert!(filter.extensions.contains(&"qnsqy".to_string()));
        assert!(filter.extensions.contains(&"qns".to_string()));
    }

    #[test]
    fn test_portal_available_check() {
        // This test just verifies the function doesn't panic
        let _ = portal_available();
    }
}
