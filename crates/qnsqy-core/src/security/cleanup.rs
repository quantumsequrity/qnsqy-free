//! Cleanup utilities for secure file handling
//!
//! Provides RAII guards for temporary files that are securely deleted on drop.

use std::fs::File;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use crate::{Error, Result};

/// Guard that deletes a temporary file on drop
///
/// # Security
///
/// - Attempts to overwrite file with zeros before deletion
/// - Falls back to regular deletion if overwrite fails
/// - Logs errors but doesn't panic
pub struct TempFileGuard {
    path: PathBuf,
    delete_on_drop: bool,
}

impl TempFileGuard {
    /// Create a new guard for a temporary file
    pub fn new<P: AsRef<Path>>(path: P) -> Self {
        Self {
            path: path.as_ref().to_path_buf(),
            delete_on_drop: true,
        }
    }

    /// Get the path to the temporary file
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Disable deletion on drop (file will be kept)
    pub fn keep(&mut self) {
        self.delete_on_drop = false;
    }

    /// Force cleanup now
    ///
    /// # Errors
    ///
    /// Returns an error if secure deletion fails. Errors are also logged
    /// to stderr as warnings.
    pub fn cleanup(&mut self) -> Result<()> {
        if self.delete_on_drop {
            let result = secure_delete(&self.path);
            self.delete_on_drop = false;
            result
        } else {
            Ok(())
        }
    }

    /// Commit the file (rename to final destination and disable deletion)
    ///
    /// Used when encryption is successful and temp file should become output.
    pub fn commit(mut self) -> std::io::Result<()> {
        self.delete_on_drop = false;
        Ok(())
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if self.delete_on_drop {
            // Use best-effort version since Drop cannot propagate errors.
            // Warnings are still logged to stderr.
            secure_delete_best_effort(&self.path);
        }
    }
}

/// Securely delete a file
///
/// Attempts to:
/// 1. Overwrite with zeros
/// 2. Sync to disk
/// 3. Delete the file
///
/// # Errors
///
/// Returns an error if any step fails. Each failure is logged as a warning.
/// This ensures callers are aware of security-relevant failures rather than
/// silently continuing with potentially incomplete secure deletion.
pub fn secure_delete(path: &Path) -> Result<()> {
    let mut errors: Vec<String> = Vec::new();

    // Try to overwrite with zeros
    match std::fs::metadata(path) {
        Ok(metadata) => {
            let size = metadata.len();
            if size > 0 {
                match File::options().write(true).open(path) {
                    Ok(mut file) => {
                        let zeros = vec![0u8; (size.min(1024 * 1024)) as usize];
                        let mut remaining = size;
                        while remaining > 0 {
                            let chunk = (remaining.min(zeros.len() as u64)) as usize;
                            if let Err(e) = file.write_all(&zeros[..chunk]) {
                                let msg = format!(
                                    "WARNING: Failed to overwrite file '{}' with zeros: {}",
                                    path.display(),
                                    e
                                );
                                eprintln!("{}", msg);
                                errors.push(msg);
                                break;
                            }
                            remaining = remaining.saturating_sub(chunk as u64);
                        }
                        if let Err(e) = file.sync_all() {
                            let msg = format!(
                                "WARNING: Failed to sync file '{}' after overwrite: {}",
                                path.display(),
                                e
                            );
                            eprintln!("{}", msg);
                            errors.push(msg);
                        }
                    }
                    Err(e) => {
                        let msg = format!(
                            "WARNING: Failed to open file '{}' for secure overwrite: {}",
                            path.display(),
                            e
                        );
                        eprintln!("{}", msg);
                        errors.push(msg);
                    }
                }
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            // File doesn't exist, nothing to delete - this is OK
            return Ok(());
        }
        Err(e) => {
            let msg = format!(
                "WARNING: Failed to get metadata for file '{}': {}",
                path.display(),
                e
            );
            eprintln!("{}", msg);
            errors.push(msg);
        }
    }

    // Delete the file
    if let Err(e) = std::fs::remove_file(path) {
        if e.kind() != io::ErrorKind::NotFound {
            let msg = format!("WARNING: Failed to delete file '{}': {}", path.display(), e);
            eprintln!("{}", msg);
            errors.push(msg);
        }
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(Error::Io(io::Error::new(
            io::ErrorKind::Other,
            format!(
                "Secure delete had {} failure(s): {}",
                errors.len(),
                errors.join("; ")
            ),
        )))
    }
}

/// Securely delete a file, logging warnings but not returning errors
///
/// This is a convenience wrapper for use in Drop implementations where
/// we cannot propagate errors. All failures are logged to stderr.
fn secure_delete_best_effort(path: &Path) {
    let _ = secure_delete(path);
}
