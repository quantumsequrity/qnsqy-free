//! Temp file cleanup on signal
//!
//! # Security
//!
//! Ensures temp files are cleaned up if the process is interrupted
//! by SIGINT (Ctrl+C) or SIGTERM. This prevents leaving partial
//! encrypted/decrypted data on disk.

use std::path::PathBuf;
use std::sync::{Arc, Mutex, Once};

/// Global list of temp files to clean up on signal
static TEMP_FILES: once_cell::sync::Lazy<Arc<Mutex<Vec<PathBuf>>>> =
    once_cell::sync::Lazy::new(|| Arc::new(Mutex::new(Vec::new())));

/// Signal handler initialization (only runs once)
static INIT: Once = Once::new();

/// Initialize the signal handler
///
/// This should be called early in main() before any temp files are created.
/// It only runs once; subsequent calls are no-ops.
pub fn init_signal_handler() {
    INIT.call_once(|| {
        let files = Arc::clone(&TEMP_FILES);

        if let Err(e) = ctrlc::set_handler(move || {
            // Clean up all registered temp files
            match files.lock() {
                Ok(paths) => {
                    for path in paths.iter() {
                        let _ = std::fs::remove_file(path);
                    }
                }
                Err(poisoned) => {
                    // SECURITY: Mutex poisoned (another thread panicked while holding lock).
                    // Still attempt cleanup using the poisoned guard's data.
                    eprintln!("Warning: Temp file cleanup mutex poisoned, attempting recovery");
                    let paths = poisoned.into_inner();
                    for path in paths.iter() {
                        let _ = std::fs::remove_file(path);
                    }
                }
            }

            // Exit with signal code
            std::process::exit(130); // 128 + SIGINT(2)
        }) {
            #[cfg(debug_assertions)]
            eprintln!("Warning: Could not set signal handler: {}", e);
            let _ = e; // Suppress unused warning in release
        }
    });
}

/// Register a temp file for cleanup on signal
///
/// The file will be deleted if the process receives SIGINT or SIGTERM.
pub fn register_temp_file(path: PathBuf) {
    match TEMP_FILES.lock() {
        Ok(mut files) => {
            files.push(path);
        }
        Err(poisoned) => {
            // SECURITY: Mutex poisoned but we should still register for cleanup.
            // Log warning and recover by accessing the poisoned data.
            eprintln!("Warning: Temp file registry mutex poisoned during register");
            let mut files = poisoned.into_inner();
            files.push(path);
        }
    }
}

/// Unregister a temp file (when it's been successfully renamed/deleted)
///
/// Call this after the temp file has been atomically renamed to its
/// final destination, so it won't be deleted on signal.
pub fn unregister_temp_file(path: &PathBuf) {
    match TEMP_FILES.lock() {
        Ok(mut files) => {
            files.retain(|p| p != path);
        }
        Err(poisoned) => {
            // SECURITY: Mutex poisoned but we should still unregister.
            // Log warning and recover by accessing the poisoned data.
            eprintln!("Warning: Temp file registry mutex poisoned during unregister");
            let mut files = poisoned.into_inner();
            files.retain(|p| p != path);
        }
    }
}

/// Guard that automatically unregisters a temp file when dropped
pub struct TempFileGuard {
    path: PathBuf,
    /// If true, the temp file was successfully processed and should not be cleaned up
    committed: bool,
}

impl TempFileGuard {
    /// Create a new guard and register the temp file
    pub fn new(path: PathBuf) -> Self {
        register_temp_file(path.clone());
        Self {
            path,
            committed: false,
        }
    }

    /// Mark the temp file as committed (successfully renamed)
    ///
    /// After calling this, the temp file will NOT be deleted on drop or signal.
    pub fn commit(&mut self) {
        self.committed = true;
        unregister_temp_file(&self.path);
    }

    /// Get the path
    pub fn path(&self) -> &PathBuf {
        &self.path
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if !self.committed {
            // Clean up temp file if not committed
            let _ = std::fs::remove_file(&self.path);
            unregister_temp_file(&self.path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn test_temp_file_guard_cleanup() {
        let temp_dir = TempDir::new().unwrap();
        let temp_path = temp_dir.path().join("test.tmp");

        // Create the file
        std::fs::write(&temp_path, b"test").unwrap();
        assert!(temp_path.exists());

        // Guard should clean up on drop
        {
            let _guard = TempFileGuard::new(temp_path.clone());
        }

        assert!(!temp_path.exists());
    }

    #[test]
    fn test_temp_file_guard_commit() {
        let temp_dir = TempDir::new().unwrap();
        let temp_path = temp_dir.path().join("test.tmp");

        // Create the file
        std::fs::write(&temp_path, b"test").unwrap();
        assert!(temp_path.exists());

        // Committed guard should NOT clean up
        {
            let mut guard = TempFileGuard::new(temp_path.clone());
            guard.commit();
        }

        assert!(temp_path.exists());
    }
}
