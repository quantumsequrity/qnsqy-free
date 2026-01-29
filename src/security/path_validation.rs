//! Path validation and canonicalization for security
//!
//! # Security
//!
//! This module provides functions to prevent path traversal attacks via
//! environment variables like HOME, LOCALAPPDATA, XDG_RUNTIME_DIR, etc.
//!
//! An attacker with control over environment variables could set:
//! - `HOME=/etc/../var/secrets` to redirect file operations
//! - `XDG_RUNTIME_DIR=/tmp/../etc` to escape intended directories
//!
//! ## Mitigation Strategy
//!
//! 1. **Canonicalize paths**: Convert to absolute paths resolving all symlinks
//! 2. **Check for ".." components**: Reject paths containing parent directory traversal
//! 3. **Validate prefix**: Ensure resolved path starts with expected directory
//! 4. **Reject symlinks**: Optionally reject symbolic links entirely
//!
//! # Usage
//!
//! ```ignore
//! use qnsqy::security::path_validation::{validate_path_in_dir, safe_env_path};
//!
//! // Validate a path is within expected directory
//! let config = validate_path_in_dir(
//!     &some_path,
//!     &expected_base,
//!     PathValidationOptions::default(),
//! )?;
//!
//! // Safely get a path from environment variable
//! let runtime_dir = safe_env_path("XDG_RUNTIME_DIR")?;
//! ```

use crate::error::{Error, Result};
use std::path::{Path, PathBuf};

/// Options for path validation
#[derive(Debug, Clone, Default)]
pub struct PathValidationOptions {
    /// Reject symbolic links entirely
    pub reject_symlinks: bool,
    /// Allow the path to not exist yet (for output files)
    pub allow_nonexistent: bool,
    /// Custom error context for better error messages
    pub context: Option<&'static str>,
}

impl PathValidationOptions {
    /// Create options for input file validation (strict)
    #[must_use]
    pub fn for_input() -> Self {
        Self {
            reject_symlinks: true,
            allow_nonexistent: false,
            context: Some("input file"),
        }
    }

    /// Create options for output file validation (allows nonexistent)
    #[must_use]
    pub fn for_output() -> Self {
        Self {
            reject_symlinks: true,
            allow_nonexistent: true,
            context: Some("output file"),
        }
    }

    /// Create options for directory validation
    #[must_use]
    pub fn for_directory() -> Self {
        Self {
            reject_symlinks: false,
            allow_nonexistent: true,
            context: Some("directory"),
        }
    }

    /// Create options for socket path validation (more permissive)
    #[must_use]
    pub fn for_socket() -> Self {
        Self {
            reject_symlinks: false,
            allow_nonexistent: true,
            context: Some("socket path"),
        }
    }
}

/// Check if a path contains ".." components
///
/// This is a pre-canonicalization check to detect obvious traversal attempts.
/// Even if canonicalize() would resolve ".." safely, we reject such paths
/// as they indicate suspicious input.
///
/// # Arguments
///
/// * `path` - Path to check
///
/// # Returns
///
/// `true` if the path contains ".." components, `false` otherwise
#[must_use]
pub fn contains_parent_traversal(path: &Path) -> bool {
    for component in path.components() {
        if let std::path::Component::ParentDir = component {
            return true;
        }
    }
    false
}

/// Validate that a path does not contain dangerous components
///
/// Rejects paths containing:
/// - ".." parent directory components
/// - Null bytes (path injection)
///
/// # Errors
///
/// Returns `Error::PathInvalidComponents` if the path contains dangerous components.
pub fn validate_path_components(path: &Path) -> Result<()> {
    // Check for parent directory traversal
    if contains_parent_traversal(path) {
        return Err(Error::PathInvalidComponents);
    }

    // Check for null bytes in path string (path injection)
    let path_str = path.to_string_lossy();
    if path_str.contains('\0') {
        return Err(Error::PathInvalidComponents);
    }

    Ok(())
}

/// Validate that a path resolves within an expected base directory
///
/// This function:
/// 1. Validates the path has no dangerous components
/// 2. Canonicalizes both paths (resolving symlinks)
/// 3. Verifies the target path starts with the base path
///
/// # Arguments
///
/// * `path` - The path to validate
/// * `expected_base` - The directory the path must be within
/// * `options` - Validation options
///
/// # Returns
///
/// The canonicalized path if validation succeeds.
///
/// # Errors
///
/// - `Error::PathInvalidComponents` if path contains ".." or null bytes
/// - `Error::PathTraversal` if canonicalized path escapes expected_base
/// - `Error::PathCanonicalizeFailed` if canonicalization fails
/// - `Error::SymlinkNotAllowed` if path is a symlink and reject_symlinks is true
pub fn validate_path_in_dir(
    path: &Path,
    expected_base: &Path,
    options: PathValidationOptions,
) -> Result<PathBuf> {
    // Step 1: Check for dangerous components before any filesystem access
    validate_path_components(path)?;

    // Step 2: Check if path is a symlink (if rejection is requested)
    if options.reject_symlinks && path.is_symlink() {
        return Err(Error::SymlinkNotAllowed);
    }

    // Step 3: Canonicalize both paths
    // For nonexistent paths, canonicalize the parent and append the filename
    let canonical_path = if options.allow_nonexistent && !path.exists() {
        // Get parent directory (which should exist)
        let parent = path.parent().ok_or(Error::PathCanonicalizeFailed)?;
        let filename = path.file_name().ok_or(Error::PathCanonicalizeFailed)?;

        // Validate parent has no dangerous components
        validate_path_components(parent)?;

        // Canonicalize parent (it should exist)
        let canonical_parent = parent
            .canonicalize()
            .map_err(|_| Error::PathCanonicalizeFailed)?;

        canonical_parent.join(filename)
    } else {
        path.canonicalize()
            .map_err(|_| Error::PathCanonicalizeFailed)?
    };

    // Step 4: Canonicalize the expected base
    let canonical_base = expected_base
        .canonicalize()
        .map_err(|_| Error::PathCanonicalizeFailed)?;

    // Step 5: Verify the path starts with the expected base
    if !canonical_path.starts_with(&canonical_base) {
        return Err(Error::PathTraversal);
    }

    Ok(canonical_path)
}

/// Safely get a path from an environment variable
///
/// This function:
/// 1. Reads the environment variable
/// 2. Validates the path has no dangerous components
/// 3. Canonicalizes the path
///
/// # Arguments
///
/// * `var_name` - Name of the environment variable (e.g., "XDG_RUNTIME_DIR")
///
/// # Returns
///
/// The canonicalized path if the variable is set and valid.
///
/// # Errors
///
/// - Returns `Err` if the variable is not set
/// - Returns `Error::PathInvalidComponents` if path contains dangerous components
/// - Returns `Error::PathCanonicalizeFailed` if canonicalization fails
pub fn safe_env_path(var_name: &str) -> Result<PathBuf> {
    let value = std::env::var(var_name).map_err(|_| Error::ConfigDirNotFound)?;

    let path = PathBuf::from(&value);

    // Validate no dangerous components
    validate_path_components(&path)?;

    // Canonicalize to resolve any remaining issues
    let canonical = path
        .canonicalize()
        .map_err(|_| Error::PathCanonicalizeFailed)?;

    Ok(canonical)
}

/// Safely construct a path by joining an environment variable with subpath
///
/// This function:
/// 1. Safely reads and validates the environment variable path
/// 2. Validates the subpath has no dangerous components
/// 3. Joins them and validates the result
///
/// # Arguments
///
/// * `var_name` - Name of the environment variable for the base path
/// * `subpath` - Subpath to join (must not contain "..")
///
/// # Returns
///
/// The canonicalized joined path.
///
/// # Errors
///
/// - Returns `Err` if the variable is not set
/// - Returns `Error::PathInvalidComponents` if either path contains dangerous components
/// - Returns `Error::PathTraversal` if subpath would escape base
pub fn safe_env_path_join(var_name: &str, subpath: &Path) -> Result<PathBuf> {
    // Validate subpath first (no ".." allowed)
    validate_path_components(subpath)?;

    // Get and validate base path
    let base = safe_env_path(var_name)?;

    // Join and validate
    let joined = base.join(subpath);

    // Final validation - ensure result is within base
    validate_path_in_dir(&joined, &base, PathValidationOptions::for_directory())
}

/// Safely get path from dirs crate with validation
///
/// Validates paths returned by `dirs::*_dir()` functions to ensure
/// they don't contain traversal components. While the dirs crate
/// generally returns safe paths, a malicious HOME or LOCALAPPDATA
/// environment variable could cause issues.
///
/// # Arguments
///
/// * `path` - Path from dirs::*_dir() function
///
/// # Returns
///
/// The validated (and possibly canonicalized) path.
///
/// # Errors
///
/// - Returns `Error::PathInvalidComponents` if path contains dangerous components
pub fn validate_dirs_path(path: PathBuf) -> Result<PathBuf> {
    // Validate no dangerous components
    validate_path_components(&path)?;

    // If path exists, canonicalize it
    if path.exists() {
        path.canonicalize()
            .map_err(|_| Error::PathCanonicalizeFailed)
    } else {
        // For nonexistent paths, validate parent and return as-is
        if let Some(parent) = path.parent() {
            if parent.exists() {
                let canonical_parent = parent
                    .canonicalize()
                    .map_err(|_| Error::PathCanonicalizeFailed)?;

                if let Some(filename) = path.file_name() {
                    return Ok(canonical_parent.join(filename));
                }
            }
        }
        Ok(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    #[test]
    fn test_contains_parent_traversal() {
        assert!(contains_parent_traversal(Path::new("foo/../bar")));
        assert!(contains_parent_traversal(Path::new("../foo")));
        assert!(contains_parent_traversal(Path::new("/etc/../var")));
        assert!(contains_parent_traversal(Path::new("foo/bar/..")));

        assert!(!contains_parent_traversal(Path::new("foo/bar")));
        assert!(!contains_parent_traversal(Path::new("/etc/passwd")));
        assert!(!contains_parent_traversal(Path::new("./foo")));
        assert!(!contains_parent_traversal(Path::new(".")));
    }

    #[test]
    fn test_validate_path_components_rejects_traversal() {
        assert!(validate_path_components(Path::new("foo/../bar")).is_err());
        assert!(validate_path_components(Path::new("../foo")).is_err());
        assert!(validate_path_components(Path::new("/etc/../var")).is_err());
    }

    #[test]
    fn test_validate_path_components_accepts_valid() {
        assert!(validate_path_components(Path::new("foo/bar")).is_ok());
        assert!(validate_path_components(Path::new("/etc/passwd")).is_ok());
        assert!(validate_path_components(Path::new(".")).is_ok());
        assert!(validate_path_components(Path::new("./foo")).is_ok());
    }

    #[test]
    fn test_validate_path_in_dir_accepts_valid() {
        let temp_dir = TempDir::new().unwrap();
        let base = temp_dir.path();

        // Create a test file
        let test_file = base.join("test.txt");
        fs::write(&test_file, "test").unwrap();

        // Should accept file within base
        let result = validate_path_in_dir(&test_file, base, PathValidationOptions::for_input());
        assert!(result.is_ok());
    }

    #[test]
    fn test_validate_path_in_dir_rejects_traversal() {
        let temp_dir = TempDir::new().unwrap();
        let base = temp_dir.path();

        // Should reject path with ".."
        let bad_path = base.join("foo").join("..").join("..").join("etc");
        let result = validate_path_in_dir(&bad_path, base, PathValidationOptions::for_input());
        assert!(result.is_err());
    }

    #[test]
    fn test_validate_path_in_dir_rejects_escape() {
        let temp_dir = TempDir::new().unwrap();
        let base = temp_dir.path().join("subdir");
        fs::create_dir_all(&base).unwrap();

        // Try to access file outside the expected base
        // This uses an existing path that's definitely outside
        let outside_path = PathBuf::from("/etc/passwd");

        let result = validate_path_in_dir(&outside_path, &base, PathValidationOptions::default());
        assert!(matches!(
            result,
            Err(Error::PathTraversal) | Err(Error::PathCanonicalizeFailed)
        ));
    }

    #[test]
    fn test_validate_path_in_dir_allows_nonexistent() {
        let temp_dir = TempDir::new().unwrap();
        let base = temp_dir.path();

        // Create parent directory but not the file
        let new_file = base.join("newfile.txt");

        // With allow_nonexistent, should succeed
        let result = validate_path_in_dir(&new_file, base, PathValidationOptions::for_output());
        assert!(result.is_ok());
    }

    #[test]
    fn test_validate_dirs_path_accepts_valid() {
        let valid_path = PathBuf::from("/tmp");
        // /tmp should exist and be valid
        let result = validate_dirs_path(valid_path);
        assert!(result.is_ok());
    }

    #[test]
    fn test_validate_dirs_path_rejects_traversal() {
        let bad_path = PathBuf::from("/tmp/../etc");
        let result = validate_dirs_path(bad_path);
        assert!(result.is_err());
    }
}
