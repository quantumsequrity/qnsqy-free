//! Binary integrity verification
//!
//! This module provides runtime verification that the binary has not been tampered with.
//! It computes a hash of the executable file and compares it against an embedded expected hash.
//!
//! # Security
//!
//! - Uses BLAKE3 for fast, secure hashing
//! - Hash is computed at build time and embedded in the binary
//! - Verification is performed at startup before any cryptographic operations
//! - Failure results in immediate termination
//!
//! # Platform Support
//!
//! - Linux: Full support via /proc/self/exe
//! - macOS: Full support via _NSGetExecutablePath
//! - Windows: Full support via GetModuleFileNameW

use crate::error::{Error, Result};
use std::fs::File;
use std::io::{BufReader, Read};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

/// Expected hash of the binary (set at build time via build.rs)
/// In development builds, this is all zeros and verification is skipped.
#[cfg(not(debug_assertions))]
const EXPECTED_HASH: [u8; 32] = *include_bytes!(concat!(env!("OUT_DIR"), "/binary_hash.bin"));

/// Development mode marker
#[cfg(debug_assertions)]
const EXPECTED_HASH: [u8; 32] = [0u8; 32];

/// Store checksums of critical security functions for runtime verification
/// These are computed at startup and can be verified periodically
static CRITICAL_CHECKSUM: AtomicU64 = AtomicU64::new(0);

/// Number of bytes to check for each function's integrity
/// SECURITY FIX: Increased from 32 to 128 bytes to cover more function code.
/// 32 bytes only covers ~6-8 instructions which could be easily patched.
/// 128 bytes covers more of the function prologue and body, making patching harder.
const FUNCTION_CHECK_SIZE: usize = 128;

/// Compute a simple checksum of a function's memory region
///
/// # Safety
/// This function reads memory at the provided pointer. The caller must ensure
/// the pointer is valid and points to readable memory of at least `len` bytes.
#[inline(never)]
unsafe fn compute_memory_checksum(ptr: *const u8, len: usize) -> u64 {
    let mut checksum: u64 = 0;
    for i in 0..len {
        // SAFETY: Caller guarantees ptr is valid for len bytes
        let byte = unsafe { std::ptr::read_volatile(ptr.add(i)) };
        // Simple rolling hash to detect modifications
        checksum = checksum.wrapping_mul(31).wrapping_add(byte as u64);
    }
    checksum
}

/// Initialize runtime integrity monitoring
///
/// This function computes checksums of critical security functions and stores
/// them for later verification. Should be called once at startup.
///
/// # Security Notes
///
/// This is a defense-in-depth measure to detect runtime binary patching.
/// A determined attacker can still bypass this, but it raises the bar.
pub fn init_runtime_integrity() {
    // Use the address of key security functions to compute a checksum
    // These are intentionally not inlined to have stable addresses
    let funcs: &[*const u8] = &[
        verify_binary_integrity as *const u8,
        require_binary_integrity as *const u8,
        compute_file_hash as *const () as *const u8,
    ];

    let mut combined: u64 = 0;
    for &func_ptr in funcs {
        // Read FUNCTION_CHECK_SIZE bytes from each function's body
        // This detects function replacement and inline patches
        // SAFETY: Function pointers are valid readable memory
        let checksum = unsafe { compute_memory_checksum(func_ptr, FUNCTION_CHECK_SIZE) };
        combined ^= checksum;
    }

    CRITICAL_CHECKSUM.store(combined, Ordering::SeqCst);
}

/// Verify that critical security functions haven't been patched in memory
///
/// Returns true if the checksums match (no patching detected), false otherwise.
///
/// # Security Notes
///
/// This can detect simple function hooking/patching but won't catch:
/// - Patches applied before init_runtime_integrity() is called
/// - Sophisticated inline hooks that preserve function prologues
/// - Memory modifications in other parts of the code
#[must_use]
pub fn verify_runtime_integrity() -> bool {
    let stored = CRITICAL_CHECKSUM.load(Ordering::SeqCst);

    // If not initialized, skip check
    if stored == 0 {
        return true;
    }

    let funcs: &[*const u8] = &[
        verify_binary_integrity as *const u8,
        require_binary_integrity as *const u8,
        compute_file_hash as *const () as *const u8,
    ];

    let mut combined: u64 = 0;
    for &func_ptr in funcs {
        // SAFETY: Function pointers are valid readable memory
        let checksum = unsafe { compute_memory_checksum(func_ptr, FUNCTION_CHECK_SIZE) };
        combined ^= checksum;
    }

    combined == stored
}

/// Result of integrity verification
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IntegrityStatus {
    /// Binary integrity verified successfully
    Verified,
    /// Verification skipped (debug build or hash not set)
    Skipped,
    /// Binary has been tampered with
    Tampered,
    /// Could not read binary for verification
    ReadError,
}

/// Get the path to the current executable
fn get_executable_path() -> Result<PathBuf> {
    std::env::current_exe().map_err(Error::Io)
}

/// Get license marker used to find the start of appended license data
/// SECURITY FIX (HIGH-1): Use obfuscated function instead of plaintext constant
/// to prevent `strings binary | grep QNSQY` from revealing markers.
#[inline(never)]
fn get_license_marker() -> [u8; 12] {
    // Use obfstr to encrypt at compile time, decrypt at runtime
    *obfstr::obfbytes!(b"QNSQY_LIC_V1")
}

/// Compute the hash of the binary excluding the appended license data
///
/// This allows verification of the core binary even after customer-specific
/// license data has been appended. The license block starts with a specific
/// marker that we search for from the end of the file.
///
/// Returns (hash, license_found) where license_found indicates if a license
/// block was detected and excluded from the hash.
pub fn compute_code_hash() -> Result<([u8; 32], bool)> {
    let exe_path = get_executable_path()?;
    let data = std::fs::read(&exe_path).map_err(|e| Error::IoPath {
        path: exe_path.clone(),
        source: e,
    })?;

    // Get obfuscated license marker (SECURITY FIX HIGH-1)
    let license_marker = get_license_marker();

    // Search for the license marker from the end (license is appended)
    // Search within the last 1MB to avoid scanning entire large binaries
    let search_start = data.len().saturating_sub(1024 * 1024);
    let search_slice = &data[search_start..];

    let license_offset = search_slice
        .windows(license_marker.len())
        .rposition(|w| w == license_marker)
        .map(|pos| search_start + pos);

    let (hash_data, license_found) = if let Some(offset) = license_offset {
        // Hash only up to the license marker
        (&data[..offset], true)
    } else {
        // No license found, hash entire binary
        (&data[..], false)
    };

    let hash = blake3::hash(hash_data);
    Ok((*hash.as_bytes(), license_found))
}

/// Compute the BLAKE3 hash of a file
fn compute_file_hash(path: &PathBuf) -> Result<[u8; 32]> {
    let file = File::open(path).map_err(|e| Error::IoPath {
        path: path.clone(),
        source: e,
    })?;

    let mut reader = BufReader::with_capacity(1024 * 1024, file); // 1MB buffer
    let mut hasher = blake3::Hasher::new();
    let mut buffer = vec![0u8; 1024 * 1024];

    loop {
        let bytes_read = reader.read(&mut buffer).map_err(|e| Error::IoPath {
            path: path.clone(),
            source: e,
        })?;

        if bytes_read == 0 {
            break;
        }

        hasher.update(&buffer[..bytes_read]);
    }

    Ok(*hasher.finalize().as_bytes())
}

/// Verify binary integrity
///
/// Returns the verification status. In production builds, this compares
/// the actual binary hash against the embedded expected hash.
///
/// # Security Notes
///
/// - In debug builds, verification is always skipped
/// - If the expected hash is all zeros, verification is skipped
/// - A tampered binary will cause this function to return `IntegrityStatus::Tampered`
///
/// # Example
///
/// ```no_run
/// use qnsqy::security::integrity::{verify_binary_integrity, IntegrityStatus};
///
/// match verify_binary_integrity() {
///     IntegrityStatus::Verified => println!("Binary OK"),
///     IntegrityStatus::Tampered => panic!("Binary has been modified!"),
///     _ => {}
/// }
/// ```
pub fn verify_binary_integrity() -> IntegrityStatus {
    // Skip verification in debug builds
    #[cfg(debug_assertions)]
    {
        return IntegrityStatus::Skipped;
    }

    #[cfg(not(debug_assertions))]
    {
        // Skip if expected hash is not set (all zeros)
        if EXPECTED_HASH == [0u8; 32] {
            return IntegrityStatus::Skipped;
        }

        // Get executable path
        let exe_path = match get_executable_path() {
            Ok(p) => p,
            Err(_) => return IntegrityStatus::ReadError,
        };

        // Compute actual hash
        let actual_hash = match compute_file_hash(&exe_path) {
            Ok(h) => h,
            Err(_) => return IntegrityStatus::ReadError,
        };

        // Constant-time comparison to prevent timing attacks
        if crate::security::constant_time::constant_time_compare(&actual_hash, &EXPECTED_HASH) {
            IntegrityStatus::Verified
        } else {
            IntegrityStatus::Tampered
        }
    }
}

/// Require binary integrity verification to pass
///
/// This function will return an error if the binary has been tampered with.
/// It is intended to be called at startup before any sensitive operations.
///
/// # Errors
///
/// Returns `Error::BinaryCorrupted` if verification fails.
///
/// # Security
///
/// SECURITY FIX (CONS-M-008): Fail-closed in release builds
/// If we cannot read the binary to verify it, we fail in release builds.
/// This prevents attackers from bypassing integrity checks by denying read access.
pub fn require_binary_integrity() -> Result<()> {
    match verify_binary_integrity() {
        IntegrityStatus::Verified | IntegrityStatus::Skipped => Ok(()),
        IntegrityStatus::Tampered => Err(Error::BinaryCorrupted),
        IntegrityStatus::ReadError => {
            // SECURITY FIX (CONS-M-008): Fail-closed in release builds
            // An attacker could bypass integrity checks by preventing binary read
            #[cfg(debug_assertions)]
            {
                eprintln!("WARNING: Could not verify binary integrity (read error)");
                Ok(())
            }
            #[cfg(not(debug_assertions))]
            {
                // In release builds, fail if we can't verify
                // This prevents bypass via permission manipulation
                Err(Error::BinaryCorrupted)
            }
        }
    }
}

/// Check if integrity verification is available
///
/// Returns true if the binary was built with an embedded hash.
#[must_use]
pub fn is_integrity_check_available() -> bool {
    #[cfg(debug_assertions)]
    {
        false
    }
    #[cfg(not(debug_assertions))]
    {
        EXPECTED_HASH != [0u8; 32]
    }
}

/// Check if integrity verification is required via environment variable
///
/// When `QNSQY_REQUIRE_INTEGRITY=1` is set, the application will fail
/// if integrity verification is not available or fails.
#[must_use]
pub fn is_integrity_required() -> bool {
    std::env::var("QNSQY_REQUIRE_INTEGRITY")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false)
}

/// Print a security warning if integrity verification is not available
///
/// This should be called at startup to inform users that binary integrity
/// cannot be verified.
pub fn print_integrity_warning() {
    #[cfg(not(debug_assertions))]
    {
        if !is_integrity_check_available() {
            eprintln!();
            eprintln!("╔═════════════════════════════════════════════════════════════════╗");
            eprintln!("║       ⚠️  BINARY INTEGRITY VERIFICATION UNAVAILABLE  ⚠️          ║");
            eprintln!("╠═════════════════════════════════════════════════════════════════╣");
            eprintln!("║ This binary was built without an integrity hash embedded.       ║");
            eprintln!("║ Binary tampering CANNOT be detected.                            ║");
            eprintln!("║                                                                 ║");
            eprintln!("║ This typically happens on the first build. To fix:              ║");
            eprintln!("║   1. Run: ./scripts/compute-binary-hash.sh                      ║");
            eprintln!("║   2. Rebuild: cargo build --release                             ║");
            eprintln!("║                                                                 ║");
            eprintln!("║ To require integrity verification (fail if unavailable):        ║");
            eprintln!("║   export QNSQY_REQUIRE_INTEGRITY=1                              ║");
            eprintln!("╚═════════════════════════════════════════════════════════════════╝");
            eprintln!();
        }
    }
}

/// Require integrity verification if environment variable is set
///
/// This function checks if `QNSQY_REQUIRE_INTEGRITY=1` is set and fails
/// if integrity verification is not available or the binary has been tampered with.
///
/// # Errors
///
/// Returns `Error::BinaryCorrupted` if:
/// - Integrity is required but verification is unavailable (no hash embedded)
/// - Integrity is required and verification fails (binary tampered)
pub fn require_integrity_if_configured() -> Result<()> {
    if !is_integrity_required() {
        // Not required, just print warning if unavailable
        print_integrity_warning();
        return Ok(());
    }

    // Integrity is required
    if !is_integrity_check_available() {
        eprintln!();
        eprintln!("╔═════════════════════════════════════════════════════════════════╗");
        eprintln!("║       BINARY INTEGRITY CHECK FAILED                             ║");
        eprintln!("╠═════════════════════════════════════════════════════════════════╣");
        eprintln!("║ QNSQY_REQUIRE_INTEGRITY=1 is set but no integrity hash is       ║");
        eprintln!("║ embedded in this binary.                                        ║");
        eprintln!("║                                                                 ║");
        eprintln!("║ This binary may have been tampered with or was not properly     ║");
        eprintln!("║ built with integrity verification enabled.                      ║");
        eprintln!("║                                                                 ║");
        eprintln!("║ To fix, rebuild with proper hash embedding:                     ║");
        eprintln!("║   1. cargo build --release                                      ║");
        eprintln!("║   2. ./scripts/compute-binary-hash.sh                           ║");
        eprintln!("║   3. cargo build --release (again)                              ║");
        eprintln!("╚═════════════════════════════════════════════════════════════════╝");
        eprintln!();
        return Err(Error::BinaryCorrupted);
    }

    // Verify integrity
    require_binary_integrity()
}

/// Get the expected hash for display purposes
///
/// Returns None if hash is not set or in debug builds.
#[must_use]
pub fn get_expected_hash() -> Option<[u8; 32]> {
    #[cfg(debug_assertions)]
    {
        None
    }
    #[cfg(not(debug_assertions))]
    {
        if EXPECTED_HASH == [0u8; 32] {
            None
        } else {
            Some(EXPECTED_HASH)
        }
    }
}

/// Compute and return the current binary's hash
///
/// This can be used during the build process to generate the expected hash.
pub fn compute_current_binary_hash() -> Result<[u8; 32]> {
    let exe_path = get_executable_path()?;
    compute_file_hash(&exe_path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_integrity_status() {
        // In debug builds, should always be skipped
        #[cfg(debug_assertions)]
        {
            assert_eq!(verify_binary_integrity(), IntegrityStatus::Skipped);
        }
    }

    #[test]
    fn test_require_integrity_succeeds_in_debug() {
        // Should not fail in debug builds
        assert!(require_binary_integrity().is_ok());
    }

    #[test]
    fn test_is_available() {
        #[cfg(debug_assertions)]
        {
            assert!(!is_integrity_check_available());
        }
    }

    #[test]
    fn test_runtime_integrity() {
        // Initialize runtime integrity monitoring
        init_runtime_integrity();

        // Should verify successfully right after init
        assert!(verify_runtime_integrity());
    }

    #[test]
    fn test_compute_code_hash() {
        // Should be able to compute the code hash
        let result = compute_code_hash();
        if let Err(ref e) = result {
            eprintln!("test_compute_code_hash failed: {:?}", e);
        }
        assert!(result.is_ok());

        let (hash, _license_found) = result.unwrap();
        // Hash should not be all zeros
        assert_ne!(hash, [0u8; 32]);
    }
}
