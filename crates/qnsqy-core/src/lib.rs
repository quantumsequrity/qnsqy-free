// CLIPPY SUPPRESSION: indexing_slicing is intentionally allowed in cryptographic code.
// All array indices are verified at compile time (const generics) or runtime (length checks).
// Using get().unwrap() would add unnecessary panic paths and make constant-time code harder
// to verify. In crypto, panics from bounds checks are acceptable failure modes - they indicate
// a programming error, not an attack. The alternative (silent truncation via get()) would be worse.
#![allow(clippy::indexing_slicing)]

//! QNSQY Core Library
//!
//! Pure Rust cryptographic operations with NO platform-specific code.
//!
//! This crate provides:
//! - Argon2id for password hashing
//! - HKDF-SHA3-256 for key derivation
//! - AES-256-GCM or XChaCha20-Poly1305 for AEAD
//! - BLAKE3 for hashing and key commitment
//! - ML-KEM-768/1024 + X25519 for hybrid post-quantum KEM
//! - ML-DSA-44/65/87 for post-quantum signatures
//!
//! # Security Guarantees
//!
//! - Constant-time operations for all secret comparisons
//! - Secure memory wiping via zeroize
//! - No fallback entropy sources (abort if getrandom fails)
//! - All errors are constant-time (prevent timing oracles)
//!
//! # What This Crate Does NOT Provide
//!
//! Platform-specific features are in separate crates:
//! - Memory locking (mlock/VirtualLock)
//! - Sandboxing (seccomp/App Sandbox/WFP)
//! - Password dialogs (pinentry/CredUI)
//! - Key storage (keyring/Keychain/DPAPI)
//!
//! # Algorithm Stability Warning
//!
//! ML-KEM and ML-DSA use pre-release libraries (0.1.0-rc.2).
//! The hybrid approach (PQC + classical) ensures security even if
//! either algorithm has weaknesses.

#![forbid(unsafe_op_in_unsafe_fn)]
// Note: Strict lints like unwrap_used/panic are not denied as they appear in
// tests, initialization code, and dependency-generated code where appropriate
#![warn(missing_docs)]
#![allow(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::module_name_repetitions,
    clippy::too_many_lines,
    clippy::too_many_arguments,
    clippy::similar_names,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_precision_loss,
    clippy::must_use_candidate,
    clippy::doc_markdown,
    clippy::redundant_closure_for_method_calls,
    clippy::needless_pass_by_value,
    clippy::unnecessary_cast,
    clippy::useless_conversion,
    clippy::redundant_closure,
    clippy::or_fun_call,
    clippy::io_other_error,
    clippy::ptr_as_ptr,
    clippy::missing_const_for_fn,
    clippy::uninlined_format_args,
    clippy::expect_used,
    clippy::significant_drop_tightening,
    clippy::needless_pass_by_ref_mut,
    clippy::manual_range_contains,
    clippy::derivable_impls,
    clippy::option_if_let_else,
    clippy::manual_div_ceil,
    clippy::needless_borrowed_reference,
    clippy::manual_is_multiple_of,
    clippy::doc_overindented_list_items,
    clippy::get_first,
    clippy::needless_range_loop,
    clippy::let_and_return,
    clippy::redundant_locals,
    clippy::doc_lazy_continuation,
    clippy::op_ref,
    clippy::unnecessary_lazy_evaluations,
    deprecated
)]

pub mod audit;
pub mod config;
pub mod crypto;
pub mod error;
pub mod format;
pub mod hardware;
pub mod license;
pub mod limits;
pub mod migrate;
pub mod ops;
pub mod security;

pub use config::Tier;
pub use error::{Error, Result};
pub use license::{
    feature_available, get_effective_tier, get_license_status, init_license, require_tier, License,
    LicenseStatus,
};

/// Library version
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Format version major number
pub const FORMAT_VERSION_MAJOR: u16 = 7;
/// Format version minor number
pub const FORMAT_VERSION_MINOR: u16 = 0;

/// Minimum supported format version for reading
pub const MIN_SUPPORTED_VERSION_MAJOR: u16 = 6;

/// Algorithm registry for cryptographic agility
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AlgorithmSuite {
    /// AEAD algorithm
    pub aead: crypto::aead::AeadAlgorithm,
    /// KEM algorithm level
    pub kem_level: KemLevel,
    /// Signature algorithm level
    pub sig_level: SigLevel,
}

/// KEM security level
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KemLevel {
    /// ML-KEM-512 + X25519 (NIST Level 1)
    Level1,
    /// ML-KEM-768 + X25519 (NIST Level 3) - Default
    Level3,
    /// ML-KEM-1024 + X25519 (NIST Level 5)
    Level5,
}

/// Signature security level
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigLevel {
    /// ML-DSA-44 (NIST Level 2) - Free tier default
    Level2,
    /// ML-DSA-65 (NIST Level 3) - Pro tier default
    Level3,
    /// ML-DSA-87 (NIST Level 5) - Enterprise tier default
    Level5,
}

impl Default for AlgorithmSuite {
    fn default() -> Self {
        Self {
            aead: crypto::aead::AeadAlgorithm::Aes256Gcm,
            kem_level: KemLevel::Level3,
            sig_level: SigLevel::Level2,
        }
    }
}

/// Check entropy availability at startup
///
/// # Errors
///
/// Returns error if entropy source is unavailable.
/// This MUST abort the application - never continue without entropy.
pub fn check_entropy() -> Result<()> {
    let mut test = [0u8; 32];
    if getrandom::getrandom(&mut test).is_err() {
        return Err(Error::EntropyUnavailable);
    }

    // Verify we got actual entropy (not all zeros)
    if test.iter().all(|&b| b == 0) {
        return Err(Error::EntropyUnavailable);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_entropy_available() {
        assert!(check_entropy().is_ok());
    }

    #[test]
    fn test_algorithm_suite_default() {
        let suite = AlgorithmSuite::default();
        assert_eq!(suite.kem_level, KemLevel::Level3);
        assert_eq!(suite.sig_level, SigLevel::Level2);
    }
}
