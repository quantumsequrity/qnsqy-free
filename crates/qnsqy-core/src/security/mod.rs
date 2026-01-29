//! Security primitives for QNSQY Core
//!
//! This module provides platform-independent security primitives:
//! - Secure memory wiping (`zeroize`)
//! - Constant-time comparisons (`constant_time`)
//! - Checked arithmetic (`safe_math`)
//! - Debugger detection (`antidebug`)
//!
//! Platform-specific security features are in the platform crates:
//! - Memory locking (mlock) - qnsqy-linux, qnsqy-macos, qnsqy-windows-cli
//! - Sandboxing - qnsqy-linux (seccomp), qnsqy-macos (App Sandbox), qnsqy-windows-service (WFP)
//! - Password input - pinentry (Linux/macOS), CredUI (Windows)
//! - Key storage - keyring (Linux), Keychain (macOS), DPAPI (Windows)

pub mod antidebug;
pub mod canary;
pub mod cleanup;
pub mod constant_time;
pub mod embedded_keys;
pub mod key_version;
pub mod mlock;
pub mod obfuscate;
pub mod safe_math;
pub mod zeroize;

// Additional Kani formal verification proofs (only compiled with kani)
#[cfg(kani)]
mod kani_crypto_proofs;

pub use self::antidebug::{check_debugger, require_no_debugger, DebuggerStatus};
pub use self::canary::{
    init_canary_state, perform_security_check, validate_configuration, CanaryValue,
};
pub use self::cleanup::TempFileGuard;
pub use self::constant_time::{constant_time_compare, constant_time_select};
#[allow(deprecated)]
pub use self::mlock::{LockedBuffer, LOCKED_BUFFER_SIZE};
pub use self::mlock::{ZeroizedBuffer, ZEROIZED_BUFFER_SIZE};
pub use self::safe_math::{
    calculate_chunk_count, calculate_chunk_offset, checked_add, checked_mul, checked_sub,
};
pub use self::zeroize::{secure_wipe, Secret, SecretBytes, SecretVec};

// Re-export obfuscation utilities
pub use self::obfuscate::{
    hkdf_info, license_end_marker, license_start_marker, tier_code_enterprise, tier_code_pro,
    tier_enterprise, tier_pro, watermark_marker, ObfuscatedData,
};

// Re-export key versioning
pub use self::key_version::{
    derive_versioned_key, get_hkdf_info, get_version_info, is_version_current,
    is_version_deprecated, is_version_supported, validate_for_decryption, validate_for_encryption,
    KeyVersionError, KeyVersionInfo, CURRENT_KEY_VERSION, MAX_SUPPORTED_VERSION,
    MIN_SUPPORTED_VERSION,
};

// Re-export embedded license keys
pub use self::embedded_keys::{
    get_encryption_key, get_signing_secret, get_verification_keys, keys_available,
};
