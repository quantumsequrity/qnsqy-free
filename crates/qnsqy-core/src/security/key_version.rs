//! Versioned encryption key support for license system
//!
//! This module provides support for multiple encryption key versions,
//! allowing key rotation without breaking existing licenses.
//!
//! # Key Rotation Strategy
//!
//! When a key is compromised or needs rotation:
//! 1. Add a new key version with the new key
//! 2. New licenses are encrypted with the latest version
//! 3. Old licenses continue to work with their original key version
//! 4. The key version is stored in the license data (v field)
//!
//! # Security Notes
//!
//! - Each key version should use a completely different key
//! - Old key versions can be deprecated after a transition period
//! - Key version 0 is reserved for "free" (no encryption)
//! - The version number is stored unencrypted in the license header

use zeroize::Zeroizing;

/// Current license format version (also the key version for new licenses)
pub const CURRENT_KEY_VERSION: u8 = 1;

/// Minimum supported key version for decryption
pub const MIN_SUPPORTED_VERSION: u8 = 1;

/// Maximum supported key version
pub const MAX_SUPPORTED_VERSION: u8 = 1;

/// Result type for key operations
pub type KeyResult<T> = Result<T, KeyVersionError>;

/// Errors related to key versioning
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyVersionError {
    /// Key version is not supported
    UnsupportedVersion(u8),
    /// Key version is deprecated and no longer accepted
    DeprecatedVersion(u8),
    /// Key derivation failed
    DerivationFailed,
    /// Invalid key length
    InvalidKeyLength,
}

impl std::fmt::Display for KeyVersionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnsupportedVersion(v) => write!(f, "Unsupported key version: {}", v),
            Self::DeprecatedVersion(v) => write!(f, "Deprecated key version: {}", v),
            Self::DerivationFailed => write!(f, "Key derivation failed"),
            Self::InvalidKeyLength => write!(f, "Invalid key length"),
        }
    }
}

impl std::error::Error for KeyVersionError {}

/// Key version metadata
#[derive(Debug, Clone)]
pub struct KeyVersionInfo {
    /// Version number
    pub version: u8,
    /// Whether this version is deprecated (can decrypt but not encrypt)
    pub deprecated: bool,
    /// Whether this version is still supported
    pub supported: bool,
    /// HKDF info string for this version
    pub hkdf_info: &'static [u8],
}

/// Get information about a key version
#[must_use]
pub fn get_version_info(version: u8) -> Option<KeyVersionInfo> {
    match version {
        1 => Some(KeyVersionInfo {
            version: 1,
            deprecated: false,
            supported: true,
            hkdf_info: b"qnsqy-license-key-v1",
        }),
        // Future versions can be added here:
        // 2 => Some(KeyVersionInfo {
        //     version: 2,
        //     deprecated: false,
        //     supported: true,
        //     hkdf_info: b"qnsqy-license-key-v2",
        // }),
        _ => None,
    }
}

/// Check if a key version is supported for decryption
#[must_use]
pub fn is_version_supported(version: u8) -> bool {
    get_version_info(version)
        .map(|i| i.supported)
        .unwrap_or(false)
}

/// Check if a key version is current (should be used for new licenses)
#[must_use]
pub fn is_version_current(version: u8) -> bool {
    version == CURRENT_KEY_VERSION
}

/// Check if a key version is deprecated (decrypt only, not encrypt)
#[must_use]
pub fn is_version_deprecated(version: u8) -> bool {
    get_version_info(version)
        .map(|i| i.deprecated)
        .unwrap_or(true)
}

/// Derive a versioned encryption key from the master key
///
/// Each version uses a different HKDF info string to derive a unique key,
/// even if the master key is the same.
///
/// # Arguments
///
/// * `master_key` - The master encryption key (from environment)
/// * `salt` - Random salt for this specific derivation
/// * `version` - The key version to use
///
/// # Returns
///
/// A 32-byte derived key wrapped in Zeroizing for secure cleanup
pub fn derive_versioned_key(
    master_key: &[u8],
    salt: &[u8],
    version: u8,
) -> KeyResult<Zeroizing<[u8; 32]>> {
    use hkdf::Hkdf;
    use sha2::Sha256;

    let info = get_version_info(version).ok_or(KeyVersionError::UnsupportedVersion(version))?;

    if !info.supported {
        return Err(KeyVersionError::DeprecatedVersion(version));
    }

    // Combine master key and salt as input key material
    let mut ikm = Vec::with_capacity(master_key.len() + salt.len());
    ikm.extend_from_slice(master_key);
    ikm.extend_from_slice(salt);

    // Derive key using HKDF
    let hk = Hkdf::<Sha256>::new(None, &ikm);
    let mut key = Zeroizing::new([0u8; 32]);

    hk.expand(info.hkdf_info, key.as_mut())
        .map_err(|_| KeyVersionError::DerivationFailed)?;

    // Zeroize the IKM
    ikm.iter_mut().for_each(|b| *b = 0);

    Ok(key)
}

/// Get the HKDF info for a key version
///
/// Returns None if the version is not supported.
#[must_use]
pub fn get_hkdf_info(version: u8) -> Option<&'static [u8]> {
    get_version_info(version).map(|i| i.hkdf_info)
}

/// Validate that a key version can be used for encryption (creating new licenses)
pub fn validate_for_encryption(version: u8) -> KeyResult<()> {
    let info = get_version_info(version).ok_or(KeyVersionError::UnsupportedVersion(version))?;

    if !info.supported {
        return Err(KeyVersionError::UnsupportedVersion(version));
    }

    if info.deprecated {
        return Err(KeyVersionError::DeprecatedVersion(version));
    }

    Ok(())
}

/// Validate that a key version can be used for decryption (reading existing licenses)
pub fn validate_for_decryption(version: u8) -> KeyResult<()> {
    let info = get_version_info(version).ok_or(KeyVersionError::UnsupportedVersion(version))?;

    if !info.supported {
        return Err(KeyVersionError::UnsupportedVersion(version));
    }

    // Note: deprecated versions CAN still be used for decryption
    // This allows gradual migration

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_current_version_supported() {
        assert!(is_version_supported(CURRENT_KEY_VERSION));
        assert!(is_version_current(CURRENT_KEY_VERSION));
        assert!(!is_version_deprecated(CURRENT_KEY_VERSION));
    }

    #[test]
    fn test_version_info() {
        let info = get_version_info(1).unwrap();
        assert_eq!(info.version, 1);
        assert!(!info.deprecated);
        assert!(info.supported);
    }

    #[test]
    fn test_unsupported_version() {
        assert!(!is_version_supported(0));
        assert!(!is_version_supported(99));
        assert!(get_version_info(99).is_none());
    }

    #[test]
    fn test_derive_versioned_key() {
        let master_key = b"test-master-key-32-bytes-long!!!";
        let salt = b"random-salt-16b!";

        let key = derive_versioned_key(master_key, salt, 1).unwrap();
        assert_eq!(key.len(), 32);
        assert_ne!(*key, [0u8; 32]); // Key should not be all zeros
    }

    #[test]
    fn test_derive_different_versions_different_keys() {
        // When we add version 2, this test will verify they produce different keys
        let master_key = b"test-master-key-32-bytes-long!!!";
        let salt = b"random-salt-16b!";

        let key_v1 = derive_versioned_key(master_key, salt, 1).unwrap();

        // Same inputs should produce same output
        let key_v1_again = derive_versioned_key(master_key, salt, 1).unwrap();
        assert_eq!(*key_v1, *key_v1_again);
    }

    #[test]
    fn test_validate_for_encryption() {
        assert!(validate_for_encryption(CURRENT_KEY_VERSION).is_ok());
        assert!(validate_for_encryption(99).is_err());
    }

    #[test]
    fn test_validate_for_decryption() {
        assert!(validate_for_decryption(1).is_ok());
        assert!(validate_for_decryption(99).is_err());
    }
}
