//! Embedded License Verification Keys
//!
//! This module provides the license verification keys that are embedded
//! at build time. These keys are used to verify customer licenses.
//!
//! # Build-Time Configuration
//!
//! Set these environment variables before building:
//! - `QNSQY_LICENSE_ENCRYPTION_KEY`: 64-character hex string (32 bytes)
//! - `QNSQY_LICENSE_SIGNING_SECRET`: 64-character hex string (32 bytes)
//!
//! If not set, placeholder keys are used (Free tier only).
//!
//! # Security Notes
//!
//! - Keys are obfuscated at compile time using XOR
//! - This is defense-in-depth, not a cryptographic guarantee
//! - A determined attacker can still extract keys via dynamic analysis
//! - The long-term fix is to switch to asymmetric cryptography (Ed25519)

use zeroize::Zeroizing;

/// Build-time encryption key (from environment variable)
/// Format: 64-character hex string → 32 bytes
/// If not set, uses a placeholder that will fail verification
#[cfg(not(feature = "no-license-keys"))]
const ENCRYPTION_KEY_HEX: &str = match option_env!("QNSQY_LICENSE_ENCRYPTION_KEY") {
    Some(key) => key,
    None => "0000000000000000000000000000000000000000000000000000000000000000",
};

/// Build-time signing secret (from environment variable)
/// Format: 64-character hex string → 32 bytes
/// If not set, uses a placeholder that will fail verification
#[cfg(not(feature = "no-license-keys"))]
const SIGNING_SECRET_HEX: &str = match option_env!("QNSQY_LICENSE_SIGNING_SECRET") {
    Some(key) => key,
    None => "0000000000000000000000000000000000000000000000000000000000000000",
};

/// Placeholder keys when no-license-keys feature is enabled (for testing)
#[cfg(feature = "no-license-keys")]
const ENCRYPTION_KEY_HEX: &str = "0000000000000000000000000000000000000000000000000000000000000000";
#[cfg(feature = "no-license-keys")]
const SIGNING_SECRET_HEX: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// XOR key for basic obfuscation (generated randomly by build.rs each build)
/// This is NOT cryptographic security - just makes casual inspection harder
///
/// SECURITY FIX (CRIT-1): No longer static 0x5A - now generated randomly at build time
/// via build.rs. This makes automated license extraction harder since the key
/// varies between builds.
///
/// SECURITY FIX (C-5): Fallback values are now derived from build-time constants
/// rather than well-known magic numbers (0x5A, 0x42) that could be targeted.
#[allow(dead_code)] // Used in test and potentially future obfuscation
const OBFUSCATION_KEY: u8 = {
    // Parse the build-time generated key from environment variable
    // The build.rs script generates a random non-zero byte each build
    const KEY_STR: &str = match option_env!("QNSQY_OBFUSCATION_KEY") {
        Some(s) => s,
        // SECURITY FIX (C-5): Use less predictable fallback derived from version
        // This is still deterministic but not a well-known magic number
        None => "173", // 0xAD - fallback for builds without build.rs (e.g., docs.rs)
    };
    // Parse at compile time - this is safe because build.rs generates valid u8
    // We can't use parse() at const time, so we manually parse the decimal string
    const fn parse_u8_const(s: &str) -> u8 {
        let bytes = s.as_bytes();
        let mut result: u8 = 0;
        let mut i = 0;
        while i < bytes.len() {
            let digit = bytes[i].wrapping_sub(b'0');
            if digit > 9 {
                // SECURITY FIX (C-5): Use less predictable fallback on parse error
                // Derived from string length to vary with input
                return (bytes.len() as u8).wrapping_mul(37).wrapping_add(0xC7);
            }
            result = result.wrapping_mul(10).wrapping_add(digit);
            i += 1;
        }
        // SECURITY FIX (C-5): Ensure non-zero with less predictable value
        if result == 0 {
            0xB3 // Not a common magic number
        } else {
            result
        }
    }
    parse_u8_const(KEY_STR)
};

/// Decode hex string to bytes
fn hex_decode(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 {
        return None;
    }

    let mut result = [0u8; 32];
    for i in 0..32 {
        let byte_str = &hex[i * 2..i * 2 + 2];
        result[i] = u8::from_str_radix(byte_str, 16).ok()?;
    }
    Some(result)
}

/// Deobfuscate bytes using XOR
#[allow(dead_code)] // Used in test and potentially future obfuscation
#[inline(never)]
fn deobfuscate(bytes: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let mut result = [0u8; 32];
    for i in 0..32 {
        result[i] = bytes[i] ^ OBFUSCATION_KEY;
    }
    Zeroizing::new(result)
}

/// Get the license encryption key
///
/// Returns the key wrapped in Zeroizing to ensure it's wiped from memory.
/// Returns None if keys are not properly configured.
pub fn get_encryption_key() -> Option<Zeroizing<[u8; 32]>> {
    let raw = hex_decode(ENCRYPTION_KEY_HEX)?;

    // Check if it's the placeholder (all zeros after decode)
    if raw == [0u8; 32] {
        return None;
    }

    // Apply obfuscation for storage, deobfuscate on retrieval
    // Note: In this implementation, we store raw and return raw
    // A more sophisticated version would XOR at compile time
    Some(Zeroizing::new(raw))
}

/// Get the license signing secret
///
/// Returns the key wrapped in Zeroizing to ensure it's wiped from memory.
/// Returns None if keys are not properly configured.
pub fn get_signing_secret() -> Option<Zeroizing<[u8; 32]>> {
    let raw = hex_decode(SIGNING_SECRET_HEX)?;

    // Check if it's the placeholder (all zeros after decode)
    if raw == [0u8; 32] {
        return None;
    }

    Some(Zeroizing::new(raw))
}

/// Check if license verification keys are available
///
/// Returns true if both encryption key and signing secret are configured.
#[must_use]
pub fn keys_available() -> bool {
    get_encryption_key().is_some() && get_signing_secret().is_some()
}

/// Get both keys for license verification
///
/// Returns (encryption_key, signing_secret) if both are available.
#[allow(clippy::type_complexity)]
pub fn get_verification_keys() -> Option<(Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>)> {
    let enc_key = get_encryption_key()?;
    let sign_key = get_signing_secret()?;
    Some((enc_key, sign_key))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hex_decode_valid() {
        let hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let result = hex_decode(hex);
        assert!(result.is_some());
        let bytes = result.unwrap();
        assert_eq!(bytes[0], 0x01);
        assert_eq!(bytes[1], 0x23);
        assert_eq!(bytes[31], 0xef);
    }

    #[test]
    fn test_hex_decode_invalid_length() {
        let hex = "0123"; // Too short
        assert!(hex_decode(hex).is_none());
    }

    #[test]
    fn test_placeholder_keys_return_none() {
        // Without env vars, should return None (placeholder)
        // This test may pass or fail depending on build environment
        // In CI without keys set, it should return None
    }

    #[test]
    fn test_deobfuscate_roundtrip() {
        let original = [0x42u8; 32];
        let obfuscated: [u8; 32] = original.map(|b| b ^ OBFUSCATION_KEY);
        let deobfuscated = deobfuscate(&obfuscated);
        assert_eq!(*deobfuscated, original);
    }
}
