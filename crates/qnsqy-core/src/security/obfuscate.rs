//! String and data obfuscation for anti-reverse-engineering
//!
//! This module provides compile-time obfuscation of sensitive strings and data
//! to make reverse engineering more difficult.
//!
//! # Security Notes
//!
//! Obfuscation is NOT encryption. A determined attacker can still extract
//! the data through dynamic analysis. This is a defense-in-depth measure
//! to raise the bar for casual reverse engineering attempts.
//!
//! # Usage
//!
//! Use the `obfstr!` macro for string literals:
//! ```ignore
//! use obfstr::obfstr;
//! let marker = obfstr!("QNSQY_LIC_V1");
//! ```

pub use obfstr::obfstr;

/// Obfuscated license start marker
/// Returns the 16-byte license start marker with null padding
#[inline(never)]
pub fn license_start_marker() -> [u8; 16] {
    // Using obfstr to encrypt at compile time, decrypt at runtime
    // Copy directly to avoid lifetime issues with temporary
    let mut result = [0u8; 16];
    // Manually encode the obfuscated string byte by byte
    let bytes: [u8; 12] = *obfstr::obfbytes!(b"QNSQY_LIC_V1");
    result[..12].copy_from_slice(&bytes);
    result
}

/// Obfuscated license end marker
/// Returns the 16-byte license end marker with null padding
#[inline(never)]
pub fn license_end_marker() -> [u8; 16] {
    let mut result = [0u8; 16];
    let bytes: [u8; 13] = *obfstr::obfbytes!(b"QNSQY_LIC_END");
    result[..13].copy_from_slice(&bytes);
    result
}

/// Obfuscated watermark marker
#[inline(never)]
pub fn watermark_marker() -> [u8; 8] {
    *obfstr::obfbytes!(b"QNSQY_WM")
}

/// Obfuscated HKDF info bytes for license key derivation
#[inline(never)]
pub fn hkdf_info() -> [u8; 20] {
    *obfstr::obfbytes!(b"qnsqy-license-key-v1")
}

/// Obfuscated tier strings - returns owned String to avoid lifetime issues
#[inline(never)]
pub fn tier_pro() -> String {
    String::from_utf8_lossy(&*obfstr::obfbytes!(b"pro")).into_owned()
}

/// Obfuscated enterprise tier string
#[inline(never)]
pub fn tier_enterprise() -> String {
    String::from_utf8_lossy(&*obfstr::obfbytes!(b"enterprise")).into_owned()
}

/// Obfuscated Pro tier code (uppercase)
#[inline(never)]
pub fn tier_code_pro() -> String {
    String::from_utf8_lossy(&*obfstr::obfbytes!(b"PRO")).into_owned()
}

/// Obfuscated Enterprise tier code (uppercase)
#[inline(never)]
pub fn tier_code_enterprise() -> String {
    String::from_utf8_lossy(&*obfstr::obfbytes!(b"ENT")).into_owned()
}

/// XOR-based runtime data obfuscation for sensitive byte arrays
/// This provides additional protection beyond compile-time obfuscation
pub struct ObfuscatedData {
    data: Vec<u8>,
    key: u8,
}

impl ObfuscatedData {
    /// Create new obfuscated data from plaintext
    /// Uses a random XOR key for runtime protection
    pub fn new(plaintext: &[u8]) -> Self {
        use rand::Rng;
        let key: u8 = rand::thread_rng().gen();
        let data = plaintext.iter().map(|b| b ^ key).collect();
        Self { data, key }
    }

    /// Decrypt and return the original data
    /// The decrypted data is returned in a zeroizing wrapper
    pub fn decrypt(&self) -> zeroize::Zeroizing<Vec<u8>> {
        let decrypted: Vec<u8> = self.data.iter().map(|b| b ^ self.key).collect();
        zeroize::Zeroizing::new(decrypted)
    }
}

impl Drop for ObfuscatedData {
    fn drop(&mut self) {
        // Zeroize on drop
        use zeroize::Zeroize;
        self.data.zeroize();
        self.key = 0;
    }
}

/// Constant-time XOR obfuscation (for fixed-size arrays)
/// The key is derived from compile-time constants to avoid storage
#[inline(never)]
pub fn deobfuscate_bytes<const N: usize>(obfuscated: &[u8; N], key: u8) -> [u8; N] {
    let mut result = [0u8; N];
    for i in 0..N {
        result[i] = obfuscated[i] ^ key;
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_license_markers() {
        let start = license_start_marker();
        assert!(start.starts_with(b"QNSQY_LIC_V1"));

        let end = license_end_marker();
        assert!(end.starts_with(b"QNSQY_LIC_END"));
    }

    #[test]
    fn test_watermark_marker() {
        let marker = watermark_marker();
        assert_eq!(&marker, b"QNSQY_WM");
    }

    #[test]
    fn test_obfuscated_data() {
        let original = b"secret data";
        let obf = ObfuscatedData::new(original);
        let decrypted = obf.decrypt();
        assert_eq!(&*decrypted, original);
    }

    #[test]
    fn test_tier_strings() {
        assert_eq!(tier_pro(), "pro");
        assert_eq!(tier_enterprise(), "enterprise");
        assert_eq!(tier_code_pro(), "PRO");
        assert_eq!(tier_code_enterprise(), "ENT");
    }

    #[test]
    fn test_hkdf_info() {
        let info = hkdf_info();
        assert_eq!(&info, b"qnsqy-license-key-v1");
    }
}
