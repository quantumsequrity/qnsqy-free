//! Cryptographically secure random number generation
//!
//! # Security
//!
//! - Uses getrandom which sources from the OS CSPRNG
//! - Linux: /dev/urandom or getrandom(2)
//! - macOS: SecRandomCopyBytes
//! - Windows: RtlGenRandom
//!
//! NEVER use rand crate with default features or any non-CSPRNG source.

use crate::error::{Error, Result};
use rand_core::{CryptoRng, RngCore};

/// A CSPRNG wrapper that sources entropy directly from the OS via getrandom.
///
/// This struct implements `RngCore` and `CryptoRng` traits, making it suitable
/// for use with cryptographic libraries that require a random number generator.
///
/// # Security
///
/// All entropy comes from `getrandom`, which uses the OS CSPRNG. This provides
/// consistent entropy sourcing across the entire codebase.
///
/// # Panics
///
/// The `fill_bytes` method will panic if the OS CSPRNG fails. This is intentional:
/// continuing with weak or predictable randomness would be a critical security flaw.
/// CSPRNG failure is extremely rare and indicates a system-level problem.
/// Use `try_fill_bytes` if you need fallible random generation.
pub struct OsRng;

impl RngCore for OsRng {
    fn next_u32(&mut self) -> u32 {
        let mut buf = [0u8; 4];
        self.fill_bytes(&mut buf);
        u32::from_le_bytes(buf)
    }

    fn next_u64(&mut self) -> u64 {
        let mut buf = [0u8; 8];
        self.fill_bytes(&mut buf);
        u64::from_le_bytes(buf)
    }

    #[allow(clippy::expect_used)] // Panicking is correct behavior for CSPRNG failure
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        getrandom::getrandom(dest).expect(
            "CRITICAL: OS CSPRNG failed - cannot generate secure random bytes. \
             This indicates a system-level problem. Do not continue with weak randomness.",
        );
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> core::result::Result<(), rand_core::Error> {
        getrandom::getrandom(dest).map_err(|e| rand_core::Error::new(e))
    }
}

impl CryptoRng for OsRng {}

/// Generate cryptographically secure random bytes
///
/// # Arguments
///
/// * `buf` - Buffer to fill with random bytes
///
/// # Errors
///
/// Returns error if the OS CSPRNG fails (extremely rare)
///
/// # Security
///
/// Uses getrandom crate which provides access to the OS CSPRNG.
/// This is suitable for generating cryptographic keys, nonces, and salts.
pub fn random_bytes(buf: &mut [u8]) -> Result<()> {
    getrandom::getrandom(buf).map_err(|_| {
        Error::Io(std::io::Error::new(
            std::io::ErrorKind::Other,
            "Failed to generate random bytes from OS",
        ))
    })
}

/// Generate a random salt (32 bytes)
///
/// # Errors
///
/// Returns error if the OS CSPRNG fails
pub fn generate_salt() -> Result<[u8; 32]> {
    let mut salt = [0u8; 32];
    random_bytes(&mut salt)?;
    Ok(salt)
}

/// Generate a single random byte
///
/// # Errors
///
/// Returns error if the OS CSPRNG fails
pub fn random_byte() -> Result<u8> {
    let mut buf = [0u8; 1];
    random_bytes(&mut buf)?;
    Ok(buf[0])
}

/// Generate random bytes of specified length
///
/// # Arguments
///
/// * `len` - Number of random bytes to generate
///
/// # Errors
///
/// Returns error if the OS CSPRNG fails
pub fn random_vec(len: usize) -> Result<Vec<u8>> {
    let mut buf = vec![0u8; len];
    random_bytes(&mut buf)?;
    Ok(buf)
}

/// Generate a random hex string
///
/// # Arguments
///
/// * `len` - Number of bytes (output will be 2x this in characters)
///
/// # Errors
///
/// Returns error if the OS CSPRNG fails
pub fn random_hex_string(len: usize) -> Result<String> {
    let bytes = random_vec(len)?;
    Ok(hex_encode(&bytes))
}

/// Encode bytes as hex string
#[allow(clippy::indexing_slicing)] // Index is always 0-15 (nibble value)
fn hex_encode(bytes: &[u8]) -> String {
    const HEX_CHARS: &[u8; 16] = b"0123456789abcdef";

    let mut result = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        result.push(char::from(HEX_CHARS[(byte >> 4) as usize]));
        result.push(char::from(HEX_CHARS[(byte & 0x0f) as usize]));
    }
    result
}

/// Fill a fixed-size array with random bytes
pub fn random_array<const N: usize>() -> Result<[u8; N]> {
    let mut arr = [0u8; N];
    random_bytes(&mut arr)?;
    Ok(arr)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_random_bytes() {
        let mut buf1 = [0u8; 32];
        let mut buf2 = [0u8; 32];

        random_bytes(&mut buf1).unwrap();
        random_bytes(&mut buf2).unwrap();

        // Extremely unlikely to be equal
        assert_ne!(buf1, buf2);

        // Extremely unlikely to be all zeros
        assert!(!buf1.iter().all(|&b| b == 0));
    }

    #[test]
    fn test_generate_salt() {
        let salt1 = generate_salt().unwrap();
        let salt2 = generate_salt().unwrap();

        assert_ne!(salt1, salt2);
        assert_eq!(salt1.len(), 32);
    }

    #[test]
    fn test_random_byte() {
        // Generate many bytes and check distribution
        let mut counts = [0u32; 256];
        for _ in 0..10000 {
            let byte = random_byte().unwrap();
            counts[byte as usize] += 1;
        }

        // Each value should appear at least once in 10000 trials
        // (probability of missing is astronomically low)
        let zeros = counts.iter().filter(|&&c| c == 0).count();
        assert!(zeros < 10, "Too many missing values in random distribution");
    }

    #[test]
    fn test_random_vec() {
        let vec = random_vec(64).unwrap();
        assert_eq!(vec.len(), 64);
        assert!(!vec.iter().all(|&b| b == 0));
    }

    #[test]
    fn test_random_hex_string() {
        let hex = random_hex_string(16).unwrap();
        assert_eq!(hex.len(), 32); // 16 bytes = 32 hex chars

        // Should only contain hex characters
        assert!(hex.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn test_random_array() {
        let arr: [u8; 16] = random_array().unwrap();
        assert!(!arr.iter().all(|&b| b == 0));
    }

    #[test]
    fn test_empty_buffer() {
        let mut empty: [u8; 0] = [];
        assert!(random_bytes(&mut empty).is_ok());
    }
}
