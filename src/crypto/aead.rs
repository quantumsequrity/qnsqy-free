//! AEAD encryption and decryption
//!
//! # Security
//!
//! - Supports AES-256-GCM and XChaCha20-Poly1305
//! - Uses proper AAD binding (chunk index, total chunks, key commitment)
//! - Nonces are derived deterministically via HKDF, never random per chunk
//! - Ciphertext authentication is performed by the underlying libraries
//!
//! # Nonce Safety Contract (HIGH-010)
//!
//! **CRITICAL: Nonce reuse with the same key COMPLETELY BREAKS AES-GCM security.**
//!
//! The [`AeadContext::encrypt`] method does NOT track nonces internally.
//! Callers MUST ensure nonce uniqueness. QNSQY guarantees this via:
//!
//! 1. **Chunk nonces**: Derived via HKDF from (master_nonce, chunk_index).
//!    Since chunk_index is unique per file, nonces are unique.
//!
//! 2. **Header nonce**: Uses u64::MAX as the "chunk index", which cannot
//!    collide with real chunk indices (0..total_chunks).
//!
//! 3. **Fresh keys per file**: Each encryption generates new random salts,
//!    leading to fresh DEKs. Even if nonce patterns repeat across files,
//!    different keys mean no security impact.
//!
//! **DO NOT use this API directly unless you understand nonce uniqueness.**
//! Use the high-level [`crate::ops::encrypt`] and [`crate::ops::decrypt`] instead.

use crate::error::{Error, Result};
use crate::security::SecretBytes;
use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce as AesNonce,
};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use zeroize::{Zeroize, Zeroizing};

/// AEAD algorithm selection
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AeadAlgorithm {
    /// AES-256-GCM (default)
    Aes256Gcm,
    /// XChaCha20-Poly1305 (alternative)
    XChaCha20Poly1305,
}

impl AeadAlgorithm {
    /// Convert to algorithm tag for file format
    #[must_use]
    pub const fn to_tag(self) -> u8 {
        match self {
            Self::Aes256Gcm => 0x20,
            Self::XChaCha20Poly1305 => 0x21,
        }
    }

    /// Parse from algorithm tag
    pub fn from_tag(tag: u8) -> Result<Self> {
        match tag {
            0x20 => Ok(Self::Aes256Gcm),
            0x21 => Ok(Self::XChaCha20Poly1305),
            _ => Err(Error::UnsupportedAlgorithm { tag }),
        }
    }

    /// Get the nonce size for this algorithm
    #[must_use]
    pub const fn nonce_size(self) -> usize {
        match self {
            Self::Aes256Gcm => 12,
            Self::XChaCha20Poly1305 => 24,
        }
    }

    /// Get the tag size for this algorithm
    #[must_use]
    pub const fn tag_size(self) -> usize {
        16 // Both use 16-byte tags
    }

    /// Get human-readable algorithm name
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Aes256Gcm => "AES-256-GCM",
            Self::XChaCha20Poly1305 => "XChaCha20-Poly1305",
        }
    }
}

impl Default for AeadAlgorithm {
    fn default() -> Self {
        Self::Aes256Gcm
    }
}

/// AEAD context for encryption/decryption
pub struct AeadContext {
    algorithm: AeadAlgorithm,
    key: SecretBytes<32>,
}

impl AeadContext {
    /// Create a new AEAD context
    ///
    /// # Arguments
    ///
    /// * `algorithm` - AEAD algorithm to use
    /// * `key` - 32-byte encryption key
    #[must_use]
    pub fn new(algorithm: AeadAlgorithm, key: SecretBytes<32>) -> Self {
        Self { algorithm, key }
    }

    /// Get the algorithm
    #[must_use]
    pub fn algorithm(&self) -> AeadAlgorithm {
        self.algorithm
    }

    /// Encrypt plaintext
    ///
    /// # Arguments
    ///
    /// * `nonce` - Nonce (12 bytes for AES-GCM, 24 for XChaCha20)
    /// * `plaintext` - Data to encrypt
    /// * `aad` - Additional authenticated data
    ///
    /// # Returns
    ///
    /// Ciphertext with appended authentication tag
    ///
    /// # Errors
    ///
    /// Returns error if encryption fails
    pub fn encrypt(&self, nonce: &[u8], plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        match self.algorithm {
            AeadAlgorithm::Aes256Gcm => {
                if nonce.len() != 12 {
                    return Err(Error::CryptoInternal);
                }

                let cipher = Aes256Gcm::new_from_slice(self.key.expose())
                    .map_err(|_| Error::CryptoInternal)?;

                let nonce = AesNonce::from_slice(nonce);
                let payload = Payload {
                    msg: plaintext,
                    aad,
                };

                cipher
                    .encrypt(nonce, payload)
                    .map_err(|_| Error::CryptoInternal)
            }
            AeadAlgorithm::XChaCha20Poly1305 => {
                if nonce.len() != 24 {
                    return Err(Error::CryptoInternal);
                }

                let cipher = XChaCha20Poly1305::new_from_slice(self.key.expose())
                    .map_err(|_| Error::CryptoInternal)?;

                let nonce = XNonce::from_slice(nonce);
                let payload = Payload {
                    msg: plaintext,
                    aad,
                };

                cipher
                    .encrypt(nonce, payload)
                    .map_err(|_| Error::CryptoInternal)
            }
        }
    }

    /// Decrypt ciphertext
    ///
    /// # Arguments
    ///
    /// * `nonce` - Nonce used for encryption
    /// * `ciphertext` - Ciphertext with authentication tag
    /// * `aad` - Additional authenticated data
    ///
    /// # Returns
    ///
    /// Decrypted plaintext
    ///
    /// # Errors
    ///
    /// Returns error if decryption or authentication fails
    ///
    /// # Security
    ///
    /// The underlying libraries perform constant-time tag verification
    pub fn decrypt(&self, nonce: &[u8], ciphertext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        match self.algorithm {
            AeadAlgorithm::Aes256Gcm => {
                if nonce.len() != 12 {
                    return Err(Error::DecryptionFailed);
                }

                let cipher = Aes256Gcm::new_from_slice(self.key.expose())
                    .map_err(|_| Error::CryptoInternal)?;

                let nonce = AesNonce::from_slice(nonce);
                let payload = Payload {
                    msg: ciphertext,
                    aad,
                };

                cipher
                    .decrypt(nonce, payload)
                    .map_err(|_| Error::DecryptionFailed)
            }
            AeadAlgorithm::XChaCha20Poly1305 => {
                if nonce.len() != 24 {
                    return Err(Error::DecryptionFailed);
                }

                let cipher = XChaCha20Poly1305::new_from_slice(self.key.expose())
                    .map_err(|_| Error::CryptoInternal)?;

                let nonce = XNonce::from_slice(nonce);
                let payload = Payload {
                    msg: ciphertext,
                    aad,
                };

                cipher
                    .decrypt(nonce, payload)
                    .map_err(|_| Error::DecryptionFailed)
            }
        }
    }
}

/// Build AAD for chunk encryption
///
/// The AAD binds the ciphertext to:
/// - Chunk index (prevents reordering)
/// - Total chunk count (prevents truncation)
/// - Key commitment (prevents key confusion attacks)
///
/// # Security Analysis: Algorithm Binding
///
/// The AEAD algorithm is NOT directly included in the chunk AAD.
/// This is a deliberate design decision. Algorithm binding is achieved through:
///
/// 1. **Fixed Header**: The `aead_tag` field (byte 10) in the fixed header
///    specifies which algorithm was used. This header is authenticated via
///    the encrypted header's MAC.
///
/// 2. **Key Commitment**: The `key_commitment` value in the AAD is derived
///    during key derivation and binds the encryption to this specific key.
///    Any attempt to use chunks with a different algorithm would fail
///    authentication because the key derivation produces algorithm-specific
///    material.
///
/// 3. **Structural Binding**: Chunks cannot be parsed in isolation. The file
///    format requires reading and verifying the header first, which establishes
///    the algorithm. There is no code path that decrypts chunks without first
///    parsing the header.
///
/// Including the algorithm tag in the AAD would provide defense-in-depth but
/// would break backward compatibility with existing files. If needed in future,
/// this can be added in a new format version (v7+).
///
/// # Arguments
///
/// * `chunk_index` - 0-based index of the chunk
/// * `total_chunks` - Total number of chunks in the file
/// * `key_commitment` - 32-byte key commitment value
///
/// # Returns
///
/// 48-byte AAD buffer
#[must_use]
pub fn build_chunk_aad(chunk_index: u64, total_chunks: u64, key_commitment: &[u8; 32]) -> [u8; 48] {
    let mut aad = [0u8; 48];
    aad[0..8].copy_from_slice(&chunk_index.to_le_bytes());
    aad[8..16].copy_from_slice(&total_chunks.to_le_bytes());
    aad[16..48].copy_from_slice(key_commitment);
    aad
}

/// Encrypt in place (for memory efficiency with large buffers)
///
/// # Arguments
///
/// * `context` - AEAD context
/// * `nonce` - Nonce for encryption
/// * `buffer` - Buffer containing plaintext, will be replaced with ciphertext
/// * `aad` - Additional authenticated data
///
/// # Errors
///
/// Returns error if encryption fails. Buffer may be modified even on error.
pub fn encrypt_in_place(
    context: &AeadContext,
    nonce: &[u8],
    buffer: &mut Vec<u8>,
    aad: &[u8],
) -> Result<()> {
    let ciphertext = context.encrypt(nonce, buffer, aad)?;
    // Securely wipe plaintext before clearing - clear() only sets length to 0
    buffer.zeroize();
    buffer.extend_from_slice(&ciphertext);
    Ok(())
}

/// Decrypt in place (for memory efficiency)
///
/// # Arguments
///
/// * `context` - AEAD context
/// * `nonce` - Nonce used for encryption
/// * `buffer` - Buffer containing ciphertext, will be replaced with plaintext
/// * `aad` - Additional authenticated data
///
/// # Errors
///
/// Returns error if decryption fails. Buffer may be modified even on error.
pub fn decrypt_in_place(
    context: &AeadContext,
    nonce: &[u8],
    buffer: &mut Vec<u8>,
    aad: &[u8],
) -> Result<()> {
    // SECURITY FIX: Wrap plaintext in Zeroizing to ensure it's wiped when dropped.
    // Previously, the plaintext Vec was dropped without zeroization, leaving
    // sensitive data on the heap until overwritten by future allocations.
    let plaintext = Zeroizing::new(context.decrypt(nonce, buffer, aad)?);
    // Securely wipe ciphertext before clearing - clear() only sets length to 0
    buffer.zeroize();
    buffer.extend_from_slice(&plaintext);
    Ok(())
    // plaintext is automatically zeroized here when Zeroizing<Vec<u8>> drops
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_key() -> SecretBytes<32> {
        SecretBytes::new([0x42u8; 32])
    }

    #[test]
    fn test_aead_algorithm_tags() {
        assert_eq!(AeadAlgorithm::Aes256Gcm.to_tag(), 0x20);
        assert_eq!(AeadAlgorithm::XChaCha20Poly1305.to_tag(), 0x21);

        assert_eq!(
            AeadAlgorithm::from_tag(0x20).unwrap(),
            AeadAlgorithm::Aes256Gcm
        );
        assert_eq!(
            AeadAlgorithm::from_tag(0x21).unwrap(),
            AeadAlgorithm::XChaCha20Poly1305
        );
        assert!(AeadAlgorithm::from_tag(0xFF).is_err());
    }

    #[test]
    fn test_aes_gcm_roundtrip() {
        let context = AeadContext::new(AeadAlgorithm::Aes256Gcm, test_key());
        let nonce = [0x01u8; 12];
        let plaintext = b"Hello, World!";
        let aad = b"additional data";

        let ciphertext = context.encrypt(&nonce, plaintext, aad).unwrap();

        // Ciphertext should be plaintext + tag
        assert_eq!(ciphertext.len(), plaintext.len() + 16);

        let decrypted = context.decrypt(&nonce, &ciphertext, aad).unwrap();
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn test_xchacha20_roundtrip() {
        let context = AeadContext::new(AeadAlgorithm::XChaCha20Poly1305, test_key());
        let nonce = [0x01u8; 24];
        let plaintext = b"Hello, World!";
        let aad = b"additional data";

        let ciphertext = context.encrypt(&nonce, plaintext, aad).unwrap();

        // Ciphertext should be plaintext + tag
        assert_eq!(ciphertext.len(), plaintext.len() + 16);

        let decrypted = context.decrypt(&nonce, &ciphertext, aad).unwrap();
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn test_wrong_aad_fails() {
        let context = AeadContext::new(AeadAlgorithm::Aes256Gcm, test_key());
        let nonce = [0x01u8; 12];
        let plaintext = b"Hello, World!";

        let ciphertext = context.encrypt(&nonce, plaintext, b"aad1").unwrap();
        let result = context.decrypt(&nonce, &ciphertext, b"aad2");

        assert!(result.is_err());
    }

    #[test]
    fn test_wrong_nonce_fails() {
        let context = AeadContext::new(AeadAlgorithm::Aes256Gcm, test_key());
        let nonce1 = [0x01u8; 12];
        let nonce2 = [0x02u8; 12];
        let plaintext = b"Hello, World!";
        let aad = b"aad";

        let ciphertext = context.encrypt(&nonce1, plaintext, aad).unwrap();
        let result = context.decrypt(&nonce2, &ciphertext, aad);

        assert!(result.is_err());
    }

    #[test]
    fn test_corrupted_ciphertext_fails() {
        let context = AeadContext::new(AeadAlgorithm::Aes256Gcm, test_key());
        let nonce = [0x01u8; 12];
        let plaintext = b"Hello, World!";
        let aad = b"aad";

        let mut ciphertext = context.encrypt(&nonce, plaintext, aad).unwrap();

        // Flip a bit
        ciphertext[0] ^= 0x01;

        let result = context.decrypt(&nonce, &ciphertext, aad);
        assert!(result.is_err());
    }

    #[test]
    fn test_build_chunk_aad() {
        let commitment = [0x42u8; 32];
        let aad = build_chunk_aad(5, 100, &commitment);

        assert_eq!(aad.len(), 48);

        // Verify chunk index
        let index = u64::from_le_bytes(aad[0..8].try_into().unwrap());
        assert_eq!(index, 5);

        // Verify total chunks
        let total = u64::from_le_bytes(aad[8..16].try_into().unwrap());
        assert_eq!(total, 100);

        // Verify commitment
        assert_eq!(&aad[16..48], &commitment);
    }

    #[test]
    fn test_encrypt_in_place() {
        let context = AeadContext::new(AeadAlgorithm::Aes256Gcm, test_key());
        let nonce = [0x01u8; 12];
        let original = b"Hello, World!".to_vec();
        let aad = b"aad";

        let mut buffer = original.clone();
        encrypt_in_place(&context, &nonce, &mut buffer, aad).unwrap();

        assert_ne!(buffer, original);
        assert_eq!(buffer.len(), original.len() + 16);

        decrypt_in_place(&context, &nonce, &mut buffer, aad).unwrap();
        assert_eq!(buffer, original);
    }

    #[test]
    fn test_empty_plaintext() {
        let context = AeadContext::new(AeadAlgorithm::Aes256Gcm, test_key());
        let nonce = [0x01u8; 12];
        let plaintext = b"";
        let aad = b"aad";

        let ciphertext = context.encrypt(&nonce, plaintext, aad).unwrap();
        assert_eq!(ciphertext.len(), 16); // Just the tag

        let decrypted = context.decrypt(&nonce, &ciphertext, aad).unwrap();
        assert!(decrypted.is_empty());
    }

    #[test]
    fn test_large_plaintext() {
        let context = AeadContext::new(AeadAlgorithm::Aes256Gcm, test_key());
        let nonce = [0x01u8; 12];
        let plaintext = vec![0x42u8; 1024 * 1024]; // 1 MB
        let aad = b"aad";

        let ciphertext = context.encrypt(&nonce, &plaintext, aad).unwrap();
        let decrypted = context.decrypt(&nonce, &ciphertext, aad).unwrap();

        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn test_wrong_nonce_size() {
        let context = AeadContext::new(AeadAlgorithm::Aes256Gcm, test_key());
        let nonce = [0x01u8; 24]; // Wrong size for AES-GCM
        let plaintext = b"test";

        assert!(context.encrypt(&nonce, plaintext, b"").is_err());
    }
}
