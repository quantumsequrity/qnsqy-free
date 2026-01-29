//! Key commitment and password confirmation
//!
//! # Security
//!
//! ## Key Commitment
//!
//! Key commitment prevents key confusion attacks where an attacker crafts
//! a ciphertext that decrypts to different plaintexts under different keys.
//! We compute: commitment = BLAKE3(commitment_key || encryption_key)
//!
//! ## Password Confirmation
//!
//! The confirmation block allows fast rejection of wrong passwords without
//! attempting full decryption. It contains an encrypted known prefix.

use crate::crypto::random::random_bytes;
use crate::error::{Error, Result};
use crate::security::constant_time_compare;
use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};

/// Get obfuscated confirmation prefix (SECURITY FIX)
#[inline(never)]
fn get_confirmation_prefix() -> [u8; 16] {
    *obfstr::obfbytes!(b"QNSQY-CONFIRM-V6")
}

/// Compute key commitment
///
/// # Arguments
///
/// * `commitment_key` - Key for commitment computation
/// * `encryption_key` - Encryption key to commit to
///
/// # Returns
///
/// 32-byte commitment value
///
/// # Security
///
/// The commitment binds the encryption to the specific key pair.
/// Verification must be done before decryption to prevent attacks.
#[must_use]
pub fn compute_key_commitment(commitment_key: &[u8; 32], encryption_key: &[u8; 32]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(commitment_key);
    hasher.update(encryption_key);
    *hasher.finalize().as_bytes()
}

/// Verify key commitment (constant-time)
///
/// # Arguments
///
/// * `expected` - Expected commitment from file header
/// * `commitment_key` - Derived commitment key
/// * `encryption_key` - Derived encryption key
///
/// # Returns
///
/// `true` if commitment matches, `false` otherwise
///
/// # Security
///
/// Uses constant-time comparison to prevent timing attacks
#[must_use]
pub fn verify_key_commitment(
    expected: &[u8; 32],
    commitment_key: &[u8; 32],
    encryption_key: &[u8; 32],
) -> bool {
    let computed = compute_key_commitment(commitment_key, encryption_key);
    constant_time_compare(&computed, expected)
}

/// Password confirmation block
///
/// This block allows fast rejection of wrong passwords.
/// It encrypts a known prefix + random data with the confirmation key.
#[derive(Debug, Clone)]
pub struct ConfirmationBlock {
    /// 12-byte nonce
    pub nonce: [u8; 12],
    /// 32-byte ciphertext (16 prefix + 16 random)
    pub ciphertext: [u8; 32],
    /// 16-byte authentication tag
    pub tag: [u8; 16],
}

impl ConfirmationBlock {
    /// Create a new confirmation block
    ///
    /// # Arguments
    ///
    /// * `confirmation_key` - Key for encrypting the confirmation
    ///
    /// # Returns
    ///
    /// A new `ConfirmationBlock`
    ///
    /// # Errors
    ///
    /// Returns error if encryption fails or random generation fails
    pub fn create(confirmation_key: &[u8; 32]) -> Result<Self> {
        // Build plaintext: prefix + 16 random bytes (SECURITY FIX: obfuscated)
        let mut plaintext = [0u8; 32];
        plaintext[0..16].copy_from_slice(&get_confirmation_prefix());
        random_bytes(&mut plaintext[16..32])?;

        // SECURITY FIX (L-005): Validate random padding has entropy
        // An all-zero padding indicates CSPRNG failure or corruption.
        // This is defense-in-depth since random_bytes() should never return all zeros.
        if plaintext[16..32].iter().all(|&b| b == 0) {
            return Err(Error::CryptoInternal);
        }

        // Generate random nonce
        let mut nonce = [0u8; 12];
        random_bytes(&mut nonce)?;

        // SECURITY FIX (L-005): Validate nonce has entropy
        if nonce.iter().all(|&b| b == 0) {
            return Err(Error::CryptoInternal);
        }

        // Encrypt
        let cipher =
            Aes256Gcm::new_from_slice(confirmation_key).map_err(|_| Error::CryptoInternal)?;

        let ciphertext_with_tag = cipher
            .encrypt(Nonce::from_slice(&nonce), plaintext.as_ref())
            .map_err(|_| Error::CryptoInternal)?;

        // Split ciphertext and tag using bounds-checked access
        let ciphertext_slice = ciphertext_with_tag
            .get(0..32)
            .ok_or(Error::CryptoInternal)?;
        let tag_slice = ciphertext_with_tag
            .get(32..48)
            .ok_or(Error::CryptoInternal)?;

        let mut ciphertext = [0u8; 32];
        let mut tag = [0u8; 16];
        ciphertext.copy_from_slice(ciphertext_slice);
        tag.copy_from_slice(tag_slice);

        // Wipe plaintext
        let mut plaintext = plaintext;
        plaintext.fill(0);

        Ok(Self {
            nonce,
            ciphertext,
            tag,
        })
    }

    /// Verify the confirmation block
    ///
    /// # Arguments
    ///
    /// * `confirmation_key` - Key that should decrypt this block
    ///
    /// # Returns
    ///
    /// `true` if the password is correct, `false` otherwise
    ///
    /// # Security
    ///
    /// - Uses AES-GCM tag verification (constant-time in library)
    /// - Uses constant-time prefix comparison
    /// - Designed for fast rejection (~50ms target)
    #[must_use]
    pub fn verify(&self, confirmation_key: &[u8; 32]) -> bool {
        let cipher = match Aes256Gcm::new_from_slice(confirmation_key) {
            Ok(c) => c,
            Err(_) => return false,
        };

        // Reconstruct ciphertext with tag
        let mut ciphertext_with_tag = [0u8; 48];
        ciphertext_with_tag[0..32].copy_from_slice(&self.ciphertext);
        ciphertext_with_tag[32..48].copy_from_slice(&self.tag);

        // Attempt decryption
        match cipher.decrypt(Nonce::from_slice(&self.nonce), ciphertext_with_tag.as_ref()) {
            Ok(plaintext) => {
                // Verify prefix using bounds-checked access (constant-time)
                // SECURITY FIX: use obfuscated prefix
                let expected_prefix = get_confirmation_prefix();
                match plaintext.get(0..16) {
                    Some(prefix) => constant_time_compare(prefix, &expected_prefix),
                    None => false,
                }
            }
            Err(_) => false, // Tag verification failed = wrong password
        }
    }

    /// Serialize to bytes
    #[must_use]
    pub fn to_bytes(&self) -> [u8; 60] {
        let mut bytes = [0u8; 60];
        bytes[0..12].copy_from_slice(&self.nonce);
        bytes[12..44].copy_from_slice(&self.ciphertext);
        bytes[44..60].copy_from_slice(&self.tag);
        bytes
    }

    /// Deserialize from bytes
    ///
    /// # Arguments
    ///
    /// * `bytes` - 60-byte serialized confirmation block
    ///
    /// # Returns
    ///
    /// Parsed `ConfirmationBlock`
    #[must_use]
    pub fn from_bytes(bytes: &[u8; 60]) -> Self {
        let mut nonce = [0u8; 12];
        let mut ciphertext = [0u8; 32];
        let mut tag = [0u8; 16];

        nonce.copy_from_slice(&bytes[0..12]);
        ciphertext.copy_from_slice(&bytes[12..44]);
        tag.copy_from_slice(&bytes[44..60]);

        Self {
            nonce,
            ciphertext,
            tag,
        }
    }

    /// Parse from slice (with length check)
    pub fn from_slice(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != 60 {
            return Err(Error::CorruptedHeader);
        }

        let arr: &[u8; 60] = bytes.try_into().map_err(|_| Error::CorruptedHeader)?;
        Ok(Self::from_bytes(arr))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_compute_key_commitment() {
        let commitment_key = [0x42u8; 32];
        let encryption_key = [0x43u8; 32];

        let commitment = compute_key_commitment(&commitment_key, &encryption_key);

        // Should produce 32 bytes
        assert_eq!(commitment.len(), 32);

        // Should not be all zeros
        assert!(!commitment.iter().all(|&b| b == 0));

        // Same inputs should produce same output
        let commitment2 = compute_key_commitment(&commitment_key, &encryption_key);
        assert_eq!(commitment, commitment2);

        // Different inputs should produce different output
        let different_key = [0x44u8; 32];
        let commitment3 = compute_key_commitment(&commitment_key, &different_key);
        assert_ne!(commitment, commitment3);
    }

    #[test]
    fn test_verify_key_commitment() {
        let commitment_key = [0x42u8; 32];
        let encryption_key = [0x43u8; 32];

        let commitment = compute_key_commitment(&commitment_key, &encryption_key);

        // Should verify with correct keys
        assert!(verify_key_commitment(
            &commitment,
            &commitment_key,
            &encryption_key
        ));

        // Should fail with wrong commitment key
        let wrong_key = [0x44u8; 32];
        assert!(!verify_key_commitment(
            &commitment,
            &wrong_key,
            &encryption_key
        ));

        // Should fail with wrong encryption key
        assert!(!verify_key_commitment(
            &commitment,
            &commitment_key,
            &wrong_key
        ));

        // Should fail with wrong commitment value
        let wrong_commitment = [0xFF; 32];
        assert!(!verify_key_commitment(
            &wrong_commitment,
            &commitment_key,
            &encryption_key
        ));
    }

    #[test]
    fn test_confirmation_block_roundtrip() {
        let key = [0x42u8; 32];

        let block = ConfirmationBlock::create(&key).unwrap();

        // Should verify with correct key
        assert!(block.verify(&key));

        // Should serialize and deserialize
        let bytes = block.to_bytes();
        assert_eq!(bytes.len(), 60);

        let restored = ConfirmationBlock::from_bytes(&bytes);
        assert!(restored.verify(&key));
    }

    #[test]
    fn test_confirmation_block_wrong_key() {
        let correct_key = [0x42u8; 32];
        let wrong_key = [0x43u8; 32];

        let block = ConfirmationBlock::create(&correct_key).unwrap();

        // Should fail with wrong key
        assert!(!block.verify(&wrong_key));
    }

    #[test]
    fn test_confirmation_block_corruption() {
        let key = [0x42u8; 32];
        let block = ConfirmationBlock::create(&key).unwrap();

        // Corrupt the ciphertext
        let mut corrupted = block.clone();
        corrupted.ciphertext[0] ^= 0xFF;
        assert!(!corrupted.verify(&key));

        // Corrupt the tag
        let mut corrupted = block.clone();
        corrupted.tag[0] ^= 0xFF;
        assert!(!corrupted.verify(&key));

        // Corrupt the nonce
        let mut corrupted = block;
        corrupted.nonce[0] ^= 0xFF;
        assert!(!corrupted.verify(&key));
    }

    #[test]
    fn test_confirmation_block_serialization() {
        let key = [0x42u8; 32];
        let block = ConfirmationBlock::create(&key).unwrap();

        let bytes = block.to_bytes();
        let restored = ConfirmationBlock::from_slice(&bytes).unwrap();

        assert_eq!(block.nonce, restored.nonce);
        assert_eq!(block.ciphertext, restored.ciphertext);
        assert_eq!(block.tag, restored.tag);
    }

    #[test]
    fn test_confirmation_block_from_slice_invalid() {
        // Too short
        assert!(ConfirmationBlock::from_slice(&[0u8; 59]).is_err());

        // Too long
        assert!(ConfirmationBlock::from_slice(&[0u8; 61]).is_err());
    }

    #[test]
    fn test_confirmation_blocks_are_unique() {
        let key = [0x42u8; 32];

        let block1 = ConfirmationBlock::create(&key).unwrap();
        let block2 = ConfirmationBlock::create(&key).unwrap();

        // Different nonces
        assert_ne!(block1.nonce, block2.nonce);

        // Different ciphertext (due to random padding and different nonce)
        assert_ne!(block1.ciphertext, block2.ciphertext);

        // Both should still verify
        assert!(block1.verify(&key));
        assert!(block2.verify(&key));
    }
}
