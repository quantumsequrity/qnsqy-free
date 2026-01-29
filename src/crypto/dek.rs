//! Data Encryption Key (DEK) management
//!
//! # Security Architecture
//!
//! This module implements a two-layer key hierarchy for safe rekeying:
//!
//! 1. **Key Encryption Key (KEK)**: Derived from user password via Argon2id + HKDF
//! 2. **Data Encryption Key (DEK)**: Random key used to encrypt actual file data
//!
//! The DEK is "wrapped" (encrypted) with the KEK and stored in the encrypted header.
//! This allows password changes (rekeying) without re-encrypting all file data.
//!
//! ## Wrapped DEK Format (60 bytes total)
//!
//! | Field         | Size    | Description                          |
//! |---------------|---------|--------------------------------------|
//! | Nonce         | 12 bytes| Random nonce for AES-256-GCM        |
//! | Encrypted DEK | 32 bytes| The DEK encrypted with KEK          |
//! | Auth Tag      | 16 bytes| AES-256-GCM authentication tag      |
//!
//! ## Security Properties
//!
//! - DEK is generated using cryptographically secure random
//! - Wrapping uses AES-256-GCM with authenticated encryption
//! - Each wrap operation uses a fresh random nonce
//! - KEK is derived with domain separation (DEK_WRAP context)

use crate::crypto::hkdf::{contexts, derive_subkey};
use crate::error::{Error, Result};
use crate::security::{secure_wipe, SecretBytes};
use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};

/// Size of a wrapped DEK in bytes (nonce + encrypted_dek + tag)
pub const WRAPPED_DEK_SIZE: usize = 12 + 32 + 16; // 60 bytes

/// Generate a new random Data Encryption Key
///
/// # Returns
///
/// A 32-byte random DEK wrapped in `SecretBytes` for secure handling
///
/// # Errors
///
/// Returns error if random number generation fails
pub fn generate_dek() -> Result<SecretBytes<32>> {
    let mut dek = SecretBytes::<32>::zero();
    getrandom::getrandom(dek.expose_mut()).map_err(|_| Error::CryptoInternal)?;
    Ok(dek)
}

/// Wrap (encrypt) a DEK with a Key Encryption Key
///
/// # Arguments
///
/// * `dek` - The 32-byte Data Encryption Key to wrap
/// * `kek` - The 32-byte Key Encryption Key (password-derived encryption key)
///
/// # Returns
///
/// A 60-byte wrapped DEK containing: 12-byte nonce + 32-byte encrypted DEK + 16-byte tag
///
/// # Security
///
/// - Uses AES-256-GCM for authenticated encryption
/// - Derives a subkey from KEK with DEK_WRAP domain separation
/// - Fresh random nonce for each wrap operation
pub fn wrap_dek(dek: &SecretBytes<32>, kek: &[u8; 32]) -> Result<[u8; WRAPPED_DEK_SIZE]> {
    // Derive a dedicated key for DEK wrapping (domain separation)
    let wrap_key = derive_subkey(kek, contexts::DEK_WRAP)?;

    // Generate random nonce
    let mut nonce_bytes = [0u8; 12];
    getrandom::getrandom(&mut nonce_bytes).map_err(|_| Error::CryptoInternal)?;

    // Encrypt DEK with AES-256-GCM
    let cipher = Aes256Gcm::new_from_slice(wrap_key.expose()).map_err(|_| Error::CryptoInternal)?;
    let nonce = Nonce::from_slice(&nonce_bytes);

    let ciphertext = cipher
        .encrypt(nonce, dek.expose().as_ref())
        .map_err(|_| Error::CryptoInternal)?;

    // Build wrapped DEK: nonce || encrypted_dek || tag
    let mut wrapped = [0u8; WRAPPED_DEK_SIZE];
    wrapped[..12].copy_from_slice(&nonce_bytes);
    wrapped[12..].copy_from_slice(&ciphertext);

    Ok(wrapped)
}

/// Unwrap (decrypt) a DEK with a Key Encryption Key
///
/// # Arguments
///
/// * `wrapped_dek` - The 60-byte wrapped DEK
/// * `kek` - The 32-byte Key Encryption Key (password-derived encryption key)
///
/// # Returns
///
/// The 32-byte Data Encryption Key wrapped in `SecretBytes`
///
/// # Errors
///
/// Returns `Error::WrongPassword` if decryption fails (wrong KEK)
///
/// # Security
///
/// - Uses AES-256-GCM authenticated decryption
/// - Verifies integrity via auth tag before returning DEK
pub fn unwrap_dek(wrapped_dek: &[u8; WRAPPED_DEK_SIZE], kek: &[u8; 32]) -> Result<SecretBytes<32>> {
    // Derive the same dedicated key for DEK wrapping
    let wrap_key = derive_subkey(kek, contexts::DEK_WRAP)?;

    // Extract nonce and ciphertext
    let nonce_bytes: [u8; 12] = wrapped_dek[..12]
        .try_into()
        .map_err(|_| Error::CryptoInternal)?;
    let ciphertext = &wrapped_dek[12..];

    // Decrypt DEK with AES-256-GCM
    let cipher = Aes256Gcm::new_from_slice(wrap_key.expose()).map_err(|_| Error::CryptoInternal)?;
    let nonce = Nonce::from_slice(&nonce_bytes);

    let plaintext = cipher
        .decrypt(nonce, ciphertext)
        .map_err(|_| Error::WrongPassword)?; // Auth failure = wrong password/KEK

    // Convert to SecretBytes
    if plaintext.len() != 32 {
        return Err(Error::CryptoInternal);
    }

    let mut dek = SecretBytes::<32>::zero();
    dek.expose_mut().copy_from_slice(&plaintext);

    // Wipe plaintext
    let mut plaintext = plaintext;
    secure_wipe(&mut plaintext);

    Ok(dek)
}

/// Wrap (encrypt) a KEM secret key with a Key Encryption Key
///
/// # Arguments
///
/// * `kem_sk` - The variable-length KEM secret key to wrap
/// * `kek` - The 32-byte Key Encryption Key (password-derived encryption key)
///
/// # Returns
///
/// A wrapped KEM secret key containing: 12-byte nonce + encrypted_sk + 16-byte tag
///
/// # Security
///
/// - Uses AES-256-GCM for authenticated encryption
/// - Derives a subkey from KEK with KEM_WRAP domain separation
/// - Fresh random nonce for each wrap operation
pub fn wrap_kem_sk(kem_sk: &[u8], kek: &[u8; 32]) -> Result<Vec<u8>> {
    // Derive a dedicated key for KEM SK wrapping (domain separation)
    let wrap_key = derive_subkey(kek, contexts::KEM_WRAP)?;

    // Generate random nonce
    let mut nonce_bytes = [0u8; 12];
    getrandom::getrandom(&mut nonce_bytes).map_err(|_| Error::CryptoInternal)?;

    // Encrypt KEM SK with AES-256-GCM
    let cipher = Aes256Gcm::new_from_slice(wrap_key.expose()).map_err(|_| Error::CryptoInternal)?;
    let nonce = Nonce::from_slice(&nonce_bytes);

    let ciphertext = cipher
        .encrypt(nonce, kem_sk)
        .map_err(|_| Error::CryptoInternal)?;

    // Build wrapped KEM SK: nonce || encrypted_sk || tag
    let mut wrapped = Vec::with_capacity(12 + ciphertext.len());
    wrapped.extend_from_slice(&nonce_bytes);
    wrapped.extend_from_slice(&ciphertext);

    Ok(wrapped)
}

/// Unwrap (decrypt) a KEM secret key with a Key Encryption Key
///
/// # Arguments
///
/// * `wrapped_kem_sk` - The wrapped KEM secret key
/// * `kek` - The 32-byte Key Encryption Key (password-derived encryption key)
///
/// # Returns
///
/// The decrypted KEM secret key
///
/// # Errors
///
/// Returns `Error::WrongPassword` if decryption fails (wrong KEK)
pub fn unwrap_kem_sk(wrapped_kem_sk: &[u8], kek: &[u8; 32]) -> Result<Vec<u8>> {
    if wrapped_kem_sk.len() < 12 + 16 {
        return Err(Error::CorruptedHeader);
    }

    // Derive the same dedicated key for KEM SK wrapping
    let wrap_key = derive_subkey(kek, contexts::KEM_WRAP)?;

    // Extract nonce and ciphertext
    let nonce_bytes: [u8; 12] = wrapped_kem_sk[..12]
        .try_into()
        .map_err(|_| Error::CryptoInternal)?;
    let ciphertext = &wrapped_kem_sk[12..];

    // Decrypt KEM SK with AES-256-GCM
    let cipher = Aes256Gcm::new_from_slice(wrap_key.expose()).map_err(|_| Error::CryptoInternal)?;
    let nonce = Nonce::from_slice(&nonce_bytes);

    let mut plaintext = cipher
        .decrypt(nonce, ciphertext)
        .map_err(|_| Error::WrongPassword)?; // Auth failure = wrong password/KEK

    // Clone before wiping
    let result = plaintext.clone();
    secure_wipe(&mut plaintext);

    Ok(result)
}

/// Rewrap a DEK with a new Key Encryption Key
///
/// This is the core operation for safe rekeying: unwrap with old KEK, wrap with new KEK.
///
/// # Arguments
///
/// * `wrapped_dek` - The current wrapped DEK (encrypted with old KEK)
/// * `old_kek` - The old Key Encryption Key
/// * `new_kek` - The new Key Encryption Key
///
/// # Returns
///
/// A new 60-byte wrapped DEK (encrypted with new KEK)
///
/// # Errors
///
/// Returns error if unwrapping fails (wrong old password)
///
/// # Security
///
/// - The DEK itself never changes, only its wrapping
/// - Data chunks remain encrypted with the same DEK
/// - This is what makes rekeying fast and safe
pub fn rewrap_dek(
    wrapped_dek: &[u8; WRAPPED_DEK_SIZE],
    old_kek: &[u8; 32],
    new_kek: &[u8; 32],
) -> Result<[u8; WRAPPED_DEK_SIZE]> {
    // Unwrap with old key
    let dek = unwrap_dek(wrapped_dek, old_kek)?;

    // Wrap with new key (uses fresh nonce)
    let new_wrapped = wrap_dek(&dek, new_kek)?;

    // DEK is wiped when dropped
    Ok(new_wrapped)
}

/// Rewrap a KEM secret key with a new Key Encryption Key
///
/// This is required for rekeying files encrypted with hybrid KEM.
///
/// # Arguments
///
/// * `wrapped_kem_sk` - The current wrapped KEM secret key (encrypted with old KEK)
/// * `old_kek` - The old Key Encryption Key
/// * `new_kek` - The new Key Encryption Key
///
/// # Returns
///
/// A new wrapped KEM secret key (encrypted with new KEK)
///
/// # Errors
///
/// Returns error if unwrapping fails (wrong old password)
///
/// # Security
///
/// - The KEM secret key itself never changes, only its wrapping
/// - This enables rekeying for hybrid KEM encrypted files
pub fn rewrap_kem_sk(
    wrapped_kem_sk: &[u8],
    old_kek: &[u8; 32],
    new_kek: &[u8; 32],
) -> Result<Vec<u8>> {
    // Unwrap with old key
    let mut kem_sk = unwrap_kem_sk(wrapped_kem_sk, old_kek)?;

    // Wrap with new key (uses fresh nonce)
    let new_wrapped = wrap_kem_sk(&kem_sk, new_kek)?;

    // Wipe the plaintext KEM secret key
    secure_wipe(&mut kem_sk);

    Ok(new_wrapped)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_generate_dek() {
        let dek1 = generate_dek().unwrap();
        let dek2 = generate_dek().unwrap();

        // Should be different
        assert_ne!(dek1.expose(), dek2.expose());

        // Should not be all zeros
        assert!(!dek1.expose().iter().all(|&b| b == 0));
        assert!(!dek2.expose().iter().all(|&b| b == 0));
    }

    #[test]
    fn test_wrap_unwrap_roundtrip() {
        let dek = generate_dek().unwrap();
        let kek = [0x42u8; 32];

        // Wrap
        let wrapped = wrap_dek(&dek, &kek).unwrap();
        assert_eq!(wrapped.len(), WRAPPED_DEK_SIZE);

        // Unwrap
        let recovered = unwrap_dek(&wrapped, &kek).unwrap();
        assert_eq!(dek.expose(), recovered.expose());
    }

    #[test]
    fn test_wrong_kek_fails() {
        let dek = generate_dek().unwrap();
        let kek = [0x42u8; 32];
        let wrong_kek = [0x43u8; 32];

        let wrapped = wrap_dek(&dek, &kek).unwrap();

        // Should fail with wrong key
        let result = unwrap_dek(&wrapped, &wrong_kek);
        assert!(result.is_err());
        assert!(matches!(result.unwrap_err(), Error::WrongPassword));
    }

    #[test]
    fn test_rewrap_dek() {
        let dek = generate_dek().unwrap();
        let old_kek = [0x42u8; 32];
        let new_kek = [0x43u8; 32];

        // Wrap with old key
        let wrapped_old = wrap_dek(&dek, &old_kek).unwrap();

        // Rewrap with new key
        let wrapped_new = rewrap_dek(&wrapped_old, &old_kek, &new_kek).unwrap();

        // Wrapped data should be different (different nonce)
        assert_ne!(wrapped_old, wrapped_new);

        // But unwrapping should give same DEK
        let recovered = unwrap_dek(&wrapped_new, &new_kek).unwrap();
        assert_eq!(dek.expose(), recovered.expose());

        // Old key should no longer work
        let result = unwrap_dek(&wrapped_new, &old_kek);
        assert!(result.is_err());
    }

    #[test]
    fn test_wrapped_dek_tamper_detection() {
        let dek = generate_dek().unwrap();
        let kek = [0x42u8; 32];

        let mut wrapped = wrap_dek(&dek, &kek).unwrap();

        // Tamper with the ciphertext
        wrapped[20] ^= 0xFF;

        // Should fail authentication
        let result = unwrap_dek(&wrapped, &kek);
        assert!(result.is_err());
    }

    #[test]
    fn test_deterministic_with_same_inputs() {
        // Same DEK + same KEK should produce different wrapped output (different nonces)
        let dek = SecretBytes::new([0x42u8; 32]);
        let kek = [0x43u8; 32];

        let wrapped1 = wrap_dek(&dek, &kek).unwrap();
        let wrapped2 = wrap_dek(&dek, &kek).unwrap();

        // Should be different due to random nonces
        assert_ne!(wrapped1, wrapped2);

        // But both should unwrap to same DEK
        let recovered1 = unwrap_dek(&wrapped1, &kek).unwrap();
        let recovered2 = unwrap_dek(&wrapped2, &kek).unwrap();
        assert_eq!(recovered1.expose(), recovered2.expose());
    }
}
